"""DATA-002 — histórico diário agregado (90 dias), só a partir de dados públicos sanitizados.

Arquivos (diretório `history/`; destino previsto: branch `data-history`, só agregados):
  index.json          started_at (primeira gravação real; nunca retroagido), dias, lacunas, cadeia
  YYYY-MM-DD.json     agregados do dia (atualizado a cada geração do próprio dia)

Regras:
- só se grava o dia da geração corrente; não se cria dia anterior ao início nem dia passado
  ausente (lacunas ficam registradas como lacunas);
- nada de IOC bruto, nome de vítima, resumo de notícia ou campo de fonte não autorizada;
- cada dia guarda o SHA-256 do dia anterior (cadeia) para verificar integridade;
- retenção: RETENTION_DAYS dias; os mais antigos saem do índice e do diretório.
"""
import hashlib
import json
import os
from collections import Counter
from datetime import date, timedelta

from . import HISTORY_SCHEMA
from .state import atomic_write

RETENTION_DAYS = 90


def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def severity(v):
    c = v.get("cvss")
    if c is None:
        return "aguardando"
    return "critica" if c >= 9 else "alta" if c >= 7 else "media_baixa"


def epss_bucket(v):
    e = v.get("epss")
    if e is None:
        return "nd"
    return "ge_0_5" if e >= 0.5 else "0_1_a_0_5" if e >= 0.1 else "lt_0_1"


def aggregate(public, day):
    vulns = public.get("vulns") or []
    d = day.isoformat()
    srcs = public.get("sources") or {}
    news = public.get("news") or []
    agg = {
        "vulns_total": len(vulns),
        "severidade": dict(Counter(severity(v) for v in vulns)),
        "kev_adicoes_no_dia": sum(1 for v in vulns if str(v.get("kev") or "")[:10] == d),
        "cves_publicadas_no_dia": sum(1 for v in vulns if str(v.get("pub") or "")[:10] == d),
        "epss": dict(Counter(epss_bucket(v) for v in vulns)),
        "prioridade": dict(Counter(v.get("prio") for v in vulns if v.get("prio"))),
        "fabricantes_top10": Counter(v.get("vendor") or "N/D" for v in vulns).most_common(10),
        "fontes_estado": {n: s.get("status") for n, s in srcs.items()},
        "noticias_brasil": sum(1 for n in news if n.get("br")),
        "ransomware_agregado_semanal": [t for t in ((public.get("ransomware_agg") or {}).get("totals") or [])],
    }
    return agg


class History:
    def __init__(self, root):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.index_path = os.path.join(root, "index.json")

    def index(self):
        try:
            return json.load(open(self.index_path, encoding="utf-8"))
        except (OSError, ValueError):
            return {"history_schema": HISTORY_SCHEMA, "started_at": None, "days": [], "gaps": []}

    def record(self, public, day, generation_id):
        """Grava/atualiza o dia `day` (date). Recusa datas anteriores ao último dia registrado."""
        idx = self.index()
        days = idx["days"]
        d = day.isoformat()
        if days and d < days[-1]:
            raise ValueError(f"recusado: {d} é anterior ao último dia registrado ({days[-1]}); sem retroativos")
        path = os.path.join(self.root, f"{d}.json")
        prev_day = days[-1] if days and days[-1] != d else (days[-2] if len(days) > 1 else None)
        prev_sha = _sha(os.path.join(self.root, f"{prev_day}.json")) if prev_day and \
            os.path.exists(os.path.join(self.root, f"{prev_day}.json")) else None
        old = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None
        rec = {"history_schema": HISTORY_SCHEMA, "date": d, "prev_day": prev_day, "prev_sha256": prev_sha,
               "generations": (old or {}).get("generations", 0) + 1, "last_generation_id": generation_id,
               "first_generation_id": (old or {}).get("first_generation_id") or generation_id,
               "aggregates": aggregate(public, day)}
        atomic_write(path, json.dumps(rec, ensure_ascii=False, indent=1))
        if not idx["started_at"]:
            idx["started_at"] = d
        if d not in days:
            if days:
                gap = (date.fromisoformat(d) - date.fromisoformat(days[-1])).days - 1
                if gap > 0:
                    idx["gaps"].append({"after": days[-1], "missing_days": gap})
            days.append(d)
        self._retain(idx, day)
        idx["chain_head_sha256"] = _sha(path)
        atomic_write(self.index_path, json.dumps(idx, ensure_ascii=False, indent=1))
        return rec

    def _retain(self, idx, today):
        cut = (today - timedelta(days=RETENTION_DAYS - 1)).isoformat()
        for d in [x for x in idx["days"] if x < cut]:
            try:
                os.remove(os.path.join(self.root, f"{d}.json"))
            except FileNotFoundError:
                pass
        idx["days"] = [x for x in idx["days"] if x >= cut]
        idx["retention_days"] = RETENTION_DAYS

    def verify(self):
        """Confere schema, cadeia de SHA-256 e ausência de datas fabricadas. Devolve lista de problemas."""
        idx, probs = self.index(), []
        if idx.get("history_schema") != HISTORY_SCHEMA:
            return [f"schema do histórico incompatível ({idx.get('history_schema')})"]
        days = idx.get("days") or []
        if days != sorted(days) or len(days) != len(set(days)):
            probs.append("dias fora de ordem ou repetidos")
        if days and idx.get("started_at") and days[0] < idx["started_at"]:
            probs.append("dia anterior ao início declarado do histórico")
        for i, d in enumerate(days):
            p = os.path.join(self.root, f"{d}.json")
            if not os.path.exists(p):
                probs.append(f"{d}: arquivo ausente")
                continue
            rec = json.load(open(p, encoding="utf-8"))
            if rec.get("date") != d or rec.get("history_schema") != HISTORY_SCHEMA:
                probs.append(f"{d}: conteúdo não confere com o índice")
            if i > 0:
                pp = os.path.join(self.root, f"{days[i - 1]}.json")
                if rec.get("prev_day") == days[i - 1] and rec.get("prev_sha256") and os.path.exists(pp) \
                        and _sha(pp) != rec["prev_sha256"]:
                    # o dia anterior pode ter sido atualizado depois (gerações do mesmo dia): só é erro
                    # se o anterior já estava fechado quando este começou
                    prev_rec = json.load(open(pp, encoding="utf-8"))
                    if prev_rec.get("last_generation_id", "") < rec.get("first_generation_id", ""):
                        probs.append(f"{d}: cadeia quebrada (dia anterior alterado depois de fechado)")
        if days and idx.get("chain_head_sha256") and _sha(os.path.join(self.root, f"{days[-1]}.json")) != idx["chain_head_sha256"]:
            probs.append("cabeça da cadeia não confere")
        return probs
