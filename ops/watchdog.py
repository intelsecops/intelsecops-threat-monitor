#!/usr/bin/env python3
"""avaliação de alertas a partir do status.json (e, se houver, do estado operacional).

Uso:
  python3 ops/watchdog.py --status <arquivo ou URL de status.json> [--state state] [--now ISO]
                          [--max-age-min 90] [--summary arquivo.md]

Não envia notificação a nenhum serviço: imprime os alertas (JSON) e, opcionalmente, escreve um
resumo em Markdown (ex.: $GITHUB_STEP_SUMMARY). Pode ser executado por um monitor EXTERNO e
independente (lê só o status.json público) para perceber a parada do próprio agendador.

Alertas:
- atraso_excessivo: geração mais velha que --max-age-min (parada do agendador ou falha contínua)
- falhas_consecutivas: fonte habilitada com 3+ falhas seguidas
- falha_autenticacao: fonte com erro de autenticação/autorização
- fonte_degradada / fonte_indisponivel / fonte_desatualizada
- mudanca_schema: status_schema desconhecido, ou estado anterior rejeitado no último registro
- divergencia_publicacao: última publicação verificada é de outra geração há mais de 2 ciclos
- falha_recuperacao: rollback recusado no registro de auditoria
- fonte_essencial_indisponivel (crítico): KEV ou NVD sem sucesso dentro do LIMITE INDIVIDUAL (vuln_freshness.essential;
  KEV 90 min, NVD 180 min), sem sucesso registrado ou AUSENTE da estrutura de fontes — mesmo que a outra fonte esteja
  atualizada. Suspensão autorizada pela configuração (SUSPENDED) não é falha.
- frescor_individual_indisponivel (informativo): geração em formato anterior (recuperação/rollback), sem frescor individual
- agendador_externo_silencioso: com --external-max-min, geração mais velha que o limite do agendador externo
  (o Worker mantém ~30 min; passar do limite indica parada do agendador externo antes do atraso crítico)
Sai com 1 se houver alerta crítico, 0 caso contrário.
"""
import argparse
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

KNOWN_STATUS_SCHEMA = {1}
CRITICAL = {"fonte_essencial_indisponivel", "agendador_externo_silencioso", "atraso_excessivo", "coleta_vulnerabilidades_atrasada", "falha_autenticacao", "mudanca_schema", "divergencia_publicacao", "falha_recuperacao"}


def ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def load_status(src):
    if src.startswith("http://") or src.startswith("https://"):
        req = urllib.request.Request(src, headers={"Cache-Control": "no-cache", "User-Agent": "INTELSECOPS-Watchdog/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310
            return json.loads(r.read())
    return json.load(open(src, encoding="utf-8"))


def evaluate(status, now, max_age_min=90, state_dir=None, external_max_min=None):
    alerts = []

    def add(kind, msg, source=None):
        alerts.append({"tipo": kind, "critico": kind in CRITICAL, "fonte": source, "mensagem": msg})

    if status.get("status_schema") not in KNOWN_STATUS_SCHEMA:
        add("mudanca_schema", f"status_schema desconhecido: {status.get('status_schema')}")
    gen = ts(status.get("generated_at"))
    if not gen:
        add("atraso_excessivo", "status.json sem generated_at válido")
    else:
        age = (now - gen).total_seconds() / 60
        if age > max_age_min:
            add("atraso_excessivo", f"geração com {age:.0f} min (limite {max_age_min}); possível parada do agendador")
        elif external_max_min and age > external_max_min:
            origin = (status.get("run") or {}).get("origin")
            add("agendador_externo_silencioso",
                f"geração com {age:.0f} min (limite do agendador externo {external_max_min}); última origem: {origin or 'não externa'}")
    vf = status.get("vuln_freshness") or {}
    lnc = ts(vf.get("last_new_collection"))
    if vf and gen:
        if not lnc:
            add("coleta_vulnerabilidades_atrasada", "nenhuma coleta de vulnerabilidades (KEV/NVD) registrada")
        else:
            vage = (now - lnc).total_seconds() / 60
            if vage > max_age_min:
                add("coleta_vulnerabilidades_atrasada",
                    f"dados de vulnerabilidade com {vage:.0f} min (limite {max_age_min}); geração com "
                    f"{(now - gen).total_seconds() / 60:.0f} min — republicações não renovam o frescor")
    # fontes essenciais: avaliação INDIVIDUAL das fontes essenciais; a coleta de uma não mascara a outra
    ess = vf.get("essential")
    if vf and not isinstance(ess, dict):
        add("frescor_individual_indisponivel", "geração em formato anterior, sem frescor individual das fontes essenciais")
    for nome in (("CISA KEV", "NIST NVD") if isinstance(ess, dict) else ()):
        e = ess.get(nome)
        if e is None or e.get("missing"):
            add("fonte_essencial_indisponivel", "fonte essencial ausente da estrutura de fontes", nome)
            continue
        if e.get("suspended"):
            continue
        lim, ok = e.get("limit_min"), ts(e.get("last_success"))
        if not ok:
            add("fonte_essencial_indisponivel", f"sem sucesso registrado ({e.get('fails', 0)} falhas)", nome)
        elif lim and (now - ok).total_seconds() / 60 > lim:
            idade = (now - ok).total_seconds() / 60
            add("fonte_essencial_indisponivel",
                f"último sucesso há {idade:.0f} min (limite individual {lim}); {e.get('fails', 0)} falhas consecutivas"
                f"{'; dados reaproveitados' if e.get('reused') else ''}", nome)
    for name, s in (status.get("sources") or {}).items():
        st, auth = s.get("status"), s.get("auth")
        if auth == "suspended" or st == "SUSPENDED":
            continue
        if (s.get("fails") or 0) >= 3:
            add("falhas_consecutivas", f"{s.get('fails')} falhas consecutivas", name)
        if s.get("kind") == "auth":
            add("falha_autenticacao", "falha de autenticação/autorização na fonte", name)
        if st == "DEGRADED":
            add("fonte_degradada", "qualidade parcial na última coleta", name)
        elif st == "UNAVAILABLE":
            add("fonte_indisponivel", "sem estado utilizável", name)
        elif st == "STALE":
            add("fonte_desatualizada", "usando a última coleta válida", name)
    pub = status.get("last_verified_publication") or {}
    pub_at = ts(pub.get("verified_at"))
    if gen and pub and pub.get("generation_id") != status.get("generation_id") and pub_at and (gen - pub_at).total_seconds() > 75 * 60:
        add("divergencia_publicacao", f"última publicação verificada ({pub.get('generation_id')}) ficou para trás")
    if state_dir:
        for name, kind, msg in (("runs.jsonl", "mudanca_schema", "estado anterior rejeitado na última execução"),
                                ("audit.jsonl", "falha_recuperacao", "rollback recusado")):
            p = os.path.join(state_dir, name)
            if not os.path.exists(p):
                continue
            lines = [json.loads(x) for x in open(p, encoding="utf-8").read().splitlines()[-20:] if x.strip()]
            if name == "runs.jsonl" and lines:
                prev = str(lines[-1].get("previous_state") or "")
                if "schema" in prev or "integridade" in prev or "política" in prev:
                    add(kind, f"{msg}: {prev[:120]}")
            if name == "audit.jsonl" and any(e.get("event") == "rollback_refused" for e in lines):
                add(kind, msg)
    return alerts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", required=True)
    ap.add_argument("--state")
    ap.add_argument("--now")
    ap.add_argument("--max-age-min", type=int, default=90)
    ap.add_argument("--summary")
    ap.add_argument("--external-max-min", type=int, default=0,
                    help="se o agendador externo estiver ativo: limite de idade antes do alerta (0 = desligado)")
    a = ap.parse_args()
    now = ts(a.now) if a.now else datetime.now(timezone.utc)
    try:
        status = load_status(a.status)
    except Exception as e:  # noqa: BLE001
        alerts = [{"tipo": "atraso_excessivo", "critico": True, "fonte": None,
                   "mensagem": f"status.json inacessível ({type(e).__name__}); site ou agendador parado"}]
    else:
        alerts = evaluate(status, now, a.max_age_min, a.state, a.external_max_min or None)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write("### Alertas do pipeline\n\n")
            fh.write("\n".join(f"- {'**CRÍTICO** ' if x['critico'] else ''}{x['tipo']}"
                               f"{' — ' + x['fonte'] if x['fonte'] else ''}: {x['mensagem']}" for x in alerts) or "- nenhum")
            fh.write("\n")
    print(json.dumps({"alertas": alerts}, ensure_ascii=False, indent=1))
    sys.exit(1 if any(x["critico"] for x in alerts) else 0)


if __name__ == "__main__":
    main()
