"""Orquestrador do pipeline (Sprint 03 — Entrega 2).

Uso:
  python -m pipeline.run --state state --out build/site --history build/history [--trigger schedule --run-id N]
  python -m pipeline.run --offline-from docs/data.json --state S --out O      # sem rede: refaz pacote e status
  python -m pipeline.run --rollback <generation_id> --state S --out O         # reconstrói a partir de um snapshot

Etapas: trava → estado anterior validado → coleta (só fontes autorizadas e no horário) → validação
por contrato → normalização e deduplicação → enriquecimento → política e sanitização
(public_policy.build_public) → pacote → verificação integral → persistência → histórico → registro.

Códigos de saída: 0 ok · 2 trava ocupada · 3 nenhum dado utilizável (nada publicado)
· 4 pacote reprovado (nada publicado) · 5 rollback recusado · 10 pulado (geração recente; disparo redundante).
"""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "collector"))
sys.path.insert(0, ROOT)

import public_policy as pp  # noqa: E402

from pipeline import PIPELINE_VERSION  # noqa: E402
from pipeline import contracts as ct  # noqa: E402
from pipeline import nvd as nvdx  # noqa: E402
from pipeline import cve_enrich  # noqa: E402
from pipeline import lente  # noqa: E402
from pipeline import new_sources as ns  # noqa: E402
from pipeline import attack as atk  # noqa: E402
from pipeline import dedup as dd  # noqa: E402
from pipeline import package as pk  # noqa: E402
from pipeline import quality as q  # noqa: E402
from pipeline.fetch import Fetcher, FetchError, redact  # noqa: E402
from pipeline.history import History  # noqa: E402
from pipeline.recover import (MAX_RECOVERIES, RECOVERY_WINDOW_H, RecoveryError, bootstrap_from_site,  # noqa: E402
                             published_freshness, published_target, recent_recoveries)
from pipeline.state import LockBusy, StateStore, new_generation_id  # noqa: E402

VULN_SOURCES = ("CISA KEV", "NIST NVD")
EXIT_OK, EXIT_LOCK, EXIT_NO_DATA, EXIT_INVALID, EXIT_ROLLBACK, EXIT_SKIPPED = 0, 2, 3, 4, 5, 10
# E3C: motivos distintos de recusa da recuperação, para o alerta final
EXIT_NO_PUBLICATION, EXIT_RECOVERY_LOOP = 6, 7


class PipelineAbort(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def load_cfg():
    return json.load(open(os.path.join(ROOT, "collector", "config.json"), encoding="utf-8"))


class _Clock:
    """Substitui `time` no módulo do coletor: as pausas de cortesia (limites do NVD) passam pelo
    `sleep` do Fetcher, que é injetável nos testes."""

    def __init__(self, sleep):
        import time as _t
        self.sleep, self.time, self.monotonic = sleep, _t.time, _t.monotonic


def _collector():
    """Coletores das fontes públicas (pipeline/public_sources.py): fazem parte da distribuição pública."""
    from pipeline import public_sources as P
    return P


try:                                   # fontes restritas: módulo só no ambiente privado
    from pipeline import restritas as _R  # noqa: E402
except ImportError:
    _R = None


def _restricted():
    """Coletores de fontes restritas: só existem no ambiente privado (arquitetura H). Na distribuição
    pública o módulo não existe e essas fontes ficam sem coletor (e suspensas pela política)."""
    if os.environ.get("INTELSECOPS_PUBLIC_ONLY") == "1":
        return None
    try:
        os.environ.setdefault("INTELSECOPS_OUT", os.path.join(ROOT, "build", "_legacy_out_unused.json"))
        import collector as RC  # noqa: E402
        return RC
    except ImportError:
        return None


class _NotIntegrated:
    def __init__(self, name):
        self.name = name

    def __call__(self):
        raise FetchError("not_run", "coletor não incluído nesta distribuição (fonte restrita, ambiente privado)")


def _due(name, prev_sources, now, force):
    p = prev_sources.get(name) or {}
    if force or p.get("status") not in ("LIVE", "EMPTY", "DEGRADED"):
        return True
    nd = q.parse_ts(p.get("next_due"))
    # E3C: tolerância de agenda. O pipeline roda nos minutos 7 e 37, e a próxima consulta é marcada a partir
    # do fim da coleta anterior; sem folga, uma fonte de 30 min cairia para 60 min por alguns segundos.
    c = ct.contract(name)
    grace = timedelta(minutes=(c.extra or {}).get("tolerancia_min") or max(2, c.interval_min // 6))
    return nd is None or nd - grace <= now


def collect(cfg, now, fetcher, prev_public, prev_sources, force=False):
    """Coleta + validação por contrato. Devolve (registros_por_fonte, itens_validos, extras)."""
    C = _collector()
    C.NOW, C.PREV, C.RESULT, C.CFG = now, prev_public or {}, {}, cfg
    C.time = _Clock(fetcher.sleep)
    RC = _restricted()
    if RC is not None:
        RC.NOW, RC.PREV, RC.RESULT, RC.CFG = now, prev_public or {}, C.RESULT, cfg
        RC.time = C.time
    recs, items, extra = {}, {}, {"kev_catalog": (prev_public or {}).get("kev_catalog")}
    names = list(cfg.get("publication", {}).get("sources", {}).keys())

    def prev_items(name, key):
        return [dict(x) for x in (prev_public or {}).get(key) or [] if x.get("_src") == name]

    def attempt(name, fn):
        c = ct.contract(name)
        fetcher.current_source = name
        C.http = fetcher.compat(retries=c.retries)
        if RC is not None:
            RC.http = C.http
        try:
            return {"items": fn(), "http": 200}
        except FetchError as e:
            return {"error": e}
        except Exception as e:  # noqa: BLE001 — estrutura inesperada da resposta
            return {"error": FetchError("parse", redact(f"{type(e).__name__}: {e}"))}

    def handle(name, fn, reuse_key):
        c, auth = ct.contract(name), ct.authorization(cfg, name)
        due = _due(name, prev_sources, now, force)
        outcome = attempt(name, fn) if auth["mode"] != "suspended" and due else None
        rec, use_prev, valid = q.classify(c, auth["mode"], now, prev_sources.get(name), outcome, due=due)
        rec["auth_label"] = auth["label"]
        if outcome and "error" in outcome:
            rec["error"] = redact(str(outcome["error"]))
        recs[name] = rec
        items[name] = valid if not use_prev else prev_items(name, reuse_key)
        rec["count"] = len(items[name])
        return rec

    # vulnerabilidades
    handle("CISA KEV", C.kev, "vulns")
    if recs["CISA KEV"].get("kind") == "ok":
        extra["kev_catalog"] = C.RESULT.get("kev_catalog")
    nvd_stats = {}

    def nvd_recent():          # publicadas e atualizadas recentemente (recortes declarados)
        recs_, st = nvdx.nvd_recent(C.nvd_get, now, C.time.sleep, has_key=bool(C.NVD_KEY))
        nvd_stats.update(st)
        return C.tag(recs_, "NIST NVD")

    handle("NIST NVD", nvd_recent, "vulns")
    if nvd_stats:
        extra["nvd_recent"] = nvd_stats
    # avisos e notícias (só as autorizadas são consultadas; suspensas viram SUSPENDED sem rede)
    for feed in cfg.get("rss", []):
        handle(feed["name"], C.rss(feed), "news")
    # E4: coletores novos integrados — rodam SÓ quando a fonte está registrada na política. A configuração de
    # produção não as registra (produção inalterada até a ativação autorizada); a prévia registra.
    registered = cfg.get("publication", {}).get("sources", {})
    if "CERT-EU" in registered:
        def cert_eu():
            txt = C.http(ns.CERT_EU_RSS, raw=True)
            txt = txt.decode("utf-8", "replace") if isinstance(txt, bytes) else txt
            out = []
            for e in ns.parse_rss(txt):
                it = ns.normalize_cert_eu(e)
                if it and it.get("url") and it.get("title"):
                    out.append({"title": it["title"], "date": it.get("published"), "feed": "CERT-EU", "summary": "",
                                "link": it["url"], "kind": "news", "cves": it.get("cves") or []})
            return C.tag(out, "CERT-EU")
        handle("CERT-EU", cert_eu, "news")
    if "GitHub Advisory Database" in registered:
        handle("GitHub Advisory Database",
               lambda: C.tag(ns.fetch_ghsa(lambda u: C.http(u), limite=50)["items"], "GitHub Advisory Database"), "ghsa")
    if "MITRE ATT&CK" in registered:            # catálogo versionado: consulta diária, último válido reaproveitado
        def attack():
            return [atk.extrair(C.http(atk.ATTACK_URL, timeout=120))]
        handle("MITRE ATT&CK", attack, "_attack")
        extra["attack"] = (items.get("MITRE ATT&CK") or [None])[0] if recs["MITRE ATT&CK"].get("kind") == "ok" else None
    rfn = lambda n, attr: getattr(RC, attr) if RC is not None and hasattr(RC, attr) else _NotIntegrated(n)  # noqa: E731
    for name, attr, key in (_R.HANDLERS if _R else ()):
        if name in names:
            handle(name, rfn(name, attr), key)
    for n in names:   # fonte da política sem coletor conhecido: registrada, nunca "saudável" por omissão
        if n not in recs:
            recs[n], _, _ = q.classify(ct.contract(n), ct.authorization(cfg, n)["mode"], now, prev_sources.get(n), None)
            items[n] = []
    rw = _R.FONTE_RANSOMWARE if _R else None
    extra["ransomware_agg"] = C.RESULT.get("ransomware_agg") if rw and recs.get(rw, {}).get("kind") == "ok" \
        else (prev_public or {}).get("ransomware_agg")
    return recs, items, extra


def enrich_cve_program(cfg, now, fetcher, vulns, recs, cve_state):
    """Entrega 3: CVE Record (container CNA/ADP) como fonte primária de fabricante, produto, versões e CVSS.
    Desligado enquanto o CVE Program estiver suspenso na política (padrão). Uma falha nunca derruba a geração;
    sem registro, o que veio do KEV/NVD fica como estava. `cve_state` = {"prev": cache, "new": None}."""
    if cve_state is None or not vulns or ct.authorization(cfg, "CVE Program")["mode"] == "suspended":
        return
    fetcher.current_source = "CVE Program"
    http = fetcher.compat(retries=ct.contract("CVE Program").retries)
    # prioridade: sem fabricante primeiro, depois as demais (todas entram; o limite só vale para leituras novas)
    cves = ordem_enriquecimento(vulns)
    c, mode = ct.contract("CVE Program"), ct.authorization(cfg, "CVE Program")["mode"]
    try:
        regs, cache, st = cve_enrich.fetch_records(lambda u: http(u), cves, prev=cve_state.get("prev"), now=now,
                                                   remediacao=(cfg.get("publication") or {}).get("remediacao") is True)
        outcome = {"items": list(regs.values())} if regs else {"error": FetchError("empty", "nenhum CVE Record lido")}
    except Exception as e:  # noqa: BLE001
        regs, cache, st = {}, cve_state.get("prev") or {}, None
        outcome = {"error": FetchError("parse", redact(f"{type(e).__name__}: {e}"))}
    cve_state["new"] = cache
    for v in vulns:
        cve_enrich.mesclar(v, regs.get(v["cve"]))
        if (regs.get(v["cve"]) or {}).get("_rem"):
            v["rem"] = regs[v["cve"]]["_rem"]
        if regs.get(v["cve"]) and "CVE Program" not in v["prov"]:
            v["prov"].append("CVE Program")
    rec, _, _ = q.classify(c, mode, now, None, outcome)
    rec["auth_label"] = ct.authorization(cfg, "CVE Program")["label"]
    if st:
        rec["enrichment"] = st
    if "error" in outcome:
        rec["error"] = redact(str(outcome["error"]))
    recs["CVE Program"] = rec


def _curados(docs):
    try:
        return json.load(open(os.path.join(docs, "curated.json"), encoding="utf-8")).get("actors") or []
    except (OSError, ValueError):
        return []


def enrich_ghsa(vulns, ghsa_items, rec=None):
    """E4/RC-01: GHSA como ENRIQUECIMENTO das CVEs já monitoradas (decisão da revisão). Pacotes afetados e versões
    corrigidas somados aos produtos da CVE (fusão conservadora, nada sobrescrito). Avisos sem CVE monitorada NÃO
    são incorporados — o escopo é medido e publicado (`escopo`), nunca apresentado como cobertura completa."""
    por_cve, sem_cve = {}, 0
    for it in ghsa_items:
        if not it.get("cves"):
            sem_cve += 1
        for c in it.get("cves") or []:
            por_cve.setdefault(c, []).append(it)
    monitoradas = {v["cve"] for v in vulns}
    st = {"recebidos": (rec or {}).get("received", len(ghsa_items)), "validos": len(ghsa_items), "cves_correlacionadas": 0,
          "produtos_enriquecidos": 0, "versoes_corrigidas": 0,
          "sem_correspondencia": sum(1 for it in ghsa_items if it.get("cves") and not set(it["cves"]) & monitoradas),
          "exclusivos_nao_incorporados": sem_cve}
    for v in vulns:
        its = por_cve.get(v["cve"], [])
        if its:
            st["cves_correlacionadas"] += 1
        for it in its:
            for a in it.get("affected") or []:
                lst = v.get("affected") or []
                alvo = next((x for x in lst if "GitHub Advisory Database" not in (x.get("sources") or [])
                             and cve_enrich._mesmo(x, a)), None)
                if alvo is None:
                    lst.append(dict(a, sources=[a.get("source", "GitHub Advisory Database")]))
                    st["produtos_enriquecidos"] += 1
                    st["versoes_corrigidas"] += 1 if a.get("fixed") else 0
                else:
                    if "GitHub Advisory Database" not in alvo.setdefault("sources", [alvo.get("source")]):
                        alvo["sources"].append("GitHub Advisory Database")
                        st["produtos_enriquecidos"] += 1
                    if not alvo.get("fixed") and a.get("fixed"):
                        alvo["fixed"] = a["fixed"]
                        st["versoes_corrigidas"] += 1
                v["affected"] = lst
                v["affected_total"] = max(v.get("affected_total") or 0, len(lst))
            if "GitHub Advisory Database" not in v["prov"]:
                v["prov"].append("GitHub Advisory Database")
            v.setdefault("advisories", [])
            if it.get("url") and it["url"] not in v["advisories"]:
                v["advisories"].append(it["url"])
    if rec is not None:
        rec["escopo"] = dict(st, nota="enriquecimento das CVEs já monitoradas; avisos exclusivos do GHSA não são "
                                     "incorporados nesta versão (evolução futura)")
    return st


def nvdx_fields():
    return ("pub", "mod", "nvd_status", "cvss", "cvss_ver", "cvss_by", "cvss_all", "affected", "cpe", "refs", "cwe")


def enrich(cfg, now, fetcher, recs, items, prev_public, prev_sources, force=False, cve_state=None):
    C = _collector()
    vulns, dups = dd.merge_vulns(items.get("CISA KEV"), items.get("NIST NVD"))
    kev_cves = [v["cve"] for v in vulns if v.get("_src") == "CISA KEV"]
    # NVD como enriquecimento dos registros do KEV (respeita a política por campo em build_public)
    if ct.authorization(cfg, "NIST NVD")["mode"] != "suspended" and kev_cves:
        fetcher.current_source = "NIST NVD"
        C.http = fetcher.compat(retries=ct.contract("NIST NVD").retries)
        known = {v["cve"]: v for v in (prev_public or {}).get("vulns") or []}
        known.update({v["cve"]: v for v in vulns if v.get("cvss_all") is not None})   # já veio da consulta recente
        try:
            enr, enr_stats = nvdx.nvd_detail_many(C.nvd_get, kev_cves, C.time.sleep, has_key=bool(C.NVD_KEY),
                                                  prev=known, now=now)
            recs.setdefault("NIST NVD", {})["enrichment"] = enr_stats
        except Exception:  # noqa: BLE001 — enriquecimento parcial nunca derruba a geração
            enr = {}
        for v in vulns:
            e = enr.get(v["cve"])
            if e and v.get("_src") == "CISA KEV":
                v.update({k: e.get(k) for k in nvdx_fields() + ("nvd_at", "nvd_stale") if k in e})
                if "NIST NVD" not in v["prov"]:
                    v["prov"].append("NIST NVD")
    for v in vulns:
        if v.get("_src") == "CISA KEV":
            v["_vendor_from"] = "kev" if v.get("vendor") else None
            v.setdefault("exp", "Sim (CISA KEV)")
            v.setdefault("patch", v.get("action") or "Ver fabricante")
        else:
            v.update({"vendor": v.get("vendor") or "", "product": v.get("product") or "", "kev": v.get("kev"),
                      "exp": "Não confirmada", "patch": "Ver fabricante", "name": v.get("name") or (v.get("desc") or "")[:120]})
    enrich_cve_program(cfg, now, fetcher, vulns, recs, cve_state)
    enrich_ghsa(vulns, items.get("GitHub Advisory Database") or [], recs.get("GitHub Advisory Database"))
    # EPSS
    c, auth = ct.contract("FIRST EPSS"), ct.authorization(cfg, "FIRST EPSS")
    cves = [v["cve"] for v in vulns]
    prev_ep = {v["cve"]: v for v in (prev_public or {}).get("vulns") or [] if v.get("epss") is not None}
    new_cves = [x for x in cves if x not in prev_ep]
    due = _due("FIRST EPSS", prev_sources, now, force) or bool(new_cves)
    outcome = None
    if auth["mode"] != "suspended" and due:
        if not cves:
            outcome = {"error": FetchError("not_run", "sem CVEs para consultar (KEV/NVD sem dados)")}
        else:
            fetcher.current_source = "FIRST EPSS"
            C.http = fetcher.compat(retries=c.retries)
            try:
                ep = C.epss(cves)
                outcome = {"items": [dict(v, cve=k) for k, v in ep.items()]}
            except FetchError as e:
                outcome = {"error": e}
            except Exception as e:  # noqa: BLE001
                outcome = {"error": FetchError("parse", redact(f"{type(e).__name__}: {e}"))}
    rec, use_prev, valid = q.classify(c, auth["mode"], now, prev_sources.get("FIRST EPSS"), outcome, due=due)
    rec["auth_label"] = auth["label"]
    if outcome and "error" in outcome:
        rec["error"] = redact(str(outcome["error"]))
    recs["FIRST EPSS"] = rec
    ep_map = {e["cve"]: e for e in valid} if valid else {k: {"epss": v["epss"], "pct": v.get("pct"), "date": v.get("epss_date")}
                                                       for k, v in prev_ep.items()} if (use_prev or rec.get("reused")) else {}
    for v in vulns:
        e = ep_map.get(v["cve"])
        if e:
            v["epss"], v["pct"], v["epss_date"] = e["epss"], e.get("pct"), e.get("date")
            if "FIRST EPSS" not in v["prov"]:
                v["prov"].append("FIRST EPSS")
        v["watch"] = C.watch_hits(" ".join(str(v.get(k) or "") for k in ("vendor", "product", "name", "desc")))
        v["fprov"] = {**nvdx.provenance(v, v.get("_src")), **cve_enrich.fprov(v)}
        v["lente"] = lente.classificar_vuln(v)          # E3: classificação Brasil/Telecom (critério publicado)
    news_all = []
    for f in cfg.get("rss", []):
        news_all += items.get(f["name"]) or []
    for n in (_R.NOTICIAS_EXTRA if _R else ()):
        news_all += items.get(n) or []
    news_all += items.get("CERT-EU") or []
    news, ndups = dd.dedup(news_all, dd.news_key)
    for n in news:
        full = pp.source_mode(cfg, n.get("_src", "")) == "full"
        txt = (n.get("title") or "") + (" " + (n.get("summary") or "") if full else "")
        n["br"] = bool(C.kw_hit(txt, cfg["brazil_keywords"]))
        n["telecom"] = bool(C.kw_hit(txt, cfg["telecom_keywords"]))
        n["watch"] = C.watch_hits(txt)
        n["cats"] = [k for k, words in cfg["categories"].items() if C.kw_hit(txt, words)]
        n["lente"] = lente.classificar_aviso(n)
    news.sort(key=lambda x: x.get("date") or "", reverse=True)
    iocs, idups = dd.dedup(sum((items.get(n) or [] for n in (_R.FONTES_IOC if _R else ())), []), dd.ioc_key)
    recs["FIRST EPSS"]["count"] = len(ep_map)
    return vulns, news[:400], iocs, {"vulns": dups, "news": ndups, "iocs": idups}


def source_urls(cfg):
    C = _collector()
    u = {"CISA KEV": C.KEV_URL, "NIST NVD": C.NVD_URL, "FIRST EPSS": C.EPSS_URL, **(_R.urls(cfg) if _R else {})}
    u.update({f["name"]: f["url"] for f in cfg.get("rss", [])})
    return u


def public_sources(recs, cfg):
    keep, urls = pp.SOURCE_FIELDS, source_urls(cfg)
    out = {}
    for n, r in recs.items():
        r.setdefault("count", 0)
        r["fetched_at"] = r.get("last_success")   # compatibilidade com a interface (idade da coleta válida)
        r.setdefault("url", urls.get(n))
        o = ((cfg.get("publication") or {}).get("data_origin") or {}).get("fontes", {}).get(n)
        if o and r.get("kind") == "ok":           # coletado NESTA geração a partir de resposta gravada
            r["origin"] = o
        out[n] = {k: v for k, v in r.items() if k in keep}
    return out


KNOWN_ORIGINS = {"agendador-externo"}


def run_origin():
    """Origem do disparo (agendador externo). Só valores conhecidos vão ao público; o resto vira None."""
    o = (os.environ.get("RUN_ORIGIN") or "").strip()
    return o if o in KNOWN_ORIGINS else None


def generate(cfg, docs, state_dir, out_dir, history_dir, now=None, fetcher=None, trigger="local", run_id=None,
             force=False, markers=(), offline_public=None, attempt=None):
    now = now or datetime.now(timezone.utc)
    store = StateStore(state_dir, now, public_check=pp.assert_public_safe)
    gen = new_generation_id(now, run_id, attempt)
    started = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    store.acquire(gen)
    log = {"generation_id": gen, "trigger": trigger, "run_id": run_id, "run_attempt": attempt, "started_at": started,
           "result": None}
    try:
        prev, why = store.load_current()
        log["previous_state"] = "válido" if prev else why
        prev_public = (prev or {}).get("public") or {}
        prev_sources = (prev or {}).get("sources") or {}
        fetcher = fetcher or Fetcher(cache=dict((prev or {}).get("fetch_cache") or {}))
        cve_state = {}
        catalogo = None
        if offline_public is not None:
            public = offline_public
            recs = {n: dict(s) for n, s in (public.get("sources") or {}).items()}
            for n, s in recs.items():
                s.setdefault("auth", ct.authorization(cfg, n)["mode"])
        else:
            recs, items, extra = collect(cfg, now, fetcher, prev_public, prev_sources, force)
            cve_state = {"prev": (prev or {}).get("cve_cache") or {}, "new": None}
            vulns, news, iocs, dups = enrich(cfg, now, fetcher, recs, items, prev_public, prev_sources, force, cve_state)
            log["duplicates_removed"] = dups
            usable = [n for n in VULN_SOURCES if recs.get(n, {}).get("status") in ("LIVE", "EMPTY", "DEGRADED", "STALE")]
            if not usable:
                raise PipelineAbort(EXIT_NO_DATA, "nenhuma fonte de vulnerabilidade com dado utilizável; nada publicado")
            raw = {"generated_at": started, "kev_catalog": extra.get("kev_catalog"), "sources": public_sources(recs, cfg),
                   "vulns": vulns, "iocs": iocs, "news": news, "ransomware_agg": extra.get("ransomware_agg"),
                   "run": {"event": trigger, "schedule": os.environ.get("RUN_SCHEDULE") or None, "run_id": run_id,
                           "origin": run_origin(), "started_at": started, "generation_id": gen},
                   "config": {"watchlist": list(cfg["watchlist"].keys()), "kev_days": cfg["kev_days"],
                              "nvd_critical_days": cfg["nvd_critical_days"], "news_days": cfg["news_days"],
                              # recortes declarados das últimas CVEs (não é cobertura global)
                              "recent": {"pub_days": nvdx.WINDOW_PUB_DAYS, "mod_days": nvdx.WINDOW_MOD_DAYS,
                                         "kev_days": nvdx.WINDOW_KEV_DAYS, "min_cvss": nvdx.RECENT_MIN_SCORE,
                                         "mod_min_cvss": nvdx.MOD_MIN_SCORE,
                                         "truncated": bool((extra.get("nvd_recent") or {}).get("truncated")),
                                         "cvss_rule": nvdx.CVSS_RULE}}}
            if (cfg.get("publication") or {}).get("data_origin"):
                raw["data_origin"] = cfg["publication"]["data_origin"]
            catalogo = extra.get("attack") or (prev or {}).get("attack_catalog")
            public = pp.build_public(raw, cfg)          # política + sanitização + barreira final
            if catalogo and ct.authorization(cfg, "MITRE ATT&CK")["mode"] != "suspended":
                catalogo = dict(catalogo, vinculos_curadoria=atk.vincular(_curados(docs), catalogo))
                public["catalogs"] = {"attack": "attack.json"}
                pp.assert_public_safe(public)
            else:
                catalogo = None
        finished = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if offline_public is None else started
        run = {"trigger": trigger, "run_id": run_id, "origin": run_origin(), "started_at": started, "finished_at": finished}
        published = store.published()
        manifest = pk.build(docs, out_dir, public,
                            lambda sha: pk.build_status(public, recs, gen, run, published, sha),
                            extra_files={"attack.json": catalogo} if catalogo else None)
        probs = pk.verify_package(out_dir, cfg, markers)
        if probs:
            raise PipelineAbort(EXIT_INVALID, "pacote reprovado: " + "; ".join(probs[:5]))
        store.save({"generation_id": gen, "generated_at": public.get("generated_at"), "sources": recs,
                    "fetch_cache": fetcher.cache, "public": public, "pipeline_version": PIPELINE_VERSION,
                    "cve_cache": (cve_state.get("new") if offline_public is None and cve_state.get("new") is not None
                                  else (prev or {}).get("cve_cache") or {}),
                    "attack_catalog": catalogo or (prev or {}).get("attack_catalog")})
        if history_dir:
            History(history_dir).record(public, now.date(), gen)
        log.update(result="ok", finished_at=finished, files=len(manifest["files"]),
                   states={n: r.get("status") for n, r in recs.items()},
                   attempts=[{k: a.get(k) for k in ("source", "attempt", "status", "kind")} for a in fetcher.attempts])
        return manifest
    except PipelineAbort as e:
        log.update(result="aborted", code=e.code, reason=str(e)[:300])
        raise
    finally:
        log.setdefault("finished_at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        store.log_run(log)
        store.release()


def rollback(cfg, docs, state_dir, out_dir, generation_id, now=None, markers=()):
    """Reconstrói o pacote a partir de um snapshot VÁLIDO (validado por schema, SHA-256 e política vigente).
    Nunca usa a versão antiga retirada de produção: ela não existe no armazenamento (que só guarda pacotes sanitizados)."""
    now = now or datetime.now(timezone.utc)
    store = StateStore(state_dir, now, public_check=pp.assert_public_safe)
    def refuse(msg):
        store.audit("rollback_refused", generation_id=generation_id, reason=msg[:200])
        return PipelineAbort(EXIT_ROLLBACK, f"rollback recusado: {msg}")
    try:
        snap = store.load_snapshot(generation_id)
    except (OSError, ValueError) as e:
        raise refuse(str(e)) from None
    if (snap["public"].get("public_policy") or {}).get("version") != pp.POLICY_VERSION:
        raise refuse("snapshot de outra versão da política pública")
    run = {"trigger": "rollback", "run_id": None, "started_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "finished_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "restored_generation": generation_id}
    cat = None
    if (snap["public"].get("catalogs") or {}).get("attack"):       # E4: recuperação inclui os catálogos
        cat = snap.get("attack_catalog")
        if not cat:
            raise refuse("snapshot declara attack.json mas não guarda o catálogo")
    manifest = pk.build(docs, out_dir, snap["public"],
                        lambda sha: pk.build_status(snap["public"], snap["sources"], generation_id, run,
                                                    store.published(), sha),
                        extra_files={"attack.json": cat} if cat else None)
    probs = pk.verify_package(out_dir, cfg, markers)
    if probs:
        raise refuse("; ".join(probs[:5]))
    store.audit("rollback_built", generation_id=generation_id)
    return manifest


def evidencia_publicacao_incompleta(store, served_generation=None):
    """RC2 (item 4.3): `motivo=publicacao_incompleta` só fura a deduplicação com evidência VERIFICÁVEL:
    (a) existe geração construída e não verificada (o build passou, a publicação não foi confirmada); ou
    (b) o site serve uma geração diferente da última publicação verificada.
    Devolve (bool, motivo). O texto recebido no disparo, sozinho, nunca basta."""
    pub = store.published() or {}
    cur, _ = store.load_current()
    if cur and pub.get("generation_id") and cur.get("generation_id") != pub["generation_id"]:
        return True, f"geração {cur['generation_id']} construída e não verificada"
    if served_generation and pub.get("generation_id") and served_generation != pub["generation_id"]:
        return True, f"site serve {served_generation}, publicação verificada é {pub['generation_id']}"
    if not pub:
        return True, "sem publicação verificada registrada"
    return False, "nenhuma evidência de publicação incompleta"


def politica_dedup(evento, origem, motivo, store, served_generation=None, minutos=20):
    """Quem passa pela deduplicação de 20 min (decisão centralizada; o YAML só repassa os parâmetros).
    - agendamento nativo e agendador externo: deduplicados;
    - `publicacao_incompleta`: só fura com evidência verificável;
    - disparo manual (sem origem): nunca bloqueado.
    Devolve (minutos_de_dedup ou 0, explicação)."""
    if evento == "schedule":
        return minutos, "agendamento nativo"
    if origem == "agendador-externo":
        if motivo == "publicacao_incompleta":
            ok, why = evidencia_publicacao_incompleta(store, served_generation)
            return (0, f"publicação incompleta comprovada: {why}") if ok else (minutos, f"motivo sem evidência: {why}")
        return minutos, "agendador externo"
    return 0, "disparo manual"


def ordem_enriquecimento(vulns):
    """Ordem de leitura dos CVE Records (cota por coleta): KEV primeiro (a prioridade operacional depende do SSVC),
    depois as sem fabricante, depois as demais; estável dentro de cada grupo."""
    por = {}
    for v in vulns:
        por.setdefault(v["cve"], v)
    return sorted(por, key=lambda c: (not (por[c].get("_src") == "CISA KEV" or por[c].get("kev")), bool(por[c].get("vendor"))))


def coleta_valida_nova(store):
    """RC2 (ajuste 4.1/4.2): a geração atual trouxe COLETA NOVA e válida de vulnerabilidades nesta execução?
    Uma geração montada só com dados reaproveitados (todas as fontes STALE), um rollback ou uma recuperação
    NÃO contam: o monitor externo só recebe confirmação quando isto for verdadeiro."""
    cur, _ = store.load_current()
    srcs = (cur or {}).get("sources") or {}
    return any((srcs.get(n) or {}).get("kind") == "ok" and (srcs.get(n) or {}).get("status") in ("LIVE", "EMPTY")
               for n in VULN_SOURCES)


def essenciais_atrasadas(store, now=None):
    """frescor: fontes essenciais (KEV/NVD) fora do limite individual após esta execução. Não bloqueia a publicação
    parcial; impede que o ping de sucesso ao monitor externo mascare a indisponibilidade (vira /fail)."""
    from datetime import datetime, timezone
    from pipeline.package import avaliar_essenciais, vuln_freshness
    cur, _ = store.load_current()
    return avaliar_essenciais(vuln_freshness((cur or {}).get("sources") or {}), now or datetime.now(timezone.utc))


def should_skip(store, minutes):
    """Disparo redundante (E3B, correção da revisão): decide pela ÚLTIMA PUBLICAÇÃO VERIFICADA — geração e
    idade dos dados publicados —, nunca pela última geração construída. Uma geração recente cujo deploy ou
    cuja verificação falhou não impede o disparo redundante: o site continua desatualizado."""
    gen, age = published_freshness(store)
    if gen is None:
        return False, {"reason": f"gera: {age}"}
    cur, _ = store.load_current()
    pending = bool(cur and cur.get("generation_id") != gen)
    info = {"published_generation": gen, "published_age_min": round(age, 1),
            "built_not_published": cur.get("generation_id") if pending else None}
    if age < minutes:
        return True, {**info, "reason": f"publicação verificada com menos de {minutes} min"}
    return False, {**info, "reason": f"publicação verificada com {round(age)} min (limite {minutes})"}


def start_recovery(store):
    """Republicação automática da última publicação verificada, com trava contra ciclos: no máximo
    MAX_RECOVERIES recuperações por RECOVERY_WINDOW_H horas. Tudo auditado."""
    target = published_target(store)
    if not target:
        pub = (store.published() or {}).get("generation_id")
        if pub:      # há registro de publicação, mas o snapshot dela foi recusado (adulterado, ausente, inválido)
            store.audit("recovery_refused", reason="snapshot da publicação verificada recusado", generation_id=pub)
            print("rollback recusado: snapshot da última publicação verificada recusado", file=sys.stderr)
            return EXIT_ROLLBACK
        store.audit("recovery_refused", reason="sem publicação verificada")
        print("rollback recusado: sem publicação verificada com snapshot válido", file=sys.stderr)
        return EXIT_NO_PUBLICATION
    n = recent_recoveries(store)
    if n >= MAX_RECOVERIES:
        store.audit("recovery_loop_blocked", target=target, recent=n, window_h=RECOVERY_WINDOW_H)
        print(("[simulação] " if os.environ.get("INTELSECOPS_SIMULACAO") == "1" else "")
              + f"ALERTA CRÍTICO: {n} recuperações nas últimas {RECOVERY_WINDOW_H} h; nova recuperação bloqueada "
              "para evitar ciclo. Intervenção humana necessária.", file=sys.stderr)
        return EXIT_RECOVERY_LOOP
    store.audit("recovery_started", target=target)
    return target


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--history")
    ap.add_argument("--docs", default=os.path.join(ROOT, "docs"))
    ap.add_argument("--trigger", default=os.environ.get("RUN_EVENT") or "local")
    ap.add_argument("--run-id", default=os.environ.get("RUN_ID") or None)
    ap.add_argument("--run-attempt", default=os.environ.get("RUN_ATTEMPT") or None)
    ap.add_argument("--force-all", action="store_true")
    ap.add_argument("--offline-from")
    ap.add_argument("--rollback")
    ap.add_argument("--rollback-published", action="store_true",
                    help="republicar a última publicação verificada (após falha de deploy ou de verificação)")
    ap.add_argument("--bootstrap-url", default=os.environ.get("PUBLIC_URL") or None,
                    help="com o estado vazio (cache perdido), recuperar o último pacote publicado verificável")
    ap.add_argument("--marker", action="append", default=[])
    ap.add_argument("--skip-if-fresh-min", type=int, default=0,
                    help="disparo redundante: não gera nova geração se a última válida tiver menos de N minutos")
    ap.add_argument("--dedup-auto", action="store_true",
                    help="RC2: decide a deduplicação por evento/origem/motivo (RUN_EVENT, RUN_ORIGIN, RUN_MOTIVO)")
    ap.add_argument("--served-generation", default=os.environ.get("SERVED_GENERATION") or None)
    ap.add_argument("--check-fresh-only", action="store_true",
                    help="RC2: verificação antecipada (gate): só informa se a execução seria dispensada; não coleta")
    a = ap.parse_args(argv)
    cfg = load_cfg()
    if a.bootstrap_url:
        try:
            if bootstrap_from_site(StateStore(a.state, public_check=pp.assert_public_safe), a.bootstrap_url):
                print("estado recuperado do site publicado", file=sys.stderr)
        except RecoveryError as e:
            print(f"recuperação pelo site não realizada: {e}", file=sys.stderr)   # segue: coleta completa
    if a.rollback_published:
        rc = start_recovery(StateStore(a.state, public_check=pp.assert_public_safe))
        if isinstance(rc, int):
            return rc
        a.rollback = rc
    if a.dedup_auto and not a.rollback:
        mins, why = politica_dedup(os.environ.get("RUN_EVENT", ""), os.environ.get("RUN_ORIGIN", ""),
                                   os.environ.get("RUN_MOTIVO", ""), StateStore(a.state, public_check=pp.assert_public_safe),
                                   a.served_generation)
        print(json.dumps({"dedup_min": mins, "politica": why}, ensure_ascii=False), file=sys.stderr)
        a.skip_if_fresh_min = mins
    if a.check_fresh_only:
        if not a.skip_if_fresh_min or not os.path.exists(os.path.join(a.state, "published.json")):
            print(json.dumps({"skipped": False, "reason": "sem deduplicação aplicável ou sem estado: segue para o build"}, ensure_ascii=False))
            return EXIT_OK                     # ausência de cache nunca bloqueia uma coleta legítima
        skip, info = should_skip(StateStore(a.state, public_check=pp.assert_public_safe), a.skip_if_fresh_min)
        print(json.dumps({"skipped": skip, **info}, ensure_ascii=False))
        return EXIT_SKIPPED if skip else EXIT_OK
    if a.skip_if_fresh_min and not a.rollback:
        skip, info = should_skip(StateStore(a.state, public_check=pp.assert_public_safe), a.skip_if_fresh_min)
        print(json.dumps({"skipped": skip, **info}, ensure_ascii=False), file=sys.stdout if skip else sys.stderr)
        if skip:
            return EXIT_SKIPPED
    try:
        if a.rollback:
            m = rollback(cfg, a.docs, a.state, a.out, a.rollback, markers=a.marker)
        else:
            off = json.load(open(a.offline_from, encoding="utf-8")) if a.offline_from else None
            m = generate(cfg, a.docs, a.state, a.out, a.history, trigger=a.trigger, run_id=a.run_id,
                         force=a.force_all, markers=a.marker, offline_public=off, attempt=a.run_attempt)
    except LockBusy as e:
        print(f"trava ocupada: {e}", file=sys.stderr)
        return EXIT_LOCK
    except PipelineAbort as e:
        print(str(e), file=sys.stderr)
        return e.code
    _st = StateStore(a.state, public_check=pp.assert_public_safe)
    fresh = coleta_valida_nova(_st) if not a.rollback else False
    atrasadas = essenciais_atrasadas(_st) if not a.rollback else []
    print(json.dumps({"generation_id": m["generation_id"], "arquivos": len(m["files"]), "coleta_valida_nova": fresh,
                      "essenciais_atrasadas": atrasadas,
                      "monitor": "falha_fonte_essencial" if atrasadas else ("sucesso" if fresh else "nenhum")},
                     ensure_ascii=False))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
