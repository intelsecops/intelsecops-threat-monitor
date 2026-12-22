"""COV-001 — semântica única de cobertura (backend = interface = briefing = watchdog/monitoramento externo).

Por fonte HABILITADA (status != SUSPENDED), a mesma regra de docs/app.js (covCls/effSt):
  LIVE  — LIVE ou EMPTY recentes (EMPTY = resposta válida sem itens; nunca é falha)
  DEG   — DEGRADED recente (resposta válida, qualidade parcial)
  STALE — STALE, ou LIVE/EMPTY/DEGRADED com última coleta válida mais velha que o limite da fonte
  WAIT  — ainda sem nenhuma coleta (primeira coleta pendente, sem erro)
  OFF   — indisponível (falha)
Estado geral (mesmos códigos da interface):
  none    — nenhuma fonte habilitada (todas suspensas por política)
  full    — todas as habilitadas em LIVE
  partial — ao menos uma utilizável (LIVE ou DEG), mas não todas LIVE
  stale   — nenhuma utilizável e ao menos uma STALE
  down    — nenhuma utilizável e nenhuma STALE (só OFF/WAIT)
"""
from datetime import datetime, timezone

STALE_MIN = 45                     # = STALE_MIN da interface
SCHEMA = 2
ESTADO_PT = {"full": "completa", "partial": "parcial", "stale": "desatualizada",
             "down": "indisponível", "none": "suspensas"}


def _ts(v):
    try:
        return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def stale_limit(s):
    iv = s.get("interval_min")
    return max(STALE_MIN, iv * 2 + 15) if isinstance(iv, (int, float)) and iv else STALE_MIN


def source_class(s, now):
    st = s.get("status")
    ok_at = _ts(s.get("fetched_at") or s.get("last_success"))
    if st in ("LIVE", "EMPTY", "DEGRADED") and ok_at and (now - ok_at).total_seconds() / 60 > stale_limit(s):
        return "STALE"
    if st in ("LIVE", "EMPTY"):
        return "LIVE"
    if st == "DEGRADED":
        return "DEG"
    if st == "STALE":
        return "STALE"
    waiting = (not s.get("error") and not s.get("fetched_at") and not s.get("last_success")
               and ("aguardando" in (s.get("reason") or "").lower() or s.get("kind") == "not_run" or not s.get("last_attempt")))
    return "WAIT" if waiting else "OFF"


def summarize(sources, now=None):
    now = now or datetime.now(timezone.utc)
    act = {n: s for n, s in sources.items() if s.get("status") != "SUSPENDED"}
    cnt = {"LIVE": 0, "DEG": 0, "STALE": 0, "WAIT": 0, "OFF": 0}
    for s in act.values():
        cnt[source_class(s, now)] += 1
    n, k = len(act), cnt["LIVE"]
    usable = k + cnt["DEG"]
    code = ("none" if not n else "full" if k == n else "down" if usable == 0 and cnt["STALE"] == 0
            else "stale" if usable == 0 else "partial")
    suspended = len(sources) - n
    return {"code": code, "state": ESTADO_PT[code], "counts": cnt, "enabled": n, "in_date": k,
            "registered": len(sources), "suspended": suspended}
