"""DATA-004 / DATA-005 — qualidade, estado e cobertura temporal por fonte.

Estados:
- LIVE: coleta válida nesta execução (ou reaproveitada dentro do intervalo da fonte).
- EMPTY: resposta válida, sem registros elegíveis. NÃO significa ausência de ameaças.
- DEGRADED: resposta válida, mas com qualidade parcial (descartes acima do limite, itens fora da
  janela, item mais recente velho demais).
- STALE: a coleta falhou; usa-se o último estado válido, ainda dentro da expiração.
- UNAVAILABLE: sem estado utilizável (falha sem estado anterior, ou estado anterior expirado).
- SUSPENDED: restrição por política. É autorização, não saúde: não conta como falha.

HTTP 200 sozinho não basta: estrutura e campos obrigatórios são verificados item a item.
"""
from datetime import datetime, timedelta, timezone

DATE_FIELDS = ("kev", "pub", "date", "first", "week")


def parse_ts(s):
    if not s:
        return None
    s = str(s)
    try:
        if len(s) == 10:
            return datetime.fromisoformat(s + "T00:00:00+00:00")
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def item_date(it):
    for f in DATE_FIELDS:
        d = parse_ts(it.get(f)) if isinstance(it, dict) else None
        if d:
            return d
    return None


def dedup_key(it):
    if not isinstance(it, dict):
        return repr(it)
    for k in ("cve", "link", "v"):
        if it.get(k):
            return (k, str(it[k]).strip().lower())
    return ("raw", repr(sorted(it.items())))


def assess_items(items, contract, now):
    """Conta recebidos, válidos, descartados, duplicados, dentro da janela e o mais recente."""
    received = len(items)
    valid, discarded, dups, seen = [], 0, 0, set()
    for it in items:
        if not isinstance(it, dict) or any(it.get(f) in (None, "") for f in contract.required):
            discarded += 1
            continue
        k = dedup_key(it)
        if k in seen:
            dups += 1
            continue
        seen.add(k)
        valid.append(it)
    dates = [d for d in (item_date(i) for i in valid) if d]
    newest = max(dates) if dates else None
    oldest = min(dates) if dates else None
    in_window = None
    if contract.window_days:
        cut = now - timedelta(days=contract.window_days)
        in_window = sum(1 for d in dates if d >= cut)
    return {"received": received, "valid": len(valid), "discarded": discarded, "duplicates": dups,
            "in_window": in_window, "newest": iso(newest), "oldest": iso(oldest)}, valid


def classify(contract, auth_mode, now, prev=None, outcome=None, due=True):
    """prev: estado anterior da fonte (do armazenamento). outcome: {"items": [...]} ou {"error": FetchError}.
    Devolve (registro_da_fonte, usar_itens_anteriores: bool, itens_validos)."""
    prev = prev or {}
    base = {"category": contract.category, "integration": contract.integration,
            "interval_min": contract.interval_min, "auth": auth_mode,
            "last_attempt": prev.get("last_attempt"), "last_success": prev.get("last_success"),
            "fails": int(prev.get("fails") or 0)}
    last_ok = parse_ts(prev.get("last_success"))
    age_min = (now - last_ok).total_seconds() / 60 if last_ok else None

    if auth_mode == "suspended":
        return dict(base, status="SUSPENDED", fails=0, reason="Suspensa por política de licenciamento.",
                    kind="suspended"), False, []

    if not due and prev.get("status") in ("LIVE", "EMPTY", "DEGRADED") and age_min is not None \
            and age_min <= contract.max_age_min:
        keep = {k: prev.get(k) for k in ("received", "valid", "discarded", "duplicates", "in_window",
                                         "newest", "oldest", "http", "coverage")}
        nxt = last_ok + timedelta(minutes=contract.interval_min)
        return dict(base, **keep, status=prev["status"], reused=True, kind="not_due",
                    reason=f"Dentro do intervalo da fonte ({contract.interval_min} min); "
                           f"reaproveitada a coleta válida de {prev.get('last_success')}.",
                    next_due=iso(nxt)), True, []

    base["last_attempt"] = iso(now)
    if outcome and "items" in outcome:
        stats, valid = assess_items(outcome["items"], contract, now)
        rec = dict(base, **stats, http=outcome.get("http", 200), fails=0, last_success=iso(now), kind="ok",
                   next_due=iso(now + timedelta(minutes=contract.interval_min)))
        rec["coverage"] = {"window_days": contract.window_days or None, "from": stats["oldest"], "to": stats["newest"]}
        if stats["received"] == 0 or stats["valid"] == 0 and stats["discarded"] == 0:
            rec.update(status="EMPTY", reason="Resposta válida sem registros elegíveis na janela. "
                                              "Ausência de registros não é ausência de ameaças.")
        elif stats["valid"] == 0 or stats["valid"] / max(1, stats["received"] - stats["duplicates"]) < contract.min_valid_ratio:
            rec.update(status="DEGRADED", reason=f"Qualidade parcial: {stats['discarded']} de "
                                                 f"{stats['received']} registros descartados por campos obrigatórios ausentes.")
        elif contract.window_days and stats["in_window"] == 0:
            rec.update(status="DEGRADED", reason="Nenhum registro válido dentro da janela temporal da fonte.")
        else:
            rec.update(status="LIVE", reason=None)
        return rec, False, valid

    err = (outcome or {}).get("error")
    kind = getattr(err, "kind", "network") if err else "not_run"
    fails = base["fails"] + 1
    msg = {"auth": "Falha de autenticação ou autorização na fonte.",
           "rate_limit": "Limite de requisições da fonte (HTTP 429).",
           "timeout": "Tempo esgotado.", "parse": "Resposta com estrutura inválida.",
           "http": "Erro HTTP na fonte.", "network": "Falha de rede.",
           "not_run": "Coleta não executada nesta geração."}.get(kind, "Falha na coleta.")
    usable = age_min is not None and age_min <= contract.expire_min and prev.get("status") in ("LIVE", "EMPTY", "DEGRADED", "STALE")
    rec = dict(base, fails=fails, kind=kind, http=getattr(err, "status", None),
               next_due=iso(now + timedelta(minutes=min(contract.interval_min, 30))))
    for k in ("received", "valid", "newest", "oldest", "coverage"):
        if usable and prev.get(k) is not None:
            rec[k] = prev.get(k)
    if usable:
        rec.update(status="STALE", reason=f"{msg} Usando a última coleta válida ({prev.get('last_success')}); "
                                          f"{fails} falha(s) consecutiva(s).")
        return rec, True, []
    expired = age_min is not None and age_min > contract.expire_min
    rec.update(status="UNAVAILABLE", reason=msg + (" Último estado válido expirado." if expired else
                                                   " Sem estado anterior utilizável."))
    return rec, False, []
