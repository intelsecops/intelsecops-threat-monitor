"""DATA-006 — deduplicação com proveniência.

- CVE: por ID (maiúsculas). Campos de cada origem são mesclados sem sobrescrever valores já
  presentes da origem principal; `prov` lista as origens que contribuíram.
- IOC: por tipo + valor normalizado (minúsculas, sem porta padrão, sem barra final em URL).
- Notícia / aviso: por URL canônica (esquema e host em minúsculas, sem fragmento, sem parâmetros
  de rastreamento, sem barra final) e, para avisos com identificador oficial, pelo identificador.

Uma republicação não comprova o evento: duplicatas de origens diferentes ficam em `prov`, mas não
aumentam contagens nem confiança.
"""
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

TRACKING = re.compile(r"^(utm_|fbclid$|gclid$|mc_|ref$|source$)", re.I)
ADVISORY_ID = re.compile(r"\b(AA\d{2}-\d{3}[A-Z]?|ICSA-\d{2}-\d{3}-\d{2}|ICSMA-\d{2}-\d{3}-\d{2})\b", re.I)


def canonical_url(u):
    if not u:
        return ""
    p = urlsplit(str(u).strip())
    q = urlencode([(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if not TRACKING.match(k)])
    path = re.sub(r"/+$", "", p.path) or "/"
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), path, q, ""))


def ioc_key(i):
    t = str(i.get("t") or "").lower()
    v = str(i.get("v") or "").strip().lower()
    if t.startswith("url"):
        v = canonical_url(v)
    v = re.sub(r":(80|443)$", "", v)
    return (t, v)


def news_key(n):
    m = ADVISORY_ID.search(" ".join(str(n.get(k) or "") for k in ("title", "link")))
    return ("advisory", m.group(1).upper()) if m else ("url", canonical_url(n.get("link")))


def merge_vulns(*groups):
    """groups: listas de registros já marcados com _src. Devolve (lista, duplicatas_descartadas)."""
    out, order, dups = {}, [], 0
    for items in groups:
        for v in items or []:
            cve = str(v.get("cve") or "").upper()
            if not cve:
                continue
            src = v.get("_src")
            if cve not in out:
                rec = dict(v, cve=cve)
                rec["prov"] = [src] if src else []
                out[cve] = rec
                order.append(cve)
                continue
            dups += 1
            rec = out[cve]
            for k, val in v.items():
                if k in ("_src", "prov"):
                    continue
                if rec.get(k) in (None, "", []) and val not in (None, "", []):
                    rec[k] = val
            if src and src not in rec["prov"]:
                rec["prov"].append(src)
    return [out[c] for c in order], dups


def dedup(items, keyf):
    out, seen, dups = [], {}, 0
    for it in items or []:
        k = keyf(it)
        if k in seen:
            dups += 1
            src = it.get("_src")
            prov = seen[k].setdefault("prov", [seen[k].get("_src")] if seen[k].get("_src") else [])
            if src and src not in prov:
                prov.append(src)
            continue
        seen[k] = it
        out.append(it)
    return out, dups
