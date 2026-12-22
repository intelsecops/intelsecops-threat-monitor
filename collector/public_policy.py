"""Política de publicação pública (PRIV-001 / PRIV-002 / SEC-001).

Tudo que vai para docs/ passa por aqui. A saída é montada por allowlist:
campo que não está listado não sai, mesmo que a coleta o traga.

Regras desta versão (modo público reduzido, Sprint 01):
- Nenhum nome de vítima de ransomware em nenhum arquivo público.
  Ransomware só sai como agregado em visões fixas (grupo, país, setor x semana ISO),
  com células < k agrupadas em "Outros" e supressão complementar.
- Nenhum resumo/descrição de RSS ou de pulses do OTX.
- Fontes com publicação "suspended" não geram itens públicos.
- Links só com esquema http/https.
- O estado anterior (fallback STALE) também passa por aqui, então um data.json
  antigo com dados removidos não consegue reintroduzi-los.
"""
import re
from collections import defaultdict
from datetime import date, datetime
from urllib.parse import urlsplit

POLICY_VERSION = "public-reduced-v1"
SCHEMA_VERSION = 2

MODES = ("full", "aggregate", "links_only", "suspended")

# campos permitidos por tipo de item público
VULN_FIELDS = ("cve", "vendor", "product", "name", "kev", "due", "desc", "action", "ransomware",
               "src", "cvss", "cvss_ver", "pub", "exp", "patch", "epss", "pct", "epss_date",
               "watch", "_src", "prov",
               # Sprint 03 E3B (DATA-007..012, CTI-010): detalhe do NVD, sempre normalizado em _clean_detail
               "cvss_by", "cvss_all", "mod", "nvd_status", "affected", "cpe", "refs", "cwe", "fprov", "rec_in",
               "nvd_at", "nvd_stale")
# prio/prio_reason são recalculados aqui, nunca copiados

# Campos que vêm de uma fonte de ENRIQUECIMENTO (não da fonte principal do registro).
# Cada grupo só sai se a fonte dele estiver em modo "full"; senão o campo é retirado
# e a prioridade é recalculada sem ele (RC2, correção 1 do Ghost).
ENRICHMENT_FIELDS = {
    "FIRST EPSS": ("epss", "pct", "epss_date"),
    "NIST NVD": ("cvss", "cvss_ver", "pub", "cvss_by", "cvss_all", "mod", "nvd_status", "affected", "cpe", "refs",
                 "cwe", "nvd_at", "nvd_stale"),
}
# DATA-012: chave de proveniência → campo que precisa existir no registro publicado
FPROV_FIELD = {"vendor": "vendor", "product": "product", "versions": "affected", "cvss": "cvss", "epss": "epss",
               "exploitation": "kev", "watch": "watch", "prio": None}
INPUT_LABEL = {"FIRST EPSS": "EPSS", "NIST NVD": "CVSS"}
IOC_FIELDS = ("v", "t", "fam", "ctx", "first", "last", "conf", "src", "ref", "_src")
NEWS_FIELDS_LINKS = ("title", "date", "feed", "link", "kind", "br", "telecom", "watch", "cats", "_src")
SOURCE_FIELDS = ("status", "fetched_at", "count", "url", "error", "secs", "mode", "license_ref", "reason",
                 # Sprint 03 E2 (DATA-003/004/005): contrato, qualidade e cobertura por fonte; autorização
                 # (auth) separada da saúde (status). Só números, datas, rótulos e motivos já redigidos.
                 "auth", "auth_label", "category", "integration", "interval_min", "last_attempt",
                 "last_success", "fails", "kind", "http", "received", "valid", "discarded", "duplicates",
                 "in_window", "newest", "oldest", "coverage", "next_due", "reused",
                 "enrichment")  # Sprint 04.1: contagens do enriquecimento do NVD (cache, consultas, vencidos)

# chaves que nunca podem aparecer em nenhum ponto da saída pública
FORBIDDEN_KEYS = {"victim", "victims", "post_title", "summary", "description", "website",
                  "post_url", "screenshot", "infostealer", "press"}

URL_FIELDS = {"src", "ref", "link", "url"}  # usado pela barreira final
VULN_URLS, IOC_URLS, NEWS_URLS, SOURCE_URLS = {"src", "ref_cve"}, {"ref"}, {"link"}, {"url"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")  # no IOC, "src" é rótulo


def safe_url(u):
    """SEC-001 no servidor: devolve a URL só se o esquema for http/https."""
    if not isinstance(u, str):
        return None
    u = u.strip()
    if not u or any(c in u for c in "\x00\r\n\t"):
        return None
    try:
        parts = urlsplit(u)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return u


def _pick(item, fields, url_fields):
    out = {}
    for f in fields:
        if f in item and item[f] is not None:
            v = item[f]
            if f in url_fields:
                v = safe_url(v)
                if v is None:
                    continue
            out[f] = v
    return out


def source_mode(cfg, name):
    pub = cfg.get("publication", {})
    m = pub.get("sources", {}).get(name, {}).get("mode") or pub.get("default_mode", "suspended")
    return m if m in MODES else "suspended"


# ------------------------------------------------------------------ ransomware

def iso_week(d):
    """'2026-12-19' -> '2026-W51'. Datas inválidas -> None (ficam fora dos agregados)."""
    try:
        y, w, _ = date.fromisoformat(str(d)[:10]).isocalendar()
    except (TypeError, ValueError):
        return None
    return f"{y}-W{w:02d}"


def _suppress(counts, k):
    """Supressão com 'Outros' e supressão complementar.

    counts: {categoria: n}. Devolve (linhas publicadas, total publicado) ou (None, 0)
    se o recorte inteiro precisar ser omitido.
    - células com n < k vão para "Outros";
    - se "Outros" ficar com 0 < n < k, as menores células publicadas também entram em
      "Outros" até ele chegar a k (supressão complementar), para que nenhuma célula
      pequena possa ser deduzida por subtração do total;
    - se nem assim chegar a k (total < k), o recorte inteiro é omitido.
    """
    total = sum(counts.values())
    if total < k:
        return None, 0
    shown = {c: n for c, n in counts.items() if n >= k}
    other = total - sum(shown.values())
    while 0 < other < k and shown:
        smallest = min(shown, key=lambda c: (shown[c], c))
        other += shown.pop(smallest)
    if 0 < other < k:
        return None, 0
    rows = sorted(({"key": c, "n": n} for c, n in shown.items()), key=lambda r: (-r["n"], r["key"]))
    if other:
        rows.append({"key": "Outros", "n": other, "pooled": True})
    return rows, total


def aggregate_ransomware(records, k=3, max_weeks=13):
    """Recebe registros brutos (com nome de vítima) e devolve só agregados.

    Os nomes nunca saem desta função. Visões fixas: grupo, país e setor por semana ISO.
    Não existe cruzamento entre dimensões (ex.: país x setor), para reduzir a chance
    de identificação por combinação de filtros.
    """
    by_week = defaultdict(list)
    for r in records:
        w = iso_week(r.get("date"))
        if w:
            by_week[w].append(r)
    weeks = sorted(by_week, reverse=True)[:max_weeks]
    views = {"group": [], "country": [], "sector": []}
    omitted = []
    totals = []
    for w in weeks:
        rs = by_week[w]
        week_total = None
        for dim in views:
            counts = defaultdict(int)
            for r in rs:
                key = str(r.get(dim) or "").strip() or "Não informado"
                counts[key] += 1
            rows, total = _suppress(counts, k)
            if rows is None:
                omitted.append({"week": w, "view": dim})
                continue
            week_total = total
            views[dim].append({"week": w, "rows": rows})
        if week_total is not None:
            totals.append({"week": w, "n": week_total})
    return {"k": k, "weeks": weeks, "totals": totals, "views": views, "omitted": omitted,
            "note": "Agregado de alegações publicadas por grupos criminosos. Sem nomes de vítimas. "
                    "Células com menos de k registros foram agrupadas ou omitidas."}


# ------------------------------------------------------------------ montagem do pacote público

def build_public(raw, cfg):
    """raw: dicionário montado pelo coletor. Devolve o pacote público sanitizado."""
    mode_of = lambda n: source_mode(cfg, n)  # noqa: E731

    sources = {}
    for name, s in (raw.get("sources") or {}).items():
        item = _pick(s, SOURCE_FIELDS, SOURCE_URLS)
        item["mode"] = mode_of(name)
        if item["mode"] != "suspended" and item.get("status") == "SUSPENDED":
            # fonte reativada: o estado anterior ainda diz "suspensa"; até a coleta, fica indisponível
            item.update({"status": "UNAVAILABLE", "count": 0, "fetched_at": None,
                         "reason": "Reativada pela política; aguardando a primeira coleta."})
        if item["mode"] == "suspended":  # nada de itens nem contagens herdadas
            item.update({"status": "SUSPENDED", "count": 0, "fetched_at": None, "error": None,
                         "reason": cfg.get("publication", {}).get("suspended_note")})
            for k in ("received", "valid", "discarded", "duplicates", "in_window", "newest", "oldest",
                      "coverage", "http", "last_success", "last_attempt"):
                item.pop(k, None)
        lic = cfg.get("publication", {}).get("sources", {}).get(name, {}).get("license_ref")
        if lic:
            item["license_ref"] = lic
        if isinstance(item.get("error"), str):
            item["error"] = item["error"][:200]
        sources[name] = item

    ref_day = str(raw.get("generated_at") or "")[:10] or None
    withheld = {src: list(fields) for src, fields in ENRICHMENT_FIELDS.items() if mode_of(src) != "full"}
    vulns = []
    for v in raw.get("vulns") or []:
        primary = v.get("_src", "")
        if mode_of(primary) != "full":
            continue
        rec = _pick(v, VULN_FIELDS, VULN_URLS)
        if isinstance(rec.get("prov"), list):  # DATA-006: proveniência só com origens publicáveis
            rec["prov"] = [p for p in rec["prov"] if isinstance(p, str) and mode_of(p) == "full"]
        blocked = []
        for src, fields in withheld.items():
            if src == primary:
                continue
            for f in fields:
                rec.pop(f, None)
            blocked.append(src)
        _clean_detail(rec)
        cve = rec.get("cve", "")
        if CVE_RE.match(cve):  # referências montadas aqui, não copiadas da coleta
            rec["ref_cve"] = f"https://www.cve.org/CVERecord?id={cve}"
            rec["src"] = (f"https://nvd.nist.gov/vuln/detail/{cve}" if mode_of("NIST NVD") == "full"
                          else rec["ref_cve"])
        rec["prio"], rec["prio_reason"], limited = priority_v0(rec, ref_day, blocked)
        if limited:
            rec["prio_limited_by"] = limited
        vulns.append(rec)
    vulns.sort(key=lambda r: (r["prio"], -(r.get("epss") or 0), r.get("cve", "")))

    iocs = [_pick(i, IOC_FIELDS, IOC_URLS) for i in raw.get("iocs") or [] if mode_of(i.get("_src", "")) == "full"]

    news = []
    for n in raw.get("news") or []:
        if mode_of(n.get("_src", "")) not in ("full", "links_only"):
            continue
        item = _pick(n, NEWS_FIELDS_LINKS, NEWS_URLS)  # sem summary em qualquer modo (PRIV-002)
        if item.get("link") and item.get("title"):
            news.append(item)

    rw_mode = mode_of("Ransomware.live")
    agg = raw.get("ransomware_agg")
    if rw_mode == "aggregate" and isinstance(agg, dict):
        ransomware_agg = sanitize_agg(agg, cfg)
    else:
        ransomware_agg = None

    pub = cfg.get("publication", {})
    out = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": raw.get("generated_at"),
        "public_policy": {
            "version": POLICY_VERSION,
            "modes": {n: s["mode"] for n, s in sources.items()},
            "suspended_note": pub.get("suspended_note"),
            "notices": pub.get("notices", []),
            "withheld_fields": withheld,
        },
        "kev_catalog": raw.get("kev_catalog"),
        "sources": sources,
        "vulns": vulns,
        "iocs": iocs,
        "news": news,
        "ransomware_agg": ransomware_agg,
        "run": _pick(raw.get("run") or {}, ("event", "schedule", "run_id", "origin", "started_at", "generation_id"), set()),
        "config": raw.get("config"),
    }
    assert_public_safe(out)
    return out


def _s(x, n=200):
    return x[:n] if isinstance(x, str) else None


def _clean_detail(rec):
    """Normaliza os campos aninhados do NVD (lista fechada de chaves e tipos; URLs só http/https).
    Poda a proveniência de campos que não foram publicados (fonte retida ou ausente)."""
    if "cvss_all" in rec:
        out = []
        for m in rec["cvss_all"] if isinstance(rec["cvss_all"], list) else []:
            if not isinstance(m, dict) or not isinstance(m.get("score"), (int, float)):
                continue
            out.append({k: v for k, v in (("ver", _s(m.get("ver"), 4)), ("score", float(m["score"])),
                                          ("sev", _s(m.get("sev"), 10)), ("vector", _s(m.get("vector"), 200)),
                                          ("by", m.get("by") if m.get("by") in ("NVD", "CNA") else None)) if v is not None})
        rec["cvss_all"] = out[:8] or None
    if "affected" in rec:
        out = []
        for a in rec["affected"] if isinstance(rec["affected"], list) else []:
            if isinstance(a, dict) and _s(a.get("product")):
                out.append({"vendor": _s(a.get("vendor"), 80) or "", "product": _s(a.get("product"), 120),
                            "versions": [_s(x, 80) for x in a.get("versions") or [] if _s(x, 80)][:6]})
        rec["affected"] = out[:8] or None
    if "cpe" in rec:
        rec["cpe"] = [c[:250] for c in rec["cpe"] if isinstance(c, str) and c.startswith("cpe:2.3:")][:15] \
            if isinstance(rec["cpe"], list) else None
    if "refs" in rec:
        out = []
        for r in rec["refs"] if isinstance(rec["refs"], list) else []:
            u = safe_url(r.get("url")) if isinstance(r, dict) else None
            if u:
                out.append({"url": u, "tags": [_s(t, 40) for t in r.get("tags") or [] if _s(t, 40)][:4]})
        rec["refs"] = out[:6] or None
    if "cwe" in rec:
        rec["cwe"] = [c for c in rec["cwe"] if isinstance(c, str) and re.match(r"^CWE-\d{1,5}$", c)][:4] \
            if isinstance(rec["cwe"], list) else None
    if "rec_in" in rec:
        rec["rec_in"] = [x for x in rec["rec_in"] if x in ("pub", "mod")] if isinstance(rec["rec_in"], list) else None
    if "cvss_by" in rec and rec["cvss_by"] not in ("NVD", "CNA"):
        rec["cvss_by"] = None
    for k in ("mod", "nvd_status", "nvd_at"):
        if k in rec:
            rec[k] = _s(rec[k], 40)
    if "nvd_stale" in rec:
        rec["nvd_stale"] = rec["nvd_stale"] is True
    if isinstance(rec.get("fprov"), dict):
        rec["fprov"] = {k: _s(v, 60) for k, v in rec["fprov"].items()
                        if k in FPROV_FIELD and isinstance(v, str)
                        and (FPROV_FIELD[k] is None or rec.get(FPROV_FIELD[k]) not in (None, "", []))}
    for k in [k for k, v in rec.items() if v is None]:
        rec.pop(k)


def _recent(day, ref_day, days=14):
    try:
        return (date.fromisoformat(ref_day) - date.fromisoformat(str(day)[:10])).days <= days
    except (TypeError, ValueError):
        return False


def priority_v0(v, ref_day, blocked_sources=()):
    """Prioridade v0 (mesmas regras do coletor original), calculada só com campos publicáveis.

    Devolve (prio, motivo, limitada_por). O motivo cita só critérios cujos dados estão no
    registro publicado; nunca menciona um insumo retirado por política. limitada_por lista
    os insumos ausentes (suspensos ou indisponíveis) que poderiam mudar a faixa.
    """
    blocked = {INPUT_LABEL[s] for s in blocked_sources if s in INPUT_LABEL}
    epss_v, cvss = v.get("epss"), v.get("cvss")

    def missing(label, val):
        if val is not None:
            return []
        return [f"{label} (suspenso)" if label in blocked else f"{label} (indisponível)"]

    if v.get("kev"):
        recent = _recent(v["kev"], ref_day)
        hits = []
        if v.get("watch"):
            hits.append("watchlist")
        if v.get("ransomware") == "Known":
            hits.append("uso em ransomware (CISA)")
        if epss_v is not None and epss_v >= 0.5:
            hits.append("EPSS ≥ 50%")
        if cvss is not None and cvss >= 9:
            hits.append("CVSS ≥ 9")
        if recent and hits:
            return "P1", "KEV recente + " + ", ".join(hits), []
        lim = (missing("EPSS", epss_v) + missing("CVSS", cvss)) if recent else []
        return "P2", "Exploração confirmada (KEV)" + ("" if recent else ", adição há mais de 14 dias"), lim
    if cvss is not None and cvss >= 9:
        if v.get("watch"):
            return "P3", "CVSS ≥ 9 sem exploração confirmada, na watchlist", []
        if epss_v is not None and epss_v >= 0.1:
            return "P3", "CVSS ≥ 9 sem exploração confirmada, EPSS ≥ 10%", []
        return "P4", "Informativo", missing("EPSS", epss_v)
    return "P4", "Informativo", missing("CVSS", cvss)


def sanitize_agg(agg, cfg):
    """Revalida um agregado (inclusive vindo do estado anterior): só chaves conhecidas e n >= k."""
    k = int(cfg.get("publication", {}).get("k_min", 3))
    clean = {"k": k, "weeks": [], "totals": [], "views": {}, "omitted": [], "note": str(agg.get("note", ""))[:300]}
    wk = re.compile(r"^\d{4}-W\d{2}$")
    for dim in ("group", "country", "sector"):
        clean["views"][dim] = []
        for blk in (agg.get("views") or {}).get(dim) or []:
            w = blk.get("week")
            rows = [r for r in blk.get("rows") or [] if isinstance(r.get("n"), int) and r["n"] >= k]
            if not (isinstance(w, str) and wk.match(w)) or not rows:
                continue
            if len(rows) != len(blk.get("rows") or []):
                continue  # alguma célula < k: descarta o recorte inteiro
            clean["views"][dim].append({"week": w, "rows": [
                {"key": str(r.get("key"))[:80], "n": r["n"], **({"pooled": True} if r.get("pooled") else {})}
                for r in rows]})
    clean["totals"] = [t for t in agg.get("totals") or [] if isinstance(t.get("n"), int) and t["n"] >= k
                       and isinstance(t.get("week"), str) and wk.match(t["week"])]
    clean["weeks"] = [t["week"] for t in clean["totals"]]
    clean["omitted"] = [o for o in agg.get("omitted") or [] if isinstance(o, dict)][:200]
    return clean


def sanitize_prev(prev, cfg):
    """Estado anterior usado no fallback STALE. Passa pela mesma política;
    um data.json antigo (schema 1, com vítimas e resumos) perde esses campos aqui."""
    if not isinstance(prev, dict):
        return {}
    raw = {
        "generated_at": prev.get("generated_at"),
        "sources": prev.get("sources") or {},
        "vulns": prev.get("vulns") or [],
        "iocs": prev.get("iocs") or [],
        "news": prev.get("news") or [],
        "ransomware_agg": prev.get("ransomware_agg"),  # a lista "ransomware" (schema 1) é ignorada
        "kev_catalog": prev.get("kev_catalog"),
        "config": prev.get("config"),
    }
    try:
        return build_public(raw, cfg)
    except ValueError:
        return {}


def _walk(o, path="$"):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + "." + str(k), k, v
            yield from _walk(v, path + "." + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, f"{path}[{i}]")


def assert_public_safe(out, extra_markers=()):
    """Barreira final: falha (ValueError) se a saída tiver chave proibida,
    URL com esquema não permitido ou algum marcador informado."""
    problems = []
    for path, key, val in _walk(out):
        if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS:
            problems.append(f"chave proibida {path}")
        looks_like_url = isinstance(val, str) and (":" in val[:16] or val.strip().startswith("//"))
        if key in URL_FIELDS and looks_like_url and safe_url(val) is None:
            problems.append(f"URL não permitida {path}")
        if isinstance(val, str):
            if re.match(r"\s*(javascript|vbscript|data):", val, re.I):
                problems.append(f"esquema perigoso em texto {path}")
            for m in extra_markers:
                if m and m in val:
                    problems.append(f"marcador encontrado {path}")
    if problems:
        raise ValueError("saída pública rejeitada: " + "; ".join(problems[:10]))
    return True
