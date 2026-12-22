"""Sprint 04.2 — coletores das fontes AUTORIZADAS PARA DESENVOLVIMENTO (decisão interna, 22/12/2026).

CVE Program, GitHub Advisory Database e CERT-EU (licenças abertas confirmadas); CTIR Gov preparado, mas só
títulos e links (CC BY-ND 3.0) e DESLIGADO até a confirmação documental da licença dos avisos consumidos.
Ativação em produção: pendente de autorização.

Cada item normalizado carrega:
  - `source`, `id`, `url` (referência original), `title`, `published`/`updated`
  - `license` = {name, spdx, url, attribution} — crédito e aviso de copyright exigidos pela fonte
  - `provenance` = {campo: fonte} — proveniência POR CAMPO, preservada na correlação entre fontes
Funções puras de normalização (`normalize_*`) separadas da busca (`fetch_*`), para testes com respostas reais gravadas.
"""
import html
import json
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

LICENSES = {
    "CVE Program": {"name": "CVE Terms of Use", "spdx": "cve-tou", "url": "https://www.cve.org/Legal/TermsOfUse",
                    "attribution": "Common Vulnerabilities and Exposures (CVE®) — Copyright © The MITRE Corporation. "
                                   "CVE é marca registrada da MITRE; dados do CVE Program sob os CVE Terms of Use."},
    "GitHub Advisory Database": {"name": "CC-BY-4.0", "spdx": "CC-BY-4.0",
                                 "url": "https://github.com/github/advisory-database/blob/main/LICENSE.md",
                                 "attribution": "GitHub Advisory Database (github/advisory-database), CC BY 4.0."},
    "CERT-EU": {"name": "CC-BY-4.0", "spdx": "CC-BY-4.0", "url": "https://cert.europa.eu/legal-notice",
                "attribution": "© CERT-EU — reutilização autorizada sob CC BY 4.0 (Decisão 2011/833/UE). "
                               "Logotipos e marcas excluídos."},
    "CTIR Gov": {"name": "CC-BY-ND-3.0", "spdx": "CC-BY-ND-3.0",
                 "url": "https://creativecommons.org/licenses/by-nd/3.0/deed.pt_BR",
                 "attribution": "CTIR Gov / GSI-PR — conteúdo sob CC BY-ND 3.0; reprodução literal, sem obra derivada."},
}
# o que cada licença permite publicar (CTIR: só título e link, literais)
CAMPOS_PERMITIDOS = {
    "CVE Program": {"title", "summary", "published", "updated", "cvss", "severity", "url", "cves", "vendor", "product",
                    "affected", "cvss_all", "cwe", "ssvc"},
    "GitHub Advisory Database": {"title", "summary", "published", "updated", "cvss", "severity", "url", "cves", "ecosystems", "packages", "affected"},
    "CERT-EU": {"title", "summary", "published", "url", "cves"},
    "CTIR Gov": {"title", "published", "url"},
}
HABILITADAS_DESENVOLVIMENTO = ("CVE Program", "GitHub Advisory Database", "CERT-EU")   # CTIR Gov: aguardando confirmação

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
SEVERIDADE = lambda s: (None if s is None else "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4
                        else "LOW" if s > 0 else None)


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def _parse_iso(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


_TZ = {"CET": "+0100", "CEST": "+0200", "BRT": "-0300", "UTC": "+0000", "GMT": "+0000"}


def _parse_rfc822(s):
    if not s:
        return None
    s = s.strip()
    m = re.search(r"\b([A-Z]{3,4})$", s)
    if m and m.group(1) in _TZ:                         # "CET"/"CEST" não são aceitos pelo parser padrão
        s = s[: m.start()] + _TZ[m.group(1)]
    try:
        return parsedate_to_datetime(s).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _item(source, **kw):
    permitidos = CAMPOS_PERMITIDOS[source]
    it = {"source": source, **{k: v for k, v in kw.items() if (k in permitidos or k == "id") and v is not None}}
    it["license"] = LICENSES[source]
    it["provenance"] = {k: source for k, v in it.items() if k not in ("source", "license", "id") and v not in (None, [], "")}
    return it


def _texto(s, limite=400):
    s = re.sub(r"<[^>]+>", " ", html.unescape(s or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limite else s[: limite - 1].rstrip() + "…"


# ───────────────────────────── CVE Program (cvelistV5) ─────────────────────────────
CVE_DELTALOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"


def recent_cve_links(deltalog, now, horas=24, limite=60):
    """CVEs NOVAS publicadas nas últimas `horas` (deltaLog do cvelistV5), mais recentes primeiro, sem repetição."""
    corte = now - timedelta(hours=horas)
    vistos, out = set(), []
    for lote in sorted(deltalog, key=lambda d: d.get("fetchTime", ""), reverse=True):
        t = _parse_iso(lote.get("fetchTime"))
        if not t or t < corte:
            continue
        for n in lote.get("new", []):
            cid = n.get("cveId")
            if cid and cid not in vistos and n.get("githubLink", "").startswith("https://raw.githubusercontent.com/CVEProject/cvelistV5/"):
                vistos.add(cid)
                out.append(n)
    return out[:limite]


def normalize_cve(rec):
    """Entrega 3: usa `cve_enrich.extrair` — TODOS os produtos afetados (não só affected[0]), versões e CVSS completos."""
    from . import cve_enrich as ce
    x = ce.extrair(rec)
    if x is None:
        return None                                      # REJECTED/RESERVED não entram
    cid = x["cve"]
    sel = next((m for ver in ("4.0", "3.1", "3.0") for m in x["metrics"] if m["ver"] == ver and m["by"].startswith("CNA")), None)
    score = sel["score"] if sel else None
    prim = next((a for a in x["affected"] if a.get("vendor") and a.get("product")), None) or next(iter(x["affected"]), {})
    return _item("CVE Program", id=cid, cves=[cid], url=f"https://www.cve.org/CVERecord?id={cid}",
                 title=_texto(x["title"] or x["desc"], 160), summary=_texto(x["desc"]),
                 published=_iso(_parse_iso(x["published"])), updated=_iso(_parse_iso(x["updated"])),
                 cvss=score, severity=SEVERIDADE(score), vendor=prim.get("vendor"), product=prim.get("product"),
                 affected=x["affected"] or None, cvss_all=x["metrics"] or None, cwe=x["cwe"] or None, ssvc=x["ssvc"])


def fetch_cve_program(http_json, now, horas=24, limite=40):
    links = recent_cve_links(http_json(CVE_DELTALOG), now, horas, limite)
    itens, falhas = [], 0
    for n in links:
        try:
            it = normalize_cve(http_json(n["githubLink"]))
        except Exception:                                # um registro ruim não derruba a coleta
            falhas += 1
            continue
        if it:
            itens.append(it)
    return {"items": itens, "requested": len(links), "failed": falhas}


# ───────────────────────────── GitHub Advisory Database ─────────────────────────────
GHSA_API = "https://api.github.com/advisories?type=reviewed&sort=published&direction=desc&per_page={n}"


def normalize_ghsa(a):
    score = None
    for c in ((a.get("cvss_severities") or {}).get("cvss_v4"), (a.get("cvss_severities") or {}).get("cvss_v3"), a.get("cvss")):
        if c and isinstance(c.get("score"), (int, float)) and c["score"] > 0:
            score = c["score"]
            break
    pacotes = sorted({(v.get("package") or {}).get("name") for v in a.get("vulnerabilities") or [] if (v.get("package") or {}).get("name")})
    ecos = sorted({(v.get("package") or {}).get("ecosystem") for v in a.get("vulnerabilities") or [] if (v.get("package") or {}).get("ecosystem")})
    sev = (a.get("severity") or "").upper() or None
    return _item("GitHub Advisory Database", id=a.get("ghsa_id"), url=a.get("html_url"), title=_texto(a.get("summary"), 160),
                 summary=_texto(a.get("summary")), cves=[a["cve_id"]] if a.get("cve_id") else [],
                 published=_iso(_parse_iso(a.get("published_at"))), updated=_iso(_parse_iso(a.get("updated_at"))),
                 cvss=score, severity=sev if sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else SEVERIDADE(score),
                 ecosystems=ecos, packages=pacotes, affected=_ghsa_affected(a) or None)


def _ghsa_affected(a):
    """Um item por pacote vulnerável, com faixa afetada e primeira versão corrigida (nada truncado)."""
    out = []
    for v in a.get("vulnerabilities") or []:
        pk = v.get("package") or {}
        if not pk.get("name"):
            continue
        fixed = (v.get("first_patched_version") or {}).get("identifier") if isinstance(v.get("first_patched_version"), dict) \
            else v.get("first_patched_version")
        out.append({"vendor": None, "product": pk["name"], "package": pk["name"], "ecosystem": pk.get("ecosystem"),
                    "versions": [v["vulnerable_version_range"]] if v.get("vulnerable_version_range") else [],
                    "fixed": [f"corrigida em {fixed}"] if fixed else None, "source": "GitHub Advisory Database",
                    "confidence": "oficial (ecossistema)"})
    return [{k: x for k, x in e.items() if x is not None} for e in out]


def fetch_ghsa(http_json, limite=30):
    return {"items": [normalize_ghsa(a) for a in http_json(GHSA_API.format(n=limite)) if a.get("ghsa_id")]}


# ───────────────────────────── RSS (CERT-EU; CTIR Gov preparado) ─────────────────────────────
CERT_EU_RSS = "https://cert.europa.eu/publications/security-advisories-rss"


def _tag(bloco, nome):
    m = re.search(rf"<{nome}[^>]*>(.*?)</{nome}>", bloco, re.S | re.I)
    if not m:
        return None
    v = m.group(1).strip()
    return re.sub(r"^<!\[CDATA\[(.*)\]\]>$", r"\1", v, flags=re.S).strip()


def parse_rss(xml):
    out = []
    for b in re.findall(r"<item\b.*?</item>", xml, re.S | re.I):
        out.append({k: _tag(b, k) for k in ("title", "link", "pubDate", "guid", "description")})
    return out


def normalize_cert_eu(e):
    texto = f"{e.get('title') or ''} {e.get('description') or ''}"
    return _item("CERT-EU", id=e.get("guid") or e.get("link"), url=(e.get("link") or "").strip(), title=_texto(e.get("title"), 200),
                 summary=_texto(e.get("description")), published=_iso(_parse_rfc822(e.get("pubDate"))),
                 cves=sorted(set(CVE_RE.findall(texto))))


def fetch_cert_eu(http_text):
    return {"items": [normalize_cert_eu(e) for e in parse_rss(http_text(CERT_EU_RSS)) if e.get("link")]}


def normalize_ctir(e):
    """CC BY-ND 3.0: título e link LITERAIS (sem resumo, sem tradução, sem edição)."""
    return _item("CTIR Gov", id=e.get("link"), url=e.get("link"), title=(e.get("title") or "").strip(),
                 published=_iso(_parse_rfc822(e.get("pubDate")) or _parse_iso(e.get("date"))))


# ───────────────────────────── correlação e deduplicação ─────────────────────────────
PRIORIDADE = ("CVE Program", "GitHub Advisory Database", "CERT-EU")   # registro primário primeiro


def correlate_cves(items):
    """Uma entrada por CVE. Escalares vêm da fonte de maior prioridade que os tem (`provenance` diz quem);
    listas (`affected`, `cvss_all`, `cwe`, `packages`) são UNIDAS, cada elemento com sua fonte;
    divergências de escalares entre fontes vão para `divergencias` (nada é descartado silenciosamente)."""
    por_cve = {}
    for it in items:
        for cid in it.get("cves") or []:
            por_cve.setdefault(cid, []).append(it)
    out = []
    for cid, grupo in por_cve.items():
        grupo.sort(key=lambda i: PRIORIDADE.index(i["source"]) if i["source"] in PRIORIDADE else 99)
        merged = {"cve": cid, "provenance": {}, "sources": [], "licenses": [], "divergencias": []}
        for it in grupo:
            merged["sources"].append({"source": it["source"], "id": it.get("id"), "url": it.get("url")})
            if it["license"] not in merged["licenses"]:
                merged["licenses"].append(it["license"])
            for campo in ("title", "summary", "published", "cvss", "severity", "vendor", "product", "ssvc"):
                x = it.get(campo)
                if x in (None, [], ""):
                    continue
                if campo not in merged:
                    merged[campo] = x
                    merged["provenance"][campo] = it["source"]
                elif campo in ("cvss", "severity", "vendor", "product") and x != merged[campo]:
                    merged["divergencias"].append({"campo": campo, "fonte": it["source"], "valor": x,
                                                   "mantido": merged[campo], "mantido_de": merged["provenance"][campo]})
            for campo in ("affected", "cvss_all", "cwe", "packages", "ecosystems"):
                for x in it.get(campo) or []:
                    lst = merged.setdefault(campo, [])
                    if isinstance(x, dict):
                        x = dict(x, source=x.get("source") or x.get("by") or it["source"])
                    if x not in lst:
                        lst.append(x)
                if it.get(campo):
                    merged["provenance"].setdefault(campo, [])
                    if it["source"] not in merged["provenance"][campo]:
                        merged["provenance"][campo].append(it["source"])
        merged["corroborated_by"] = len({s["source"] for s in merged["sources"]})
        if not merged["divergencias"]:
            del merged["divergencias"]
        out.append(merged)
    out.sort(key=lambda m: m.get("published") or "", reverse=True)
    return out


def dedup(items):
    """Remove repetições da MESMA fonte (mesmo id), mantendo a versão mais recente."""
    melhor = {}
    for it in items:
        k = (it["source"], it.get("id"))
        if k not in melhor or (it.get("updated") or it.get("published") or "") > (melhor[k].get("updated") or melhor[k].get("published") or ""):
            melhor[k] = it
    return list(melhor.values())
