"""Coletores das fontes PÚBLICAS autorizadas (arquitetura H, Sprint 03 E3C).

Extraído do coletor legado sem mudança de comportamento: CISA KEV, NIST NVD (consulta), FIRST EPSS e
feeds RSS/Atom (CISA Advisories e, se autorizados, outros em modo links_only). Os coletores de fontes
restritas ou dependentes de cadastro (abuse.ch, OTX, Ransomware.live) ficam no ambiente privado
(`collector/collector.py`) e NÃO fazem parte da distribuição pública.

O pipeline injeta `http`, `time`, `NOW`, `PREV`, `RESULT` e `CFG` antes de cada execução.
"""
import html
import json
import os
import re
import time  # noqa: F401  (substituído pelo relógio do pipeline)
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

NVD_KEY = os.environ.get("NVD_API_KEY", "").strip()
NOW = datetime.now(timezone.utc)
PREV, RESULT, CFG = {}, {}, {}
UA = "INTELSECOPS-Collector/1.0 (+threat-intel dashboard)"


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def http(url, data=None, headers=None, timeout=40, raw=False):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    if isinstance(data, dict):
        if h.get("Content-Type") == "application/json":
            data = json.dumps(data).encode()
        else:
            data = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=data, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
    return body if raw else json.loads(body.decode("utf-8", "replace"))


def tag(items, src):
    for i in items:
        i["_src"] = src
    return items


# ---------------------------------------------------------------- CISA KEV
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def kev():
    d = http(KEV_URL)
    cutoff = (NOW - timedelta(days=CFG["kev_days"])).date().isoformat()
    out = []
    for v in d.get("vulnerabilities", []):
        if v.get("dateAdded", "") >= cutoff:
            out.append({"cve": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
                        "name": v.get("vulnerabilityName"), "kev": v.get("dateAdded"),
                        "due": v.get("dueDate"), "desc": v.get("shortDescription"),
                        "action": v.get("requiredAction"),
                        "ransomware": v.get("knownRansomwareCampaignUse"),
                        "src": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}"})
    out.sort(key=lambda x: x["kev"], reverse=True)
    RESULT["kev_catalog"] = {"version": d.get("catalogVersion"), "released": d.get("dateReleased"),
                             "total": d.get("count")}
    return tag(out, "CISA KEV")


# ---------------------------------------------------------------- NVD
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def nvd_get(params):
    h = {"apiKey": NVD_KEY} if NVD_KEY else {}
    return http(NVD_URL + "?" + urllib.parse.urlencode(params), headers=h, timeout=60)


EPSS_URL = "https://api.first.org/data/v1/epss"


def epss(cves):
    out = {}
    for i in range(0, len(cves), 40):
        chunk = cves[i:i + 40]
        d = http(EPSS_URL + "?cve=" + ",".join(chunk))
        for r in d.get("data", []):
            out[r["cve"]] = {"epss": float(r["epss"]), "pct": float(r["percentile"]), "date": r.get("date")}
    return out


# ---------------------------------------------------------------- RSS
def parse_date(s):
    if not s:
        return None
    try:
        return parsedate_to_datetime(s)
    except Exception:  # noqa: BLE001
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:  # noqa: BLE001
            return None


def strip(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).strip()


def _tag(block, name):
    m = re.search(r"<%s\b[^>]*>(.*?)</%s>" % (name, name), block, re.S | re.I)
    v = m.group(1) if m else ""
    v = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", v, flags=re.S)
    return html.unescape(v).strip()


def parse_feed(body):
    """Leitura tolerante de RSS 2.0, Atom e RDF/RSS 1.0 (ex.: Plone/gov.br), mesmo com XML malformado."""
    txt = body.decode("utf-8", "replace")
    out = []
    for _, block in re.findall(r"<(item|entry)\b[^>]*>(.*?)</\1>", txt, re.S | re.I):
        link = _tag(block, "link")
        if not link:
            m = re.search(r'<link\b[^>]*href="([^"]+)"', block, re.I)
            link = html.unescape(m.group(1)) if m else ""
        out.append({"title": strip(_tag(block, "title")), "link": link,
                    "date": _tag(block, "pubDate") or _tag(block, "dc:date") or _tag(block, "updated") or _tag(block, "published"),
                    "summary": strip(_tag(block, "description") or _tag(block, "summary") or _tag(block, "content"))})
    if not out and not re.search(r"<(rss|feed|rdf:RDF)\b", txt[:2000], re.I):
        raise ValueError("resposta não é um feed RSS/Atom")
    return out


def rss(feed):
    def f():
        body = http(feed["url"], raw=True, timeout=60)
        cutoff = NOW - timedelta(days=CFG["news_days"])
        out = []
        for it in parse_feed(body)[:60]:
            dt = parse_date(it["date"])
            if dt and dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt and dt < cutoff:
                continue
            out.append({"title": it["title"], "date": iso(dt) if dt else None, "feed": feed["name"],
                        "summary": it["summary"][:300], "link": it["link"], "kind": "news"})
        return tag(out, feed["name"])
    return f


# ---------------------------------------------------------------- enrich & classify
def kw_hit(text, words):
    t = (text or "").lower()
    return [w for w in words if w.lower() in t]


def watch_hits(text):
    hits = []
    for tech, words in CFG["watchlist"].items():
        if kw_hit(text, words):
            hits.append(tech)
    return hits
