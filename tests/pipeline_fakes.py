import os as _os
_os.environ["INTELSECOPS_SIMULACAO"] = "1"   # alertas sintéticos nunca viram comando de workflow
"""Respostas sintéticas para testar o pipeline sem rede (nada aqui é dado real)."""
import io
import json
import urllib.error
from datetime import datetime, timedelta, timezone

NOW = datetime(2026, 12, 20, 18, 7, tzinfo=timezone.utc)


def kev_doc(now=NOW, n=5, broken=0):
    vulns = []
    for i in range(n):
        d = (now - timedelta(days=i)).date().isoformat()
        v = {"cveID": f"CVE-2026-9{i:04d}", "vendorProject": "ZZSynVendor" if i % 2 else "Microsoft",
             "product": f"Produto {i}", "vulnerabilityName": f"ZZSYN vuln {i}", "dateAdded": d,
             "dueDate": d, "shortDescription": "Descrição sintética.", "requiredAction": "Aplicar correção.",
             "knownRansomwareCampaignUse": "Unknown"}
        if i < broken:
            v["vendorProject"] = None
        vulns.append(v)
    return {"catalogVersion": "2026.12.20", "dateReleased": now.isoformat(), "count": 1500, "vulnerabilities": vulns}


def nvd_doc(now=NOW, n=2):
    vs = []
    for i in range(n):
        vs.append({"cve": {"id": f"CVE-2026-8{i:04d}", "published": now.date().isoformat() + "T10:00:00.000",
                           "descriptions": [{"lang": "en", "value": "ZZSYN critical"}],
                           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "version": "3.1"}}]}}})
    return {"resultsPerPage": n, "totalResults": n, "vulnerabilities": vs}


def epss_doc(cves):
    return {"data": [{"cve": c, "epss": "0.61", "percentile": "0.97", "date": NOW.date().isoformat()} for c in cves]}


RSS = (b'<?xml version="1.0"?><rss><channel><item><title>ZZSYN aviso AA26-354A</title>'
       b'<link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-354a?utm_source=x</link>'
       b'<pubDate>Sat, 19 Dec 2026 12:00:00 +0000</pubDate><description>resumo</description></item>'
       b'<item><title>ZZSYN aviso AA26-354A (republicado)</title>'
       b'<link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-354a</link>'
       b'<pubDate>Sat, 19 Dec 2026 13:00:00 +0000</pubDate></item></channel></rss>')


class Resp:
    def __init__(self, body, status=200, headers=None):
        self._b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.status = status
        self.headers = headers or {}

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(url, code, headers=None):
    return urllib.error.HTTPError(url, code, f"HTTP {code}", headers or {}, io.BytesIO(b""))


class FakeNet:
    """routes: lista de (prefixo, handler). handler(req) → Resp ou levanta exceção."""

    def __init__(self, overrides=None, kev=None, nvd=None):
        self.calls = []
        self.overrides = overrides or {}
        self.kev = kev or kev_doc()
        self.nvd = nvd or nvd_doc()

    def __call__(self, req, timeout):
        url = req.full_url
        self.calls.append(url)
        for prefix, h in self.overrides.items():
            if url.startswith(prefix):
                r = h(req) if callable(h) else h
                if isinstance(r, BaseException):
                    raise r
                return r
        if "known_exploited_vulnerabilities.json" in url:
            return Resp(self.kev)
        if "services.nvd.nist.gov" in url:
            if "cveId=" in url:
                return Resp({"vulnerabilities": []})
            return Resp(self.nvd)
        if "api.first.org" in url:
            cves = url.split("cve=")[1].split(",")
            return Resp(epss_doc(cves))
        if "cisa.gov/cybersecurity-advisories/all.xml" in url:
            return Resp(RSS)
        raise AssertionError(f"rede não prevista no teste: {url}")
