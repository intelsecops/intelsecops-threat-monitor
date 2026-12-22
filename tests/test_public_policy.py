"""Testes unitários da política pública.

Usam só dados sintéticos. Marcadores ZZMARKER-* nunca podem aparecer na saída pública.
Rodar: python3 -m unittest discover -s tests -v
"""
import json
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collector"))
import public_policy as pp  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
from pipeline_fakes import cfg_base  # noqa: E402
CFG = cfg_base()


def cfg_with(**modes):
    c = json.loads(json.dumps(CFG))
    c["publication"]["aggregate_source"] = "Fonte agregada (teste)"
    for name, mode in modes.items():
        c["publication"]["sources"].setdefault(name, {})["mode"] = mode
    return c


class SafeUrl(unittest.TestCase):
    def test_allows_http_https(self):
        self.assertEqual(pp.safe_url("https://example.org/a?b=1"), "https://example.org/a?b=1")
        self.assertEqual(pp.safe_url("http://example.org"), "http://example.org")

    def test_blocks_other_schemes(self):
        for u in ("javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "data:text/html,x",
                  "vbscript:x", "file:///etc/passwd", "//example.org", "https://", "", None, 42,
                  "https://exa\nmple.org", "java\tscript:alert(1)"):
            self.assertIsNone(pp.safe_url(u), repr(u))


class Suppression(unittest.TestCase):
    def check(self, counts, k=3):
        rows, total = pp._suppress(counts, k)
        if rows is None:
            self.assertLess(sum(counts.values()), k, "só pode omitir o recorte se o total for < k")
            return None
        self.assertEqual(total, sum(counts.values()))
        self.assertEqual(sum(r["n"] for r in rows), total, "total publicado deve fechar")
        for r in rows:
            self.assertGreaterEqual(r["n"], k, f"célula < k publicada: {r}")
        return rows

    def test_examples(self):
        self.assertEqual(self.check({"A": 5, "B": 2, "C": 1}), [{"key": "A", "n": 5}, {"key": "Outros", "n": 3, "pooled": True}])
        # complementar: Outros ficaria com 2 -> B (menor publicada) entra em Outros
        self.assertEqual(self.check({"A": 5, "B": 4, "C": 2}), [{"key": "A", "n": 5}, {"key": "Outros", "n": 6, "pooled": True}])
        self.assertEqual(pp._suppress({"A": 2}, 3), (None, 0))
        self.assertEqual(pp._suppress({"A": 1, "B": 1}, 3), (None, 0))
        self.assertEqual(self.check({"A": 1, "B": 1, "C": 1}), [{"key": "Outros", "n": 3, "pooled": True}])

    def test_random_invariants(self):
        rnd = random.Random(20261219)
        for _ in range(3000):
            counts = {f"c{i}": rnd.randint(1, 7) for i in range(rnd.randint(1, 8))}
            self.check(counts, k=rnd.choice([2, 3, 5]))


class Aggregate(unittest.TestCase):
    def records(self):
        rnd = random.Random(7)
        recs = []
        for i in range(120):
            recs.append({"victim": f"ZZMARKER-VICTIM-{i}", "group": rnd.choice(["g1", "g2", "g3", "g4", "g5"]),
                         "date": f"2026-12-{rnd.randint(1, 19):02d}", "country": rnd.choice(["BR", "US", "DE", "XX"]),
                         "sector": rnd.choice(["Saúde", "Telecom", "Governo", "Indústria", ""])})
        recs.append({"victim": "ZZMARKER-VICTIM-nodate", "group": "g1", "date": "", "country": "BR", "sector": "x"})
        return recs

    def test_no_names_and_k(self):
        agg = pp.aggregate_ransomware(self.records(), k=3)
        txt = json.dumps(agg, ensure_ascii=False)
        self.assertNotIn("ZZMARKER", txt)
        for dim, blocks in agg["views"].items():
            for b in blocks:
                for r in b["rows"]:
                    self.assertGreaterEqual(r["n"], 3)
        totals = {t["week"]: t["n"] for t in agg["totals"]}
        for dim, blocks in agg["views"].items():
            for b in blocks:
                self.assertEqual(sum(r["n"] for r in b["rows"]), totals[b["week"]])

    def test_iso_week(self):
        self.assertEqual(pp.iso_week("2026-12-19"), "2026-W51")
        self.assertEqual(pp.iso_week("2027-01-01"), "2026-W53")
        self.assertIsNone(pp.iso_week(""))
        self.assertIsNone(pp.iso_week("lixo"))


class BuildPublic(unittest.TestCase):
    def raw(self):
        return {
            "generated_at": "2026-12-20T00:00:00Z",
            "sources": {"CISA KEV": {"status": "LIVE", "count": 1, "url": "https://www.cisa.gov/x"},
                        "Fonte IOC (teste)": {"status": "LIVE", "count": 1, "url": "javascript:alert(1)"},
                        "Feed de notícias (teste)": {"status": "LIVE", "count": 1, "url": "https://example.org/feed"},
                        "Fonte agregada (teste)": {"status": "LIVE", "count": 9, "url": "https://example.org"}},
            "vulns": [{"cve": "CVE-2026-0001", "src": "javascript:alert('ZZMARKER-JS')", "_src": "CISA KEV",
                       "victim": "ZZMARKER-VICTIM-x", "summary": "ZZMARKER-SUMMARY"}],
            "iocs": [{"v": "1.2.3.4", "t": "ip", "ref": "https://ioc.example.org/x", "_src": "Fonte IOC (teste)"}],
            "news": [{"title": "t", "link": "https://example.org/n", "summary": "ZZMARKER-SUMMARY",
                      "_src": "Feed de notícias (teste)", "date": "2026-12-19T00:00:00Z"},
                     {"title": "t2", "link": "javascript:alert('ZZMARKER-JS')", "_src": "Feed de notícias (teste)"}],
            "ransomware": [{"victim": "ZZMARKER-VICTIM-legacy"}],
            "ransomware_agg": {"views": {"group": [{"week": "2026-W51", "rows": [{"key": "g1", "n": 4}]}]},
                               "totals": [{"week": "2026-W51", "n": 4}]},
        }

    def test_default_reduced_mode(self):
        out = pp.build_public(self.raw(), CFG)
        txt = json.dumps(out, ensure_ascii=False)
        for m in ("ZZMARKER", "javascript:"):
            self.assertNotIn(m, txt)
        self.assertEqual(out["iocs"], [])
        self.assertEqual(out["news"], [])
        self.assertIsNone(out["ransomware_agg"])
        self.assertNotIn("ransomware", out)
        self.assertEqual(out["sources"]["Fonte IOC (teste)"]["status"], "SUSPENDED")
        self.assertEqual(out["sources"]["Fonte agregada (teste)"]["count"], 0)
        # a URL javascript: da coleta é descartada; as referências são montadas pela política
        self.assertEqual(out["vulns"], [{"cve": "CVE-2026-0001", "_src": "CISA KEV", "prio": "P4",
                                         "prio_reason": "Informativo", "prio_limited_by": ["CVSS (indisponível)"],
                                         "src": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
                                         "ref_cve": "https://www.cve.org/CVERecord?id=CVE-2026-0001"}])

    def test_links_only_and_aggregate(self):
        c = cfg_with(**{"Feed de notícias (teste)": "links_only", "Fonte agregada (teste)": "aggregate", "Fonte IOC (teste)": "full"})
        out = pp.build_public(self.raw(), c)
        txt = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("ZZMARKER", txt)
        self.assertNotIn("javascript:", txt)
        self.assertEqual([n["title"] for n in out["news"]], ["t"])  # o de link javascript: cai inteiro
        self.assertNotIn("summary", out["news"][0])
        self.assertEqual(out["ransomware_agg"]["views"]["group"][0]["rows"][0]["n"], 4)
        self.assertEqual(len(out["iocs"]), 1)

    def test_poisoned_prev_agg_is_dropped(self):
        prev = {"ransomware_agg": {"views": {"group": [
            {"week": "2026-W51", "rows": [{"key": "ZZMARKER-VICTIM-small", "n": 1}, {"key": "g", "n": 5}]}]},
            "totals": [{"week": "2026-W51", "n": 6}]}}
        out = pp.sanitize_prev(prev, cfg_with(**{"Fonte agregada (teste)": "aggregate"}))
        self.assertNotIn("ZZMARKER", json.dumps(out))
        self.assertEqual(out["ransomware_agg"]["views"]["group"], [])

    def test_assert_public_safe(self):
        with self.assertRaises(ValueError):
            pp.assert_public_safe({"a": [{"victim": "x"}]})
        with self.assertRaises(ValueError):
            pp.assert_public_safe({"link": "javascript:alert(1)"})
        with self.assertRaises(ValueError):
            pp.assert_public_safe({"t": "abc ZZMARKER-1"}, extra_markers=("ZZMARKER",))
        self.assertTrue(pp.assert_public_safe({"link": "https://ok.example"}))


class CveReferences(unittest.TestCase):
    RAW = {"generated_at": "2026-12-20T00:00:00Z", "sources": {},
           "vulns": [{"cve": "CVE-2026-1001", "_src": "CISA KEV", "kev": "2026-12-18",
                      "src": "https://nvd.nist.gov/vuln/detail/CVE-2026-1001"},
                     {"cve": "não-é-cve", "_src": "CISA KEV", "src": "https://example.org/x"}]}

    def test_nvd_enabled(self):
        v = pp.build_public(self.RAW, CFG)["vulns"]
        r = {x["cve"]: x for x in v}
        self.assertEqual(r["CVE-2026-1001"]["src"], "https://nvd.nist.gov/vuln/detail/CVE-2026-1001")
        self.assertEqual(r["CVE-2026-1001"]["ref_cve"], "https://www.cve.org/CVERecord?id=CVE-2026-1001")
        self.assertNotIn("ref_cve", r["não-é-cve"])

    def test_nvd_suspended_prefers_cve_org(self):
        v = pp.build_public(self.RAW, cfg_with(**{"NIST NVD": "suspended"}))["vulns"]
        r = {x["cve"]: x for x in v}
        self.assertEqual(r["CVE-2026-1001"]["src"], "https://www.cve.org/CVERecord?id=CVE-2026-1001")


class CisaLinksOnly(unittest.TestCase):
    def test_default_config_publishes_only_links_fields(self):
        raw = {"generated_at": "2026-12-20T00:00:00Z", "sources": {"CISA Advisories": {"status": "LIVE"}},
               "news": [{"title": "Aviso", "link": "https://www.cisa.gov/news-events/x", "date": "2026-12-18T12:00:00Z",
                         "feed": "CISA Advisories", "summary": "ZZMARKER-SUMMARY", "_src": "CISA Advisories",
                         "kind": "news", "br": False, "cats": []},
                        {"title": "Outra", "link": "https://example.org", "_src": "Feed de notícias (teste)"}]}
        out = pp.build_public(raw, CFG)
        self.assertEqual(out["sources"]["CISA Advisories"]["mode"], "links_only")
        self.assertEqual([n["title"] for n in out["news"]], ["Aviso"])
        self.assertNotIn("ZZMARKER", json.dumps(out))


class Enrichment(unittest.TestCase):
    """RC2: cada campo de enriquecimento obedece ao modo da sua própria fonte."""
    REF = "2026-12-20"

    def raw(self):
        return {"generated_at": self.REF + "T00:00:00Z", "sources": {}, "vulns": [
            # KEV recente; só vira P1 pelo EPSS (sem watch, sem ransomware, CVSS < 9)
            {"cve": "CVE-2026-1001", "_src": "CISA KEV", "kev": "2026-12-18", "ransomware": "Unknown",
             "cvss": 7.5, "cvss_ver": "3.1", "pub": "2026-12-01", "epss": 0.91, "pct": 0.99, "epss_date": "2026-12-19",
             "prio": "P1", "prio_reason": "KEV recente + EPSS ≥ 50% (0.91)"},
            # KEV recente; só vira P1 pelo CVSS
            {"cve": "CVE-2026-1002", "_src": "CISA KEV", "kev": "2026-12-18", "cvss": 9.8, "epss": 0.01,
             "pct": 0.2, "epss_date": "2026-12-19"},
            # só NVD; P3 depende do EPSS
            {"cve": "CVE-2026-1003", "_src": "NIST NVD", "cvss": 9.1, "pub": "2026-12-19", "epss": 0.3,
             "pct": 0.9, "epss_date": "2026-12-19"},
            # KEV com ransomware conhecido: P1 sem depender de enriquecimento
            {"cve": "CVE-2026-1004", "_src": "CISA KEV", "kev": "2026-12-19", "ransomware": "Known",
             "cvss": 5.0, "epss": 0.02},
        ]}

    def build(self, **modes):
        return pp.build_public(self.raw(), cfg_with(**modes))

    def by_cve(self, out):
        return {v["cve"]: v for v in out["vulns"]}

    def assertNoFields(self, out, fields):
        txt = json.dumps(out["vulns"], ensure_ascii=False)
        for f in fields:
            self.assertNotIn(f'"{f}"', txt, f"campo {f} vazou")

    def test_all_full(self):
        v = self.by_cve(self.build())
        self.assertEqual((v["CVE-2026-1001"]["prio"], v["CVE-2026-1002"]["prio"], v["CVE-2026-1003"]["prio"],
                          v["CVE-2026-1004"]["prio"]), ("P1", "P1", "P3", "P1"))
        self.assertEqual(v["CVE-2026-1001"]["epss"], 0.91)
        self.assertNotIn("0.91", v["CVE-2026-1001"]["prio_reason"])  # motivo nunca carrega valores

    def test_epss_suspended(self):
        out = self.build(**{"FIRST EPSS": "suspended"})
        self.assertNoFields(out, ("epss", "pct", "epss_date"))
        v = self.by_cve(out)
        self.assertEqual(v["CVE-2026-1001"]["prio"], "P2")
        self.assertEqual(v["CVE-2026-1001"]["prio_limited_by"], ["EPSS (suspenso)"])
        self.assertEqual(v["CVE-2026-1003"]["prio"], "P4")
        self.assertEqual(v["CVE-2026-1003"]["prio_limited_by"], ["EPSS (suspenso)"])
        self.assertEqual(v["CVE-2026-1002"]["prio"], "P1")  # CVSS continua autorizado
        self.assertEqual(v["CVE-2026-1004"]["prio"], "P1")
        for r in out["vulns"]:
            self.assertNotIn("EPSS ≥", r["prio_reason"])
        self.assertEqual(out["public_policy"]["withheld_fields"], {"FIRST EPSS": ["epss", "pct", "epss_date"]})

    def test_nvd_suspended(self):
        out = self.build(**{"NIST NVD": "suspended"})
        v = self.by_cve(out)
        self.assertNotIn("CVE-2026-1003", v)  # registro cuja fonte principal é o NVD some
        self.assertNoFields(out, ("cvss", "cvss_ver", "pub"))
        self.assertEqual(v["CVE-2026-1002"]["prio"], "P2")
        self.assertEqual(v["CVE-2026-1002"]["prio_limited_by"], ["CVSS (suspenso)"])
        self.assertEqual(v["CVE-2026-1001"]["prio"], "P1")  # EPSS autorizado
        for r in out["vulns"]:
            self.assertNotIn("CVSS", r["prio_reason"])

    def test_both_suspended(self):
        out = self.build(**{"NIST NVD": "suspended", "FIRST EPSS": "suspended"})
        self.assertNoFields(out, ("cvss", "cvss_ver", "pub", "epss", "pct", "epss_date"))
        v = self.by_cve(out)
        self.assertEqual(sorted(v), ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1004"])
        self.assertEqual(v["CVE-2026-1001"]["prio_limited_by"], ["EPSS (suspenso)", "CVSS (suspenso)"])
        self.assertEqual(v["CVE-2026-1004"]["prio"], "P1")

    def test_primary_suspended_drops_record_even_with_enrichment_full(self):
        out = self.build(**{"CISA KEV": "suspended"})
        self.assertEqual([r["cve"] for r in out["vulns"]], ["CVE-2026-1003"])

    def test_unavailable_vs_suspended(self):
        raw = self.raw()
        raw["vulns"][0].pop("epss"), raw["vulns"][0].pop("pct"), raw["vulns"][0].pop("epss_date")
        out = pp.build_public(raw, CFG)
        v = self.by_cve(out)["CVE-2026-1001"]
        self.assertEqual((v["prio"], v["prio_limited_by"]), ("P2", ["EPSS (indisponível)"]))

    def test_fallback_prev_with_epss_is_stripped(self):
        prev = self.raw()
        prev["sources"] = {"FIRST EPSS": {"status": "LIVE", "count": 4}}
        out = pp.sanitize_prev(prev, cfg_with(**{"FIRST EPSS": "suspended"}))
        self.assertNoFields(out, ("epss", "pct", "epss_date"))
        self.assertEqual(out["sources"]["FIRST EPSS"]["status"], "SUSPENDED")
        self.assertEqual(self.by_cve(out)["CVE-2026-1001"]["prio"], "P2")  # prio antiga (P1) não é herdada

    def test_old_prio_fields_never_copied(self):
        out = self.build(**{"FIRST EPSS": "suspended"})
        self.assertNotIn("0.91", json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
