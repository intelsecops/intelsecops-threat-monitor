"""E3B — e (dados sintéticos no formato CVE 2.0 do NVD; nada aqui é dado real)."""
import copy
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet, nvd_doc  # noqa: E402

import verify_public as vp  # noqa: E402
from pipeline import nvd as N  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402

import public_policy as pp  # noqa: E402

from pipeline_fakes import cfg_base  # noqa: E402
CFG = cfg_base()
DOCS = os.path.join(ROOT, "docs")


def metric(ver, score, typ="Primary", src="nvd@nist.gov", sev=None, vector=None):
    key = {"4.0": "cvssMetricV40", "3.1": "cvssMetricV31", "3.0": "cvssMetricV30", "2.0": "cvssMetricV2"}[ver]
    d = {"version": ver, "baseScore": score, "vectorString": vector or f"CVSS:{ver}/AV:N/ZZSYN"}
    m = {"source": src, "type": typ, "cvssData": d}
    if ver == "2.0":
        m["baseSeverity"] = sev or "HIGH"
    else:
        d["baseSeverity"] = sev or ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM")
    return key, m


def cve(cid="CVE-2026-70001", metrics=(), configs=None, refs=None, status="Analyzed", pub="2026-12-19T10:00:00.000",
        mod="2026-12-20T09:00:00.000", cwe=("CWE-787",)):
    ms = {}
    for k, m in metrics:
        ms.setdefault(k, []).append(m)
    return {"id": cid, "published": pub, "lastModified": mod, "vulnStatus": status,
            "descriptions": [{"lang": "en", "value": "ZZSYN buffer overflow in example component."}],
            "metrics": ms, "configurations": configs or [], "references": refs or [],
            "weaknesses": [{"description": [{"lang": "en", "value": c} for c in cwe]}]}


def conf(*matches):
    return [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]


def cm(crit, vulnerable=True, **rng):
    return {"vulnerable": vulnerable, "criteria": crit, **rng}


class CvssSelection(unittest.TestCase):
    def test_all_versions_kept_separately(self):
        c = cve(metrics=[metric("4.0", 9.3), metric("3.1", 9.8), metric("3.1", 8.1, "Secondary", "cna@vendor.example"),
                         metric("2.0", 7.5)])
        ms = N.cvss_metrics(c)
        self.assertEqual([(m["ver"], m["score"], m["by"]) for m in ms],
                         [("3.1", 9.8, "NVD"), ("3.1", 8.1, "CNA"), ("4.0", 9.3, "NVD"), ("2.0", 7.5, "NVD")])
        self.assertNotIn("source", json.dumps(ms))               # sem e-mail da fonte

    def test_selection_matches_v3_query_criterion(self):
        sel = N.select_cvss(N.cvss_metrics(cve(metrics=[metric("4.0", 8.7), metric("3.1", 9.8)])))
        self.assertEqual((sel["ver"], sel["score"], sel["by"]), ("3.1", 9.8, "NVD"))

    def test_cna_v3_before_nvd_v4_and_v4_before_v2(self):
        sel = N.select_cvss(N.cvss_metrics(cve(metrics=[metric("4.0", 9.1), metric("3.1", 7.2, "Secondary", "x@y")])))
        self.assertEqual((sel["ver"], sel["by"]), ("3.1", "CNA"))
        sel = N.select_cvss(N.cvss_metrics(cve(metrics=[metric("2.0", 10.0), metric("4.0", 6.9, "Secondary", "x@y")])))
        self.assertEqual(sel["ver"], "4.0")

    def test_missing_cvss_is_none_never_zero(self):
        r = N.extract(cve(metrics=[]))
        self.assertIsNone(r["cvss"])
        self.assertIsNone(r["cvss_all"])

    def test_rejected_cve_is_excluded(self):
        self.assertIsNone(N.extract(cve(status="Rejected", metrics=[metric("3.1", 9.8)])))


class AffectedAndCpe(unittest.TestCase):
    def test_ranges_and_exact_versions(self):
        c = cve(configs=conf(cm("cpe:2.3:a:zzsyn:widget:*:*:*:*:*:*:*:*", versionStartIncluding="2.0",
                                versionEndExcluding="2.4.1"),
                             cm("cpe:2.3:a:zzsyn:widget:1.9.3:*:*:*:*:*:*:*"),
                             cm("cpe:2.3:o:zzsyn:fw:*:*:*:*:*:*:*:*"),
                             cm("cpe:2.3:h:zzsyn:board:-:*:*:*:*:*:*:*"),
                             cm("cpe:2.3:o:other:os:*:*:*:*:*:*:*:*", vulnerable=False)))
        prods, cpes = N.affected(c)
        self.assertEqual(prods[0], {"vendor": "zzsyn", "product": "widget", "versions": ["≥ 2.0 e < 2.4.1", "= 1.9.3"]})
        self.assertEqual(prods[1]["versions"], ["versão não especificada no CPE"])     # nunca "todas as versões"
        self.assertEqual(prods[2]["versions"], ["sem versão aplicável (CPE '-')"])
        self.assertNotIn("other", [p["vendor"] for p in prods])                          # vulnerable: false fica fora
        self.assertEqual(len(cpes), 4)

    def test_cpe_escapes_removed_in_names_and_limits(self):
        many = [cm(f"cpe:2.3:a:zz\\.syn:p{i}:1.{i}:*:*:*:*:*:*:*") for i in range(30)]
        prods, cpes = N.affected(cve(configs=conf(*many)))
        self.assertEqual(prods[0]["vendor"], "zz.syn")
        self.assertEqual(len(prods), N.MAX_PRODUCTS)
        self.assertEqual(len(cpes), N.MAX_CPE)


class References(unittest.TestCase):
    def test_official_refs_only_no_exploit_links(self):
        refs = [{"url": "https://exploit.example/poc", "tags": ["Exploit", "Third Party Advisory"]},
                {"url": "https://blog.example/x", "tags": ["Press/Media Coverage"]},
                {"url": "javascript:alert(1)", "tags": ["Vendor Advisory"]},
                {"url": "https://tp.example/a", "tags": ["Third Party Advisory"]},
                {"url": "https://vendor.example/sa-1", "tags": ["Vendor Advisory", "Patch"]}]
        out = N.references(cve(refs=refs))
        self.assertEqual([r["url"] for r in out], ["https://vendor.example/sa-1", "https://tp.example/a"])
        self.assertEqual(out[0]["tags"], ["Boletim do fabricante", "Correção"])


class RecentCves(unittest.TestCase):
    def doc(self, items, total=None, per=None):
        return {"resultsPerPage": per or len(items), "totalResults": total if total is not None else len(items),
                "vulnerabilities": [{"cve": i} for i in items]}

    def test_three_windows_and_selection_cut(self):
        calls = []
        crit = cve("CVE-2026-70010", metrics=[metric("3.1", 9.8)])
        high_ok = cve("CVE-2026-70011", metrics=[metric("3.1", 7.5)])
        # entrou na consulta "v3 HIGH" pela métrica da CNA, mas a selecionada (NVD 6.5) está abaixo do recorte
        high_cut = cve("CVE-2026-70012", metrics=[metric("3.1", 6.5), metric("3.1", 7.4, "Secondary", "x@y")])

        def get(params):
            calls.append(params)
            if params.get("lastModStartDate"):
                return self.doc([crit])
            return self.doc([crit] if params["cvssV3Severity"] == "CRITICAL" else [high_ok, high_cut])
        recs, st = N.nvd_recent(get, NOW, lambda s: None)
        by = {r["cve"]: r for r in recs}
        self.assertEqual(set(by), {"CVE-2026-70010", "CVE-2026-70011"})
        self.assertEqual(by["CVE-2026-70010"]["rec_in"], ["pub", "mod"])
        self.assertEqual(st["below_cut"], 1)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(r["src"].startswith("https://nvd.nist.gov/vuln/detail/") for r in recs))

    def test_pagination_cap_is_reported(self):
        page = [cve(f"CVE-2026-7{i:04d}", metrics=[metric("3.1", 9.1)]) for i in range(2)]
        recs, st = N.nvd_recent(lambda p: self.doc(page, total=5000, per=2), NOW, lambda s: None, max_pages=2)
        self.assertTrue(st["truncated"])

    def test_vendor_from_cpe_for_nvd_only_records(self):
        c = cve(metrics=[metric("3.1", 9.8)], configs=conf(cm("cpe:2.3:a:zzsyn:widget:1.0:*:*:*:*:*:*:*")))
        recs, _ = N.nvd_recent(lambda p: self.doc([c]), NOW, lambda s: None)
        self.assertEqual((recs[0]["vendor"], recs[0]["product"]), ("zzsyn", "widget"))


class Provenance(unittest.TestCase):
    def test_supplied_derived_calculated_inferred(self):
        kev = N.provenance({"vendor": "Microsoft", "product": "X", "_vendor_from": "kev", "cvss": 9.8, "cvss_by": "NVD",
                            "affected": [{"product": "x"}], "kev": "2026-12-19", "watch": ["Microsoft"], "epss": 0.1}, "CISA KEV")
        self.assertEqual(kev["vendor"], "fornecido:CISA KEV")
        self.assertEqual(kev["versions"], "derivado:CPE (NVD)")
        self.assertEqual(kev["watch"], "inferido:palavras-chave da watchlist")
        self.assertEqual(kev["prio"], "calculado:regra de prioridade v0")
        nvd = N.provenance({"vendor": "zzsyn", "product": "w", "cvss": 7.2, "cvss_by": "CNA"}, "NIST NVD")
        self.assertEqual((nvd["vendor"], nvd["cvss"]), ("derivado:CPE (NVD)", "fornecido:CNA (via NVD)"))
        self.assertNotIn("exploitation", nvd)


class PolicyAndPackage(unittest.TestCase):
    def raw_vuln(self):
        return {"cve": "CVE-2026-70020", "_src": "CISA KEV", "vendor": "Microsoft", "product": "X", "kev": "2026-12-19",
                "cvss": 9.8, "cvss_ver": "3.1", "cvss_by": "NVD", "pub": "2026-12-18", "mod": "2026-12-20",
                "cvss_all": [{"ver": "3.1", "score": 9.8, "by": "NVD", "evil": "x"}],
                "affected": [{"vendor": "microsoft", "product": "x", "versions": ["≥ 8.6.1.0 e < 8.6.2.2"], "z": 1}],
                "cpe": ["cpe:2.3:a:microsoft:x:8.6.1.0:*:*:*:*:*:*:*", "not-a-cpe"],
                "refs": [{"url": "javascript:alert(1)", "tags": ["Boletim do fabricante"]},
                         {"url": "https://vendor.example/sa", "tags": ["Correção"], "x": "y"}],
                "cwe": ["CWE-787", "bad"], "fprov": {"vendor": "fornecido:CISA KEV", "versions": "derivado:CPE (NVD)",
                                                     "epss": "fornecido:FIRST EPSS", "hack": "x"}}

    def build(self, cfg):
        raw = {"generated_at": "2026-12-20T18:07:00Z", "sources": {}, "vulns": [self.raw_vuln()]}
        return pp.build_public(raw, cfg)

    def test_nested_fields_normalized(self):
        v = self.build(CFG)["vulns"][0]
        self.assertEqual(v["cvss_all"], [{"ver": "3.1", "score": 9.8, "by": "NVD"}])
        self.assertEqual(v["affected"][0], {"vendor": "microsoft", "product": "x", "versions": ["≥ 8.6.1.0 e < 8.6.2.2"]})
        self.assertEqual(v["cpe"], ["cpe:2.3:a:microsoft:x:8.6.1.0:*:*:*:*:*:*:*"])
        self.assertEqual(v["refs"], [{"url": "https://vendor.example/sa", "tags": ["Correção"]}])
        self.assertEqual(v["cwe"], ["CWE-787"])
        self.assertEqual(set(v["fprov"]), {"vendor", "versions"})      # sem EPSS no registro: proveniência podada
        self.assertEqual(vp.check_data({**self.build(CFG), "schema_version": pp.SCHEMA_VERSION}, CFG, []), [])

    def test_nvd_withheld_removes_detail_and_its_provenance(self):
        cfg = copy.deepcopy(CFG)
        cfg["publication"]["sources"]["NIST NVD"]["mode"] = "suspended"
        v = self.build(cfg)["vulns"][0]
        for f in pp.ENRICHMENT_FIELDS["NIST NVD"]:
            self.assertNotIn(f, v)
        self.assertNotIn("versions", v.get("fprov", {}))
        self.assertEqual(v["fprov"]["vendor"], "fornecido:CISA KEV")


class EndToEnd(unittest.TestCase):
    def test_generated_package_carries_detail_windows_and_consistent_cvss(self):
        doc = nvd_doc()
        for i, it in enumerate(doc["vulnerabilities"]):
            it["cve"]["metrics"]["cvssMetricV40"] = [{"source": "nvd@nist.gov", "type": "Primary",
                                                      "cvssData": {"version": "4.0", "baseScore": 8.0, "baseSeverity": "HIGH"}}]
            it["cve"]["lastModified"] = NOW.date().isoformat() + "T11:00:00.000"
            it["cve"]["configurations"] = conf(cm(f"cpe:2.3:a:zzsyn:prod{i}:*:*:*:*:*:*:*:*", versionEndExcluding="3.2"))
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        out = os.path.join(d, "site")
        R.generate(CFG, DOCS, os.path.join(d, "state"), out, None, now=NOW,
                   fetcher=Fetcher(opener=FakeNet(nvd=doc), sleep=lambda s: None), run_id="1")
        data = json.load(open(os.path.join(out, "data.json")))
        nv = [v for v in data["vulns"] if v["_src"] == "NIST NVD"]
        self.assertTrue(nv)
        for v in nv:
            self.assertEqual((v["cvss"], v["cvss_ver"]), (9.8, "3.1"))          # selecionada = critério v3
            self.assertIn({"ver": "4.0", "score": 8.0, "sev": "HIGH", "by": "NVD"}, v["cvss_all"])
            self.assertEqual(v["affected"][0]["versions"], ["< 3.2"])
            self.assertEqual(v["fprov"]["vendor"], "derivado:CPE (NVD)")
            self.assertEqual(v["mod"], NOW.date().isoformat())
            self.assertIn("pub", v["rec_in"])
        rc = data["config"]["recent"]
        self.assertEqual((rc["pub_days"], rc["mod_days"], rc["kev_days"], rc["min_cvss"]), (3, 3, 7, 7.0))
        kev = [v for v in data["vulns"] if v["_src"] == "CISA KEV" and v.get("vendor")]
        self.assertTrue(all(v["fprov"]["vendor"] == "fornecido:CISA KEV" for v in kev))


if __name__ == "__main__":
    unittest.main()
