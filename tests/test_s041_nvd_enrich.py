"""Sprint 04.1 — correção da revisão no enriquecimento do NVD: cache × cota, validade, revalidação, falhas."""
import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet, Resp, http_error  # noqa: E402

import test_e3b_data as T  # noqa: E402
from pipeline import nvd as N  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher, FetchError  # noqa: E402

import public_policy as pp  # noqa: E402

CFG = R.load_cfg()


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def cached(cve, score=9.8, age_h=1, **extra):
    d = {"cve": cve, "cvss": score, "cvss_ver": "3.1", "cvss_by": "NVD",
         "cvss_all": [{"ver": "3.1", "score": score, "by": "NVD"}], "pub": "2026-12-01", "mod": "2026-12-02",
         "affected": [{"vendor": "zzsyn", "product": "p", "versions": ["< 1.0"]}]}
    if age_h is not None:
        d["nvd_at"] = iso(NOW - timedelta(hours=age_h))
    d.update(extra)
    return d


class Getter:
    def __init__(self, fail=None, score=9.8, versions="< 2.0"):
        self.calls, self.fail, self.score, self.versions = [], fail, score, versions

    def __call__(self, params):
        cve = params["cveId"]
        self.calls.append(cve)
        if self.fail:
            raise self.fail
        c = T.cve(cve, metrics=[T.metric("3.1", self.score)],
                  configs=T.conf(T.cm("cpe:2.3:a:zzsyn:p:*:*:*:*:*:*:*:*", versionEndExcluding=self.versions.split()[-1])))
        return {"vulnerabilities": [{"cve": c}]}


class Enrichment(unittest.TestCase):
    def run_(self, cves, prev, g, limit):
        return N.nvd_detail_many(g, cves, lambda s: None, limit=limit, prev=prev, now=NOW)

    def test_ghost_case_quota_does_not_drop_valid_cache(self):
        g = Getter()
        info, st = self.run_(["CVE-1", "CVE-2", "CVE-3"], {"CVE-3": cached("CVE-3")}, g, limit=1)
        self.assertEqual(set(info), {"CVE-1", "CVE-3"})            # CVE-3 do cache, apesar da cota esgotada
        self.assertEqual(g.calls, ["CVE-1"])
        self.assertEqual((st["reused"], st["fetched"], st["missing"]), (1, 1, 1))
        self.assertFalse(info["CVE-3"]["nvd_stale"])
        self.assertEqual(info["CVE-3"]["nvd_at"], cached("CVE-3")["nvd_at"])   # data ORIGINAL, não "agora"

    def test_zero_quota_still_reuses_everything_valid(self):
        prev = {c: cached(c) for c in ("CVE-1", "CVE-2")}
        info, st = self.run_(["CVE-1", "CVE-2"], prev, Getter(), limit=0)
        self.assertEqual(set(info), {"CVE-1", "CVE-2"})
        self.assertEqual(st["reused"], 2)

    def test_auth_failure_stops_queries_keeps_cache(self):
        g = Getter(fail=FetchError("auth", "HTTP 403"))
        prev = {"CVE-3": cached("CVE-3"), "CVE-4": cached("CVE-4", age_h=200)}
        info, st = self.run_(["CVE-1", "CVE-2", "CVE-3", "CVE-4"], prev, g, limit=10)
        self.assertEqual(g.calls, ["CVE-1"])                        # para no 1º erro de autenticação
        self.assertEqual(st["stopped"], "auth")
        self.assertIn("CVE-3", info)
        self.assertTrue(info["CVE-4"]["nvd_stale"])                 # vencido, não revalidado, marcado

    def test_rate_limit_stops_queries_keeps_cache(self):
        g = Getter(fail=FetchError("rate_limit", "HTTP 429"))
        info, st = self.run_(["CVE-1", "CVE-3"], {"CVE-3": cached("CVE-3")}, g, limit=10)
        self.assertEqual((st["stopped"], list(info)), ("rate_limit", ["CVE-3"]))

    def test_other_errors_do_not_stop(self):
        class Flaky(Getter):
            def __call__(self, params):
                if params["cveId"] == "CVE-1":
                    self.calls.append("CVE-1")
                    raise FetchError("timeout", "x")
                return super().__call__(params)
        info, st = self.run_(["CVE-1", "CVE-2"], {}, Flaky(), limit=5)
        self.assertEqual(list(info), ["CVE-2"])
        self.assertIsNone(st["stopped"])

    def test_expired_detail_is_revalidated_and_changes_applied(self):
        prev = {"CVE-9": cached("CVE-9", score=7.5, age_h=N.DETAIL_TTL_H + 5)}
        info, st = self.run_(["CVE-9"], prev, Getter(score=9.1, versions="< 3.0"), limit=1)
        r = info["CVE-9"]
        self.assertEqual((r["cvss"], r["affected"][0]["versions"]), (9.1, ["< 3.0"]))   # CVSS e versões novos
        self.assertEqual(r["nvd_at"], iso(NOW))
        self.assertEqual((st["revalidated"], st["changed"]), (1, 1))

    def test_new_before_revalidation_and_oldest_first(self):
        prev = {"CVE-A": cached("CVE-A", age_h=200), "CVE-B": cached("CVE-B", age_h=400)}
        g = Getter()
        self.run_(["CVE-A", "CVE-B", "CVE-N"], prev, g, limit=2)
        self.assertEqual(g.calls, ["CVE-N", "CVE-B"])                # novo primeiro; depois o mais velho

    def test_expired_without_quota_is_stale_then_dropped(self):
        prev = {"CVE-S": cached("CVE-S", age_h=N.DETAIL_TTL_H + 1), "CVE-X": cached("CVE-X", age_h=N.DETAIL_MAX_STALE_H + 1),
                "CVE-L": cached("CVE-L", age_h=None)}                 # legado: sem data da consulta
        info, st = self.run_(["CVE-S", "CVE-X", "CVE-L"], prev, Getter(), limit=0)
        self.assertTrue(info["CVE-S"]["nvd_stale"])
        self.assertNotIn("CVE-X", info)
        self.assertNotIn("CVE-L", info)                               # sem data não é apresentado como válido
        self.assertEqual((st["stale_kept"], st["expired_dropped"]), (1, 2))


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "state")

    def gen(self, net, now, rid):
        out = os.path.join(self.d, "o" + rid)
        R.generate(CFG, os.path.join(ROOT, "docs"), self.state, out, None, now=now,
                   fetcher=Fetcher(opener=net, sleep=lambda s: None), run_id=rid)
        return json.load(open(os.path.join(out, "data.json")))

    def kev_detail_net(self, overrides=None):
        def detail(req):
            cve = req.full_url.split("cveId=")[1].split("&")[0]
            return Resp({"vulnerabilities": [{"cve": T.cve(cve, metrics=[T.metric("3.1", 8.8)])}]})
        o = {"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=": detail}
        o.update(overrides or {})
        return FakeNet(o)

    def test_enrichment_survives_rate_limit_with_original_date(self):
        d1 = self.gen(self.kev_detail_net(), NOW, "1")
        kev1 = {v["cve"]: v for v in d1["vulns"] if v["_src"] == "CISA KEV"}
        self.assertTrue(all(v.get("nvd_at") == iso(NOW) and v["nvd_stale"] is False for v in kev1.values()))
        rl = {"https://services.nvd.nist.gov": lambda r: http_error(r.full_url, 429, {"Retry-After": "1"})}
        d2 = self.gen(FakeNet(rl), NOW + timedelta(hours=2), "2")
        kev2 = {v["cve"]: v for v in d2["vulns"] if v["_src"] == "CISA KEV"}
        for c, v in kev1.items():
            self.assertEqual((kev2[c].get("cvss"), kev2[c].get("nvd_at")), (v["cvss"], v["nvd_at"]))   # nada perdido

    def test_after_ttl_and_quota_failure_marked_stale(self):
        self.gen(self.kev_detail_net(), NOW, "1")
        rl = {"https://services.nvd.nist.gov": lambda r: http_error(r.full_url, 429, {"Retry-After": "1"})}
        d2 = self.gen(FakeNet(rl), NOW + timedelta(hours=N.DETAIL_TTL_H + 2), "2")
        kev = [v for v in d2["vulns"] if v["_src"] == "CISA KEV" and v.get("cvss") is not None]
        self.assertTrue(kev and all(v["nvd_stale"] is True and v["nvd_at"] == iso(NOW) for v in kev))

    def test_nvd_suspended_withholds_freshness_fields(self):
        cfg = copy.deepcopy(CFG)
        cfg["publication"]["sources"]["NIST NVD"]["mode"] = "suspended"
        raw = {"generated_at": "2026-12-20T18:07:00Z", "sources": {},
               "vulns": [{"cve": "CVE-2026-1", "_src": "CISA KEV", "cvss": 9.8, "nvd_at": iso(NOW), "nvd_stale": "x"}]}
        v = pp.build_public(raw, cfg)["vulns"][0]
        self.assertNotIn("nvd_at", v)
        self.assertNotIn("nvd_stale", v)
        v = pp.build_public(raw, CFG)["vulns"][0]
        self.assertIs(v["nvd_stale"], False)                            # normalizado para booleano


if __name__ == "__main__":
    unittest.main()
