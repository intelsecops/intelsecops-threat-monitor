"""E3C — validação pré-produção (item 8 do Ghost): 13 cenários ponta a ponta, todos SIMULADOS (rede falsa,
servidor HTTP local). O que depende de execução real está em governance/SPRINT-03-entrega-3c.md §6."""
import functools
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from datetime import timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet, http_error  # noqa: E402

import recovery_alert as RA  # noqa: E402
import verify_deploy as vd  # noqa: E402
from pipeline import package as pk  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.recover import bootstrap_from_site  # noqa: E402
from pipeline.state import LockBusy, StateStore  # noqa: E402

import public_policy as pp  # noqa: E402

CFG = R.load_cfg()
KEV = "https://www.cisa.gov/sites"
NVD = "https://services.nvd.nist.gov"
EPSS = "https://api.first.org"
ADV = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
ENABLED = ("CISA KEV", "NIST NVD", "FIRST EPSS", "CISA Advisories")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def template_docs(dest):
    shutil.copytree(os.path.join(ROOT, "docs"), dest)
    for g in ("data.json", "status.json", "manifest.json"):
        if os.path.exists(os.path.join(dest, g)):
            os.remove(os.path.join(dest, g))
    return dest


class PreProduction(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.docs = template_docs(os.path.join(self.d, "docs"))     # distribuição limpa: sem dados anteriores
        self.state = os.path.join(self.d, "state")
        self.n = 0

    def gen(self, net=None, now=NOW, **kw):
        self.n += 1
        out = os.path.join(self.d, f"o{self.n}")
        m = R.generate(CFG, self.docs, self.state, out, None, now=now,
                       fetcher=Fetcher(opener=net or FakeNet(), sleep=lambda s: None), run_id=str(self.n), **kw)
        return m, out

    def data(self, out):
        return json.load(open(os.path.join(out, "data.json")))

    def store(self, now=NOW):
        return StateStore(self.state, now, public_check=pp.assert_public_safe)

    def serve(self, root):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=root))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/"

    def publish(self, m, out, now):
        site = os.path.join(self.d, "site-" + m["generation_id"])
        shutil.copytree(out, site)
        url = self.serve(site)
        res = vd.verify(url, m["generation_id"], out, attempts=1, wait=0)
        self.assertTrue(res["ok"], res)
        vd.record(res, m["generation_id"], url, self.state)
        return url, site

    # 1 e 2
    def test_01_02_first_run_without_cache_and_without_previous_data(self):
        self.assertFalse(os.path.exists(self.state))
        self.assertFalse(os.path.exists(os.path.join(self.docs, "data.json")))
        m, out = self.gen()
        self.assertEqual(pk.verify_package(out, CFG, ["ZZMARKER"]), [])
        st = json.load(open(os.path.join(out, "status.json")))
        self.assertIsNone(st.get("last_verified_publication"))

    # 3
    def test_03_all_sources_available(self):
        m, out = self.gen()
        src = self.data(out)["sources"]
        self.assertEqual({n: src[n]["status"] for n in ENABLED},
                         {"CISA KEV": "LIVE", "NIST NVD": "LIVE", "FIRST EPSS": "LIVE", "CISA Advisories": "LIVE"})
        self.assertTrue(all(s["status"] == "SUSPENDED" for n, s in src.items() if n not in ENABLED))

    # 4
    def test_04_single_source_unavailable(self):
        net = FakeNet({ADV: lambda r: http_error(r.full_url, 503)})
        m, out = self.gen(net)
        src = self.data(out)["sources"]
        self.assertEqual(src["CISA Advisories"]["status"], "UNAVAILABLE")
        self.assertEqual(src["CISA KEV"]["status"], "LIVE")
        self.assertEqual(pk.verify_package(out, CFG), [])

    # 5
    def test_05_all_sources_unavailable_keeps_previous_publication(self):
        m1, out1 = self.gen()
        url, _ = self.publish(m1, out1, NOW)
        bad = FakeNet({p: (lambda r: http_error(r.full_url, 500)) for p in (KEV, NVD, EPSS, ADV)})
        with self.assertRaises(R.PipelineAbort) as cm:
            self.gen(bad, now=NOW + timedelta(hours=49))      # tudo expirado: nada utilizável
        self.assertEqual(cm.exception.code, R.EXIT_NO_DATA)
        self.assertEqual(self.store(NOW + timedelta(hours=49)).published()["generation_id"], m1["generation_id"])

    # 6
    def test_06_stale_data_marked_not_current(self):
        self.gen()
        bad = FakeNet({KEV: lambda r: http_error(r.full_url, 500)})
        m, out = self.gen(bad, now=NOW + timedelta(minutes=95))
        s = self.data(out)["sources"]["CISA KEV"]
        self.assertEqual(s["status"], "STALE")
        self.assertEqual(s["last_success"][:16], NOW.strftime("%Y-%m-%dT%H:%M"))   # sucesso não avança

    # 7
    def test_07_valid_empty_response(self):
        net = FakeNet(kev={"catalogVersion": "x", "dateReleased": NOW.isoformat(), "count": 0, "vulnerabilities": []})
        m, out = self.gen(net)
        s = self.data(out)["sources"]["CISA KEV"]
        self.assertEqual((s["status"], s["count"]), ("EMPTY", 0))

    # 8
    def test_08_publication_failure_keeps_last_verified_and_does_not_skip(self):
        m1, out1 = self.gen()
        self.publish(m1, out1, NOW)
        m2, out2 = self.gen(now=NOW + timedelta(minutes=30))           # deploy falhou: nada verificado
        self.assertEqual(self.store(NOW + timedelta(minutes=45)).published()["generation_id"], m1["generation_id"])
        skip, info = R.should_skip(self.store(NOW + timedelta(minutes=45)), 20)
        self.assertFalse(skip)
        self.assertEqual(info["built_not_published"], m2["generation_id"])

    # 9
    def test_09_recovery_failure_raises_final_alert(self):
        m1, out1 = self.gen()
        self.assertEqual(R.main(["--state", self.state, "--out", os.path.join(self.d, "rb"), "--rollback-published"]),
                         R.EXIT_NO_PUBLICATION)
        crit, msg = RA.decide("failure", "failure", "skipped", "skipped", str(R.EXIT_NO_PUBLICATION))
        self.assertTrue(crit)
        self.assertIn("publicação válida anterior", msg)

    # 10
    def test_10_total_cache_loss_recovers_from_site(self):
        m1, out1 = self.gen()
        url, _ = self.publish(m1, out1, NOW)
        shutil.rmtree(self.state)
        bootstrap_from_site(self.store(NOW + timedelta(minutes=5)), url)
        self.assertEqual(self.store(NOW + timedelta(minutes=5)).published()["generation_id"], m1["generation_id"])
        m2, out2 = self.gen(now=NOW + timedelta(minutes=10))
        self.assertEqual(json.load(open(os.path.join(out2, "status.json")))["last_verified_publication"]["generation_id"],
                         m1["generation_id"])

    # 11
    def test_11_processing_restart_lock_and_takeover(self):
        self.gen()
        s = self.store(NOW + timedelta(minutes=30))
        s.acquire("execucao-interrompida")
        with self.assertRaises(LockBusy):
            self.gen(now=NOW + timedelta(minutes=31))
        m, out = self.gen(now=NOW + timedelta(minutes=30 + 46))       # trava velha assumida e auditada
        self.assertEqual(pk.verify_package(out, CFG), [])
        evs = [json.loads(x)["event"] for x in open(os.path.join(self.state, "audit.jsonl"))]
        self.assertIn("lock_takeover", evs)

    # 12
    def test_12_incomplete_generation_is_not_published_nor_persisted(self):
        m1, out1 = self.gen()
        before = open(os.path.join(self.state, "current.json")).read()
        os.remove(os.path.join(self.docs, "app.js"))                  # modelo incompleto
        with self.assertRaises(Exception):
            self.gen(now=NOW + timedelta(minutes=30))
        self.assertEqual(open(os.path.join(self.state, "current.json")).read(), before)

    # 13
    def test_13_previous_publication_still_valid_skips_redundant(self):
        m1, out1 = self.gen()
        self.publish(m1, out1, NOW)
        skip, info = R.should_skip(self.store(NOW + timedelta(minutes=15)), 20)
        self.assertTrue(skip)
        self.assertEqual(info["published_generation"], m1["generation_id"])


if __name__ == "__main__":
    unittest.main()
