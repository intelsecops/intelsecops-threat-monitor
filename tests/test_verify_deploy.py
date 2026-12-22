"""OPS-003 — verificação pós-deploy contra servidor HTTP local (simula Pages e atraso de CDN)."""
import functools
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

os.environ["INTELSECOPS_SIMULACAO"] = "1"   # simula falhas de verificação: nada de anotações no Actions

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet  # noqa: E402

import verify_deploy as vd  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.state import StateStore  # noqa: E402


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class VerifyDeploy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.pkg = os.path.join(cls.d, "pkg")
        cls.m = R.generate(R.load_cfg(), os.path.join(ROOT, "docs"), os.path.join(cls.d, "state"), cls.pkg, None,
                           now=NOW, fetcher=Fetcher(opener=FakeNet(), sleep=lambda s: None))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def serve(self, root):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=root))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/"

    def site_copy(self):
        site = tempfile.mkdtemp(dir=self.d)
        shutil.copytree(self.pkg, site, dirs_exist_ok=True)
        return site

    def test_verified_and_marked_published(self):
        url = self.serve(self.site_copy())
        res = vd.verify(url, self.m["generation_id"], self.pkg, attempts=1, sleep=lambda s: None)
        self.assertTrue(res["ok"], res)
        st = StateStore(os.path.join(self.d, "state"), NOW)
        st.mark_published(self.m["generation_id"], url)
        self.assertEqual(st.published()["generation_id"], self.m["generation_id"])

    def test_cdn_delay_old_generation_then_new(self):
        site = self.site_copy()
        stp = os.path.join(site, "status.json")
        good = open(stp).read()
        st = json.loads(good)
        st["generation_id"] = "ANTIGA"
        open(stp, "w").write(json.dumps(st))
        url = self.serve(site)
        calls = []

        def sleep(s):
            calls.append(s)
            open(stp, "w").write(good)      # a CDN "atualiza" durante a espera
        res = vd.verify(url, self.m["generation_id"], self.pkg, attempts=3, wait=5, sleep=sleep)
        self.assertTrue(res["ok"], res)
        self.assertEqual((res["attempt"], calls), (2, [5]))

    def test_divergent_file_fails(self):
        site = self.site_copy()
        with open(os.path.join(site, "app.js"), "a") as fh:
            fh.write("//alterado")
        res = vd.verify(self.serve(site), self.m["generation_id"], self.pkg, attempts=1, sleep=lambda s: None)
        self.assertEqual((res["ok"], res["code"]), (False, 1))
        self.assertIn("app.js", res["reason"])

    def test_unreachable_site_is_not_verified(self):
        res = vd.verify("http://127.0.0.1:9/", self.m["generation_id"], self.pkg, attempts=2, wait=1, sleep=lambda s: None)
        self.assertEqual((res["ok"], res["code"]), (False, 2))

    def test_never_converging_generation_fails(self):
        site = self.site_copy()
        stp = os.path.join(site, "status.json")
        st = json.load(open(stp))
        st["generation_id"] = "ANTIGA"
        json.dump(st, open(stp, "w"))
        res = vd.verify(self.serve(site), self.m["generation_id"], self.pkg, attempts=2, wait=1, sleep=lambda s: None)
        self.assertEqual(res["code"], 1)
        self.assertIn("atraso de CDN", res["reason"])


if __name__ == "__main__":
    unittest.main()
