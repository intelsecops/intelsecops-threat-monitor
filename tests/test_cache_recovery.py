"""E3 — cache não confiável: perda total do cache, recuperação pelo site publicado, geração construída ×
publicada, reexecuções, falha de deploy e de verificação. Sem rede externa (servidor HTTP local)."""
import functools
import hashlib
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
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet  # noqa: E402

from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.recover import RecoveryError, bootstrap_from_site, published_target  # noqa: E402
from pipeline.state import StateStore  # noqa: E402

import public_policy as pp  # noqa: E402

CFG = R.load_cfg()
DOCS = os.path.join(ROOT, "docs")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class Recovery(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state")
        self.net = FakeNet()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def gen(self, now, out, run_id="1", attempt=None):
        return R.generate(CFG, DOCS, self.state, out, os.path.join(self.state, "history"), now=now,
                          fetcher=Fetcher(opener=self.net, sleep=lambda s: None), run_id=run_id, attempt=attempt)

    def serve(self, root):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=root))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/"

    def store(self, now=NOW):
        return StateStore(self.state, now, public_check=pp.assert_public_safe)

    def publish(self, out, m):
        """Simula deploy + verificação bem-sucedidos."""
        site = os.path.join(self.d, "site-" + m["generation_id"])
        shutil.copytree(out, site)
        url = self.serve(site)
        self.store().mark_published(m["generation_id"], url)
        return site, url

    def test_total_cache_loss_recovers_from_published_site(self):
        out = os.path.join(self.d, "o1")
        m1 = self.gen(NOW, out)
        site, url = self.publish(out, m1)
        shutil.rmtree(self.state)                                     # perda integral do cache
        st = bootstrap_from_site(self.store(NOW + timedelta(minutes=15)), url)
        self.assertEqual(st["generation_id"], m1["generation_id"])
        self.assertEqual(self.store().published()["generation_id"], m1["generation_id"])
        calls = len(self.net.calls)
        self.gen(NOW + timedelta(minutes=15), os.path.join(self.d, "o2"), run_id="2")
        self.assertNotIn("known_exploited", " ".join(self.net.calls[calls:]))   # KEV ainda no prazo: reaproveitado
        status = json.load(open(os.path.join(self.d, "o2", "status.json")))
        self.assertEqual(status["last_verified_publication"]["generation_id"], m1["generation_id"])
        aud = [json.loads(x)["event"] for x in open(os.path.join(self.state, "audit.jsonl"))]
        self.assertIn("state_bootstrapped_from_site", aud)

    def test_bootstrap_skipped_when_state_is_valid(self):
        out = os.path.join(self.d, "o1")
        m1 = self.gen(NOW, out)
        _, url = self.publish(out, m1)
        self.assertIsNone(bootstrap_from_site(self.store(), url))

    def test_bootstrap_refuses_tampered_or_forbidden_package(self):
        out = os.path.join(self.d, "o1")
        m1 = self.gen(NOW, out)
        site, url = self.publish(out, m1)
        shutil.rmtree(self.state)
        with open(os.path.join(site, "data.json"), "a") as fh:
            fh.write(" ")
        with self.assertRaises(RecoveryError):
            bootstrap_from_site(self.store(), url)
        # conteúdo proibido com hashes recalculados no status e no manifesto: a barreira da política recusa
        data = json.load(open(os.path.join(out, "data.json")))
        data["ransomware"] = [{"victim": "ZZMARKER-VITIMA"}]
        raw = json.dumps(data).encode()
        open(os.path.join(site, "data.json"), "wb").write(raw)
        sha = hashlib.sha256(raw).hexdigest()
        st = json.load(open(os.path.join(site, "status.json")))
        st["integrity"]["data_sha256"] = sha
        json.dump(st, open(os.path.join(site, "status.json"), "w"))
        man = json.load(open(os.path.join(site, "manifest.json")))
        man["files"]["data.json"]["sha256"] = sha
        json.dump(man, open(os.path.join(site, "manifest.json"), "w"))
        with self.assertRaises(RecoveryError) as cm:
            bootstrap_from_site(self.store(), url)
        self.assertIn("reprovado", str(cm.exception))
        self.assertIsNone(self.store().load_current()[0])

    def test_site_down_does_not_block_generation(self):
        with self.assertRaises(RecoveryError):
            bootstrap_from_site(self.store(), "http://127.0.0.1:9/")
        m = self.gen(NOW, os.path.join(self.d, "o1"))                   # coleta completa, sem estado anterior
        self.assertTrue(m["generation_id"])

    def test_deploy_or_verification_failure_keeps_published_generation(self):
        o1, o2 = os.path.join(self.d, "o1"), os.path.join(self.d, "o2")
        m1 = self.gen(NOW, o1)
        self.publish(o1, m1)
        m2 = self.gen(NOW + timedelta(minutes=61), o2, run_id="2")        # construída, deploy/verificação falhou
        cur, _ = self.store(NOW + timedelta(minutes=61)).load_current()
        self.assertEqual(cur["generation_id"], m2["generation_id"])        # construída
        self.assertEqual(published_target(self.store()), m1["generation_id"])   # publicada
        rb = os.path.join(self.d, "rb")
        code = R.main(["--state", self.state, "--out", rb, "--rollback-published"])
        self.assertEqual(code, 0)
        self.assertEqual(json.load(open(os.path.join(rb, "status.json")))["generation_id"], m1["generation_id"])
        o3 = os.path.join(self.d, "o3")
        self.gen(NOW + timedelta(minutes=122), o3, run_id="3")
        self.assertEqual(json.load(open(os.path.join(o3, "status.json")))["last_verified_publication"]["generation_id"],
                         m1["generation_id"])

    def test_rollback_published_without_publication_is_refused(self):
        self.gen(NOW, os.path.join(self.d, "o1"))
        self.assertEqual(R.main(["--state", self.state, "--out", os.path.join(self.d, "rb"), "--rollback-published"]),
                         R.EXIT_NO_PUBLICATION)

    def test_reruns_of_same_workflow_get_distinct_generations(self):
        a = self.gen(NOW, os.path.join(self.d, "a"), run_id="555", attempt="1")
        b = self.gen(NOW, os.path.join(self.d, "b"), run_id="555", attempt="2")
        self.assertNotEqual(a["generation_id"], b["generation_id"])
        snaps = self.store().snapshots()
        self.assertIn(a["generation_id"], snaps)
        self.assertIn(b["generation_id"], snaps)
        runs = [json.loads(x) for x in open(os.path.join(self.state, "runs.jsonl"))]
        self.assertEqual([r["run_attempt"] for r in runs], ["1", "2"])

    def test_redundant_trigger_skips_fresh_generation(self):
        """E3B: o disparo redundante só é ignorado com PUBLICAÇÃO VERIFICADA recente (não basta gerar)."""
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        m = R.generate(CFG, DOCS, self.state, os.path.join(self.d, "o1"), None, now=now,
                       fetcher=Fetcher(opener=self.net, sleep=lambda s: None), run_id="9")
        StateStore(self.state, now, public_check=pp.assert_public_safe).mark_published(m["generation_id"], "http://x/")
        out = os.path.join(self.d, "o2")
        self.assertEqual(R.main(["--state", self.state, "--out", out, "--skip-if-fresh-min", "20"]), R.EXIT_SKIPPED)
        self.assertFalse(os.path.exists(out))

    def test_failed_collection_never_advances_last_success(self):
        o1 = os.path.join(self.d, "o1")
        self.gen(NOW, o1)
        before = json.load(open(os.path.join(o1, "data.json")))["sources"]["CISA KEV"]["last_success"]
        from pipeline_fakes import http_error
        self.net = FakeNet({"https://www.cisa.gov/sites": lambda r: http_error(r.full_url, 503)})
        o2 = os.path.join(self.d, "o2")
        self.gen(NOW + timedelta(minutes=61), o2, run_id="2")
        s = json.load(open(os.path.join(o2, "data.json")))["sources"]["CISA KEV"]
        self.assertEqual((s["status"], s["last_success"], s["fetched_at"]), ("STALE", before, before))
        self.assertNotEqual(s["last_attempt"], before)


if __name__ == "__main__":
    unittest.main()
