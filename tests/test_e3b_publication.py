"""E3B — correções da revisão: (2) disparo redundante decide pela última PUBLICAÇÃO VERIFICADA; (3) verificação
independente da publicação recuperada, estado atualizado só após sucesso, auditoria, alerta crítico e trava
contra ciclos de recuperação. Sem rede externa (servidor HTTP local)."""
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

from pipeline_fakes import NOW, FakeNet  # noqa: E402

import verify_deploy as vd  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.recover import MAX_RECOVERIES, RECOVERY_WINDOW_H, bootstrap_from_site  # noqa: E402
from pipeline.state import StateStore  # noqa: E402

import public_policy as pp  # noqa: E402

CFG = R.load_cfg()
DOCS = os.path.join(ROOT, "docs")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "state")
        self.net = FakeNet()
        self.n = 0

    def store(self, now=NOW):
        return StateStore(self.state, now, public_check=pp.assert_public_safe)

    def gen(self, now):
        self.n += 1
        out = os.path.join(self.d, f"o{self.n}")
        m = R.generate(CFG, DOCS, self.state, out, None, now=now,
                       fetcher=Fetcher(opener=self.net, sleep=lambda s: None), run_id=str(self.n))
        return m, out

    def serve(self, root):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=root))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/"

    def events(self):
        p = os.path.join(self.state, "audit.jsonl")
        return [json.loads(x) for x in open(p)] if os.path.exists(p) else []


class RedundantTrigger(Base):
    def test_recent_generation_with_failed_deploy_does_not_skip(self):
        m1, _ = self.gen(NOW - timedelta(minutes=95))
        self.store(NOW - timedelta(minutes=90)).mark_published(m1["generation_id"], "http://x/")
        m2, _ = self.gen(NOW - timedelta(minutes=5))                 # gerada; deploy falhou (nada marcado)
        skip, info = R.should_skip(self.store(NOW), 20)
        self.assertFalse(skip, info)
        self.assertEqual(info["published_generation"], m1["generation_id"])
        self.assertEqual(info["built_not_published"], m2["generation_id"])

    def test_recent_generation_with_failed_post_deploy_verification_does_not_skip(self):
        m1, _ = self.gen(NOW - timedelta(minutes=95))
        self.store(NOW - timedelta(minutes=90)).mark_published(m1["generation_id"], "http://x/")
        m2, _ = self.gen(NOW - timedelta(minutes=5))
        vd.record({"ok": False, "code": 1, "reason": "SHA-256 publicado diverge"}, m2["generation_id"], "http://x/",
                  self.state)
        self.assertEqual(self.store(NOW).published()["generation_id"], m1["generation_id"])   # não muda
        skip, _ = R.should_skip(self.store(NOW), 20)
        self.assertFalse(skip)
        self.assertIn("publication_verification_failed", [e["event"] for e in self.events()])

    def test_no_previous_publication_does_not_skip(self):
        self.gen(NOW - timedelta(minutes=2))
        skip, info = R.should_skip(self.store(NOW), 20)
        self.assertFalse(skip)
        self.assertIn("sem publicação verificada", info["reason"])

    def test_recent_valid_publication_skips(self):
        m, _ = self.gen(NOW - timedelta(minutes=8))
        self.store(NOW - timedelta(minutes=6)).mark_published(m["generation_id"], "http://x/")
        skip, info = R.should_skip(self.store(NOW), 20)
        self.assertTrue(skip, info)
        self.assertIsNone(info["built_not_published"])

    def test_old_valid_publication_does_not_skip(self):
        m, _ = self.gen(NOW - timedelta(minutes=40))
        self.store(NOW - timedelta(minutes=38)).mark_published(m["generation_id"], "http://x/")
        self.assertFalse(R.should_skip(self.store(NOW), 20)[0])

    def test_publication_record_with_tampered_snapshot_does_not_skip(self):
        m, _ = self.gen(NOW - timedelta(minutes=5))
        self.store(NOW - timedelta(minutes=4)).mark_published(m["generation_id"], "http://x/")
        p = os.path.join(self.state, "snapshots", m["generation_id"] + ".json")
        st = json.load(open(p))
        st["generated_at"] = "2026-12-20T23:59:59Z"
        json.dump(st, open(p, "w"))
        self.assertFalse(R.should_skip(self.store(NOW), 20)[0])

    def test_total_cache_loss_does_not_skip_until_site_recovered(self):
        m, out = self.gen(NOW - timedelta(minutes=10))
        site = os.path.join(self.d, "site")
        shutil.copytree(out, site)
        url = self.serve(site)
        self.store(NOW - timedelta(minutes=9)).mark_published(m["generation_id"], url)
        shutil.rmtree(self.state)                                     # perda integral do cache
        self.assertFalse(R.should_skip(self.store(NOW), 20)[0])
        bootstrap_from_site(self.store(NOW), url)                    # site publicado verificável e recente
        self.assertTrue(R.should_skip(self.store(NOW), 20)[0])


class RecoveryVerification(Base):
    def published_setup(self):
        m1, out1 = self.gen(NOW - timedelta(minutes=60))
        self.store(NOW - timedelta(minutes=58)).mark_published(m1["generation_id"], "http://x/")
        m2, _ = self.gen(NOW - timedelta(minutes=5))                 # deploy ok, verificação falhou
        return m1, out1, m2

    def test_recovery_republishes_last_verified_and_audits_start(self):
        m1, _, _ = self.published_setup()
        target = R.start_recovery(self.store(NOW))
        self.assertEqual(target, m1["generation_id"])
        ev = self.events()[-1]
        self.assertEqual((ev["event"], ev["target"]), ("recovery_started", m1["generation_id"]))

    def test_recovered_publication_verified_independently(self):
        m1, _, _ = self.published_setup()
        rb = os.path.join(self.d, "rb")
        R.rollback(CFG, DOCS, self.state, rb, R.start_recovery(self.store(NOW)), now=NOW)
        site = os.path.join(self.d, "site")
        shutil.copytree(rb, site)
        url = self.serve(site)
        res = vd.verify(url, m1["generation_id"], rb, attempts=1, wait=0)
        self.assertTrue(res["ok"], res)                              # geração restaurada, arquivos e SHA-256
        vd.record(res, m1["generation_id"], url, self.state, recovery=True)
        evs = [e["event"] for e in self.events()]
        self.assertIn("recovery_verified", evs)
        self.assertEqual(self.store(NOW).published()["url"], url)

    def test_recovered_publication_with_wrong_generation_or_hash_fails(self):
        m1, _, m2 = self.published_setup()
        rb = os.path.join(self.d, "rb")
        R.rollback(CFG, DOCS, self.state, rb, m1["generation_id"], now=NOW)
        site = os.path.join(self.d, "site")
        shutil.copytree(rb, site)
        url = self.serve(site)
        self.assertFalse(vd.verify(url, m2["generation_id"], rb, attempts=1, wait=0)["ok"])   # geração errada
        with open(os.path.join(site, "app.js"), "a") as fh:
            fh.write("\n//x")
        res = vd.verify(url, m1["generation_id"], rb, attempts=1, wait=0)
        self.assertFalse(res["ok"])
        self.assertIn("SHA-256", res["reason"])

    def test_failed_recovery_does_not_update_state_and_raises_critical_audit(self):
        m1, _, _ = self.published_setup()
        before = open(os.path.join(self.state, "published.json")).read()
        vd.record({"ok": False, "code": 1, "reason": "app.js: SHA-256 publicado diverge"}, m1["generation_id"],
                  "http://y/", self.state, recovery=True)
        self.assertEqual(open(os.path.join(self.state, "published.json")).read(), before)
        ev = self.events()[-1]
        self.assertEqual((ev["event"], ev["severity"]), ("recovery_verification_failed", "critical"))

    def test_recovery_loop_is_blocked(self):
        self.published_setup()
        for i in range(MAX_RECOVERIES):
            self.assertIsInstance(R.start_recovery(self.store(NOW + timedelta(minutes=30 * i))), str)
        blocked = R.start_recovery(self.store(NOW + timedelta(minutes=30 * MAX_RECOVERIES)))
        self.assertEqual(blocked, R.EXIT_RECOVERY_LOOP)
        self.assertEqual(self.events()[-1]["event"], "recovery_loop_blocked")
        later = NOW + timedelta(hours=RECOVERY_WINDOW_H, minutes=31 * MAX_RECOVERIES)
        self.assertIsInstance(R.start_recovery(self.store(later)), str)      # fora da janela: volta a permitir

    def test_recovery_without_publication_is_refused_and_audited(self):
        self.gen(NOW - timedelta(minutes=5))
        self.assertEqual(R.start_recovery(self.store(NOW)), R.EXIT_NO_PUBLICATION)
        self.assertEqual(self.events()[-1]["event"], "recovery_refused")


class WorkflowRecovery(unittest.TestCase):
    def setUp(self):
        import yaml
        self.wf = yaml.safe_load(open(os.path.join(ROOT, ".github", "workflows", "pipeline.yml")))
        self.raw = open(os.path.join(ROOT, ".github", "workflows", "pipeline.yml")).read()

    def test_verify_recovery_job(self):
        j = self.wf["jobs"]["verify-recovery"]
        self.assertEqual(set(j["needs"]), {"recover-build", "recover-deploy"})
        self.assertEqual(j["permissions"], {"contents": "read", "actions": "read"})
        run = " ".join(s.get("run", "") for s in j["steps"])
        self.assertIn("--recovery", run)
        self.assertIn("needs.recover-build.outputs.generation", run)
        self.assertTrue(any(s.get("if") == "failure()" and "ALERTA CRÍTICO" in s.get("run", "") for s in j["steps"]))

    def test_no_job_reacts_to_failed_recovery(self):
        for name, j in self.wf["jobs"].items():
            needs = j.get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            if name == "recovery-alert":      # E3C: só alerta (sem permissão de publicar), nunca recupera de novo
                self.assertNotIn("pages", j.get("permissions") or {})
                continue
            self.assertNotIn("verify-recovery", needs, name)

    def test_recover_build_outputs_generation_and_verifies_package(self):
        j = self.wf["jobs"]["recover-build"]
        self.assertIn("generation", j["outputs"])
        run = " ".join(s.get("run", "") for s in j["steps"])
        self.assertIn("--rollback-published", run)
        self.assertIn("verify_public.py --package build/site", run)


if __name__ == "__main__":
    unittest.main()
