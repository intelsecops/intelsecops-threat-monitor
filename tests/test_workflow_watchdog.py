"""Estrutura do workflow e avaliação de alertas, sem rede."""
import json
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import watchdog as wd  # noqa: E402

WF = open(os.path.join(ROOT, ".github", "workflows", "pipeline.yml"), encoding="utf-8").read()
NOW = datetime(2026, 12, 20, 18, 0, tzinfo=timezone.utc)


def jobs_block(name):
    m = re.search(rf"^  {name}:\n(.*?)(?=^  [a-z-]+:\n|\Z)", WF, re.S | re.M)
    return m.group(1) if m else ""


class Workflow(unittest.TestCase):
    def test_legacy_collector_workflow_removed(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, ".github", "workflows", "collect.yml")))

    def test_inactive_without_explicit_variable(self):
        self.assertIn("vars.PIPELINE_ENABLED", WF)
        self.assertIn("if: needs.gate.outputs.enabled == 'true'", jobs_block("build"))

    def test_minimal_permissions_per_job(self):
        self.assertRegex(WF, r"(?m)^permissions: \{\}$")
        self.assertNotIn("contents: write", WF)
        self.assertIn("pages: write", jobs_block("deploy"))
        self.assertIn("id-token: write", jobs_block("deploy"))
        for j in ("build", "verify"):
            self.assertNotIn("pages: write", jobs_block(j))
            self.assertNotIn("id-token", jobs_block(j))
        self.assertIn("persist-credentials: false", jobs_block("build"))

    def test_concurrency_and_sha_pinning(self):
        self.assertIn("group: pipeline-publicacao", WF)
        self.assertIn("cancel-in-progress: false", WF)
        uses = re.findall(r"uses:\s*(\S+)", WF)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r"^actions/[a-z-]+(/[a-z]+)?@[0-9a-f]{40}$")

    def test_validation_gates_deploy(self):
        b = jobs_block("build")
        self.assertLess(b.index("verify_public.py --package build/site"), b.index("upload-pages-artifact"))
        self.assertIn("needs: build", jobs_block("deploy"))
        self.assertIn("verify_deploy.py", jobs_block("verify"))

    def test_recovery_jobs_minimal_and_never_old_version(self):
        rb, rd = jobs_block("recover-build"), jobs_block("recover-deploy")
        self.assertIn("needs.verify.result == 'failure'", rb)
        self.assertIn("--rollback-published", rb)
        self.assertNotIn("pages: write", rb)
        self.assertIn("pages: write", rd)
        self.assertNotIn("contents:", rd)

    def test_reruns_use_distinct_cache_keys(self):
        for k in re.findall(r"key: (pipeline-state-.*)", WF):
            self.assertIn("github.run_attempt", k)

    def test_redundant_schedule_skips_when_fresh(self):
        self.assertIn('cron: "22,52 * * * *"', WF)
        b = jobs_block("build")
        self.assertIn('SKIP="--dedup-auto"', b)            # RC2: decisão em pipeline.run.politica_dedup
        self.assertIn("if: needs.build.outputs.skipped != 'true'", jobs_block("deploy"))

    def test_no_secret_beyond_nvd(self):
        # RC2: MONITOR_PING_URL (opcional; endereço de confirmação do monitor externo, tratado como credencial)
        self.assertEqual(sorted(set(re.findall(r"secrets\.([A-Z_]+)", WF))), ["MONITOR_PING_URL", "NVD_API_KEY"])


class Watchdog(unittest.TestCase):
    def st(self, **kw):
        base = {"status_schema": 1, "generation_id": "g2", "generated_at": "2026-12-20T17:37:00Z",
                "sources": {"CISA KEV": {"status": "LIVE", "auth": "full", "fails": 0},
                            "Fonte desligada (teste)": {"status": "SUSPENDED", "auth": "suspended", "fails": 0}},
                "last_verified_publication": {"generation_id": "g2", "verified_at": "2026-12-20T17:39:00Z"}}
        base.update(kw)
        return base

    def kinds(self, st, now=NOW):
        return sorted(a["tipo"] for a in wd.evaluate(st, now))

    def test_healthy(self):
        self.assertEqual(self.kinds(self.st()), [])

    def test_scheduler_stop_detected_by_age(self):
        self.assertEqual(self.kinds(self.st(), now=NOW + timedelta(hours=2)), ["atraso_excessivo"])

    def test_source_conditions(self):
        st = self.st(sources={"A": {"status": "STALE", "auth": "full", "fails": 3},
                              "B": {"status": "UNAVAILABLE", "auth": "full", "fails": 1, "kind": "auth"},
                              "C": {"status": "DEGRADED", "auth": "full", "fails": 0},
                              "D": {"status": "SUSPENDED", "auth": "suspended", "fails": 9}})
        self.assertEqual(self.kinds(st), ["falha_autenticacao", "falhas_consecutivas", "fonte_degradada",
                                          "fonte_desatualizada", "fonte_indisponivel"])

    def test_schema_change_and_publication_divergence(self):
        self.assertIn("mudanca_schema", self.kinds(self.st(status_schema=7)))
        st = self.st(last_verified_publication={"generation_id": "g0", "verified_at": "2026-12-20T15:00:00Z"})
        self.assertIn("divergencia_publicacao", self.kinds(st))

    def test_unreachable_status_is_critical(self):
        import subprocess
        r = subprocess.run([sys.executable, os.path.join(ROOT, "ops", "watchdog.py"), "--status", "/nao/existe.json"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("inacessível", r.stdout)


if __name__ == "__main__":
    unittest.main()
