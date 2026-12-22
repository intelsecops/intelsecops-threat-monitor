"""E3C — alerta final da recuperação em todas as etapas (achado da revisão) e códigos distintos de recusa."""
import contextlib
import io
import json
import os
import subprocess
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta

os.environ["INTELSECOPS_SIMULACAO"] = "1"   # este módulo simula falhas: saída validada aqui, nunca anotada no Actions
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet  # noqa: E402

import recovery_alert as RA  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.recover import MAX_RECOVERIES  # noqa: E402
from pipeline.state import StateStore  # noqa: E402

import public_policy as pp  # noqa: E402

CFG = R.load_cfg()
DOCS = os.path.join(ROOT, "docs")


class Decide(unittest.TestCase):
    def test_every_stage(self):
        cases = [
            (("success", "skipped", "skipped", "skipped", ""), False, "nenhuma recuperação"),
            (("failure", "skipped", "skipped", "skipped", ""), True, "não foi iniciada"),
            (("failure", "failure", "skipped", "skipped", "6"), True, "não há publicação válida anterior"),
            (("failure", "failure", "skipped", "skipped", "7"), True, "excesso de recuperações"),
            (("failure", "failure", "skipped", "skipped", "5"), True, "snapshot"),
            (("failure", "failure", "skipped", "skipped", "4"), True, "reprovado"),
            (("failure", "failure", "skipped", "skipped", ""), True, "falha na reconstrução"),
            (("failure", "cancelled", "skipped", "skipped", ""), True, "falha na reconstrução"),
            (("failure", "success", "failure", "skipped", "0"), True, "republicação"),
            (("failure", "success", "success", "failure", "0"), True, "verificação da publicação recuperada"),
            (("failure", "success", "success", "cancelled", "0"), True, "verificação da publicação recuperada"),
            (("failure", "success", "success", "success", "0"), False, "concluída e verificada"),
        ]
        for args, crit, frag in cases:
            c, msg = RA.decide(*args)
            self.assertEqual(c, crit, (args, msg))
            self.assertIn(frag, msg, args)

    def test_cli_writes_summary_and_fails_on_critical(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        summ = os.path.join(d, "s.md")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = RA.main(["--verify", "failure", "--recover-build", "failure", "--build-code", "7", "--summary", summ])
        self.assertEqual(rc, 1)
        self.assertEqual(buf.getvalue().strip(), "[simulação] ALERTA CRÍTICO: recuperação interrompida: "
                         "bloqueio por excesso de recuperações na janela (proteção contra ciclos)")
        self.assertIn("ALERTA CRÍTICO", open(summ, encoding="utf-8").read())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(RA.main(["--verify", "failure", "--recover-build", "success", "--recover-deploy", "success",
                                      "--verify-recovery", "success"]), 0)
        self.assertTrue(buf.getvalue().startswith("[simulação] Recuperação:"))


class SemFalsoAlerta(unittest.TestCase):
    """Achado da revisão: a saída dos testes não pode conter comandos de workflow (::error/::warning/::notice)."""

    def test_alerta_real_continua_emitido(self):
        env = {k: v for k, v in os.environ.items() if k != "INTELSECOPS_SIMULACAO"}
        r = subprocess.run([sys.executable, os.path.join(ROOT, "ops", "recovery_alert.py"), "--verify", "failure",
                            "--recover-build", "failure", "--build-code", "7"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 1)
        self.assertTrue(r.stdout.startswith("::error title=ALERTA CRÍTICO::"), r.stdout)   # não suprimido

    def test_saida_dos_testes_sem_comandos_de_workflow(self):
        if os.environ.get("_S043_FILHO"):
            self.skipTest("execução filha")
        env = dict(os.environ, _S043_FILHO="1")
        env.pop("INTELSECOPS_SIMULACAO", None)          # o próprio módulo de teste precisa se proteger sozinho
        r = subprocess.run([sys.executable, "-m", "unittest", "-q", "tests.test_e3c_recovery_alert", "tests.test_verify_deploy"],
                           capture_output=True, text=True, cwd=ROOT, env=env)
        saida = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, saida[-1500:])
        linhas = [ln for ln in saida.splitlines() if ln.lstrip().startswith(("::error", "::warning", "::notice"))]
        self.assertEqual(linhas, [], "comando de workflow emitido por teste: " + " | ".join(linhas[:3]))


class Codes(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "state")

    def gen(self, now):
        out = os.path.join(self.d, "o-" + now.strftime("%H%M%S"))
        return R.generate(CFG, DOCS, self.state, out, None, now=now,
                          fetcher=Fetcher(opener=FakeNet(), sleep=lambda s: None), run_id="1"), out

    def store(self, now):
        return StateStore(self.state, now, public_check=pp.assert_public_safe)

    def test_cli_codes_match_alert_reasons(self):
        rb = os.path.join(self.d, "rb")
        self.gen(NOW - timedelta(minutes=10))
        self.assertEqual(R.main(["--state", self.state, "--out", rb, "--rollback-published"]), R.EXIT_NO_PUBLICATION)
        self.assertIn("6", RA.CODE_REASON)

    def test_snapshot_read_failure_code(self):
        m, _ = self.gen(NOW - timedelta(minutes=10))
        self.store(NOW - timedelta(minutes=9)).mark_published(m["generation_id"], "http://x/")
        p = os.path.join(self.state, "snapshots", m["generation_id"] + ".json")
        st = json.load(open(p))
        st["public"]["vulns"] = []
        json.dump(st, open(p, "w"))              # adulterado depois do registro de publicação
        rb = os.path.join(self.d, "rb")
        rc = R.main(["--state", self.state, "--out", rb, "--rollback-published"])
        self.assertEqual(rc, R.EXIT_ROLLBACK)          # snapshot da publicação recusado → motivo "snapshot"
        self.assertIn("snapshot", RA.CODE_REASON[str(rc)])
        self.assertFalse(os.path.exists(os.path.join(rb, "data.json")))

    def test_loop_block_code(self):
        m, _ = self.gen(NOW - timedelta(minutes=10))
        self.store(NOW - timedelta(minutes=9)).mark_published(m["generation_id"], "http://x/")
        for _ in range(MAX_RECOVERIES):
            R.start_recovery(self.store(NOW))
        self.assertEqual(R.start_recovery(self.store(NOW)), R.EXIT_RECOVERY_LOOP)


class Workflow(unittest.TestCase):
    def setUp(self):
        import yaml
        self.wf = yaml.safe_load(open(os.path.join(ROOT, ".github", "workflows", "pipeline.yml")))

    def test_final_alert_runs_always_after_failed_verification(self):
        j = self.wf["jobs"]["recovery-alert"]
        self.assertEqual(j["if"], "always() && needs.verify.result == 'failure'")
        self.assertEqual(set(j["needs"]), {"verify", "recover-build", "recover-deploy", "verify-recovery"})
        self.assertEqual(j["permissions"], {"contents": "read"})
        run = " ".join(s.get("run", "") for s in j["steps"])
        self.assertIn("ops/recovery_alert.py", run)
        env = " ".join(str(s.get("env", "")) for s in j["steps"])
        self.assertIn("needs.recover-build.outputs.code", env)       # via env: sem interpolação no script

    def test_recover_build_exports_code_before_failing(self):
        step = next(s for s in self.wf["jobs"]["recover-build"]["steps"] if s.get("id") == "rb")
        run = step["run"]
        self.assertLess(run.index('echo "code=$rc"'), run.index('[ "$rc" = "0" ] || exit "$rc"'))
        self.assertIn("code", self.wf["jobs"]["recover-build"]["outputs"])

    def test_nothing_depends_on_alert(self):
        for name, j in self.wf["jobs"].items():
            needs = j.get("needs") or []
            self.assertNotIn("recovery-alert", [needs] if isinstance(needs, str) else needs, name)


if __name__ == "__main__":
    unittest.main()
