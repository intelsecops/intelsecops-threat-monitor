"""Sprint 04.1 — integração com o agendador externo (Cloudflare Worker): origem, deduplicação, alerta e watchdog."""
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, os.path.join(ROOT, "collector"))

from pipeline import run as R  # noqa: E402
import watchdog as W  # noqa: E402

WF = os.path.join(ROOT, ".github", "workflows")


def wf(name):
    d = yaml.safe_load(open(os.path.join(WF, name), encoding="utf-8"))
    return d, d.get(True, d.get("on"))


class Origem(unittest.TestCase):
    def test_origem_conhecida(self):
        with mock.patch.dict(os.environ, {"RUN_ORIGIN": "agendador-externo"}):
            self.assertEqual(R.run_origin(), "agendador-externo")

    def test_origem_desconhecida_ou_maliciosa_vira_none(self):
        for v in ("", "manual", "<script>", "agendador-externo; rm -rf", "x" * 500):
            with mock.patch.dict(os.environ, {"RUN_ORIGIN": v}):
                self.assertIsNone(R.run_origin(), v)

    def test_politica_publica_preserva_origin(self):
        src = open(os.path.join(ROOT, "collector", "public_policy.py"), encoding="utf-8").read()
        self.assertIn('("event", "schedule", "run_id", "origin", "started_at", "generation_id")', src)


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.d, self.on = wf("pipeline.yml")
        self.run_step = next(s for s in self.d["jobs"]["build"]["steps"] if s.get("id") == "run")

    def test_inputs_origem_e_motivo_opcionais(self):
        ins = self.on["workflow_dispatch"]["inputs"]
        for k in ("origem", "motivo", "rollback_generation"):
            self.assertIn(k, ins)
            self.assertFalse(ins[k]["required"])

    def test_inputs_via_env_sem_interpolacao_no_script(self):
        self.assertEqual(self.run_step["env"]["RUN_ORIGIN"], "${{ inputs.origem }}")
        self.assertEqual(self.run_step["env"]["RUN_MOTIVO"], "${{ inputs.motivo }}")
        self.assertNotIn("${{ inputs", self.run_step["run"])

    def test_deduplicacao_para_todo_disparo_automatico(self):
        b = self.run_step["run"]
        self.assertIn('SKIP="--dedup-auto"', b)
        from pipeline import run as R
        self.assertEqual(R.politica_dedup("schedule", "", "", None)[0], 20)
        self.assertEqual(R.politica_dedup("workflow_dispatch", "agendador-externo", "dados_desatualizados", None)[0], 20)
        self.assertEqual(R.politica_dedup("workflow_dispatch", "", "", None)[0], 0)

    def test_run_name_identifica_o_agendador_externo(self):
        # o Worker limita as tentativas pelo histórico do GitHub (independente do KV) usando este título
        self.assertEqual(self.d["run-name"],
                         "${{ inputs.origem == 'agendador-externo' && 'Pipeline de publicação (agendador-externo)' || 'Pipeline de publicação (Sprint 03)' }}")

    def test_concorrencia_sem_cancelamento(self):
        self.assertEqual(self.d["concurrency"], {"group": "pipeline-publicacao", "cancel-in-progress": False})

    def test_agendamento_nativo_mantido_como_contingencia(self):
        crons = [c["cron"] for c in self.on["schedule"]]
        self.assertEqual(len(crons), 2)
        self.assertIn("22,52 * * * *", crons)

    def test_horarios_da_etapa2_preservados(self):
        # Etapa 2 da Janela B (commits públicos 558f666 e 438f16a): uma publicação futura não pode reverter os horários.
        self.assertEqual([c["cron"] for c in self.on["schedule"]], ["8,38 * * * *", "22,52 * * * *"])
        _, on_wd = wf("watchdog.yml")
        self.assertEqual([c["cron"] for c in on_wd["schedule"]], ["5,20,35,50 * * * *"])


class LegadoRemovidoGOV001(unittest.TestCase):
    """legado: o Worker mínimo não grava heartbeat nem aciona alerta-externo; nada disso fica na distribuição."""

    def test_alerta_externo_fora_dos_workflows(self):
        self.assertFalse(os.path.exists(os.path.join(WF, "alerta-externo.yml")))

    def test_watchdog_nao_le_kv_nem_cobra_heartbeat(self):
        txt = open(os.path.join(WF, "watchdog.yml"), encoding="utf-8").read()
        for termo in ("CF_KV", "storage/kv", "heartbeat", "CF_ACCOUNT_ID"):
            self.assertNotIn(termo, txt, termo)
        self.assertFalse(hasattr(W, "evaluate_heartbeat"))
        d = yaml.safe_load(txt)
        self.assertEqual(d["permissions"], {})

    def test_worker_minimo_sem_kv_nem_alerta(self):
        src = os.path.join(ROOT, "ops", "gatilho-minimo", "src", "worker.js")
        if not os.path.exists(src):
            self.skipTest("código do Worker só existe no repositório privado")
        js = open(src, encoding="utf-8").read()
        self.assertNotIn("alerta-externo", js)
        self.assertNotRegex(js, r"\.(put|get)\(")


class Watchdog(unittest.TestCase):
    now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

    def st(self, age_min, origin=None):
        gen = datetime.fromtimestamp(self.now.timestamp() - age_min * 60, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"status_schema": 1, "generated_at": gen, "generation_id": "g", "run": {"origin": origin}, "sources": {}}

    def test_desligado_por_padrao(self):
        self.assertEqual(W.evaluate(self.st(60), self.now, 75), [])

    def test_agendador_externo_silencioso(self):
        a = W.evaluate(self.st(60), self.now, 75, external_max_min=50)
        self.assertEqual([x["tipo"] for x in a], ["agendador_externo_silencioso"])
        self.assertTrue(a[0]["critico"])

    def test_dentro_do_limite(self):
        self.assertEqual(W.evaluate(self.st(40, "agendador-externo"), self.now, 75, external_max_min=50), [])

    def test_atraso_excessivo_prevalece(self):
        a = W.evaluate(self.st(90), self.now, 75, external_max_min=50)
        self.assertEqual([x["tipo"] for x in a], ["atraso_excessivo"])

    def test_workflow_igual_a_main_sem_limite_externo(self):
        """O watchdog público não liga o limite do agendador externo (decisão de ativação separada)."""
        txt = open(os.path.join(WF, "watchdog.yml"), encoding="utf-8").read()
        self.assertNotIn("AGENDADOR_EXTERNO_ESPERADO", txt)
        self.assertNotIn("--external-max-min", txt)


if __name__ == "__main__":
    unittest.main()
