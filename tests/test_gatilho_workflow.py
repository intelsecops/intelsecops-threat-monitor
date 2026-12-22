"""Sprint 04.1 — gatilho mínimo: as garantias ficam no workflow (Ghost, 22/12/2026, item 3).

O Worker não guarda estado e pode pedir execuções repetidas (at-least-once). Estes testes provam, com o código
real do pipeline (`generate`, `should_skip`, `StateStore`), que pedidos repetidos NÃO produzem coleta nem
publicação desnecessárias, e que dados velhos, ausência de publicação válida e fontes indisponíveis têm o
comportamento esperado. A concorrência do GitHub Actions é modelada como documentada: grupo
`pipeline-publicacao`, `cancel-in-progress: false` → no máximo 1 em execução + 1 pendente; um pedido novo
substitui o pendente anterior.
"""
import os
import re
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, ROOT)
from pipeline_fakes import NOW, FakeNet  # noqa: E402

from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.state import StateStore  # noqa: E402

import public_policy as pp  # noqa: E402

CFG = R.load_cfg()
json_dump = lambda x: __import__("json").dumps(x, ensure_ascii=False)  # noqa: E731
DOCS = os.path.join(ROOT, "docs")
WF = os.path.join(ROOT, ".github", "workflows", "pipeline.yml")
DURACAO = timedelta(minutes=4)          # gate + build + deploy + verify (observado: 3–5 min)


def skip_flag(event, origem, motivo, store=None):
    """RC2: a decisão é de pipeline.run.politica_dedup (o YAML só passa --dedup-auto)."""
    mins, _ = R.politica_dedup(event, origem, motivo, store) if store is not None else \
        R.politica_dedup(event, origem, "" if motivo == "publicacao_incompleta" else motivo, None)
    return bool(mins)


class LinhasDoWorkflow(unittest.TestCase):
    def setUp(self):
        self.txt = open(WF, encoding="utf-8").read()
        self.wf = yaml.safe_load(self.txt)

    def test_concorrencia_no_nivel_do_workflow_sem_cancelamento(self):
        self.assertEqual(self.wf["concurrency"], {"group": "pipeline-publicacao", "cancel-in-progress": False})

    def test_linhas_do_workflow(self):
        self.assertIn('SKIP="--dedup-auto"', self.txt)                                     # decisão definitiva no build
        self.assertIn("--dedup-auto --check-fresh-only", self.txt)                         # antecipada no gate
        b = self.wf["jobs"]["build"]
        self.assertIn("needs.gate.outputs.fresh != 'true'", b["if"])
        self.assertEqual(b["permissions"], {"contents": "read", "actions": "read"})

    def test_suite_completa_fora_da_coleta_com_versao_aprovada(self):
        passos = " ".join(json_dump(st) for st in self.wf["jobs"]["build"]["steps"])
        self.assertIn("ops/versao_aprovada.py", passos)
        self.assertIn("tests/SMOKE.txt", passos)
        self.assertIn('exit 3', passos)                                                    # não aprovado → bloqueia
        ci = yaml.safe_load(open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8"))
        gatilhos = ci.get("on") or ci.get(True)
        self.assertNotIn("branches-ignore", json_dump(gatilhos))                           # main também passa pelo CI
        for mod in open(os.path.join(ROOT, "tests", "SMOKE.txt")).read().split():
            if not mod.startswith("#") and mod.startswith("tests."):
                self.assertTrue(os.path.exists(os.path.join(ROOT, *mod.split(".")) + ".py"), mod)

    def test_monitor_so_apos_verificacao_aprovada(self):
        v = self.wf["jobs"]["verify"]["steps"]
        ok = next(x for x in v if x.get("name") == "Monitor externo — publicação verificada")
        self.assertIn("success()", ok["if"])
        self.assertIn("inputs.rollback_generation == ''", ok["if"])                    # rollback manual não confirma
        self.assertIn("needs.build.outputs.fresh_collection == 'true'", ok["if"])     # só coleta nova e válida
        self.assertIn("fresh_collection", self.wf["jobs"]["build"]["outputs"])
        self.assertNotIn("MONITOR_PING_URL", json_dump(self.wf["jobs"]["verify-recovery"]))   # recuperação não conta

    def test_motivos_do_gatilho_sempre_deduplicados(self):
        w = os.path.join(ROOT, "ops", "gatilho-minimo", "src", "worker.js")
        if not os.path.exists(w):                     # o Worker vive no repositório privado
            motivos = {"dados_desatualizados", "status_indisponivel"}
        else:
            motivos = set(re.findall(r'motivo: "(\w+)"', open(w, encoding="utf-8").read()))
        self.assertEqual(motivos, {"dados_desatualizados", "status_indisponivel"})
        for m in motivos:
            self.assertTrue(skip_flag("workflow_dispatch", "agendador-externo", m), m)

    def test_manual_sem_origem_nunca_bloqueado(self):
        self.assertFalse(skip_flag("workflow_dispatch", "", ""))


class Simulador(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "state")
        self.net = FakeNet()
        self.n = 0
        self.log = []                   # (quando, resultado)

    def store(self, now):
        return StateStore(self.state, now, public_check=pp.assert_public_safe)

    def executar(self, inicio, event="workflow_dispatch", origem="agendador-externo", motivo="dados_desatualizados",
                 publicar=True):
        """Uma execução completa do workflow a partir de `inicio`. Devolve 'ignorada' | 'publicada' | 'abortada'."""
        if skip_flag(event, origem, motivo, self.store(inicio)):
            skip, _ = R.should_skip(self.store(inicio), 20)
            if skip:
                self.log.append((inicio, "ignorada"))
                return "ignorada"
        self.n += 1
        out = os.path.join(self.d, f"o{self.n}")
        try:
            m = R.generate(CFG, DOCS, self.state, out, None, now=inicio,
                           fetcher=Fetcher(opener=self.net, sleep=lambda s: None), run_id=str(self.n))
        except R.PipelineAbort:
            self.log.append((inicio, "abortada"))
            return "abortada"
        if publicar:                    # deploy + verify aprovados → publicação verificada
            self.store(inicio + DURACAO).mark_published(m["generation_id"], "http://x/")
        self.log.append((inicio, "publicada"))
        return "publicada"

    def fila(self, pedidos):
        """Modelo do grupo de concorrência: pedidos (instante) chegando; 1 em execução + 1 pendente (o mais novo)."""
        livre_em, pendente, res = None, None, []
        for t in sorted(pedidos) + [None]:
            while pendente is not None and (t is None or (livre_em is not None and livre_em <= t)):
                ini = max(pendente, livre_em or pendente)
                res.append(self.executar(ini))
                livre_em, pendente = ini + DURACAO, None
            if t is None:
                break
            if livre_em is None or t >= livre_em:
                res.append(self.executar(t))
                livre_em = t + DURACAO
            else:
                if pendente is not None:
                    res.append("cancelada_pelo_grupo")
                pendente = t
        return res

    def test_disparos_simultaneos(self):
        # 4 pedidos no mesmo minuto (Worker + reexecução manual + atraso de cron): 1 publica, 1 pendente ignora
        res = self.fila([NOW, NOW + timedelta(seconds=5), NOW + timedelta(seconds=10), NOW + timedelta(seconds=20)])
        self.assertEqual(res.count("publicada"), 1, res)
        self.assertEqual(res.count("ignorada"), 1, res)
        self.assertEqual(res.count("cancelada_pelo_grupo"), 2, res)

    def test_disparos_sequenciais_a_cada_15_min(self):
        # Worker pedindo a cada 15 min (dados considerados velhos por qualquer motivo): só publica após 20 min
        res = [self.executar(NOW + timedelta(minutes=15 * i)) for i in range(5)]
        self.assertEqual(res, ["publicada", "ignorada", "publicada", "ignorada", "publicada"])

    def test_reexecucao_da_mesma_execucao(self):
        self.assertEqual(self.executar(NOW), "publicada")
        self.assertEqual(self.executar(NOW + timedelta(minutes=6)), "ignorada")      # "Re-run" no GitHub

    def test_dados_desatualizados_geram_nova_coleta(self):
        self.executar(NOW)
        self.assertEqual(self.executar(NOW + timedelta(minutes=30)), "publicada")

    def test_sem_publicacao_valida_sempre_coleta(self):
        self.assertEqual(self.executar(NOW), "publicada")                            # estado vazio
        self.assertEqual(self.executar(NOW + timedelta(minutes=40), publicar=False), "publicada")   # deploy falhou
        # a geração construída e NÃO verificada não bloqueia: a publicação verificada tem 45 min
        self.assertEqual(self.executar(NOW + timedelta(minutes=45)), "publicada")

    def test_fontes_indisponiveis_nao_publicam_e_preservam_a_anterior(self):
        self.executar(NOW)
        gen_antes = self.store(NOW).published()
        self.net.overrides = {"http": OSError("fonte fora do ar (simulado)")}
        # dentro da validade do último dado: publica marcando as fontes como desatualizadas (nunca "sem ameaças")
        self.assertEqual(self.executar(NOW + timedelta(minutes=30)), "publicada")
        # além da expiração (KEV 24 h, NVD 48 h): nada utilizável → aborta, nada publicado, a publicação anterior fica no ar
        gen_meio = self.store(NOW + timedelta(minutes=40)).published()
        self.assertNotEqual(gen_meio, gen_antes)
        self.assertEqual(self.executar(NOW + timedelta(hours=49)), "abortada")
        self.assertEqual(self.store(NOW + timedelta(hours=49)).published(), gen_meio)

    def test_coleta_nova_x_dados_reaproveitados(self):
        self.executar(NOW)
        self.assertTrue(R.coleta_valida_nova(self.store(NOW + timedelta(minutes=5))))
        self.net.overrides = {"http": OSError("fonte fora do ar (simulado)")}
        self.assertEqual(self.executar(NOW + timedelta(minutes=30)), "publicada")       # publica, mas só com STALE
        self.assertFalse(R.coleta_valida_nova(self.store(NOW + timedelta(minutes=35))))  # o monitor NÃO é confirmado

    def test_status_indisponivel_com_publicacao_recente_nao_coleta(self):
        self.executar(NOW)
        self.assertEqual(self.executar(NOW + timedelta(minutes=10), motivo="status_indisponivel"), "ignorada")

    def test_publicacao_incompleta_sem_evidencia_nao_fura(self):
        self.executar(NOW)
        self.assertEqual(self.executar(NOW + timedelta(minutes=10), motivo="publicacao_incompleta"), "ignorada")

    def test_publicacao_incompleta_com_evidencia_fura(self):
        self.executar(NOW)
        self.executar(NOW + timedelta(minutes=25), publicar=False)        # geração construída, não verificada
        self.assertEqual(self.executar(NOW + timedelta(minutes=30), motivo="publicacao_incompleta"), "publicada")

    def test_evidencia_pelo_site(self):
        self.executar(NOW)
        st = self.store(NOW + timedelta(minutes=5))
        gen = st.published()["generation_id"]
        self.assertFalse(R.evidencia_publicacao_incompleta(st, gen)[0])
        self.assertTrue(R.evidencia_publicacao_incompleta(st, "20260101T000000Z-x")[0])

    def test_verificacao_antecipada(self):
        env = dict(os.environ, RUN_EVENT="workflow_dispatch", RUN_ORIGIN="agendador-externo", RUN_MOTIVO="dados_desatualizados")
        import subprocess
        def gate():
            return subprocess.run([sys.executable, "-m", "pipeline.run", "--state", self.state, "--out", "/tmp/x",
                                   "--dedup-auto", "--check-fresh-only"], cwd=ROOT, env=env, capture_output=True, text=True).returncode
        self.assertEqual(gate(), 0)                                        # sem estado: segue (nunca bloqueia)
        from datetime import datetime, timezone
        agora = datetime.now(timezone.utc)
        self.executar(agora - timedelta(minutes=5))
        self.assertEqual(gate(), 10)                                       # publicação verificada recente: dispensa
        env["RUN_ORIGIN"] = ""
        self.assertEqual(gate(), 0)                                        # manual: nunca dispensado


if __name__ == "__main__":
    unittest.main()
