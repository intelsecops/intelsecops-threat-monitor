"""RC2 — só revisão aprovada pelo CI roda a coleta com smoke tests; API indisponível → suíte completa."""
import io
import json
import os
import sys
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops"))
import versao_aprovada as V  # noqa: E402

SHA = "a" * 40


def resp(runs):
    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False
    return lambda req, timeout=None: R(json.dumps({"workflow_runs": runs}).encode())


class VersaoAprovada(unittest.TestCase):
    def ex(self, n, concl, status="completed", at=None, tent=1):
        return {"head_sha": SHA, "run_number": n, "status": status, "conclusion": concl, "run_attempt": tent,
                "created_at": at or f"2026-12-22T10:{n:02d}:00Z"}

    def test_aprovado_pela_mais_recente(self):
        rc, _ = V.consultar("o/r", SHA, "t", opener=resp([self.ex(1, "failure"), self.ex(2, "success")]))
        self.assertEqual(rc, V.APROVADO)

    def test_sucesso_antigo_nao_vale_com_falha_posterior(self):        # achado do Phantom
        rc, msg = V.consultar("o/r", SHA, "t", opener=resp([self.ex(1, "success"), self.ex(2, "failure")]))
        self.assertEqual(rc, V.NAO_APROVADO)
        self.assertIn("failure", msg)

    def test_reexecucao_com_falha_reflete_tentativa(self):
        rc, msg = V.consultar("o/r", SHA, "t", opener=resp([self.ex(1, "failure", tent=2)]))
        self.assertEqual(rc, V.NAO_APROVADO)
        self.assertIn("tentativa 2", msg)

    def test_pendente_e_cancelado_nao_aprovam(self):
        self.assertEqual(V.consultar("o/r", SHA, "t", opener=resp([self.ex(1, "success"), self.ex(2, None, "in_progress")]))[0], V.NAO_APROVADO)
        self.assertEqual(V.consultar("o/r", SHA, "t", opener=resp([self.ex(1, "cancelled")]))[0], V.NAO_APROVADO)

    def test_falho_ou_ausente_bloqueia(self):
        self.assertEqual(V.consultar("o/r", SHA, "t", opener=resp([self.ex(1, "failure")]))[0], V.NAO_APROVADO)
        self.assertEqual(V.consultar("o/r", SHA, "t", opener=resp([]))[0], V.NAO_APROVADO)
        self.assertEqual(V.consultar("o/r", SHA, "t", opener=resp([dict(self.ex(1, "success"), head_sha="b" * 40)]))[0], V.NAO_APROVADO)

    def test_api_indisponivel_indeterminado(self):
        def falha(req, timeout=None):
            raise urllib.error.URLError("down")
        self.assertEqual(V.consultar("o/r", SHA, "t", opener=falha)[0], V.INDETERMINADO)

    def test_token_nao_impresso_e_url_correta(self):
        visto = {}
        def cap(req, timeout=None):
            visto["url"], visto["auth"] = req.full_url, req.headers.get("Authorization")
            return resp([])(req)
        rc, msg = V.consultar("intelsecops/x", SHA, "SEGREDO123", opener=cap)
        self.assertIn(f"workflows/ci.yml/runs?head_sha={SHA}&per_page=50", visto["url"])
        self.assertNotIn("SEGREDO123", msg)
