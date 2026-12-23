"""Confirmação ao monitor externo: só HTTP 200 + 'OK' conta; 3xx/4xx/rede viram aviso; nada do segredo é impresso."""
import http.server
import io
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import monitor_ping as mp  # noqa: E402

UUID = "1b2c3d4e-0000-4000-8000-123456789abc"


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.server.recebidos.append((self.path, self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()))
        if self.path.startswith("/lento/"):
            import time; time.sleep(2); self.send_response(200); self.end_headers(); self.wfile.write(b"OK"); return
        if self.path.startswith("/estranho/"):
            self.send_response(200); self.end_headers(); self.wfile.write(b"<html>login</html>"); return
        if self.path.startswith("/ok/"):
            self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
        elif self.path.startswith("/redir/"):
            self.send_response(301); self.send_header("Location", "https://hc-ping.com/" + UUID); self.end_headers()
        else:
            self.send_response(404); self.end_headers(); self.wfile.write(b"not found")


class MonitorPing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        cls.srv.recebidos = []
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def rodar(self, url, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = mp.main(list(args), {"HC_URL": url})
        return rc, out.getvalue()

    def test_200_ok_confirma_e_envia_corpo(self):
        rc, out = self.rodar(f"{self.base}/ok/{UUID}", "--corpo", "geracao=G1")
        self.assertEqual(rc, 0); self.assertIn("ping CONFIRMADO", out)
        self.assertIn(("/ok/" + UUID, "geracao=G1"), self.srv.recebidos)

    def test_redirecionamento_nao_conta_como_sucesso(self):
        rc, out = self.rodar(f"{self.base}/redir/{UUID}")
        self.assertEqual(rc, 0); self.assertIn("ping NÃO confirmado", out)
        self.assertIn("http=301", out); self.assertIn("redirecionamento_para_host=hc-ping.com", out)

    def test_404_e_rede_viram_aviso_sem_bloquear(self):
        rc, out = self.rodar(f"{self.base}/x/{UUID}")
        self.assertEqual(rc, 0); self.assertIn("http=404", out); self.assertIn("::warning", out)
        rc, out = self.rodar("http://127.0.0.1:1/" + UUID)
        self.assertEqual(rc, 0); self.assertIn("erro=", out); self.assertIn("NÃO confirmado", out)

    def test_200_sem_ok_nao_confirma(self):
        rc, out = self.rodar(f"{self.base}/estranho/{UUID}")
        self.assertEqual(rc, 0); self.assertIn("http=200", out); self.assertIn("NÃO confirmado", out)

    def test_timeout_e_registrado_sem_vazar(self):
        orig = mp.enviar
        mp.enviar = lambda url, corpo: orig(url, corpo, timeout=0.5, tentativas=1)
        try:
            rc, out = self.rodar(f"{self.base}/lento/{UUID}")
        finally:
            mp.enviar = orig
        self.assertEqual(rc, 0); self.assertIn("NÃO confirmado", out)
        self.assertRegex(out, r"erro=(TimeoutError|timeout|URLError|socket\.timeout)")
        self.assertNotIn(UUID, out); self.assertNotIn("/lento/", out)

    def test_fail_vai_para_sufixo_fail(self):
        self.rodar(f"{self.base}/ok/{UUID}/", "--fail")
        self.assertIn("/ok/" + UUID + "/fail", [p for p, _ in self.srv.recebidos])

    def test_diagnostico_nunca_imprime_caminho_ou_uuid(self):
        for url in (f"{self.base}/ok/{UUID}", f"{self.base}/x/{UUID}", f"http://hc-ping.com/{UUID}\n"):
            _, out = self.rodar(url)
            self.assertNotIn(UUID, out); self.assertNotIn("/ok/", out)

    def test_diagnostico_aponta_problemas_comuns(self):
        self.assertIn("esquema diferente de https", mp.diagnostico("http://hc-ping.com/" + UUID)["problemas"])
        self.assertTrue(any("painel" in p for p in mp.diagnostico("https://healthchecks.io/checks/" + UUID + "/details/")["problemas"]))
        self.assertIn("espaço ou quebra de linha nas bordas do Secret", mp.diagnostico("https://hc-ping.com/" + UUID + "\n")["problemas"])
        self.assertEqual(mp.diagnostico("https://hc-ping.com/" + UUID)["problemas"], [])

    def test_sem_secret(self):
        rc, out = self.rodar("")
        self.assertEqual((rc, out.strip()), (0, "monitor externo não configurado"))


if __name__ == "__main__":
    unittest.main()
