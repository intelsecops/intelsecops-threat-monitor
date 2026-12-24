"""Monitor externo: destino validado antes do envio; só HTTP 200 + corpo exatamente 'OK' confirma; nenhum
conteúdo do servidor, URL, caminho ou UUID nos registros; nunca bloqueia a publicação."""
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
CORPOS = {"ok": b"OK", "oknl": b"OK\n", "okerro": b"OK - erro", "okay": b"OKAY", "html": b"<html>SEGREDO-HTML</html>",
          "vazio": b"", "okpad": b"OK" + b" " * 62, "okexc": b"OK" + b" " * 70 + b"lixo", "okexc2": b"OK" + b" " * 63}


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.recebidos.append(self.path)
        p = self.path.strip("/").split("/")[0]
        try:
            if p in CORPOS:
                self.send_response(200); self.end_headers(); self.wfile.write(CORPOS[p])
            elif p == "redir":
                self.send_response(301); self.send_header("Location", "https://hc-ping.com/" + UUID); self.end_headers()
            elif p == "e500":
                self.send_response(500); self.end_headers(); self.wfile.write(b"SEGREDO-500")
            elif p == "lento":
                threading.Event().wait(2)
                self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
            else:
                self.send_response(404); self.end_headers(); self.wfile.write(b"SEGREDO-404")
        except OSError:
            pass


class _Servidor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        cls.srv.recebidos = []
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        cls._val = mp.validar_destino
        mp.validar_destino = lambda url: (True, []) if url.startswith("http://127.0.0.1:") else cls._val(url)   # servidor local de teste

    @classmethod
    def tearDownClass(cls):
        mp.validar_destino = cls._val
        cls.srv.shutdown()

    def rodar(self, url, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = mp.main(list(args), {"HC_URL": url})
        self.assertEqual(rc, 0)
        txt = out.getvalue()
        for proibido in (UUID, "SEGREDO", "127.0.0.1", "hc-ping.com/"):
            self.assertNotIn(proibido, txt)
        return txt


class RespostaExata(_Servidor):
    def test_ok_e_ok_com_quebra_de_linha_confirmam(self):
        for p in ("ok", "oknl"):
            self.assertIn("classificacao=confirmado", self.rodar(f"{self.base}/{p}/{UUID}"))

    def test_corpos_parecidos_nao_confirmam(self):
        for p in ("okerro", "okay", "html", "vazio"):
            out = self.rodar(f"{self.base}/{p}/{UUID}")
            self.assertIn("classificacao=200_com_corpo_inesperado", out, p)
            self.assertIn("NÃO confirmado", out)

    def test_redirecionamento_e_erros_http(self):
        self.assertIn("classificacao=redirecionamento", self.rodar(f"{self.base}/redir/{UUID}"))
        self.assertIn("classificacao=erro_do_cliente", self.rodar(f"{self.base}/x/{UUID}"))
        self.assertIn("classificacao=erro_do_servidor", self.rodar(f"{self.base}/e500/{UUID}"))

    def test_rede_e_tempo_esgotado(self):
        self.assertIn("classificacao=erro_de_comunicacao", self.rodar("http://127.0.0.1:1/" + UUID))
        orig = mp.enviar
        mp.enviar = lambda url, corpo: orig(url, corpo, timeout=0.5, tentativas=1)
        try:
            self.assertIn("classificacao=erro_de_comunicacao", self.rodar(f"{self.base}/lento/{UUID}"))
        finally:
            mp.enviar = orig

    def test_fail_usa_sufixo_fail(self):
        self.rodar(f"{self.base}/ok/{UUID}", "--fail")
        self.assertIn(f"/ok/{UUID}/fail", self.srv.recebidos)


class DestinoValidadoAntesDoEnvio(unittest.TestCase):
    def rodar(self, url):
        enviados = []
        orig = mp.enviar
        mp.enviar = lambda *a, **k: enviados.append(a) or {"http": 200, "erro": None, "corpo_ok": True}
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                self.assertEqual(mp.main([], {"HC_URL": url}), 0)
        finally:
            mp.enviar = orig
        return out.getvalue(), enviados

    def test_destinos_invalidos_nao_geram_requisicao(self):
        casos = {"http://hc-ping.com/" + UUID: "esquema",
                 "https://healthchecks.io/checks/" + UUID + "/details/": "host não autorizado",
                 "https://hc-ping.com/" + UUID + "\n": "bordas",
                 "https://hc-ping.com/" + UUID + "?x=1": "parâmetros",
                 "https://hc-ping.com/" + UUID + "/fail": "sufixo",
                 "https://hc-ping.com/nao-e-uuid": "formato",
                 "https://user:pw@hc-ping.com/" + UUID: "credencial",
                 "https://hc-ping.com:8443/" + UUID: "porta",
                 "https://[::1/" + UUID: "malformada"}
        for url, motivo in casos.items():
            out, enviados = self.rodar(url)
            self.assertEqual(enviados, [], url)
            self.assertIn("requisição NÃO enviada", out)
            self.assertIn(motivo, out, url)
            self.assertNotIn(UUID, out); self.assertNotIn("user", out); self.assertNotIn("pw@", out)

    def test_formatos_validos(self):
        self.assertEqual(mp.validar_destino("https://hc-ping.com/" + UUID), (True, []))
        self.assertEqual(mp.validar_destino("https://hc-ping.com/AbCdEfGhIjKlMnOpQr12/coleta-valida"), (True, []))
        _, enviados = self.rodar("https://hc-ping.com/" + UUID)
        self.assertEqual(len(enviados), 1)

    def test_sem_secret_e_falha_interna(self):
        out, _ = self.rodar("")
        self.assertEqual(out.strip(), "monitor externo não configurado")
        orig = mp.executar
        mp.executar = lambda a, e: (_ for _ in ()).throw(RuntimeError("https://hc-ping.com/" + UUID))
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(mp.main([], {"HC_URL": "x"}), 0)
        finally:
            mp.executar = orig
        self.assertIn("falha interna", buf.getvalue()); self.assertNotIn(UUID, buf.getvalue())


class IsolamentoDaFalha(unittest.TestCase):
    """MON-004: falha do notificador nunca invalida a publicação nem gera falso DOWN."""

    def _rodar(self, argv, env):
        enviados = []
        orig = mp.enviar
        mp.enviar = lambda url, corpo, **k: enviados.append((url, corpo)) or {"http": 200, "erro": None, "corpo_ok": True}
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                self.assertEqual(mp.main(argv, env), 0)
        finally:
            mp.enviar = orig
        return out.getvalue(), enviados

    def test_corpo_sem_valor(self):
        for argv in (["--corpo"], ["--corpo", "--fail"]):
            out, env = self._rodar(argv, {"HC_URL": "https://hc-ping.com/" + UUID})
            self.assertIn("--corpo sem valor", out)
            self.assertNotIn("falha interna", out)
            self.assertEqual(len(env), 1); self.assertEqual(env[0][1], "")
        self.assertTrue(env[0][0].endswith("/fail"))          # --fail após --corpo continua valendo

    def test_resumo_nao_gravavel(self):
        for destino in ("/nao/existe/resumo.md", "/"):
            out, env = self._rodar(["--corpo", "g"], {"HC_URL": "https://hc-ping.com/" + UUID, "GITHUB_STEP_SUMMARY": destino})
            self.assertIn("resumo da execução não gravado", out)
            self.assertIn("classificacao=confirmado", out)
            self.assertNotIn(UUID, out)

    def test_workflow_fail_so_com_falha_real_da_verificacao(self):
        wf = open(os.path.join(ROOT, ".github", "workflows", "pipeline.yml"), encoding="utf-8").read()
        bloco = wf.split("- name: Verificar o site publicado", 1)[1]
        self.assertIn("id: verificar", bloco.split("- name:", 1)[0])
        sucesso = bloco.split("- name: Monitor externo — publicação verificada", 1)[1].split("- name:", 1)[0]
        falha = bloco.split("- name: Monitor externo — falha da verificação", 1)[1].split("- name:", 1)[0]
        self.assertIn("continue-on-error: true", sucesso)
        self.assertIn("if: failure() && steps.verificar.outcome == 'failure'", falha)
        self.assertIn("continue-on-error: true", falha)
        self.assertNotRegex(falha, r"if: failure\(\)\s*$")


class LeituraIntegralMON005(_Servidor):
    def test_excesso_apos_limite_e_rejeitado(self):
        for p in ("okexc", "okexc2"):
            out = self.rodar(f"{self.base}/{p}/{UUID}")
            self.assertIn("classificacao=200_com_resposta_excedente", out, p)
            self.assertIn("NÃO confirmado", out)

    def test_ok_com_espacos_dentro_do_limite(self):
        self.assertIn("classificacao=confirmado", self.rodar(f"{self.base}/okpad/{UUID}"))

    def test_unidade(self):
        class R:
            def __init__(s, b): s.b = b
            def read(s, n): return s.b[:n]
        self.assertEqual(mp.ler_resposta(R(b"OK")), ("OK", True))
        self.assertEqual(mp.ler_resposta(R(b"x" * 65)), (None, False))
        self.assertFalse(mp.corpo_confirma("OK", False))
        self.assertFalse(mp.corpo_confirma("\u00a0OK", True))


class CanonicaMON006(unittest.TestCase):
    def test_formas_nao_canonicas_recusadas(self):
        base = "https://hc-ping.com/" + UUID
        for url in (base + "/", base + "?", base + "#", "https://hc-ping.com//" + UUID, "https://@hc-ping.com/" + UUID,
                    "https://:@hc-ping.com/" + UUID, "https://hc-ping.com:443/" + UUID, "HTTPS://hc-ping.com/" + UUID,
                    "https://HC-PING.com/" + UUID, base.upper().replace("HTTPS://HC-PING.COM", "https://hc-ping.com"),
                    "https://hc-ping.com/AbCdEfGhIjKlMnOpQr12/slug/", "https://hc-ping.com/AbCdEfGhIjKlMnOpQr12//slug",
                    "https://hc-ping.com./" + UUID, base + "/0", base + "/fail", base + "/start",
                    "https://hc-ping.com/AbCdEfGhIjKlMnOpQr12/fail", "https://hc-ping.com/AbCdEfGhIjKlMnOpQr12/3"):
            ok, motivos = mp.validar_destino(url)
            self.assertFalse(ok, url)
            self.assertTrue(motivos)
            self.assertNotIn(UUID, " ".join(motivos))

    def test_url_de_falha(self):
        base = "https://hc-ping.com/" + UUID
        self.assertEqual(mp.url_evento(base, True), base + "/fail")
        self.assertEqual(mp.url_evento(base, False), base)


class ProxyMON007(_Servidor):
    def test_proxies_de_ambiente_ignorados(self):
        chaves = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY")
        antes = {k: os.environ.get(k) for k in chaves}
        try:
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
                os.environ[k] = "http://127.0.0.1:9"           # proxy inexistente
            os.environ["NO_PROXY"] = os.environ["no_proxy"] = ""
            self.assertIn("classificacao=confirmado", self.rodar(f"{self.base}/ok/{UUID}"))
            self.assertEqual(os.environ["HTTPS_PROXY"], "http://127.0.0.1:9")      # ambiente global intacto
        finally:
            for k, v in antes.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_opener_sem_proxy_e_sem_redirecionamento(self):
        op = mp._opener()
        # ProxyHandler({}) explícito impede o ProxyHandler padrão (que leria o ambiente); sem proxies, não registra *_open
        self.assertFalse([h for h in op.handlers if isinstance(h, mp.urllib.request.ProxyHandler) and h.proxies])
        self.assertFalse(any(m.endswith("_open") and "proxy" in m for h in op.handlers for m in dir(h)))
        self.assertTrue(any(isinstance(h, mp._SemRedirecionar) for h in op.handlers))


if __name__ == "__main__":
    unittest.main()
