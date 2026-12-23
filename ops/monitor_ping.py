"""Confirmação ao monitor externo (Healthchecks.io) com validação do destino E da resposta.

1. Antes de qualquer requisição, o destino é validado: https, host autorizado (hc-ping.com) e caminho no formato
   do método de integração (/<uuid> ou /<chave-de-ping>/<slug>). Destino inválido → aviso sanitizado, SEM envio.
2. Sucesso só com HTTP 200 e corpo exatamente "OK" (ignorando apenas espaços e quebras de linha nas bordas).
3. Redirecionamentos não são seguidos e não contam como sucesso.
4. Os registros nunca trazem a URL, o caminho, o UUID, a chave nem o conteúdo devolvido pelo servidor: só código
   HTTP, classificação da resposta, tipo de erro e resultado da validação.
5. Nunca bloqueia a publicação (sai com 0 em qualquer caso, inclusive falha interna).

Uso: python3 ops/monitor_ping.py [--fail] [--corpo TEXTO]   (URL em $HC_URL)
"""
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

HOSTS_AUTORIZADOS = ("hc-ping.com",)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_CHAVE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_SLUG = re.compile(r"^[a-z0-9-]{1,100}$")


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validar_destino(url):
    """Devolve (ok, motivos[]). Motivos são textos fixos, sem trechos da URL."""
    motivos = []
    if not isinstance(url, str) or not url.strip():
        return False, ["Secret vazio"]
    if url != url.strip():
        motivos.append("espaço ou quebra de linha nas bordas do Secret")
    try:
        u = urlsplit(url.strip())
        host = (u.hostname or "").lower()
        porta = u.port
    except ValueError:
        return False, motivos + ["URL malformada"]
    if u.scheme != "https":
        motivos.append("esquema diferente de https")
    if host not in HOSTS_AUTORIZADOS:
        motivos.append("host não autorizado (esperado hc-ping.com; pode ser a URL do painel)")
    if porta not in (None, 443):
        motivos.append("porta não padrão")
    if u.username or u.password:
        motivos.append("credencial embutida na URL")
    if u.query or u.fragment:
        motivos.append("parâmetros ou fragmento na URL")
    segs = [s for s in u.path.split("/") if s]
    if segs and segs[-1] in ("fail", "start", "log") or (segs and segs[-1].isdigit() and len(segs) > 1):
        motivos.append("URL já inclui sufixo de evento (/fail, /start, /log ou código)")
    elif not ((len(segs) == 1 and _UUID.match(segs[0])) or (len(segs) == 2 and _CHAVE.match(segs[0]) and _SLUG.match(segs[1]))):
        motivos.append("caminho fora do formato /<uuid> ou /<chave-de-ping>/<slug>")
    return (not motivos), motivos


def enviar(url, corpo, timeout=10, tentativas=3, opener=None):
    """Devolve {http, erro, corpo_ok}. Nunca devolve o conteúdo do servidor."""
    opener = opener or urllib.request.build_opener(_SemRedirecionar)
    res = {"http": None, "erro": None, "corpo_ok": False}
    for _ in range(tentativas):
        req = urllib.request.Request(url, data=corpo.encode(), method="POST",
                                     headers={"User-Agent": "IntelSecOps-pipeline/1"})
        try:
            with opener.open(req, timeout=timeout) as r:
                txt = r.read(64).decode("utf-8", "replace")
                return {"http": r.status, "erro": None, "corpo_ok": txt.strip() == "OK"}
        except urllib.error.HTTPError as e:
            res = {"http": e.code, "erro": None, "corpo_ok": False}
            if e.code < 500:
                break
        except Exception as e:                                    # noqa: BLE001 — só o TIPO é registrado
            res = {"http": None, "erro": type(e).__name__, "corpo_ok": False}
    return res


def classificar(res):
    h = res.get("http")
    if res.get("erro"):
        return "erro_de_comunicacao"
    if h == 200:
        return "confirmado" if res.get("corpo_ok") else "200_com_corpo_inesperado"
    if h is not None and 300 <= h < 400:
        return "redirecionamento"
    if h is not None and 400 <= h < 500:
        return "erro_do_cliente"
    if h is not None and h >= 500:
        return "erro_do_servidor"
    return "sem_resposta"


def _registrar(env, texto):
    if env.get("GITHUB_STEP_SUMMARY"):
        try:
            with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write(f"- {texto}\n")
        except Exception as e:                                    # noqa: BLE001 — MON-004
            print(f"::warning title=Monitor externo::resumo da execução não gravado ({type(e).__name__})")


def _corpo(argv):
    """--corpo sem valor (ou seguido de outra opção) não derruba o envio: corpo vazio + aviso (MON-004)."""
    if "--corpo" not in argv:
        return "", []
    i = argv.index("--corpo")
    if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
        return "", ["--corpo sem valor; enviado com corpo vazio"]
    return argv[i + 1], []


def executar(argv, env):
    url = env.get("HC_URL", "")
    if not url.strip():
        print("monitor externo não configurado")
        return
    corpo, avisos = _corpo(argv)
    for a in avisos:
        print(f"::warning title=Monitor externo::{a}")
    ok, motivos = validar_destino(url)
    if not ok:
        msg = f"monitor externo: destino inválido, requisição NÃO enviada ({'; '.join(motivos)})"
        print(f"::warning title=Monitor externo::{msg}")
        _registrar(env, msg)
        return
    alvo = url.strip() + ("/fail" if "--fail" in argv else "")
    res = enviar(alvo, corpo)
    cls = classificar(res)
    linha = (f"monitor externo: destino válido; evento={'fail' if '--fail' in argv else 'sucesso'}; "
             f"http={res.get('http')}; classificacao={cls}; erro={res.get('erro')}")
    print(linha)
    if cls == "confirmado":
        print("ping CONFIRMADO pelo monitor (HTTP 200, corpo OK)")
    else:
        print(f"::warning title=Monitor externo::ping NÃO confirmado — {linha}")
    _registrar(env, linha)


def main(argv=None, env=None):
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    try:
        executar(argv, env)
    except Exception as e:                                        # noqa: BLE001 — nunca bloqueia nem vaza
        print(f"::warning title=Monitor externo::falha interna na confirmação ({type(e).__name__}); publicação não afetada")
    return 0


if __name__ == "__main__":
    sys.exit(main())
