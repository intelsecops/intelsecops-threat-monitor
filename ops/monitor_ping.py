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


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CANONICA = re.compile(r"https://hc-ping\.com/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                       r"|(?![0-9a-f]{8}-[0-9a-f]{4}-)[A-Za-z0-9_-]{16,64}/(?!(?:fail|start|log|\d+)$)[a-z0-9-]{1,100})")


def validar_destino(url):
    """Devolve (ok, motivos[]). Exige correspondência INTEGRAL com a forma canônica (MON-006):
    https://hc-ping.com/<uuid>  ou  https://hc-ping.com/<chave-de-ping>/<slug>, sem nada além disso.
    Motivos são textos fixos, sem trechos da URL."""
    if not isinstance(url, str) or not url.strip():
        return False, ["Secret vazio"]
    if _CANONICA.fullmatch(url):
        return True, []
    motivos = []
    if url != url.strip():
        motivos.append("espaço ou quebra de linha nas bordas do Secret")
    u0 = url.strip()
    try:
        u = urlsplit(u0)
        host = (u.hostname or "").lower()
        porta = u.port
    except ValueError:
        return False, motivos + ["URL malformada"]
    if u.scheme != "https":
        motivos.append("esquema diferente de https")
    if host not in HOSTS_AUTORIZADOS:
        motivos.append("host não autorizado (esperado hc-ping.com; pode ser a URL do painel)")
    if porta not in (None, 443) or ":" in u.netloc.split("@")[-1]:
        motivos.append("porta explícita ou não padrão")
    if "@" in u.netloc:
        motivos.append("credencial ou identificação de usuário embutida na URL")
    if "?" in u0 or "#" in u0:
        motivos.append("parâmetros ou fragmento na URL (inclusive delimitador vazio)")
    if "//" in u.path or u.path.endswith("/"):
        motivos.append("barra duplicada ou barra final")
    segs = [x for x in u.path.split("/") if x]
    if segs and (segs[-1] in ("fail", "start", "log") or segs[-1].isdigit()):
        motivos.append("URL já inclui sufixo de evento (/fail, /start, /log ou código)")
    if not motivos:
        motivos.append("caminho fora do formato /<uuid> ou /<chave-de-ping>/<slug>")
    return False, motivos


def url_evento(url, falha):
    """Endereço de envio a partir da URL canônica validada: /fail só como sufixo exato."""
    return url + "/fail" if falha else url


LIMITE_RESPOSTA = 64


def _opener():
    """Cliente exclusivo do monitor: sem redirecionamentos e SEM proxies de ambiente (MON-007).
    Não altera o ambiente global nem os demais coletores."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _SemRedirecionar)


def ler_resposta(r, limite=LIMITE_RESPOSTA):
    """Lê no máximo limite+1 bytes. Devolve (texto, completo). completo=False → excesso (truncada) (MON-005)."""
    dados = r.read(limite + 1)
    if len(dados) > limite:
        return None, False
    return dados.decode("utf-8", "replace"), True


def corpo_confirma(texto, completo):
    return bool(completo) and texto is not None and texto.strip(" \t\r\n") == "OK"


def enviar(url, corpo, timeout=10, tentativas=3, opener=None):
    """Devolve {http, erro, corpo_ok, truncada}. Nunca devolve o conteúdo do servidor."""
    opener = opener or _opener()
    res = {"http": None, "erro": None, "corpo_ok": False, "truncada": False}
    for _ in range(tentativas):
        req = urllib.request.Request(url, data=corpo.encode(), method="POST",
                                     headers={"User-Agent": "IntelSecOps-pipeline/1"})
        try:
            with opener.open(req, timeout=timeout) as r:
                txt, completo = ler_resposta(r)
                return {"http": r.status, "erro": None, "corpo_ok": corpo_confirma(txt, completo), "truncada": not completo}
        except urllib.error.HTTPError as e:
            res = {"http": e.code, "erro": None, "corpo_ok": False, "truncada": False}
            if e.code < 500:
                break
        except Exception as e:                                    # noqa: BLE001 — só o TIPO é registrado
            res = {"http": None, "erro": type(e).__name__, "corpo_ok": False, "truncada": False}
    return res


def classificar(res):
    h = res.get("http")
    if res.get("erro"):
        return "erro_de_comunicacao"
    if h == 200:
        if res.get("truncada"):
            return "200_com_resposta_excedente"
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
    alvo = url_evento(url, "--fail" in argv)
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
