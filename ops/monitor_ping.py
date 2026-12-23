"""Confirmação ao monitor externo (Healthchecks.io) COM validação da resposta.

Sucesso só quando o servidor responde HTTP 200 e o corpo começa com "OK" (resposta documentada do Healthchecks).
Redirecionamento (3xx) NÃO é seguido e NÃO conta como sucesso: costuma indicar URL com http:// ou a URL do painel
em vez da URL de ping. Nunca bloqueia a publicação: em caso de falha emite ::warning:: com diagnóstico SEGURO —
esquema, host, quantidade de segmentos do caminho, comprimento e espaços nas bordas; nunca o caminho, o UUID ou a
chave. Uso: python3 ops/monitor_ping.py [--fail] [--corpo TEXTO]   (URL em $HC_URL)
"""
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

HOSTS_ESPERADOS = ("hc-ping.com",)


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def diagnostico(url):
    bruto = url
    url = url.strip()
    try:
        u = urlsplit(url)
    except ValueError:
        return {"valida": False, "motivo": "URL ilegível"}
    segs = [s for s in u.path.split("/") if s]
    d = {"esquema": u.scheme or "(ausente)", "host": u.hostname or "(ausente)", "segmentos_caminho": len(segs),
         "comprimento": len(bruto), "espaco_nas_bordas": bruto != url, "consulta_ou_fragmento": bool(u.query or u.fragment)}
    problemas = []
    if u.scheme != "https":
        problemas.append("esquema diferente de https")
    if (u.hostname or "") not in HOSTS_ESPERADOS:
        problemas.append("host diferente de hc-ping.com (pode ser a URL do painel, não a de ping)")
    if len(segs) not in (1, 2):
        problemas.append("caminho fora do formato /<uuid> ou /<chave>/<slug>")
    if bruto != url:
        problemas.append("espaço ou quebra de linha nas bordas do Secret")
    d["problemas"] = problemas
    return d


def enviar(url, corpo, timeout=10, tentativas=3, opener=None):
    opener = opener or urllib.request.build_opener(_SemRedirecionar)
    ultimo = {"http": None, "erro": None, "redirecionamento_host": None, "resposta": ""}
    for _ in range(tentativas):
        req = urllib.request.Request(url.strip(), data=corpo.encode(), method="POST",
                                     headers={"User-Agent": "IntelSecOps-pipeline/1"})
        try:
            with opener.open(req, timeout=timeout) as r:
                txt = r.read(200).decode("utf-8", "replace")
                return {"http": r.status, "erro": None, "redirecionamento_host": None, "resposta": txt[:40]}
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location") if e.headers else None
            ultimo = {"http": e.code, "erro": None, "resposta": "",
                      "redirecionamento_host": urlsplit(loc).hostname if loc else None}
            if e.code < 500:
                break
        except Exception as e:                                    # noqa: BLE001 — rede: tenta de novo
            ultimo = {"http": None, "erro": type(e).__name__, "redirecionamento_host": None, "resposta": ""}
    return ultimo


def confirmado(res):
    return res.get("http") == 200 and (res.get("resposta") or "").strip().upper().startswith("OK")


def main(argv=None, env=None):
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    url = env.get("HC_URL", "")
    if not url.strip():
        print("monitor externo não configurado")
        return 0
    corpo = argv[argv.index("--corpo") + 1] if "--corpo" in argv else ""
    alvo = url.strip().rstrip("/") + ("/fail" if "--fail" in argv else "")
    d = diagnostico(url)
    res = enviar(alvo, corpo)
    resp = res.get("resposta") or ""
    resp = "" if re.search(r"[0-9a-f]{8}-[0-9a-f]{4}", resp, re.I) else re.sub(r"\s+", " ", resp)[:40]
    linha = (f"monitor externo: http={res.get('http')} erro={res.get('erro')} resposta='{resp}' "
             f"esquema={d.get('esquema')} host={d.get('host')} segmentos={d.get('segmentos_caminho')} "
             f"comprimento={d.get('comprimento')} espaco_nas_bordas={d.get('espaco_nas_bordas')} "
             f"redirecionamento_para_host={res.get('redirecionamento_host')}")
    print(linha)
    if confirmado(res):
        print("ping CONFIRMADO pelo monitor (HTTP 200, corpo OK)")
    else:
        motivos = "; ".join(d.get("problemas") or []) or "resposta diferente de HTTP 200 + OK"
        print(f"::warning title=Monitor externo::ping NÃO confirmado ({motivos}). {linha}")
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(f"- Monitor externo: {'confirmado' if confirmado(res) else 'NÃO confirmado'} — {linha}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
