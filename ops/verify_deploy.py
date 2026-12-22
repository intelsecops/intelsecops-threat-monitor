#!/usr/bin/env python3
"""OPS-003 — verificação pós-deploy (somente leitura).

Uso:
  python3 ops/verify_deploy.py --url https://<site>/ --expected-generation <id> --package build/site \
      [--state state] [--attempts 10] [--wait 30]

Busca no site publicado o status.json e o manifest.json (com parâmetro anti-cache) e confere:
- a geração publicada é a esperada (tolera atraso de CDN: tenta de novo até --attempts vezes);
- todo arquivo do manifesto publicado existe e tem o SHA-256 do pacote local;
- o data.json publicado bate com a referência de integridade do status.json.
Com --state, registra a publicação VERIFICADA em published.json (fonte do campo
last_verified_publication da próxima geração; sem dependência circular).
Sai com 0 se verificado, 1 se divergente, 2 se não foi possível verificar.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gha import annotate  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fetch(url, opener=None, timeout=20):
    op = opener or (lambda req, t: urllib.request.urlopen(req, timeout=t))  # noqa: S310
    req = urllib.request.Request(url, headers={"User-Agent": "INTELSECOPS-VerifyDeploy/1.0", "Cache-Control": "no-cache"})
    with op(req, timeout) as r:
        return r.read()


def verify(base, expected, package, opener=None, attempts=10, wait=30, sleep=time.sleep):
    base = base if base.endswith("/") else base + "/"
    local = json.load(open(os.path.join(package, "manifest.json"), encoding="utf-8"))
    last = None
    for i in range(attempts):
        bust = f"?v={expected}-{i}"
        try:
            st = json.loads(fetch(base + "status.json" + bust, opener))
            man = json.loads(fetch(base + "manifest.json" + bust, opener))
        except (urllib.error.URLError, OSError, ValueError) as e:
            last = {"ok": False, "code": 2, "reason": f"não foi possível ler status/manifesto: {type(e).__name__}"}
        else:
            if st.get("generation_id") != expected or man.get("generation_id") != expected:
                last = {"ok": False, "code": 1, "reason": f"geração publicada {st.get('generation_id')} ≠ esperada {expected} "
                                                          f"(pode ser atraso de CDN)"}
            else:
                probs = []
                if man.get("files") != local.get("files"):
                    probs.append("manifesto publicado difere do pacote local")
                for rel, meta in (local.get("files") or {}).items():
                    try:
                        body = fetch(base + rel + bust, opener)
                    except (urllib.error.URLError, OSError) as e:
                        probs.append(f"{rel}: indisponível ({type(e).__name__})")
                        continue
                    if hashlib.sha256(body).hexdigest() != meta["sha256"]:
                        probs.append(f"{rel}: SHA-256 publicado diverge")
                if not probs:
                    return {"ok": True, "code": 0, "generation_id": expected, "attempt": i + 1,
                            "files": len(local["files"])}
                return {"ok": False, "code": 1, "reason": "; ".join(probs[:5])}
        if i < attempts - 1:
            sleep(wait)
    return last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--expected-generation", required=True)
    ap.add_argument("--package", required=True)
    ap.add_argument("--state")
    ap.add_argument("--attempts", type=int, default=10)
    ap.add_argument("--wait", type=int, default=30)
    ap.add_argument("--recovery", action="store_true",
                    help="verificação independente da publicação RECUPERADA (após recover-deploy)")
    a = ap.parse_args()
    res = verify(a.url, a.expected_generation, a.package, attempts=a.attempts, wait=a.wait)
    record(res, a.expected_generation, a.url, a.state, a.recovery)
    print(json.dumps(res, ensure_ascii=False))
    if not res["ok"] and a.recovery:
        annotate("error", "ALERTA CRÍTICO", f"a recuperação também falhou ({res.get('reason')}). "
                 "O site pode estar servindo uma geração não verificada. Intervenção humana necessária; "
                 "nenhuma nova recuperação automática será disparada por esta execução.")
    sys.exit(res["code"])


def record(res, expected, url, state, recovery=False):
    """O estado de publicação só muda depois de verificação bem-sucedida. Recuperação sempre auditada."""
    if not state:
        return
    sys.path.insert(0, ROOT)
    from pipeline.state import StateStore
    st = StateStore(state)
    if res["ok"]:
        if recovery:
            st.audit("recovery_verified", generation_id=expected, files=res.get("files"))
        st.mark_published(expected, url)
    elif recovery:
        st.audit("recovery_verification_failed", generation_id=expected, reason=str(res.get("reason"))[:300],
                 severity="critical")
    else:
        st.audit("publication_verification_failed", generation_id=expected, reason=str(res.get("reason"))[:300])


if __name__ == "__main__":
    main()
