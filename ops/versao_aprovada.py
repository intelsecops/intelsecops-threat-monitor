"""RC2 — o pipeline operacional só roda uma revisão APROVADA pelo CI (item 4.1 da revisão).

Consulta, com o GITHUB_TOKEN do próprio job (actions: read), as execuções do workflow `ci.yml` para o commit
exato em execução (`GITHUB_SHA`) e decide pela execução APLICÁVEL MAIS RECENTE (maior `created_at`, depois maior
`run_number`; o objeto da execução já reflete a tentativa mais recente, `run_attempt`). Uma execução antiga com
sucesso NÃO aprova o commit se houver execução ou reexecução posterior com falha (achado da revisão).
Estados da execução mais recente:
  completed + success                          → aprovado
  completed + failure/cancelled/timed_out/...  → não aprovado (bloqueia)
  queued/in_progress/waiting/pending/requested → pendente → não aprovado (a próxima coleta tenta de novo)
  nenhuma execução para o commit               → não aprovado
Resultados:
  0  aprovado            → o pipeline roda só os smoke tests e segue;
  3  não aprovado        → bloqueia (CI ausente, em andamento ou falho para este commit);
  4  API indisponível    → sem confirmação possível: o pipeline roda a SUÍTE COMPLETA antes de seguir
                            (nunca bloqueia indefinidamente uma coleta legítima, nunca roda revisão não testada).
Sem dependências; credencial só pelo ambiente; nada do token é impresso.
"""
import json
import os
import sys
import urllib.error
import urllib.request

APROVADO, NAO_APROVADO, INDETERMINADO = 0, 3, 4


def consultar(repo, sha, token, workflow="ci.yml", opener=None):
    url = (f"https://api.github.com/repos/{repo}/actions/workflows/{workflow}/runs"
           f"?head_sha={sha}&per_page=50")
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "IntelSecOps-pipeline",
                                               "X-GitHub-Api-Version": "2022-11-28", "Authorization": f"Bearer {token}"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=15) as r:
            dados = json.loads(r.read())
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
        return INDETERMINADO, f"API indisponível ({type(e).__name__})"
    runs = [x for x in dados.get("workflow_runs") or [] if x.get("head_sha") == sha]
    if not runs:
        return NAO_APROVADO, f"nenhuma execução do CI para {sha[:12]}"
    ult = max(runs, key=lambda x: (str(x.get("created_at") or ""), int(x.get("run_number") or 0)))
    tent = ult.get("run_attempt") or 1
    if ult.get("status") != "completed":
        return NAO_APROVADO, f"CI pendente para {sha[:12]} ({ult.get('status')}, tentativa {tent})"
    if ult.get("conclusion") == "success":
        return APROVADO, f"CI aprovado para {sha[:12]} (execução {ult.get('run_number')}, tentativa {tent})"
    return NAO_APROVADO, f"CI sem sucesso para {sha[:12]} ({ult.get('conclusion')}, execução {ult.get('run_number')}, tentativa {tent})"


def main():
    repo, sha, token = os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_SHA", ""), os.environ.get("GITHUB_TOKEN", "")
    if not (repo and len(sha) == 40 and token):
        print("versão aprovada: ambiente incompleto", file=sys.stderr)
        return INDETERMINADO
    rc, msg = consultar(repo, sha, token)
    print(f"versão aprovada: {msg}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
