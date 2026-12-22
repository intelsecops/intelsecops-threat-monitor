#!/usr/bin/env python3
"""E3C — alerta final da recuperação automática (executa mesmo quando os jobs anteriores falharam ou
foram ignorados por dependência). Somente leitura dos resultados; sem notificação externa.

Uso (no workflow):
  python3 ops/recovery_alert.py --verify <res> --recover-build <res> --recover-deploy <res> \
      --verify-recovery <res> [--build-code N] [--summary $GITHUB_STEP_SUMMARY]

Resultados possíveis por job: success | failure | cancelled | skipped | "" (não executado).
Sai com 1 quando o alerta é crítico (a execução fica marcada como falha), 0 caso contrário.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gha import annotate  # noqa: E402

CODE_REASON = {
    "4": "pacote de recuperação reprovado na verificação (barreira de publicação)",
    "5": "leitura do snapshot recusada (identificador, arquivo, geração interna ou conteúdo inválidos)",
    "6": "não há publicação válida anterior para restaurar",
    "7": "bloqueio por excesso de recuperações na janela (proteção contra ciclos)",
}


def decide(verify, recover_build, recover_deploy, verify_recovery, build_code=""):
    """Devolve (crítico: bool, mensagem). Cobre todas as etapas da recuperação."""
    if verify == "success":
        return False, "verificação pós-deploy aprovada; nenhuma recuperação necessária"
    if verify not in ("failure", "cancelled"):
        return False, f"verificação pós-deploy não executada ({verify or 'sem resultado'}); sem recuperação a avaliar"
    if recover_build in ("", "skipped"):
        return True, "a verificação pós-deploy falhou e a recuperação não foi iniciada"
    if recover_build != "success":
        why = CODE_REASON.get(str(build_code or ""), "falha na reconstrução do pacote de recuperação")
        return True, f"recuperação interrompida: {why}"
    if recover_deploy != "success":
        return True, f"falha na republicação da última versão verificada ({recover_deploy or 'sem resultado'})"
    if verify_recovery != "success":
        return True, f"falha na verificação da publicação recuperada ({verify_recovery or 'sem resultado'})"
    return False, "recuperação concluída e verificada; a última publicação válida está no ar"


def main(argv=None):
    ap = argparse.ArgumentParser()
    for k in ("verify", "recover-build", "recover-deploy", "verify-recovery", "build-code"):
        ap.add_argument("--" + k, default="")
    ap.add_argument("--summary")
    a = ap.parse_args(argv)
    critical, msg = decide(a.verify, a.recover_build, a.recover_deploy, a.verify_recovery, a.build_code)
    line = ("## ALERTA CRÍTICO — recuperação automática\n" if critical else "## Recuperação automática\n") + msg + \
        ("\n\nIntervenção humana necessária. Nenhuma nova recuperação será disparada por esta execução.\n" if critical else "\n")
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write(line)
    if critical:
        annotate("error", "ALERTA CRÍTICO", msg)
    else:
        annotate("notice", "Recuperação", msg)
    return 1 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
