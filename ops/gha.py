"""Emissão de comandos de workflow do GitHub Actions (::error, ::warning, ::notice) com proteção contra
falsos alertas (achado da revisão, causa confirmada na revisão em 22/12/2026).

Os testes que simulam falhas e recuperações chamam o mesmo código dos alertas reais. Sem proteção, o
`::error title=ALERTA CRÍTICO::` sintético vira anotação da execução e parece incidente de produção.

Regra: com INTELSECOPS_SIMULACAO=1 (definida pelos testes) nada é emitido como comando de workflow;
a mensagem sai como texto comum marcado "[simulação]". Fora disso, o alerta real sai sem alteração —
nenhum alerta real é suprimido.
"""
import os
import sys

SIM_ENV = "INTELSECOPS_SIMULACAO"


def simulando():
    return os.environ.get(SIM_ENV) == "1"


def annotate(kind, title, msg, file=None):
    """kind: error | warning | notice. Devolve a linha emitida (para testes)."""
    out = file or sys.stdout
    if simulando():
        line = f"[simulação] {title}: {msg}"
    else:
        line = f"::{kind} title={title}::{msg}"
    print(line, file=out)
    return line


def plain(msg, file=None):
    """Mensagem de log comum (sem comando de workflow), marcada quando simulada."""
    line = ("[simulação] " if simulando() else "") + msg
    print(line, file=file or sys.stderr)
    return line
