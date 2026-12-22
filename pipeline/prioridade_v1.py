"""Proposta (NÃO ATIVA) — prioridade operacional v1, separada da severidade técnica. RC-01: casos residuais da
revisão corrigidos e correspondência com as referências P1–P4 (decisão de revisão).

Insumos: exploração confirmada (CISA KEV ou SSVC "active"), uso em ransomware, SSVC (automatizável, impacto
técnico), EPSS em percentil, CVSS e contexto (telecom/borda). Regras de ouro:
  - sinal desconhecido continua desconhecido: EPSS ou SSVC ausentes NUNCA rebaixam;
  - estar no KEV não leva automaticamente ao topo (P1 exige ransomware ou automatizável + impacto total);
  - a severidade técnica (CVSS) é sempre mostrada à parte, inclusive em CVE crítica recém-publicada;
  - nenhuma justificativa contraditória (ex.: "prova de conceito" junto de "sem sinal de exploração").

Faixas (rótulo P mantido, descrição compreensível):
  P1  Ação imediata     explorada + (ransomware | automatizável com impacto total)
  P2  Alta              explorada (KEV/SSVC) | EPSS ≥ percentil 95
  P3  Avaliar           CVSS ≥ 9 com qualquer sinal ausente/parcial | CVSS ≥ 7 sem EPSS e sem exploração SSVC |
                        CVSS ≥ 7 com sinais de exploração ainda indisponíveis | prova de conceito com CVSS ≥ 7 |
                        EPSS ≥ percentil 80 | telecom/borda com CVSS ≥ 7
  P4  Monitorar         sinais conhecidos e baixos, ou gravidade técnica abaixo de 7
"""

FAIXAS = {"P1": "Ação imediata", "P2": "Alta", "P3": "Avaliar", "P4": "Monitorar"}


def severidade(v):
    s = v.get("cvss")
    return None if s is None else "Crítica" if s >= 9 else "Alta" if s >= 7 else "Média" if s >= 4 else "Baixa"


def prioridade(v):
    """Devolve (P, descrição, motivos[], sinais_desconhecidos[], severidade)."""
    ss = v.get("ssvc") or {}
    exp = (ss.get("exploitation") or "").lower()
    auto = (ss.get("automatable") or "").lower()
    imp = (ss.get("technical_impact") or "").lower()
    pct, cvss, kev = v.get("pct"), v.get("cvss"), v.get("kev")
    rw = v.get("ransomware") == "Known"
    sev = severidade(v)
    desconhecido = [n for n, x in (("EPSS", pct), ("SSVC", ss or None), ("CVSS", cvss)) if x is None]
    sev_txt = f"gravidade {sev.lower()} (CVSS {cvss:.1f})".replace(".", ",") if sev else "gravidade ainda não avaliada"

    def r(p, mot):
        return p, FAIXAS[p], mot, desconhecido, sev

    if kev or exp == "active":
        mot = ["exploração ativa confirmada" + (" (CISA KEV)" if kev else " (SSVC)")]
        if rw:
            mot.append("uso conhecido em ransomware")
        if auto == "yes":
            mot.append("explorável de forma automatizada (SSVC)")
        if imp == "total":
            mot.append("impacto técnico total (SSVC)")
        mot.append(sev_txt)
        if rw or (auto == "yes" and imp == "total"):
            return r("P1", mot)
        return r("P2", mot)
    if pct is not None and pct >= 0.95:
        mot = [f"probabilidade de exploração no percentil {pct * 100:.0f} (EPSS)", sev_txt]
        if exp == "none":
            mot.append("sinais divergentes: SSVC sem exploração registrada; prevalece o sinal mais alto")
        return r("P2", mot)
    if exp == "poc":
        if (cvss or 0) >= 7:
            return r("P3", ["prova de conceito pública (SSVC)", sev_txt])
        return r("P4", ["prova de conceito pública (SSVC)", sev_txt + "; monitorar mudança de exploração"])
    if pct is not None and pct >= 0.80:
        return r("P3", [f"probabilidade de exploração no percentil {pct * 100:.0f} (EPSS)", sev_txt])
    # Informação ausente ou parcial NUNCA rebaixa. SSVC só com "automatable" (sem exploração) conta como ausente.
    faltam = [n for n, x in (("EPSS", pct), ("exploração no SSVC", exp or None)) if x is None]
    if (cvss or 0) >= 9 and faltam or (cvss or 0) >= 7 and pct is None and not exp:
        det = " e ".join(faltam) if faltam else "EPSS"
        mot = [sev_txt, f"sinais de exploração ainda indisponíveis ({det}) — reavaliar quando publicados"]
        if auto == "yes":
            mot.append("explorável de forma automatizada (SSVC)")
        return r("P3", mot)
    if (v.get("lente") or {}).get("telecom") and (cvss or 0) >= 7:
        return r("P3", ["tecnologia de telecom/borda", sev_txt])
    mot = [sev_txt]
    if pct is not None:
        mot.append(f"EPSS no percentil {pct * 100:.0f}")
    if exp == "none":
        mot.append("sem exploração registrada no SSVC")
    if desconhecido:
        mot.append("sinais ausentes: " + ", ".join(desconhecido))
    return r("P4", mot)
