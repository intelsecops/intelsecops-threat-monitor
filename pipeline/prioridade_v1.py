"""Prioridade operacional v1 (SSVC + EPSS), separada da severidade técnica. Ativa só com
publication.prioritization = "v1".

Insumos: exploração confirmada (CISA KEV ou SSVC "active"), uso em ransomware, SSVC (automatizável, impacto
técnico), EPSS em percentil, CVSS e contexto (telecom/borda). Regras de ouro:
  - sinal desconhecido continua desconhecido: EPSS ou SSVC ausentes NUNCA rebaixam; SSVC parcial sem
    "exploitation" = exploração DESCONHECIDA (nunca lida como "sem exploração");
  - estar no KEV não leva automaticamente ao topo (P1 exige ransomware ou automatizável + impacto total);
  - a severidade técnica (CVSS) é sempre mostrada à parte, inclusive em CVE crítica recém-publicada;
  - nenhuma justificativa contraditória (ex.: "prova de conceito" junto de "sem sinal de exploração").

Faixas (rótulo P mantido, descrição compreensível):
  P1  Ação imediata     explorada + (ransomware | automatizável com impacto total)
  P2  Alta              explorada (KEV/SSVC) | EPSS ≥ percentil 95
  P3  Avaliar           CVSS ≥ 9 com EPSS ou exploração desconhecidos |
                        CVSS ≥ 7 com exploração desconhecida e automatizável OU impacto total (qualquer EPSS) |
                        CVSS ≥ 7 sem EPSS e com exploração desconhecida | prova de conceito com CVSS ≥ 7 |
                        EPSS ≥ percentil 80 | telecom/borda com CVSS ≥ 7
  P4  Monitorar         sinais conhecidos e baixos, ou gravidade técnica abaixo de 7. EPSS ausente com SSVC
                        "exploitation: none" e CVSS 7–8,9 fica em P4, com o EPSS declarado como indisponível.
Ordenação dentro de cada faixa: gravidade (CVSS) decrescente, depois EPSS decrescente; valor ausente vai depois
dos valores conhecidos da mesma faixa e é declarado em "sinais indisponíveis".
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
    exp_desconhecida = exp not in ("none", "poc", "active")    # ausente ou parcial = DESCONHECIDA, nunca "sem exploração"
    desconhecido = [n for n, x in (("EPSS", pct), ("exploração (SSVC)", None if exp_desconhecida else exp),
                                   ("CVSS", cvss)) if x is None]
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
    # Informação ausente ou parcial NUNCA rebaixa (pisos P3):
    #  (a) CVSS ≥ 9 com EPSS ou exploração desconhecidos;
    #  (b) CVSS ≥ 7, exploração desconhecida e indicação de automatização OU impacto total (qualquer EPSS);
    #  (c) CVSS ≥ 7 sem EPSS e com exploração desconhecida.
    # EPSS ausente com exploração "none" registrada pelo SSVC (avaliação real, não ausência): P3 só se CVSS ≥ 9;
    # abaixo disso P4, declarando o EPSS como sinal indisponível.
    c = cvss or 0
    faltam = [n for n, x in (("EPSS", pct), ("exploração no SSVC", None if exp_desconhecida else exp)) if x is None]
    indic = [m for m, ok in (("explorável de forma automatizada (SSVC)", auto == "yes"),
                             ("impacto técnico total (SSVC)", imp == "total")) if ok]
    if (c >= 9 and faltam) or (c >= 7 and exp_desconhecida and indic) or (c >= 7 and pct is None and exp_desconhecida):
        mot = [sev_txt, f"sinais de exploração ainda indisponíveis ({' e '.join(faltam)}) — reavaliar quando publicados"]
        return r("P3", mot + indic)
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


def chave_ordem(v):
    """Ordem dentro da faixa: CVSS desc., EPSS (percentil) desc.; ausentes depois dos conhecidos, explicitamente."""
    c, p = v.get("cvss"), v.get("pct")
    return (v.get("prio") or "P9", c is None, -(c or 0), p is None, -(p or 0), v.get("cve") or "")
