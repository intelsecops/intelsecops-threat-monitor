"""Sprint 04.2 / entrega 3 — lente Brasil & Telecom (classificação IntelSecOps com critério publicado).

Regras (S042-MATRIZ-AMPLIADA §4, aprovadas como direção na revisão):
- casamento POR CAMPO (fabricante, produto, pacote, CPE, título de aviso), nunca por texto livre de descrição;
- "Brasil" exige pontuação ≥ 3 com dois sinais independentes quando a fonte não é nacional;
- "Telecom" exige categoria técnica identificada (CPE/roteador, borda/VPN, núcleo/operadora, DNS/BGP, OSS/BSS);
- o resultado é uma CLASSIFICAÇÃO, com motivos legíveis; não é fato da fonte nem atribuição.
Listas versionadas em `VERSAO`; mudanças exigem revisão.
"""
import re

VERSAO = "lente-2026-12-22"

# categoria técnica → padrões de fabricante|produto (minúsculas, sem acento)
TELECOM = {
    "CPE / roteador de acesso": [r"\b(d-?link|tp-?link|zyxel|draytek|tenda|netgear|totolink|mikrotik|intelbras|multilaser|"
                                 r"huawei.*(hg|echolife|ont|optix)|zte.*(zxhn|f6\d\d|ont)|fiberhome|nokia.*(g-\d|ont)|"
                                 r"ubiquiti|edgerouter|airos|archer|routeros)\b", r"\b(tr-?069|cwmp|ont|onu|gpon)\b"],
    "Borda / VPN / firewall": [r"\b(fortios|fortigate|fortiproxy|pan-?os|globalprotect|netscaler|citrix adc|ivanti connect|"
                               r"pulse connect|sonicos|sonicwall|asa\b|firepower|ftd\b|sophos firewall|check ?point|"
                               r"junos|srx|big-?ip|cisco ios xe|ios xr|zyxel.*(firewall|usg|atp|vpn))\b"],
    "Núcleo / equipamento de operadora": [r"\b(ericsson|nokia (sr os|7750|netact)|huawei (ne\d+|cloudengine|usg)|zte (zxr10|zxun)|"
                                          r"juniper mx|cisco (asr|ncs|crs)|ims\b|epc\b|5g ?core|amf\b|smf\b|upf\b|ss7|diameter|gtp)\b"],
    "DNS / BGP / roteamento": [r"\b(bind ?9?|unbound|powerdns|knot dns|dnsmasq|frrouting|quagga|bird\b|openbgpd|rpki|routinator)\b"],
    "OSS / BSS / gestão de rede": [r"\b(netact|u2000|imaster|nce\b|zabbix|solarwinds|prtg|librenms|netbox)\b"],
}
TELECOM_RX = {k: [re.compile(p, re.I) for p in v] for k, v in TELECOM.items()}

# fornecedores/produtos com base instalada relevante no Brasil (lista curada, versionada)
BR_BASE = re.compile(r"\b(intelbras|positivo|multilaser|totvs|senior sistemas|linx|stone|cielo|pagseguro|"
                     r"gov\.br|serpro|dataprev|e-?sus|pje|sei\b|siafi|nfe|nfs-?e|pix)\b", re.I)
FONTES_NACIONAIS = {"CISC Gov.br", "Anatel", "CAIS/RNP", "GSI"}
try:                                   # órgãos nacionais preparados no ambiente privado
    from pipeline import restritas as _R
    FONTES_NACIONAIS |= set(getattr(_R, "FONTES_NACIONAIS", ()))
except ImportError:
    pass
SETOR_REGULADO = re.compile(r"\b(bank|banking|financial|payment|energy|electric|scada|ics|telecom|health|hospital|government)\b", re.I)
EXCLUSAO = re.compile(r"\b(brasil(?:ia)? font|telecom italia sparkle test)\b", re.I)   # termos ambíguos conhecidos


def _campos(v):
    """Só campos estruturados (nunca a descrição livre)."""
    partes = [v.get("vendor"), v.get("product")]
    for a in v.get("affected") or []:
        partes += [a.get("vendor"), a.get("product"), a.get("package")]
    partes += v.get("cpe") or []
    return " | ".join(p for p in partes if isinstance(p, str))


def classificar_vuln(v):
    """Devolve {"telecom": [categorias], "brasil": {"pontos", "motivos"}, "versao"} ou None se nada se aplica."""
    campos = _campos(v)
    if not campos or EXCLUSAO.search(campos):
        return None
    tel = [cat for cat, rxs in TELECOM_RX.items() if any(rx.search(campos) for rx in rxs)]
    pts, mot = 0, []
    if BR_BASE.search(campos):
        pts += 1
        mot.append("fornecedor/produto com base instalada relevante no Brasil (lista curada)")
    if tel:
        pts += 1
        mot.append("setor regulado no Brasil: telecomunicações (Anatel, Res. 740/2020)")
    elif SETOR_REGULADO.search(campos):
        pts += 1
        mot.append("produto de setor regulado no Brasil")
    if v.get("kev"):
        pts += 1
        mot.append("exploração confirmada (CISA KEV)")
    out = {"versao": VERSAO}
    if tel:
        out["telecom"] = tel
        # E4 — tipo de relação (nunca "ataque contra operadora": é exposição potencial do setor)
        out["relacao"] = ("vulnerabilidade potencialmente relevante para o setor"
                          if (v.get("kev") or (v.get("cvss") or 0) >= 7) else "produto utilizado no setor de telecomunicações")
    if pts >= 3 and BR_BASE.search(campos):          # dois sinais independentes, um deles específico do Brasil
        out["brasil"] = {"pontos": pts, "motivos": mot}
    return out if len(out) > 1 else None


def classificar_aviso(n):
    """Avisos/notícias: fonte nacional oficial vale 2; título com Brasil vale 1; categoria telecom pelo título."""
    titulo = n.get("title") or ""
    pts, mot = 0, []
    if (n.get("_src") or n.get("feed")) in FONTES_NACIONAIS:
        pts += 2
        mot.append("fonte nacional oficial")
    if re.search(r"\b(brasil|brazil|brasileir)", titulo, re.I):
        pts += 1
        mot.append("menção explícita ao Brasil no título")
    if BR_BASE.search(titulo):
        pts += 1
        mot.append("fornecedor/serviço com base instalada no Brasil")
    tel = [cat for cat, rxs in TELECOM_RX.items() if any(rx.search(titulo) for rx in rxs)]
    out = {"versao": VERSAO}
    if tel:
        out["telecom"] = tel
    if pts >= 3 or (pts >= 2 and "fonte nacional oficial" in mot):
        out["brasil"] = {"pontos": pts, "motivos": mot}
        out["relacao"] = ("campanha direcionada ao Brasil (aviso oficial)" if "fonte nacional oficial" in mot
                          and "menção explícita ao Brasil no título" in mot else "aviso com relevância nacional")
    return out if len(out) > 1 else None
