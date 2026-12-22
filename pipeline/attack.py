"""Sprint 04.2 / entrega 3 — MITRE ATT&CK como referência estruturada, versionada e atribuída (módulo Atores).

Licença (verificada em 22/12/2026, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/):
licença não exclusiva e sem royalties para pesquisa, desenvolvimento e uso comercial, desde que cada cópia
reproduza a designação de copyright e a licença da MITRE. ATT&CK é REFERÊNCIA CURADA (o que foi documentado
publicamente), não feed de incidentes: estar no catálogo não significa atividade atual.

Fonte: github.com/mitre-attack/attack-stix-data (STIX 2.1, enterprise-attack.json).
"""
import re

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
LICENSE = {"name": "MITRE ATT&CK Terms of Use", "url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
           "attribution": "© {ano} The MITRE Corporation. This work is reproduced and distributed with the permission of "
                          "The MITRE Corporation. ATT&CK® é marca registrada da MITRE."}
BR = re.compile(r"\b(Brazil|Brazilian|Latin America|LATAM|South America|Portuguese-speaking)\b", re.I)
BANK = re.compile(r"\bbanking\b|\bbank(?:ing)? trojan\b|\bfinancial institutions?\b", re.I)
RANSOM = re.compile(r"\bransomware\b", re.I)
TELECOM = re.compile(r"\btelecom\w*\b|\btelecommunications?\b|\bmobile (?:network )?operators?\b|\bISPs?\b|\binternet service providers?\b", re.I)


def _limpa(txt, n=320):
    """Remove citações e links markdown do texto do ATT&CK; primeira(s) frase(s) até n caracteres."""
    t = re.sub(r"\(Citation:[^)]*\)", "", txt or "")
    t = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) <= n:
        return t
    corte = t.rfind(". ", 0, n)
    return t[: corte + 1] if corte > 80 else t[: n - 1].rstrip() + "…"


def _ext(o):
    r = next((x for x in o.get("external_references") or [] if x.get("source_name") == "mitre-attack"), {})
    return r.get("external_id"), r.get("url")


def extrair(bundle):
    """Grupos, campanhas e software (malware/ferramenta) com relações 'uses'. Revogados e obsoletos ficam de fora."""
    objs = bundle.get("objects") or []
    vivos = {o["id"]: o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated") and o.get("id")}
    colecao = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    tecnicas = {i: o for i, o in vivos.items() if o["type"] == "attack-pattern"}
    software = {i: o for i, o in vivos.items() if o["type"] in ("malware", "tool")}
    usa = {}
    for r in objs:
        if r.get("type") == "relationship" and r.get("relationship_type") == "uses" and not r.get("revoked") \
                and r.get("source_ref") in vivos and r.get("target_ref") in vivos:
            usa.setdefault(r["source_ref"], set()).add(r["target_ref"])
    grupos = []
    for i, o in vivos.items():
        if o["type"] != "intrusion-set":
            continue
        gid, url = _ext(o)
        alvos = usa.get(i, set())
        sw = sorted({software[s]["name"] for s in alvos if s in software})
        desc_total = " ".join([o.get("description") or ""] + [software[s].get("description") or "" for s in alvos if s in software])
        grupos.append({
            "id": gid, "name": o.get("name"), "aliases": [a for a in (o.get("aliases") or []) if a != o.get("name")][:8],
            "url": url, "modified": (o.get("modified") or "")[:10], "version": o.get("x_mitre_version"),
            "resumo_attack": _limpa(o.get("description")),   # texto do ATT&CK (licença permite reprodução com aviso)
            "techniques": sorted({_ext(tecnicas[t])[0] for t in alvos if t in tecnicas and _ext(tecnicas[t])[0]}),
            "software": sw[:30], "software_total": len(sw),
            "platforms": sorted({p for t in alvos if t in tecnicas for p in tecnicas[t].get("x_mitre_platforms") or []}),
            "refs": [{"fonte": r.get("source_name"), "url": r["url"]} for r in o.get("external_references") or []
                     if r.get("url") and r.get("source_name") != "mitre-attack"
                     and str(r["url"]).startswith("https://")][:3],
            # sinais textuais do PRÓPRIO ATT&CK (rotulados como tal; não são atribuição da IntelSecOps)
            "sinais": [k for k, rx, txt in (("brasil", BR, o.get("description")), ("bancario", BANK, o.get("description")),
                                             ("ransomware", RANSOM, o.get("description")), ("telecom", TELECOM, o.get("description")))
                       if rx.search(txt or "")],
        })
    familias = []
    for i, o in software.items():
        d = o.get("description") or ""
        if o["type"] == "malware" and BR.search(d) and re.search(r"\bbanking\b", d, re.I):   # família bancária: exige "banking"
            sid, url = _ext(o)
            familias.append({"id": sid, "name": o.get("name"), "aliases": [a for a in (o.get("x_mitre_aliases") or []) if a != o.get("name")][:5],
                             "url": url, "modified": (o.get("modified") or "")[:10], "resumo_attack": _limpa(d, 260)})
    grupos.sort(key=lambda g: (g["name"] or "").lower())
    familias.sort(key=lambda f: (f["name"] or "").lower())
    ano = (colecao.get("modified") or "2026")[:4]
    return {"source": "MITRE ATT&CK", "domain": "enterprise-attack", "version": colecao.get("x_mitre_version"),
            "released": (colecao.get("modified") or "")[:10],
            "license": dict(LICENSE, attribution=LICENSE["attribution"].format(ano=ano)),
            "nota": "Referência curada de comportamentos documentados publicamente. Estar no catálogo não indica "
                    "atividade atual nem ameaça ao seu ambiente. Sinais (Brasil, bancário, ransomware, telecom) vêm "
                    "do texto do próprio ATT&CK.",
            "criterio_atualizacao": "Consulta diária ao repositório oficial (attack-stix-data); o conteúdo muda nas versões "
                                    "do ATT&CK (em geral, abril e outubro). Data de referência = data de lançamento da versão.",
            "groups": grupos, "br_banking_families": familias}


def vincular(curados, catalogo):
    """Liga perfis da curadoria manual ao grupo ATT&CK correspondente (nome ou alias idênticos, sem fuzzy)."""
    idx = {}
    for g in catalogo.get("groups") or []:
        for n in [g["name"]] + g["aliases"]:
            idx.setdefault(re.sub(r"[^a-z0-9]", "", (n or "").lower()), g)
    out = {}
    for a in curados or []:
        nomes = re.split(r"[(),/]| ex-| aka ", a.get("n") or "")
        for n in nomes:
            k = re.sub(r"[^a-z0-9]", "", n.lower())
            if len(k) >= 4 and k in idx:
                out[a["n"]] = {"id": idx[k]["id"], "name": idx[k]["name"], "url": idx[k]["url"]}
                break
    return out
