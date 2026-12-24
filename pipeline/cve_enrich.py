"""Sprint 04.2 / entrega 3 — enriquecimento das CVEs pelo registro oficial (CVE Program, cvelistV5).

Corrige o defeito `affected[0]` (revisão): nada é truncado ao primeiro item.

Hierarquia de fabricante/produto/versões (da mais forte para a mais fraca, todas preservadas com origem):
  1. container CNA do CVE Record      (oficial — quem atribuiu a CVE)
  2. CISA KEV                         (curado pela CISA; só fabricante/produto)
  3. containers ADP (CISA-ADP etc.)   (suplementar)
  4. NVD — configurações CPE          (derivado; nomes técnicos do dicionário CPE)
Divergências entre fontes NÃO sobrescrevem: vão para `divergencias[]`.

Valores ausentes: vazio, "n/a", "unknown", "-" etc. viram ausência explícita (None), nunca texto inventado.
Funções puras (recebem o JSON do CVE Record); a busca HTTP fica em `fetch_records`, com cache por validade.
"""
import re
from datetime import datetime, timezone

AUSENTE = {"", "n/a", "na", "n.a.", "unknown", "-", "--", "none", "unspecified", "not applicable", "null", "*"}
MAX_AFETADOS = 40          # por CVE; além disso conta em `affected_total` (sem perda silenciosa)
MAX_VERSOES = 12
CVSS_CHAVES = (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0"))
RAW_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{ano}/{grupo}xxx/{cve}.json"
CVE_ID = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
TTL_H = 24                 # validade do registro em cache; depois é relido (vendor/versões costumam ser corrigidos)


def val(s):
    """Texto útil ou None. 'n/a', 'unknown', '-' etc. são ausência, não valor."""
    if not isinstance(s, str):
        return None
    s = re.sub(r"\s+", " ", s).strip()
    return None if s.lower() in AUSENTE else s[:160]


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def raw_url(cve):
    m = CVE_ID.match(cve or "")
    if not m:
        return None
    num = m.group(2)
    return RAW_URL.format(ano=m.group(1), grupo=num[:-3] if len(num) > 3 else "0", cve=cve)


# ───────────────────────────── versões ─────────────────────────────
def _faixa(v):
    """Texto de uma entrada `versions[]` no esquema CVE 5.x."""
    ini, lt, le = val(v.get("version")), val(v.get("lessThan")), val(v.get("lessThanOrEqual"))
    if lt or le:
        partes = []
        if ini and ini != "0":
            partes.append(f"≥ {ini}")
        partes.append(f"< {lt}" if lt else f"≤ {le}")
        return " e ".join(partes)
    return f"= {ini}" if ini else None


def versoes(entrada):
    """(versões normalizadas, textos afetados, textos corrigidos/não afetados)."""
    out, afet, corr = [], [], []
    for v in (entrada.get("versions") or [])[:MAX_VERSOES * 2]:
        if not isinstance(v, dict):
            continue
        st = (v.get("status") or "").lower()
        item = {k: x for k, x in (("status", st or None), ("version", val(v.get("version"))),
                                  ("lessThan", val(v.get("lessThan"))), ("lessThanOrEqual", val(v.get("lessThanOrEqual"))),
                                  ("type", val(v.get("versionType")))) if x}
        fixos = [val(c.get("at")) for c in v.get("changes") or [] if isinstance(c, dict)
                 and (c.get("status") or "").lower() == "unaffected" and val(c.get("at"))]
        if fixos:
            item["fixed"] = fixos[:3]
        out.append(item)
        t = _faixa(v)
        if st == "affected" and t:
            afet.append(t)
        for f in fixos:
            corr.append(f"corrigida em {f}")
        if st == "unaffected" and t:
            corr.append(f"não afetada {t}")
    ded = lambda xs: list(dict.fromkeys(xs))[:MAX_VERSOES]
    return out[:MAX_VERSOES], ded(afet), ded(corr)


# ───────────────────────────── extração do CVE Record ─────────────────────────────
def _produtos(container, origem, confianca):
    prods, sem_ident = [], 0
    for a in container.get("affected") or []:
        if not isinstance(a, dict):
            continue
        ven, prod, pkg = val(a.get("vendor")), val(a.get("product")), val(a.get("packageName"))
        if not (ven or prod or pkg):
            sem_ident += 1                      # entrada sem fabricante, produto nem pacote: contada, não inventada
            continue
        vs, afet, corr = versoes(a)
        e = {"vendor": ven, "product": prod or pkg, "package": pkg if pkg and pkg != prod else None,
             "collection": val(a.get("collectionURL")), "platforms": [p for p in (val(x) for x in a.get("platforms") or []) if p][:4] or None,
             "cpes": [c for c in a.get("cpes") or [] if isinstance(c, str)][:4] or None,
             "default_status": val(a.get("defaultStatus")), "versions_raw": vs or None,
             "versions": afet, "fixed": corr or None, "source": origem, "confidence": confianca}
        prods.append({k: v for k, v in e.items() if v not in (None, [])} | {"versions": afet})
    return prods, sem_ident


def _metricas(container, por):
    out = []
    for m in container.get("metrics") or []:
        for chave, ver in CVSS_CHAVES:
            c = m.get(chave) if isinstance(m, dict) else None
            if isinstance(c, dict) and isinstance(c.get("baseScore"), (int, float)):
                out.append({"ver": ver, "score": float(c["baseScore"]), "sev": val(c.get("baseSeverity")),
                            "vector": val(c.get("vectorString")), "by": por})
    return out


def _ssvc(container, por):
    for m in container.get("metrics") or []:
        o = (m or {}).get("other") or {}
        if o.get("type") == "ssvc":
            ops = {k: v for d in (o.get("content") or {}).get("options") or [] if isinstance(d, dict) for k, v in d.items()}
            r = {"exploitation": val(ops.get("Exploitation")), "automatable": val(ops.get("Automatable")),
                 "technical_impact": val(ops.get("Technical Impact")), "by": por,
                 "at": val((o.get("content") or {}).get("timestamp"))}
            return {k: v for k, v in r.items() if v}
    return None


def extrair(rec, remediacao=False):
    """Tudo o que o CVE Record oferece, sem truncar. None para REJECTED/RESERVED ou registro inválido.
    `remediacao=True` (Sprint 04.4, `publication.remediacao`) acrescenta `_rem` (forma compacta); desligado, a saída
    é idêntica à anterior."""
    r = _extrair(rec)
    if r is not None and remediacao:
        from pipeline import remediacao as _rm     # import tardio: desligado, nada muda
        r["_rem"] = _rm.compactar(rec)
    return r


def _extrair(rec):
    meta = (rec or {}).get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED" or not CVE_ID.match(meta.get("cveId") or ""):
        return None
    cont = rec.get("containers") or {}
    cna = cont.get("cna") or {}
    cna_por = val((cna.get("providerMetadata") or {}).get("shortName")) or val(meta.get("assignerShortName")) or "CNA"
    afetados, sem_ident = _produtos(cna, f"CVE Program (CNA {cna_por})", "oficial")
    metricas, ssvc, cwes, kev_adp = _metricas(cna, f"CNA {cna_por}"), None, [], None
    for p in cna.get("problemTypes") or []:
        for d in p.get("descriptions") or []:
            if re.match(r"^CWE-\d{1,5}$", d.get("cweId") or "") and d["cweId"] not in cwes:
                cwes.append(d["cweId"])
    for adp in cont.get("adp") or []:
        por = val((adp.get("providerMetadata") or {}).get("shortName")) or "ADP"
        a, s = _produtos(adp, f"CVE Program (ADP {por})", "suplementar")
        afetados += a
        sem_ident += s
        metricas += _metricas(adp, f"ADP {por}")
        ssvc = ssvc or _ssvc(adp, f"ADP {por}")
        for m in adp.get("metrics") or []:
            o = (m or {}).get("other") or {}
            if o.get("type") == "kev":
                kev_adp = val((o.get("content") or {}).get("dateAdded"))
        for p in adp.get("problemTypes") or []:
            for d in p.get("descriptions") or []:
                if re.match(r"^CWE-\d{1,5}$", d.get("cweId") or "") and d["cweId"] not in cwes:
                    cwes.append(d["cweId"])
    desc = next((d.get("value") for d in cna.get("descriptions") or [] if (d.get("lang") or "").startswith("en")), None)
    refs = []
    for r in cna.get("references") or []:
        u = r.get("url") if isinstance(r, dict) else None
        if isinstance(u, str) and u.lower().startswith(("https://", "http://")) and u not in [x["url"] for x in refs]:
            refs.append({"url": u[:300], "tags": [t for t in r.get("tags") or [] if isinstance(t, str)][:4]})
    return {"cve": meta["cveId"], "assigner": cna_por, "published": val(meta.get("datePublished")),
            "updated": val(meta.get("dateUpdated")), "title": val(cna.get("title")), "desc": (desc or "")[:600],
            "affected": afetados, "affected_unidentified": sem_ident, "metrics": metricas, "ssvc": ssvc,
            "cwe": cwes[:6], "refs": refs[:10], "kev_adp": kev_adp}


# ───────────────────────────── mesclagem sem perda ─────────────────────────────
# RC-01 (bloqueador 1, revisão): equivalência CONSERVADORA. Nunca por "um nome contém o outro"
# (fundia Windows/Windows Server, Widget/Widget Server). Só igualdade normalizada, com:
#  - aliases de FABRICANTE explícitos e comprovados (nome do CNA × nome do CPE/KEV para a mesma organização);
#  - remoção do nome do fabricante no início do produto ("Apache ActiveMQ" → "activemq" quando o fabricante é Apache),
#    que é como o CPE e o KEV escrevem o mesmo produto.
ALIASES_FABRICANTE = {
    "apachesoftwarefoundation": "apache", "theapachesoftwarefoundation": "apache",
    "microsoftcorporation": "microsoft", "googlellc": "google", "appleinc": "apple",
    "ciscosystems": "cisco", "ciscosystemsinc": "cisco", "fortinetinc": "fortinet",
    "paloaltonetworksinc": "paloaltonetworks", "vmwareinc": "vmware", "broadcomvmware": "vmware",
    "redhatinc": "redhat", "oraclecorporation": "oracle", "ivantiinc": "ivanti", "citrixsystems": "citrix",
    "juniper": "junipernetworks", "zyxelcorporation": "zyxel", "sapse": "sap", "mozillafoundation": "mozilla",
}


def fabricante_canon(x):
    n = norm(x)
    return ALIASES_FABRICANTE.get(n, n)


def produto_canon(prod, ven):
    p, v = norm(prod), fabricante_canon(ven)
    for pref in {v, norm(ven)}:
        if pref and p.startswith(pref) and len(p) > len(pref):
            return p[len(pref):]
    return p


def _mesmo(a, b):
    """Mesmo produto entre fontes: fabricante canônico igual, produto canônico igual, e pacote/ecossistema
    compatíveis (quando ambos declaram). Nomes semelhantes, edições e nomes compostos ficam SEPARADOS."""
    va, vb = fabricante_canon(a.get("vendor")), fabricante_canon(b.get("vendor"))
    if va != vb:
        return False
    if produto_canon(a.get("product"), a.get("vendor")) != produto_canon(b.get("product"), b.get("vendor")):
        return False
    for k in ("package", "ecosystem"):
        if a.get(k) and b.get(k) and norm(a[k]) != norm(b[k]):
            return False
    pa, pb = set(a.get("platforms") or []), set(b.get("platforms") or [])
    return not (pa and pb and pa != pb)


def _de_nvd(lista):
    return [{"vendor": val(a.get("vendor")), "product": val(a.get("product")), "versions": [x for x in a.get("versions") or [] if x],
             "source": "NIST NVD (CPE)", "confidence": "derivado"}
            for a in lista or [] if isinstance(a, dict) and val(a.get("product"))]


def mesclar(v, cna):
    """Atualiza o registro `v` do pipeline com o CVE Record extraído (`cna`, pode ser None).

    - `affected`: lista unificada; cada entrada traz `source` e, quando mais de uma fonte confirma, `sources`.
    - `vendor`/`product` (escalares, compatibilidade): CNA > CISA KEV > ADP > NVD.
    - `cvss_all`: todas as pontuações (CNA, ADP, NVD), sem duplicar; `cvss` só é preenchido se estava vazio.
    - `divergencias`: fabricante/produto que uma fonte afirma e outra não confirma.
    Devolve o próprio `v`."""
    kev_ven = val(v.get("vendor")) if v.get("_vendor_from") == "kev" else None
    kev_prod = val(v.get("product")) if v.get("_vendor_from") == "kev" else None
    candidatos = list((cna or {}).get("affected") or [])
    if kev_ven or kev_prod:
        candidatos.insert(sum(1 for c in candidatos if c["confidence"] == "oficial"),
                          {"vendor": kev_ven, "product": kev_prod, "versions": [], "source": "CISA KEV", "confidence": "curado"})
    candidatos += _de_nvd(v.get("affected"))
    unidos = []
    for c in candidatos:
        # registros da MESMA fonte nunca se fundem (cada um pode ter versões/plataformas próprias)
        alvo = next((u for u in unidos if c["source"] not in u["sources"] and _mesmo(u, c)), None)
        if alvo is None:
            unidos.append(dict(c, sources=[c["source"]]))
            continue
        if c["source"] not in alvo["sources"]:
            alvo["sources"].append(c["source"])
        if not alvo.get("versions") and c.get("versions"):          # versões da fonte mais forte que as tem
            alvo["versions"], alvo["versions_from"] = c["versions"], c["source"]
        elif c.get("versions") and c["versions"] != alvo.get("versions"):
            alvo.setdefault("versions_alt", {})[c["source"]] = c["versions"][:MAX_VERSOES]
        for k in ("fixed", "package", "cpes", "default_status"):
            if not alvo.get(k) and c.get(k):
                alvo[k] = c[k]
    total = len(unidos)
    v["affected"] = unidos[:MAX_AFETADOS] or None
    v["affected_total"] = total
    if cna and cna.get("affected_unidentified"):
        v["affected_unidentified"] = cna["affected_unidentified"]

    # escalares: primeira entrada com fabricante E produto, na ordem de força
    ordem = ("oficial", "curado", "suplementar", "derivado")
    melhor = next((u for o in ordem for u in unidos if u["confidence"] == o and u.get("vendor") and u.get("product")), None) \
        or next((u for o in ordem for u in unidos if u["confidence"] == o and u.get("product")), None)
    if melhor:
        v["vendor"], v["product"] = melhor.get("vendor") or "", melhor["product"]
        v["_vendor_src"] = melhor["source"]
    extra = total - 1 if melhor else 0
    v["vendor_label"] = (" ".join(x for x in (v.get("vendor"), v.get("product")) if x) + (f" +{extra} produto(s)" if extra else "")) or None

    # divergências: fonte oficial × derivada/curada que não se confirmam mutuamente
    divs = []
    oficiais = [u for u in unidos if u["confidence"] == "oficial"]
    if oficiais:
        for u in unidos:
            if u["confidence"] in ("curado", "derivado") and len(u["sources"]) == 1:
                divs.append({"campo": "fabricante/produto", "fonte": u["source"],
                             "valor": " ".join(x for x in (u.get("vendor"), u.get("product")) if x),
                             "oficial": [" ".join(x for x in (o.get("vendor"), o.get("product")) if x) for o in oficiais][:3]})
    v["divergencias"] = divs[:10] or None

    # CVSS: todas as pontuações, sem duplicatas (versão + autor + vetor)
    todas, vistos = [], set()
    for m in list(v.get("cvss_all") or []) + list((cna or {}).get("metrics") or []):
        por = m.get("by")
        por = {"CNA": "CNA (via NVD)"}.get(por, por)
        chave = (m.get("ver"), norm(por), m.get("vector") or m.get("score"))
        if chave in vistos or not isinstance(m.get("score"), (int, float)):
            continue
        vistos.add(chave)
        todas.append({k: x for k, x in (("ver", m.get("ver")), ("score", m["score"]), ("sev", m.get("sev")),
                                        ("vector", m.get("vector")), ("by", por)) if x is not None})
    v["cvss_all"] = todas or None
    if v.get("cvss") is None and cna and cna.get("metrics"):
        sel = next((m for ver in ("3.1", "3.0", "4.0", "2.0") for m in cna["metrics"] if m["ver"] == ver and m["by"].startswith("CNA")), None) \
            or next((m for ver in ("3.1", "3.0", "4.0", "2.0") for m in cna["metrics"] if m["ver"] == ver), None)
        if sel:
            v["cvss"], v["cvss_ver"], v["cvss_by"] = sel["score"], sel["ver"], sel["by"]
    if cna:
        v["ssvc"] = cna.get("ssvc")
        v["cwe"] = list(dict.fromkeys(list(v.get("cwe") or []) + cna.get("cwe", [])))[:6] or None
        if not v.get("refs") and cna.get("refs"):
            v["refs"] = [{"url": r["url"], "tags": ["Referência da CNA"]} for r in cna["refs"][:6]]
        if not (v.get("desc") or "").strip() and cna.get("desc"):
            v["desc"] = cna["desc"]
        v["cve_assigner"], v["cve_updated"] = cna.get("assigner"), cna.get("updated")
        if not v.get("pub") and cna.get("published"):          # data de publicação do registro oficial
            v["pub"] = cna["published"][:10]
    return v


def fprov(v):
    """Proveniência por campo do que este módulo forneceu (complementa nvd.provenance)."""
    fp = {}
    if "affected_total" not in v:                 # registro não passou por `mesclar` (CVE Program desligado)
        return fp
    src = v.get("_vendor_src") or ""
    if src and (v.get("vendor") or v.get("product")):
        tipo = "fornecido" if src.startswith(("CVE Program", "CISA KEV")) else "derivado"
        fp["vendor"] = fp["product"] = f"{tipo}:{src}"[:60]
    if v.get("affected"):
        fs = {s for a in v["affected"] for s in a.get("sources") or [a.get("source") or ""]}
        fp["versions"] = ("fornecido:CVE Program" if any(s.startswith("CVE Program") for s in fs) else "derivado:CPE (NVD)")
    by = v.get("cvss_by") or ""
    if v.get("cvss") is not None and by.startswith(("CNA ", "ADP ")):
        fp["cvss"] = f"fornecido:CVE Program ({by})"[:60]
    if v.get("ssvc"):
        fp["ssvc"] = f"fornecido:CVE Program ({v['ssvc'].get('by', 'ADP')})"[:60]
    return fp


# ───────────────────────────── busca com cache ─────────────────────────────
def fetch_records(http_json, cves, prev=None, now=None, limite=120, remediacao=False):
    """Lê os CVE Records. Reaproveita o cache (`prev`: {cve: {"at", "rec"}}) por TTL_H; consultas novas até
    `limite` (primeiro as que nunca foram lidas). Falha de um registro não derruba os demais.
    Devolve ({cve: extraído}, novo_cache, estatística)."""
    now = now or datetime.now(timezone.utc)
    prev = prev or {}
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    out, cache, st = {}, {}, {"reused": 0, "fetched": 0, "failed": 0, "not_published": 0, "skipped_quota": 0}

    def idade(c):
        try:
            return (now - datetime.fromisoformat(prev[c]["at"].replace("Z", "+00:00"))).total_seconds() / 3600
        except (KeyError, TypeError, ValueError, AttributeError):
            return None
    if remediacao:   # registros em cache anteriores à remediação: relidos (dentro da cota), nunca inventados
        prev = {c: x for c, x in prev.items() if not (isinstance(x, dict) and x.get("rec") and "_rem" not in x["rec"])}
    novos = [c for c in cves if idade(c) is None]
    vencidos = sorted((c for c in cves if idade(c) is not None and idade(c) >= TTL_H), key=lambda c: -idade(c))
    for c in cves:
        a = idade(c)
        if a is not None and a < TTL_H:
            cache[c] = prev[c]
            if prev[c].get("rec"):
                out[c] = prev[c]["rec"]
            st["reused"] += 1
    for i, c in enumerate(novos + vencidos):
        if i >= limite:
            st["skipped_quota"] += 1
            if c in prev and prev[c].get("rec"):            # vencido sem nova leitura: continua valendo, marcado
                out[c], cache[c] = prev[c]["rec"], prev[c]
            continue
        url = raw_url(c)
        try:
            r = extrair(http_json(url), remediacao) if url else None
        except Exception:                                   # noqa: BLE001 — um registro ruim não derruba a coleta
            st["failed"] += 1
            if c in prev and prev[c].get("rec"):
                out[c], cache[c] = prev[c]["rec"], prev[c]
            continue
        st["fetched"] += 1
        if r is None:
            st["not_published"] += 1
        cache[c] = {"at": stamp, "rec": r}
        if r:
            out[c] = r
    return out, cache, st


# ───────────────────────────── qualidade ─────────────────────────────
CAMPOS_QUALIDADE = ("vendor", "product", "versions", "fixed", "cvss", "cvss_vector", "epss", "cwe", "exploitation", "refs", "published", "updated")


def preenchimento(vulns):
    """Taxa de preenchimento por campo (0–100 %). Base: lista de registros do pipeline/publicação."""
    n = len(vulns) or 1
    tem = {
        "vendor": lambda v: bool(val(v.get("vendor"))),
        "product": lambda v: bool(val(v.get("product"))),
        "versions": lambda v: any(a.get("versions") for a in v.get("affected") or []),
        "fixed": lambda v: any(a.get("fixed") for a in v.get("affected") or []),
        "cvss": lambda v: v.get("cvss") is not None,
        "cvss_vector": lambda v: any(m.get("vector") for m in v.get("cvss_all") or []),
        "epss": lambda v: v.get("epss") is not None,
        "cwe": lambda v: bool(v.get("cwe")),
        "exploitation": lambda v: bool(v.get("kev")) or bool((v.get("ssvc") or {}).get("exploitation")),
        "refs": lambda v: bool(v.get("refs")),
        "published": lambda v: bool(v.get("pub") or v.get("published")),
        "updated": lambda v: bool(v.get("mod") or v.get("cve_updated")),
    }
    return {k: round(100 * sum(1 for v in vulns if tem[k](v)) / n, 1) for k in CAMPOS_QUALIDADE} | {"n": len(vulns)}
