"""NVD — extração detalhada (Sprint 03 E3B: DATA-007..012 e CTI-010).

Nada aqui inventa dado: cada campo vem do registro CVE 2.0 do NVD ou fica ausente.

DATA-007 — CVSS
  Todas as métricas publicadas são preservadas separadamente (`cvss_all`: versão, pontuação, gravidade,
  vetor, tipo Primary/Secondary e quem pontuou: NVD ou CNA). A pontuação EXIBIDA e usada na classificação
  (`cvss`, `cvss_ver`, `cvss_by`) segue uma regra única, SEL_ORDER, alinhada ao critério de seleção da
  consulta ao NVD (severidade CVSS v3): v3.1/v3.0 do NVD → v3.1/v3.0 da CNA → v4.0 do NVD → v4.0 da CNA →
  v2. Assim, quem entra no recorte por "v3 alta/crítica" é exibido e classificado pela mesma métrica.
  As demais versões aparecem no detalhe e no CSV, nunca misturadas.

DATA-008/009/010/011 — fabricante, produto, versões e CPE
  Derivados das configurações CPE do NVD (`vulnerable: true`). Fabricante/produto do KEV, quando
  existem, têm precedência (fornecidos pela CISA). Intervalos de versão citados como estão no CPE
  (≥, >, ≤, <). CPE com versão curinga e sem intervalo: "versão não especificada no CPE" — nunca
  "todas as versões".

DATA-012 — fornecido × derivado × inferido
  `fprov`: origem de cada campo (fornecido pela fonte, derivado do CPE, calculado, inferido).

CTI-010 — últimas CVEs
  Três recortes distintos, com janelas declaradas: publicadas recentemente (pubStartDate), atualizadas
  recentemente (lastModStartDate) e adicionadas ao KEV (dateAdded, do catálogo da CISA). Não é
  cobertura global: o CVE Program (fonte primária) aguarda licenciamento e o recorte do NVD é limitado
  por gravidade e por janela.
"""
from datetime import timedelta

SEL_ORDER = [("Primary", "3.1"), ("Primary", "3.0"), ("Secondary", "3.1"), ("Secondary", "3.0"),
             ("Primary", "4.0"), ("Secondary", "4.0"), ("Primary", "2.0"), ("Secondary", "2.0")]
CVSS_RULE = ("Exibida e classificada pela mesma métrica: CVSS v3.1/v3.0 do NVD; na falta, v3.x da CNA; "
             "depois v4.0 (NVD, CNA); por último v2. As demais versões ficam no detalhe.")
METRIC_KEYS = (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0"))
NVD_SOURCE = "nvd@nist.gov"
REF_TAGS_OK = ("Vendor Advisory", "Patch", "Mitigation", "Release Notes", "US Government Resource",
               "Third Party Advisory")
REF_TAGS_PT = {"Vendor Advisory": "Boletim do fabricante", "Patch": "Correção", "Mitigation": "Mitigação",
               "Release Notes": "Notas de versão", "US Government Resource": "Governo dos EUA",
               "Third Party Advisory": "Boletim de terceiro"}
MAX_PRODUCTS, MAX_RANGES, MAX_CPE, MAX_REFS = 8, 6, 15, 6

# janelas do CTI-010 (declaradas na interface e no status)
WINDOW_PUB_DAYS, WINDOW_MOD_DAYS, WINDOW_KEV_DAYS = 3, 3, 7
RECENT_MIN_SCORE = 7.0          # publicadas: CVSS selecionado ≥ 7,0 (alta ou crítica)
MOD_MIN_SCORE = 9.0             # atualizadas: CVSS selecionado ≥ 9,0 (crítica), igual à consulta
# E3C (achado do Ghost): o critério EFETIVO de inclusão em cada recorte é a métrica SELECIONADA, com o
# mesmo limiar da consulta daquele recorte. A consulta ao NVD só pré-filtra; quem decide é a seleção.
WINDOW_MIN = {"pub": RECENT_MIN_SCORE, "mod": MOD_MIN_SCORE}


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def cvss_metrics(cve):
    """Todas as métricas CVSS, separadas por versão. Sem e-mail da fonte: só NVD ou CNA."""
    out = []
    m = cve.get("metrics") or {}
    for key, ver in METRIC_KEYS:
        for x in m.get(key) or []:
            d = x.get("cvssData") or {}
            score = _num(d.get("baseScore"))
            if score is None:
                continue
            sev = d.get("baseSeverity") or x.get("baseSeverity")
            out.append({"ver": str(d.get("version") or ver), "score": score,
                        "sev": str(sev).upper() if sev else None,
                        "vector": d.get("vectorString") if isinstance(d.get("vectorString"), str) else None,
                        "type": "Primary" if x.get("type") == "Primary" else "Secondary",
                        "by": "NVD" if x.get("source") == NVD_SOURCE or (x.get("type") == "Primary" and not x.get("source"))
                        else "CNA"})
    return out


def select_cvss(metrics):
    for typ, ver in SEL_ORDER:
        for mt in metrics:
            if mt["type"] == typ and mt["ver"] == ver:
                return mt
    return None


def _cpe_unescape(s):
    return str(s).replace("\\", "")


def _range_text(cm, version):
    parts = []
    for k, op in (("versionStartIncluding", "≥"), ("versionStartExcluding", ">"),
                  ("versionEndIncluding", "≤"), ("versionEndExcluding", "<")):
        if cm.get(k):
            parts.append(f"{op} {cm[k]}")
    if parts:
        return " e ".join(parts)
    if version not in ("*", "-", ""):
        return f"= {version}"
    if version == "-":
        return "sem versão aplicável (CPE '-')"
    return "versão não especificada no CPE"


def _cpe_matches(node):
    for cm in node.get("cpeMatch") or []:
        yield cm
    for child in node.get("children") or []:      # formato antigo / aninhado
        yield from _cpe_matches(child)


def affected(cve):
    """(produtos afetados, lista de CPE). Só `vulnerable: true`. Ordem estável de aparição."""
    prods, cpes = {}, []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for cm in _cpe_matches(node):
                if not cm.get("vulnerable"):
                    continue
                crit = cm.get("criteria") or ""
                parts = crit.split(":")
                if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
                    continue
                if crit not in cpes:
                    cpes.append(crit)
                vendor, product, version = (_cpe_unescape(p) for p in parts[3:6])
                key = (vendor, product)
                if key not in prods:
                    if len(prods) >= MAX_PRODUCTS:
                        continue
                    prods[key] = []
                rt = _range_text(cm, version)
                if rt not in prods[key] and len(prods[key]) < MAX_RANGES:
                    prods[key].append(rt)
    out = [{"vendor": v, "product": p, "versions": r} for (v, p), r in prods.items()]
    return out, cpes[:MAX_CPE]


def references(cve):
    """Referências oficiais (boletim, correção, mitigação...). Links marcados como Exploit nunca saem."""
    good = []
    for r in cve.get("references") or []:
        url, tags = r.get("url"), [t for t in (r.get("tags") or []) if isinstance(t, str)]
        if not isinstance(url, str) or not url.lower().startswith(("https://", "http://")):
            continue
        if "Exploit" in tags:
            continue
        ok = [t for t in tags if t in REF_TAGS_OK]
        if ok:
            good.append((REF_TAGS_OK.index(ok[0]), {"url": url, "tags": [REF_TAGS_PT[t] for t in ok]}))
    good.sort(key=lambda x: x[0])
    seen, out = set(), []
    for _, r in good:
        if r["url"] not in seen:
            seen.add(r["url"])
            out.append(r)
    return out[:MAX_REFS]


def weaknesses(cve):
    out = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value")
            if isinstance(v, str) and v.startswith("CWE-") and v not in out:
                out.append(v)
    return out[:4]


def extract(cve):
    """Registro detalhado a partir de um item `cve` da API 2.0. None se rejeitado ou sem id."""
    cid = cve.get("id")
    if not cid or str(cve.get("vulnStatus", "")).lower() == "rejected":
        return None
    metrics = cvss_metrics(cve)
    sel = select_cvss(metrics)
    prods, cpes = affected(cve)
    desc = next((x.get("value") for x in cve.get("descriptions") or [] if x.get("lang") == "en"), "") or ""
    rec = {"cve": cid, "pub": str(cve.get("published") or "")[:10] or None,
           "mod": str(cve.get("lastModified") or "")[:10] or None,
           "nvd_status": cve.get("vulnStatus") or None,
           "cvss": sel["score"] if sel else None, "cvss_ver": sel["ver"] if sel else None,
           "cvss_by": sel["by"] if sel else None,
           "cvss_all": [{k: m[k] for k in ("ver", "score", "sev", "vector", "by") if m.get(k) is not None}
                        for m in metrics] or None,
           "affected": prods or None, "cpe": cpes or None, "refs": references(cve) or None,
           "cwe": weaknesses(cve) or None, "desc": desc[:600]}
    return rec


def provenance(v, primary):
    """DATA-012: origem de cada campo do registro final (fornecido / derivado / calculado / inferido)."""
    fp = {}
    if v.get("vendor"):
        fp["vendor"] = "fornecido:CISA KEV" if v.get("_vendor_from") == "kev" else "derivado:CPE (NVD)"
    if v.get("product"):
        fp["product"] = "fornecido:CISA KEV" if v.get("_vendor_from") == "kev" else "derivado:CPE (NVD)"
    if v.get("affected"):
        fp["versions"] = "derivado:CPE (NVD)"
    if v.get("cvss") is not None:
        fp["cvss"] = "fornecido:NVD" if v.get("cvss_by") == "NVD" else "fornecido:CNA (via NVD)"
    if v.get("epss") is not None:
        fp["epss"] = "fornecido:FIRST EPSS"
    if v.get("kev"):
        fp["exploitation"] = "fornecido:CISA KEV"
    if v.get("watch"):
        fp["watch"] = "inferido:palavras-chave da watchlist"
    fp["prio"] = "calculado:regra de prioridade v0"
    return fp


def nvd_recent(nvd_get, now, sleep, has_key=False, max_pages=3):
    """CTI-010: publicadas (alta/crítica, janela WINDOW_PUB_DAYS) e atualizadas (crítica, WINDOW_MOD_DAYS).

    Devolve (registros, estatística). Cada registro traz `rec_in`: em quais recortes da CONSULTA entrou.
    Em cada recorte, o registro só entra se a métrica SELECIONADA atingir o limiar daquele recorte
    (WINDOW_MIN); senão é descartado daquele recorte e contado. Ex.: NVD v3.1 = 7,5 e CNA v3.1 = 9,8 →
    selecionada 7,5 → entra em "publicadas" (≥ 7), não em "atualizadas" (≥ 9)."""
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    pub0, mod0 = now - timedelta(days=WINDOW_PUB_DAYS), now - timedelta(days=WINDOW_MOD_DAYS)
    queries = [("pub", {"pubStartDate": pub0.strftime(fmt), "pubEndDate": now.strftime(fmt), "cvssV3Severity": "CRITICAL"}),
               ("pub", {"pubStartDate": pub0.strftime(fmt), "pubEndDate": now.strftime(fmt), "cvssV3Severity": "HIGH"}),
               ("mod", {"lastModStartDate": mod0.strftime(fmt), "lastModEndDate": now.strftime(fmt),
                        "cvssV3Severity": "CRITICAL"})]
    out, stats = {}, {"received": 0, "below_cut": 0, "rejected": 0, "truncated": False,
                      "below_cut_by_window": {"pub": 0, "mod": 0}}
    first = True
    for tag, base in queries:
        idx, pages = 0, 0
        while True:
            if not first:
                sleep(0.8 if has_key else 6.5)
            first = False
            d = nvd_get({**base, "startIndex": idx, "resultsPerPage": 200})
            for it in d.get("vulnerabilities") or []:
                stats["received"] += 1
                r = extract(it.get("cve") or {})
                if r is None:
                    stats["rejected"] += 1
                    continue
                if r["cvss"] is None or r["cvss"] < WINDOW_MIN[tag]:
                    stats["below_cut"] += 1
                    stats["below_cut_by_window"][tag] += 1
                    continue
                if tag == "mod" and r.get("mod") and r.get("mod") == r.get("pub"):
                    continue          # publicada no mesmo dia: é "publicada recentemente", não "atualizada"
                cur = out.setdefault(r["cve"], dict(r, rec_in=[]))
                if tag not in cur["rec_in"]:
                    cur["rec_in"].append(tag)
            idx += d.get("resultsPerPage") or 0
            pages += 1
            if idx >= (d.get("totalResults") or 0):
                break
            if pages >= max_pages:
                stats["truncated"] = True
                break
    recs = list(out.values())
    for r in recs:
        if r.get("affected"):
            r["vendor"], r["product"] = r["affected"][0]["vendor"], r["affected"][0]["product"]
        r["name"] = (r.get("desc") or "")[:120]
        r["src"] = f"https://nvd.nist.gov/vuln/detail/{r['cve']}"
        r["nvd_at"], r["nvd_stale"] = now.strftime("%Y-%m-%dT%H:%M:%SZ"), False
    return recs, stats


DETAIL_FIELDS = ("pub", "mod", "nvd_status", "cvss", "cvss_ver", "cvss_by", "cvss_all", "affected", "cpe", "refs", "cwe")
DETAIL_TTL_H = 7 * 24          # validade do detalhe do NVD; depois disso é revalidado (com prioridade ao mais velho)
DETAIL_MAX_STALE_H = 30 * 24   # além disso o detalhe vencido deixa de ser publicado (o registro fica sem ele)


def _age_h(ts, now):
    from datetime import datetime
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return (now - t).total_seconds() / 3600


def nvd_detail_many(nvd_get, cves, sleep, has_key=False, limit=None, prev=None, now=None):
    """Enriquecimento detalhado dos registros do KEV (Sprint 04.1, correção do Ghost).

    1. Reaproveitamento do cache, SEMPRE, para todos os CVEs, independentemente da cota: um detalhe válido
       (consultado há menos de DETAIL_TTL_H) é devolvido como está, com a data ORIGINAL da consulta (`nvd_at`).
    2. Consultas novas, até `limit`: primeiro os CVEs sem detalhe, depois os vencidos (o mais antigo primeiro).
       A revalidação substitui o detalhe inteiro (CVSS, produtos, versões, CPE, referências) pelo atual do NVD.
    3. Cota esgotada, rate limit ou falha de autenticação interrompem SÓ as consultas novas. O detalhe vencido
       que não pôde ser revalidado continua disponível marcado `nvd_stale` (nunca como recém-coletado), até
       DETAIL_MAX_STALE_H; depois disso deixa de ser publicado.
    Devolve (info, estatística)."""
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    limit = limit if limit is not None else (60 if has_key else 12)
    prev = prev or {}
    info, stats = {}, {"reused": 0, "fetched": 0, "revalidated": 0, "changed": 0, "stale_kept": 0,
                       "expired_dropped": 0, "missing": 0, "stopped": None}
    need_new, need_reval = [], []
    for cve in cves:
        p = prev.get(cve)
        if not p or p.get("cvss_all") is None:
            need_new.append(cve)
            continue
        age = _age_h(p.get("nvd_at"), now)
        if age is not None and age < DETAIL_TTL_H:
            info[cve] = dict({k: p.get(k) for k in DETAIL_FIELDS}, nvd_at=p.get("nvd_at"), nvd_stale=False)
            stats["reused"] += 1
        else:
            need_reval.append((age if age is not None else float("inf"), cve))
    need_reval.sort(reverse=True)                      # o mais velho (ou sem data) primeiro
    queue = [(c, False) for c in need_new] + [(c, True) for _, c in need_reval]
    first = True
    done = set()
    for cve, is_reval in queue:
        if limit <= 0 or stats["stopped"]:
            break
        limit -= 1
        if not first:
            sleep(0.8 if has_key else 6.5)
        first = False
        try:
            d = nvd_get({"cveId": cve})
        except Exception as e:  # noqa: BLE001 — enriquecimento parcial nunca derruba a geração
            if getattr(e, "kind", "") in ("auth", "rate_limit"):
                stats["stopped"] = getattr(e, "kind")   # para SÓ as consultas novas; o cache já foi aproveitado
            continue
        vs = d.get("vulnerabilities") or []
        r = extract(vs[0].get("cve") or {}) if vs else None
        if not r:
            continue
        r.pop("desc", None)                            # a descrição do KEV continua sendo a do registro
        if is_reval:
            old = {k: prev[cve].get(k) for k in DETAIL_FIELDS}
            stats["revalidated"] += 1
            stats["changed"] += int(any(old.get(k) != r.get(k) for k in DETAIL_FIELDS))
        else:
            stats["fetched"] += 1
        info[cve] = dict(r, nvd_at=stamp, nvd_stale=False)
        done.add(cve)
    for cve, is_reval in queue:                        # o que não pôde ser consultado agora
        if cve in done or cve in info:
            continue
        if not is_reval:
            stats["missing"] += 1
            continue
        p = prev[cve]
        age = _age_h(p.get("nvd_at"), now)
        if age is not None and age < DETAIL_MAX_STALE_H:
            info[cve] = dict({k: p.get(k) for k in DETAIL_FIELDS}, nvd_at=p.get("nvd_at"), nvd_stale=True)
            stats["stale_kept"] += 1
        else:
            stats["expired_dropped"] += 1              # vencido demais (ou sem data): não é publicado
    return info, stats
