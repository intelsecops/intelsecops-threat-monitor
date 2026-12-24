"""Política de publicação pública.

Tudo que vai para docs/ passa por aqui. A saída é montada por allowlist:
campo que não está listado não sai, mesmo que a coleta o traga.

Regras desta versão (modo público reduzido, Sprint 01):
- Nenhum nome de vítima de ransomware em nenhum arquivo público.
  Ransomware só sai como agregado em visões fixas (grupo, país, setor x semana ISO),
  com células < k agrupadas em "Outros" e supressão complementar.
- Nenhum resumo/descrição de RSS.
- Fontes com publicação "suspended" não geram itens públicos.
- Links só com esquema http/https.
- O estado anterior (fallback STALE) também passa por aqui, então um data.json
  antigo com dados removidos não consegue reintroduzi-los.
"""
import ipaddress
import re
import sys
from collections import defaultdict
from datetime import date, datetime
from urllib.parse import urlsplit

POLICY_VERSION = "public-reduced-v1"
SCHEMA_VERSION = 2

MODES = ("full", "aggregate", "links_only", "suspended")

# campos permitidos por tipo de item público
VULN_FIELDS = ("cve", "vendor", "product", "name", "kev", "due", "desc", "action", "ransomware",
               "src", "cvss", "cvss_ver", "pub", "exp", "patch", "epss", "pct", "epss_date",
               "watch", "_src", "prov",
               # Sprint 03 E3B: detalhe do NVD, sempre normalizado em _clean_detail
               "cvss_by", "cvss_all", "mod", "nvd_status", "affected", "cpe", "refs", "cwe", "fprov", "rec_in",
               "nvd_at", "nvd_stale",
               # Sprint 04.2 E3: registro oficial (CVE Program) — afetados completos, divergências, SSVC
               "affected_total", "affected_unidentified", "vendor_label", "divergencias", "ssvc",
               "cve_assigner", "cve_updated", "lente", "advisories")
# prio/prio_reason são recalculados aqui, nunca copiados

# Campos que vêm de uma fonte de ENRIQUECIMENTO (não da fonte principal do registro).
# Cada grupo só sai se a fonte dele estiver em modo "full"; senão o campo é retirado
# e a prioridade é recalculada sem ele (RC2, correção 1 da revisão).
ENRICHMENT_FIELDS = {
    "FIRST EPSS": ("epss", "pct", "epss_date"),
    "NIST NVD": ("cvss", "cvss_ver", "pub", "cvss_by", "mod", "nvd_status", "cpe", "refs",
                 "cwe", "nvd_at", "nvd_stale"),
    # E3: `affected` e `cvss_all` são filtrados ELEMENTO A ELEMENTO pela fonte de cada um (_filter_by_source)
    "CVE Program": ("ssvc", "divergencias", "cve_assigner", "cve_updated", "affected_unidentified"),
    "GitHub Advisory Database": ("advisories",),
}
# fonte (rótulo gravado no elemento) → nome da fonte na política
def feed_of(label):
    label = label or ""
    if label.startswith("CVE Program") or label.startswith(("CNA ", "ADP ")):
        return "CVE Program"
    if label.startswith("NIST NVD") or label in ("NVD", "CNA", "CNA (via NVD)"):
        return "NIST NVD"
    if label.startswith("CISA KEV"):
        return "CISA KEV"
    if label.startswith("GitHub Advisory"):
        return "GitHub Advisory Database"
    return None
# chave de proveniência → campo que precisa existir no registro publicado
FPROV_FIELD = {"vendor": "vendor", "product": "product", "versions": "affected", "cvss": "cvss", "epss": "epss",
               "exploitation": "kev", "watch": "watch", "prio": None, "ssvc": "ssvc"}
INPUT_LABEL = {"FIRST EPSS": "EPSS", "NIST NVD": "CVSS"}
IOC_FIELDS = ("v", "t", "fam", "ctx", "first", "last", "conf", "src", "ref", "_src")
NEWS_FIELDS_LINKS = ("title", "date", "feed", "link", "kind", "br", "telecom", "watch", "cats", "_src", "lente")
SOURCE_FIELDS = ("origin", "escopo", "status", "fetched_at", "count", "url", "error", "secs", "mode", "reason",
                 # Sprint 03 E2: contrato, qualidade e cobertura por fonte; autorização
                 # (auth) separada da saúde (status). Só números, datas, rótulos e motivos já redigidos.
                 "auth", "auth_label", "category", "integration", "interval_min", "last_attempt",
                 "last_success", "fails", "kind", "http", "received", "valid", "discarded", "duplicates",
                 "in_window", "newest", "oldest", "coverage", "next_due", "reused",
                 "enrichment")  # Sprint 04.1: contagens do enriquecimento do NVD (cache, consultas, vencidos)

# chaves que nunca podem aparecer em nenhum ponto da saída pública
FORBIDDEN_KEYS = {"victim", "victims", "post_title", "summary", "description", "website",
                  "post_url", "screenshot", "infostealer", "press"}

URL_FIELDS = {"src", "ref", "link", "url"}  # usado pela barreira final
VULN_URLS, IOC_URLS, NEWS_URLS, SOURCE_URLS = {"src", "ref_cve"}, {"ref"}, {"link"}, {"url"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")  # no IOC, "src" é rótulo


def safe_url(u):
    """Validação de URL no servidor: devolve a URL só se o esquema for http/https."""
    if not isinstance(u, str):
        return None
    u = u.strip()
    if not u or any(c in u for c in "\x00\r\n\t"):
        return None
    try:
        parts = urlsplit(u)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return u


def _pick(item, fields, url_fields):
    out = {}
    for f in fields:
        if f in item and item[f] is not None:
            v = item[f]
            if f in url_fields:
                v = safe_url(v)
                if v is None:
                    continue
            out[f] = v
    return out


def source_mode(cfg, name):
    pub = cfg.get("publication", {})
    m = pub.get("sources", {}).get(name, {}).get("mode") or pub.get("default_mode", "suspended")
    return m if m in MODES else "suspended"


# ------------------------------------------------------------------ ransomware

def iso_week(d):
    """'2026-12-19' -> '2026-W51'. Datas inválidas -> None (ficam fora dos agregados)."""
    try:
        y, w, _ = date.fromisoformat(str(d)[:10]).isocalendar()
    except (TypeError, ValueError):
        return None
    return f"{y}-W{w:02d}"


def _suppress(counts, k):
    """Supressão com 'Outros' e supressão complementar.

    counts: {categoria: n}. Devolve (linhas publicadas, total publicado) ou (None, 0)
    se o recorte inteiro precisar ser omitido.
    - células com n < k vão para "Outros";
    - se "Outros" ficar com 0 < n < k, as menores células publicadas também entram em
      "Outros" até ele chegar a k (supressão complementar), para que nenhuma célula
      pequena possa ser deduzida por subtração do total;
    - se nem assim chegar a k (total < k), o recorte inteiro é omitido.
    """
    total = sum(counts.values())
    if total < k:
        return None, 0
    shown = {c: n for c, n in counts.items() if n >= k}
    other = total - sum(shown.values())
    while 0 < other < k and shown:
        smallest = min(shown, key=lambda c: (shown[c], c))
        other += shown.pop(smallest)
    if 0 < other < k:
        return None, 0
    rows = sorted(({"key": c, "n": n} for c, n in shown.items()), key=lambda r: (-r["n"], r["key"]))
    if other:
        rows.append({"key": "Outros", "n": other, "pooled": True})
    return rows, total


def aggregate_ransomware(records, k=3, max_weeks=13):
    """Recebe registros brutos (com nome de vítima) e devolve só agregados.

    Os nomes nunca saem desta função. Visões fixas: grupo, país e setor por semana ISO.
    Não existe cruzamento entre dimensões (ex.: país x setor), para reduzir a chance
    de identificação por combinação de filtros.
    """
    by_week = defaultdict(list)
    for r in records:
        w = iso_week(r.get("date"))
        if w:
            by_week[w].append(r)
    weeks = sorted(by_week, reverse=True)[:max_weeks]
    views = {"group": [], "country": [], "sector": []}
    omitted = []
    totals = []
    for w in weeks:
        rs = by_week[w]
        week_total = None
        for dim in views:
            counts = defaultdict(int)
            for r in rs:
                key = str(r.get(dim) or "").strip() or "Não informado"
                counts[key] += 1
            rows, total = _suppress(counts, k)
            if rows is None:
                omitted.append({"week": w, "view": dim})
                continue
            week_total = total
            views[dim].append({"week": w, "rows": rows})
        if week_total is not None:
            totals.append({"week": w, "n": week_total})
    return {"k": k, "weeks": weeks, "totals": totals, "views": views, "omitted": omitted,
            "note": "Agregado de alegações publicadas por grupos criminosos. Sem nomes de vítimas. "
                    "Células com menos de k registros foram agrupadas ou omitidas."}


# ------------------------------------------------------------------ montagem do pacote público


# ── política pública: números no formato a.b.c.d em TEXTO livre da remediação ──
# Regra única (sanitizador da publicação e barreira final ops/verify_public): um a.b.c.d só é tratado como número de
# VERSÃO quando o contexto imediato o demonstra; caso contrário, se for endereço IPv4 real (fora das redes de
# documentação e de loopback), é tratado como endereço. Exceções permitidas (documentadas):
#   1. prefixo "v" colado (v8.6.1.0);
#   2. sufixo de versão colado com letra (8.6.1.0-h3, 10.2.0.1_x64);
#   3. palavra de versão imediatamente antes (version/versão/release/build/firmware/"upgrade to"/"fixed in"/
#      "atualize para"/"corrigido em"…);
#   4. continuação de lista ou intervalo (",", and, or, through, to, até, e, ou, -) cujo número anterior já é versão.
# Ambíguo → endereço (conservador). Campos estruturados de versão (itens[].v, versoes[].versao, rejeitadas[].versao,
# conflitos) continuam com o tratamento específico; esta regra vale para os campos de TEXTO.
_IPV4_DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
_NUM4 = re.compile(r"(?<![\w.])(?P<v>[vV])?(?P<n>\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)(?P<suf>[-_+~][A-Za-z])?")
_NUM_QUALQUER = re.compile(r"(?<![\w.])[vV]?\d+(?:\.\d+)+[\w\-*]*$")
_KW_VERSAO = re.compile(r"(?:\bversions?|\bversão|\bversões|\breleases?|\bbuilds?|\bfirmware|\bver\.|\bupgrade\s+to|"
                        r"\bupdate\s+to|\bupdated\s+to|\bfixed\s+in|\bpatched\s+in|\bresolved\s+in|\batualiz[ea]r?\s+para|"
                        r"\bcorrigid[ao]s?\s+em|\ba\s+partir\s+d[ao])\s*[:#=]?\s*$", re.I)
_CONECTOR = re.compile(r"(?:,|\band\b|\bor\b|\bthrough\b|\bthru\b|\bto\b|\baté\b|\be\b|\bou\b|-|–)\s*$", re.I)


def ipv4_nao_versao(texto):
    """Endereços IPv4 reais em `texto` que NÃO se demonstram números de versão pela regra acima."""
    if not isinstance(texto, str) or not texto:
        return []
    out, inicios_versao = [], set()          # posição inicial de cada número reconhecido como versão
    for m in _NUM4.finditer(texto):
        ini_linha = max(texto.rfind("\n", 0, m.start()) + 1, m.start() - 60)
        antes = texto[ini_linha:m.start()]
        try:
            ip = ipaddress.ip_address(m.group("n"))
        except ValueError:
            continue                          # octeto > 255: não é endereço
        e_versao = bool(m.group("v") or m.group("suf") or _KW_VERSAO.search(antes))
        if not e_versao and _CONECTOR.search(antes):
            anterior = _CONECTOR.sub("", antes).rstrip()
            ult = _NUM_QUALQUER.search(anterior)
            if ult:
                tok = ult.group(0)
                e_versao = (ini_linha + ult.start()) in inicios_versao or not re.fullmatch(r"[vV]?\d{1,3}(?:\.\d{1,3}){3}", tok)
        if e_versao:
            inicios_versao.add(m.start())
        elif not any(ip in n for n in _IPV4_DOC):
            out.append(str(ip))
    return out

def build_public(raw, cfg):
    """raw: dicionário montado pelo coletor. Devolve o pacote público sanitizado."""
    mode_of = lambda n: source_mode(cfg, n)  # noqa: E731

    sources = {}
    for name, s in (raw.get("sources") or {}).items():
        item = _pick(s, SOURCE_FIELDS, SOURCE_URLS)
        item["mode"] = mode_of(name)
        if item["mode"] != "suspended" and item.get("status") == "SUSPENDED":
            # fonte reativada: o estado anterior ainda diz "suspensa"; até a coleta, fica indisponível
            item.update({"status": "UNAVAILABLE", "count": 0, "fetched_at": None,
                         "reason": "Reativada pela política; aguardando a primeira coleta."})
        if item["mode"] == "suspended":  # nada de itens nem contagens herdadas
            item.update({"status": "SUSPENDED", "count": 0, "fetched_at": None, "error": None,
                         "reason": "Fora de operação nesta distribuição."})
            for k in ("received", "valid", "discarded", "duplicates", "in_window", "newest", "oldest",
                      "coverage", "http", "last_success", "last_attempt"):
                item.pop(k, None)
        if isinstance(item.get("error"), str):
            item["error"] = item["error"][:200]
        sources[name] = item

    ref_day = str(raw.get("generated_at") or "")[:10] or None
    withheld = {src: list(fields) for src, fields in ENRICHMENT_FIELDS.items() if mode_of(src) != "full"}
    vulns = []
    v1 = cfg.get("publication", {}).get("prioritization") == "v1"
    rem_on = cfg.get("publication", {}).get("remediacao") is True      # Sprint 04.4: desligado por padrão
    if rem_on:
        from pipeline.remediacao import sanitizar_publico as _rem_pub
    if v1:  # import tardio: com a regra v0 (padrão) o coletor não depende do módulo novo
        from pipeline.prioridade_v1 import prioridade as prioridade_v1
    for v in raw.get("vulns") or []:
        primary = v.get("_src", "")
        if mode_of(primary) != "full":
            continue
        rec = _pick(v, VULN_FIELDS, VULN_URLS)
        if isinstance(rec.get("prov"), list):  # proveniência só com origens publicáveis
            rec["prov"] = [p for p in rec["prov"] if isinstance(p, str) and mode_of(p) == "full"]
        blocked = []
        for src, fields in withheld.items():
            if src == primary:
                continue
            for f in fields:
                rec.pop(f, None)
            blocked.append(src)
        _filter_by_source(rec, v, mode_of)
        _clean_detail(rec)
        cve = rec.get("cve", "")
        if CVE_RE.match(cve):  # referências montadas aqui, não copiadas da coleta
            rec["ref_cve"] = f"https://www.cve.org/CVERecord?id={cve}"
            rec["src"] = (f"https://nvd.nist.gov/vuln/detail/{cve}" if mode_of("NIST NVD") == "full"
                          else rec["ref_cve"])
        rec["prio"], rec["prio_reason"], limited = priority_v0(rec, ref_day, blocked)
        if limited:
            rec["prio_limited_by"] = limited
        if v1:                                   # PR 3 (aprovada): severidade × prioridade operacional
            p_, desc_, mot_, desc_unk, sev_ = prioridade_v1(rec)
            rec.update({"prio": p_, "prio_desc": desc_, "prio_reason": "; ".join(mot_), "prio_unknown": desc_unk})
            if isinstance(rec.get("fprov"), dict):         # proveniência = regra efetivamente usada
                rec["fprov"]["prio"] = "calculado:regra de prioridade v1 (SSVC + EPSS)"
            rec.pop("prio_limited_by", None)
            if sev_:
                rec["sev"] = sev_
        if rem_on and isinstance(v.get("rem"), dict):
            _r = _rem_pub(v["rem"], safe_url, ipv4_nao_versao)
            if _r:
                rec["rem"] = _r
                if _r.get("suprimidos"):        # política pública: registro da ocorrência (sem o valor suprimido)
                    print(f"[politica-publica] {rec.get('cve')}: {len(_r['suprimidos'])} campo(s) de remediação "
                          "suprimido(s) por possível endereço IPv4", file=sys.stderr)
        vulns.append(rec)
    if v1:
        from pipeline.prioridade_v1 import chave_ordem
        vulns.sort(key=chave_ordem)
    else:
        vulns.sort(key=lambda r: (r["prio"], -(r.get("epss") or 0), r.get("cve", "")))

    iocs = [_pick(i, IOC_FIELDS, IOC_URLS) for i in raw.get("iocs") or [] if mode_of(i.get("_src", "")) == "full"]

    news = []
    for n in raw.get("news") or []:
        if mode_of(n.get("_src", "")) not in ("full", "links_only"):
            continue
        item = _pick(n, NEWS_FIELDS_LINKS, NEWS_URLS)  # sem summary em qualquer modo
        if item.get("link") and item.get("title"):
            news.append(item)

    _rw = cfg.get("publication", {}).get("aggregate_source")   # fonte de agregados: política ou ambiente privado
    if not _rw:
        try:
            from pipeline.restritas import FONTE_RANSOMWARE as _rw
        except ImportError:
            _rw = None
    rw_mode = mode_of(_rw) if _rw else "suspended"
    agg = raw.get("ransomware_agg")
    if rw_mode == "aggregate" and isinstance(agg, dict):
        ransomware_agg = sanitize_agg(agg, cfg)
    else:
        ransomware_agg = None

    pub = cfg.get("publication", {})
    out = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": raw.get("generated_at"),
        "public_policy": {
            "version": POLICY_VERSION,
            "modes": {n: s["mode"] for n, s in sources.items()},
            "notices": pub.get("notices", []),
            # só fontes registradas na política (fonte nunca configurada não vira "pendência" pública)
            "withheld_fields": {k: f for k, f in withheld.items() if k in pub.get("sources", {})},
        },
        "kev_catalog": raw.get("kev_catalog"),
        "sources": sources,
        "vulns": vulns,
        "iocs": iocs,
        "news": news,
        "ransomware_agg": ransomware_agg,
        "run": _pick(raw.get("run") or {}, ("event", "schedule", "run_id", "origin", "started_at", "generation_id"), set()),
        "config": raw.get("config"),
    }
    if isinstance(raw.get("data_origin"), dict):           # E4: prévia com respostas gravadas — nunca rotulada "ao vivo"
        do = raw["data_origin"]
        out["data_origin"] = {"tipo": _s(do.get("tipo"), 40), "nota": _s(do.get("nota"), 300),
                              "capturado_em": _s(do.get("capturado_em"), 40)}
    for v in out.get("vulns") or []:
        if "advisories" in v:
            v["advisories"] = [u[:300] for u in v["advisories"] or [] if isinstance(u, str)
                               and u.startswith("https://github.com/advisories/GHSA-")][:5] or None
    for n, s_ in out["sources"].items():
        e = s_.get("escopo")
        if e is not None:
            s_["escopo"] = ({k: e[k] for k in ("recebidos", "validos", "cves_correlacionadas", "produtos_enriquecidos",
                                               "versoes_corrigidas", "sem_correspondencia", "exclusivos_nao_incorporados")
                             if isinstance(e.get(k), int)} | ({"nota": _s(e.get("nota"), 200)} if e.get("nota") else {})) \
                if isinstance(e, dict) else None
        o = s_.get("origin")
        if o is not None:
            s_["origin"] = {"tipo": _s(o.get("tipo"), 30), "capturado_em": _s(o.get("capturado_em"), 40)} if isinstance(o, dict) else None
    _public_presentation(out, pub)
    assert_public_safe(out)
    return out


RELACOES = {"vulnerabilidade potencialmente relevante para o setor", "produto utilizado no setor de telecomunicações",
            "campanha direcionada ao Brasil (aviso oficial)", "aviso com relevância nacional"}
LENTE_TEL = {"CPE / roteador de acesso", "Borda / VPN / firewall", "Núcleo / equipamento de operadora",
             "DNS / BGP / roteamento", "OSS / BSS / gestão de rede"}


def _clean_lente(x):
    if not isinstance(x, dict):
        return None
    out = {}
    if isinstance(x.get("telecom"), list):
        out["telecom"] = [t for t in x["telecom"] if t in LENTE_TEL][:5] or None
    b = x.get("brasil")
    if isinstance(b, dict) and isinstance(b.get("pontos"), int):
        out["brasil"] = {"pontos": max(0, min(b["pontos"], 9)),
                         "motivos": [_s(m, 160) for m in b.get("motivos") or [] if _s(m, 160)][:5]}
    if x.get("relacao") in RELACOES:
        out["relacao"] = x["relacao"]
    out = {k: v for k, v in out.items() if v}
    if out:
        out["versao"] = _s(x.get("versao"), 40)
    return out or None


def _public_presentation(out, pub):
    """E3 — decisão da IntelSecOps: a versão pública não expõe governança interna.
    - `hide_suspended`: fontes suspensas, motivos de suspensão, referências LIC-* e avisos administrativos saem do
      JSON público (o status.json continua com a CONTAGEM, para a cobertura não parecer maior do que é);
    - `watchlist_public: false`: a watchlist do coletor (inventário de tecnologias da empresa) não é publicada.
    Desligados por padrão até decisão interna; ligados na prévia local."""
    for coll in ("vulns", "news"):
        for it in out.get(coll) or []:
            if "lente" in it:
                it["lente"] = _clean_lente(it["lente"])
                if it["lente"] is None:
                    del it["lente"]
    if pub.get("hide_suspended"):
        susp = [n for n, s in out["sources"].items() if s.get("mode") == "suspended"]
        for n in susp:
            del out["sources"][n]
        pol = out["public_policy"]
        pol["modes"] = {n: m for n, m in pol["modes"].items() if m != "suspended"}
        pol["withheld_fields"] = {}
        pol["notices"] = [x for x in pol.get("notices") or [] if isinstance(x, str) and "LIC-" not in x and "suspens" not in x.lower()]
        out["presentation"] = {"suspended_hidden": True}      # sem contagem nem nomes das ocultas
    if pub.get("prioritization") == "v1":
        out.setdefault("presentation", {})["prioritization"] = "v1"
    if pub.get("remediacao") is True:
        out.setdefault("presentation", {})["remediacao"] = "v1"
    if pub.get("layout") == "6":                               # prévia: organização em 6 áreas
        out.setdefault("presentation", {})["layout"] = "6"
    if pub.get("watchlist_public") is False:
        for v in out.get("vulns") or []:
            v.pop("watch", None)
            if isinstance(v.get("fprov"), dict):
                v["fprov"].pop("watch", None)
        for n in out.get("news") or []:
            n.pop("watch", None)
        if isinstance(out.get("config"), dict):
            out["config"] = {k: v for k, v in out["config"].items() if k != "watchlist"}


def _s(x, n=200):
    return x[:n] if isinstance(x, str) else None


def _filter_by_source(rec, raw, mode_of):
    """E3: cada produto afetado e cada pontuação CVSS só sai se a SUA fonte estiver em modo "full".
    Fabricante/produto e CVSS escalares vindos de fonte retida são recalculados a partir do que sobrou."""
    ok = lambda label: (feed_of(label) or "NIST NVD") and mode_of(feed_of(label) or "NIST NVD") == "full"  # noqa: E731
    if isinstance(rec.get("affected"), list):
        keep = []
        for a in rec["affected"]:
            if not isinstance(a, dict):
                continue
            srcs = [x for x in (a.get("sources") or [a.get("source") or "NIST NVD (CPE)"]) if ok(x)]
            if not srcs:
                continue
            if a.get("sources") or a.get("source"):          # formato E3; o formato antigo do NVD fica como era
                a = dict(a, sources=srcs, source=a.get("source") if ok(a.get("source") or "NIST NVD (CPE)") else srcs[0])
            if a.get("versions_from") and not ok(a["versions_from"]):
                alt = {k: x for k, x in (a.get("versions_alt") or {}).items() if ok(k)}
                a["versions"] = next(iter(alt.values()), [])
                a.pop("versions_from", None)
            if isinstance(a.get("versions_alt"), dict):
                a["versions_alt"] = {k: x for k, x in a["versions_alt"].items() if ok(k)} or None
            keep.append(a)
        dropped = len(rec["affected"]) - len(keep)
        rec["affected"] = keep or None
        if dropped and isinstance(rec.get("affected_total"), int):
            rec["affected_total"] = max(rec["affected_total"] - dropped, len(keep))
    if isinstance(rec.get("cvss_all"), list):
        rec["cvss_all"] = [m for m in rec["cvss_all"] if isinstance(m, dict) and ok(m.get("by") or "NVD")] or None
    vsrc = raw.get("_vendor_src")
    if vsrc and not ok(vsrc):                               # escalar veio de fonte retida
        order = ("oficial", "oficial (ecossistema)", "curado", "suplementar", "derivado")
        best = next((a for o in order for a in rec.get("affected") or [] if a.get("confidence") == o and a.get("product")), None)
        if best:
            rec["vendor"], rec["product"] = best.get("vendor") or "", best["product"]
        elif raw.get("_vendor_from") != "kev":
            rec["vendor"], rec["product"] = "", ""
        rec.pop("vendor_label", None)
    if rec.get("cvss_by") and feed_of(rec["cvss_by"]) == "CVE Program" and mode_of("CVE Program") != "full":
        for k in ("cvss", "cvss_ver", "cvss_by"):
            rec.pop(k, None)


_BY_RE = re.compile(r"^(NVD|CNA|CNA \(via NVD\)|(CNA|ADP) [\w .\-]{1,40})$")
_AFF_TXT = ("vendor", "product", "package", "ecosystem", "default_status", "source", "confidence", "versions_from")


def _clean_affected(a):
    if not isinstance(a, dict) or not _s(a.get("product")):
        return None
    out = {k: _s(a.get(k), 120) for k in _AFF_TXT if _s(a.get(k))}
    out["vendor"] = _s(a.get("vendor"), 80) or ""
    out["versions"] = [_s(x, 80) for x in a.get("versions") or [] if _s(x, 80)][:12]
    for k in ("fixed",):
        if isinstance(a.get(k), list):
            out[k] = [_s(x, 80) for x in a[k] if _s(x, 80)][:8] or None
    if isinstance(a.get("sources"), list):
        out["sources"] = [_s(x, 60) for x in a["sources"] if _s(x, 60)][:6]
    if isinstance(a.get("versions_alt"), dict):
        out["versions_alt"] = {_s(k, 60): [_s(x, 80) for x in xs if _s(x, 80)][:6]
                               for k, xs in list(a["versions_alt"].items())[:4] if _s(k, 60) and isinstance(xs, list)} or None
    if isinstance(a.get("cpes"), list):
        out["cpes"] = [c[:250] for c in a["cpes"] if isinstance(c, str) and c.startswith("cpe:")][:4] or None
    return {k: v for k, v in out.items() if v not in (None, [], {})} | {"vendor": out["vendor"], "versions": out["versions"]}


def _clean_detail(rec):
    """Normaliza os campos aninhados do NVD (lista fechada de chaves e tipos; URLs só http/https).
    Poda a proveniência de campos que não foram publicados (fonte retida ou ausente)."""
    if "cvss_all" in rec:
        out = []
        for m in rec["cvss_all"] if isinstance(rec["cvss_all"], list) else []:
            if not isinstance(m, dict) or not isinstance(m.get("score"), (int, float)):
                continue
            out.append({k: v for k, v in (("ver", _s(m.get("ver"), 4)), ("score", float(m["score"])),
                                          ("sev", _s(m.get("sev"), 10)), ("vector", _s(m.get("vector"), 200)),
                                          ("by", m.get("by") if isinstance(m.get("by"), str) and _BY_RE.match(m["by"]) else None))
                                        if v is not None})
        rec["cvss_all"] = out[:12] or None
    if "affected" in rec:
        out = [x for x in (_clean_affected(a) for a in (rec["affected"] if isinstance(rec["affected"], list) else [])) if x]
        rec["affected"] = out[:40] or None
        if isinstance(rec.get("affected_total"), int) and out:
            rec["affected_total"] = max(rec["affected_total"], len(rec["affected"]))
        elif "affected_total" in rec:
            rec["affected_total"] = len(out) or None
    for k in ("affected_unidentified",):
        if k in rec and not isinstance(rec[k], int):
            rec[k] = None
    if "vendor_label" in rec:
        rec["vendor_label"] = _s(rec["vendor_label"], 200)
    if "ssvc" in rec:
        sv = rec["ssvc"] if isinstance(rec["ssvc"], dict) else {}
        rec["ssvc"] = {k: _s(sv.get(k), 40) for k in ("exploitation", "automatable", "technical_impact", "by", "at")
                       if _s(sv.get(k), 40)} or None
    if "divergencias" in rec:
        out = []
        for d in rec["divergencias"] if isinstance(rec["divergencias"], list) else []:
            if isinstance(d, dict):
                x = {k: _s(d.get(k), 160) for k in ("campo", "fonte", "valor") if _s(d.get(k), 160)}
                if isinstance(d.get("oficial"), list):
                    x["oficial"] = [_s(o, 160) for o in d["oficial"] if _s(o, 160)][:3]
                if x.get("fonte"):
                    out.append(x)
        rec["divergencias"] = out[:10] or None
    for k in ("cve_assigner", "cve_updated"):
        if k in rec:
            rec[k] = _s(rec[k], 40)
    if "cpe" in rec:
        rec["cpe"] = [c[:250] for c in rec["cpe"] if isinstance(c, str) and c.startswith("cpe:2.3:")][:15] \
            if isinstance(rec["cpe"], list) else None
    if "refs" in rec:
        out = []
        for r in rec["refs"] if isinstance(rec["refs"], list) else []:
            u = safe_url(r.get("url")) if isinstance(r, dict) else None
            if u:
                out.append({"url": u, "tags": [_s(t, 40) for t in r.get("tags") or [] if _s(t, 40)][:4]})
        rec["refs"] = out[:6] or None
    if "cwe" in rec:
        rec["cwe"] = [c for c in rec["cwe"] if isinstance(c, str) and re.match(r"^CWE-\d{1,5}$", c)][:4] \
            if isinstance(rec["cwe"], list) else None
    if "rec_in" in rec:
        rec["rec_in"] = [x for x in rec["rec_in"] if x in ("pub", "mod")] if isinstance(rec["rec_in"], list) else None
    if "cvss_by" in rec and not (isinstance(rec["cvss_by"], str) and _BY_RE.match(rec["cvss_by"])):
        rec["cvss_by"] = None
    for k in ("mod", "nvd_status", "nvd_at"):
        if k in rec:
            rec[k] = _s(rec[k], 40)
    if "nvd_stale" in rec:
        rec["nvd_stale"] = rec["nvd_stale"] is True
    if isinstance(rec.get("fprov"), dict):
        rec["fprov"] = {k: _s(v, 60) for k, v in rec["fprov"].items()
                        if k in FPROV_FIELD and isinstance(v, str)
                        and (FPROV_FIELD[k] is None or rec.get(FPROV_FIELD[k]) not in (None, "", []))}
    for k in [k for k, v in rec.items() if v is None]:
        rec.pop(k)


def _recent(day, ref_day, days=14):
    try:
        return (date.fromisoformat(ref_day) - date.fromisoformat(str(day)[:10])).days <= days
    except (TypeError, ValueError):
        return False


def priority_v0(v, ref_day, blocked_sources=()):
    """Prioridade v0 (mesmas regras do coletor original), calculada só com campos publicáveis.

    Devolve (prio, motivo, limitada_por). O motivo cita só critérios cujos dados estão no
    registro publicado; nunca menciona um insumo retirado por política. limitada_por lista
    os insumos ausentes (suspensos ou indisponíveis) que poderiam mudar a faixa.
    """
    blocked = {INPUT_LABEL[s] for s in blocked_sources if s in INPUT_LABEL}
    epss_v, cvss = v.get("epss"), v.get("cvss")

    def missing(label, val):
        if val is not None:
            return []
        return [f"{label} (suspenso)" if label in blocked else f"{label} (indisponível)"]

    if v.get("kev"):
        recent = _recent(v["kev"], ref_day)
        hits = []
        if v.get("watch"):
            hits.append("watchlist")
        if v.get("ransomware") == "Known":
            hits.append("uso em ransomware (CISA)")
        if epss_v is not None and epss_v >= 0.5:
            hits.append("EPSS ≥ 50%")
        if cvss is not None and cvss >= 9:
            hits.append("CVSS ≥ 9")
        if recent and hits:
            return "P1", "KEV recente + " + ", ".join(hits), []
        lim = (missing("EPSS", epss_v) + missing("CVSS", cvss)) if recent else []
        return "P2", "Exploração confirmada (KEV)" + ("" if recent else ", adição há mais de 14 dias"), lim
    if cvss is not None and cvss >= 9:
        if v.get("watch"):
            return "P3", "CVSS ≥ 9 sem exploração confirmada, na watchlist", []
        if epss_v is not None and epss_v >= 0.1:
            return "P3", "CVSS ≥ 9 sem exploração confirmada, EPSS ≥ 10%", []
        return "P4", "Informativo", missing("EPSS", epss_v)
    return "P4", "Informativo", missing("CVSS", cvss)


def sanitize_agg(agg, cfg):
    """Revalida um agregado (inclusive vindo do estado anterior): só chaves conhecidas e n >= k."""
    k = int(cfg.get("publication", {}).get("k_min", 3))
    clean = {"k": k, "weeks": [], "totals": [], "views": {}, "omitted": [], "note": str(agg.get("note", ""))[:300]}
    wk = re.compile(r"^\d{4}-W\d{2}$")
    for dim in ("group", "country", "sector"):
        clean["views"][dim] = []
        for blk in (agg.get("views") or {}).get(dim) or []:
            w = blk.get("week")
            rows = [r for r in blk.get("rows") or [] if isinstance(r.get("n"), int) and r["n"] >= k]
            if not (isinstance(w, str) and wk.match(w)) or not rows:
                continue
            if len(rows) != len(blk.get("rows") or []):
                continue  # alguma célula < k: descarta o recorte inteiro
            clean["views"][dim].append({"week": w, "rows": [
                {"key": str(r.get("key"))[:80], "n": r["n"], **({"pooled": True} if r.get("pooled") else {})}
                for r in rows]})
    clean["totals"] = [t for t in agg.get("totals") or [] if isinstance(t.get("n"), int) and t["n"] >= k
                       and isinstance(t.get("week"), str) and wk.match(t["week"])]
    clean["weeks"] = [t["week"] for t in clean["totals"]]
    clean["omitted"] = [o for o in agg.get("omitted") or [] if isinstance(o, dict)][:200]
    return clean


def sanitize_prev(prev, cfg):
    """Estado anterior usado no fallback STALE. Passa pela mesma política;
    um data.json antigo (schema 1, com vítimas e resumos) perde esses campos aqui."""
    if not isinstance(prev, dict):
        return {}
    raw = {
        "generated_at": prev.get("generated_at"),
        "sources": prev.get("sources") or {},
        "vulns": prev.get("vulns") or [],
        "iocs": prev.get("iocs") or [],
        "news": prev.get("news") or [],
        "ransomware_agg": prev.get("ransomware_agg"),  # a lista "ransomware" (schema 1) é ignorada
        "kev_catalog": prev.get("kev_catalog"),
        "config": prev.get("config"),
    }
    try:
        return build_public(raw, cfg)
    except ValueError:
        return {}


def _walk(o, path="$"):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + "." + str(k), k, v
            yield from _walk(v, path + "." + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, f"{path}[{i}]")


def assert_public_safe(out, extra_markers=()):
    """Barreira final: falha (ValueError) se a saída tiver chave proibida,
    URL com esquema não permitido ou algum marcador informado."""
    problems = []
    for path, key, val in _walk(out):
        if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS:
            problems.append(f"chave proibida {path}")
        looks_like_url = isinstance(val, str) and (":" in val[:16] or val.strip().startswith("//"))
        if key in URL_FIELDS and looks_like_url and safe_url(val) is None:
            problems.append(f"URL não permitida {path}")
        if isinstance(val, str):
            if re.match(r"\s*(javascript|vbscript|data):", val, re.I):
                problems.append(f"esquema perigoso em texto {path}")
            for m in extra_markers:
                if m and m in val:
                    problems.append(f"marcador encontrado {path}")
    if problems:
        raise ValueError("saída pública rejeitada: " + "; ".join(problems[:10]))
    return True
