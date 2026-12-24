"""Sprint 04.4 — remediação estruturada a partir do registro CVE 5.x (CNA + ADP), sem inventar nada.

Regras (§10 / REM-007…REM-015):
- versões: a semântica de status, defaultStatus, versionType, lessThan, lessThanOrEqual e changes é preservada.
  Um limite superior NUNCA vira, sozinho, "versão corrigida"; vira "limite exclusivo (inferido)".
- "Correção confirmada" (REM-010) exige DECLARAÇÃO AFIRMATIVA do próprio fabricante ("upgrade to X version V or above",
  "fixed in V", "V and all subsequent releases"…), na mesma oração, sem negação nem condição, associada sem ambiguidade
  ao produto e à família. A mera presença do número da versão no texto não confirma nada.
- intervalos são consolidados por FAMÍLIA (ex.: ServiceNow Zurich/Australia/Brazil/Yokohama), sem escolher
  automaticamente a maior versão nem recomendar fronteira intermediária como definitiva.
- textos vazios, negativos ou genéricos (inclusive extensos, frase a frase) não contam.
- a origem (fabricante, CNA terceira, ADP, órgão governamental/coordenador) é registrada por campo; fabricante só por
  token completo ou alias cadastrado (REM-014); link oficial exige entidade fabricante E domínio do fabricante.
- estados (REM-013) por produto: patch, atualização de versão, mitigação, controle compensatório, substituição,
  descontinuado, sem correção, não informado; estados contraditórios no mesmo produto viram "divergência".
- ausência de informação nunca é ausência de patch: "não informado" (⚪), nunca "sem correção" (🔴) sem declaração.
"""
import html
import re
from urllib.parse import urlsplit

# ───────────────────────────── origem (quem publicou) ─────────────────────────────
# CNA (shortName) → aliases de fabricante (sequências de tokens completos) e domínios oficiais.
CNA_FABRICANTE = {
    "sn": (["servicenow"], ["servicenow.com"]),
    "microsoft": (["microsoft"], ["microsoft.com"]),
    "apple": (["apple"], ["apple.com"]),
    "cisco": (["cisco"], ["cisco.com"]),
    "fortinet": (["fortinet"], ["fortinet.com", "fortiguard.com", "fortiguard.fortinet.com"]),
    "ibm": (["ibm"], ["ibm.com"]),
    "redhat": (["red hat", "redhat"], ["redhat.com"]),
    "f5": (["f5", "f5 networks"], ["f5.com"]),
    "hpe": (["hpe", "hewlett packard enterprise", "aruba", "aruba networks"], ["hpe.com", "arubanetworks.com"]),
    "adobe": (["adobe"], ["adobe.com"]),
    "sap": (["sap", "sap se"], ["sap.com"]),
    "vmware": (["vmware", "broadcom"], ["vmware.com", "broadcom.com"]),
    "juniper": (["juniper", "juniper networks"], ["juniper.net"]),
    "zyxel": (["zyxel"], ["zyxel.com"]),
    "palo_alto": (["palo alto networks", "palo alto"], ["paloaltonetworks.com"]),
    "chrome": (["google"], ["google.com", "chromereleases.googleblog.com", "chromium.org"]),
    "drupal": (["drupal"], ["drupal.org"]),
    "apache": (["apache software foundation", "apache"], ["apache.org"]),
    "liferay": (["liferay"], ["liferay.com", "liferay.dev"]),
    "jetbrains": (["jetbrains"], ["jetbrains.com"]),
    "grafana": (["grafana", "grafana labs"], ["grafana.com"]),
    "typo3": (["typo3"], ["typo3.org", "typo3.com"]),
    "acronis": (["acronis"], ["acronis.com"]),
    "n-able": (["n able"], ["n-able.com"]),
    "ping identity": (["ping identity"], ["pingidentity.com"]),
    "danfoss": (["danfoss"], ["danfoss.com"]),
    "linux": (["linux"], ["kernel.org"]),
    "nlnet labs": (["nlnet labs"], ["nlnetlabs.nl"]),
    "oracle": (["oracle"], ["oracle.com"]),
    "ivanti": (["ivanti"], ["ivanti.com"]),
    "citrix": (["citrix"], ["citrix.com", "cloud.com"]),
    "sonicwall": (["sonicwall"], ["sonicwall.com"]),
}
CNA_TERCEIRA = {"vulncheck", "vuldb", "patchstack", "mitre", "wordfence", "@huntr_ai", "hackerone", "mandiant", "divd",
                "github_m", "snyk", "tenable", "zdi", "talos", "cybersecurity_works", "airbus"}
GOVERNO = {"cisa-adp", "cisa", "jpcert", "twcert", "krcert", "cert-in", "certvde", "cert-eu", "certcc", "cert/cc", "ncsc",
           "cert.pl", "incibe"}
ROTULO_ORIGEM = {"fabricante": "Fabricante", "cna_terceira": "CNA terceira", "adp": "ADP",
                 "governo": "Órgão governamental / coordenador", "desconhecida": "Origem não identificada"}


def _norm(t):
    return re.sub(r"\s+", " ", (t or "").strip().lower())


def _tokens(t):
    return re.sub(r"[\W_]+", " ", (t or "").lower()).split()


def _contem_seq(tokens, alias):
    a = _tokens(alias)
    return bool(a) and any(tokens[i:i + len(a)] == a for i in range(len(tokens) - len(a) + 1))


def origem(short_name, fabricantes=(), adp=False):
    """Classifica quem publicou um campo. Fabricante só por token completo/alias cadastrado (REM-014)."""
    sn = _norm(short_name)
    if sn in GOVERNO:
        return "governo"
    if adp or sn.endswith("-adp") or sn.endswith("-sadp") or sn == "cve":
        return "adp"
    vend = [_tokens(v) for v in fabricantes if v]
    if sn in CNA_FABRICANTE:
        aliases = CNA_FABRICANTE[sn][0]
        if vend and all(any(_contem_seq(v, a) for a in aliases) for v in vend[:1]):
            return "fabricante"
        return "cna_terceira"
    if sn in CNA_TERCEIRA:
        return "cna_terceira"
    if sn and vend and _tokens(sn) == vend[0]:
        return "fabricante"
    return "cna_terceira" if sn else "desconhecida"


def dominio_oficial(short_name, url):
    """O destino do link pertence ao domínio cadastrado do fabricante? (relação entidade × domínio, REM-014)."""
    try:
        host = (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return False
    doms = CNA_FABRICANTE.get(_norm(short_name), ([], []))[1]
    return bool(host) and any(host == d or host.endswith("." + d) for d in doms)


# ───────────────────────────── textos úteis ─────────────────────────────
_FRASE_NEGATIVA = re.compile(
    r"^\s*(none|n/?a|not applicable|unknown|tbd|-+|"
    r"(there (are|is) )?no (known |available )*(workarounds?|mitigations?|solutions?)( (are|is) )?( ?(known|available|exist|for this issue|at this time))*"
    r"|no (available )?workarounds? exists?( for this issue)?|não há (alternativas?|workarounds?|mitigaç(ão|ões))( conhecidas?| disponíve(l|is))?)"
    r"\s*[.!]?\s*$", re.I)
_FRASE_GENERICA = re.compile(
    r"^\s*(apply (the )?(vendor )?(updates?|patch(es)?)( per vendor instructions)?|update to the latest version|"
    r"upgrade to (the )?latest( version)?|see (the )?(vendor )?advisory( for details)?|refer to (the )?(vendor )?advisory|"
    r"contact (the )?vendor|follow (the )?vendor(['’]s)? (guidance|instructions)|"
    r"aplique as atualizações do fabricante|consulte o boletim do fabricante)\s*[.!]?\s*$", re.I)


def _frases(t):
    return [f for f in re.split(r"(?<=[.!?])\s+|\n+", t or "") if f.strip()]


def classificar_texto(txt):
    """'util' | 'vazio' | 'negativa' | 'generica'. Avalia frase a frase (negativas extensas, REM-015)."""
    t = (txt or "").strip()
    if len(t) < 3:
        return "vazio"
    fr = _frases(t)
    neg = [bool(_FRASE_NEGATIVA.match(f)) for f in fr]
    gen = [bool(_FRASE_GENERICA.match(f)) for f in fr]
    if all(neg):
        return "negativa"
    if all(n or g for n, g in zip(neg, gen)):
        return "generica" if any(gen) else "negativa"
    return "util"


def _textos(itens):
    out = []
    for it in itens or []:
        v = (it.get("value") or "").strip() if isinstance(it, dict) else ""
        if v:
            out.append({"texto": v, "idioma": (it.get("lang") or "").lower(), "classe": classificar_texto(v)})
    return out


# ───────────────────────────── declarações afirmativas de correção (REM-010/011) ─────────────────────────────
_V = r"(?P<ver>v?\d+(?:[.\-_]\w+)*|[A-Z][a-z]+ Patch \d+\w*(?: Hot ?Fix \w+)?)"
_PADROES_CORRECAO = [
    re.compile(r"\b(?:upgrade|update|migrate)\s+to\s+(?P<prod>[A-Za-z][\w .\-/()]*?\s+)?(?:version\s+|release\s+)?" + _V +
               r"(?P<sup>\s+or\s+(?:above|later|higher|newer)|\s+and\s+(?:above|later))?", re.I),
    re.compile(r"\b(?:fixed|resolved|addressed|patched|remediated)\s+(?:starting\s+)?(?:with|in|by)\s+(?P<prod>[A-Za-z][\w .\-/()]*?\s+)?"
               r"(?:version\s+|release\s+)?" + _V, re.I),
    re.compile(r"(?:^|[\s*•-])" + _V + r"\s+and\s+all\s+subsequent\s+releases", re.I),
    re.compile(r"\batualiz(?:e|ar|ação)\s+para\s+(?:a\s+)?(?P<prod>[A-Za-z][\w .\-/()]*?\s+)?(?:versão\s+)?" + _V +
               r"(?P<sup>\s+ou\s+(?:superior|posterior|mais\s+recente))?", re.I),
    re.compile(r"\bcorrigid[ao]s?\s+(?:a\s+partir\s+d[ae]|n[ao])\s+(?:versão\s+)?" + _V, re.I),
]
# REM-018: negação procurada na ORAÇÃO INTEIRA (sem janela fixa); instruções independentes ficam em orações separadas
_NEGACAO = re.compile(
    r"\b(not|never|don't|do not|does not|doesn't|is not|isn't|cannot|can't|insufficient|incomplete|"
    r"not sufficient|not enough|does not (?:fix|resolve|address)|still (?:vulnerable|affected)|remains? vulnerable|"
    r"vulnerable|affected|avoid|without|não|nao|nunca|evite|insuficiente|não é suficiente|não corrige|não resolve|"
    r"ainda vulnerável|permanece vulnerável|continua vulnerável|afetad[ao]s?|vulnerável)\b", re.I)
_NEG_NO = re.compile(r"\bno\b", re.I)                    # "no" (EN) ≠ "no" (PT, contração "em + o")
_PT = re.compile(r"[ãõçáéíóúâêô]|\b(atualiz\w*|versão|para a|corrigid\w*)\b", re.I)


# REM-025: frases independentes que não negam a correção ("no workaround available")
_NEUTRO_FRASE = re.compile(
    r"\b(?:there\s+(?:is|are)\s+no\s+(?:known\s+)?workarounds?(?:\s+available)?|no\s+(?:known\s+)?workarounds?"
    r"(?:\s+(?:is|are))?(?:\s+(?:currently\s+)?available)?|não\s+(?:há|existe[mn]?)\s+(?:solução\s+de\s+)?contorno"
    r"(?:\s+disponíve(?:l|is))?|no\s+(?:other\s+|further\s+)?action\s+(?:is\s+)?required)\b", re.I)


def _negada(oracao):
    o = _NEUTRO_FRASE.sub(" ", _EXCLUSAO.sub(" ", oracao))
    o = _NEUTRO_COND.sub(" ", o)            # REM-026: "if you cannot upgrade" não nega a atualização  # exclusão de plataforma é restrição (REM-022); neutras (REM-025)
    return bool(_NEGACAO.search(o) or (not _PT.search(o) and _NEG_NO.search(o)))


_CONDICAO = re.compile(r"\b(if|unless|when|only (?:if|when)|for customers (?:using|who)|provided that|se|caso|somente se|"
                       r"apenas se|quando)\b", re.I)
# REM-017: correção futura, planejada ou ainda indisponível nunca comprova disponibilidade atual
_FUTURO = re.compile(
    r"\b(will be (?:fixed|resolved|addressed|patched|released|available|provided|included)|will (?:fix|address|resolve)|"
    r"planned (?:for|in)|is planned|expected (?:to be (?:released|available|fixed)|in|for)|scheduled (?:for|to be)|"
    r"upcoming|forthcoming|future (?:release|version|update)|not yet (?:available|released)|coming soon|"
    r"será (?:corrigid[ao]|resolvid[ao]|disponibilizad[ao]|lançad[ao])|correção prevista|atualização (?:planejada|prevista)|"
    r"previst[ao] para|ainda não (?:está )?disponível|em breve)\b", re.I)
# REM-019: restrições de aplicabilidade reconhecidas (preservadas na declaração); "only" sem restrição reconhecida → rejeita
_TK_RESTR = (r"(?:windows|linux|macos|mac os x?|ios|ipados|android|solaris|aix|hp-ux|freebsd|x86(?:_64)?|x64|amd64|arm64|"
             r"aarch64|arm|32-bit|64-bit|cloud|on-premises?|saas|appliance|virtual appliance|\w+ edition|enterprise|standard|"
             r"community|professional|lts|esr)")
_LISTA_RESTR = _TK_RESTR + r"(?:(?:\s*(?:,|/|&|\band\b|\bor\b|\be\b|\bou\b)\s*|\s+)" + _TK_RESTR + r")*"
_SUFIXO_RESTR = r"(?:\s+(?:systems?|hosts?|platforms?|deployments?|builds?|versions?|installations?|sistemas?|plataformas?))?"
# REM-019/023: inclusão ("for Windows and Linux only", "only on Windows, Linux or macOS") — todas as plataformas da lista
_RESTRICAO = re.compile(
    r"\b(?:(?:for|on|em|para)\s+)?(?P<r>" + _LISTA_RESTR + _SUFIXO_RESTR + r")\s*(?:only|somente|apenas)\b"
    r"|\b(?:only|somente|apenas)\s+(?:for|on|em|para|no|na|nos|nas)\s+(?P<r2>" + _LISTA_RESTR + r")", re.I)
# REM-022: exclusão ("except on Windows", "exceto no Windows", "com exceção do Linux")
_EXCL_GATILHO = re.compile(r"\b(except|excluding|other than|exceto|excluindo|salvo|com exceção d[eoa]s?|à exceção d[eoa]s?)\b", re.I)
_EXCLUSAO = re.compile(
    r"\b(?:except|excluding|other than|exceto|excluindo|salvo|com exceção d[eoa]s?|à exceção d[eoa]s?)"
    r"(?:\s+(?:on|for|in|em|para|no|na|nos|nas|o|a|os|as))?\s+(?P<x>" + _LISTA_RESTR + _SUFIXO_RESTR + r")", re.I)


# ── REM-024: analisador conservador da cláusula de aplicabilidade (sem NLP genérico) ──
_PLAT_MULTI = [p.split() for p in (
    "windows server", "mac os x", "mac os", "virtual appliance", "on-premises", "on-premise", "hp-ux")]
_PLAT_UNI = {"windows", "linux", "macos", "ios", "ipados", "android", "solaris", "aix", "freebsd", "x86", "x86_64",
             "x64", "amd64", "arm64", "aarch64", "arm", "32-bit", "64-bit", "cloud", "saas", "appliance", "enterprise",
             "standard", "community", "professional", "lts", "esr", "rhel", "ubuntu", "debian", "suse"}
_QUALIF = {"server", "systems", "system", "hosts", "host", "platforms", "platform", "builds", "build", "versions",
           "editions", "edition", "deployments", "deployment", "installations", "installation", "sistemas", "sistema",
           "plataformas", "plataforma", "pro", "home", "datacenter", "workstation", "desktop", "ltsc", "bit", "core",
           "edição", "edições"} | _PLAT_UNI
_PREP = {"for", "on", "in", "em", "para", "no", "na", "nos", "nas", "do", "da", "dos", "das", "de"}
_SEP = {",", "and", "or", "e", "ou", "/", "&"}
_SO_KW = {"only", "somente", "apenas", "exclusively", "exclusivamente"}
_EXCL_SEQ = [["with", "the", "exception", "of"], ["com", "exceção", "de"], ["com", "exceção", "do"], ["com", "exceção", "da"],
             ["com", "exceção", "dos"], ["com", "exceção", "das"], ["com", "exceção"], ["à", "exceção", "de"],
             ["à", "exceção", "do"], ["à", "exceção", "da"], ["à", "exceção"], ["other", "than"], ["except"],
             ["excluding"], ["exceto"], ["excluindo"], ["salvo"]]
# REM-025: "or later" só é neutro logo após a versão corrigida (início da cauda); depois de uma plataforma é intervalo
_NEUTRO_INICIO = re.compile(
    r"^\s*(?:(?:(?:or|ou)\s+v?\d[\w.\-]*(?:\s+(?:or|ou)\s+(?:later|above|higher|newer|superior|posterior))?"
    r"|(?:or|and)\s+(?:later|above|higher|newer)|ou\s+(?:superior|posterior|mais\s+recente))\b\s*)+", re.I)
_NEUTRO_CAUDA = re.compile(
    r"\b(?:to\s+(?:fix|resolve|address|remediate)\s+(?:this|the)\s+(?:issue|vulnerability|problem|flaw)"
    r"|para\s+corrigir\s+(?:a|esta|essa)\s+(?:falha|vulnerabilidade)"
    r"|as\s+soon\s+as\s+possible|immediately|o\s+quanto\s+antes|imediatamente|and\s+all\s+subsequent\s+releases"
    r"|is\s+recommended|é\s+recomendad[ao])\b", re.I)
_TODAS_PLAT = re.compile(r"\b(?:on|in|em|para)\s+(?:all|every|todas\s+as|todos\s+os)\s+(?:supported\s+)?"
                         r"(?:platforms|systems|plataformas|sistemas)\s+(?=other\s+than|except|exceto|excluding|com\s+exceção)", re.I)
_KW_CABECA = re.compile(r"\b(only|somente|apenas|except|excluding|exceto|excluindo|other than|com exceção)\b", re.I)


# REM-025: operadores de comparação e intervalos são preservados (nunca reduzidos a igualdade)
_OP_POS = {("and", "later"): "≥", ("or", "later"): "≥", ("and", "above"): "≥", ("or", "above"): "≥",
           ("and", "newer"): "≥", ("or", "newer"): "≥", ("and", "higher"): "≥", ("or", "higher"): "≥",
           ("e", "superiores"): "≥", ("ou", "superior"): "≥", ("e", "posteriores"): "≥", ("ou", "posterior"): "≥",
           ("and", "earlier"): "≤", ("or", "earlier"): "≤", ("and", "below"): "≤", ("or", "below"): "≤",
           ("and", "older"): "≤", ("or", "older"): "≤", ("and", "lower"): "≤", ("or", "lower"): "≤",
           ("e", "anteriores"): "≤", ("ou", "anterior"): "≤", ("ou", "inferior"): "≤", ("e", "inferiores"): "≤"}
_OP_PRE = {("prior", "to"): "<", ("before",): "<", ("earlier", "than"): "<", ("older", "than"): "<",
           ("anterior", "a"): "<", ("anterior", "ao"): "<", ("anteriores", "a"): "<", ("later", "than"): ">",
           ("newer", "than"): ">", ("posterior", "a"): ">", ("posterior", "ao"): ">", ("<",): "<", ("<=",): "≤",
           ("≤",): "≤", (">",): ">", (">=",): "≥", ("≥",): "≥"}
_VER_TK = re.compile(r"v?\d[\w.\-]*", re.I)


def _plat_em(ws, i):
    """Comprimento da plataforma conhecida que começa em ws[i] (0 se nenhuma)."""
    for seq in sorted(_PLAT_MULTI, key=len, reverse=True):
        if [w.lower() for w in ws[i:i + len(seq)]] == seq:
            return len(seq)
    w = ws[i].lower()
    return 1 if (w in _PLAT_UNI or re.fullmatch(r"\w+\s?edition", w)) else 0


def restricoes_aplicabilidade(cauda, cabeca="", produtos=(), fabricantes=()):
    """(texto|None, motivo_rejeicao|None). Lê o trecho DEPOIS da recomendação e exige que TODO ele seja entendido:
    listas de plataformas (com versão/qualificador: "Windows Server 2019", "Linux hosts"), conectivos, preposições
    repetidas, várias cláusulas de inclusão ("for/on … [only]") e exclusão ("except/excluding/with the exception of/
    other than/exceto/com exceção de"). Resíduo, plataforma desconhecida, contradição ou escopo vazio → recusa."""
    cab = cabeca or ""
    for p in list(produtos) + list(fabricantes):
        if p:
            cab = re.sub(re.escape(p), " ", cab, flags=re.I)
    cab_ws = [w.rstrip(".") for w in re.findall(r"[^\W_][\w.\-+]*", cab)]
    if _KW_CABECA.search(cab) or any(_plat_em(cab_ws, i) for i in range(len(cab_ws))):
        return None, "restrição antes da recomendação não interpretada"
    t = _NEUTRO_INICIO.sub(" ", html.unescape(cauda or ""))
    t = _TODAS_PLAT.sub(" ", t)
    t = _NEUTRO_CAUDA.sub(" ", t)
    ws = [w.rstrip(".") for w in re.findall(r"<=|>=|[<>≤≥]|[^\W_][\w.\-+]*|[,;/&()]", t) if w.rstrip(".")]
    incl, excl, item, modo, so = [], [], [], None, False
    pendentes = []                       # itens sem palavra-chave antes ("Windows only")

    def fecha():
        nonlocal item
        if item:
            txt = " ".join(item)
            (pendentes if modo is None else (incl if modo == "incl" else excl)).append(txt)
            item = []
    i = 0
    while i < len(ws):
        w, wl = ws[i], ws[i].lower()
        seq = next((sq for sq in _EXCL_SEQ if [x.lower() for x in ws[i:i + len(sq)]] == sq), None)
        if seq:
            fecha(); modo = "excl"; i += len(seq); continue
        low = [x.lower() for x in ws[i:i + 2]]
        pos = _OP_POS.get(tuple(low))
        if pos:
            if not item or not _VER_TK.fullmatch(item[-1]):
                return None, f"intervalo sem versão de plataforma: {' '.join(ws[i:i + 2])}"
            item[-1:] = [pos, item[-1]]; i += 2; continue
        pre = next(((n, op) for k, op in _OP_PRE.items() for n in [len(k)] if tuple(low[:n]) == k), None)
        if pre:
            n, op = pre
            if not item or i + n >= len(ws) or not _VER_TK.fullmatch(ws[i + n]):
                return None, f"operador de comparação não interpretado: {' '.join(ws[i:i + n + 1])}"
            item += [op, ws[i + n]]; i += n + 1; continue
        if wl in _SO_KW:
            so = True
            if item:
                fecha()
                if modo is None:
                    incl.extend(pendentes); pendentes = []
            if modo is None or modo == "excl" and not item:
                modo = "incl" if i + 1 < len(ws) and ws[i + 1].lower() in _PREP else modo
            i += 1; continue
        if wl in _PREP:
            if item:
                return None, f"trecho de aplicabilidade não interpretado: {w}"
            if modo is None:
                modo = "incl"
            i += 1; continue
        if wl in _SEP or wl in (";", "(", ")"):
            fecha(); i += 1; continue
        if not item:
            n = _plat_em(ws, i)
            if not n:
                return None, f"plataforma ou condição não reconhecida: {w}"
            item = ws[i:i + n]; i += n; continue
        if wl in _QUALIF or re.fullmatch(r"v?\d[\w.\-]*", wl):
            item.append(w); i += 1; continue
        return None, f"qualificador não interpretado: {w}"
    fecha()
    if pendentes:
        if so:
            incl.extend(pendentes)
        else:
            return None, "plataforma citada sem relação de aplicabilidade clara"
    if not incl and not excl:
        return None, None
    norm = lambda x: x.lower().split()
    cobertos = [a for a in incl if any(norm(a)[:len(norm(b))] == norm(b) for b in excl)]
    if incl and len(cobertos) == len(incl):
        return None, "escopo contraditório ou vazio (inclusão totalmente excluída)"
    partes = []
    if incl:
        partes.append("somente " + ", ".join(dict.fromkeys(incl)))
    if excl:
        partes.append("exceto " + ", ".join(dict.fromkeys(excl)))
    return "; ".join(partes), None


_SO = re.compile(r"\b(only|somente|apenas|exclusively|exclusivamente)\b", re.I)
_FILLER = {"the", "latest", "fixed", "patched", "newest", "current", "new", "a", "an", "release", "releases", "build",
           "software", "firmware", "package", "it", "this", "that", "version", "versions", "a", "o", "os", "as", "versão",
           "mais", "recente", "nova", "release", "update", "updated", "security", "hotfix", "hot", "fix", "patch"}
_DESCONTINUADO = re.compile(r"\b(no longer (?:maintained|supported|distributed|developed)|end[- ]of[- ](?:life|support|sale)|"
                            r"discontinued|descontinuad[ao]|fim de (?:vida|suporte))\b", re.I)
_SUBSTITUICAO = re.compile(r"\b(uninstall|remove the affected|replace (?:it |the product )?with|migrate (?:away|to an? alternative)|"
                           r"desinstal(?:e|ar)|substitu(?:a|ir) (?:o produto|por))\b", re.I)
_MITIGACAO = re.compile(r"\b(workaround|mitigat\w*|disable|restrict|block|filter|limit access|turn off|deactivate|"
                        r"configure|isolate|segment|desabilit\w*|desativ\w*|restrinj\w*|restring\w*|bloquei\w*|mitig\w*|"
                        r"contorno|isol\w*)\b", re.I)
_SEM_CORRECAO = re.compile(r"\b(no (?:fix|patch|update) (?:is |will be )?(?:currently )?(?:available|planned|provided)|"
                           r"will not (?:be )?(?:fixed|patched)|won'?t fix|não (?:haverá|será disponibilizad[ao]) (?:correção|patch))\b",
                           re.I)


def _oracoes(texto):
    """Divide em orações curtas (linha, ponto, ponto e vírgula) para avaliar negação/condição no MESMO contexto."""
    return [o.strip() for o in re.split(r"[\n;]+|(?<=[.!?])\s+", texto or "") if o.strip()]


def _produto_citado(trecho, produtos):
    """Produto do registro citado no trecho (o nome mais longo vence). None se nenhum."""
    tk = _tokens(trecho)
    achados = [p for p in produtos if p and _contem_seq(tk, p)]
    return max(achados, key=lambda p: len(_tokens(p))) if achados else None


def _linhas_com_contexto(texto, produtos):
    """Orações + produto herdado em tabelas (linha recuada continua o produto da linha anterior)."""
    texto = re.sub(r"\s*\n\s*(?=and all subsequent releases)", " ", texto or "", flags=re.I)
    ultimo = None
    for linha in texto.split("\n"):
        citado = _produto_citado(linha, produtos)
        if citado:
            ultimo = citado
        elif not linha[:1].isspace() and linha.strip():
            ultimo = None
        herdado = None if citado else (ultimo if linha[:1].isspace() else None)
        for frase in [f for f in re.split(r"(?<=[.!?])\s+", linha) if f.strip()]:
            for o in [x.strip() for x in frase.split(";") if x.strip()]:
                yield o, herdado, frase   # negação/condição/futuro: avaliadas na FRASE inteira (o ";" não isola)


def _produto_explicito(trecho, produtos, fabricantes):
    """REM-016: produto nomeado no trecho capturado ("Upgrade to <trecho> version V").
    Devolve (produto|None, residuo). Resíduo = palavras que sobram além do produto, fabricante e termos neutros:
    indica outro produto, edição ou variante não cadastrada."""
    tk = [t for t in _tokens(trecho) if t not in _FILLER]
    for f in fabricantes:
        ft = _tokens(f)
        if ft and tk[:len(ft)] == ft:
            tk = tk[len(ft):]
    if not tk:
        return None, []
    cands = sorted({p for p in produtos if p and _contem_seq(tk, p)}, key=lambda p: -len(_tokens(p)))
    for p in cands:
        pt = _tokens(p)
        i = next(i for i in range(len(tk) - len(pt) + 1) if tk[i:i + len(pt)] == pt)
        resto = tk[:i] + tk[i + len(pt):]
        return p, resto
    return None, tk


# REM-025: contexto do ITEM completo (cada entrada de solutions/workarounds). Uma frase sem declaração própria que
# traga restrição, plataforma, negação da correção ou espera/correção futura pode alterar a aplicabilidade das
# declarações vizinhas; sem vínculo demonstrável, a confirmação automática é recusada (texto preservado).
_ADJ_RESTR = re.compile(r"\b(only|somente|apenas|exclusively|exclusivamente|except|excluding|other than|exceto|"
                        r"excluindo|salvo|com exceção|à exceção)\b", re.I)
_ADJ_NEG = re.compile(r"\b((?:does|do|will|did)(?:n't| not)(?: \w+ly)? (?:fix|resolve|address|remediate|apply|protect|cover)|"
                      r"not (?:\w+ly )?(?:fixed|resolved|addressed|sufficient|enough|effective|patched|covered)|(?:is|are) not (?:fixed|patched|protected)|"
                      r"insufficient|incomplete|(?:still|remains?|continue[sd]? to be) (?:vulnerable|affected|exposed)|"
                      r"não (?:\w+mente )?(?:corrige|resolve|se aplica|é suficiente|protege)|insuficiente|incomplet[ao]|"
                      r"(?:ainda|permanece[mn]?|continua[mn]?) (?:vulneráve(?:l|is)|afetad[ao]s?|expost[ao]s?))\b", re.I)
_ADJ_ESPERA = re.compile(r"\b(must wait|should wait|need to wait|wait (?:for|until)|deve[mn]? aguardar|aguarde[mn]?|"
                         r"aguardar)\b", re.I)


def _plataforma_citada(frase):
    ws = [w.rstrip(".") for w in re.findall(r"[^\W_][\w.\-+]*", frase)]
    return any(_plat_em(ws, i) for i in range(len(ws)))


# REM-026: introdução de mitigação para quem NÃO atualiza não condiciona a atualização ("…; if you cannot upgrade, …")
_NEUTRO_COND = re.compile(r"\b(?:if|when|where)\s+(?:you|customers|users|administrators)\s+(?:cannot|can't|can\s+not|are\s+unable\s+to|"
                          r"are\s+not\s+able\s+to)\s+(?:immediately\s+)?(?:upgrade|update|patch|apply)\w*|"
                          r"\b(?:if|until)\s+(?:the\s+)?(?:upgrade|update|patch)\s+(?:cannot|can't)\s+be\s+applied\w*|"
                          r"\bse\s+não\s+for\s+possível\s+(?:atualizar|aplicar)\w*|\benquanto\s+não\s+for\s+possível\s+atualizar", re.I)


def _sinal_adjacente(frase, produtos=(), fabricantes=()):
    """(motivo|None, versões_negadas). Motivo pelo qual uma frase vizinha (sem declaração própria) impede a confirmação
    automática. Separação demonstrável (não bloqueia): nomes de produto/fabricante do registro; "no workaround
    available"; ausência de correção (tratada como estado/divergência); negação restrita a versões explícitas, sem
    plataforma nem restrição — nesse caso as versões negadas voltam para comparação com cada declaração."""
    f = _NEUTRO_FRASE.sub(" ", frase)
    for p in sorted({x for x in list(produtos) + list(fabricantes) if x}, key=len, reverse=True):
        f = re.sub(r"(?<!\w)" + re.escape(p) + r"(?!\w)", " ", f, flags=re.I)
    f = _SEM_CORRECAO.sub(" ", f)
    negadas = set()
    if _ADJ_NEG.search(f):
        vers = re.findall(r"\bv?(\d+(?:\.\d[\w\-]*)+|\d+(?=\s+(?:is|are|does|do)\b))", f, re.I)
        if vers and not _plataforma_citada(f) and not _ADJ_RESTR.search(f):
            negadas = {v.lower() for v in vers}
        else:
            return "negação da correção em frase adjacente", set()
    if _ADJ_ESPERA.search(f) or _FUTURO.search(f):
        return "espera ou correção futura em frase adjacente", set()
    if _ADJ_RESTR.search(f):
        return "restrição de aplicabilidade em frase adjacente", set()
    if _plataforma_citada(f):
        return "plataforma citada em frase adjacente sem vínculo claro", set()
    return None, negadas


def declaracoes_correcao(textos, produtos, fabricantes=()):
    """Extrai declarações afirmativas: [{produto|None, versao, minimo, oracao, restricao, motivo_rejeicao|None}]."""
    out = []
    for texto in textos:
        texto = html.unescape(texto or "")     # "&lt;" antes da divisão por ";" (REM-025)
        itens = list(_linhas_com_contexto(texto, produtos))
        # REM-026: a unidade de contexto é a CLÁUSULA (frase dividida também por ";"); cláusulas sem declaração própria
        # no mesmo item são avaliadas como vizinhas, seja qual for o separador (".", "!", "?", ";" ou quebra de linha)
        oracoes = list(dict.fromkeys(o for o, _, _ in itens))
        com_decl = {o for o in oracoes if any(p.search(o) for p in _PADROES_CORRECAO)}
        sinais = [_sinal_adjacente(o, produtos, fabricantes) for o in oracoes if o not in com_decl]
        motivo_item = next((m for m, _ in sinais if m), None)
        negadas_item = set().union(*[n for _, n in sinais]) if sinais else set()
        for o, herdado, frase in itens:
            for pad in _PADROES_CORRECAO:
                for m in pad.finditer(o):
                    ver = m.group("ver")
                    antes = o[:m.start()]
                    motivo, restricao = None, None
                    restricao, motivo_restr = restricoes_aplicabilidade(o[m.end():], antes, produtos, fabricantes)
                    if _FUTURO.search(frase):
                        motivo = "correção futura, planejada ou ainda indisponível"
                    elif _negada(frase):
                        motivo = "negação na frase"
                    elif _CONDICAO.search(_NEUTRO_COND.sub(" ", frase)):
                        motivo = "atualização condicionada"
                    elif motivo_restr:
                        motivo = motivo_restr
                    elif motivo_item:
                        motivo = motivo_item
                    elif ver.lower().lstrip("v") in negadas_item:
                        motivo = "negação da versão declarada em frase adjacente"
                    explicito, residuo = _produto_explicito(m.groupdict().get("prod") or "", produtos, fabricantes)
                    if residuo and not motivo:
                        motivo = ("produto citado não corresponde ao registro" if explicito is None
                                  else "edição ou variante não cadastrada: " + " ".join(residuo))
                    prod = explicito or _produto_citado(antes[-80:], produtos) or herdado
                    if prod is None and len(set(produtos)) == 1 and not residuo:
                        prod = produtos[0]
                    elif prod is None and not motivo:
                        motivo = "produto ambíguo (vários produtos e nenhum citado)"
                    ap = re.search(r"\b(?:[\w.\-]+\s+through\s+[\w.\-*]+|(?:from|de)\s+[\w.\-]+\s+(?:to|até|a)\s+[\w.\-*]+)",
                                   antes, re.I)
                    out.append({"produto": prod, "versao": ver.lstrip("v") if ver[:1] == "v" and ver[1:2].isdigit() else ver,
                                "minimo": True, "aplicabilidade": re.sub(r"\s+", " ", ap.group(0)) if ap else None,
                                "restricao": restricao,
                                "oracao": re.sub(r"\s{2,}", " ", o)[:300], "motivo_rejeicao": motivo})
    return _consolidar(out)


def _restr_partes(r):
    """'somente A, B; exceto C' → ({a, b}, {c})."""
    inc, exc = set(), set()
    for parte in (r or "").split(";"):
        parte = parte.strip()
        for pref, alvo in (("somente ", inc), ("exceto ", exc)):
            if parte.startswith(pref):
                alvo.update(x.strip().lower() for x in parte[len(pref):].split(",") if x.strip())
    return inc, exc


def _consolidar(out):
    """REM-027: identidade = (produto, versão, faixa, restrição, motivo) — a aplicabilidade faz parte da identidade —
    e consolidação por (produto, versão, faixa), INDEPENDENTE DA ORDEM:
    - alguma declaração do grupo recusada → as aceitas do grupo também são recusadas (versão negada, condicionada ou com
      restrição não interpretada não é promovida por outra declaração);
    - universal + restrita para a mesma versão → a universal é recusada (prevalece a restrição; conservador);
    - restrições contraditórias (somente X × exceto X) → todas recusadas;
    - restrições distintas e compatíveis (somente Linux / somente Windows) são preservadas lado a lado."""
    vistos, unicos = set(), []
    for d in out:
        k = (d["produto"], d["versao"], d.get("aplicabilidade"), d.get("restricao"), d["motivo_rejeicao"])
        if k not in vistos:
            vistos.add(k)
            unicos.append(dict(d))
    grupos = {}
    for d in unicos:
        grupos.setdefault((d["produto"], d["versao"].lower(), d.get("aplicabilidade")), []).append(d)
    for g in grupos.values():
        recusas = sorted({d["motivo_rejeicao"] for d in g if d["motivo_rejeicao"]})
        aceitas = [d for d in g if not d["motivo_rejeicao"]]
        if not aceitas:
            continue
        if recusas:
            for d in aceitas:
                d["motivo_rejeicao"] = f"outra declaração da mesma versão foi recusada ({recusas[0]})"
            continue
        restritas = [d for d in aceitas if d.get("restricao")]
        if restritas and len(restritas) < len(aceitas):
            for d in aceitas:
                if not d.get("restricao"):
                    d["motivo_rejeicao"] = "declaração universal conflita com restrição para a mesma versão"
        partes = [_restr_partes(d["restricao"]) for d in restritas]
        inc = set().union(*[p[0] for p in partes]) if partes else set()
        exc = set().union(*[p[1] for p in partes]) if partes else set()
        if inc & exc:
            for d in restritas:
                d["motivo_rejeicao"] = "restrições contraditórias para a mesma versão"
    chave = lambda d: (d["produto"] or "", d["versao"], d.get("aplicabilidade") or "", d.get("restricao") or "",
                       d["motivo_rejeicao"] or "", d["oracao"])
    vistos2, final = set(), []
    for d in sorted(unicos, key=chave):
        k = (d["produto"], d["versao"], d.get("aplicabilidade"), d.get("restricao"), d["motivo_rejeicao"])
        if k not in vistos2:          # após a consolidação, recusas iguais vindas de orações diferentes viram uma
            vistos2.add(k)
            final.append(d)
    return final


# ───────────────────────────── versões (REM-007 / REM-009 / REM-015) ─────────────────────────────
CATEGORIAS = ("corrigida_confirmada", "nao_afetada", "limite_exclusivo", "limite_inclusivo", "mudanca_estado",
              "indeterminada")
ROTULO_CAT = {"corrigida_confirmada": "Correção confirmada pelo fabricante", "nao_afetada": "Versão declarada não afetada",
              "limite_exclusivo": "Limite exclusivo (inferido; não confirmado)",
              "limite_inclusivo": "Limite inclusivo (última afetada; corrigida indeterminada)",
              "mudanca_estado": "Mudança de estado dentro do intervalo", "indeterminada": "Versão corrigida indeterminada"}
_FAMILIA_ALFA = re.compile(r"^\s*([A-Za-z][A-Za-z]+)\b")
_FAMILIA_NUM = re.compile(r"^\s*v?(\d+)(?:[.\-_](\d+))?")


def familia(versao, version_type=""):
    v = (versao or "").strip()
    m = _FAMILIA_ALFA.match(v)
    if m and m.group(1).lower() not in ("v", "version", "before", "prior"):
        return m.group(1).capitalize()
    m = _FAMILIA_NUM.match(v)
    if m:
        return f"{m.group(1)}.{m.group(2)}" if m.group(2) else m.group(1)
    return "geral"


def _vazio(x):
    return (x if not isinstance(x, str) else x.strip().lower()) in (None, "", "*", "0", "n/a", "latest", "unspecified")


def classificar_versoes(affected, confirmadas=None):
    """Intervalos classificados por produto e família. `confirmadas`: {produto: {versao,…}} vindas de declarações
    afirmativas aceitas. Uma versão confirmada vira item próprio "corrigida_confirmada" na sua família."""
    confirmadas = confirmadas or {}
    produtos = []
    for a in affected or []:
        nome = a.get("product") or a.get("packageName") or ""
        prod = {"fabricante": a.get("vendor") or "", "produto": nome,
                "default_status": a.get("defaultStatus") or "não informado", "plataformas": a.get("platforms") or [],
                "familias": {}, "observacoes": []}
        conf = confirmadas.get(nome, {})
        for v in a.get("versions") or []:
            st, vt = (v.get("status") or "").lower(), v.get("versionType") or ""
            ini, lt, le = v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual")
            itens = []
            if st == "unaffected" and not lt and not le:
                itens.append(("nao_afetada", ini, None))
            elif st == "unaffected":
                itens.append(("nao_afetada", (f"< {lt}" if lt else f"≤ {le}"), None))
            elif st == "affected" and lt and not _vazio(lt):
                itens.append(("corrigida_confirmada" if lt in conf else "limite_exclusivo", lt, None))
            elif st == "affected" and le and not _vazio(le):
                itens.append(("limite_inclusivo", le, None))
            elif st == "affected":
                bruto = (f"< {lt}" if lt else f"≤ {le}" if le else None)
                itens.append(("indeterminada", bruto or (None if _vazio(ini) else ini), "(limite não é versão)" if bruto else None))
            else:   # "unknown" ou status ausente
                itens.append(("indeterminada", None if _vazio(ini) else ini, f"(status {st or 'ausente'})"))
            for ch in v.get("changes") or []:
                at = ch.get("at")
                if at and at == lt:      # duplicidade lessThan × changes (REM-015)
                    continue
                cat = "corrigida_confirmada" if (ch.get("status") or "").lower() == "unaffected" and at in conf else "mudanca_estado"
                itens.append((cat, at, f"→ {ch.get('status')}"))
            for cat, ver, extra in itens:
                base = ver if ver and not _vazio(ver) and not str(ver).startswith(("<", "≤")) else ini
                fam = familia(None if _vazio(base) else base, vt)
                item = {"categoria": cat, "versao": ver, "inicio": None if _vazio(ini) else ini, "detalhe": extra,
                        "status": st, "version_type": vt}
                lst = prod["familias"].setdefault(fam, [])
                if item not in lst:
                    lst.append(item)
        # versões confirmadas pelo fabricante que não coincidem com nenhum limite → item próprio na família
        presentes = {i["versao"] for itens in prod["familias"].values() for i in itens if i["categoria"] == "corrigida_confirmada"}
        for ver in [v for v in conf if v not in presentes]:
            ap = conf.get(ver)
            prod["familias"].setdefault(familia(ver), []).append(
                {"categoria": "corrigida_confirmada", "versao": ver, "inicio": None,
                 "detalhe": f"(declaração do fabricante; aplica-se a {ap})" if ap else "(declaração do fabricante)",
                 "status": "fixed", "version_type": ""})
        for itens in prod["familias"].values():
            for i in itens:
                if i["categoria"] == "corrigida_confirmada" and conf.get(i["versao"]) and not (i["detalhe"] or "").startswith("(declaração"):
                    i["detalhe"] = ((i["detalhe"] or "") + f" (aplica-se a {conf[i['versao']]})").strip()
        # intervalos sobrepostos: vários limites exclusivos todos "a partir de 0" na mesma família (REM-015)
        for fam, itens in prod["familias"].items():
            lim = [i for i in itens if i["categoria"] in ("limite_exclusivo", "limite_inclusivo") and i["inicio"] is None]
            if len(lim) > 1:
                prod["observacoes"].append({"familia": fam, "tipo": "sobreposicao", "n": len(lim)})
        produtos.append(prod)
    return produtos


def resumo_categorias(produtos):
    cats = set()
    for p in produtos:
        for itens in p["familias"].values():
            cats.update(i["categoria"] for i in itens)
    return cats


# ───────────────────────────── conflitos CNA × ADP ─────────────────────────────
def _chave_produto(a):
    prod = (a.get("product") or a.get("packageName") or "").replace("\\/", "/").split("/")[-1]
    return (_norm(a.get("vendor")), _norm(prod))


def _faixas(a):
    return sorted((v.get("status"), v.get("version") if not _vazio(v.get("version")) else None,
                   v.get("lessThan"), v.get("lessThanOrEqual")) for v in a.get("versions") or [])


def _texto_faixa(v):
    ini, lt, le = v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual")
    ini = None if _vazio(ini) else ini
    if lt and not _vazio(lt):
        return (f"≥ {ini} e " if ini else "") + f"< {lt}"
    if le and not _vazio(le):
        return (f"≥ {ini} e " if ini else "") + f"≤ {le}"
    if lt or le:
        return f"{'<' if lt else '≤'} {lt or le} (não é versão)"
    return f"= {ini}" if ini else "não especificada"


def conflitos_versoes(cna_aff, adps):
    idx = {_chave_produto(a): a for a in cna_aff or []}
    out = []
    for adp in adps or []:
        nome = (adp.get("providerMetadata") or {}).get("shortName") or ""
        for a in adp.get("affected") or []:
            b = idx.get(_chave_produto(a))
            if b is not None and _faixas(a) != _faixas(b):
                out.append({"produto": b.get("product"), "cna": [_texto_faixa(v) for v in b.get("versions") or []],
                            "adp": [_texto_faixa(v) for v in a.get("versions") or []], "adp_nome": nome})
    return out


# ───────────────────────────── estados (REM-013) ─────────────────────────────
STATUS = {"patch": ("🟢", "Patch disponível"), "versao": ("🔵", "Atualização para versão corrigida"),
          "mitigacao": ("🟡", "Mitigação disponível"), "compensatorio": ("🟠", "Controle compensatório"),
          "substituicao": ("🔁", "Substituição do produto recomendada"), "descontinuado": ("⛔", "Produto descontinuado"),
          "sem_correcao": ("🔴", "Sem correção confirmada"), "divergencia": ("⚠️", "Divergência entre informações"),
          "nao_informado": ("⚪", "Não informado")}
ORDEM_STATUS = list(STATUS)
_REF_OFICIAL = ("vendor-advisory", "patch", "release-notes")


def montar(registro):
    """Objeto `rem` para a interface. Nada inventado: o que não existe fica 'não informado'."""
    cont = (registro or {}).get("containers") or {}
    cna = cont.get("cna") or {}
    adps = cont.get("adp") or []
    sn_cna = (cna.get("providerMetadata") or {}).get("shortName") or ""
    vendors = [a.get("vendor") for a in cna.get("affected") or [] if a.get("vendor")]
    org = origem(sn_cna, vendors)
    sol, wk = _textos(cna.get("solutions")), _textos(cna.get("workarounds"))
    sol_util = [s for s in sol if s["classe"] == "util"]
    wk_util = [w for w in wk if w["classe"] == "util"]
    nomes = [a.get("product") or a.get("packageName") or "" for a in cna.get("affected") or []]
    decl = []
    if org == "fabricante":     # declarações vêm do significado do texto, não do nome do campo (REM-020)
        for campo, itens in (("solutions", sol_util), ("workarounds", wk_util)):
            for d in declaracoes_correcao([x["texto"] for x in itens], nomes, vendors):
                decl.append({**d, "campo": campo})
    aceitas = [d for d in decl if not d["motivo_rejeicao"]]
    conf = {}
    for d in aceitas:
        partes = [x for x in (d.get("aplicabilidade"), d.get("restricao")) if x]
        conf.setdefault(d["produto"], {}).setdefault(d["versao"], "; ".join(partes) or None)
    produtos = classificar_versoes(cna.get("affected"), conf)
    for p in produtos:
        p["origem"] = org
    cats = resumo_categorias(produtos)
    chaves_cna = {_chave_produto(a) for a in cna.get("affected") or []}
    for a in adps:
        o = origem((a.get("providerMetadata") or {}).get("shortName"), vendors, adp=True)
        extra = [x for x in a.get("affected") or [] if _chave_produto(x) not in chaves_cna]
        for p in classificar_versoes(extra):
            p["origem"] = o
            p["origem_nome"] = (a.get("providerMetadata") or {}).get("shortName")
            produtos.append(p)
    refs = []
    for r in cna.get("references") or []:
        tags = r.get("tags") or []
        dom = org == "fabricante" and dominio_oficial(sn_cna, r.get("url"))
        refs.append({"url": r.get("url"), "nome": r.get("name") or "", "tags": tags, "origem": org,
                     "dominio_fabricante": dom, "oficial": dom and any(t in tags for t in _REF_OFICIAL)})
    for a in adps:
        o = origem((a.get("providerMetadata") or {}).get("shortName"), vendors, adp=True)
        for r in a.get("references") or []:
            refs.append({"url": r.get("url"), "nome": r.get("name") or "", "tags": r.get("tags") or [], "origem": o,
                         "dominio_fabricante": False, "oficial": False})

    # ── estados por produto, depois agregados ──
    textos_fab = " \n".join(s["texto"] for s in sol_util) if org == "fabricante" else ""
    textos_todos = " \n".join(s["texto"] for s in sol_util)
    estado_prod = {}
    for nome in nomes:
        st = set()
        if nome in conf:
            st.add("versao")
            st.add("patch")       # declaração afirmativa de correção publicada pelo fabricante
        estado_prod[nome] = st
    patch_ref = any(r["oficial"] and "patch" in r["tags"] for r in refs)
    gerais = set()
    if patch_ref:
        gerais.add("patch")
    # REM-020: cada frase é avaliada separadamente; estados compatíveis coexistem (sem patch + mitigação)
    orient_nao_class = False
    for campo, itens in (("solutions", sol_util), ("workarounds", wk_util)):
        for item in itens:
            classificou, frase_correcao = False, False
            for f in _frases(item["texto"]):
                if _FRASE_NEGATIVA.match(f) or _FRASE_GENERICA.match(f):
                    continue
                if any(pd.search(f) for pd in _PADROES_CORRECAO):
                    # declaração de correção: tratada em `declaracoes`, nunca como mitigação. De CNA terceira, não é
                    # oficial e fica como orientação não classificada (visível, sem virar patch).
                    classificou = classificou or org == "fabricante"
                    frase_correcao = True
                    continue
                if _SEM_CORRECAO.search(f):
                    gerais.add("sem_correcao"); classificou = True
                if _DESCONTINUADO.search(f):
                    gerais.add("descontinuado"); classificou = True
                if _SUBSTITUICAO.search(f):
                    gerais.add("substituicao"); classificou = True
                if _FUTURO.search(f):
                    continue                  # correção futura: não comprova nada (REM-017)
                if _MITIGACAO.search(f) and not re.search(r"\b(do not|don't|não)\s+\w*\s*(disable|restrict|block|desabilit|bloquei)", f, re.I):
                    gerais.add("mitigacao"); classificou = True
            if not classificou and not aceitas:
                if campo == "workarounds" and not frase_correcao:
                    gerais.add("mitigacao")       # conteúdo de contorno sem declaração de correção
                else:
                    orient_nao_class = True       # orientação visível, não classificada (inclui correção de terceiro)
    divergencias = []
    negativos = gerais & {"descontinuado", "sem_correcao"}
    for nome, st in estado_prod.items():
        if st & {"patch", "versao"} and negativos:
            divergencias.append({"produto": nome, "estados": sorted(st | negativos)})
            estado_prod[nome] = {"divergencia"}
    if negativos and (patch_ref or any(estado_prod.values())) and not divergencias:
        divergencias.append({"produto": None, "estados": sorted(negativos | ({"patch"} if patch_ref else set()))})
    status = set(gerais)
    for st in estado_prod.values():
        status |= st
    if divergencias:
        status -= {"patch"} if not any("patch" in s for s in estado_prod.values()) else set()
        status.add("divergencia")
    if not status:
        status.add("nao_informado")
    return {
        "status": [s for s in ORDEM_STATUS if s in status],
        "status_por_produto": {k: [s for s in ORDEM_STATUS if s in v] for k, v in estado_prod.items()},
        "divergencias": divergencias,
        "orientacao_nao_classificada": orient_nao_class,
        "origem_cna": {"nome": sn_cna, "classe": org, "rotulo": ROTULO_ORIGEM[org]},
        "solucoes": [{**s, "origem": org, "oficial_fabricante": org == "fabricante"} for s in sol],
        "workarounds": [{**w, "origem": org} for w in wk],
        "declaracoes": decl,
        "produtos": produtos,
        "categorias_versao": sorted(cats),      # só da CNA (produtos ADP adicionais não mudam o status)
        "conflitos": conflitos_versoes(cna.get("affected"), adps),
        "referencias": refs,
        "atualizado_em": (registro.get("cveMetadata") or {}).get("dateUpdated"),
        "validacao": [],
    }


# ───────────────────────────── forma compacta publicada (integração da Sprint 04.4) ─────────────────────────────
REM_SCHEMA = 1
MAX_PRODUTOS, MAX_TEXTO, MAX_ITENS = 40, 1500, 60


def compactar(registro):
    """Campo `rem` publicado por CVE: só o que a interface usa; textos de fonte truncados; sem URL fora do domínio
    oficial do fabricante (os demais links já estão em `refs`). None se o registro for inválido."""
    if not registro or not (registro.get("containers") or {}).get("cna"):
        return None
    r = montar(registro)
    produtos = []
    for p in r["produtos"][:MAX_PRODUTOS]:
        fams = [{"f": f, "itens": [{"c": i["categoria"], "v": i["versao"], "d": i["detalhe"], "i": i["inicio"]}
                                    for i in itens[:MAX_ITENS]]} for f, itens in p["familias"].items()]
        produtos.append({"fabricante": p["fabricante"], "produto": p["produto"], "origem": p["origem"],
                         "origem_nome": p.get("origem_nome") or r["origem_cna"]["nome"], "default": p["default_status"],
                         "familias": fams, "obs": p.get("observacoes") or []})
    versoes = []
    for p in produtos:
        for f in p["familias"]:
            for i in f["itens"]:
                if i["c"] == "corrigida_confirmada":
                    versoes.append({"produto": p["produto"], "familia": f["f"], "versao": i["v"], "detalhe": i["d"]})
    refs_fab = [x for x in r["referencias"] if x["dominio_fabricante"]]
    return {
        "v": REM_SCHEMA,
        "status": r["status"],
        "por_produto": r["status_por_produto"],
        "origem": {"cna": r["origem_cna"]["nome"], "classe": r["origem_cna"]["classe"]},
        "acao": {
            "versoes": versoes,
            "patch": [x["url"] for x in refs_fab if x["oficial"] and "patch" in x["tags"]][:10],
            "boletim": [x["url"] for x in refs_fab if not (x["oficial"] and "patch" in x["tags"])][:10],
            "mitigacoes": [{"texto": w["texto"][:MAX_TEXTO], "oficial": w["origem"] == "fabricante"}
                           for w in r["workarounds"] if w["classe"] == "util"],
            "nao_classificada": r["orientacao_nao_classificada"],
            "divergencias": r["divergencias"],
        },
        "produtos": produtos,
        "produtos_total": len(r["produtos"]),
        "conflitos": r["conflitos"],
        "textos": [{"campo": "solutions", "texto": s["texto"][:MAX_TEXTO], "classe": s["classe"],
                    "oficial": s["oficial_fabricante"]} for s in r["solucoes"]]
                  + [{"campo": "workarounds", "texto": w["texto"][:MAX_TEXTO], "classe": w["classe"],
                      "oficial": w["origem"] == "fabricante"} for w in r["workarounds"] if w["classe"] != "util"],
        "rejeitadas": [{"versao": d["versao"], "motivo": d["motivo_rejeicao"]} for d in r["declaracoes"] if d["motivo_rejeicao"]][:20],
        "registro_atualizado": r["atualizado_em"],
    }


_STATUS_OK = set(STATUS)
_CAT_OK = set(CATEGORIAS)


def sanitizar_publico(rem, safe_url, ipv4_em_texto=None):
    """Barreira para a distribuição pública: estrutura fechada, tipos conferidos, URLs pela política pública.
    política pública: com `ipv4_em_texto` (public_policy.ipv4_nao_versao), campo de TEXTO com possível endereço IPv4 é
    suprimido individualmente e registrado em `suprimidos` (sem o valor), em vez de bloquear a publicação inteira."""
    if not isinstance(rem, dict) or rem.get("v") != REM_SCHEMA:
        return None
    s = lambda x, n=300: x[:n] if isinstance(x, str) else None
    suprimidos = []

    def tx(x, n, campo):
        v = s(x, n)
        if v and ipv4_em_texto and ipv4_em_texto(v):
            suprimidos.append({"campo": campo, "motivo": "possível endereço IPv4 fora de número de versão"})
            return None
        return v
    acao = rem.get("acao") or {}
    urls = lambda xs: [u for u in (safe_url(x) for x in (xs or []) if isinstance(x, str)) if u][:10]
    out = {
        "v": REM_SCHEMA,
        "status": [x for x in rem.get("status") or [] if x in _STATUS_OK],
        "por_produto": {s(k, 200): [x for x in v if x in _STATUS_OK] for k, v in (rem.get("por_produto") or {}).items()
                        if isinstance(v, list)},
        "origem": {"cna": s((rem.get("origem") or {}).get("cna"), 60),
                   "classe": (rem.get("origem") or {}).get("classe") if (rem.get("origem") or {}).get("classe") in ROTULO_ORIGEM else "desconhecida"},
        "acao": {"versoes": [{"produto": s(x.get("produto"), 200), "familia": s(x.get("familia"), 200),
                              "versao": s(x.get("versao"), 200), "detalhe": tx(x.get("detalhe"), 200, f"acao.versoes[{j}].detalhe")}
                             for j, x in enumerate(acao.get("versoes") or []) if isinstance(x, dict)][:MAX_ITENS],
                 "patch": urls(acao.get("patch")), "boletim": urls(acao.get("boletim")),
                 "mitigacoes": [{"texto": tx(x.get("texto"), MAX_TEXTO, f"acao.mitigacoes[{j}].texto"), "oficial": bool(x.get("oficial"))}
                                for j, x in enumerate(acao.get("mitigacoes") or []) if isinstance(x, dict)][:10],
                 "nao_classificada": bool(acao.get("nao_classificada")),
                 "divergencias": [{"produto": s(x.get("produto"), 200), "estados": [e for e in x.get("estados") or [] if e in _STATUS_OK]}
                                  for x in acao.get("divergencias") or []][:10]},
        "produtos": [{"fabricante": s(p.get("fabricante"), 200), "produto": s(p.get("produto"), 200),
                      "origem": p.get("origem") if p.get("origem") in ROTULO_ORIGEM else "desconhecida",
                      "origem_nome": s(p.get("origem_nome"), 60), "default": s(p.get("default"), 40),
                      "familias": [{"f": s(f.get("f"), 80), "itens": [{"c": i.get("c") if i.get("c") in _CAT_OK else "indeterminada",
                                                                       "v": s(i.get("v"), 120),
                                                                       "d": tx(i.get("d"), 200, f"produtos[{pj}].familias[{fj}].itens[{ij}].d"),
                                                                       "i": s(i.get("i"), 120)}
                                                                      for ij, i in enumerate(f.get("itens") or [])][:MAX_ITENS]}
                                   for fj, f in enumerate(p.get("familias") or [])],
                      "obs": [{"familia": s(o.get("familia"), 80), "tipo": s(o.get("tipo"), 30), "n": int(o.get("n") or 0)}
                              for o in p.get("obs") or []][:10]} for pj, p in enumerate(rem.get("produtos") or [])][:MAX_PRODUTOS],
        "produtos_total": int(rem.get("produtos_total") or 0),
        "conflitos": [{"produto": s(c.get("produto"), 200), "cna": [s(x, 120) for x in c.get("cna") or []][:20],
                       "adp": [s(x, 120) for x in c.get("adp") or []][:20], "adp_nome": s(c.get("adp_nome"), 60)}
                      for c in rem.get("conflitos") or []][:10],
        "textos": [{"campo": t.get("campo") if t.get("campo") in ("solutions", "workarounds") else "solutions",
                    "texto": tx(t.get("texto"), MAX_TEXTO, f"textos[{j}].texto"), "classe": s(t.get("classe"), 20),
                    "oficial": bool(t.get("oficial"))}
                   for j, t in enumerate(rem.get("textos") or []) if isinstance(t, dict)][:10],
        "rejeitadas": [{"versao": s(x.get("versao"), 120), "motivo": s(x.get("motivo"), 160)} for x in rem.get("rejeitadas") or []][:20],
        "registro_atualizado": s(rem.get("registro_atualizado"), 40),
    }
    if suprimidos:
        out["suprimidos"] = suprimidos[:20]
    return out
