#!/usr/bin/env python3
"""Verifica o que seria publicado no GitHub Pages contra a política pública.

Uso:
  python3 ops/verify_public.py docs/data.json            # só o data.json
  python3 ops/verify_public.py --package build/site       # pacote final: exige data.json e status.json
  python3 ops/verify_public.py --package docs --template  # modelo do site, antes da 1ª coleta
  opções: [--config collector/config.json] [--marker TEXTO ...]

Sem rede. Sai com código 1 se encontrar problema.

data.json: formato atual (schema 2), sem listagem de vítimas, sem chave proibida, sem link com
esquema não permitido, sem item de fonte suspensa, sem campo de enriquecimento retido,
agregados com k, marcadores.

Pacote (--package): além do data.json, cada arquivo do diretório publicado:
- só extensões esperadas (.html, .js, .css, .json, .png);
- nenhum link simbólico e nenhum caminho resolvido fora do diretório;
- PNG só nos caminhos exatos de ops/brand_assets.json, com SHA-256 aprovado e validação
  completa (ops/png_check.py);
- nenhum IPv4 real em texto (permitidos só os blocos de documentação RFC 5737 e loopback);
  no data.json, IPs só podem existir em iocs[].v (exibidos com defang pelo painel); nome e
  descrição de CVE ficam fora porque trazem versões no formato a.b.c.d;
- nenhum recurso externo carregado pelo HTML (script/link/img com http(s));
- nenhuma chave proibida ou URL perigosa em qualquer JSON;
- nenhum marcador informado.
"""
import argparse
import ipaddress
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "collector"))
import public_policy as pp  # noqa: E402

ALLOWED_EXT = {".html", ".js", ".css", ".json", ".png"}
# (Sprint 03): imagens só nos caminhos exatos de ops/brand_assets.json, com o SHA-256 aprovado
# e validação completa por ops/png_check.py (biblioteca padrão, sem dependência opcional).
import hashlib  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "ops"))
import png_check  # noqa: E402
BRAND_MANIFEST = os.path.join(ROOT, "ops", "brand_assets.json")


def load_brand_manifest(path=BRAND_MANIFEST):
    m = json.load(open(path, encoding="utf-8"))
    out = {}
    for a in m.get("assets") or []:
        rel = a["path"]
        if rel.startswith("/") or ".." in rel.split("/") or not rel.startswith("assets/brand/") or not rel.endswith(".png"):
            raise ValueError(f"manifesto de ativos com caminho inválido: {rel}")
        out[rel] = a
    return out


def check_png(path, rel, manifest):
    """Valida um PNG do pacote. rel = caminho relativo ao diretório publicado, com '/'."""
    out = []
    entry = manifest.get(rel)
    if entry is None:
        return ["PNG fora da lista de ativos aprovados (ops/brand_assets.json)"]
    try:
        data = png_check.read_file_nofollow(path)
        info = png_check.validate_png_bytes(data)
    except png_check.PNGError as e:
        return [f"PNG inválido: {e}"]
    except OSError as e:
        return [f"PNG ilegível: {e.__class__.__name__}"]
    if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
        out.append("PNG difere do ativo aprovado (SHA-256)")
    for k in ("width", "height", "bit_depth", "color_type"):
        if k in entry and entry[k] != info[k]:
            out.append(f"PNG com {k} diferente do aprovado")
    return out


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
EXTERNAL_LOAD = re.compile(r"<(script|link|img|iframe|source)\b[^>]*(src|href)\s*=\s*[\"']?\s*(https?:)?//", re.I)


# Exceção ESTREITA para referências oficiais das vulnerabilidades (vulns[].refs[].url): só no CAMINHO da URL e só
# em contexto reconhecido de versão de software. Host, parâmetros (?query) e fragmento (#...) continuam varridos
# por inteiro; nenhum outro campo tem exceção.
_VERSAO_SEG = re.compile(r"^v?\d{1,3}(?:\.\d{1,3}){3}$", re.I)
_SEG_ANTES = {"blob", "tree", "tag", "tags", "release", "releases", "download", "downloads", "firmware",
              "version", "versions", "raw", "archive", "compare"}
_VERSAO_SLUG = re.compile(r"(?i)((?:^|[-_/])(?:before|after|through|prior-to|up-to|version|versions|until)-|[-_/]v)"
                          r"\d{1,3}(?:\.\d{1,3}){3}(?=$|[-_./])")


def _caminho_sem_versoes(path, versoes_registro=frozenset(), uso=None):
    segs = path.split("/")
    out = []
    for i, seg in enumerate(segs):
        ant = segs[i - 1].lower() if i else ""
        if _VERSAO_SEG.match(seg) and (seg[:1] in "vV" or ant in _SEG_ANTES):
            out.append("versao")
        else:
            seg = _VERSAO_SLUG.sub(lambda m: m.group(1) + "versao", "/" + seg)[1:]
            out.append(_slug_versao_do_registro(seg, ant, versoes_registro, uso))
    return "/".join(out)


# Exceção ESTREITA por registro (só vulns[].refs[].url, só no CAMINHO): um número a.b.c.d dentro de um slug só é
# tratado como versão quando, CUMULATIVAMENTE: (1) é idêntico, por inteiro, a uma versão declarada pelo MESMO registro
# num campo de versão (ver _versoes_estruturadas); (2) está em contexto de versão de software — entre duas palavras do slug,
# separado por hífen ou sublinhado ("produto-1.2.3.4-descricao"); (3) não há contexto de rede no segmento nem no
# segmento anterior. Qualquer outra situação continua sendo endereço (conservador).
_SLUG_NUM = re.compile(r"(?<=[A-Za-z][-_])(\d{1,3}(?:\.\d{1,3}){3})(?=[-_][A-Za-z])")
_CTX_REDE = re.compile(r"(?i)(?:^|[^a-z])(ip|ips|ipv4|ipaddr|ip-address|ip_address|addr|address|addresses|host|hosts|"
                       r"hostname|server|servers|srv|proxy|c2|cnc|ioc|iocs|indicator|indicators|block|blocked|blocklist|"
                       r"blacklist|denylist|allowlist|whitelist|connect|connection|port|ports|dns|resolver|gateway|gw|"
                       r"subnet|cidr|netmask|route|lan|wan|endpoint|remote|target|scan|scanner|ping|beacon|domain|url|"
                       r"network|net|traffic|firewall|exfil|callback)(?=$|[^a-z])")
_NUM4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def _slug_versao_do_registro(seg, ant, versoes, uso=None):
    """Cada número é avaliado individualmente: só o que casa com versão do registro é neutralizado; os demais seguem
    para a varredura. `uso` (lista) recebe 1 por neutralização, para auditoria (sem valor)."""
    if not versoes or _CTX_REDE.search(seg) or _CTX_REDE.search(ant):
        return seg
    def troca(m):
        if m.group(1) in versoes:
            if uso is not None:
                uso.append(1)
            return "versao"
        return m.group(1)
    return _SLUG_NUM.sub(troca, seg)


# Versões com semântica COMPROVADA (nada de serializar o registro inteiro: produto, fabricante, pacote, fonte,
# plataforma etc. nunca contam). Cada valor precisa ser, por inteiro, um número a.b.c.d — sufixos (-beta, rc1, build…)
# ou correspondência parcial não contam.
_V4_EXATA = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_FAIXA_PARTE = re.compile(r"^(=|≤|<|≥|>)\s+(\S+)$")          # formato gerado por cve_enrich._faixa / nvd._range_text
_CORRIGIDA = re.compile(r"^corrigida em\s+(\S+)$")
_NAO_AFETADA = re.compile(r"^não afetada\s+(.+)$")


def _versoes_de_faixa(texto):
    """'≥ A e < B' | '= A' | '≤ A' … → [A, B]; qualquer parte fora do formato invalida o texto inteiro."""
    if not isinstance(texto, str):
        return []
    out = []
    for parte in texto.strip().split(" e "):
        m = _FAIXA_PARTE.match(parte.strip())
        if not m:
            return []
        out.append(m.group(2))
    return out


def _cpe_versao(cpe):
    """Componente de versão (índice 5) de um CPE 2.3 formatado (exatamente 13 componentes, escapes respeitados);
    None se não aplicável ou malformado."""
    if not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:"):
        return None
    partes, atual, esc = [], [], False
    for ch in cpe:
        if esc:
            atual.append(ch); esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            partes.append("".join(atual)); atual = []
        else:
            atual.append(ch)
    if esc:                                   # escape final incompleto: CPE malformado
        return None
    partes.append("".join(atual))
    # NISTIR 7695, 6.2.1: "cpe" + "2.3" + 11 atributos = exatamente 13 componentes (truncado ou excedente: inválido)
    if len(partes) != 13 or partes[5] in ("*", "-", ""):
        return None
    return partes[5]


def _versoes_estruturadas(v):
    """Números a.b.c.d que o PRÓPRIO registro declara como versão, nos campos de versão:
    affected[].versions / versions_alt (faixas), affected[].fixed ('corrigida em', 'não afetada'), componente de
    versão dos CPE (cpe[] e affected[].cpes[]) e, em `rem`, acao.versoes[].versao e produtos…itens[].v/i.
    Fora: rem.rejeitadas (descartadas pelo próprio parser) e rem.conflitos (fontes divergentes) — sem autoridade."""
    if not isinstance(v, dict):
        return frozenset()
    cand = []
    for a in v.get("affected") or []:
        if not isinstance(a, dict):
            continue
        for t in a.get("versions") or []:
            cand += _versoes_de_faixa(t)
        alt = a.get("versions_alt")
        for ts in (alt.values() if isinstance(alt, dict) else []):
            for t in ts or []:
                cand += _versoes_de_faixa(t)
        for t in a.get("fixed") or []:
            if isinstance(t, str):
                m = _CORRIGIDA.match(t.strip())
                if m:
                    cand.append(m.group(1))
                m = _NAO_AFETADA.match(t.strip())
                if m:
                    cand += _versoes_de_faixa(m.group(1))
        for c in a.get("cpes") or []:
            cand.append(_cpe_versao(c))
    for c in v.get("cpe") or []:
        cand.append(_cpe_versao(c))
    rem = v.get("rem") if isinstance(v.get("rem"), dict) else {}
    acao = rem.get("acao") if isinstance(rem.get("acao"), dict) else {}
    cand += [x.get("versao") for x in acao.get("versoes") or [] if isinstance(x, dict)]
    for p in rem.get("produtos") or []:
        for f in ((p or {}).get("familias") or []) if isinstance(p, dict) else []:
            for i in ((f or {}).get("itens") or []) if isinstance(f, dict) else []:
                if isinstance(i, dict):
                    cand += [i.get("v"), i.get("i")]
    return frozenset(x for x in cand if isinstance(x, str) and _V4_EXATA.fullmatch(x))


def _decodificar(parte):
    """Decodifica %XX até 3 vezes. (texto, confiável): None se malformado; confiável=False se ainda codificado."""
    from urllib.parse import unquote
    atual = parte
    for _ in range(3):
        try:
            novo = unquote(atual, errors="strict")
        except UnicodeDecodeError:
            return None, False
        if novo == atual:
            return atual, True
        atual = novo
    return atual, False


def _ref_para_varredura(url, versoes_registro=frozenset(), uso=None):
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url)
    except ValueError:
        return url
    if u.scheme.lower() not in ("http", "https"):
        return url
    caminho, ok = _decodificar(u.path)
    q, _ = _decodificar(u.query)
    f, _ = _decodificar(u.fragment)
    # codificação nunca contorna a varredura: host, parâmetros e fragmento são varridos crus E decodificados
    extras = " ".join(x for x, cru in ((q, u.query), (f, u.fragment)) if x and x != cru)
    if caminho is None or not ok or caminho != u.path:
        # caminho malformado, codificado ou com codificação residual: NENHUMA exceção de versão (nem as já existentes);
        # varre o cru e o que foi possível decodificar
        dec = f" {caminho}" if caminho and caminho != u.path else ""
        return f"{u.scheme}://{u.netloc}{u.path}{dec}?{u.query}#{u.fragment}" + (f" {extras}" if extras else "")
    return f"{u.scheme}://{u.netloc}{_caminho_sem_versoes(caminho, versoes_registro, uso)}?{u.query}#{u.fragment}" + (f" {extras}" if extras else "")


def _refs_para_varredura(vulns, originais=None, auditoria=None):
    """`originais`: registros completos (com affected/cpe/rem), na mesma ordem, de onde vêm as versões estruturadas.
    `auditoria` (lista): recebe, por URL em que a exceção foi usada, {regra, cve, campo, usos} — nunca valor ou URL."""
    out = []
    for idx, v in enumerate(vulns):
        v = dict(v)
        base = originais[idx] if isinstance(originais, list) and idx < len(originais) else v
        versoes = _versoes_estruturadas(base)
        if isinstance(v.get("refs"), list):
            novas = []
            for j, r in enumerate(v["refs"]):
                if isinstance(r, dict) and isinstance(r.get("url"), str):
                    uso = []
                    r = dict(r, url=_ref_para_varredura(r["url"], versoes, uso))
                    if uso and auditoria is not None:
                        cve = base.get("cve") if isinstance(base, dict) else None
                        item = {"regra": "refs/versao-do-registro", "campo": f"vulns[{idx}].refs[{j}].url", "usos": len(uso)}
                        if isinstance(cve, str) and re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
                            item["cve"] = cve
                        auditoria.append(item)
                novas.append(r)
            v["refs"] = novas
        out.append(v)
    return out


def _rem_para_varredura(rem):
    """política pública: no campo `rem`, só os campos ESTRUTURADOS de versão ficam fora da varredura de IPv4 (itens[].v/i,
    acao.versoes[].versao, rejeitadas[].versao, conflitos[].cna/adp). Os campos de TEXTO (textos[].texto,
    acao.mitigacoes[].texto, acao.versoes[].detalhe, itens[].d) NÃO são removidos: cada um é varrido pela regra
    única public_policy.ipv4_nao_versao (exceções de versão documentadas; ambíguo = endereço) e o que sobrar entra
    na varredura normal. URLs (acao.patch/boletim) seguem a normalização das `refs`. Produto, fabricante, família,
    origem e motivos continuam varridos integralmente."""
    if not isinstance(rem, dict):
        return rem
    r = json.loads(json.dumps(rem))
    sobra = lambda t: " ".join(pp.ipv4_nao_versao(t)) if isinstance(t, str) else t
    a = r.get("acao") or {}
    for x in a.get("versoes") or []:
        if isinstance(x, dict):
            x.pop("versao", None)
            x["detalhe"] = sobra(x.get("detalhe"))
    for x in a.get("mitigacoes") or []:
        if isinstance(x, dict):
            x["texto"] = sobra(x.get("texto"))
    for k in ("patch", "boletim"):
        a[k] = [_ref_para_varredura(u) if isinstance(u, str) else u for u in a.get(k) or []]
    for p in r.get("produtos") or []:
        for f in (p or {}).get("familias") or []:
            for i in (f or {}).get("itens") or []:
                if isinstance(i, dict):
                    i.pop("v", None); i.pop("i", None)      # versão e início da faixa: campos estruturados
                    i["d"] = sobra(i.get("d"))
    for c in r.get("conflitos") or []:
        if isinstance(c, dict):
            c.pop("cna", None); c.pop("adp", None)
    for t in r.get("textos") or []:
        if isinstance(t, dict):
            t["texto"] = sobra(t.get("texto"))
    for x in r.get("rejeitadas") or []:
        if isinstance(x, dict):
            x.pop("versao", None)
    return r


def real_ipv4s(text):
    out = []
    for m in IPV4.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue  # ex.: números de versão com octeto > 255
        if not any(ip in n for n in DOC_NETS):
            out.append(str(ip))
    return out


def check_data(d, cfg, markers):
    problems = []
    if d.get("schema_version") != pp.SCHEMA_VERSION:
        problems.append(f"schema_version={d.get('schema_version')} (esperado {pp.SCHEMA_VERSION})")
    if "ransomware" in d:
        problems.append("chave 'ransomware' (listagem) presente")
    try:
        pp.assert_public_safe(d, extra_markers=markers)
    except ValueError as e:
        problems.append(str(e))
    for kind in ("vulns", "iocs", "news"):
        for it in d.get(kind) or []:
            if pp.source_mode(cfg, it.get("_src", "")) == "suspended":
                problems.append(f"{kind}: item de fonte suspensa ({it.get('_src')})")
                break
    for src, fields in pp.ENRICHMENT_FIELDS.items():
        if pp.source_mode(cfg, src) != "full":
            for v in d.get("vulns") or []:
                if v.get("_src") != src and any(f in v for f in fields):
                    problems.append(f"vulns: campo de {src} retido presente ({v.get('cve')})")
                    break
    for n in d.get("news") or []:
        if pp.source_mode(cfg, n.get("_src", "")) == "links_only":
            extra = set(n) - set(pp.NEWS_FIELDS_LINKS)
            if extra:
                problems.append(f"news links_only com campos extras {sorted(extra)}")
                break
    agg = d.get("ransomware_agg")
    if agg:
        k = int(cfg.get("publication", {}).get("k_min", 3))
        for dim, blocks in (agg.get("views") or {}).items():
            for b in blocks:
                if any(r.get("n", 0) < k for r in b.get("rows", [])):
                    problems.append(f"agregado {dim} {b.get('week')} com célula < k")
    # IPs só podem existir em iocs[].v. Nome e descrição de CVE (texto do KEV/NVD) ficam fora da
    # varredura porque trazem números de versão no formato a.b.c.d (ex.: "8.6.1.0 through 8.6.2.2").
    scan = {k: v for k, v in d.items() if k not in ("iocs", "vulns")}
    # E3B: versões afetadas e CPE também trazem números no formato a.b.c.d.
    scan["vulns"] = [{k: v for k, v in x.items() if k not in ("name", "desc", "affected", "cpe")}
                     for x in d.get("vulns") or []]
    auditoria = []
    scan["vulns"] = _refs_para_varredura(scan["vulns"], d.get("vulns") or [], auditoria)
    if auditoria:
        _emitir_auditoria_excecao(auditoria, d)
    for x in scan["vulns"]:
        if "rem" in x:
            x["rem"] = _rem_para_varredura(x["rem"])
    ips = real_ipv4s(json.dumps(scan, ensure_ascii=False))
    if ips:
        problems.append(f"data.json: IPv4 real fora de iocs[]: {len(set(ips))} endereço(s)")
        _emitir_diagnostico_ipv4(scan, d)
    return problems


# Diagnóstico da barreira de IPv4 (instrumentação; NÃO participa da decisão).
# Percorre exatamente o mesmo objeto varrido acima e informa ONDE houve ocorrência: caminho do campo, índice do
# registro, CVE e fonte (_src/src) quando existirem. Nunca informa o valor encontrado, o endereço, o texto do campo
# nem o registro. Saída em stderr, uma linha JSON, limitada a DIAG_MAX localizações (com o total).
DIAG_MAX = 20


def _localizar_ipv4(obj, caminho=""):
    """[(caminho, quantidade)] de cada string (valor ou chave) com IPv4 real fora dos blocos de documentação."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            n = len(real_ipv4s(str(k)))
            nome = "<chave-com-ocorrencia>" if n else (str(k) if len(str(k)) <= 60 else "<chave-longa>")   # nunca reproduz a chave
            ck = f"{caminho}.{nome}" if caminho else nome
            if n:
                out.append((f"{ck} (nome do campo)", n))
            out += _localizar_ipv4(v, ck)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _localizar_ipv4(v, f"{caminho}[{i}]")
    elif isinstance(obj, str):
        n = len(real_ipv4s(obj))
        if n:
            out.append((caminho, n))
    return out


def _contexto_registro(d, caminho):
    """Índice, CVE e fonte do registro de nível superior indicado pelo caminho (ex.: vulns[17].product)."""
    m = re.match(r"^([A-Za-z_]+)\[(\d+)\]", caminho)
    if not m:
        return {"secao": caminho.split(".")[0].split("[")[0]}
    secao, i = m.group(1), int(m.group(2))
    ctx = {"secao": secao, "indice": i}
    lista = d.get(secao)
    reg = lista[i] if isinstance(lista, list) and i < len(lista) and isinstance(lista[i], dict) else {}
    cve = reg.get("cve")
    if isinstance(cve, str) and re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        ctx["cve"] = cve
    for chave in ("_src", "src"):
        f = reg.get(chave)
        if isinstance(f, str) and len(f) <= 80 and not real_ipv4s(f):
            ctx["fonte" if chave == "_src" else "fonte_campo"] = f
    return ctx


def diagnostico_ipv4(scan, d):
    locs = _localizar_ipv4(scan)
    itens = []
    for caminho, n in locs[:DIAG_MAX]:
        item = {"campo": caminho, "ocorrencias": n}
        item.update(_contexto_registro(d, caminho))
        itens.append(item)
    gen = ((d.get("run") or {}).get("generation_id") if isinstance(d.get("run"), dict) else None) or ""
    out = {"regra": "data.json/ipv4-fora-de-iocs", "localizacoes_total": len(locs), "ocorrencias_total": sum(n for _, n in locs),
           "localizacoes": itens, "omitidas": max(0, len(locs) - DIAG_MAX)}
    if re.fullmatch(r"\d{8}T\d{6}Z(?:-\d{1,12}-\d{1,3})?", str(gen)):
        out["geracao"] = gen
    return out


def _emitir_auditoria_excecao(auditoria, d):
    """Todo uso da exceção de versão é contabilizado em stderr: regra, CVE, campo e quantidade (sem valor/URL/hash)."""
    try:
        gen = ((d.get("run") or {}).get("generation_id") if isinstance(d.get("run"), dict) else None) or ""
        out = {"regra": "refs/versao-do-registro", "urls": len(auditoria), "usos": sum(x["usos"] for x in auditoria),
               "itens": auditoria[:DIAG_MAX], "omitidos": max(0, len(auditoria) - DIAG_MAX)}
        if re.fullmatch(r"\d{8}T\d{6}Z(?:-\d{1,12}-\d{1,3})?", str(gen)):
            out["geracao"] = gen
        sys.stderr.write("excecao_versao_referencia: " + json.dumps(out, ensure_ascii=False, sort_keys=True) + "\n")
    except Exception as e:
        sys.stderr.write(f"excecao_versao_referencia: indisponivel ({e.__class__.__name__})\n")


def _emitir_diagnostico_ipv4(scan, d):
    try:
        diag = diagnostico_ipv4(scan, d)
        sys.stderr.write("diagnostico_ipv4: " + json.dumps(diag, ensure_ascii=False, sort_keys=True) + "\n")
    except Exception as e:   # o diagnóstico nunca altera nem interrompe a verificação
        sys.stderr.write(f"diagnostico_ipv4: indisponivel ({e.__class__.__name__})\n")


HQ_STATES = {"experimental", "em_revisao", "validada_laboratorio", "validada_ambiente_autorizado",
             "revisao_pendente", "descontinuada"}
HQ_ENVS = {None, "laboratorio", "ambiente_autorizado"}
HQ_EVIDENCE = re.compile(r"^EV-[A-Z0-9-]{1,40}$")
HQ_ID = re.compile(r"^HS-\d{3}-Q\d{2}$")


def check_curated(d):
    """curadoria de hunting publicada só no formato por consulta, sem dados internos."""
    problems = []
    hunts = d.get("hunting") or []
    if hunts and d.get("hunting_schema") != 2:
        return ["hunting no formato legado (h.q/h.tested); migre com ops/migrate_hunting.py"]
    ids = set()
    for h in hunts:
        sid = h.get("id", "")
        if not re.fullmatch(r"HS-\d{3}", sid) or "q" in h or "tested" in h:
            problems.append(f"hunting {sid or '?'}: cenário fora do formato por consulta")
        for q in h.get("queries") or []:
            qid = q.get("id", "")
            if not HQ_ID.fullmatch(qid) or q.get("scenario_id") != sid or qid in ids:
                problems.append(f"hunting {qid or '?'}: ID ausente, repetido ou de outro cenário")
            ids.add(qid)
            if q.get("state") not in HQ_STATES:
                problems.append(f"hunting {qid}: estado desconhecido")
            if q.get("owner") is not None:
                problems.append(f"hunting {qid}: responsável nominal não pode ser publicado")
            ev = q.get("evidence_ref")
            if ev is not None and not HQ_EVIDENCE.fullmatch(str(ev)):
                problems.append(f"hunting {qid}: referência de evidência fora do formato opaco EV-…")
            if q.get("environment") not in HQ_ENVS:
                problems.append(f"hunting {qid}: ambiente com detalhe não publicável")
            pv = q.get("platform_version")
            if pv is not None and (len(str(pv)) > 40 or re.search(r"[@\\]|https?:|\.(local|intra|corp|lan)\b|\d+\.\d+\.\d+\.\d+", str(pv))):
                problems.append(f"hunting {qid}: versão da plataforma com detalhe não publicável")
            if not isinstance(q.get("code"), str) or not q.get("code"):
                problems.append(f"hunting {qid}: consulta sem texto")
    return problems


STATIC_REQUIRED = ["index.html", "app.js", "app.css", "curated.json"]
GENERATED_REQUIRED = ["data.json", "status.json"]


def check_package(dirpath, cfg, markers, manifest=None, require=()):
    """`require`: arquivos que precisam existir. Pacote final (publicação): estáticos + gerados.
    Modelo do site (`docs/` numa distribuição limpa, antes da 1ª coleta): só os estáticos."""
    problems, files = [], []
    for req in require:
        if not os.path.isfile(os.path.join(dirpath, req)):
            problems.append(f"{req}: arquivo obrigatório ausente do pacote")
    try:
        manifest = load_brand_manifest() if manifest is None else manifest
    except (OSError, ValueError, KeyError) as e:
        # sem manifesto válido nenhuma imagem pode ser aprovada
        problems.append(f"manifesto de ativos indisponível ou inválido: {e.__class__.__name__}")
        manifest = {}
    root_real = os.path.realpath(dirpath)
    if os.path.islink(dirpath):
        problems.append("diretório publicado é um link simbólico")
    seen_png = set()
    for base, dirs, names in os.walk(dirpath, followlinks=False):
        for dname in list(dirs):
            if os.path.islink(os.path.join(base, dname)):
                problems.append(f"{os.path.relpath(os.path.join(base, dname), dirpath)}: link simbólico não permitido")
                dirs.remove(dname)
        for name in names:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, dirpath)
            files.append(rel)
            if os.path.islink(path):
                problems.append(f"{rel}: link simbólico não permitido")
                continue
            real = os.path.realpath(path)
            if os.path.commonpath([real, root_real]) != root_real:
                problems.append(f"{rel}: caminho resolvido fora do diretório publicado")
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in ALLOWED_EXT:
                problems.append(f"{rel}: extensão não esperada no pacote público")
                continue
            if ext == ".png":
                relp = rel.replace(os.sep, "/")
                seen_png.add(relp)
                problems += [f"{rel}: {p}" for p in check_png(path, relp, manifest)]
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            for m in markers:
                if m and m in text:
                    problems.append(f"{rel}: marcador encontrado")
            if ext == ".html" and EXTERNAL_LOAD.search(text):
                problems.append(f"{rel}: carrega recurso externo")
            if re.search(r"\bhref\s*=\s*[\"']?\s*javascript:", text, re.I):
                problems.append(f"{rel}: href javascript:")
            if name == "data.json":
                problems += [f"{rel}: {p}" for p in check_data(json.loads(text), cfg, markers)]
                continue
            if ext == ".json":
                try:
                    pp.assert_public_safe(json.loads(text), extra_markers=markers)
                except ValueError as e:
                    problems.append(f"{rel}: {e}")
                if name == "curated.json":
                    problems += [f"{rel}: {p}" for p in check_curated(json.loads(text))]
            ips = real_ipv4s(text)
            if ips:
                problems.append(f"{rel}: IPv4 real em texto publicado: {len(set(ips))} endereço(s)")
    for missing in sorted(set(manifest) - seen_png):
        problems.append(f"{missing}: ativo aprovado ausente do pacote")
    return sorted(files), problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data", nargs="?")
    ap.add_argument("--package")
    ap.add_argument("--config", default=os.path.join(ROOT, "collector", "config.json"))
    ap.add_argument("--marker", action="append", default=[])
    ap.add_argument("--template", action="store_true",
                    help="modelo do site (sem dados gerados): exige só os arquivos estáticos")
    a = ap.parse_args()
    cfg = json.load(open(a.config, encoding="utf-8"))
    if a.package:
        req = STATIC_REQUIRED + ([] if a.template else GENERATED_REQUIRED)
        files, problems = check_package(a.package, cfg, a.marker, require=req)
        report = {"pacote": a.package, "arquivos": files, "problemas": problems}
    else:
        d = json.load(open(a.data, encoding="utf-8"))
        problems = check_data(d, cfg, a.marker)
        susp = [n for n, s in (d.get("sources") or {}).items() if s.get("status") == "SUSPENDED"]
        report = {"arquivo": a.data, "generated_at": d.get("generated_at"),
                  "politica": (d.get("public_policy") or {}).get("version"),
                  "vulns": len(d.get("vulns") or []), "iocs": len(d.get("iocs") or []),
                  "news": len(d.get("news") or []), "ransomware_agg": bool(d.get("ransomware_agg")),
                  "fontes_suspensas": len(susp), "problemas": problems}
    report["resultado"] = "APROVADO" if not problems else "REPROVADO"
    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
