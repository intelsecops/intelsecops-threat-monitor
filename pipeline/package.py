"""Construção e verificação do pacote publicável.

O pacote contém só: os arquivos estáticos aprovados de docs/ (lista fechada), o data.json gerado
pela política, o status.json leve e o manifest.json com SHA-256 de cada arquivo e o identificador
da geração. A verificação roda ops/verify_public.py no pacote inteiro e confere o manifesto.
Qualquer falha impede a publicação.
"""
from . import coverage
import hashlib
import json
import re
import os
import shutil
import sys

from . import PIPELINE_VERSION, STATUS_SCHEMA

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = ["index.html", "app.js", "app.css", "curated.json"]
GENERATED = ["data.json", "status.json"]


def _ts(v):
    from datetime import datetime, timezone
    try:
        return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def static_files(docs):
    brand = json.load(open(os.path.join(ROOT, "ops", "brand_assets.json"), encoding="utf-8"))
    return STATIC + [a["path"] for a in brand["assets"]]


VULN_SOURCES = ("CISA KEV", "NIST NVD")


def parse_ts(v):
    from datetime import datetime
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def _limite_critico(nome):
    """Limite crítico de indisponibilidade da fonte essencial = max_age do contrato (KEV 90 min = 3 intervalos de 30;
    NVD 180 min = 3 intervalos de 60). Compatível com a periodicidade individual; nunca um limite agregado único."""
    try:
        from pipeline.contracts import contract
        c = contract(nome)
        return c.interval_min, c.max_age_min
    except Exception:  # noqa: BLE001
        return None, None


def avaliar_essenciais(vf, now):
    """[{fonte, motivo, idade_min, limite_min, falhas}] das fontes essenciais fora do limite em `now`.
    Estados: atualizada → ok; sem sucesso registrado → crítico; AUSENTE da estrutura de fontes → crítico;
    suspensão autorizada pela configuração (SUSPENDED) → não avaliada (não é falha). Geração antiga sem `essential` → [] (compatível
    com recuperação/rollback; o watchdog sinaliza o formato antigo à parte)."""
    out = []
    ess = (vf or {}).get("essential")
    if not isinstance(ess, dict):
        return out
    for nome in VULN_SOURCES:
        e = ess.get(nome)
        if e is None or e.get("missing"):
            out.append({"fonte": nome, "motivo": "fonte essencial ausente da estrutura de fontes", "idade_min": None,
                        "limite_min": (e or {}).get("limit_min"), "falhas": None})
            continue
        if e.get("suspended"):
            continue
        lim = e.get("limit_min")
        ok = parse_ts(e.get("last_success")) if e.get("last_success") else None
        if not ok:
            out.append({"fonte": nome, "motivo": "sem sucesso registrado", "idade_min": None, "limite_min": lim,
                        "falhas": e.get("fails")})
            continue
        idade = (now - ok).total_seconds() / 60
        if lim and idade > lim:
            out.append({"fonte": nome, "motivo": "último sucesso além do limite", "idade_min": round(idade),
                        "limite_min": lim, "falhas": e.get("fails")})
    return out


def vuln_freshness(sources):
    """Frescor dos DADOS DE VULNERABILIDADE, independente de republicações.
    `generated_at` muda a cada geração (inclusive republicação sem consulta nova) e `last_valid_collection` é a última
    consulta bem-sucedida de QUALQUER fonte. Estes campos só mudam quando KEV/NVD foram efetivamente consultados.
    `essential`: estado INDIVIDUAL de cada fonte essencial: a coleta nova de uma não mascara a
    indisponibilidade da outra."""
    ls = {n: (sources.get(n) or {}).get("last_success") for n in VULN_SOURCES
          if (sources.get(n) or {}).get("status") != "SUSPENDED" and n in sources}
    vals = [v for v in ls.values() if v]
    ess = {}
    for n in VULN_SOURCES:
        s = sources.get(n)
        iv, lim = _limite_critico(n)
        if not s:          # essencial esperada e ausente — explícito, nunca omitido
            ess[n] = {"missing": True, "status": "AUSENTE", "last_success": None, "last_attempt": None,
                      "interval_min": iv, "limit_min": lim, "fails": None, "reused": None}
            continue
        if s.get("status") == "SUSPENDED":     # suspensão autorizada pela configuração: registrada, não avaliada
            ess[n] = {"suspended": True, "status": "SUSPENDED", "interval_min": iv, "limit_min": lim}
            continue
        ess[n] = {"last_success": s.get("last_success"), "last_attempt": s.get("last_attempt"),
                  "interval_min": s.get("interval_min") or iv, "limit_min": lim, "fails": int(s.get("fails") or 0),
                  "status": s.get("status"), "reused": s.get("kind") != "ok"}
    return {"last_new_collection": max(vals) if vals else None,
            "oldest_source_success": min(vals) if len(vals) == len(ls) and vals else None,
            "sources": ls, "essential": ess}


def build_status(public, sources, generation_id, run, published, data_sha256):
    # E4 (correção obrigatória 8.1): com a apresentação pública que oculta suspensas, o status.json usa
    # EXATAMENTE as fontes que o data.json publica — mesma lista, mesmas contagens. O estado interno (auditoria)
    # continua com todas; nada de motivos ou pendências administrativas sai no pacote público.
    hidden = bool((public.get("presentation") or {}).get("suspended_hidden"))
    if hidden:
        sources = {n: s for n, s in sources.items() if n in (public.get("sources") or {})}
    act = {n: s for n, s in sources.items() if s.get("status") != "SUSPENDED"}
    counts = {}
    for s in sources.values():
        counts[s.get("status")] = counts.get(s.get("status"), 0) + 1
    ok = [n for n, s in act.items() if s.get("status") in ("LIVE", "EMPTY")]
    attempts = [s.get("last_attempt") for s in act.values() if s.get("last_attempt")]
    successes = [s.get("last_success") for s in act.values() if s.get("last_success")]
    suspended = len(sources) - len(act)
    # semântica única em pipeline/coverage.py (igual à interface); suspensas nunca rebaixam a saúde operacional
    cs = coverage.summarize(sources, _ts(public.get("generated_at")))
    cov = cs["state"]
    abr = "completa" if not suspended else "limitada"
    return {
        "status_schema": STATUS_SCHEMA,
        "pipeline_version": PIPELINE_VERSION,
        "generation_id": generation_id,
        "data_schema": public.get("schema_version"),
        "policy_version": (public.get("public_policy") or {}).get("version"),
        "generated_at": public.get("generated_at"),
        "run": run,
        "last_attempt": max(attempts) if attempts else None,
        "last_valid_collection": max(successes) if successes else None,   # qualquer fonte (diagnóstico)
        "vuln_freshness": vuln_freshness(sources),                          # frescor real: só KEV/NVD
        # SEMÂNTICA: a última publicação JÁ VERIFICADA no momento em que ESTE pacote foi construído.
        # O pacote é montado antes do próprio deploy e da própria verificação; por isso, numa execução
        # bem-sucedida, aqui aparece a geração ANTERIOR. Não indica falha nem recuperação.
        "last_verified_publication": published,
        "counts_by_state": counts,
        "coverage": {"schema": coverage.SCHEMA, "state": cov, "code": cs["code"],
                     "enabled": len(act), "valid_now": len(ok), "suspended": suspended,
                     "operational": {"state": cov, "code": cs["code"], "in_date": cs["in_date"], "enabled": cs["enabled"],
                                     "counts": cs["counts"]},
                     "scope": ({"state": "fontes ativas", "enabled": len(act)} if hidden else
                               {"state": abr, "enabled": len(act), "registered": len(sources), "suspended": suspended}),
                     "note": (f"Cobertura operacional {cov}: {cs['in_date']} de {cs['enabled']} fontes habilitadas em dia"
                              + ("." if hidden else f"; abrangência: {len(act)} de {len(sources)} fontes habilitadas"
                                 + (f" ({suspended} fora de operação)" if suspended else "") + "."))},
        "sources": {n: {k: s.get(k) for k in ("status", "auth", "last_attempt", "last_success", "fails",
                                                "next_due", "kind")} for n, s in sources.items()},
        "integrity": {"data_sha256": data_sha256, "manifest": "manifest.json"},
        **({"presentation": public["presentation"]} if public.get("presentation") else {}),
        **({"data_origin": public["data_origin"]} if public.get("data_origin") else {}),
    }


def build(docs, out, public, status_builder, extra_files=None):
    """Monta o pacote em `out` (apagado e recriado). Devolve o manifesto."""
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    for rel in static_files(docs):
        src = os.path.join(docs, rel)
        if os.path.islink(src) or not os.path.isfile(src):
            raise ValueError(f"arquivo estático ausente ou inválido: {rel}")
        dst = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
    data_text = json.dumps(public, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(out, "data.json"), "w", encoding="utf-8") as fh:
        fh.write(data_text)
    data_sha = hashlib.sha256(data_text.encode()).hexdigest()
    # E4: catálogos auxiliares (ex.: attack.json) entram no MESMO pacote, manifesto e verificação
    for rel, obj in sorted((extra_files or {}).items()):
        if not re.fullmatch(r"[a-z0-9_-]+\.json", rel):
            raise ValueError(f"nome de catálogo inválido: {rel}")
        with open(os.path.join(out, rel), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    status = status_builder(data_sha)
    with open(os.path.join(out, "status.json"), "w", encoding="utf-8") as fh:
        json.dump(status, fh, ensure_ascii=False, separators=(",", ":"))
    files = {}
    for base, _, names in os.walk(out):
        for n in names:
            p = os.path.join(base, n)
            rel = os.path.relpath(p, out).replace(os.sep, "/")
            files[rel] = {"sha256": _sha(p), "bytes": os.path.getsize(p)}
    manifest = {"generation_id": status["generation_id"], "generated_at": public.get("generated_at"),
                "pipeline_version": PIPELINE_VERSION, "files": dict(sorted(files.items()))}
    with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=1)
    return manifest


def verify_manifest(pkg):
    """Confere que todo arquivo do pacote está no manifesto com o SHA-256 certo e vice-versa."""
    probs = []
    try:
        m = json.load(open(os.path.join(pkg, "manifest.json"), encoding="utf-8"))
        st = json.load(open(os.path.join(pkg, "status.json"), encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"manifesto ou status ilegível: {type(e).__name__}"]
    present = set()
    for base, _, names in os.walk(pkg):
        for n in names:
            rel = os.path.relpath(os.path.join(base, n), pkg).replace(os.sep, "/")
            if rel != "manifest.json":
                present.add(rel)
    listed = set(m.get("files") or {})
    for rel in sorted(present - listed):
        probs.append(f"{rel}: fora do manifesto")
    for rel in sorted(listed - present):
        probs.append(f"{rel}: listado no manifesto e ausente")
    for rel in sorted(listed & present):
        if _sha(os.path.join(pkg, rel)) != m["files"][rel]["sha256"]:
            probs.append(f"{rel}: SHA-256 diverge do manifesto")
    if st.get("generation_id") != m.get("generation_id"):
        probs.append("divergência de geração entre status.json e manifest.json")
    if os.path.exists(os.path.join(pkg, "data.json")) and \
            _sha(os.path.join(pkg, "data.json")) != (st.get("integrity") or {}).get("data_sha256"):
        probs.append("SHA-256 do data.json diverge do status.json")
    for g in GENERATED:
        if g not in present:
            probs.append(f"{g}: ausente (publicação incompleta)")
    return probs


def verify_package(pkg, cfg, markers=()):
    sys.path.insert(0, os.path.join(ROOT, "ops"))
    import verify_public as vp  # noqa: E402
    _, probs = vp.check_package(pkg, cfg, list(markers),
                                require=vp.STATIC_REQUIRED + vp.GENERATED_REQUIRED + ["manifest.json"])
    return probs + verify_manifest(pkg)
