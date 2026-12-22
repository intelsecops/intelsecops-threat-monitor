"""Construção e verificação do pacote publicável (OPS-002 / OPS-003).

O pacote contém só: os arquivos estáticos aprovados de docs/ (lista fechada), o data.json gerado
pela política, o status.json leve e o manifest.json com SHA-256 de cada arquivo e o identificador
da geração. A verificação roda ops/verify_public.py no pacote inteiro e confere o manifesto.
Qualquer falha impede a publicação.
"""
import hashlib
import json
import os
import shutil
import sys

from . import PIPELINE_VERSION, STATUS_SCHEMA

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = ["index.html", "app.js", "app.css", "curated.json"]
GENERATED = ["data.json", "status.json"]


def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def static_files(docs):
    brand = json.load(open(os.path.join(ROOT, "ops", "brand_assets.json"), encoding="utf-8"))
    return STATIC + [a["path"] for a in brand["assets"]]


def build_status(public, sources, generation_id, run, published, data_sha256):
    act = {n: s for n, s in sources.items() if s.get("status") != "SUSPENDED"}
    counts = {}
    for s in sources.values():
        counts[s.get("status")] = counts.get(s.get("status"), 0) + 1
    ok = [n for n, s in act.items() if s.get("status") in ("LIVE", "EMPTY")]
    attempts = [s.get("last_attempt") for s in act.values() if s.get("last_attempt")]
    successes = [s.get("last_success") for s in act.values() if s.get("last_success")]
    suspended = len(sources) - len(act)
    cov = "indisponível" if not ok else "completa" if len(ok) == len(act) and not suspended else "parcial"
    return {
        "status_schema": STATUS_SCHEMA,
        "pipeline_version": PIPELINE_VERSION,
        "generation_id": generation_id,
        "data_schema": public.get("schema_version"),
        "policy_version": (public.get("public_policy") or {}).get("version"),
        "generated_at": public.get("generated_at"),
        "run": run,
        "last_attempt": max(attempts) if attempts else None,
        "last_valid_collection": max(successes) if successes else None,
        # SEMÂNTICA: a última publicação JÁ VERIFICADA no momento em que ESTE pacote foi construído.
        # O pacote é montado antes do próprio deploy e da própria verificação; por isso, numa execução
        # bem-sucedida, aqui aparece a geração ANTERIOR. Não indica falha nem recuperação.
        "last_verified_publication": published,
        "counts_by_state": counts,
        "coverage": {"state": cov, "enabled": len(act), "valid_now": len(ok), "suspended": suspended,
                     "note": None if cov == "completa" else
                     "Cobertura parcial: há fonte habilitada sem coleta válida e/ou fontes suspensas por política."},
        "sources": {n: {k: s.get(k) for k in ("status", "auth", "last_attempt", "last_success", "fails",
                                                "next_due", "kind")} for n, s in sources.items()},
        "integrity": {"data_sha256": data_sha256, "manifest": "manifest.json"},
    }


def build(docs, out, public, status_builder):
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
