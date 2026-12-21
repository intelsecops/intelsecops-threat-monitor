"""Recuperação sem depender do cache (revisão da E2: o actions/cache não é armazenamento durável
nem fronteira de confidencialidade).

- `bootstrap_from_site`: com o estado vazio (cache perdido), reconstrói o estado operacional a partir do
  ÚLTIMO PACOTE PUBLICADO E VERIFICÁVEL no próprio site (somente leitura): status.json + manifest.json +
  data.json, com conferência de SHA-256 (manifesto e status), geração, política vigente e barreira final.
  O resultado entra como estado anterior e como última publicação conhecida ("recuperada do site").
- `published_target`: geração da última publicação verificada que ainda tem snapshot válido — alvo
  padrão de rollback depois de falha de deploy ou de verificação.
"""
import hashlib
import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "collector"))
import public_policy as pp  # noqa: E402

from .state import GEN_RE  # noqa: E402

MAX_BYTES = 8 * 1024 * 1024


class RecoveryError(Exception):
    pass


def _fetch(url, opener):
    op = opener or (lambda req, t: urllib.request.urlopen(req, timeout=t))  # noqa: S310
    req = urllib.request.Request(url, headers={"User-Agent": "INTELSECOPS-Recover/1.0", "Cache-Control": "no-cache"})
    with op(req, 30) as r:
        body = r.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise RecoveryError(f"{url}: resposta acima do limite")
    return body


def fetch_published(base_url, opener=None, audit=None):
    """Lê e VERIFICA o pacote publicado (status + manifesto + data.json): formato da geração, gerações
    coincidentes, SHA-256 (manifesto e status), versão da política e barreira final. Devolve (geração,
    público, base). Usado pela recuperação após perda do cache e pelo histórico privado diário (E3C)."""
    audit = audit or (lambda *a, **k: None)
    base = base_url if base_url.endswith("/") else base_url + "/"
    try:
        st = json.loads(_fetch(base + "status.json", opener))
        man = json.loads(_fetch(base + "manifest.json", opener))
        raw = _fetch(base + "data.json?g=" + str(st.get("generation_id")), opener)
    except (OSError, ValueError) as e:
        audit("bootstrap_failed", reason=f"leitura do site: {type(e).__name__}")
        raise RecoveryError(f"site indisponível para recuperação: {type(e).__name__}") from None
    gen = st.get("generation_id")
    probs = []
    if not isinstance(gen, str) or not GEN_RE.fullmatch(gen):
        probs.append("geração publicada fora do formato")
    if man.get("generation_id") != gen:
        probs.append("manifesto e status de gerações diferentes")
    sha = hashlib.sha256(raw).hexdigest()
    if sha != ((man.get("files") or {}).get("data.json") or {}).get("sha256") or sha != (st.get("integrity") or {}).get("data_sha256"):
        probs.append("SHA-256 do data.json publicado não confere")
    try:
        public = json.loads(raw)
        if (public.get("public_policy") or {}).get("version") != pp.POLICY_VERSION:
            probs.append("pacote publicado de outra versão da política")
        pp.assert_public_safe(public)
    except ValueError as e:
        probs.append(f"pacote publicado reprovado: {str(e)[:100]}")
        public = None
    if probs:
        audit("bootstrap_refused", generation_id=str(gen)[:80], reasons=probs)
        raise RecoveryError("recuperação recusada: " + "; ".join(probs))
    return gen, public, base, st


def bootstrap_from_site(store, base_url, opener=None):
    cur, _ = store.load_current()
    if cur is not None:
        return None                                   # já existe estado válido: nada a recuperar
    gen, public, base, st = fetch_published(base_url, opener, audit=store.audit)
    sources = {}
    for n, s in (public.get("sources") or {}).items():
        sources[n] = {k: s.get(k) for k in ("status", "auth", "last_attempt", "last_success", "fails", "next_due",
                                            "received", "valid", "newest", "oldest", "coverage", "count", "kind")}
        sources[n]["last_success"] = sources[n].get("last_success") or s.get("fetched_at")
    state = store.save({"generation_id": gen, "generated_at": public.get("generated_at"), "sources": sources,
                        "fetch_cache": {}, "public": public, "recovered_from": base})
    pub = st.get("last_verified_publication") or {}
    store.mark_published(gen, base, verified_at=pub.get("verified_at") if pub.get("generation_id") == gen else None)
    store.audit("state_bootstrapped_from_site", generation_id=gen, url=base)
    return state


def published_target(store):
    pub = store.published()
    gen = (pub or {}).get("generation_id")
    if not gen:
        return None
    try:
        store.load_snapshot(gen)
    except (OSError, ValueError):
        return None
    return gen


def published_freshness(store):
    """Idade da ÚLTIMA PUBLICAÇÃO VERIFICADA (não da última geração construída).

    Retorna (geração, idade em minutos dos dados publicados) ou (None, motivo). Os dados são datados pelo
    generated_at do snapshot da geração publicada, validado. Sem publicação verificada, com snapshot
    ausente, inválido ou adulterado, ou sem data, não há frescor a considerar: o disparo redundante gera.
    """
    pub = store.published()
    gen = (pub or {}).get("generation_id")
    if not gen or not (pub or {}).get("verified_at"):
        return None, "sem publicação verificada"
    try:
        snap = store.load_snapshot(gen)
    except (OSError, ValueError):
        return None, "publicação verificada sem snapshot válido"
    from . import quality as q
    ts = q.parse_ts(snap.get("generated_at"))
    if not ts:
        return None, "publicação verificada sem data de geração"
    return gen, (store.now - ts).total_seconds() / 60


MAX_RECOVERIES = 2          # republicações automáticas permitidas na janela abaixo
RECOVERY_WINDOW_H = 6


def recent_recoveries(store, hours=RECOVERY_WINDOW_H):
    """Quantas recuperações automáticas começaram na janela (auditoria). Evita ciclos de recuperação."""
    p = os.path.join(store.root, "audit.jsonl")
    n = 0
    try:
        lines = open(p, encoding="utf-8").read().splitlines()
    except OSError:
        return 0
    from . import quality as q
    for ln in lines:
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if ev.get("event") == "recovery_started":
            at = q.parse_ts(ev.get("at"))
            if at and (store.now - at).total_seconds() <= hours * 3600:
                n += 1
    return n
