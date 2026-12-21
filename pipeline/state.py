"""DATA-001 — persistência operacional.

Diretório de estado (no Actions: restaurado por actions/cache, que não é baixável publicamente):

  current.json        estado atual: fontes, cache condicional, dado PÚBLICO sanitizado + SHA-256
  snapshots/<gen>.json estados anteriores recuperáveis (anel de MAX_SNAPSHOTS, retenção RETENTION_DAYS)
  runs.jsonl          registro de execuções (rotação em MAX_LOG_LINES)
  audit.jsonl         auditoria: estado rejeitado, trava assumida, publicação verificada, rollback
  published.json      última publicação VERIFICADA (gravada só pela verificação pós-deploy)
  lock                trava de concorrência (O_EXCL); trava mais velha que LOCK_STALE_MIN é assumida

Só se grava o pacote público já sanitizado (nada de dado bruto restrito). Toda escrita é atômica
(arquivo temporário + fsync + rename): uma execução interrompida deixa o estado anterior intacto.
"""
import hashlib
import json
import os
import re
import stat
import time
from datetime import datetime, timedelta, timezone

from . import STATE_SCHEMA

MAX_SNAPSHOTS = 48
RETENTION_DAYS = 7
MAX_LOG_LINES = 2000
LOCK_STALE_MIN = 45


# Identificador de geração: AAAAMMDDTHHMMSSZ-<run_id>[-<tentativa>] ou -<pid>-<sufixo> (execução local).
GEN_RE = re.compile(r"^\d{8}T\d{6}Z-[A-Za-z0-9]{1,20}(?:-[A-Za-z0-9]{1,20}){0,2}$")


class LockBusy(Exception):
    pass


class SnapshotRefused(ValueError):
    pass


def sha256_json(obj):
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def atomic_write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class StateStore:
    def __init__(self, root, now=None, public_check=None):
        self.root = root
        self.now = now or datetime.now(timezone.utc)
        self.public_check = public_check    # função que levanta ValueError se o dado público vazar
        os.makedirs(os.path.join(root, "snapshots"), exist_ok=True)
        self._locked = False

    # ---------- concorrência
    def acquire(self, owner):
        path = os.path.join(self.root, "lock")
        for _ in range(2):
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                with os.fdopen(fd, "w") as fh:
                    json.dump({"owner": owner, "since": self.now.isoformat()}, fh)
                self._locked = True
                return
            except FileExistsError:
                info = None
                try:
                    with open(path, encoding="utf-8") as fh:
                        info = json.load(fh)
                    since = datetime.fromisoformat(info["since"])
                except (OSError, ValueError, KeyError, TypeError):
                    since = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc)
                if self.now - since > timedelta(minutes=LOCK_STALE_MIN):
                    self.audit("lock_takeover", previous=info)
                    os.remove(path)
                    continue
                raise LockBusy(f"outra execução detém a trava desde {since.isoformat()}")
        raise LockBusy("não foi possível obter a trava")

    def release(self):
        if self._locked:
            try:
                os.remove(os.path.join(self.root, "lock"))
            except FileNotFoundError:
                pass
            self._locked = False

    # ---------- leitura com validação
    def load_current(self):
        """Devolve (estado, motivo_de_rejeição). Estado inválido nunca é usado."""
        path = os.path.join(self.root, "current.json")
        if not os.path.exists(path):
            return None, "sem estado anterior"
        try:
            with open(path, encoding="utf-8") as fh:
                st = json.load(fh)
        except (OSError, ValueError) as e:
            self.audit("state_rejected", reason=f"JSON inválido: {type(e).__name__}")
            return None, "estado anterior ilegível"
        why = self.validate(st)
        if why:
            self.audit("state_rejected", reason=why, generation_id=st.get("generation_id") if isinstance(st, dict) else None)
            return None, why
        return st, None

    def validate(self, st):
        if not isinstance(st, dict):
            return "estrutura inválida"
        if st.get("state_schema") != STATE_SCHEMA:
            return f"schema de estado incompatível ({st.get('state_schema')} ≠ {STATE_SCHEMA})"
        for k in ("generation_id", "generated_at", "sources", "public", "public_sha256"):
            if k not in st:
                return f"campo obrigatório ausente: {k}"
        if sha256_json(st["public"]) != st["public_sha256"]:
            return "integridade do dado público não confere (SHA-256)"
        if self.public_check:
            try:
                self.public_check(st["public"])
            except ValueError as e:
                return f"dado público reprovado pela política: {str(e)[:120]}"
        try:
            gen = datetime.fromisoformat(st["generated_at"].replace("Z", "+00:00"))
        except (AttributeError, ValueError):
            return "generated_at inválido"
        if gen > self.now + timedelta(minutes=5):
            return "estado com data no futuro"
        return None

    # ---------- escrita
    def save(self, state):
        if not GEN_RE.fullmatch(str(state.get("generation_id") or "")):
            raise ValueError("identificador de geração inválido; estado não gravado")
        state = dict(state, state_schema=STATE_SCHEMA, public_sha256=sha256_json(state["public"]))
        text = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
        atomic_write(os.path.join(self.root, "snapshots", f"{state['generation_id']}.json"), text)
        atomic_write(os.path.join(self.root, "current.json"), text)
        self.rotate()
        return state

    def rotate(self):
        d = os.path.join(self.root, "snapshots")
        snaps = sorted(f for f in os.listdir(d) if f.endswith(".json"))
        cut = self.now - timedelta(days=RETENTION_DAYS)
        keep = []
        for f in snaps:
            p = os.path.join(d, f)
            if datetime.fromtimestamp(os.path.getmtime(p), timezone.utc) < cut:
                os.remove(p)
            else:
                keep.append(f)
        for f in keep[:-MAX_SNAPSHOTS]:
            os.remove(os.path.join(d, f))

    def snapshots(self):
        d = os.path.join(self.root, "snapshots")
        return sorted(f[:-5] for f in os.listdir(d) if f.endswith(".json"))

    def load_snapshot(self, gen):
        """Carrega um snapshot para rollback com verificação estrita (correção da revisão da E2):
        formato do identificador, arquivo regular (sem link simbólico) dentro do diretório de snapshots,
        nome do arquivo = identificador pedido = geração interna, e validação completa do estado.
        Toda recusa fica na auditoria."""
        def refuse(reason):
            self.audit("snapshot_refused", requested=str(gen)[:80], reason=reason)
            return SnapshotRefused(f"snapshot recusado: {reason}")
        if not isinstance(gen, str) or not GEN_RE.fullmatch(gen):
            raise refuse("identificador fora do formato de geração")
        d = os.path.join(self.root, "snapshots")
        d_real = os.path.realpath(d)
        p = os.path.join(d, f"{gen}.json")
        try:
            st_l = os.lstat(p)
        except FileNotFoundError:
            raise refuse("snapshot inexistente") from None
        if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
            raise refuse("não é arquivo regular (link simbólico ou especial)")
        if os.path.islink(d) or os.path.dirname(os.path.realpath(p)) != d_real:
            raise refuse("caminho fora do diretório autorizado de snapshots")
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            with os.fdopen(fd, encoding="utf-8") as fh:
                st = json.load(fh)
        except ValueError:
            raise refuse("JSON inválido") from None
        if not isinstance(st, dict) or st.get("generation_id") != gen:
            raise refuse("geração interna diverge do identificador e do nome do arquivo")
        why = self.validate(st)
        if why:
            raise refuse(why)
        return st

    def log_run(self, rec):
        self._append("runs.jsonl", rec)

    def audit(self, event, **kw):
        self._append("audit.jsonl", {"at": self.now.isoformat(), "event": event, **kw})

    def _append(self, name, rec):
        p = os.path.join(self.root, name)
        lines = open(p, encoding="utf-8").read().splitlines() if os.path.exists(p) else []
        lines.append(json.dumps(rec, ensure_ascii=False, separators=(",", ":")))
        atomic_write(p, "\n".join(lines[-MAX_LOG_LINES:]) + "\n")

    def published(self):
        p = os.path.join(self.root, "published.json")
        try:
            return json.load(open(p, encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def mark_published(self, generation_id, url, verified_at=None):
        rec = {"generation_id": generation_id, "url": url, "verified_at": verified_at or self.now.isoformat()}
        atomic_write(os.path.join(self.root, "published.json"), json.dumps(rec, ensure_ascii=False))
        self.audit("publication_verified", **rec)
        return rec


def new_generation_id(now, run_id=None, attempt=None):
    """Reexecução do mesmo workflow (run_attempt > 1) gera identificador próprio."""
    base = now.strftime("%Y%m%dT%H%M%SZ")
    if run_id:
        rid = re.sub(r"[^A-Za-z0-9]", "", str(run_id))[:20] or "x"
        att = re.sub(r"[^A-Za-z0-9]", "", str(attempt or ""))[:20]
        gen = f"{base}-{rid}-{att}" if att else f"{base}-{rid}"
    else:
        gen = f"{base}-{os.getpid()}-{int(time.time() * 1000) % 100000}"
    assert GEN_RE.fullmatch(gen), gen
    return gen
