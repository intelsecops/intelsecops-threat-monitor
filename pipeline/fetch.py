"""OPS-005 — HTTP com limites: timeout, tentativas finitas, espera progressiva, Retry-After,
tratamento de 429 e de falha de autenticação, cache condicional (ETag / Last-Modified).

O `opener` é injetável para testes (nenhum teste acessa a rede).
Cada chamada registra uma tentativa (sem segredos) para o contrato da fonte.
"""
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "INTELSECOPS-Pipeline/1.0 (+threat-intel dashboard)"
MAX_RETRY_AFTER_S = 120
SECRET_PARAM = re.compile(r"((?:api[_-]?key|apikey|auth[_-]?key|token|key|password|secret)=)[^&\s]+", re.I)


class FetchError(Exception):
    def __init__(self, kind, message, status=None):
        super().__init__(message)
        self.kind = kind        # timeout | http | auth | rate_limit | network | parse
        self.status = status


def redact(text):
    """Remove segredos de mensagens (parâmetros de chave em URL, cabeçalhos citados, caminhos)."""
    t = SECRET_PARAM.sub(r"\1[removido]", str(text or ""))
    t = re.sub(r"(Auth-Key|apiKey|X-OTX-API-KEY|Authorization)\s*[:=]\s*\S+", r"\1: [removido]", t, flags=re.I)
    return t[:200]


def _default_opener(req, timeout):
    return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 (URLs fixas do contrato)


class Fetcher:
    def __init__(self, opener=None, sleep=time.sleep, cache=None, base_backoff_s=2.0):
        self.opener = opener or _default_opener
        self.sleep = sleep
        self.cache = cache if cache is not None else {}   # url → {"etag", "last_modified"}
        self.base_backoff_s = base_backoff_s
        self.attempts = []                                 # registro por tentativa
        self.current_source = None

    def get(self, url, data=None, headers=None, timeout=40, raw=False, retries=2, conditional=False):
        """Devolve o corpo (bytes se raw, JSON caso contrário). Com conditional=True e resposta 304,
        devolve None (sem mudança desde a última consulta)."""
        h = {"User-Agent": UA, "Accept": "*/*"}
        h.update(headers or {})
        if conditional and url in self.cache:
            c = self.cache[url]
            if c.get("etag"):
                h["If-None-Match"] = c["etag"]
            if c.get("last_modified"):
                h["If-Modified-Since"] = c["last_modified"]
        body_bytes = None
        if isinstance(data, dict):
            body_bytes = (json.dumps(data).encode() if h.get("Content-Type") == "application/json"
                          else urllib.parse.urlencode(data).encode())
        last = None
        for attempt in range(retries + 1):
            t0 = time.monotonic()
            rec = {"source": self.current_source, "attempt": attempt + 1, "status": None, "kind": None}
            try:
                req = urllib.request.Request(url, data=body_bytes, headers=h)
                with self.opener(req, timeout) as r:
                    status = getattr(r, "status", 200)
                    body = r.read()
                    hdrs = getattr(r, "headers", {}) or {}
                rec.update(status=status, kind="ok", secs=round(time.monotonic() - t0, 2))
                self.attempts.append(rec)
                if conditional:
                    et, lm = hdrs.get("ETag"), hdrs.get("Last-Modified")
                    if et or lm:
                        self.cache[url] = {"etag": et, "last_modified": lm}
                if raw:
                    return body
                try:
                    return json.loads(body.decode("utf-8", "replace"))
                except ValueError as e:
                    raise FetchError("parse", f"JSON inválido: {e}", status) from None
            except urllib.error.HTTPError as e:
                status = e.code
                rec.update(status=status, secs=round(time.monotonic() - t0, 2))
                if status == 304 and conditional:
                    rec["kind"] = "not_modified"
                    self.attempts.append(rec)
                    return None
                if status in (401, 403):
                    rec["kind"] = "auth"
                    self.attempts.append(rec)
                    raise FetchError("auth", f"HTTP {status}: autenticação/autorização recusada", status) from None
                if status == 429 or status >= 500:
                    rec["kind"] = "rate_limit" if status == 429 else "http"
                    self.attempts.append(rec)
                    last = FetchError(rec["kind"], f"HTTP {status}", status)
                    wait = self._retry_after(e) if status == 429 else None
                    if attempt < retries:
                        self.sleep(min(wait if wait is not None else self.base_backoff_s * (2 ** attempt), MAX_RETRY_AFTER_S))
                        continue
                    raise last from None
                rec["kind"] = "http"
                self.attempts.append(rec)
                raise FetchError("http", f"HTTP {status}", status) from None
            except FetchError:
                raise
            except TimeoutError:
                rec.update(kind="timeout", secs=round(time.monotonic() - t0, 2))
                self.attempts.append(rec)
                last = FetchError("timeout", f"tempo esgotado após {timeout} s")
            except (urllib.error.URLError, OSError) as e:
                rec.update(kind="network", secs=round(time.monotonic() - t0, 2))
                self.attempts.append(rec)
                last = FetchError("network", redact(f"{type(e).__name__}: {getattr(e, 'reason', e)}"))
            if attempt < retries:
                self.sleep(self.base_backoff_s * (2 ** attempt))
        raise last

    @staticmethod
    def _retry_after(err):
        v = (getattr(err, "headers", None) or {}).get("Retry-After")
        if v is None:
            return None
        try:
            return max(0, int(float(v)))
        except ValueError:
            from email.utils import parsedate_to_datetime
            try:
                return max(0, int(parsedate_to_datetime(v).timestamp() - time.time()))
            except (TypeError, ValueError):
                return None

    def compat(self, retries=2):
        """Assinatura compatível com collector.http(url, data, headers, timeout, raw)."""
        def http(url, data=None, headers=None, timeout=40, raw=False):
            return self.get(url, data=data, headers=headers, timeout=timeout, raw=raw, retries=retries)
        return http
