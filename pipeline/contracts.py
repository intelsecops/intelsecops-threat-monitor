"""Contrato por fonte.

Cada fonte declara: categoria, tipo de integração, frequência, idade máxima antes de STALE,
expiração (depois disso o último estado válido deixa de ser utilizável), timeout, tentativas,
campos obrigatórios por item e janela temporal. A autorização vem SEMPRE da política
(collector/config.json → publication.sources), nunca do contrato.

Frequências (documentação oficial de cada fonte verificada):
Frequências aprovadas na revisão na E3C (configuração inicial; desatualização = 3 ciclos):
- CISA KEV: atualizado em dias úteis; consulta a cada 30 min (consulta condicional ETag/Last-Modified).
- NIST NVD: 5 req/30 s sem chave; consulta a cada 60 min, com paginação e pausa (sujeito às orientações da API).
- FIRST EPSS: escores diários; consulta a cada 24 h (ou quando surgirem CVEs novas).
- CISA Advisories (RSS): 30 min.
- CVE Program, GitHub Advisory Database, CERT-EU: 30 a 60 min; MITRE ATT&CK: diário.
Fontes do ambiente privado (quando existirem) declaram seus contratos em módulo próprio, fora desta distribuição.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Contract:
    name: str
    category: str
    integration: str
    interval_min: int
    max_age_min: int
    expire_min: int
    timeout_s: int = 40
    retries: int = 2
    required: tuple = ()
    window_days: int = 0
    min_valid_ratio: float = 0.9   # abaixo disso a coleta é DEGRADED
    official_url: str = ""
    notes: str = ""
    extra: dict = field(default_factory=dict)


try:                                   # ambiente privado apenas; ausente na distribuição pública
    from pipeline import restritas as _R
except ImportError:
    _R = None


def _c(name, category, integration, interval, **kw):
    max_age = kw.pop("max_age", interval * 3)
    expire = kw.pop("expire", max(interval * 48, 24 * 60))
    return Contract(name, category, integration, interval, max_age, expire, **kw)


CONTRACTS = {c.name: c for c in [
    # frescor: tolerância de agenda de 10 min (vence aos 20 = janela de deduplicação). Com 5 min, uma execução
    # entre 20 e 25 min após a coleta republicava sem dado novo e reiniciava a dedup, adiando a coleta real até ~64 min.
    _c("CISA KEV", "Vulnerabilidade explorada", "JSON (feed oficial)", 30, max_age=90, timeout_s=40,
       extra={"tolerancia_min": 10},
       required=("cve", "kev", "vendor", "product"), window_days=30,
       official_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    _c("NIST NVD", "Vulnerabilidade", "API REST 2.0", 60, max_age=180, timeout_s=60,
       required=("cve", "pub"), window_days=3,
       official_url="https://nvd.nist.gov/developers/start-here",
       notes="5 requisições/30 s sem chave; 50 com chave"),
    _c("FIRST EPSS", "Probabilidade de exploração", "API REST", 24 * 60, max_age=36 * 60, expire=7 * 24 * 60,
       timeout_s=40, required=("epss", "pct"), official_url="https://www.first.org/epss/"),
    _c("CISA Advisories", "Aviso oficial", "RSS", 30, max_age=90, timeout_s=60, required=("title", "link"), window_days=7,
       official_url="https://www.cisa.gov/news-events/cybersecurity-advisories"),
    # Entrega 3 (Sprint 04.2): registro oficial como ENRIQUECIMENTO das CVEs já coletadas (cache de 24 h por CVE)
    _c("CVE Program", "Vulnerabilidade (registro oficial)", "JSON (cvelistV5)", 30, timeout_s=30, retries=1,
       required=("cve",), official_url="https://www.cve.org/", notes="enriquecimento; desligado sem autorização"),
    _c("GitHub Advisory Database", "Vulnerabilidade (ecossistemas)", "API REST", 60, timeout_s=30, retries=1,
       required=("id",), official_url="https://github.com/advisories", notes="CC BY 4.0; correlação por CVE"),
    _c("MITRE ATT&CK", "Referência (atores e técnicas)", "STIX 2.1 (attack-stix-data)", 1440, timeout_s=120, retries=1,
       expire=60 * 24 * 200, required=("groups",), official_url="https://attack.mitre.org/",
       notes="licença MITRE ATT&CK (uso comercial com aviso); catálogo versionado, consulta diária"),
    _c("CERT-EU", "Aviso oficial", "RSS", 60, max_age=180, timeout_s=30, retries=1, required=("title", "link"), window_days=14,
       official_url="https://cert.europa.eu/publications/security-advisories", notes="CC BY 4.0; título e link"),
    *[_c(n, cat, integ, iv, **kw) for n, cat, integ, iv, kw in (_R.CONTRATOS if _R else ())],
]}


def contract(name):
    """Fonte sem contrato declarado recebe um contrato conservador (nunca é tratada como saudável sem regras)."""
    return CONTRACTS.get(name) or _c(name, "Não classificada", "desconhecida", 60, required=("__sem_contrato__",))


def authorization(cfg, name):
    """Autorização de uso (separada da saúde operacional)."""
    mode = (cfg.get("publication", {}).get("sources", {}).get(name, {}) or {}).get("mode") \
        or cfg.get("publication", {}).get("default_mode", "suspended")
    label = {"full": "autorizada (completa)", "links_only": "autorizada (só título e link)",
             "aggregate": "autorizada (só agregados)", "suspended": "fora de operação"}.get(mode, "não autorizada")
    return {"mode": mode, "label": label}
