# IntelSecOps | Global Threat Monitor

Painel público de Cyber Threat Intelligence, atualizado automaticamente.

- **Fontes públicas autorizadas:** CISA KEV, NIST NVD, FIRST EPSS e CISA Advisories (só título, data e link). Fontes não autorizadas para publicação ficam suspensas e não são consultadas.
- **Sanitização:** todo dado passa por uma allowlist de campos e por uma barreira final antes de ser publicado. Sem nomes de vítimas, sem resumos de terceiros, só links http/https.
- **Verificação:** o pacote é validado (arquivos, PNG, SHA-256, política) antes do deploy, e o site publicado é conferido depois. Em falha, a última versão verificada é republicada e verificada de novo.
- **Site:** HTML, CSS e JavaScript próprios, sem scripts de terceiros, com Content Security Policy restritiva.

Avisos: This product uses the NVD API but is not endorsed or certified by the NVD. CISA Known Exploited Vulnerabilities Catalog — CISA, CC0 1.0. EPSS: see https://www.first.org/epss.

Nenhuma informação exibida indica que um ambiente específico esteja vulnerável ou comprometido.
