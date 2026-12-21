"""Pipeline de publicação da Sprint 03 (Entrega 2).

Etapas separadas: coleta → normalização → validação → enriquecimento → política de licenciamento
→ sanitização → persistência → pacote publicável → publicação (workflow) → verificação pós-deploy
→ monitoramento. Só biblioteca padrão. Nenhuma etapa grava dados públicos sem passar pela política
(collector/public_policy.py) e pelo verificador (ops/verify_public.py).
"""
PIPELINE_VERSION = "s03e2-1"
STATUS_SCHEMA = 1
STATE_SCHEMA = 1
HISTORY_SCHEMA = 1
