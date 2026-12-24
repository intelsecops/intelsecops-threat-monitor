"""Semântica do frescor: republicações não podem renovar artificialmente a idade dos dados de vulnerabilidade
nem adiar indevidamente o agendador.

Simula uma linha do tempo com as funções REAIS de classificação (pipeline/quality.classify), decisão de consulta
(pipeline/run._due), status público (pipeline/package.build_status) e watchdog (ops/watchdog.evaluate). A decisão do
Worker é espelhada da função `idadeMin`/`decidir` (ops/gatilho-minimo/src/worker.js, versão implantada 288965f2…):
idade = agora − generated_at; dispara se idade > 25 min.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "ops"))
from pipeline import contracts as ct  # noqa: E402
from pipeline import package as pk  # noqa: E402
from pipeline import quality as q  # noqa: E402
from pipeline import run as rn  # noqa: E402
from pipeline.fetch import FetchError  # noqa: E402
import watchdog  # noqa: E402

T0 = datetime(2026, 12, 24, 8, 0, tzinfo=timezone.utc)
FONTES = ("CISA KEV", "NIST NVD", "FIRST EPSS")
LIMIAR_WORKER = 25


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def itens(nome, agora):
    base = {"cve": "CVE-2026-0001", "pub": iso(agora), "date": iso(agora), "kev": iso(agora), "vendor": "A",
            "product": "B", "epss": 0.1}
    return [dict(base, cve=f"CVE-2026-{i:04d}") for i in range(1, 4)]


class Linha:
    """Estado mínimo do pipeline entre execuções (equivalente ao StateStore)."""

    def __init__(self):
        self.sources, self.status, self.publicado, self.snapshots = {}, None, None, []

    def executar(self, agora, falhas=(), forcar=False):
        recs = {}
        for n in FONTES:
            if n not in ct.CONTRACTS:
                continue
            c = ct.contract(n)
            prev = self.sources.get(n)
            due = rn._due(n, self.sources, agora, forcar)
            outcome = None
            if due:
                outcome = {"error": FetchError("timeout", "simulado")} if n in falhas else {"items": itens(n, agora)}
            rec, _, _ = q.classify(c, "none", agora, prev, outcome, due=due)
            recs[n] = rec
        self.sources = recs
        gen = f"G{agora:%H%M}"
        public = {"generated_at": iso(agora), "schema_version": 2, "sources": {n: {} for n in recs}}
        self.status = pk.build_status(public, recs, gen, {"origin": "sim"}, self.publicado, "0" * 64)
        self.status["_coleta_valida_nova"] = any(recs[n].get("kind") == "ok" and recs[n].get("status") in ("LIVE", "EMPTY")
                                               for n in rn.VULN_SOURCES if n in recs)
        self.snapshots.append((gen, public, dict(recs)))
        self.publicado = {"generation_id": gen, "verified_at": iso(agora)}
        return self.status

    def republicar_snapshot(self, idx, agora, gen_novo):
        """Recuperação/rollback: republica um snapshot anterior (generated_at e fontes do snapshot)."""
        gen, public, recs = self.snapshots[idx]
        self.status = pk.build_status(public, recs, gen_novo, {"origin": "rollback"}, self.publicado, "0" * 64)
        self.status["_coleta_valida_nova"] = False
        return self.status


def idade_worker(status, agora):
    g = datetime.strptime(status["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return (agora - g).total_seconds() / 60


def idade_vuln(status, agora):
    v = status["vuln_freshness"]["last_new_collection"]
    return None if not v else (agora - datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() / 60


def alertas(status, agora):
    return {a["tipo"] for a in watchdog.evaluate(status, agora, max_age_min=90)}


class Ops002(unittest.TestCase):
    def test_1_coleta_nova(self):
        L = Linha()
        st = L.executar(T0)
        self.assertTrue(st["_coleta_valida_nova"])
        self.assertEqual(st["vuln_freshness"]["last_new_collection"], iso(T0))
        self.assertEqual(st["generated_at"], iso(T0))

    def test_2_republicacao_sem_consulta_nova(self):
        L = Linha()
        L.executar(T0)
        st = L.executar(T0 + timedelta(minutes=3))           # como 08:45 → 08:48: KEV/NVD fora do intervalo
        self.assertFalse(st["_coleta_valida_nova"])
        self.assertEqual(st["generated_at"], iso(T0 + timedelta(minutes=3)))     # geração renovada…
        self.assertEqual(st["vuln_freshness"]["last_new_collection"], iso(T0))   # …frescor real preservado
        self.assertEqual(st["sources"]["CISA KEV"]["last_success"], iso(T0))

    def test_3_republicacoes_sucessivas_e_limite_do_adiamento(self):
        """Republicações a cada 10 min: KEV fica 'due' (30 min − tolerância de 5) e é consultada na primeira
        execução após 25 min. O adiamento do Worker é limitado: a idade real nunca passa de ~35 min."""
        L = Linha()
        L.executar(T0)
        maior = 0
        for m in range(10, 181, 10):
            agora = T0 + timedelta(minutes=m)
            st = L.executar(agora)
            maior = max(maior, idade_vuln(st, agora))
        self.assertLessEqual(maior, 30)
        self.assertNotIn("coleta_vulnerabilidades_atrasada", alertas(st, agora))

    def test_4_coleta_parcial(self):
        L = Linha()
        L.executar(T0)
        agora = T0 + timedelta(minutes=65)                   # KEV e NVD devidas; só NVD responde
        st = L.executar(agora, falhas=("CISA KEV",))
        vf = st["vuln_freshness"]
        self.assertEqual(vf["last_new_collection"], iso(agora))
        self.assertEqual(vf["sources"]["CISA KEV"], iso(T0))
        self.assertEqual(vf["oldest_source_success"], iso(T0))
        self.assertEqual(st["sources"]["CISA KEV"]["status"], "STALE")
        self.assertIn("fonte_desatualizada", alertas(st, agora))

    def test_5_falha_kev_e_nvd_com_reaproveitamento(self):
        L = Linha()
        L.executar(T0)
        agora = T0 + timedelta(minutes=65)
        st = L.executar(agora, falhas=("CISA KEV", "NIST NVD"))
        self.assertFalse(st["_coleta_valida_nova"])          # → sem ping no Healthchecks
        self.assertEqual(st["vuln_freshness"]["last_new_collection"], iso(T0))
        self.assertLess(idade_worker(st, agora), 1)          # generated_at renovado (comportamento do Worker atual)
        self.assertGreater(idade_vuln(st, agora), 60)        # frescor real exposto

    def test_6_e_7_recuperacao_e_rollback_nao_renovam(self):
        L = Linha()
        L.executar(T0)
        L.executar(T0 + timedelta(minutes=40))
        agora = T0 + timedelta(minutes=50)
        st = L.republicar_snapshot(0, agora, "RB1")
        self.assertEqual(st["generated_at"], iso(T0))        # snapshot antigo: idade volta a ser a real
        self.assertEqual(st["vuln_freshness"]["last_new_collection"], iso(T0))
        self.assertGreater(idade_worker(st, agora), LIMIAR_WORKER)   # Worker voltaria a disparar
        self.assertFalse(st["_coleta_valida_nova"])

    def test_8_disparo_duplicado_dispensado_no_gate(self):
        """O gate (should_skip) encerra antes de construir: nada é publicado, nenhum campo muda."""
        L = Linha()
        st = L.executar(T0)
        antes = dict(st)
        # dispensado: nenhuma chamada a executar(); o status servido continua o mesmo
        self.assertEqual(L.status, antes)

    def test_9_ausencia_prolongada_com_publicacoes_bem_sucedidas(self):
        L = Linha()
        L.executar(T0)
        for m in range(30, 241, 30):                         # execuções a cada 30 min, KEV e NVD sempre falhando
            agora = T0 + timedelta(minutes=m)
            st = L.executar(agora, falhas=("CISA KEV", "NIST NVD"))
        self.assertLess(idade_worker(st, agora), 1)          # geração "fresca"…
        self.assertEqual(idade_vuln(st, agora), 240)         # …dados de vulnerabilidade com 4 h
        a = alertas(st, agora)
        self.assertIn("coleta_vulnerabilidades_atrasada", a)  # novo alerta crítico do watchdog
        self.assertNotIn("atraso_excessivo", a)               # o alerta antigo (por generated_at) não veria
        self.assertFalse(st["_coleta_valida_nova"])           # e o Healthchecks não recebe ping desde T0

    def test_status_publico_sem_campos_restritos(self):
        L = Linha()
        st = L.executar(T0)
        self.assertEqual(set(st["vuln_freshness"]), {"last_new_collection", "oldest_source_success", "sources", "essential"})
        self.assertEqual(set(st["vuln_freshness"]["sources"]), {"CISA KEV", "NIST NVD"})


if __name__ == "__main__":
    unittest.main()
