"""Disponibilidade INDIVIDUAL das fontes essenciais (KEV/NVD).

Reproduz o cenário de revisão (KEV falhando por 4 h com NVD normal) com as funções reais do pipeline e do
watchdog, e cobre os limites individuais, o estado desconhecido e a decisão do monitor externo."""
import os
import sys
import unittest
from datetime import timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
from pipeline import package as pk  # noqa: E402
import watchdog  # noqa: E402
from test_ops002_frescor import T0, Linha, iso  # noqa: E402


def criticos(status, agora):
    return [a for a in watchdog.evaluate(status, agora) if a["critico"]]


def monitor(status, agora):
    """Mesma decisão de pipeline/run.py: falha_fonte_essencial > sucesso > nenhum."""
    atrasadas = pk.avaliar_essenciais(status.get("vuln_freshness"), agora)
    return "falha_fonte_essencial" if atrasadas else ("sucesso" if status["_coleta_valida_nova"] else "nenhum")


class FonteIndividual(unittest.TestCase):
    def linha(self, falha, horas=4, passo=30):
        ln, t = Linha(), T0
        ln.executar(t)
        hist = []
        while t < T0 + timedelta(hours=horas):
            t += timedelta(minutes=passo)
            st = ln.executar(t, falhas=(falha,))
            hist.append((t, st))
        return ln, hist

    def test_kev_4h_fora_com_nvd_normal_gera_critico(self):
        """Cenário de revisão: antes, coleta_valida_nova=true e nenhum alerta crítico."""
        _, hist = self.linha("CISA KEV")
        t, st = hist[-1]
        e = st["vuln_freshness"]["essential"]["CISA KEV"]
        self.assertEqual(e["last_success"], iso(T0))
        self.assertGreaterEqual(e["fails"], 8)
        self.assertEqual(e["limit_min"], 90)
        self.assertTrue(st["_coleta_valida_nova"])                      # NVD trouxe dado novo…
        al = criticos(st, t)
        self.assertTrue(any(a["tipo"] == "fonte_essencial_indisponivel" and a["fonte"] == "CISA KEV" for a in al), al)
        self.assertEqual(monitor(st, t), "falha_fonte_essencial")       # …mas o monitor recebe /fail, não sucesso

    def test_primeiro_critico_ocorre_no_limite_individual_do_kev(self):
        _, hist = self.linha("CISA KEV", horas=3)
        primeiro = next(t for t, st in hist if any(a["fonte"] == "CISA KEV" for a in criticos(st, t)))
        self.assertGreater((primeiro - T0).total_seconds() / 60, 90)
        self.assertLessEqual((primeiro - T0).total_seconds() / 60, 120)  # no primeiro ciclo depois de 90 min

    def test_nvd_usa_o_proprio_limite(self):
        _, hist = self.linha("NIST NVD", horas=4)
        em_150 = next(st for t, st in hist if t == T0 + timedelta(minutes=150))
        self.assertFalse([a for a in criticos(em_150, T0 + timedelta(minutes=150)) if a["fonte"] == "NIST NVD"])
        t, st = hist[-1]
        self.assertTrue([a for a in criticos(st, t) if a["fonte"] == "NIST NVD"])

    def test_falha_curta_nao_e_critica(self):
        ln, t = Linha(), T0
        ln.executar(t)
        t += timedelta(minutes=30)
        st = ln.executar(t, falhas=("CISA KEV",))
        self.assertFalse([a for a in criticos(st, t) if a["tipo"] == "fonte_essencial_indisponivel"])
        self.assertEqual(monitor(st, t), "sucesso" if st["_coleta_valida_nova"] else "nenhum")

    def test_sem_sucesso_registrado_e_critico(self):
        vf = {"essential": {"CISA KEV": {"last_success": None, "limit_min": 90, "fails": 3}}}
        st = {"status_schema": 1, "generated_at": iso(T0), "vuln_freshness": vf, "sources": {}}
        self.assertTrue(any(a["tipo"] == "fonte_essencial_indisponivel" for a in criticos(st, T0)))
        self.assertEqual(pk.avaliar_essenciais(vf, T0)[0]["motivo"], "sem sucesso registrado")

    def test_recuperacao_volta_a_sucesso(self):
        ln, hist = self.linha("CISA KEV", horas=3)
        t = hist[-1][0] + timedelta(minutes=30)
        st = ln.executar(t)
        self.assertFalse([a for a in criticos(st, t) if a["tipo"] == "fonte_essencial_indisponivel"])
        self.assertEqual(monitor(st, t), "sucesso")

    def test_publicacao_parcial_continua(self):
        """A degradação não interrompe a geração: o status é construído e publicado com KEV reaproveitado."""
        _, hist = self.linha("CISA KEV")
        st = hist[-1][1]
        self.assertIn(st["vuln_freshness"]["essential"]["CISA KEV"]["status"], ("STALE", "UNAVAILABLE"))
        self.assertTrue(st["vuln_freshness"]["essential"]["CISA KEV"]["reused"])



class EstadosDaFonteEssencialOPS003(unittest.TestCase):
    """Presente e atualizada, sem sucesso, ausente, desconhecida, suspensa e geração antiga."""
    def st(self, sources):
        return {"status_schema": 1, "generated_at": iso(T0), "sources": sources, "vuln_freshness": pk.vuln_freshness(sources)}

    def fonte(self, minutos, status="LIVE", fails=0):
        return {"status": status, "last_success": iso(T0 - timedelta(minutes=minutos)) if minutos is not None else None,
                "last_attempt": iso(T0), "fails": fails, "interval_min": 30, "kind": "ok"}

    def criticos_ess(self, st):
        return sorted((a["fonte"], a["mensagem"][:40]) for a in watchdog.evaluate(st, T0)
                      if a["tipo"] == "fonte_essencial_indisponivel")

    def test_presentes_e_atualizadas(self):
        st = self.st({"CISA KEV": self.fonte(10), "NIST NVD": self.fonte(20)})
        self.assertEqual(pk.avaliar_essenciais(st["vuln_freshness"], T0), [])
        self.assertEqual(self.criticos_ess(st), [])

    def test_presente_sem_sucesso(self):
        st = self.st({"CISA KEV": self.fonte(None, "UNAVAILABLE", 3), "NIST NVD": self.fonte(20)})
        self.assertEqual([x["motivo"] for x in pk.avaliar_essenciais(st["vuln_freshness"], T0)], ["sem sucesso registrado"])
        self.assertEqual(len(self.criticos_ess(st)), 1)

    def test_completamente_ausente(self):
        """Cenário de revisão: antes, KEV removido da estrutura → lista vazia de problemas."""
        st = self.st({"NIST NVD": self.fonte(20)})
        self.assertTrue(st["vuln_freshness"]["essential"]["CISA KEV"]["missing"])
        al = pk.avaliar_essenciais(st["vuln_freshness"], T0)
        self.assertEqual([(x["fonte"], x["motivo"]) for x in al], [("CISA KEV", "fonte essencial ausente da estrutura de fontes")])
        self.assertEqual([f for f, m in self.criticos_ess(st) if m.startswith("fonte essencial ausente")], ["CISA KEV"])

    def test_ambas_ausentes(self):
        st = self.st({"CERT-EU": self.fonte(5)})
        self.assertEqual(len(pk.avaliar_essenciais(st["vuln_freshness"], T0)), 2)

    def test_essential_sem_a_chave_da_fonte(self):
        vf = {"essential": {"NIST NVD": {"last_success": iso(T0), "limit_min": 180}}}
        self.assertEqual(pk.avaliar_essenciais(vf, T0)[0]["fonte"], "CISA KEV")

    def test_estado_desconhecido(self):
        st = self.st({"CISA KEV": self.fonte(None, "UNKNOWN"), "NIST NVD": self.fonte(20)})
        self.assertEqual(len(pk.avaliar_essenciais(st["vuln_freshness"], T0)), 1)

    def test_suspensa_por_configuracao_nao_e_falha(self):
        st = self.st({"CISA KEV": {"status": "SUSPENDED"}, "NIST NVD": self.fonte(20)})
        self.assertTrue(st["vuln_freshness"]["essential"]["CISA KEV"]["suspended"])
        self.assertEqual(pk.avaliar_essenciais(st["vuln_freshness"], T0), [])
        self.assertEqual(self.criticos_ess(st), [])

    def test_geracao_antiga_compativel(self):
        """Recuperação/rollback para geração sem `essential`: sem falso crítico, aviso informativo do formato."""
        st = {"status_schema": 1, "generated_at": iso(T0), "sources": {},
              "vuln_freshness": {"last_new_collection": iso(T0), "oldest_source_success": iso(T0), "sources": {}}}
        self.assertEqual(pk.avaliar_essenciais(st["vuln_freshness"], T0), [])
        al = watchdog.evaluate(st, T0)
        self.assertFalse([a for a in al if a["tipo"] == "fonte_essencial_indisponivel"])
        self.assertTrue([a for a in al if a["tipo"] == "frescor_individual_indisponivel" and not a["critico"]])

    def test_geracao_sem_vuln_freshness(self):
        st = {"status_schema": 1, "generated_at": iso(T0), "sources": {}}
        self.assertFalse([a for a in watchdog.evaluate(st, T0) if "essencial" in a["tipo"]])

    def test_monitor_recebe_fail_com_fonte_ausente(self):
        st = self.st({"NIST NVD": self.fonte(5)})
        st["_coleta_valida_nova"] = True
        self.assertEqual(monitor(st, T0), "falha_fonte_essencial")

if __name__ == "__main__":
    unittest.main()
