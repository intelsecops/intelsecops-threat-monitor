"""Diagnóstico da barreira de IPv4 do data.json — regressão permanente.

O diagnóstico só informa ONDE houve ocorrência (campo, índice, CVE, fonte). Requisitos:
- a decisão (lista de problemas, aprovação ou reprovação) é idêntica com e sem o diagnóstico;
- o valor encontrado, o endereço e o texto do campo nunca aparecem na saída;
- todas as ocorrências são contadas; a lista de localizações é limitada.
"""
import contextlib
import copy
import io
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "collector"))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import public_policy as pp  # noqa: E402
import verify_public as vp  # noqa: E402

FX = os.path.join(ROOT, "tests", "dados_publicos", "s044")
CFG = json.load(open(os.path.join(FX, "config_producao_20261224.json"), encoding="utf-8"))
IP_A, IP_B = "8.8.8.8", "1.1.1.1"
TEXTO_SENSIVEL = "Produto interno de teste"


def dados(vulns, news=None):
    return {"schema_version": pp.SCHEMA_VERSION, "generated_at": "2026-12-29T21:00:00Z", "sources": {},
            "news": news or [], "iocs": [], "vulns": vulns}


def vuln(cve, **campos):
    return {"cve": cve, "_src": "NIST NVD", "name": "n", "desc": "d", **campos}


def rodar(d):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        probs = vp.check_data(copy.deepcopy(d), CFG, ())
    return probs, err.getvalue()


def ipv4(probs):
    return [p for p in probs if "IPv4" in p]


def diag(saida):
    linha = next(l for l in saida.splitlines() if l.startswith("diagnostico_ipv4: "))
    return json.loads(linha[len("diagnostico_ipv4: "):])


class Localizacao(unittest.TestCase):
    def test_campo_indice_cve_fonte(self):
        d = dados([vuln("CVE-2026-0001"), vuln("CVE-2026-0002", product=f"{TEXTO_SENSIVEL} {IP_A}")])
        probs, err = rodar(d)
        self.assertEqual(ipv4(probs), ["data.json: IPv4 real fora de iocs[]: 1 endereço(s)"])
        g = diag(err)
        self.assertEqual(g["localizacoes_total"], 1)
        self.assertEqual(g["localizacoes"], [{"campo": "vulns[1].product", "ocorrencias": 1, "secao": "vulns",
                                              "indice": 1, "cve": "CVE-2026-0002", "fonte": "NIST NVD"}])

    def test_campo_aninhado_e_noticia(self):
        d = dados([vuln("CVE-2026-0003", rem={"textos": [{"campo": "solutions", "texto": f"veja {IP_A}"}]})],
                  news=[{"title": f"aviso {IP_A}", "_src": "CERT-EU", "link": "https://cert.europa.eu/x"}])
        _, err = rodar(d)
        campos = {x["campo"]: x for x in diag(err)["localizacoes"]}
        self.assertIn("vulns[0].rem.textos[0].texto", campos)
        self.assertEqual(campos["news[0].title"]["fonte"], "CERT-EU")
        self.assertNotIn("cve", campos["news[0].title"])

    def test_todas_as_ocorrencias_e_limite(self):
        vs = [vuln(f"CVE-2026-{1000 + i}", product=f"p {IP_A} {IP_B}") for i in range(vp.DIAG_MAX + 5)]
        probs, err = rodar(dados(vs))
        g = diag(err)
        self.assertEqual(g["localizacoes_total"], vp.DIAG_MAX + 5)
        self.assertEqual(g["ocorrencias_total"], 2 * (vp.DIAG_MAX + 5))
        self.assertEqual(len(g["localizacoes"]), vp.DIAG_MAX)
        self.assertEqual(g["omitidas"], 5)
        self.assertEqual(ipv4(probs), ["data.json: IPv4 real fora de iocs[]: 2 endereço(s)"])

    def test_chave_com_ip_nao_e_reproduzida(self):
        d = dados([vuln("CVE-2026-0004", divergencias={IP_A: "x"})])
        _, err = rodar(d)
        self.assertIn("vulns[0].divergencias.<chave-com-ocorrencia> (nome do campo)", err)


class NaoExpoe(unittest.TestCase):
    def test_valor_endereco_e_texto_ausentes(self):
        d = dados([vuln("CVE-2026-0005", product=f"{TEXTO_SENSIVEL} {IP_A}", action=f"bloquear {IP_B}")])
        _, err = rodar(d)
        self.assertTrue(err)
        for proibido in (IP_A, IP_B, TEXTO_SENSIVEL, "bloquear", "8.8", "1.1.1"):
            self.assertNotIn(proibido, err)

    def test_fonte_com_ip_nao_e_reproduzida(self):
        v = vuln("CVE-2026-0006", product=IP_A); v["_src"] = f"fonte {IP_A}"
        _, err = rodar(dados([v]))
        self.assertNotIn(IP_A, err)
        self.assertNotIn("fonte", diag(err)["localizacoes"][0])


class DecisaoInalterada(unittest.TestCase):
    CASOS = [
        dados([vuln("CVE-2026-0010")]),                                         # limpo
        dados([vuln("CVE-2026-0011", product=f"x {IP_A}")]),                    # IP em campo varrido
        dados([vuln("CVE-2026-0012", desc=f"versão {IP_A}")]),                  # campo excluído da varredura
        dados([vuln("CVE-2026-0013", affected=[{"v": IP_A}], cpe=[IP_A])]),     # estruturados excluídos
        dados([vuln("CVE-2026-0014", refs=[{"url": f"https://{IP_A}/x"}])]),    # host com IP
        dados([vuln("CVE-2026-0015", product="Archive 1.2.2.0")]),              # versão com cara de IP
    ]

    def test_mesma_decisao_sem_diagnostico(self):
        orig = vp._emitir_diagnostico_ipv4
        try:
            com = [rodar(c)[0] for c in self.CASOS]
            vp._emitir_diagnostico_ipv4 = lambda scan, d: None
            sem = [rodar(c)[0] for c in self.CASOS]
        finally:
            vp._emitir_diagnostico_ipv4 = orig
        self.assertEqual(com, sem)                                   # lista completa de problemas idêntica
        self.assertEqual([bool(ipv4(p)) for p in com], [False, True, False, False, True, True])

    def test_falha_do_diagnostico_nao_altera_decisao(self):
        orig = vp.diagnostico_ipv4
        try:
            vp.diagnostico_ipv4 = lambda scan, d: (_ for _ in ()).throw(RuntimeError(IP_A))
            probs, err = rodar(self.CASOS[1])
        finally:
            vp.diagnostico_ipv4 = orig
        self.assertEqual(ipv4(probs), ["data.json: IPv4 real fora de iocs[]: 1 endereço(s)"])
        self.assertIn("diagnostico_ipv4: indisponivel (RuntimeError)", err)
        self.assertNotIn(IP_A, err)

    def test_sem_ocorrencia_sem_diagnostico(self):
        probs, err = rodar(self.CASOS[0])
        self.assertEqual(probs, [])                                  # pacote limpo continua aprovado
        self.assertNotIn("diagnostico_ipv4", err)

    def test_localizacoes_coincidem_com_a_varredura(self):
        # o diagnóstico percorre o mesmo objeto da varredura: há localização se e somente se há reprovação por IPv4
        for c in self.CASOS:
            probs, err = rodar(c)
            self.assertEqual(any("IPv4" in p for p in probs), "diagnostico_ipv4:" in err)


if __name__ == "__main__":
    unittest.main()
