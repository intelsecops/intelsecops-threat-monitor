"""PR 2 — integração dos dados com as funcionalidades novas DESLIGADAS.

Prova três coisas sem depender de fixtures privadas:
  1. com a configuração pública atual, a coleta é a mesma de hoje (mesmas fontes, mesmas chamadas de rede,
     prioridade v0, sem `presentation`, sem campos da v1);
  2. a fusão de produtos é conservadora (bloqueador 1 da RC-01);
  3. a priorização v1, quando ligada, nunca rebaixa por informação ausente ou parcial.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "collector"))
sys.path.insert(0, ROOT)
from pipeline_fakes import NOW, FakeNet  # noqa: E402

from pipeline import cve_enrich as ce  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.history import History  # noqa: E402,F401
from pipeline.prioridade_v1 import prioridade  # noqa: E402

from pipeline_fakes import cfg_base  # noqa: E402
CFG = cfg_base()
DOCS = os.path.join(ROOT, "docs")
NOVAS = ("api.github.com/advisories", "cert.europa.eu", "attack-stix-data", "cveawg.mitre.org", "cvelistV5")


class ProducaoInalterada(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state, self.out, self.hist = (os.path.join(self.d, x) for x in ("state", "out", "hist"))

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_coleta_com_a_configuracao_publica_atual(self):
        net = FakeNet()
        R.generate(CFG, DOCS, self.state, self.out, self.hist, now=NOW, fetcher=Fetcher(opener=net, sleep=lambda s: None),
                   trigger="schedule", run_id="1", force=True)
        self.assertFalse([u for u in net.calls if any(n in u for n in NOVAS)], "fonte nova consultada com a config atual")
        data = json.load(open(os.path.join(self.out, "data.json"), encoding="utf-8"))
        self.assertNotIn("presentation", data)
        self.assertNotIn("attack.json", os.listdir(self.out))
        for v in data["vulns"]:
            self.assertIn(v["prio"], ("P1", "P2", "P3", "P4"))
            for k in ("prio_desc", "prio_unknown", "sev"):
                self.assertNotIn(k, v)
        for n in ("GitHub Advisory Database", "CERT-EU", "MITRE ATT&CK"):
            self.assertNotEqual((data["sources"].get(n) or {}).get("status"), "LIVE", n)


def registro_nvd_vazio(cve):
    return {"cve": cve, "vendor": "", "product": "", "affected": None, "cvss": 9.8, "cvss_ver": "3.1", "cvss_by": "CNA",
            "_src": "NIST NVD", "prov": ["NIST NVD"]}


class FusaoConservadora(unittest.TestCase):
    def base(self, *afetados_nvd, cna=None):
        v = registro_nvd_vazio("CVE-2026-0002")
        v["affected"] = list(afetados_nvd)
        return ce.mesclar(v, cna)

    def cna(self, *prods):
        return {"affected": [dict(p, source="CVE Program (CNA x)", confidence="oficial", versions=p.get("versions", []))
                             for p in prods], "metrics": [], "cwe": []}

    def test_produtos_parecidos_nao_fundem(self):
        v = self.base(cna=self.cna({"vendor": "Acme", "product": "Widget"}, {"vendor": "Acme", "product": "Widget Server"}))
        self.assertEqual(sorted(a["product"] for a in v["affected"]), ["Widget", "Widget Server"])
        v = self.base({"vendor": "microsoft", "product": "windows_server", "versions": ["= 2022"]},
                      cna=self.cna({"vendor": "Microsoft", "product": "Windows", "versions": ["< 10.0.26100"]}))
        self.assertEqual(sorted(a["product"] for a in v["affected"]), ["Windows", "windows_server"])

    def test_edicoes_versoes_e_mesma_fonte(self):
        v = self.base(cna=self.cna({"vendor": "Acme", "product": "Suite Pro"}, {"vendor": "Acme", "product": "Suite"}))
        self.assertEqual(len(v["affected"]), 2)
        v = self.base({"vendor": "acme", "product": "widget", "versions": ["= 1.0"]},
                      cna=self.cna({"vendor": "Acme", "product": "Widget", "versions": ["< 2.0"]}))
        self.assertEqual(v["affected"][0]["versions_alt"], {"NIST NVD (CPE)": ["= 1.0"]})
        v = self.base(cna=self.cna({"vendor": "Acme", "product": "Widget", "platforms": ["Linux"]},
                                   {"vendor": "Acme", "product": "Widget", "platforms": ["Windows"]}))
        self.assertEqual(len(v["affected"]), 2)

    def test_alias_e_fabricante(self):
        self.assertTrue(ce._mesmo({"vendor": "Apache", "product": "ActiveMQ"},
                                  {"vendor": "Apache Software Foundation", "product": "Apache ActiveMQ"}))
        self.assertFalse(ce._mesmo({"vendor": "Acme", "product": "Widget"}, {"vendor": "Acme Labs", "product": "Widget"}))


class AjustesPosPublicacao(unittest.TestCase):
    def test_kev_e_enriquecido_primeiro(self):
        vs = [{"cve": "N1", "_src": "NIST NVD", "vendor": "x"}, {"cve": "N2", "_src": "NIST NVD"},
              {"cve": "K1", "_src": "CISA KEV", "vendor": "y", "kev": True}, {"cve": "K2", "_src": "CISA KEV", "kev": True}]
        self.assertEqual(R.ordem_enriquecimento(vs), ["K2", "K1", "N2", "N1"])

    def test_menu_oculta_iocs_sem_fonte_e_briefing_sem_p1(self):
        js = open(os.path.join(ROOT, "docs", "app.js"), encoding="utf-8").read()
        self.assertIn("(!ioc.length||groupSuspended(ioc))", js)
        self.assertIn("Nenhuma vulnerabilidade P1 do CISA KEV no período", js)


class PrioridadeV1(unittest.TestCase):
    p = staticmethod(lambda **v: prioridade(v)[0])

    def test_ausente_ou_parcial_nunca_rebaixa(self):
        self.assertEqual(self.p(cvss=9.8, ssvc={"automatable": "yes"}), "P3")
        self.assertEqual(self.p(cvss=9.8), "P3")
        self.assertEqual(self.p(cvss=8.8), "P3")
        p, _, mot, desc, _ = prioridade({"cvss": 9.1, "ssvc": {"exploitation": "none"}})
        self.assertEqual(p, "P3"); self.assertIn("EPSS", desc)

    def test_exploracao_ransomware_divergencia(self):
        self.assertEqual(self.p(cvss=6.1, kev=True), "P2")
        self.assertEqual(self.p(cvss=7.2, kev=True, ransomware="Known"), "P1")
        self.assertEqual(self.p(cvss=5.3, pct=0.97, ssvc={"exploitation": "none"}), "P2")
        self.assertEqual(self.p(cvss=7.5, pct=0.3, ssvc={"exploitation": "none"}), "P4")

    def test_exploracao_ausente_e_desconhecida(self):
        self.assertEqual(self.p(cvss=8.8, pct=0.1, ssvc={"automatable": "yes"}), "P3")
        self.assertEqual(self.p(cvss=8.8, pct=0.1, ssvc={"technical_impact": "total"}), "P3")
        p, _, _, desc, _ = prioridade({"cvss": 8.8, "pct": 0.1, "ssvc": {"automatable": "no"}})
        self.assertEqual(p, "P4"); self.assertIn("exploração (SSVC)", desc)
        p, _, _, desc, _ = prioridade({"cvss": 8.1, "ssvc": {"exploitation": "none"}})
        self.assertEqual(p, "P4"); self.assertIn("EPSS", desc)
        self.assertEqual(self.p(cvss=9.8, kev=True, ssvc={"exploitation": "active", "technical_impact": "total"}), "P2")


if __name__ == "__main__":
    unittest.main()
