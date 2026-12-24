"""Sprint 04.4 — integração da remediação no pipeline, com a funcionalidade DESLIGADA por padrão.

1. Desligada (`publication.remediacao` ausente ou false): data.json, status.json e chamadas de rede idênticos.
2. Ligada: cada CVE com registro recebe `rem` sanitizado; mesmas chamadas externas; barreiras públicas aprovam.
3. Dados incompletos e registros antigos sem `_rem` em cache: sem quebra; relidos dentro da cota.
4. Configuração de produção: única diferença admitida para ativar é `publication.remediacao`.
"""
import copy
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "collector"))
sys.path.insert(0, ROOT)
from pipeline_fakes import NOW, FakeNet, Resp, cfg_base  # noqa: E402

import public_policy as pp  # noqa: E402
from pipeline import cve_enrich as ce  # noqa: E402
from pipeline import remediacao as rm  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402

DOCS = os.path.join(ROOT, "docs")
FX = os.path.join(ROOT, "tests", "dados_publicos", "s044")
FIXTURES = ["CVE-2026-138442", "CVE-2026-103406", "CVE-2026-145717", "CVE-2026-0342", "CVE-2022-1884"]
CVELIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/"


def registro_para(cve, i):
    with open(os.path.join(FX, FIXTURES[i % len(FIXTURES)] + ".json"), encoding="utf-8") as f:
        r = json.load(f)
    r["cveMetadata"]["cveId"] = cve
    return r


def rota_cvelist(req):
    cve = re.search(r"(CVE-\d{4}-\d+)\.json", req.full_url).group(1)
    return Resp(registro_para(cve, int(cve[-1])))


def cfg(rem=None):
    c = cfg_base()
    c["publication"]["sources"]["CVE Program"] = {"mode": "full"}
    c["publication"]["prioritization"] = "v1"
    if rem is not None:
        c["publication"]["remediacao"] = rem
    return c


def gerar(c):
    d = tempfile.mkdtemp()
    st, out, hist = (os.path.join(d, x) for x in ("state", "out", "hist"))
    net = FakeNet(overrides={CVELIST: rota_cvelist})
    R.generate(c, DOCS, st, out, hist, now=NOW, fetcher=Fetcher(opener=net, sleep=lambda s: None),
               trigger="schedule", run_id="1", force=True)
    data = json.load(open(os.path.join(out, "data.json"), encoding="utf-8"))
    status = json.load(open(os.path.join(out, "status.json"), encoding="utf-8"))
    shutil.rmtree(d, ignore_errors=True)
    return data, status, net.calls


class Desligada(unittest.TestCase):
    def test_ausente_e_false_identicos_e_sem_rem(self):
        d0, s0, c0 = gerar(cfg())
        d1, s1, c1 = gerar(cfg(False))
        self.assertEqual(d0, d1)
        self.assertEqual(c0, c1)
        s0.pop("run", None); s1.pop("run", None)
        self.assertEqual(s0, s1)
        self.assertTrue(any("cvelistV5" in u for u in c0))
        self.assertFalse(any("rem" in v for v in d0["vulns"]))
        self.assertNotIn("remediacao", d0.get("presentation") or {})

    def test_extrair_sem_flag_inalterado(self):
        r = registro_para("CVE-2026-138442", 0)
        self.assertEqual(ce.extrair(r), ce._extrair(r))
        self.assertNotIn("_rem", ce.extrair(r))


class Ligada(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d0, _, cls.c0 = gerar(cfg())
        cls.d1, cls.s1, cls.c1 = gerar(cfg(True))

    def test_mesmas_chamadas_externas(self):
        self.assertEqual(self.c0, self.c1)

    def test_rem_presente_e_sanitizado(self):
        com = [v for v in self.d1["vulns"] if "rem" in v]
        self.assertTrue(com)
        self.assertEqual(self.d1["presentation"]["remediacao"], "v1")
        for v in com:
            self.assertEqual(v["rem"]["v"], 1)
            self.assertTrue(set(v["rem"]["status"]) <= set(rm.STATUS))
            self.assertEqual(rm.sanitizar_publico(v["rem"], pp.safe_url), v["rem"])   # idempotente

    def test_demais_campos_inalterados(self):
        sem = lambda d: [{k: x for k, x in v.items() if k != "rem"} for v in d["vulns"]]
        self.assertEqual(sem(self.d0), sem(self.d1))
        self.assertEqual({k: x for k, x in self.d0.items() if k not in ("vulns", "presentation")},
                         {k: x for k, x in self.d1.items() if k not in ("vulns", "presentation")})

    def test_barreira_publica(self):
        pp.assert_public_safe(self.d1)
        txt = json.dumps([v["rem"] for v in self.d1["vulns"] if "rem" in v], ensure_ascii=False)   # o que a remediação acrescenta
        sys.path.insert(0, os.path.join(ROOT, "ops"))
        try:
            import varredura_publica as vp       # mesmos termos proibidos da varredura da distribuição pública
        except ImportError:                      # a varredura é ferramenta privada; na distribuição, a barreira é o CI
            self.skipTest("varredura_publica disponível só no ambiente privado")
        for classe, padroes in vp.TERMOS.items():
            for pad in padroes:
                self.assertIsNone(re.search(pad, txt), (classe, pad))

    def test_servicenow_preservado_no_pipeline(self):
        sn = [v for v in self.d1["vulns"] if v.get("rem") and v["rem"]["origem"]["cna"] == "SN"]
        self.assertTrue(sn)
        fam = {f["f"]: len(f["itens"]) for f in sn[0]["rem"]["produtos"][0]["familias"]}
        self.assertEqual(fam, {"Yokohama": 1, "Zurich": 4, "Australia": 5, "Brazil": 2})
        self.assertEqual(sn[0]["rem"]["status"], ["nao_informado"])
        self.assertEqual(sn[0]["rem"]["acao"]["versoes"], [])


class DadosIncompletos(unittest.TestCase):
    def test_sanitizador_tolera_ausencias_e_lixo(self):
        self.assertIsNone(rm.sanitizar_publico(None, pp.safe_url))
        self.assertIsNone(rm.sanitizar_publico({"v": 99}, pp.safe_url))
        m = rm.sanitizar_publico({"v": 1, "status": ["patch", "inventado"], "acao": {"patch": ["javascript:alert(1)", "https://a.example/p"]},
                                  "produtos": [{"familias": [{"itens": [{"c": "categoria-falsa"}]}]}]}, pp.safe_url)
        self.assertEqual(m["status"], ["patch"])
        self.assertEqual(m["acao"]["patch"], ["https://a.example/p"])
        self.assertEqual(m["produtos"][0]["familias"][0]["itens"][0]["c"], "indeterminada")

    def test_registro_sem_cna_e_compactar(self):
        self.assertIsNone(rm.compactar({}))
        self.assertIsNone(rm.compactar({"containers": {}}))

    def test_cache_antigo_sem_rem_e_relido(self):
        r = registro_para("CVE-2026-90001", 1)
        antigo = {"CVE-2026-90001": {"at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "rec": ce.extrair(r)}}
        lidos = []
        out, cache, st = ce.fetch_records(lambda u: lidos.append(u) or r, ["CVE-2026-90001"], prev=antigo, now=NOW)
        self.assertEqual(lidos, [])                              # desligada: cache válido reaproveitado
        out, cache, st = ce.fetch_records(lambda u: lidos.append(u) or r, ["CVE-2026-90001"], prev=antigo, now=NOW,
                                          remediacao=True)
        self.assertEqual(len(lidos), 1)                          # ligada: relido para obter `_rem`
        self.assertIn("_rem", out["CVE-2026-90001"])


class BarreiraIPv4Rem(unittest.TestCase):
    """política pública: só os campos ESTRUTURADOS de versão ficam fora; textos são varridos pela regra de versão × IPv4."""

    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, "ops"))
        import verify_public as vp
        self.vp = vp
        self.cfg = json.load(open(os.path.join(FX, "config_producao_20261224.json"), encoding="utf-8"))

    def dados(self, rem):
        return {"schema_version": pp.SCHEMA_VERSION, "generated_at": "2026-12-24T09:00:00Z", "sources": {}, "news": [], "iocs": [],
                "vulns": [{"cve": "CVE-2026-0001", "_src": "CISA KEV", "rem": rem}]}

    def base(self):
        return {"v": 1, "status": ["versao"], "acao": {"versoes": [{"produto": "X", "familia": "2.0", "versao": "2.0.50727.9192"}],
                "patch": ["https://vendor.example/kb/v10.2.18.16/patch"], "boletim": [], "mitigacoes": [], "divergencias": []},
                "produtos": [{"produto": "X", "familias": [{"f": "2.0", "itens": [{"c": "limite_exclusivo", "v": "2.0.50727.9192"}]}]}],
                "textos": [{"campo": "solutions", "texto": "Upgrade to 17.5.1.11 or above."}]}

    def ips(self, rem):
        return [p for p in self.vp.check_data(self.dados(rem), self.cfg, ()) if "IPv4" in p]

    def test_versoes_e_texto_nao_disparam(self):
        self.assertEqual(self.ips(self.base()), [])

    def test_host_ip_na_url_dispara(self):
        r = self.base(); r["acao"]["patch"] = ["https://8.8.8.8/patch"]
        self.assertTrue(self.ips(r))

    def test_caminho_sem_contexto_de_versao_dispara_como_em_refs(self):
        r = self.base(); r["acao"]["boletim"] = ["https://vendor.example/kb/10.2.18.16/patch"]
        self.assertTrue(self.ips(r))

    def test_ip_em_produto_ou_motivo_dispara(self):
        r = self.base(); r["produtos"][0]["produto"] = "Gateway 9.9.9.9"
        self.assertTrue(self.ips(r))
        r = self.base(); r["rejeitadas"] = [{"versao": "1.2.3.4", "motivo": "ver 8.8.4.4"}]
        self.assertTrue(self.ips(r))


    # ── política pública: endereços em campos de texto ──
    def test_ip_em_texto_de_orientacao_dispara(self):
        r = self.base(); r["textos"] = [{"campo": "solutions", "texto": "Upgrade to 2.0 and block 10.20.30.40 at the edge."}]
        self.assertTrue(self.ips(r))

    def test_ip_em_mitigacao_dispara(self):
        r = self.base(); r["acao"]["mitigacoes"] = [{"texto": "Restrict management access to 172.16.8.9 only.", "oficial": True}]
        self.assertTrue(self.ips(r))

    def test_ip_em_detalhe_dispara(self):
        r = self.base(); r["acao"]["versoes"][0]["detalhe"] = "hosts 192.168.10.5"
        self.assertTrue(self.ips(r))
        r = self.base(); r["produtos"][0]["familias"][0]["itens"][0]["d"] = "gateway 8.8.4.4"
        self.assertTrue(self.ips(r))

    def test_versoes_legitimas_em_texto_nao_disparam(self):
        for t in ("Upgrade to 17.5.1.11 or above.", "Affected versions 8.6.1.0 through 8.6.2.2.", "Fixed in v10.2.0.1.",
                  "Install 8.6.1.0-h3 and 8.6.2.2.", "Version 1.2.3.4, 1.2.3.5 and 1.2.3.6 are fixed.",
                  "Atualize para a versão 2.1.0.3.", "See https://x.example/fix?release=12.1.1.4&platform=All"):
            r = self.base(); r["textos"] = [{"campo": "solutions", "texto": t}]
            r["acao"]["mitigacoes"] = [{"texto": t, "oficial": True}]
            self.assertEqual(self.ips(r), [], t)

    def test_ambiguo_e_tratado_como_endereco(self):
        r = self.base(); r["textos"] = [{"campo": "solutions", "texto": "Upgrading to IBM Concert Software 3.0.1.1 is advised."}]
        self.assertTrue(self.ips(r))

    def test_redes_de_documentacao_nao_disparam(self):
        r = self.base(); r["textos"] = [{"campo": "solutions", "texto": "Block 192.0.2.10 and 203.0.113.7."}]
        self.assertEqual(self.ips(r), [])

    def test_sanitizador_suprime_so_o_campo_e_registra(self):
        from pipeline.remediacao import compactar, sanitizar_publico
        rec = cna_registro("Upgrade to 2.0.1. Then block 10.20.30.40 at the firewall.")
        pub = sanitizar_publico(compactar(rec), pp.safe_url, pp.ipv4_nao_versao)
        self.assertIsNone(pub["textos"][0]["texto"])
        self.assertEqual(pub["suprimidos"][0]["campo"], "textos[0].texto")
        self.assertNotIn("10.20.30.40", json.dumps(pub))
        self.assertEqual(self.ips(pub), [])                  # o resto do rem é publicável
        self.assertIn("versao", pub["status"])               # a classificação continua

    def test_sem_supressao_quando_so_ha_versoes(self):
        from pipeline.remediacao import compactar, sanitizar_publico
        pub = sanitizar_publico(compactar(cna_registro("Upgrade to 8.6.2.2 or later.")), pp.safe_url, pp.ipv4_nao_versao)
        self.assertNotIn("suprimidos", pub)
        self.assertEqual(pub["textos"][0]["texto"], "Upgrade to 8.6.2.2 or later.")


def cna_registro(texto):
    return {"cveMetadata": {"cveId": "CVE-2026-0001", "dateUpdated": "2026-12-24T00:00:00Z"},
            "containers": {"cna": {"providerMetadata": {"shortName": "acme"},
                                   "affected": [{"vendor": "Acme", "product": "Widget", "defaultStatus": "unaffected",
                                                 "versions": [{"version": "0", "lessThan": "2.0.1", "status": "affected", "versionType": "semver"}]}],
                                   "solutions": [{"lang": "en", "value": texto}]}}}

class ConfiguracaoProducao(unittest.TestCase):
    def test_ativacao_e_uma_chave_isolada(self):
        prod = json.load(open(os.path.join(FX, "config_producao_20261224.json"), encoding="utf-8"))
        self.assertNotIn("remediacao", prod["publication"])     # produção atual: desligada por ausência
        ligado = copy.deepcopy(prod)
        ligado["publication"]["remediacao"] = True
        dif = [k for k in set(prod["publication"]) | set(ligado["publication"])
               if prod["publication"].get(k) != ligado["publication"].get(k)]
        self.assertEqual(dif, ["remediacao"])


if __name__ == "__main__":
    unittest.main()
