"""Barreira de IPv4 × número de versão no caminho de referências de vulnerabilidades — regressão permanente.

Exceção estreita: um número a.b.c.d num slug do CAMINHO de vulns[].refs[].url só é versão quando, ao mesmo tempo,
(1) é igual a uma versão estruturada do MESMO registro, (2) está entre duas palavras do slug ("produto-1.2.3.4-desc")
e (3) não há contexto de rede no segmento nem no anterior. Host, parâmetros, fragmento, codificação e demais campos
continuam protegidos. Sem exceção por CVE, fabricante ou domínio.
"""
import contextlib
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

CFG = json.load(open(os.path.join(ROOT, "tests", "dados_publicos", "s044", "config_producao_20261224.json"), encoding="utf-8"))
VER = "45.33.32.156"           # número que é, ao mesmo tempo, versão estruturada do registro e IPv4 público válido
BASE = "https://advisories.example.org"


def registro(urls, versoes=(VER,), cve="CVE-2026-0100", **extra):
    v = {"cve": cve, "_src": "NIST NVD", "name": "n", "desc": "d", "refs": [{"url": u} for u in urls],
         "affected": [{"vendor": "Acme", "product": "Widget", "versions": [f"≤ {x}" for x in versoes]}]}
    v.update(extra)
    return v


def reprovado(vulns):
    d = {"schema_version": pp.SCHEMA_VERSION, "generated_at": "2026-12-30T00:00:00Z", "sources": {}, "news": [],
         "iocs": [], "vulns": vulns}
    with contextlib.redirect_stderr(io.StringIO()):
        return any("IPv4" in p for p in vp.check_data(d, CFG, ()))


class Positivos(unittest.TestCase):
    def test_slug_produto_versao_descricao(self):
        self.assertFalse(reprovado([registro([f"{BASE}/advisories/acme-widget-{VER}-privilege-escalation"])]))

    def test_sublinhado(self):
        self.assertFalse(reprovado([registro([f"{BASE}/kb/widget_{VER}_release_notes"])]))

    def test_versao_vinda_de_rem_estruturado(self):
        v = registro([f"{BASE}/advisories/widget-{VER}-fix"], versoes=())
        v["rem"] = {"acao": {"versoes": [{"produto": "Widget", "versao": VER}]}}
        self.assertFalse(reprovado([v]))

    def test_excecoes_existentes_preservadas(self):
        self.assertFalse(reprovado([registro(["https://github.com/acme/widget/releases/tag/v5.4.3.16"], versoes=())]))


class Negativos(unittest.TestCase):
    def test_versao_nao_pertence_ao_registro(self):
        self.assertTrue(reprovado([registro([f"{BASE}/advisories/widget-{VER}-rce"], versoes=("1.2.3.4",))]))

    def test_versao_de_outro_registro_nao_vale(self):
        a = registro([], cve="CVE-2026-0101")
        b = registro([f"{BASE}/advisories/widget-{VER}-rce"], versoes=(), cve="CVE-2026-0102")
        self.assertTrue(reprovado([a, b]))

    def test_coincide_com_versao_mas_contexto_de_rede(self):
        for u in (f"{BASE}/ioc/widget-{VER}-c2-server", f"{BASE}/reports/blocklist-{VER}-host",
                  f"{BASE}/ip/widget-{VER}-scan", f"{BASE}/advisories/widget-{VER}-dns-gateway",
                  f"{BASE}/network/widget-{VER}-notes", f"{BASE}/advisories/proxy-{VER}-port"):
            with self.subTest(u=u):
                self.assertTrue(reprovado([registro([u])]))

    def test_sem_contexto_de_versao(self):
        for u in (f"{BASE}/{VER}/", f"{BASE}/advisories/widget-{VER}", f"{BASE}/advisories/{VER}-widget",
                  f"{BASE}/advisories/widget-{VER}-", f"{BASE}/advisories/widget~{VER}~fix", f"{BASE}/a/9-{VER}-b"):
            with self.subTest(u=u):
                self.assertTrue(reprovado([registro([u])]))

    def test_host_parametro_fragmento(self):
        for u in (f"http://{VER}/advisories/widget-{VER}-fix", f"{BASE}/advisories/widget-1-fix?h={VER}",
                  f"{BASE}/advisories/widget-1-fix#{VER}", f"http://{VER}:8080/x"):
            with self.subTest(u=u):
                self.assertTrue(reprovado([registro([u])]))

    def test_codificacao_nao_contorna(self):
        enc = VER.replace(".", "%2E")
        for u in (f"{BASE}/advisories/widget-{enc}-fix",                    # versão codificada: sem exceção
                  f"{BASE}/ioc/%34%35.33.32.156/",                          # IP codificado no caminho
                  f"{BASE}/x?h=%34%35.33.32.156",                           # IP codificado no parâmetro
                  f"{BASE}/x#%34%35.33.32.156",                             # IP codificado no fragmento
                  f"{BASE}/advisories/widget-{VER}-%2525zz-fix",            # codificação residual (dupla/tripla)
                  f"{BASE}/advisories/widget-{VER}-%ff-fix"):               # malformado
            with self.subTest(u=u):
                self.assertTrue(reprovado([registro([u])]))

    def test_excecao_restrita_a_refs(self):
        u = f"{BASE}/advisories/widget-{VER}-fix"
        v = registro([])
        v["rem"] = {"acao": {"versoes": [{"produto": "Widget", "versao": VER}], "patch": [u]}}
        self.assertTrue(reprovado([v]))                                     # URL de remediação: sem a exceção
        self.assertTrue(reprovado([registro([], product=f"Widget {VER}")]))  # outro campo: sem exceção


class SemExcecaoEspecifica(unittest.TestCase):
    def test_codigo_sem_cve_fabricante_ou_dominio(self):
        src = open(os.path.join(ROOT, "ops", "verify_public.py"), encoding="utf-8").read().lower()
        for termo in ("cve-2026-160797", "vulncheck", "wordpress", "simple-client-dashboard"):
            self.assertNotIn(termo, src)


class Diagnostico(unittest.TestCase):
    def test_regra_e_geracao(self):
        d = {"schema_version": pp.SCHEMA_VERSION, "generated_at": "2026-12-30T00:00:00Z", "sources": {}, "news": [],
             "iocs": [], "run": {"generation_id": "20261230T010000Z-1-1"},
             "vulns": [registro([f"{BASE}/advisories/widget-{VER}-rce"], versoes=())]}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            vp.check_data(d, CFG, ())
        diag = json.loads(err.getvalue().split("diagnostico_ipv4: ", 1)[1])
        self.assertEqual(diag["regra"], "data.json/ipv4-fora-de-iocs")
        self.assertEqual(diag["geracao"], "20261230T010000Z-1-1")
        self.assertEqual(diag["localizacoes"][0]["campo"], "vulns[0].refs[0].url")
        self.assertNotIn(VER, err.getvalue())


class CondicoesRevisaoConjunta(unittest.TestCase):
    def test_nunca_substring_de_token_maior(self):
        # a exceção só neutraliza o número inteiro, delimitado no segmento; como parte de token maior nunca é usada
        for seg in (f"widget-x{VER}-fix", f"widget-{VER}x-fix", f"widget-1{VER}-fix", f"widget-{VER}9-fix",
                    f"widget-{VER}.1-fix", f"widget-9.{VER}-fix", f"widget{VER}-fix", f"widget-{VER}fix"):
            with self.subTest(seg=seg):
                uso = []
                self.assertEqual(vp._slug_versao_do_registro(seg, "advisories", frozenset({VER}), uso), seg)
                self.assertEqual(uso, [])
        # e o que ainda for endereço continua reprovando
        for u in (f"{BASE}/advisories/widget-x{VER}-fix", f"{BASE}/advisories/widget-{VER}x-fix"):
            with self.subTest(u=u):
                self.assertTrue(reprovado([registro([u])]))

    def test_cada_ocorrencia_validada_individualmente(self):
        for u in (f"{BASE}/advisories/widget-{VER}-fix/report-8.8.4.4-notes",      # versão + endereço em outro segmento
                  f"{BASE}/advisories/widget-{VER}-to-8.8.4.4-fix",                # versão + endereço no mesmo segmento
                  f"{BASE}/advisories/widget-{VER}-fix?x=8.8.4.4"):                # versão + endereço no parâmetro
            with self.subTest(u=u):
                self.assertTrue(reprovado([registro([u])]))
        self.assertFalse(reprovado([registro([f"{BASE}/advisories/widget-{VER}-to-1.2.3.4-fix"], versoes=(VER, "1.2.3.4"))]))

    def test_isolamento_entre_registros(self):
        a = registro([f"{BASE}/advisories/widget-{VER}-fix"], cve="CVE-2026-0201")                        # versão própria
        b = registro([f"{BASE}/advisories/widget-{VER}-fix"], versoes=("9.9.9.1",), cve="CVE-2026-0202")  # versão alheia
        self.assertFalse(reprovado([a]))
        self.assertTrue(reprovado([a, b]))
        self.assertTrue(reprovado([b, a]))

    def test_uso_da_excecao_auditado_sem_valor(self):
        d = {"schema_version": pp.SCHEMA_VERSION, "generated_at": "2026-12-30T00:00:00Z", "sources": {}, "news": [],
             "iocs": [], "run": {"generation_id": "20261230T010000Z-1-1"},
             "vulns": [registro([f"{BASE}/advisories/widget-{VER}-fix", f"{BASE}/x"], cve="CVE-2026-0301")]}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            probs = vp.check_data(d, CFG, ())
        self.assertFalse([p for p in probs if "IPv4" in p])
        aud = json.loads(err.getvalue().split("excecao_versao_referencia: ", 1)[1].splitlines()[0])
        self.assertEqual(aud["regra"], "refs/versao-do-registro")
        self.assertEqual(aud["usos"], 1)
        self.assertEqual(aud["geracao"], "20261230T010000Z-1-1")
        self.assertEqual(aud["itens"], [{"regra": "refs/versao-do-registro", "cve": "CVE-2026-0301",
                                         "campo": "vulns[0].refs[0].url", "usos": 1}])
        for proibido in (VER, "advisories", "widget", BASE, "sha"):
            self.assertNotIn(proibido, err.getvalue())

    def test_sem_uso_sem_auditoria(self):
        d = {"schema_version": pp.SCHEMA_VERSION, "generated_at": "2026-12-30T00:00:00Z", "sources": {}, "news": [],
             "iocs": [], "vulns": [registro([f"{BASE}/x"])]}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            vp.check_data(d, CFG, ())
        self.assertNotIn("excecao_versao_referencia", err.getvalue())


class SomenteCamposDeVersao(unittest.TestCase):
    """Só campos com semântica de versão justificam a exceção; correspondência exata do valor inteiro."""
    URL = f"{BASE}/advisories/widget-{VER}-fix"

    def com_affected(self, **campos):
        a = {"vendor": "Acme", "product": "Widget", "versions": ["≤ 1.0"]}
        a.update(campos)
        v = registro([self.URL], versoes=())
        v["affected"] = [a]
        return v

    def test_numero_so_em_product(self):
        self.assertTrue(reprovado([self.com_affected(product=f"Widget {VER}")]))

    def test_numero_so_em_vendor(self):
        self.assertTrue(reprovado([self.com_affected(vendor=f"Acme {VER}")]))

    def test_prefixo_de_versao_com_sufixo(self):
        for t in (f"≤ {VER}-beta", f"= {VER}rc1", f"< {VER}.1", f"= v{VER}", f"≤ {VER} (build 7)", f"até {VER}"):
            with self.subTest(t=t):
                self.assertTrue(reprovado([self.com_affected(versions=[t])]))

    def test_demais_campos_sem_semantica_de_versao(self):
        for campo in ("package", "ecosystem", "default_status", "source", "confidence", "versions_from"):
            with self.subTest(campo=campo):
                self.assertTrue(reprovado([self.com_affected(**{campo: f"x {VER}"})]))
        self.assertTrue(reprovado([self.com_affected(sources=[f"CNA {VER}"])]))
        self.assertTrue(reprovado([self.com_affected(platforms=[f"os {VER}"])]))

    def test_cpe_so_pelo_componente_de_versao(self):
        self.assertFalse(reprovado([self.com_affected(cpes=[f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*:*"])]))
        v = registro([self.URL], versoes=()); v["cpe"] = [f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*:*"]
        self.assertFalse(reprovado([v]))
        for c in (f"cpe:2.3:a:{VER}:widget:*:*:*:*:*:*:*:*", f"cpe:2.3:a:acme:{VER}:*:*:*:*:*:*:*:*",
                  f"cpe:2.3:a:acme:widget:*:{VER}:*:*:*:*:*:*", f"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:{VER}",
                  f"cpe:2.3:a:acme:widget:{VER}-beta:*:*:*:*:*:*:*", f"cpe:/a:acme:widget:{VER}"):
            with self.subTest(c=c):
                self.assertTrue(reprovado([self.com_affected(cpes=[c])]))

    def test_cpe_com_exatamente_13_componentes(self):
        ok = f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*:*"
        self.assertFalse(reprovado([self.com_affected(cpes=[ok])]))
        self.assertFalse(reprovado([self.com_affected(cpes=[f"cpe:2.3:a:ac\\:me:widget:{VER}:*:*:*:*:*:*:*"])]))  # escape respeitado
        for c in (f"cpe:2.3:a:acme:widget:{VER}",                               # truncado (6)
                  f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*",                   # truncado (12)
                  f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*:*:*",               # excedente (14)
                  f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*:*\\",             # escape final incompleto
                  f"cpe:2.3:a:acme:widget:{VER}:*:*:*:*:*:*:\\"):             # escape final incompleto (13 partes)
            with self.subTest(c=c):
                self.assertTrue(reprovado([self.com_affected(cpes=[c])]))
                v = registro([self.URL], versoes=()); v["cpe"] = [c]
                self.assertTrue(reprovado([v]))

    def test_faixas_reconhecidas(self):
        for t in (f"= {VER}", f"≤ {VER}", f"< {VER}", f"≥ 1.0 e < {VER}", f"> {VER} e ≤ 9.9"):
            with self.subTest(t=t):
                self.assertFalse(reprovado([self.com_affected(versions=[t])]))
        self.assertFalse(reprovado([self.com_affected(fixed=[f"corrigida em {VER}"])]))
        self.assertFalse(reprovado([self.com_affected(versions_alt={"NVD": [f"≤ {VER}"]})]))

    def test_rem_rejeitadas_e_conflitos_sem_autoridade(self):
        for rem in ({"rejeitadas": [{"versao": VER}]}, {"conflitos": [{"cna": VER, "adp": VER}]}):
            with self.subTest(rem=list(rem)):
                v = registro([self.URL], versoes=()); v["rem"] = rem
                self.assertTrue(reprovado([v]))

    def test_rem_estruturado_com_autoridade(self):
        v = registro([self.URL], versoes=())
        v["rem"] = {"produtos": [{"produto": "Widget", "familias": [{"f": "x", "itens": [{"c": "limite_exclusivo", "v": VER}]}]}]}
        self.assertFalse(reprovado([v]))


if __name__ == "__main__":
    unittest.main()
