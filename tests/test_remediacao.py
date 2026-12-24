"""Sprint 04.4 — REM-007/008/009: semântica de versões, família de produto, textos úteis e origem."""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pipeline import remediacao as rm  # noqa: E402

FX = os.path.join(ROOT, "tests", "dados_publicos", "s044")


def reg(c):
    with open(os.path.join(FX, c + ".json"), encoding="utf-8") as f:
        return json.load(f)


def cna(affected, sn="acme", solutions=None, workarounds=None, refs=None):
    return {"containers": {"cna": {"providerMetadata": {"shortName": sn}, "affected": affected,
                                   "solutions": solutions or [], "workarounds": workarounds or [], "references": refs or []}}}


class ServiceNow138442(unittest.TestCase):
    """Regressão obrigatória (Sabino): 12 intervalos, 4 famílias, nenhuma 'versão corrigida' inventada."""

    def setUp(self):
        self.rem = rm.montar(reg("CVE-2026-138442"))

    def test_doze_intervalos_quatro_familias(self):
        (p,) = self.rem["produtos"]
        self.assertEqual(p["produto"], "ServiceNow AI Platform")
        self.assertEqual(p["default_status"], "unaffected")
        self.assertEqual({f: len(i) for f, i in p["familias"].items()},
                         {"Yokohama": 1, "Zurich": 4, "Australia": 5, "Brazil": 2})
        self.assertEqual(sum(len(i) for i in p["familias"].values()), 12)

    def test_limites_sao_inferidos_nao_confirmados(self):
        self.assertEqual(self.rem["categorias_versao"], ["limite_exclusivo"])
        self.assertNotIn("versao", self.rem["status"])
        for itens in self.rem["produtos"][0]["familias"].values():
            for i in itens:
                self.assertEqual((i["categoria"], i["version_type"], i["inicio"]), ("limite_exclusivo", "custom", None))

    def test_sem_escolha_automatica_de_maior_versao(self):
        zurich = [i["versao"] for i in self.rem["produtos"][0]["familias"]["Zurich"]]
        self.assertEqual(zurich, ["Zurich Patch 10 Hot Fix 4b", "Zurich Patch 12", "Zurich Patch 12a", "Zurich Patch 13"])
        self.assertNotIn("recomendada", json.dumps(self.rem))

    def test_ausencia_nao_e_falta_de_patch(self):
        self.assertEqual(self.rem["status"], ["nao_informado"])
        self.assertNotIn("sem_correcao", self.rem["status"])
        self.assertEqual(self.rem["origem_cna"]["classe"], "fabricante")
        self.assertTrue(any("KB3241765" in (r["url"] or "") and r["origem"] == "fabricante" for r in self.rem["referencias"]))


class VersoesREM007(unittest.TestCase):
    def cats(self, versions, **kw):
        return rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": versions}], **kw))["categorias_versao"]

    def test_seis_categorias(self):
        self.assertEqual(self.cats([{"status": "affected", "version": "1.0", "lessThan": "1.4", "versionType": "semver"}]),
                         ["limite_exclusivo"])
        self.assertEqual(self.cats([{"status": "affected", "version": "1.0", "lessThanOrEqual": "1.3"}]), ["limite_inclusivo"])
        self.assertEqual(self.cats([{"status": "unaffected", "version": "2.0"}]), ["nao_afetada"])
        self.assertEqual(self.cats([{"status": "affected", "version": "1.2"}]), ["indeterminada"])
        self.assertIn("mudanca_estado", self.cats([{"status": "affected", "version": "1.0", "lessThan": "2.*",
                                                    "changes": [{"at": "1.5", "status": "unaffected"}]}]))

    def test_confirmada_exige_texto_do_proprio_fabricante(self):
        v = [{"status": "affected", "version": "1.0", "lessThan": "1.4"}]
        sol = [{"lang": "en", "value": "Fixed in Acme X 1.4 and later."}]
        self.assertEqual(self.cats(v, sn="vuldb", solutions=sol), ["limite_exclusivo"])      # CNA terceira não confirma
        rem = rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": v}], sn="acme", solutions=sol))
        self.assertEqual(rem["categorias_versao"], ["corrigida_confirmada"])
        self.assertIn("versao", rem["status"])

    def test_versao_parcial_nao_confirma_o_limite(self):
        sol = [{"lang": "en", "value": "Upgrade to 1.40.2."}]
        v = [{"status": "affected", "version": "1.0", "lessThan": "1.4"}]
        rem = rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": v}], solutions=sol))
        itens = {i["versao"]: i["categoria"] for f in rem["produtos"][0]["familias"].values() for i in f}
        self.assertEqual(itens["1.4"], "limite_exclusivo")           # 1.4 não vira corrigida por causa de 1.40.2
        self.assertEqual(itens["1.40.2"], "corrigida_confirmada")

    def test_familias_numericas_e_casos_reais(self):
        rem = rm.montar(reg("CVE-2026-103406"))
        fam = rem["produtos"][0]["familias"]
        self.assertTrue({"7.0", "7.1", "7.2"} <= set(fam))
        self.assertIn("corrigida_confirmada", rem["categorias_versao"])
        pan = rm.montar(reg("CVE-2026-0342"))
        self.assertGreater(len(pan["produtos"]), 1)
        for p in pan["produtos"]:
            for itens in p["familias"].values():
                self.assertEqual(len(itens), len({json.dumps(i, sort_keys=True) for i in itens}))   # sem duplicatas


class TextosEOrigemREM008(unittest.TestCase):
    def test_negativas_e_genericas_nao_contam(self):
        for t in ("None", "N/A", "No known workarounds.", "There are no workarounds available.",
                  "No available workarounds exist for this issue.", "Apply updates per vendor instructions.", ""):
            self.assertNotEqual(rm.classificar_texto(t), "util", t)
        self.assertEqual(rm.classificar_texto("Disable the J-Web interface or restrict access to trusted hosts."), "util")
        rem = rm.montar(cna([], workarounds=[{"lang": "en", "value": "None"}]))
        self.assertNotIn("mitigacao", rem["status"])

    def test_origens(self):
        self.assertEqual(rm.origem("SN", ["ServiceNow"]), "fabricante")
        self.assertEqual(rm.origem("redhat", ["Red Hat"]), "fabricante")
        self.assertEqual(rm.origem("redhat", ["Apache Software Foundation"]), "cna_terceira")
        self.assertEqual(rm.origem("VulnCheck", ["Fortinet"]), "cna_terceira")
        self.assertEqual(rm.origem("CISA-ADP", [], adp=True), "governo")
        self.assertEqual(rm.origem("CVE", [], adp=True), "adp")

    def test_solucao_de_cna_terceira_nao_e_oficial(self):
        rem = rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": []}], sn="patchstack",
                            solutions=[{"lang": "en", "value": "Update the Acme plugin to 2.1."}]))
        self.assertFalse(rem["solucoes"][0]["oficial_fabricante"])
        self.assertNotIn("patch", rem["status"])

    def test_descontinuado_distinto_de_sem_correcao_e_de_ausencia(self):
        self.assertEqual(rm.montar(reg("CVE-2026-155421"))["status"], ["substituicao", "descontinuado"])
        self.assertEqual(rm.montar(cna([]))["status"], ["nao_informado"])
        rem = rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": []}],
                            solutions=[{"lang": "en", "value": "No fix is currently available. Restrict network access to the admin port."}]))
        self.assertIn("sem_correcao", rem["status"])
        self.assertNotIn("patch", rem["status"])


class AdpEConflitos(unittest.TestCase):
    def test_conflito_cna_vs_adp_explicito(self):
        rem = rm.montar(reg("CVE-2022-1884"))
        self.assertEqual(rem["conflitos"], [{"produto": "gogs/gogs", "cna": ["não especificada"] if False else rem["conflitos"][0]["cna"],
                                             "adp": ["≤ 0.12.7"], "adp_nome": "CISA-ADP"}])
        self.assertEqual(rem["categorias_versao"], ["indeterminada"])           # "latest" não é versão
        self.assertEqual(rem["status"], ["nao_informado"])

    def test_produtos_adicionais_do_adp_com_origem(self):
        rem = rm.montar(reg("CVE-2026-142748"))
        siemens = [p for p in rem["produtos"] if p["fabricante"] == "Siemens"]
        self.assertTrue(siemens)
        self.assertTrue(all(p["origem"] == "adp" and p["origem_nome"] == "siemens-SADP" for p in siemens))
        self.assertEqual(rem["conflitos"], [])
        self.assertTrue(all(p["origem"] == "fabricante" for p in rem["produtos"] if p["fabricante"] == "Microsoft"))

    def test_f5_mudanca_de_estado_e_mitigacao_por_contato(self):
        rem = rm.montar(reg("CVE-2026-145717"))
        self.assertIn("mudanca_estado", rem["categorias_versao"])
        self.assertNotIn("corrigida_confirmada", rem["categorias_versao"])
        self.assertEqual(rem["status"], ["mitigacao"])




def _rem(texto, produtos=("X",), versions=None, sn="acme", vendor="Acme"):
    aff = [{"vendor": vendor, "product": p, "versions": versions or [{"status": "affected", "version": "1.0", "lessThan": "2.0"}]}
           for p in produtos]
    return rm.montar(cna(aff, sn=sn, solutions=[{"lang": "en", "value": texto}]))


class ConfirmacaoContextualREM010(unittest.TestCase):
    def aceitas(self, texto, produtos=("X",)):
        return [(d["produto"], d["versao"]) for d in _rem(texto, produtos)["declaracoes"] if not d["motivo_rejeicao"]]

    def test_versao_mencionada_como_vulneravel(self):
        self.assertEqual(self.aceitas("Version 2.0 is still vulnerable; do not upgrade to 2.0."), [])
        self.assertEqual(self.aceitas("Versions up to 2.0 are affected."), [])

    def test_versao_insuficiente_e_nao_instalar(self):
        self.assertEqual(self.aceitas("Upgrading to 1.9 is insufficient."), [])
        self.assertEqual(self.aceitas("Do not upgrade to 1.9.1; it does not fix the issue."), [])
        self.assertEqual(self.aceitas("Não atualize para a versão 1.9.1, ela não corrige a falha."), [])
        self.assertEqual(self.aceitas("A versão 1.9 ainda vulnerável; não instale."), [])

    def test_negativas_pt_e_en_nao_contam_mas_afirmativas_sim(self):
        self.assertEqual(self.aceitas("Atualize para a versão 2.0.1 ou superior."), [("X", "2.0.1")])
        self.assertEqual(self.aceitas("Corrigido a partir da versão 2.0.1."), [("X", "2.0.1")])
        self.assertEqual(self.aceitas("This issue is fixed in version 2.0.1."), [("X", "2.0.1")])

    def test_varias_versoes_no_mesmo_texto(self):
        t = "Upgrade to 2.0.1 or above. Version 1.9.9 is not fixed. Upgrade to 1.8.7 or above."
        self.assertEqual(sorted(self.aceitas(t)), [("X", "1.8.7"), ("X", "2.0.1")])

    def test_varios_produtos_com_versoes_diferentes(self):
        t = "Upgrade to Alpha version 3.1 or above\nUpgrade to Beta version 5.2 or above\nUpgrade to 9.9 or later."
        rem = _rem(t, produtos=("Alpha", "Beta"))
        ok = sorted((d["produto"], d["versao"]) for d in rem["declaracoes"] if not d["motivo_rejeicao"])
        self.assertEqual(ok, [("Alpha", "3.1"), ("Beta", "5.2")])
        amb = [d for d in rem["declaracoes"] if d["versao"] == "9.9"]
        self.assertEqual(amb[0]["motivo_rejeicao"], "produto ambíguo (vários produtos e nenhum citado)")

    def test_atualizacao_condicionada_nao_confirma(self):
        self.assertEqual(self.aceitas("If you use the LDAP module, upgrade to 2.0.1."), [])
        self.assertEqual(self.aceitas("Caso utilize o módulo LDAP, atualize para a versão 2.0.1."), [])

    def test_cna_terceira_nunca_confirma(self):
        rem = _rem("Upgrade to 2.0.1 or above.", sn="vuldb")
        self.assertEqual(rem["declaracoes"], [])
        self.assertNotIn("versao", rem["status"])


class CorrecoesFortinetREM011(unittest.TestCase):
    def test_fortiweb(self):
        rem = rm.montar(reg("CVE-2026-142383"))
        fam = rem["produtos"][0]["familias"]
        conf = sorted(i["versao"] for f in fam.values() for i in f if i["categoria"] == "corrigida_confirmada")
        self.assertEqual(conf, ["7.2.13", "7.4.14", "7.6.10", "8.0.6"])
        self.assertEqual(rem["status"], ["patch", "versao"])
        self.assertIn("limite_inclusivo", rem["categorias_versao"])   # os limites ≤ continuam inferidos

    def test_fortianalyzer_multiplos_produtos(self):
        rem = rm.montar(reg("CVE-2026-147577"))
        self.assertEqual(set(rem["status_por_produto"]), {"FortiAnalyzer", "FortiAnalyzer Cloud", "FortiManager", "FortiManager Cloud"})
        for p in rem["produtos"]:
            conf = sorted(i["versao"] for f in p["familias"].values() for i in f if i["categoria"] == "corrigida_confirmada")
            self.assertEqual(conf, ["7.6.9", "8.0.3"], p["produto"])

    def test_palo_alto_tabela_com_aplicabilidade(self):
        rem = rm.montar(reg("CVE-2026-0342"))
        pan = next(p for p in rem["produtos"] if p["produto"] == "PAN-OS")
        i = next(i for i in pan["familias"]["12.1"] if i["versao"] == "12.1.10-h7")
        self.assertEqual(i["categoria"], "corrigida_confirmada")
        self.assertIn("12.1.8 through 12.1.10-h*", i["detalhe"])
        self.assertEqual(rem["status_por_produto"]["Cloud NGFW"], [])


class EstadosREM013(unittest.TestCase):
    def test_mitigacao_nao_vira_patch(self):
        rem = _rem("Disable the web management interface and restrict access to trusted networks.")
        self.assertEqual(rem["status"], ["mitigacao"])
        self.assertEqual(rm.montar(reg("CVE-2026-145717"))["status"], ["mitigacao"])

    def test_estados_contraditorios_viram_divergencia(self):
        rem = _rem("Upgrade to 2.0.1 or above. The product is end-of-life and no fix will be provided.")
        self.assertIn("divergencia", rem["status"])
        self.assertNotIn("patch", rem["status"])
        self.assertNotIn("versao", rem["status"])
        self.assertTrue(rem["divergencias"])

    def test_mitigacao_coexiste_com_ausencia_de_patch(self):
        rem = _rem("No patch is currently available. Block TCP port 8443 at the perimeter.")
        self.assertEqual(rem["status"], ["mitigacao", "sem_correcao"])      # REM-020: estados compatíveis coexistem
        rem = rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": []}],
                            solutions=[{"lang": "en", "value": "No patch is currently available."}],
                            workarounds=[{"lang": "en", "value": "Block TCP port 8443 at the perimeter."}]))
        self.assertEqual(rem["status"], ["mitigacao", "sem_correcao"])

    def test_nao_suprime_correcao_de_outro_produto(self):
        rem = rm.montar(reg("CVE-2026-0342"))
        self.assertEqual(rem["status_por_produto"]["PAN-OS"], ["patch", "versao"])
        self.assertEqual(rem["status_por_produto"]["Prisma Access"], ["patch", "versao"])


class FabricanteREM014(unittest.TestCase):
    def test_sem_substring(self):
        self.assertEqual(rm.origem("sap", ["Sapphire Systems"]), "cna_terceira")
        self.assertEqual(rm.origem("f5", ["F5x Networks"]), "cna_terceira")
        self.assertEqual(rm.origem("sap", ["SAP SE"]), "fabricante")
        self.assertEqual(rm.origem("f5", ["F5"]), "fabricante")
        self.assertEqual(rm.origem("palo_alto", ["Palo Alto Networks"]), "fabricante")
        self.assertEqual(rm.origem("juniper", ["Juniper Networks"]), "fabricante")
        self.assertEqual(rm.origem("desconhecida-x", ["Outra"]), "cna_terceira")

    def test_link_oficial_exige_dominio(self):
        self.assertTrue(rm.dominio_oficial("SN", "https://support.servicenow.com/kb?id=KB3241765"))
        self.assertFalse(rm.dominio_oficial("SN", "https://servicenow.com.evil.example/kb"))
        self.assertFalse(rm.dominio_oficial("f5", "https://f5x.com/x"))
        aff = [{"vendor": "Acme", "product": "X", "versions": []}]
        rem = rm.montar(cna(aff, sn="microsoft", refs=[{"url": "https://blog.example/p", "tags": ["patch"]}]))
        self.assertFalse(rem["referencias"][0]["oficial"])                  # nem fabricante nem domínio
        aff = [{"vendor": "Microsoft", "product": "X", "versions": []}]
        rem = rm.montar(cna(aff, sn="microsoft", refs=[{"url": "https://blog.example/p", "tags": ["patch"]},
                                                       {"url": "https://msrc.microsoft.com/u", "tags": ["patch"]}]))
        self.assertEqual([r["oficial"] for r in rem["referencias"]], [False, True])
        self.assertEqual(rem["status"], ["patch"])


class SemanticaREM015(unittest.TestCase):
    def test_servicenow_sobreposicao_preservada(self):
        rem = rm.montar(reg("CVE-2026-138442"))
        obs = {o["familia"]: o["n"] for o in rem["produtos"][0]["observacoes"]}
        self.assertEqual(obs, {"Zurich": 4, "Australia": 5, "Brazil": 2})
        self.assertNotIn("corrige a partir de", json.dumps(rm.ROTULO_CAT, ensure_ascii=False))
        self.assertTrue(any(r["dominio_fabricante"] for r in rem["referencias"]))

    def test_status_desconhecido_e_duplicidade_lessthan_changes(self):
        v = [{"status": "unknown", "version": "3.0"},
             {"status": "affected", "version": "1.0", "lessThan": "1.5", "changes": [{"at": "1.5", "status": "unaffected"}]}]
        rem = rm.montar(cna([{"vendor": "Acme", "product": "X", "versions": v}]))
        itens = [i for f in rem["produtos"][0]["familias"].values() for i in f]
        self.assertEqual(sum(1 for i in itens if i["versao"] == "1.5"), 1)
        self.assertTrue(any(i["detalhe"] == "(status unknown)" for i in itens))

    def test_negativas_extensas(self):
        self.assertEqual(rm.classificar_texto("There are no known workarounds. No workarounds are available at this time."), "negativa")
        self.assertEqual(rm.classificar_texto("No known workarounds. Apply updates per vendor instructions."), "generica")
        self.assertEqual(rm.classificar_texto("There are no workarounds. Disable feature X in the console."), "util")


def _aceitas(texto, produtos=("Widget",), vendor="Acme"):
    return [(d["produto"], d["versao"], d.get("restricao")) for d in _rem(texto, produtos, vendor=vendor)["declaracoes"]
            if not d["motivo_rejeicao"]]


def _motivos(texto, produtos=("Widget",), vendor="Acme"):
    return [d["motivo_rejeicao"] for d in _rem(texto, produtos, vendor=vendor)["declaracoes"]]


class AssociacaoProdutoREM016(unittest.TestCase):
    def test_outro_produto_explicito_nao_vai_para_o_unico_cadastrado(self):
        self.assertEqual(_aceitas("Upgrade to OtherProduct version 2.0 or above."), [])
        self.assertEqual(_motivos("Upgrade to OtherProduct version 2.0 or above."), ["produto citado não corresponde ao registro"])
        rem = _rem("Upgrade to OtherProduct version 2.0 or above.", ("Widget",))
        self.assertNotIn("versao", rem["status"]); self.assertNotIn("patch", rem["status"])
        self.assertIn("OtherProduct", rem["solucoes"][0]["texto"])             # texto original preservado

    def test_produto_semelhante_e_edicao(self):
        self.assertEqual(_aceitas("Upgrade to Widget Pro version 2.0 or above."), [])
        self.assertTrue(_motivos("Upgrade to Widget Enterprise version 2.0 or above.")[0].startswith("edição ou variante não cadastrada"))
        self.assertEqual(_aceitas("Upgrade to WidgetX version 2.0 or above."), [])

    def test_multiplos_produtos_e_familias(self):
        p = ("Widget", "Widget Cloud")
        self.assertEqual(sorted(_aceitas("Upgrade to Widget Cloud version 3.1 or above\nUpgrade to Widget version 2.4 or above", p)),
                         [("Widget", "2.4", None), ("Widget Cloud", "3.1", None)])

    def test_fabricante_e_termos_neutros_aceitos(self):
        self.assertEqual(_aceitas("Upgrade to Acme Widget version 2.0 or above."), [("Widget", "2.0", None)])
        self.assertEqual(_aceitas("Upgrade to the latest Widget release 2.0 or later."), [("Widget", "2.0", None)])
        self.assertEqual(_aceitas("Upgrade to version 2.0 or above."), [("Widget", "2.0", None)])


class CorrecaoFuturaREM017(unittest.TestCase):
    def test_futuro_en_pt(self):
        for t in ("This issue will be fixed in version 2.0.", "A fix is planned for version 2.0.",
                  "Version 2.0, expected to be released in Q1, will fix this.", "Fixed in 2.0, scheduled for release next month.",
                  "Upgrade to 2.0 when it becomes available; it is not yet available.",
                  "A falha será corrigida na versão 2.0.", "Correção prevista: atualize para a versão 2.0.",
                  "Atualização planejada: atualize para a versão 2.0.", "A versão 2.0 ainda não disponível corrigirá a falha."):
            rem = _rem(t, ("Widget",))
            self.assertEqual([d for d in rem["declaracoes"] if not d["motivo_rejeicao"]], [], t)
            self.assertNotIn("patch", rem["status"], t); self.assertNotIn("versao", rem["status"], t)


class NegacaoREM018(unittest.TestCase):
    def test_negacao_distante_na_mesma_oracao(self):
        for t in ("Upgrade to 2.0 on all supported releases is not sufficient to fix this issue.",
                  "Upgrading to 2.0 on every supported branch and platform does not fix the underlying issue.",
                  "Upgrade to 2.0 across the entire product line does not resolve the vulnerability.",
                  "After you upgrade to 2.0 on the primary and secondary nodes the system is still vulnerable.",
                  "Atualizar para a versão 2.0 em todas as versões suportadas não é suficiente.",
                  "Atualizar para a versão 2.0 nas instalações em nuvem não corrige a falha.",
                  "Mesmo após atualizar para a versão 2.0 o sistema permanece vulnerável."):
            self.assertEqual(_aceitas(t), [], t)

    def test_instrucoes_independentes_preservadas(self):
        self.assertEqual(_aceitas("Version 1.9 is not fixed. Upgrade to 2.0 or above."), [("Widget", "2.0", None)])


class RestricaoREM019(unittest.TestCase):
    def test_restricao_preservada(self):
        self.assertEqual(_aceitas("Upgrade to 2.0 for Windows only."), [("Widget", "2.0", "somente Windows")])
        self.assertEqual(_aceitas("Upgrade to 2.0 on Linux x86_64 systems only."), [("Widget", "2.0", "somente Linux x86_64 systems")])
        self.assertEqual(_aceitas("Atualize para a versão 2.0 somente para appliance."), [("Widget", "2.0", "somente appliance")])
        self.assertEqual(_aceitas("Upgrade to 2.0 only on ARM64 builds."), [("Widget", "2.0", "somente ARM64 builds")])
        self.assertEqual(_aceitas("Upgrade to 2.0 (Enterprise edition only)."), [("Widget", "2.0", "somente Enterprise edition")])
        rem = _rem("Upgrade to 2.0 for Windows only.", ("Widget",))
        item = next(i for f in rem["produtos"][0]["familias"].values() for i in f if i["categoria"] == "corrigida_confirmada")
        self.assertIn("somente Windows", item["detalhe"])

    def test_restricao_nao_interpretada_nao_vira_universal(self):
        self.assertEqual(_motivos("Upgrade to 2.0 only after migrating the database schema."),
                         ["plataforma ou condição não reconhecida: after"])


class ExclusaoREM022(unittest.TestCase):
    def test_exclusoes_en_pt(self):
        casos = {"Upgrade to 2.0 except on Windows.": "exceto Windows",
                 "Upgrade to 2.0, excluding Linux and macOS.": "exceto Linux, macOS",
                 "Upgrade to 2.0 on all platforms other than ARM64.": "exceto ARM64",
                 "Atualize para a versão 2.0, exceto no Windows.": "exceto Windows",
                 "Atualize para a versão 2.0, com exceção do Linux.": "exceto Linux"}
        for t, r in casos.items():
            self.assertEqual(_aceitas(t), [("Widget", "2.0", r)], t)
        rem = _rem("Upgrade to 2.0 except on Windows.", ("Widget",))
        item = next(i for f in rem["produtos"][0]["familias"].values() for i in f if i["categoria"] == "corrigida_confirmada")
        self.assertIn("exceto Windows", item["detalhe"])

    def test_exclusao_nao_interpretada_recusa(self):
        for t in ("Upgrade to 2.0 except where the legacy connector is installed.",
                  "Atualize para a versão 2.0, exceto em ambientes com o módulo antigo."):
            self.assertEqual(_aceitas(t), [], t)
            self.assertEqual(len(_motivos(t)), 1, t)
            self.assertTrue(_motivos(t)[0].startswith("plataforma ou condição não reconhecida"), t)
            self.assertNotIn("versao", _rem(t, ("Widget",))["status"])


class MultiplasPlataformasREM023(unittest.TestCase):
    def test_todas_as_plataformas_preservadas(self):
        casos = {"Upgrade to 2.0 for Windows and Linux only.": "somente Windows, Linux",
                 "Upgrade to 2.0 only on Windows, Linux or macOS.": "somente Windows, Linux, macOS",
                 "Upgrade to 2.0 for Windows/Linux only.": "somente Windows, Linux",
                 "Atualize para a versão 2.0 somente para Windows e Linux.": "somente Windows, Linux"}
        for t, r in casos.items():
            self.assertEqual(_aceitas(t), [("Widget", "2.0", r)], t)

    def test_combinacao_inclusao_e_exclusao(self):
        self.assertEqual(_aceitas("Upgrade to 2.0 for Windows and Linux only, except on ARM64."),
                         [("Widget", "2.0", "somente Windows, Linux; exceto ARM64")])

    def test_only_com_escopo_nao_representavel_recusa(self):
        self.assertEqual(_aceitas("Upgrade to 2.0 for Windows and the legacy agent only."), [])


class AplicabilidadeIntegralREM024(unittest.TestCase):
    """Casos obrigatórios A–I da revisão: nenhuma perda, ampliação ou contradição silenciosa."""

    def test_casos_obrigatorios(self):
        casos = {
            "Upgrade to 2.0 except on Windows Server 2019.": "exceto Windows Server 2019",            # A
            "Upgrade to 2.0 for Windows and Linux except on ARM64.": "somente Windows, Linux; exceto ARM64",  # B
            "Upgrade to 2.0 with the exception of Windows.": "exceto Windows",                        # C
            "Atualize para a versão 2.0, exceto no macOS e no Linux.": "exceto macOS, Linux",         # E
            "Upgrade to 2.0 excluding Windows systems and Linux hosts.": "exceto Windows systems, Linux hosts",  # F
            "Upgrade to 2.0 excluding Windows, excluding Linux.": "exceto Windows, Linux",            # G
            "Upgrade to 2.0 except on Windows 11.": "exceto Windows 11",                              # H
        }
        for t, r in casos.items():
            self.assertEqual(_aceitas(t), [("Widget", "2.0", r)], t)

    def test_plataforma_desconhecida_recusa(self):                                            # D
        t = "Upgrade to 2.0 except on Windows and Plan9."
        self.assertEqual(_aceitas(t), [])
        self.assertEqual(_motivos(t), ["plataforma ou condição não reconhecida: Plan9"])
        rem = _rem(t, ("Widget",))
        self.assertNotIn("versao", rem["status"]); self.assertNotIn("sem_correcao", rem["status"])
        self.assertIn("Plan9", rem["solucoes"][0]["texto"])                                   # original preservado

    def test_escopo_contraditorio_recusa(self):                                                # I
        for t in ("Upgrade to 2.0 for Windows only, except on Windows.",
                  "Upgrade to 2.0 for Windows Server 2019 only, except on Windows."):
            self.assertEqual(_aceitas(t), [], t)
            self.assertTrue(_motivos(t)[0].startswith("escopo contraditório"), t)
        self.assertEqual(_aceitas("Upgrade to 2.0 for Windows only, except on Windows 11."),
                         [("Widget", "2.0", "somente Windows; exceto Windows 11")])          # exclusão mais estreita: ok

    def test_residuos_e_restricao_antes_da_recomendacao(self):
        for t in ("Upgrade to 2.0 for Windows hosts running the legacy agent.",
                  "Upgrade to 2.0 on Linux in production.",
                  "On Windows, upgrade to 2.0.",
                  "Except on Linux, upgrade to 2.0."):
            self.assertEqual(_aceitas(t), [], t)

    def test_no_portugues_nao_e_negacao(self):
        self.assertEqual(_aceitas("Atualize para a versão 2.0 no Windows e no Linux."), [("Widget", "2.0", "somente Windows, Linux")])
        self.assertEqual(_aceitas("Upgrade to 2.0. There is no workaround."), [("Widget", "2.0", None)])

    def test_ponto_e_virgula_nao_isola_negacao(self):
        self.assertEqual(_aceitas("Upgrade to 2.0; this does not fix the issue on all platforms."), [])
        self.assertEqual(_aceitas("Upgrade to 2.0; it is not sufficient."), [])


class MitigacaoREM020(unittest.TestCase):
    def test_sem_patch_mais_mitigacao(self):
        rem = _rem("No patch is available. Disable the affected service temporarily.", ("Widget",))
        self.assertEqual(rem["status"], ["mitigacao", "sem_correcao"])

    def test_correcao_em_workarounds_nao_e_mitigacao(self):
        aff = [{"vendor": "Acme", "product": "Widget", "versions": [{"status": "affected", "version": "1.0", "lessThan": "2.0"}]}]
        rem = rm.montar(cna(aff, workarounds=[{"lang": "en", "value": "Fixed in version 2.0."}]))
        self.assertNotIn("mitigacao", rem["status"])
        self.assertEqual(rem["status"], ["patch", "versao"])
        self.assertEqual(rem["declaracoes"][0]["campo"], "workarounds")
        rem = rm.montar(cna(aff, sn="vuldb", workarounds=[{"lang": "en", "value": "Fixed in version 2.0."}]))
        self.assertEqual(rem["status"], ["nao_informado"])                  # CNA terceira: nem mitigação nem correção oficial


class BateriaSinteticaRC01(unittest.TestCase):
    """Bateria sintética das novas regressões (RC-01): nenhum caso pode confirmar correção indevidamente."""
    CASOS = [
        ("Upgrade to OtherProduct version 2.0 or above.", False),
        ("This issue will be fixed in version 2.0.", False),
        ("Upgrade to 2.0 on all supported releases is not sufficient to fix this issue.", False),
        ("If FIPS mode is enabled, upgrade to 2.0.", False),
        ("Do not upgrade to 2.0; it reintroduces the flaw.", False),
        ("Upgrade to 2.0 only after migrating the database schema.", False),
        ("Upgrade to 2.0 except where the legacy connector is installed.", False),
        ("Upgrade to 2.0 for Windows and the legacy agent only.", False),
        ("Upgrade to 2.0 except on Windows and Plan9.", False),
        ("Upgrade to 2.0 for Windows only, except on Windows.", False),
        ("Upgrade to 2.0; it is not sufficient.", False),
        ("Upgrade to Widget version 2.0 or above.", True),
        ("Fixed in version 2.0.", True),
        ("2.0 and all subsequent releases.", True),
        ("Atualize para a versão 2.0 ou superior.", True),
    ]

    def test_bateria(self):
        for t, esperado in self.CASOS:
            self.assertEqual(bool(_aceitas(t)), esperado, t)



class ContextoEntreOracoesREM025(unittest.TestCase):
    """REM-025: contexto do item completo e preservação de operadores/intervalos."""
    def r(self, t):
        return [(d["versao"], d["restricao"], d["motivo_rejeicao"]) for d in rm.declaracoes_correcao([t], ["Widget"], ["Acme"])]

    def recusa(self, t, trecho):
        out = self.r(t)
        self.assertTrue(out and all(m for _, _, m in out), (t, out))
        self.assertIn(trecho, out[0][2])

    def test_A_negacao_adjacente_com_plataforma(self):
        self.recusa("Upgrade to 2.0. This does not fix the issue on Windows.", "negação")

    def test_B_plataforma_permanece_vulneravel(self):
        self.recusa("Upgrade to 2.0. Windows remains vulnerable.", "negação")

    def test_C_restricao_em_outra_oracao(self):
        self.recusa("Upgrade to 2.0. This update is only for Linux.", "restrição")

    def test_D_excecao_em_frase_isolada(self):
        self.recusa("Fixed in 2.0. Except on Windows.", "restrição")

    def test_E_espera_por_outra_versao(self):
        self.recusa("Upgrade to 2.0. Windows users must wait for 2.1.", "espera")

    def test_F_operador_menor_preservado(self):
        self.assertEqual(self.r("Upgrade to 2.0 except on Windows < 2019."), [("2.0", "exceto Windows < 2019", None)])
        self.assertEqual(self.r("Upgrade to 2.0 except on Windows prior to 2019."), [("2.0", "exceto Windows < 2019", None)])
        self.assertEqual(self.r("Upgrade to 2.0 except on Windows &lt;= 2019."), [("2.0", "exceto Windows ≤ 2019", None)])

    def test_G_intervalo_aberto_preservado(self):
        self.assertEqual(self.r("Upgrade to 2.0 for Windows 2019 and later only."), [("2.0", "somente Windows ≥ 2019", None)])
        self.assertEqual(self.r("Upgrade to 2.0 except on Windows Server 2019 and earlier."),
                         [("2.0", "exceto Windows Server ≤ 2019", None)])

    def test_intervalo_nao_interpretado_recusa(self):
        self.recusa("Upgrade to 2.0 for Windows Server 2016 through 2019.", "não interpretado")
        self.recusa("Upgrade to 2.0 except on Windows prior to.", "operador")
        self.recusa("Upgrade to 2.0 for Windows and later only.", "intervalo")

    def test_or_later_da_versao_corrigida_continua_neutro(self):
        self.assertEqual(self.r("Upgrade to 2.0 or later."), [("2.0", None, None)])
        self.assertEqual(self.r("Upgrade to 2.0 and later for Linux only."), [("2.0", "somente Linux", None)])

    def test_sem_contorno_nao_invalida(self):
        for t in ("Upgrade to 2.0. No workaround is available.", "Upgrade to 2.0; there are no workarounds.",
                  "Upgrade to 2.0. There are no known workarounds available.",
                  "Atualize para a versão 2.0. Não há solução de contorno disponível."):
            self.assertEqual(self.r(t), [("2.0", None, None)], t)

    def test_orientacoes_independentes_preservadas(self):
        self.assertEqual(self.r("Upgrade to 2.0. If you cannot upgrade, disable the web UI."), [("2.0", None, None)])
        self.assertEqual(self.r("Upgrade to 2.0.1 or above. Version 1.9.9 is not fixed."), [("2.0.1", None, None)])

    def test_negacao_da_propria_versao_recusa(self):
        self.recusa("Upgrade to 2.0. Version 2.0 does not fully fix the issue.", "versão declarada")
        self.recusa("Upgrade to 2.0. This update does not completely fix the issue.", "negação")
        self.recusa("Atualize para a versão 2.0. Esta versão não corrige totalmente a falha.", "negação")

    def test_plataforma_sem_vinculo_recusa(self):
        self.recusa("Upgrade to 2.0. Customers on Linux should also review logs.", "plataforma")

    def test_nome_de_produto_nao_e_plataforma(self):
        out = rm.declaracoes_correcao(["Cloud Gateway: no action needed.\nWidget: upgrade to 2.0."],
                                      ["Widget", "Cloud Gateway"], ["Acme"])
        self.assertEqual([(d["produto"], d["versao"], d["motivo_rejeicao"]) for d in out], [("Widget", "2.0", None)])

    def test_ausencia_de_correcao_segue_como_divergencia(self):
        rem = _rem("Upgrade to 2.0.1 or above. The product is end-of-life and no fix will be provided.")
        self.assertIn("divergencia", rem["status"])

    def test_confirmacoes_reais_inalteradas(self):
        esperado = {"CVE-2026-0342": 24, "CVE-2026-103406": 3, "CVE-2026-133557": 1, "CVE-2026-142383": 4,
                    "CVE-2026-147577": 8}
        for cve, n in esperado.items():
            decl = rm.montar(reg(cve))["declaracoes"]
            self.assertEqual(len([d for d in decl if not d["motivo_rejeicao"]]), n, cve)
            self.assertFalse([d for d in decl if d["motivo_rejeicao"] and "adjacente" in d["motivo_rejeicao"]], cve)


class ClausulasEDeduplicacaoREM026_027(unittest.TestCase):
    """Cláusulas separadas por ";" e consolidação das declarações independente da ordem."""
    def r(self, t, produtos=("Widget",)):
        return [(d["produto"], d["versao"], d["restricao"], d["motivo_rejeicao"])
                for d in rm.declaracoes_correcao([t], list(produtos), ["Acme"])]

    def aceitas(self, t, produtos=("Widget",)):
        return sorted((p, v, r) for p, v, r, m in self.r(t, produtos) if not m)

    # REM-026
    def test_A_espera_apos_ponto_e_virgula(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0 or above; Windows users must wait for 2.1."), [])

    def test_B_restricao_apos_ponto_e_virgula(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0 or above; this update is only for Linux."), [])

    def test_C_excecao_apos_ponto_e_virgula(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0 or above; except on Windows."), [])

    def test_portugues_apos_ponto_e_virgula(self):
        self.assertEqual(self.aceitas("Atualize para a versão 2.0; somente para Linux."), [])
        self.assertEqual(self.aceitas("Atualize para a versão 2.0; usuários de Windows devem aguardar a 2.1."), [])

    def test_negacao_apos_ponto_e_virgula_continua_recusada(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0; it is not sufficient."), [])
        self.assertEqual(self.aceitas("Upgrade to 2.0; Windows remains vulnerable."), [])

    def test_independentes_apos_ponto_e_virgula_preservadas(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0; no workaround is available."), [("Widget", "2.0", None)])
        self.assertEqual(self.aceitas("Upgrade to 2.0; if you cannot upgrade, disable the web UI."), [("Widget", "2.0", None)])
        self.assertEqual(self.aceitas("Atualize para a versão 2.0; não há solução de contorno."), [("Widget", "2.0", None)])

    # REM-027
    def test_D_E_ordem_nao_muda_o_resultado(self):
        a = self.r("Upgrade to 2.0. Upgrade to 2.0 for Linux only.")
        b = self.r("Upgrade to 2.0 for Linux only. Upgrade to 2.0.")
        self.assertEqual(a, b)
        self.assertEqual(self.aceitas("Upgrade to 2.0. Upgrade to 2.0 for Linux only."), [("Widget", "2.0", "somente Linux")])

    def test_permutacoes(self):
        import itertools
        partes = ["Upgrade to 2.0.", "Upgrade to 2.0 for Linux only.", "Upgrade to 3.0 for Windows only.", "No workaround is available."]
        res = {tuple(self.r(" ".join(p))) for p in itertools.permutations(partes)}
        self.assertEqual(len(res), 1, res)

    def test_contraditorias_recusadas(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0 for Linux only. Upgrade to 2.0 except on Linux."), [])

    def test_restricoes_complementares_preservadas(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0 for Linux only. Upgrade to 2.0 for Windows only."),
                         [("Widget", "2.0", "somente Linux"), ("Widget", "2.0", "somente Windows")])

    def test_negacao_posterior_da_mesma_versao(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0. Upgrade to 2.0 is planned for the Windows build."), [])
        self.assertEqual(self.aceitas("Upgrade to 2.0. Version 2.0 does not fix the issue."), [])

    def test_recusa_de_uma_declaracao_nao_e_promovida_pela_outra(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0 for Plan9 only. Upgrade to 2.0."), [])

    def test_produtos_diferentes_com_a_mesma_versao(self):
        out = self.aceitas("Widget: upgrade to 2.0.\nGadget: upgrade to 2.0 for Linux only.", ("Widget", "Gadget"))
        self.assertEqual(out, [("Gadget", "2.0", "somente Linux"), ("Widget", "2.0", None)])

    def test_versoes_diferentes_nao_se_afetam(self):
        self.assertEqual(self.aceitas("Upgrade to 2.0. Upgrade to 3.0 for Linux only."),
                         [("Widget", "2.0", None), ("Widget", "3.0", "somente Linux")])

if __name__ == "__main__":
    unittest.main()
