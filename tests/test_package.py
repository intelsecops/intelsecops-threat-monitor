"""RC2.1: verificação de TODO o pacote publicável (docs/), não só do data.json."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from email.utils import parsedate_to_datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import verify_public as vp  # noqa: E402

CFG = json.load(open(os.path.join(ROOT, "collector", "config.json"), encoding="utf-8"))


class PublishedPackage(unittest.TestCase):
    def copy_docs(self):
        tmp = tempfile.mkdtemp()
        shutil.copytree(os.path.join(ROOT, "docs"), os.path.join(tmp, "docs"))
        return os.path.join(tmp, "docs")

    def test_current_docs_pass(self):
        """E3B (achado da revisão): `docs/` é o MODELO do site. Numa distribuição limpa não há data.json nem
        status.json antes da 1ª coleta; os dados gerados são exigidos no pacote final (test_clean_distribution)."""
        docs = os.path.join(ROOT, "docs")
        files, problems = vp.check_package(docs, CFG, ["ZZMARKER"], require=vp.STATIC_REQUIRED)
        self.assertEqual(problems, [])
        brand = sorted("assets/brand/" + f for f in os.listdir(os.path.join(docs, "assets", "brand")))
        generated = [g for g in vp.GENERATED_REQUIRED if os.path.exists(os.path.join(docs, g))]
        self.assertEqual(files, sorted(vp.STATIC_REQUIRED + generated + brand))
        self.assertTrue(all(f.endswith(".png") for f in brand))

    def test_final_package_requires_generated_data(self):
        d = self.copy_docs()
        for g in vp.GENERATED_REQUIRED:
            if os.path.exists(os.path.join(d, g)):
                os.remove(os.path.join(d, g))
        _, problems = vp.check_package(d, CFG, [], require=vp.STATIC_REQUIRED + vp.GENERATED_REQUIRED)
        self.assertTrue(any("data.json: arquivo obrigatório ausente" in p for p in problems), problems)
        self.assertTrue(any("status.json: arquivo obrigatório ausente" in p for p in problems), problems)

    def test_png_with_metadata_or_outside_brand_is_caught(self):
        d = self.copy_docs()
        src = os.path.join(d, "assets", "brand", "favicon-32.png")
        data = open(src, "rb").read()
        import zlib
        body = b"k\x00val"
        chunk = (5).to_bytes(4, "big") + b"tEXt" + body + (zlib.crc32(b"tEXt" + body) & 0xFFFFFFFF).to_bytes(4, "big")
        with open(src, "wb") as fh:
            fh.write(data[:33] + chunk + data[33:])
        shutil.copy(os.path.join(d, "assets", "brand", "icon-192.png"), os.path.join(d, "solto.png"))
        with open(os.path.join(d, "falso.png"), "w") as fh:
            fh.write("<script>")
        _, problems = vp.check_package(d, CFG, [])
        # mensagens do verificador fortalecido (detalhes em test_sec006_png.py)
        self.assertTrue(any("favicon-32.png: PNG inválido: metadado proibido (tEXt)" in x for x in problems), problems)
        self.assertTrue(any("solto.png: PNG fora da lista de ativos aprovados" in x for x in problems), problems)
        self.assertTrue(any("falso.png: PNG fora da lista de ativos aprovados" in x for x in problems), problems)

    def test_real_ip_in_curated_is_caught(self):
        d = self.copy_docs()
        p = os.path.join(d, "curated.json")
        with open(p, encoding="utf-8") as fh:
            txt = fh.read()
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(txt.replace("192.0.2.10", "8.8.4.4"))
        _, problems = vp.check_package(d, CFG, [])
        self.assertTrue(any("curated.json: IPv4 real" in x for x in problems), problems)

    def test_documentation_ips_and_versions_are_allowed(self):
        self.assertEqual(vp.real_ipv4s("192.0.2.1 198.51.100.7 203.0.113.9 127.0.0.1 versão 300.1.2.3"), [])
        self.assertEqual(vp.real_ipv4s("contato 45.33.32.156"), ["45.33.32.156"])

    def _ips(self, refs=None, **extra):
        d = {"vulns": [{"cve": "CVE-2026-0001", "refs": [{"url": u, "tags": []} for u in refs or []]}], **extra}
        return vp.real_ipv4s(json.dumps({**d, "vulns": vp._refs_para_varredura(d["vulns"])}))

    def test_versao_em_referencia_oficial_e_aceita(self):
        """Produção 22/12: versões no caminho das referências do CVE Program reprovavam o pacote."""
        self.assertEqual(self._ips([
            "https://github.com/lucee/Lucee/blob/5.4.3.16/core/src/main/cfml/context/Admin.cfc#L18-L36",
            "https://fw.draytek.com.tw/Vigor2960/Firmware/v1.5.1.7/",
            "https://www.vulncheck.com/advisories/lucee-before-5.4.4.22-and-6.0-before-6.0.1.1-unauthenticated-rce",
            "https://github.com/x/y/releases/tag/v2.10.0.1", "https://example.org/download/3.2.1.4/notes"]), [])

    def test_ip_real_em_referencia_continua_reprovando(self):
        for u in ("http://45.33.32.156/x",                                   # host
                  "https://example.org/ioc/45.33.32.156/",                     # caminho sem contexto de versão
                  "https://example.org/a?ip=45.33.32.156",                     # parâmetro
                  "https://example.org/a#45.33.32.156",                        # fragmento
                  "https://example.org/blob/5.4.3.16?c2=45.33.32.156",         # versão aceita, IP no parâmetro não
                  "https://example.org/report-45.33.32.156-iocs"):             # slug sem contexto de versão
            self.assertEqual(self._ips([u]), ["45.33.32.156"], u)

    def test_excecao_so_vale_para_refs_de_vulnerabilidades(self):
        url = "https://github.com/x/blob/5.4.3.16/y"
        self.assertTrue(self._ips(news=[{"title": "t", "url": url}]))                    # outro campo: sem exceção
        self.assertTrue(self._ips(advisories=[url]))
        self.assertEqual(self._ips(news=[{"title": "contato 45.33.32.156"}]), ["45.33.32.156"])

    def test_external_script_and_unexpected_file_are_caught(self):
        d = self.copy_docs()
        with open(os.path.join(d, "index.html"), "a", encoding="utf-8") as fh:
            fh.write('<script src="https://cdn.example.org/x.js"></script>')
        with open(os.path.join(d, "notas.txt"), "w", encoding="utf-8") as fh:
            fh.write("x")
        _, problems = vp.check_package(d, CFG, [])
        self.assertTrue(any("index.html: carrega recurso externo" in x for x in problems), problems)
        self.assertTrue(any("notas.txt" in x for x in problems), problems)

    def test_marker_anywhere_is_caught(self):
        d = self.copy_docs()
        with open(os.path.join(d, "app.css"), "a", encoding="utf-8") as fh:
            fh.write("/* ZZMARKER-VICTIM */")
        _, problems = vp.check_package(d, CFG, ["ZZMARKER"])
        self.assertTrue(any("app.css: marcador" in x for x in problems), problems)

    def test_cisa_two_digit_year(self):
        self.assertEqual(parsedate_to_datetime("Fri, 18 Dec 26 12:00:00 +0000").date().isoformat(), "2026-12-18")


if __name__ == "__main__":
    unittest.main()
