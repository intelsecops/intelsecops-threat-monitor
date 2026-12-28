"""Uso em ransomware só com valor exato "Known" do CISA KEV (regressão permanente).

Antes: /known/i.test(v.ransomware) aceitava "Unknown" e marcava como ransomware praticamente todo o KEV
(briefing, cartões de P1, módulo Ransomware e seu indicador). Agora a interface usa rwKnown(v), com a mesma regra
do backend (pipeline/prioridade_v1.py: v.get("ransomware") == "Known").
"""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
APP = RAIZ / "docs" / "app.js"

# (valor do campo ransomware, esperado). "AUSENTE" = chave inexistente no registro.
CASOS = [
    ("Known", True),
    ("Unknown", False),
    ("AUSENTE", False),
    (None, False),
    ("", False),
    ("known", False),          # comparação exata: o CISA publica "Known"
    ("KNOWN", False),
    (" Known", False),
    ("Known ", False),
    ("Unknown campaign", False),
    ("not known", False),
    (True, False),
    (1, False),
    ({}, False),
    (["Known"], False),
]


def _registro(valor):
    r = {"cve": "CVE-2099-0001", "kev": "2026-12-20"}
    if valor != "AUSENTE":
        r["ransomware"] = valor
    return r


class RegraNoCodigo(unittest.TestCase):
    def setUp(self):
        self.js = APP.read_text(encoding="utf-8")

    def test_nenhuma_regex_sobre_o_campo_ransomware(self):
        self.assertNotRegex(self.js, r"/known/i", "regex /known/i casa com 'Unknown'")
        self.assertNotRegex(self.js, r"/[^/\n]*known[^/\n]*/[a-z]*\.test\([^)]*ransomware", "regex sobre o campo ransomware")

    def test_helper_unico_com_comparacao_exata(self):
        self.assertIn("const rwKnown=v=>!!v&&v.ransomware==='Known';", self.js)

    def test_todos_os_pontos_de_uso_passam_pelo_helper(self):
        # briefing (contagem), cartão de P1 do briefing, módulo Ransomware (lista/indicador) e narrativa do detalhe
        self.assertGreaterEqual(self.js.count("rwKnown(v)"), 4)
        usos_crus = [m.group(0) for m in re.finditer(r"[^\n]{0,40}\.ransomware(?![_\w])[^\n]{0,20}", self.js)
                     if "rwKnown" not in m.group(0) and "v.ransomware||'N/D'" not in m.group(0)
                     and "delete d.ransomware" not in m.group(0)]
        self.assertEqual(usos_crus, [], "uso do campo ransomware fora do helper")


@unittest.skipUnless(shutil.which("node"), "node ausente")
class ComportamentoInterface(unittest.TestCase):
    """Executa o rwKnown da própria interface e as regras de contagem das três telas afetadas."""

    def _node(self, programa):
        r = subprocess.run(["node", "-e", programa], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def setUp(self):
        js = APP.read_text(encoding="utf-8")
        self.helper = re.search(r"^const rwKnown=.*$", js, re.M).group(0)

    def test_casos_known_unknown_ausente_vazio_inesperados(self):
        regs = [_registro(v) for v, _ in CASOS]
        out = self._node(self.helper + f"\nconsole.log(JSON.stringify({json.dumps(regs)}.map(rwKnown)))")
        self.assertEqual(out, [e for _, e in CASOS])

    def test_registro_nulo_ou_indefinido(self):
        self.assertEqual(self._node(self.helper + "\nconsole.log(JSON.stringify([rwKnown(null),rwKnown(undefined)]))"), [False, False])

    def test_amostra_kev_conta_so_o_known(self):
        # Reproduz a amostra de produção: 1 Known + 61 Unknown no KEV + registros fora do KEV sem o campo
        kev = [dict(_registro("Known"), cve="CVE-2099-0100")] + [dict(_registro("Unknown"), cve=f"CVE-2099-{i:04d}") for i in range(61)]
        fora = [{"cve": f"CVE-2099-9{i:03d}"} for i in range(10)]
        prog = self.helper + f"""
const vulns={json.dumps(kev + fora)};
const kv=vulns.filter(v=>v.kev);
const briefing=kv.filter(v=>rwKnown(v)).length;            // briefData: rk
const modulo=vulns.filter(v=>v.kev&&rwKnown(v)).length;    // mRansom: rk (sem filtro de período)
const regexAntiga=kv.filter(v=>/known/i.test(v.ransomware||'')).length;
console.log(JSON.stringify([briefing,modulo,regexAntiga]))"""
        self.assertEqual(self._node(prog), [1, 1, 62])


class ParidadeBackend(unittest.TestCase):
    """A interface e a priorização v1 (backend) devem concordar em todos os casos."""

    def test_backend_usa_comparacao_exata(self):
        src = (RAIZ / "pipeline" / "prioridade_v1.py").read_text(encoding="utf-8")
        self.assertIn('v.get("ransomware") == "Known"', src)

    @unittest.skipUnless(shutil.which("node"), "node ausente")
    def test_mesma_decisao_que_a_interface(self):
        js = APP.read_text(encoding="utf-8")
        helper = re.search(r"^const rwKnown=.*$", js, re.M).group(0)
        regs = [_registro(v) for v, _ in CASOS]
        r = subprocess.run(["node", "-e", helper + f"\nconsole.log(JSON.stringify({json.dumps(regs)}.map(rwKnown)))"],
                           capture_output=True, text=True, timeout=30)
        interface = json.loads(r.stdout)
        backend = [r.get("ransomware") == "Known" for r in regs]
        self.assertEqual(interface, backend)


if __name__ == "__main__":
    unittest.main()
