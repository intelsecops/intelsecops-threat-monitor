"""Produção (coletor e pipeline) usa só a biblioteca padrão; PyYAML é dependência exclusiva de testes."""
import ast
import os
import sys
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASTAS = ("pipeline", "collector")
# módulos do próprio projeto (pacotes e arquivos .py em pipeline/, collector/ e ops/, importados via sys.path)
LOCAIS = set(PASTAS) | {
    n[:-3] for d in (*PASTAS, "ops") if os.path.isdir(os.path.join(RAIZ, d))
    for n in os.listdir(os.path.join(RAIZ, d)) if n.endswith(".py")
}


def modulos_importados(caminho):
    arvore = ast.parse(open(caminho, encoding="utf-8").read())
    for no in ast.walk(arvore):
        if isinstance(no, ast.Import):
            for a in no.names:
                yield a.name.split(".")[0]
        elif isinstance(no, ast.ImportFrom) and no.level == 0 and no.module:
            yield no.module.split(".")[0]


class ProducaoSoBibliotecaPadrao(unittest.TestCase):
    def test_sem_dependencias_externas(self):
        externos = {}
        for pasta in PASTAS:
            for dirpath, _, nomes in os.walk(os.path.join(RAIZ, pasta)):
                for n in nomes:
                    if n.endswith(".py"):
                        c = os.path.join(dirpath, n)
                        for m in modulos_importados(c):
                            if m not in sys.stdlib_module_names and m not in LOCAIS:
                                externos.setdefault(os.path.relpath(c, RAIZ), set()).add(m)
        self.assertEqual(externos, {})

    def test_requirements_teste_fixado_com_hash(self):
        texto = open(os.path.join(RAIZ, "requirements-test.txt"), encoding="utf-8").read()
        self.assertIn("PyYAML==6.0.3", texto)
        self.assertEqual(texto.count("--hash=sha256:"), 2)

    def test_workflows_instalam_com_require_hashes_antes_dos_testes(self):
        for wf in ("pipeline.yml", "ci.yml"):
            s = open(os.path.join(RAIZ, ".github", "workflows", wf), encoding="utf-8").read()
            i = s.index("--require-hashes -r requirements-test.txt")
            self.assertIn("--only-binary ':all:'", s[s.rfind("\n", 0, i):i])
            self.assertLess(i, s.index("python -m unittest discover -s tests"))


if __name__ == "__main__":
    unittest.main()
