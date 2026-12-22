"""cobertura operacional (habilitadas) × abrangência, com a MESMA semântica no backend e na interface."""
import json
import re
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pipeline import coverage, package

AGORA = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
iso = lambda m: (AGORA - timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")

TIPOS = {
    "live": {"status": "LIVE", "fetched_at": iso(10), "last_attempt": iso(10)},
    "empty": {"status": "EMPTY", "fetched_at": iso(10), "last_attempt": iso(10), "count": 0},
    "degraded": {"status": "DEGRADED", "fetched_at": iso(10), "last_attempt": iso(10)},
    "stale": {"status": "STALE", "fetched_at": iso(200), "last_attempt": iso(5)},
    "live_velha": {"status": "LIVE", "fetched_at": iso(120), "last_attempt": iso(120)},       # envelhecimento
    "live_intervalo": {"status": "LIVE", "fetched_at": iso(100), "interval_min": 60},          # limite próprio (135 min)
    "primeira": {"status": "UNAVAILABLE", "reason": "aguardando a primeira coleta"},
    "falha": {"status": "UNAVAILABLE", "error": "HTTP 503", "last_attempt": iso(5)},
    "suspensa": {"status": "SUSPENDED", "auth": "suspended"},
}


def fontes(*tipos):
    return {f"{t}{i}": dict(TIPOS[t]) for i, t in enumerate(tipos)}


CASOS = [  # (fontes, código esperado)
    (("live", "live", "suspensa"), "full"),
    (("empty", "empty"), "full"),
    (("live", "empty", "live_intervalo"), "full"),
    (("stale", "stale"), "stale"),
    (("live_velha", "live_velha"), "stale"),
    (("degraded", "degraded"), "partial"),
    (("suspensa", "suspensa"), "none"),
    ((), "none"),
    (("live", "falha"), "partial"),
    (("live", "primeira"), "partial"),
    (("primeira", "primeira"), "down"),
    (("falha", "primeira"), "down"),
    (("falha", "stale"), "stale"),
    (("degraded", "stale", "falha"), "partial"),
    (("live", "degraded", "suspensa", "suspensa"), "partial"),
]


class Backend(unittest.TestCase):
    def test_todas_as_combinacoes(self):
        for tipos, esperado in CASOS:
            with self.subTest(tipos=tipos):
                self.assertEqual(coverage.summarize(fontes(*tipos), AGORA)["code"], esperado)

    def test_suspensas_aparecem_so_na_abrangencia(self):
        c = coverage.summarize(fontes("live", "live", "suspensa"), AGORA)
        self.assertEqual((c["code"], c["enabled"], c["registered"], c["suspended"]), ("full", 2, 3, 1))

    def test_status_json_versionado_e_compativel(self):
        src = fontes("live", "degraded", "suspensa")
        pub = {"schema_version": 1, "generated_at": iso(0), "sources": src, "public_policy": {"version": "x"}}
        c = package.build_status(pub, src, "g1", {"run_id": "1"}, None, "0" * 64)["coverage"]
        self.assertEqual(c["schema"], 2)
        self.assertEqual((c["state"], c["code"]), ("parcial", "partial"))
        for campo in ("enabled", "valid_now", "suspended"):          # consumidores antigos
            self.assertIn(campo, c)
        self.assertEqual(c["operational"]["counts"], {"LIVE": 1, "DEG": 1, "STALE": 0, "WAIT": 0, "OFF": 0})
        self.assertEqual(c["scope"], {"state": "limitada", "enabled": 2, "registered": 3, "suspended": 1})

    def test_rotulos_cobrem_todos_os_codigos(self):
        self.assertEqual(set(coverage.ESTADO_PT), {"full", "partial", "stale", "down", "none"})


@unittest.skipUnless(shutil.which("node"), "node ausente")
class ParidadeInterface(unittest.TestCase):
    """Executa as funções da própria interface (docs/app.js) com as mesmas entradas e compara com o backend."""

    def test_interface_igual_ao_backend(self):
        js = Path(__file__).resolve().parent.parent.joinpath("docs/app.js").read_text(encoding="utf-8")
        pega = lambda nome: re.search(rf"^const {nome}=.*$", js, re.M).group(0)
        linhas = [re.search(r"^const STALE_MIN=.*$", js, re.M).group(0)] + [pega(n) for n in ("staleLim", "effSt", "waitingFirst", "covCls")]
        programa = "\n".join(linhas) + f"""
Date.now=()=>{int(AGORA.timestamp() * 1000)};
const casos={json.dumps([fontes(*t) for t, _ in CASOS])};
console.log(JSON.stringify(casos.map(src=>{{
  const act=Object.values(src).filter(s=>s.status!=='SUSPENDED');
  const cnt={{LIVE:0,STALE:0,DEG:0,WAIT:0,OFF:0}};act.forEach(s=>cnt[covCls(s)]++);
  const n=act.length,k=cnt.LIVE,usable=k+cnt.DEG;
  return !n?'none':k===n?'full':usable===0&&cnt.STALE===0?'down':usable===0?'stale':'partial'}})));"""
        r = subprocess.run(["node", "-e", programa], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), [e for _, e in CASOS])

    def test_regra_de_estado_geral_da_interface_nao_mudou(self):
        js = Path(__file__).resolve().parent.parent.joinpath("docs/app.js").read_text(encoding="utf-8")
        self.assertIn("covState=!n?'none':k===n?'full':usable===0&&cnt.STALE===0?'down':usable===0?'stale':'partial';", js)


class OrigemDoDisparo(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node ausente")
    def test_workflow_dispatch_nao_e_rotulado_como_manual_sem_origem(self):
        js = Path(__file__).resolve().parent.parent.joinpath("docs/app.js").read_text(encoding="utf-8")
        f = re.search(r"^const trigTxt=.*$", js, re.M).group(0)
        prog = f + """;console.log(JSON.stringify([trigTxt({event:'workflow_dispatch',origin:'agendador-externo'}),
          trigTxt({event:'workflow_dispatch'}),trigTxt({event:'schedule'}),trigTxt(null)]))"""
        r = subprocess.run(["node", "-e", prog], capture_output=True, text=True, timeout=30)
        a, b, c, d = json.loads(r.stdout)
        self.assertEqual(a, "agendador externo")
        self.assertNotEqual(b, "manual")
        self.assertIn("sob demanda", b)
        self.assertEqual(c, "agendado (GitHub)")
        self.assertIsNone(d)


if __name__ == "__main__":
    unittest.main()
