"""Correção obrigatória da revisão da E2: rollback/load_snapshot estrito. Positivos e negativos por condição."""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet  # noqa: E402

from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.state import GEN_RE, SnapshotRefused, StateStore, new_generation_id  # noqa: E402

CFG = R.load_cfg()
DOCS = os.path.join(ROOT, "docs")


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state")
        self.m = R.generate(CFG, DOCS, self.state, os.path.join(self.d, "out"), None, now=NOW,
                            fetcher=Fetcher(opener=FakeNet(), sleep=lambda s: None), run_id="77")
        self.gen = self.m["generation_id"]
        self.snaps = os.path.join(self.state, "snapshots")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def store(self):
        return StateStore(self.state, NOW)

    def refused(self, gen, fragment):
        with self.assertRaises(SnapshotRefused) as cm:
            self.store().load_snapshot(gen)
        self.assertIn(fragment, str(cm.exception))
        aud = [json.loads(x) for x in open(os.path.join(self.state, "audit.jsonl"))]
        self.assertEqual(aud[-1]["event"], "snapshot_refused")
        self.assertIn(fragment, aud[-1]["reason"])
        return cm.exception

    def test_valid_snapshot_and_rollback_keep_original_identity(self):
        self.assertEqual(self.store().load_snapshot(self.gen)["generation_id"], self.gen)
        m = R.rollback(CFG, DOCS, self.state, os.path.join(self.d, "rb"), self.gen)
        st = json.load(open(os.path.join(self.d, "rb", "status.json")))
        self.assertEqual((m["generation_id"], st["generation_id"], st["run"]["restored_generation"]), (self.gen,) * 3)

    def test_copy_under_other_valid_id_is_refused(self):           # o caso reproduzido na revisão
        other = "20261220T190000Z-999"
        shutil.copy(os.path.join(self.snaps, self.gen + ".json"), os.path.join(self.snaps, other + ".json"))
        self.refused(other, "geração interna diverge")
        with self.assertRaises(R.PipelineAbort):
            R.rollback(CFG, DOCS, self.state, os.path.join(self.d, "rb"), other)
        self.assertFalse(os.path.exists(os.path.join(self.d, "rb", "manifest.json")))

    def test_copy_under_free_name_is_refused_by_format(self):
        shutil.copy(os.path.join(self.snaps, self.gen + ".json"), os.path.join(self.snaps, "OUTRO-ID.json"))
        self.refused("OUTRO-ID", "formato")

    def test_invalid_identifiers(self):
        for bad in ("../current", "../../etc/passwd", self.gen + "/x", "", " " + self.gen, self.gen + ".json",
                    "20261220T180700Z", "2026-12-20T18:07:00Z-1", "20261220T180700Z-1-2-3-4", None, 123):
            self.refused(bad, "formato")

    def test_symlink_to_valid_snapshot_is_refused(self):
        alias = "20261220T190000Z-555"
        os.symlink(os.path.join(self.snaps, self.gen + ".json"), os.path.join(self.snaps, alias + ".json"))
        self.refused(alias, "link simbólico")

    def test_symlinked_snapshot_directory_is_refused(self):
        real = os.path.join(self.d, "fora")
        shutil.move(self.snaps, real)
        os.symlink(real, self.snaps)
        self.refused(self.gen, "fora do diretório autorizado")

    def test_missing_and_corrupted(self):
        self.refused("20261220T190000Z-1", "inexistente")
        p = os.path.join(self.snaps, self.gen + ".json")
        open(p, "w").write("{quebrado")
        self.refused(self.gen, "JSON inválido")

    def test_tampered_content_is_refused(self):
        p = os.path.join(self.snaps, self.gen + ".json")
        st = json.load(open(p))
        st["public"]["vulns"] = []
        json.dump(st, open(p, "w"))
        self.refused(self.gen, "SHA-256")

    def test_generation_ids_and_reruns(self):
        g1 = new_generation_id(NOW, "123456789", "1")
        g2 = new_generation_id(NOW, "123456789", "2")
        self.assertNotEqual(g1, g2)
        for g in (g1, g2, new_generation_id(NOW), new_generation_id(NOW, "../x")):
            self.assertRegex(g, GEN_RE)
        with self.assertRaises(ValueError):
            self.store().save({"generation_id": "../fora", "generated_at": NOW.isoformat(), "sources": {}, "public": {}})


if __name__ == "__main__":
    unittest.main()
