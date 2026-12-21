"""SEC-006 — validação completa dos PNGs do pacote público.

Positivos: os sete ativos aprovados. Negativos: um caso sintético local por classe de erro.
Nenhum arquivo de docs/ é alterado; cada teste trabalha numa cópia temporária.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import png_check as pc  # noqa: E402
import verify_public as vp  # noqa: E402

CFG = json.load(open(os.path.join(ROOT, "collector", "config.json"), encoding="utf-8"))
MANIFEST = json.load(open(os.path.join(ROOT, "ops", "brand_assets.json"), encoding="utf-8"))
BRAND = os.path.join(ROOT, "docs", "assets", "brand")


def chunk(kind, body=b"", crc=None):
    c = zlib.crc32(kind + body) & 0xFFFFFFFF if crc is None else crc
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", c)


def ihdr(w, h, depth=8, ctype=6, inter=0):
    return chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, ctype, 0, 0, inter))


def raw_rgba(w, h, filt=0, fill=b"\x10\x20\x30\xff"):
    return b"".join(bytes([filt]) + fill * w for _ in range(h))


def png(w=4, h=4, ctype=6, depth=8, raw=None, before_idat=(), after_idat=(), idat_split=1, inter=0, tail=b""):
    raw = raw_rgba(w, h) if raw is None else raw
    comp = zlib.compress(raw)
    parts = [comp[i * len(comp) // idat_split:(i + 1) * len(comp) // idat_split] for i in range(idat_split)]
    out = pc.SIGNATURE + ihdr(w, h, depth, ctype, inter) + b"".join(before_idat)
    out += b"".join(chunk(b"IDAT", p) for p in parts) + b"".join(after_idat) + chunk(b"IEND") + tail
    return out


class PngUnit(unittest.TestCase):
    def bad(self, data, fragment):
        with self.assertRaises(pc.PNGError) as cm:
            pc.validate_png_bytes(data)
        self.assertIn(fragment, str(cm.exception))

    # --- positivos ---
    def test_seven_approved_assets_pass(self):
        self.assertEqual(len(MANIFEST["assets"]), 7)
        for a in MANIFEST["assets"]:
            path = os.path.join(ROOT, "docs", a["path"])
            data = open(path, "rb").read()
            info = pc.validate_png_file(path)
            self.assertEqual(hashlib.sha256(data).hexdigest(), a["sha256"], a["path"])
            self.assertEqual((info["width"], info["height"]), (a["width"], a["height"]))

    def test_synthetic_valid_variants_pass(self):
        pc.validate_png_bytes(png())
        pc.validate_png_bytes(png(idat_split=3))
        pc.validate_png_bytes(png(before_idat=[chunk(b"sRGB", b"\x00"), chunk(b"gAMA", struct.pack(">I", 45455))]))
        pal = chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        pc.validate_png_bytes(png(w=3, h=2, ctype=3, raw=b"\x00\x00\x01\x00\x01\x01\x00\x00", before_idat=[pal, chunk(b"tRNS", b"\x00")]))
        pc.validate_png_bytes(png(w=4, h=2, ctype=2, raw=b"".join(b"\x04" + b"\x01\x02\x03" * 4 for _ in range(2))))

    # --- limites antes da decodificação ---
    def test_file_over_512kib(self):
        self.bad(png() + b"\x00" * (513 * 1024), "acima do limite de 512 KiB")

    def test_dimensions_over_limit_rejected_before_decoding(self):
        self.bad(pc.SIGNATURE + ihdr(4096, 1) + chunk(b"IDAT", b"x") + chunk(b"IEND"), "fora do limite")
        self.bad(pc.SIGNATURE + ihdr(0, 10) + chunk(b"IDAT", b"x") + chunk(b"IEND"), "fora do limite")

    def test_decompression_bomb(self):
        big = zlib.compress(b"\x00" * (20 * 1024 * 1024))
        self.bad(pc.SIGNATURE + ihdr(4, 4) + chunk(b"IDAT", big) + chunk(b"IEND"), "maiores que o esperado")

    # --- estrutura ---
    def test_bad_signature(self):
        self.bad(b"GIF89a" + png()[6:], "assinatura")

    def test_truncated_file(self):
        d = png()
        self.bad(d[:-5], "truncado")
        self.bad(d[:len(d) - 12], "sem o bloco IEND")
        self.bad(d[:30], "truncado")

    def test_trailing_bytes_after_iend(self):
        self.bad(png(tail=b"<script>"), "depois do IEND")

    def test_corrupted_crc(self):
        d = bytearray(png())
        d[d.index(b"IDAT") + 6] ^= 0xFF  # dentro dos dados do IDAT
        self.bad(bytes(d), "CRC incorreto")

    def test_ihdr_not_first_and_duplicates(self):
        self.bad(pc.SIGNATURE + chunk(b"sRGB", b"\x00") + png()[8:], "primeiro bloco não é IHDR")
        d = png()
        self.bad(d[:33] + ihdr(4, 4) + d[33:], "IHDR repetido")
        self.bad(png(before_idat=[chunk(b"sRGB", b"\x00"), chunk(b"sRGB", b"\x00")]), "repetido")

    def test_ihdr_invalid_fields(self):
        self.bad(png(ctype=2, depth=4), "combinação inválida")
        self.bad(png(inter=1), "entrelaçada")
        bad = pc.SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 6, 1, 0, 0)) + png()[33:]
        self.bad(bad, "compressão ou de filtro")

    def test_order_rules(self):
        self.bad(png(after_idat=[chunk(b"sRGB", b"\x00")]), "fora de ordem")
        self.bad(png(ctype=6, before_idat=[chunk(b"tRNS", b"\x00\x00")]), "tRNS proibido")
        self.bad(png(w=2, h=1, ctype=3, raw=b"\x00\x00\x00"), "sem PLTE")
        self.bad(png(w=2, h=1, ctype=0, raw=b"\x00\x00\x00", before_idat=[chunk(b"PLTE", b"\x00\x00\x00")]), "PLTE proibido")
        pal = chunk(b"PLTE", b"\x00\x00\x00")
        self.bad(png(w=2, h=1, ctype=3, raw=b"\x00\x00\x00", before_idat=[chunk(b"tRNS", b"\x00"), pal]), "tRNS inválido")
        self.bad(png(w=2, h=1, ctype=3, raw=b"\x00\x00\x00", before_idat=[pal], after_idat=[pal]), "PLTE repetido")

    def test_non_contiguous_idat(self):
        # Todo bloco permitido entre dois IDAT também viola uma regra de ordem própria; a regra de
        # contiguidade é a primeira a reprovar quando um IDAT reaparece depois de outro bloco.
        d = png(idat_split=2)
        i = d.index(b"IDAT") - 4
        cut = i + 12 + struct.unpack(">I", d[i:i + 4])[0]
        self.bad(d[:cut] + chunk(b"gAMA", struct.pack(">I", 1)) + d[cut:], "fora de ordem")

    def test_forbidden_metadata_and_unknown_chunks(self):
        for k in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME", b"iCCP"):
            self.bad(png(before_idat=[chunk(k, b"autor\x00x")]), f"metadado proibido ({k.decode()})")
        self.bad(png(before_idat=[chunk(b"vpAg", b"\x00" * 9)]), "bloco não permitido (vpAg)")
        self.bad(png(before_idat=[chunk(b"pHYs", b"\x00" * 9)]), "bloco não permitido (pHYs)")
        self.bad(png(before_idat=[chunk(b"a1b2", b"")]), "tipo de bloco inválido")

    def test_iend_and_idat_rules(self):
        d = png()
        self.bad(d[:-12] + chunk(b"IEND", b"x"), "IEND não vazio")
        self.bad(pc.SIGNATURE + ihdr(4, 4) + chunk(b"IEND"), "nenhum bloco IDAT")

    # --- decodificação ---
    def test_corrupted_zlib(self):
        comp = bytearray(zlib.compress(raw_rgba(4, 4)))
        comp[5] ^= 0xFF
        self.bad(pc.SIGNATURE + ihdr(4, 4) + chunk(b"IDAT", bytes(comp)) + chunk(b"IEND"), "zlib")

    def test_truncated_image_data(self):
        comp = zlib.compress(raw_rgba(4, 4))
        self.bad(pc.SIGNATURE + ihdr(4, 4) + chunk(b"IDAT", comp[:-6]) + chunk(b"IEND"), "")
        short = zlib.compress(raw_rgba(4, 3))
        self.bad(pc.SIGNATURE + ihdr(4, 4) + chunk(b"IDAT", short) + chunk(b"IEND"), "esperado")

    def test_extra_bytes_after_zlib_stream(self):
        comp = zlib.compress(raw_rgba(4, 4)) + b"\x00\x01"
        self.bad(pc.SIGNATURE + ihdr(4, 4) + chunk(b"IDAT", comp) + chunk(b"IEND"), "sobrando")

    def test_invalid_filter_type(self):
        self.bad(png(raw=raw_rgba(4, 4, filt=9)), "tipo de filtro inválido")

    def test_palette_index_out_of_range(self):
        pal = chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        self.bad(png(w=2, h=1, ctype=3, raw=b"\x00\x00\x05", before_idat=[pal]), "fora da paleta")
        # índice fora só depois de desfiltrar (filtro Sub: 1 + 1 = 2 ≥ 2 cores)
        self.bad(png(w=2, h=1, ctype=3, raw=b"\x01\x01\x01", before_idat=[pal]), "fora da paleta")


class PackageLevel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.d = os.path.join(self.tmp, "docs")
        shutil.copytree(os.path.join(ROOT, "docs"), self.d)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def problems(self, manifest=None):
        return vp.check_package(self.d, CFG, [], manifest=manifest)[1]

    def test_legit_package_passes(self):
        self.assertEqual(self.problems(), [])

    def test_valid_png_outside_exact_paths(self):
        for rel in ("assets/brand/extra.png", "assets/brand/sub/favicon-32.png", "assets/Brand/x.png", "x.png"):
            p = os.path.join(self.d, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(png())
        probs = self.problems()
        for rel in ("extra.png", "sub/favicon-32.png", "assets/Brand/x.png", "x.png"):
            self.assertTrue(any(rel.replace("/", os.sep) in x and "fora da lista" in x for x in probs), (rel, probs))

    def test_uppercase_extension_is_caught(self):
        os.rename(os.path.join(self.d, "assets/brand/favicon-32.png"), os.path.join(self.d, "assets/brand/favicon-32.PNG"))
        probs = self.problems()
        self.assertTrue(any("favicon-32.PNG" in x and "fora da lista" in x for x in probs), probs)
        self.assertTrue(any("ativo aprovado ausente" in x for x in probs), probs)

    def test_symlink_file_and_dir(self):
        target = os.path.join(self.d, "assets/brand/favicon-32.png")
        os.remove(target)
        os.symlink(os.path.join(BRAND, "favicon-32.png"), target)
        os.symlink(BRAND, os.path.join(self.d, "assets", "link"))
        probs = self.problems()
        self.assertTrue(any("favicon-32.png: link simbólico não permitido" in x for x in probs), probs)
        self.assertTrue(any(os.path.join("assets", "link") + ": link simbólico" in x for x in probs), probs)

    def test_approved_path_with_different_content(self):
        open(os.path.join(self.d, "assets/brand/icon-192.png"), "wb").write(png(192, 192))
        probs = self.problems()
        self.assertTrue(any("icon-192.png: PNG difere do ativo aprovado" in x for x in probs), probs)

    def test_corrupted_approved_asset(self):
        p = os.path.join(self.d, "assets/brand/intelsecops-simbolo.png")
        data = bytearray(open(p, "rb").read())
        data[-20] ^= 0x55
        open(p, "wb").write(bytes(data))
        probs = self.problems()
        self.assertTrue(any("intelsecops-simbolo.png: PNG inválido" in x for x in probs), probs)

    def test_truncated_approved_asset(self):
        p = os.path.join(self.d, "assets/brand/icon-512.png")
        data = open(p, "rb").read()
        open(p, "wb").write(data[: len(data) // 2])
        self.assertTrue(any("icon-512.png: PNG inválido: arquivo truncado" in x for x in self.problems()))

    def test_missing_approved_asset(self):
        os.remove(os.path.join(self.d, "assets/brand/apple-touch-icon.png"))
        self.assertIn("assets/brand/apple-touch-icon.png: ativo aprovado ausente do pacote", self.problems())

    def test_without_manifest_no_png_is_approved(self):
        probs = self.problems(manifest={})
        self.assertEqual(sum("fora da lista" in x for x in probs), 7, probs)

    def test_manifest_with_unsafe_path_is_rejected(self):
        bad = os.path.join(self.tmp, "m.json")
        json.dump({"assets": [{"path": "../segredo.png", "sha256": "0"}]}, open(bad, "w"))
        with self.assertRaises(ValueError):
            vp.load_brand_manifest(bad)


class MissingDependency(unittest.TestCase):
    """Se o validador (dependência obrigatória) ou o manifesto faltarem, nada é aprovado."""

    def run_copy(self, keep_png_check, keep_manifest):
        tmp = tempfile.mkdtemp()
        try:
            shutil.copytree(os.path.join(ROOT, "collector"), os.path.join(tmp, "collector"))
            os.makedirs(os.path.join(tmp, "ops"))
            shutil.copy(os.path.join(ROOT, "ops", "verify_public.py"), os.path.join(tmp, "ops"))
            if keep_png_check:
                shutil.copy(os.path.join(ROOT, "ops", "png_check.py"), os.path.join(tmp, "ops"))
            if keep_manifest:
                shutil.copy(os.path.join(ROOT, "ops", "brand_assets.json"), os.path.join(tmp, "ops"))
            shutil.copytree(os.path.join(ROOT, "docs"), os.path.join(tmp, "docs"))
            r = subprocess.run([sys.executable, "-I", os.path.join(tmp, "ops", "verify_public.py"), "--package",
                                os.path.join(tmp, "docs"), "--template"], capture_output=True, text=True, timeout=60)
            return r
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_complete_copy_approves(self):
        r = self.run_copy(True, True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('"resultado": "APROVADO"', r.stdout)

    def test_missing_validator_fails_closed(self):
        r = self.run_copy(False, True)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("APROVADO", r.stdout)

    def test_missing_manifest_fails_closed(self):
        r = self.run_copy(True, False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REPROVADO", r.stdout)
        self.assertIn("manifesto de ativos indisponível", r.stdout)


@unittest.skipUnless(__import__("importlib.util").util.find_spec("PIL"), "Pillow ausente: verificação cruzada opcional não executada")
class CrossCheckWithPillow(unittest.TestCase):
    """Opcional (só em desenvolvimento): o Pillow decodifica integralmente os mesmos sete ativos."""

    def test_pillow_decodes_approved_assets(self):
        from PIL import Image
        for a in MANIFEST["assets"]:
            with Image.open(os.path.join(ROOT, "docs", a["path"])) as im:
                im.load()
                self.assertEqual(im.size, (a["width"], a["height"]))


if __name__ == "__main__":
    unittest.main()
