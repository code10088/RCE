"""Regression tests use synthetic data, without any game source, assemblies or prior cases."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from reconstruction.lift import Unsupported
from reconstruction.pair import vectors
from reconstruction.pair_codegen import ident, landing_pad
from reconstruction.pair_controls import mutate
from reconstruction.pair_image import extract, sections
from reconstruction.pair_verify import compare, i32, inputs
from reconstruction.store import load, save


class PairTests(unittest.TestCase):
    def test_only_game_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            tool = root / "tools/Il2CppDumper-6.7.46"
            tool.mkdir(parents=True)
            save(tool / "config.json", dict(GenerateDummyDll=True))
            binary = root / "libil2cpp.so"
            metadata = root / "global-metadata.dat"
            binary.write_bytes(b"elf")
            metadata.write_bytes(b"meta")
            (root / "GameCode.dll").write_bytes(b"forbidden")
            out = root / "symbols"

            def probe(cmd, cwd, **kw):
                self.assertEqual({p.name for p in cwd.iterdir()}, {"parser", binary.name, metadata.name})
                self.assertFalse(load(cwd / "parser/config.json")["GenerateDummyDll"])
                self.assertNotIn("GameCode.dll", str(cmd))
                save(out / "script.json", {})
                return SimpleNamespace(returncode=0, stdout=b"ok")

            with (
                patch("reconstruction.pair_image.ROOT", root),
                patch("reconstruction.pair_image.install_zip"),
                patch("subprocess.run", side_effect=probe),
            ):
                extract(binary, metadata, out)
            self.assertTrue(load(tool / "config.json")["GenerateDummyDll"])

    def test_vector_channel_does_not_include_oracle(self):
        r = dict(id="0-0", args=[2, -1], native="SecretExpected", events=["event"])
        self.assertEqual(vectors([dict(cases=[r])]), "0-0 0 2 -1\n")

    def test_comparison_fails_closed(self):
        r = dict(cases=[dict(id="1", native="ok")], models={}, coverage=dict(executed=2, total=3))
        self.assertRaises(ValueError, compare, [r], {})
        self.assertRaises(ValueError, compare, [r], {"1": "ok", "2": "ok"})
        self.assertEqual(compare([r], {"1": "wrong"})["passed"], 0)
        r["cases"][0]["incomparable"] = "unknown"
        self.assertEqual(compare([r], {"1": "ok"})["passed"], 0)

    def test_unsupported_inputs(self):
        for b in (b"", b"x" * 128, b"\x7fELF\x02\x01" + bytes(100)):
            with self.assertRaises(Unsupported):
                sections(b)
        for name in ("a.b", "E();", "a\nBad", "a b", "123"):
            with self.assertRaises(Unsupported):
                ident(name)

    def test_reject_missing_catch(self):
        img = SimpleNamespace(asm=lambda a: [], plt={})
        with self.assertRaises(Unsupported):
            landing_pad(img, 0x104)

    def test_cancellation_probes_include_boundaries(self):
        rows = list(inputs("async_entry", {"states": [1, 2], "token": True}))
        self.assertEqual(set(x[1] for x in rows), {-1, 0, 1, 2, 3})
        self.assertIn([-2147483648, -1], rows)
        self.assertEqual(i32(0x80000000), -2147483648)
        self.assertEqual(i32(0x1FFFFFFFF), -1)

    def test_setter_mutant_is_scoped(self):
        body = "public void SetStateMachine(IAsyncStateMachine machine) { builder.SetStateMachine(machine); }"
        source = "\n".join(
            "public struct " + s + " : IAsyncStateMachine { " + body + " }" for s in ["One", "Two"]
        )
        result, _ = mutate(source, dict(source=body, kind="setter", machine="Two"))
        self.assertEqual(result.splitlines()[0], source.splitlines()[0])
        self.assertNotIn("builder.SetStateMachine", result.splitlines()[1])
