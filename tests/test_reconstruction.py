"""Synthetic, offline negative controls for reconstruction and review."""

import argparse
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from reconstruction import adapters, lift, pipeline, review, validation
from reconstruction.store import Case, load, save, tree


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.case = Case(self.path)
        self.addCleanup(self.case.db.close)

    def plan(self, rows):
        binary = self.path / "a.so"
        binary.write_bytes(b"build A")
        symbols = self.path / "symbols.json"
        save(symbols, dict(ScriptMethod=rows))
        args = argparse.Namespace(
            case=self.path,
            binary=binary,
            symbols=symbols,
            metadata=None,
            suite=None,
            identity=None,
            limit=5,
            filter=".*",
            assembly=None,
        )
        pipeline.plan(self.case, args)
        return args

    def test_review_contract(self):
        cases = load(ROOT / "docs/reconstruction/review.examples.json")["cases"]
        for c in cases:
            with self.subTest(c["name"]):
                self.assertEqual(review.reasons(c["record"]), c["reasons"])
        record = cases[0]["record"]
        record["checks"]["build_match"] = "true"
        self.assertEqual(review.reasons(record), ["invalid_record"])

    def test_aliases_not_collapsed(self):
        self.plan(
            [
                dict(
                    Name="Shared$$Foo", Token="0x601", GenericArgs=[t], Address=16, Signature="int Foo(int x)"
                )
                for t in ("X", "Y")
            ]
        )
        rows = pipeline.methods(self.case)
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0]["id"], rows[1]["id"])
        self.assertFalse(any(r["unique"] for r in rows))

    def test_multiple_entry_points(self):
        self.plan([dict(Name="M", Token="0x602", Address=x, Signature="int M(int x)") for x in [64, 128]])
        (m,) = pipeline.methods(self.case)
        self.assertFalse(m["unique"])
        self.assertEqual(len(m["addresses"]), 2)

    def test_untrusted_inputs(self):
        args = self.plan([dict(Name="Foo", Address=4)])
        self.assertFalse(self.case.plan()[1]["build_match"])
        args.binary.write_bytes(b"build B")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.case.plan()
        args.identity = self.path / "identity.json"
        save(args.identity, {"binary": "f" * 64})
        with self.assertRaisesRegex(ValueError, "mismatch"):
            pipeline.plan(self.case, args)

    def test_stage_mutation(self):
        p = self.case.root / "method.cs"
        p.write_text("a")
        self.case.publish("generate", {"x": 1}, [p])
        self.assertTrue(self.case.cached("generate", {"x": 1}))
        p.write_text("b")
        self.assertFalse(self.case.cached("generate", {"x": 1}))
        with self.assertRaisesRegex(ValueError, "Modified"):
            self.case.require("generate")

    def test_holdout_separation(self):
        method = dict(id="x", arity=1, name="X")
        with self.assertRaisesRegex(ValueError, "overlap"):
            validation.vectors({"by_arity": {"1": {"train": [[1]], "holdout": [[1]]}}}, method)
        with self.assertRaisesRegex(ValueError, "int32"):
            validation.vectors({"by_arity": {"1": {"train": [[2**31]]}}}, method)

    def test_abi_inference(self):
        self.assertEqual(lift.infer("int32_t F(int32_t x, const MethodInfo* method);"), 1)
        self.assertIsNone(lift.infer("int32_t F(Player* self, int x);"))
        self.assertIsNone(lift.infer("float F(float x);"))

    def test_unknown_cannot_generate(self):
        for ins in ["str w0, [x1]", "ldr w0, [x1]", "br x8", "add w0, w2, #1"]:
            cfg = dict(
                start=4,
                issues=[],
                blocks=[
                    dict(
                        start=4,
                        instructions=[dict(address=4, asm=ins), dict(address=8, asm="ret")],
                        successors=[],
                    )
                ],
            )
            with self.assertRaises(lift.Unsupported):
                lift.lift(cfg, 1)

    def test_phi_and_signed_compare(self):
        def block(pc, ops, successors):
            return dict(
                start=pc,
                instructions=[dict(address=pc + i * 4, asm=op) for i, op in enumerate(ops)],
                successors=successors,
            )

        cfg = dict(
            start=4,
            issues=[],
            blocks=[
                block(4, ["cmp w0, #1", "b.lt #20"], [20, 12]),
                block(12, ["add w0, w0, #10", "ret"], []),
                block(20, ["mov w0, #3", "ret"], []),
            ],
        )
        ir = lift.lift(cfg, 1)
        self.assertIn("p0 < 1", ir["expr"])
        self.assertEqual(ir["nodes"][-1]["op"], "phi")
        self.assertEqual(len(ir["probes"]), 1)

    def test_cpp2il_preserves_disagreement(self):
        folder = self.path / "GameCode"
        folder.mkdir()
        (folder / "Type.txt").write_text(
            "Type: A\nMethod: System.Int32 B()\nDisassembly:\n 0x4010 LDR X0, [X0]\nISIL:\n 001 Return\n"
        )
        (row,) = adapters.import_isil(self.path, "GameCode")
        self.assertEqual(row["name"], "A$$B")
        self.assertEqual(row["disassembly_first"], "ldr")
        self.assertEqual(adapters.import_isil(self.path, "Other"), [])

    def test_rollback_rejects_modified_copy(self):
        trial = self.path / "trial"
        project = trial / "Project"
        (project / "Assets").mkdir(parents=True)
        (project / "ProjectSettings").mkdir()
        v = project / "ProjectSettings/ProjectVersion.txt"
        v.write_text("version 1")
        save(trial / "rollback.json", dict(after=tree(project)))
        v.write_text("version 2")
        with self.assertRaisesRegex(ValueError, "edited"):
            review.rollback(argparse.Namespace(trial=trial, out=self.path / "out"))
