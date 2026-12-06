"""Regression and refusal cases for object lifting and Cpp2IL alignment."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from reconstruction import (
    adapters,
    advanced,
    alignment,
    lift,
    state_oracle,
    transitions,
)


def cfg(*instructions):
    return {
        "start": 16,
        "blocks": [
            {
                "start": 16,
                "instructions": [{"address": 16 + 4 * i, "asm": op} for i, op in enumerate(instructions)],
                "successors": [],
            }
        ],
        "issues": [],
    }


class AdvancedTests(unittest.TestCase):
    def setUp(self):
        self.elf = {"segments": [dict(offset=0, vaddr=16, filesz=8, flags=5)]}
        # Actual executable: add w0, w0, #1; ret. Bad display: add w0, w0, #2; ret.
        self.blob = bytes.fromhex("00040011 c0035fd6") + bytes(8) + bytes.fromhex("00080011 c0035fd6")
        self.obs = dict(disassembly=[dict(pc="0x10", asm="ADD W0, W0, 0x2"), dict(pc="0x14", asm="RET")])

    def test_wrong_address_space_even_if_mnemonic_matches(self):
        row = alignment.reconcile(self.blob, self.elf, 16, self.obs)
        self.assertEqual(row["status"], "va_used_as_file_offset")
        self.assertEqual(row["instructions"][0]["offset"], "0x0")
        self.assertEqual(row["checked"], 2)

    def test_unexplained_operand_difference_blocks(self):
        self.obs["disassembly"][0]["asm"] = "ADD W0, W0, 3"
        self.assertEqual(alignment.reconcile(self.blob, self.elf, 16, self.obs)["status"], "conflict")

    def test_aligned_and_truncated(self):
        self.obs["disassembly"][0]["asm"] = "add w0, w0, #1"
        self.assertEqual(alignment.reconcile(self.blob, self.elf, 16, self.obs)["status"], "aligned")
        self.obs["truncated"] = True
        self.assertEqual(alignment.reconcile(self.blob, self.elf, 16, self.obs)["status"], "conflict")

    def test_non_contiguous_stream_blocks(self):
        self.obs["disassembly"][1]["pc"] = "0x18"
        self.assertEqual(alignment.reconcile(self.blob, self.elf, 16, self.obs)["status"], "conflict")

    def test_offset_is_not_guessed_from_single_word(self):
        self.obs["disassembly"].pop()
        self.assertEqual(alignment.reconcile(self.blob, self.elf, 16, self.obs)["status"], "conflict")

    def test_register_aliases(self):
        self.assertEqual(
            alignment.canonical("LDR X8, [X31 + 0x60]"), alignment.canonical("ldr x8, [sp, #96]")
        )
        self.assertNotEqual(alignment.canonical("ldr x1, [sp, #8]"), alignment.canonical("ldr w1, [sp, #8]"))

    def test_isil_preserves_original_operands(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "A.txt").write_text(
                "Type: A\nMethod: System.Int32 F()\nDisassembly:\n  0x10 MOVZ W0, 0x02\n  0x14 RET\nISIL:\n  001 Return\n"
            )
            (row,) = adapters.import_isil(Path(d), None)
            self.assertEqual(row["disassembly"][0]["asm"], "MOVZ W0, 0x02")
            self.assertEqual(len(row["disassembly"]), 2)

    def test_alias_read_after_write(self):
        code = cfg("ldp x8, x9, [x0, #0x10]", "str w1, [x8, #0x10]", "ldr w0, [x9, #0x10]", "ret")
        first = dict(offset=528, width=4)
        self.assertEqual(lift.lift(code, 1, fields=[first], pointers={16: 512, 24: 512})["expr"], "p0")
        self.assertEqual(
            lift.lift(code, 1, fields=[first, dict(offset=1040, width=4)], pointers={16: 512, 24: 1024})[
                "expr"
            ],
            "p2",
        )

    def test_unknown_layout_and_foreign_store(self):
        f = [dict(offset=16, width=4)]
        for op in ["str w1, [x3, #0x10]", "str w1, [x0, #0x1c]", "str x1, [x0, #0x10]"]:
            with self.subTest(op=op), self.assertRaises(lift.Unsupported):
                lift.lift(cfg(op, "mov w0, w1", "ret"), 1, fields=f)

    def test_overlapping_layout(self):
        with self.assertRaises(lift.Unsupported):
            advanced.object_ir(
                cfg("mov w0, w1", "ret"), [dict(offset=16, width=4), dict(offset=17, width=1)], 1
            )

    def test_stack_escape(self):
        with self.assertRaises(lift.Unsupported):
            lift.lift(cfg("sub sp, sp, #0x20", "str w0, [sp, #0x20]", "ret"), 1, stack_frame=True)

    def test_control_flow_unknown_slot(self):
        c = SimpleNamespace(cfg=lambda m: cfg("ldr x8, [x0]", "ldp x3, x2, [x8, #0x178]", "br x3"))
        for offset in (None, 0, 313):
            with self.assertRaises(lift.Unsupported):
                advanced.dispatch_case(c, {}, {}, offset, "F")

    def test_invalid_state_machine(self):
        with self.assertRaises(lift.Unsupported):
            transitions.machine(None, {"name": "Game.Play$$MoveNext"})

    def test_invalid_input_types(self):
        for case in ([[1, 2]], [[True]], [[2**31]], []):
            with self.assertRaises(lift.Unsupported):
                advanced.arguments(case, [], 1)

    def test_oracle_refuses_undeclared_write(self):
        # str w1, [x0, #20] ; ret
        data = bytes.fromhex("011400b9 c0035fd6")
        with self.assertRaises(lift.Unsupported):
            state_oracle.native(
                data,
                self.elf,
                [cfg("str w1, [x0, #0x14]", "ret")],
                [dict(state=[7], args=[3])],
                [dict(offset=16, width=4)],
            )
