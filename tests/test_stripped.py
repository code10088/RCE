"""Negative controls and proofs for anonymous Android images."""

import unittest
from types import SimpleNamespace

import capstone

from reconstruction.elf_runtime import (
    RuntimeELF,
    packed_rela,
    relr_words,
    sleb,
    stub_slot,
)
from reconstruction.lift import Unsupported
from reconstruction.pair_image import Image
from reconstruction.structure import one, state_store
from reconstruction.symbolic import Explorer, solver_library


def instructions(src):
    dis = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    return list(dis.disasm(bytes.fromhex(src), 0x1000))


class AndroidLoaderTests(unittest.TestCase):
    def test_relr_bitmap(self):
        self.assertEqual(list(relr_words([0x1000, 11, 3])), [0x1000, 0x1008, 0x1018, 0x1200])
        with self.assertRaises(Unsupported):
            list(relr_words([3]))
        with self.assertRaises(Unsupported):
            list(relr_words([2]))

    def test_aps2(self):
        # 2 entries, initial offset 0, common delta 8, common relative type, cumulative addend +3.
        stream = b"APS2" + bytes([2, 0, 2, 15, 8, 0x83, 8, 3])
        self.assertEqual(list(packed_rela(stream)), [(8, 1027, 3), (16, 1027, 6)])
        for data in [stream[:-1], stream + b"\x01", b"APS2\x02\x00\x03\x00", b"AAAA", b"APS2\x7f\x00"]:
            with self.assertRaises(Unsupported):
                list(packed_rela(data))

    def test_sleb_limits(self):
        self.assertEqual(sleb(b"\x7e", 0), (-2, 1))
        with self.assertRaises(Unsupported):
            sleb(b"\x80" * 12, 0)

    def test_stub_operand_check(self):
        self.assertEqual(stub_slot(0x20F6EE0, (0x90000470, 0xF9412A11, 0x91094210)), 0x2182250)
        self.assertIsNone(stub_slot(0x20F6EE0, (0x90000470, 0xF9412A11, 0x91094610)))

    def test_reject_stale_extent(self):
        x = RuntimeELF.__new__(RuntimeELF)
        x.extents = {}
        x.sources = {}
        x.conflicts = set()
        x.rx = [(32, 256)]
        x.add_extent(64, 8, "symbols")
        x.add_extent(64, 12, "frame")
        x.add_extent(64, 8, "fallback")
        self.assertIn(64, x.conflicts)
        self.assertNotIn(64, x.extents)

    def test_malformed_header(self):
        with self.assertRaises(Unsupported):
            RuntimeELF(b"\x7fELF\x02\x01" + bytes(60))

    def test_type_hierarchy(self):
        img = Image.__new__(Image)
        img.parents = {"A": {"B"}, "B": {"Exception"}}
        self.assertTrue(img.assignable("A", "Exception"))
        self.assertFalse(img.assignable("B", "A"))
        img.parents["B"] = {"A"}
        with self.assertRaises(Unsupported):
            img.assignable("B", "Exception")
        img.parents["B"] = {"A", "Exception"}
        with self.assertRaises(Unsupported):
            img.assignable("B", "Exception")

    def test_role_evidence(self):
        code = [
            SimpleNamespace(mnemonic="mov", op_str="w8, #-1"),
            SimpleNamespace(mnemonic="str", op_str="w8, [x19, #0x38]"),
        ]
        self.assertEqual(state_store(code)[56], {-1})
        with self.assertRaises(Unsupported):
            one([1, 2], "ambiguous")


class SymbolicTests(unittest.TestCase):
    def setUp(self):
        try:
            solver_library()
        except Unsupported as e:
            self.skipTest(str(e))

    def test_opaque_branch(self):
        # add w9,w0,#1; mul w9,w9,w0; tbnz w9,#0,trap; add w0,w0,#17; ret; brk
        cfg, ir = Explorer(instructions("09040011 297d001b 69000037 00440011 c0035fd6 000020d4"), 1).run()
        self.assertEqual(ir["expr"], "(p0 + 17)")
        self.assertEqual(len(ir["symbolic"]["discarded"]), 1)
        self.assertEqual(cfg["instructions"], 5)

    def test_mba_add(self):
        cfg, ir = Explorer(instructions("0800014a 0900010a 0005090b c0035fd6"), 2).run()
        self.assertEqual(ir["expr"], "(p0 + p1)")
        self.assertTrue(ir["symbolic"]["rewrites"])

    def test_real_trap_not_discarded(self):
        with self.assertRaises(Unsupported):
            Explorer(instructions("40000034 c0035fd6 000020d4"), 1).run()

    def test_fail_closed(self):
        for text in ["00000014", "00001fd6", "000000b9", "000040b9", "00000094", "20000014", "000020d4"]:
            with self.subTest(code=text), self.assertRaises(Unsupported):
                Explorer(instructions(text), 1).run()
