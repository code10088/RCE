"""Negative tests and sealed self-fixture coverage for managed and native residual analysis."""

import tempfile
import unittest
from pathlib import Path

from reconstruction.contextual import (
    generic_context,
    native_summary,
    summarize_il,
)
from reconstruction.heap import index_graph, projection
from reconstruction.lift import Unsupported
from reconstruction.residual import replay_check


class GraphTests(unittest.TestCase):
    def test_very_deep_cycle_and_shared_root(self):
        nodes = {str(i): {"refs": {"Next": str((i + 1) % 32768), "Other": "0"}} for i in range(32768)}
        ids, depth = index_graph(nodes, "0")
        self.assertEqual((len(ids), depth, ids["0"]), (32768, 32767, 0))

    def test_bad_graphs(self):
        for doc in [{"a": {"refs": {"x": "b"}}}, {"a": {}, "b": {}}, {"a": {"refs": []}}]:
            with self.assertRaises(Unsupported):
                index_graph(doc, "a")

    def test_projection_closes_cycle(self):
        class Context:
            by_type = {"Demo.N": 1}
            layouts = {
                1: {
                    "fields": [
                        dict(name="N", offset=16, width=None, type="N"),
                        dict(name="Value", offset=24, width=4, type="int"),
                    ]
                }
            }

            def lineage(self, t):
                return [t]

        graph = {
            "root": "a",
            "nodes": {"a": {"type": "Demo.N", "refs": {"N": "a"}}},
            "cases": [dict(args=[3], values={"a": {"Value": 9}})],
        }
        cfg = {
            "issues": [],
            "blocks": [{"instructions": [{"asm": "ldr x8, [x0, #0x10]"}, {"asm": "ldr w0, [x8, #0x18]"}]}],
        }
        p = projection(Context(), "Demo.N", graph, cfg, 1)
        self.assertEqual(p["pointers"], {16: 0})
        self.assertEqual(p["rows"], [[3, 9]])
        graph["nodes"]["a"]["refs"]["N"] = None
        with self.assertRaises(Unsupported):
            projection(Context(), "Demo.N", graph, cfg, 1)


class ContextTests(unittest.TestCase):
    def test_nested_arity(self):
        base, declared, applied = generic_context("Game.Map<A,Pair<B,C>>$$Add<List<int[,]>,string>")
        self.assertEqual(base, "Game.Map`2$$Add")
        self.assertEqual(declared, ["A", "Pair<B,C>"])
        self.assertEqual(applied, ["List<int[,]>", "string"])

    def test_generated_names_not_generic(self):
        n = "Game.Type.<Collect>d__4$$MoveNext"
        self.assertEqual(generic_context(n), (n, [], []))

    def test_context_not_merged_by_address(self):
        methods = [
            dict(
                id=str(i),
                name="Registry<" + t + ">$$Apply<int>",
                token="x",
                selected=True,
                addresses=["0x100"],
            )
            for i, t in enumerate(["A", "B"])
        ]
        data = native_summary({str(i): dict(implementations=[]) for i in range(2)}, methods)
        self.assertEqual(len(data["generic_definitions"]["Registry`1$$Apply"]), 2)

    def test_no_adjacent_method_false_positive(self):
        instructions = [
            {"address": i, "asm": s}
            for i, s in [(32, "ldr w8, [x0, #0x10]"), (36, "blr x1"), (40, "str w8, [x0, #0x10]")]
        ]
        records = {
            "a": {
                "implementations": [
                    {"cfg": {"start": 16, "calls": [], "blocks": [dict(instructions=instructions)]}}
                ]
            }
        }
        methods = [
            dict(id="a", selected=True, name="M", addresses=["0x10"]),
            dict(selected=False, addresses=["0x20"]),
        ]
        self.assertFalse(native_summary(records, methods)["possible_interleavings"])
        methods.pop()
        self.assertEqual(len(native_summary(records, methods)["possible_interleavings"]), 1)

    def test_custom_awaiter_region_and_rethrow(self):
        record = dict(
            label="C$$MoveNext",
            events=[
                {"op": "call", "target": "Game.Wait::GetResult", "offset": 10},
                {"op": "rethrow", "target": None, "offset": 18},
            ],
            exceptions=[dict(kind="Catch")],
        )
        summary = summarize_il(dict(records=[record], assembly="Sample"))
        self.assertEqual(summary["awaiters"][0]["awaiter_types"], ["Game.Wait"])
        self.assertEqual(summary["exception_regions"][0]["exits"][0]["op"], "rethrow")

    def test_replay_wrong_elf(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "registered.so").write_bytes(b"unrelated")
            with self.assertRaisesRegex(ValueError, "binary"):
                replay_check(dict(sources={"binary": {"hash": "0" * 64}}), p / "a.dll", p)
