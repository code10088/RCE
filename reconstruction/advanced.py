"""Advanced native evidence: layouts, receiver-specific dispatch, generics and state machines."""

import re
import struct
from collections import defaultdict
from pathlib import Path

from static import _elf

from . import heap, transitions
from .lift import Unsupported, decode, lift
from .pipeline import methods
from .state_oracle import native
from .store import key, load, save, sha, write
from .validation import build_worker, compile_rows


def layouts(path, selected):
    """Join Dumper layout blocks to metadata by type index, never by short class name alone."""
    wanted = {m["type_index"] for m in selected if m.get("type_index") is not None}
    text = path.read_text("utf-8-sig")
    result = {}
    for m in re.finditer(
        r"(?m)^(?P<header>[^\r\n]*\b(?:class|struct)\s+[^\r\n]+?) // TypeDefIndex: (?P<idx>\d+)\s*\{(?P<body>[\s\S]*?)^\}",
        text,
    ):
        idx = int(m["idx"])
        if idx not in wanted:
            continue
        head = m["header"]
        fields = []
        for t, name, off in re.findall(
            r"(?m)^\s*(?:public|protected|internal|private)\s+([^\s]+) ([^;]+); // (0x[0-9a-fA-F]+)",
            m["body"],
        ):
            if t == "static":
                continue
            fields.append(dict(type=t, name=name, offset=int(off, 0), width={"int": 4, "bool": 1}.get(t)))
        base = head.split(" : ", 1)[1].split(",")[0].strip() if " : " in head else None
        result[idx] = dict(
            header=head,
            base=base,
            fields=fields,
            addresses=[int(x, 16) for x in re.findall(r"// RVA: 0x([0-9A-Fa-f]+)", m["body"])],
        )
    return result


def scalar(value):
    return type(value) is int and -(2**31) <= value < 2**31


def arguments(spec, fields, arity):
    if not isinstance(spec, list) or not 1 <= len(spec) <= 1024:
        raise Unsupported("need 1..1024 frozen observations")
    result = []
    for row in spec:
        if len(row) != arity + len(fields) or not all(scalar(v) for v in row):
            raise Unsupported("invalid argument/state dimensions")
        if any(f["width"] == 1 and v not in (0, 1) for f, v in zip(fields, row[arity:])):
            raise Unsupported("invalid byte field")
        result.append(dict(args=row[:arity], state=row[arity:]))
    return result


def eval_rows(expressions, rows):
    arity = len(rows[0])
    if arity > 32:
        raise Unsupported("too many expression inputs")
    replies = compile_rows([dict(expr=x, probes=[], arity=arity, inputs=rows) for x in expressions])
    for r in replies:
        if not r["ok"]:
            raise Unsupported(r["error"][:180])
    return [list(x) for x in zip(*[[v["value"] for v in r["values"]] for r in replies])]


def object_ir(cfg, fields, arity, pointers=None):
    seen = set()
    for f in fields:
        if not f["width"] or f["offset"] < 16 or f["offset"] + f["width"] > heap.PAGE * heap.MAX_NODES:
            raise Unsupported("non-primitive, static or out-of-range layout")
        part = set(range(f["offset"], f["offset"] + f["width"]))
        if seen & part:
            raise Unsupported("aliased field layout")
        seen.update(part)
    if not fields:
        raise Unsupported("no instance fields")
    ir = lift(cfg, arity, fields=fields, pointers=pointers)
    final = [
        lift(cfg, arity, fields=fields, pointers=pointers, return_field=f["offset"])["expr"] for f in fields
    ]
    return dict(
        pointers=pointers or {},
        expressions=[ir["expr"], *final],
        accesses=ir["accesses"],
        probes=ir["probes"],
        fields=fields,
        arity=arity,
        ssa=ir["nodes"],
    )


def verify_state(ctx, cfg, ir, rows, dispatch=None):
    inputs = arguments(rows, ir["fields"], ir["arity"])
    cfgs = [dispatch[0], cfg] if dispatch else [cfg]
    trace = native(
        ctx.blob,
        ctx.elf,
        cfgs,
        inputs,
        ir["fields"],
        dispatch[1] if dispatch else None,
        pointers=ir.get("pointers"),
    )
    out = eval_rows(ir["expressions"], rows)
    observations = []
    for row, ref, actual in zip(rows, trace, out):
        expected = [ref["value"], *ref["state"]]
        observations.append(
            dict(
                input=row,
                expected=expected,
                actual=actual,
                match=expected == actual,
                writes=ref["writes"],
                trace=ref["trace"],
            )
        )
    return observations


def object_source(name, ir):
    count = ir["arity"]
    params = ", ".join([f"int p{i}" for i in range(count)] + ["int[] fields"])
    body = [f"public static int {name}({params})", "{", "    unchecked {"]
    for i, f in enumerate(ir["fields"]):
        body.append(f"        int p{i + count} = fields[{i}]; // +0x{f['offset']:x}")
    body.append("        int result = " + ir["expressions"][0] + ";")
    for i, x in enumerate(ir["expressions"][1:]):
        if x != f"p{i + count}":
            body.append(f"        fields[{i}] = {x};")
    return "\n".join([*body, "        return result;", "    }", "}"])


class NativeCase:
    def __init__(self, case, doc, dump):
        self.blob = Path(doc["sources"]["binary"]["path"]).read_bytes()
        self.elf = _elf.load_segments(self.blob)
        if not self.elf["little"] or self.elf["machine"] != 183:
            raise ValueError("Expected ARM64")
        self.all = methods(case)
        self.names = defaultdict(list)
        self.by_name = defaultdict(list)
        self.by_type = {}
        for m in self.all:
            for addr in m["addresses"]:
                self.names[int(addr, 0)].append(m["name"])
            self.by_name[m["name"]].append(m)
            if m["scope"] and m["type_index"] is not None:
                self.by_type[m["name"].split("$$")[0]] = m["type_index"]
        self.layouts = layouts(dump, [m for m in self.all if m["scope"]])
        self.cfgs = {}

    def get(self, name):
        choices = [m for m in self.by_name[name] if m["scope"]]
        if len(choices) != 1 or not choices[0]["unique"] or not choices[0]["token"]:
            raise Unsupported("unresolved, shared or ambiguous method: " + name)
        return choices[0]

    def cfg(self, m):
        addr = int(m["addresses"][0], 0)
        if addr not in self.cfgs:
            self.cfgs[addr] = decode(self.blob, self.elf, addr, self.names, 16384)
        return self.cfgs[addr]

    def lineage(self, owner):
        result = []
        while owner:
            if owner in result or owner not in self.by_type:
                raise Unsupported("incomplete base class: " + owner)
            result.append(owner)
            layout = self.layouts.get(self.by_type[owner])
            if layout is None:
                raise Unsupported("missing layout")
            base = layout["base"]
            if base in (None, "object", "System.Object", "ValueType"):
                break
            owner = base if base in self.by_type else (owner.rpartition(".")[0] + "." + base).lstrip(".")
        return result

    def instance(self, m, receiver=None):
        if m["static"] is not False or not re.fullmatch(
            r"int32_t \w+ \(\w+\* __this,(?: int32_t \w+,)* const MethodInfo\* method\);", m["signature"]
        ):
            raise Unsupported("need an int instance method with int arguments")
        owner = m["name"].split("$$")[0]
        lineage = self.lineage(receiver or owner)
        if owner not in lineage:
            raise Unsupported("receiver does not derive from implementation")
        fields = [f for t in reversed(lineage) for f in self.layouts[self.by_type[t]]["fields"]]
        cfg = self.cfg(m)
        if cfg["start"] not in self.layouts[m["type_index"]]["addresses"]:
            raise Unsupported("layout does not match current method RVA")
        arity = m["signature"].count("int32_t ") - 1
        return cfg, object_ir(cfg, fields, arity)


def graph_case(ctx, m, item, label):
    cfg = ctx.cfg(m)
    owner = m["name"].split("$$")[0]
    if m["static"] is not False or not m["signature"].startswith("int32_t "):
        raise Unsupported("object method signature")
    arity = m["signature"].count("int32_t ") - 1
    if m["signature"].count(",") != arity + 1:
        raise Unsupported("non-int argument")
    layout = ctx.layouts[m["type_index"]]
    if cfg["start"] not in layout["addresses"]:
        raise Unsupported("layout RVA mismatch")
    variants = []
    sources = []
    for j, scenario in enumerate(item["scenarios"]):
        aliases = scenario["aliases"]
        fields = []
        pointers = {}
        regions = {}
        for f in layout["fields"]:
            if f["width"]:
                fields.append(f)
                continue
            ref = f["name"]
            if ref not in aliases or not isinstance(aliases[ref], str):
                raise Unsupported("unbound object reference")
            cls = owner.rpartition(".")[0] + "." + f["type"]
            target = aliases[ref]
            if target not in regions:
                shift = 512 * (1 + len(regions))
                regions[target] = (shift, cls)
                for base in reversed(ctx.lineage(cls)):
                    for child in ctx.layouts[ctx.by_type[base]]["fields"]:
                        if child["offset"] >= 508 or not child["width"]:
                            raise Unsupported("unsupported object graph depth")
                        fields.append(
                            dict(child, offset=shift + child["offset"], name=ref + "." + child["name"])
                        )
            if regions[target][1] != cls:
                raise Unsupported("alias has conflicting types")
            pointers[f["offset"]] = regions[target][0]
        ir = object_ir(cfg, fields, arity, pointers)
        rows = verify_state(ctx, cfg, ir, scenario["rows"])
        sources.append(object_source(label + "_" + str(j), ir))
        variants.append(dict(aliases=aliases, ir=ir, observations=rows))
    if not variants:
        raise Unsupported("empty receiver graph")
    return dict(
        variants=variants,
        source="\n".join(sources),
        observations=[x for v in variants for x in v["observations"]],
    )


def dispatch_case(ctx, m, spec, base_offset, label):
    cfg = ctx.cfg(m)
    code = [i["asm"] for b in cfg["blocks"] for i in b["instructions"]]
    match = re.fullmatch(
        r"ldr (x\d+), \[x0\];ldp (x\d+), (x\d+), \[\1, #(0x[a-f0-9]+|\d+)\];br \2", ";".join(code)
    )
    if not match or not base_offset:
        raise Unsupported("no validated vtable tail dispatch or missing vtable offset")
    off = int(match[4], 0)
    if not 0 < base_offset <= off <= 4080 or (off - base_offset) % 16:
        raise Unsupported("invalid slot")
    slot = (off - base_offset) // 16
    cases = []
    for receiver, rows in spec.items():
        lineage = ctx.lineage(receiver)
        if not any(x.replace(".", "_") + "_o*" in m["signature"] for x in lineage):
            raise Unsupported("receiver not assignable")
        targets = []
        for owner in lineage:
            targets = [
                v for v in ctx.all if v["scope"] and v["slot"] == slot and v["name"].split("$$")[0] == owner
            ]
            if targets:
                break
        if len(targets) != 1:
            raise Unsupported("non-unique dispatch slot")
        target = ctx.get(targets[0]["name"])
        impl, ir = ctx.instance(target, receiver)
        observed = verify_state(ctx, impl, ir, rows, (cfg, off))
        cases.append(
            dict(
                receiver=receiver,
                target=target["name"],
                slot=slot,
                offset=off,
                observations=observed,
                ir=ir,
                source=object_source(label + "_" + str(len(cases)), ir),
            )
        )
    if not cases:
        raise Unsupported("no receiver cases")
    return dict(
        receivers=cases,
        source="\n".join(x["source"] for x in cases),
        observations=[t for c in cases for t in c["observations"]],
    )


def generic_case(ctx, m, rows, label):
    cfg = ctx.cfg(m)
    ref = m["generic"] == ["object"]
    if not (m["generic"] in (["int"], ["object"]) and "(bool " in m["signature"]):
        raise Unsupported("unsupported closed generic signature")
    if not re.search(
        r"\(bool \w+, (int32_t|Il2CppObject\*) \w+, \1 \w+, const MethodInfo_\w+\* method\);", m["signature"]
    ):
        raise Unsupported("not a two-value generic choice")
    ir = lift(cfg, 3, stack_frame=True)
    # A generic select is only valid when both exits return the original values, never arithmetic on references.
    if not re.fullmatch(r"\([()p0-9 &!<=>]+ \? p[12] : p[12]\)", ir["expr"]) or not ir["probes"]:
        raise Unsupported("unproven reference choice")
    if not re.fullmatch(r"[()p0-9 &!<=>]+", ir["probes"][0]) or re.search(r"p[1-9]", ir["probes"][0]):
        raise Unsupported("condition depends on values")
    if {x[0] for x in rows} != {0, 1}:
        raise Unsupported("both boolean paths required")
    inputs = arguments(rows, [], 3)
    if ref:
        for v in inputs:
            v["args"][1:] = [0 if x == 0 else 0x100000000 + (x & 0xFFFFFFFF) for x in v["args"][1:]]
    refs = native(ctx.blob, ctx.elf, [cfg], inputs, wide=ref)
    results = eval_rows([ir["expr"]], rows)
    compare = []
    for vals, truth, [res] in zip(rows, refs, results):
        actual = (0 if res == 0 else 0x100000000 + (res & 0xFFFFFFFF)) if ref else res
        compare.append(
            dict(input=vals, expected=truth["value"], actual=actual, match=actual == truth["value"])
        )
    arms = re.search(r"\? (p[12]) : (p[12])", ir["expr"])
    return dict(
        instance=m["generic"],
        ir=ir,
        observations=compare,
        source=f"public static T {label}<T>(bool first, T p1, T p2) {{ int p0=first?1:0; return {ir['probes'][0]} ? {arms[1]} : {arms[2]}; }}",
    )


def analyze(case, args):
    import json
    import subprocess

    import capstone
    import unicorn

    from .alignment import reconcile
    from .pipeline import evidence
    from .validation import DLL

    parent, doc = case.plan()
    if not doc["build_match"]:
        raise ValueError("Advanced analysis requires paired ELF, metadata and symbols")
    dump = (args.dump or Path(doc["sources"]["symbols"]["path"]).with_name("dump.cs")).resolve(strict=True)
    proof = load(doc["sources"]["identity"]["path"])
    if proof.get("dump_sha256") and proof["dump_sha256"] != sha(dump):
        raise ValueError("Mismatched layout dump")
    ctx = NativeCase(case, doc, dump)
    from .discovery import discover

    suite = load(args.suite) if args.suite else discover(ctx, args.vtable_offset)
    worker = build_worker()
    inputs = dict(
        parent=parent,
        dump=sha(dump),
        suite=key(suite),
        worker=worker,
        unicorn=unicorn.__version__,
        capstone=capstone.__version__,
    )
    if args.resume and case.cached("advanced", inputs):
        return case.require("advanced")[1]["details"]["exit_code"]
    if not 1 <= len(suite["methods"]) <= 500:
        save(case.root / "discovery.json", suite)
        raise ValueError("Select 1..500 advanced methods; see discovery.json for exclusions")
    extras = evidence(doc)
    out = case.root / "advanced"
    out.mkdir(exist_ok=True)
    records = []
    parts = []
    files = []
    labels = set()
    for item in suite["methods"]:
        name = item["name"]
        kind = item["kind"]
        label = item["label"]
        if not re.fullmatch("[A-Z][a-zA-Z0-9_]{0,90}", label) or label in labels:
            raise ValueError("Invalid or duplicate label")
        labels.add(label)
        record = dict(name=name, kind=kind, label=label)
        try:
            m = ctx.get(name)
            if not m["selected"]:
                raise Unsupported("not in frozen selection")
            record["method"] = m["id"]
            addr = int(m["addresses"][0], 0)
            for origin, table in extras.items():
                if addr not in table:
                    continue
                row = table[addr]
                if row.get("name") != name:
                    raise Unsupported("method name conflict: " + origin)
                if origin == "cpp2il":
                    record["alignment"] = reconcile(ctx.blob, ctx.elf, addr, row)
                    if record["alignment"]["status"] == "conflict":
                        raise Unsupported("unresolved Cpp2IL conflict")
                elif not row.get("bytes_checked") or row.get("truncated"):
                    raise Unsupported("unverified external evidence")
            if kind == "object":
                cfg, ir = ctx.instance(m)
                detail = dict(
                    ir=ir,
                    source=object_source(label, ir),
                    observations=verify_state(ctx, cfg, ir, item["rows"]),
                )
            elif kind == "heap":
                detail = heap.evaluate(ctx, m, item, label)
            elif kind == "graph":
                detail = graph_case(ctx, m, item, label)
            elif kind == "virtual":
                detail = dispatch_case(ctx, m, item["receivers"], suite.get("vtable_offset"), label)
            elif kind == "generic":
                detail = generic_case(ctx, m, item["rows"], label)
            elif kind == "iterator":
                detail = transitions.iterator(ctx, m, item["rows"], label)
            elif kind == "async":
                detail = transitions.async_method(ctx, m, label)
            else:
                raise Unsupported("unsupported analysis kind")
            obs = detail["observations"]
            status = detail.get("status") or (
                "native_samples_match" if obs and all(x["match"] for x in obs) else "counterexample"
            )
            record.update(status=status, **{k: v for k, v in detail.items() if k != "status"})
            if status in ("native_samples_match", "async_candidate") and detail.get("source"):
                parts.append(detail["source"])
        except (
            Unsupported,
            KeyError,
            IndexError,
            ValueError,
            TypeError,
            RecursionError,
            struct.error,
        ) as exc:
            record.update(status="blocked", reason=str(exc))
        records.append(record)
    code = "public static class RecoveredTransitions {\n" + "\n\n".join(parts) + "\n}\n"
    from .typed_source import emit

    named, source_issues = emit(ctx, records)
    code += "\n" + named + "\n"
    write(out / "RecoveredTransitions.cs", code)
    result = subprocess.run(
        ["dotnet", str(DLL), "--compile-check"],
        input=code.encode(),
        capture_output=True,
        timeout=45,
        check=True,
    )
    compiler = json.loads(result.stdout)
    counts = dict(
        methods=len(records),
        native_verified=sum(r["status"] == "native_samples_match" for r in records),
        matched_vectors=sum(sum(x["match"] for x in r.get("observations", [])) for r in records),
        async_candidates=sum(r["status"] == "async_candidate" for r in records),
        blocked=sum(r["status"] in ("blocked", "counterexample", "structural_only") for r in records),
    )
    report = dict(
        build=doc["build"],
        typed_issues=source_issues,
        inputs=inputs,
        summary=counts,
        compiler=compiler,
        records=records,
        integration="review_only",
        scope="Native samples compare final fields and return. Async candidates need scheduler validation.",
    )
    save(out / "transitions.json", report)
    save(out / "suite.json", suite)
    files.extend([out / "transitions.json", out / "RecoveredTransitions.cs", out / "suite.json"])
    code = 3 if counts["blocked"] or source_issues or not compiler["ok"] else 0
    case.publish("advanced", inputs, files, dict(counts, exit_code=code))
    print(counts, "compiled:", compiler["ok"])
    for row in records:
        print(row["label"], row["status"], row.get("reason", ""))
    return code
