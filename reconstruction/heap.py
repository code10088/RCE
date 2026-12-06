"""Flatten a finite object graph by identity, and slice only scalar inputs touched by the ARM64 path."""

import re
from collections import deque

from .lift import Unsupported

PAGE = 4096
MAX_NODES = 65536


def index_graph(nodes, root):
    if not isinstance(nodes, dict) or not 0 < len(nodes) <= MAX_NODES or root not in nodes:
        raise Unsupported("invalid graph, missing root or node budget exceeded")
    queue = deque([root])
    indices = {root: 0}
    depth = {root: 0}
    while queue:
        k = queue.popleft()
        refs = nodes[k].get("refs", {})
        if not isinstance(refs, dict):
            raise Unsupported("invalid reference list")
        for target in refs.values():
            if target is None:
                continue
            if not isinstance(target, str) or target not in nodes:
                raise Unsupported("dangling object reference")
            if target not in indices:
                indices[target] = len(indices)
                depth[target] = depth[k] + 1
                queue.append(target)
    if len(indices) != len(nodes):
        raise Unsupported("unreachable graph nodes")
    return indices, max(depth.values())


def projection(ctx, owner, scenario, cfg, arity):
    nodes = scenario["nodes"]
    root = scenario["root"]
    indices, depth = index_graph(nodes, root)
    if nodes[root]["type"] != owner:
        raise Unsupported("root type mismatch")
    tables = {}
    for name in {n["type"] for n in nodes.values()}:
        table = {}
        for cls in reversed(ctx.lineage(name)):
            for f in ctx.layouts[ctx.by_type[cls]]["fields"]:
                if f["offset"] in table or not 16 <= f["offset"] <= PAGE - (f["width"] or 8):
                    raise Unsupported("invalid or overlapping object layout")
                table[f["offset"]] = f
        tables[name] = table
    for node in nodes.values():
        refs = node.get("refs", {})
        fields = {f["name"]: f for f in tables[node["type"]].values() if not f["width"]}
        if not refs.keys() <= fields.keys():
            raise Unsupported("unknown pointer field")
        for field, target in refs.items():
            if target is None:
                continue
            cls = fields[field]["type"]
            if "." not in cls:
                cls = (node["type"].rpartition(".")[0] + "." + cls).lstrip(".")
            if nodes[target]["type"] != cls:
                raise Unsupported("non-matching reference layout")
    # Require a single unambiguous chain of pointer operations. Never infer a pointer from a scalar.
    if len(cfg["blocks"]) != 1 or cfg["issues"]:
        raise Unsupported("ambiguous graph path")
    origins = {"x0": root}
    active = {}
    refs = {}
    locals_by_node = {root: 0}
    edges = []
    for row in cfg["blocks"][0]["instructions"]:
        op, _, text = row["asm"].partition(" ")
        dst = text.split(",")[0]
        if op == "mov" and dst.startswith("x") and text.split(", ")[1] in origins:
            origins[dst] = origins[text.split(", ")[1]]
            continue
        if op not in ("ldr", "ldrb", "ldp", "str", "strb", "stp"):
            if re.fullmatch("[xw][0-9]+", dst) and op not in ("cmp", "ret"):
                origins.pop("x" + dst[1:], None)
            continue
        parts = re.fullmatch(r"([wx]\d+)(?:, ([wx]\d+))?, \[(x\d+)(?:, #(\w+))?\]", text)
        if not parts or parts[3] not in origins:
            raise Unsupported("unknown heap address")
        node_id = origins[parts[3]]
        node = nodes[node_id]
        for j, reg in enumerate([parts[1], parts[2]] if parts[2] else [parts[1]]):
            width = 8 if reg.startswith("x") else 1 if op.endswith("b") else 4
            offset = int(parts[4] or "0", 0) + width * j
            field = tables[node["type"]].get(offset)
            if not field or (field["width"] or 8) != width:
                raise Unsupported("unresolved heap slot")
            slot = indices[node_id] * PAGE + offset
            if op.startswith("ld"):
                origins.pop("x" + reg[1:], None)
            if width == 8:
                if not op.startswith("ld"):
                    raise Unsupported("reference assignment requires a write barrier")
                target = node.get("refs", {}).get(field["name"])
                if target is None:
                    raise Unsupported("unobserved or null dereference")
                origins[reg] = target
                refs[slot] = indices[target] * PAGE
                defined = target in locals_by_node
                local = locals_by_node.setdefault(target, len(locals_by_node))
                edges.append(
                    dict(parent=locals_by_node[node_id], name=field["name"], target=local, existing=defined)
                )
            else:
                active[slot] = dict(field, offset=slot, node=node_id, local=locals_by_node[node_id])
    if len(active) + arity > 32:
        raise Unsupported("more than 32 simultaneously live inputs")
    if not active:
        raise Unsupported("no observed primitive fields")
    fields = list(active.values())
    rows = []
    for test in scenario["cases"]:
        states = test["values"]
        rows.append(test["args"] + [states[f["node"]][f["name"]] for f in fields])
    return dict(
        fields=fields,
        pointers=refs,
        rows=rows,
        edges=edges,
        node_count=len(nodes),
        depth=depth,
        types=sorted(tables),
        live_nodes=len(locals_by_node),
    )


def evaluate(ctx, m, item, label):
    from .advanced import object_ir, object_source, verify_state

    owner = m["name"].split("$$")[0]
    sig = m["signature"]
    if m["static"] is not False or not re.fullmatch(
        r"int32_t \w+ \(\w+\* __this,(?: int32_t \w+,)* const MethodInfo\* method\);", sig
    ):
        raise Unsupported("unsupported heap signature")
    cfg = ctx.cfg(m)
    if cfg["start"] not in ctx.layouts[m["type_index"]]["addresses"]:
        raise Unsupported("unpaired method layout")
    arity = sig.count("int32_t ") - 1
    variants = []
    source = []
    for i, s in enumerate(item["scenarios"]):
        graph = projection(ctx, owner, s, cfg, arity)
        ir = object_ir(cfg, graph["fields"], arity, graph["pointers"])
        observations = verify_state(ctx, cfg, ir, graph["rows"])
        variants.append(dict(graph=graph, ir=ir, observations=observations))
        source.append(object_source(label + "_" + str(i), ir))
    if not variants:
        raise Unsupported("missing heap scenarios")
    return dict(
        source="\n".join(source),
        variants=variants,
        observations=[o for v in variants for o in v["observations"]],
    )
