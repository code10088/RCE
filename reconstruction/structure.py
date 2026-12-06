"""Recover state-machine roles without needing application-level identifiers."""

import re
from collections import defaultdict

from .lift import Unsupported


def one(items, reason):
    matches = list(items)
    if len(matches) != 1:
        raise Unsupported(reason)
    return matches[0]


def refs(img, m):
    """Follow page-relative GOT loads to the metadata slot, with signed VA translation."""
    pages = {}
    result = []
    for i in img.asm(m["pc"]):
        p = i.op_str.split(", ")
        if i.mnemonic == "adrp":
            pages[p[0]] = int(p[1].lstrip("#"), 0)
        elif i.mnemonic == "ldr":
            match = re.fullmatch(r"x\d+, \[(x\d+)(?:, #(\w+))?\]", i.op_str)
            if match and match[1] in pages:
                slot = pages[match[1]] + int(match[2] or "0", 0)
                cell = img.relocations.get(slot, slot)
                if cell in img.cells:
                    result.append(img.cells[cell])
            pages.pop(p[0], None)
        elif i.mnemonic in ("add", "sub", "mov", "ldp", "ldrb", "ldur"):
            pages.pop("x" + p[0][1:], None)
        elif i.mnemonic == "bl":
            pages = {k: v for k, v in pages.items() if int(k[1:]) >= 19}
    return result


def state_store(code):
    values = {}
    stores = defaultdict(set)
    for i in code:
        mov = re.fullmatch(r"(w\d+), #(-?\w+)", i.op_str)
        if mov and i.mnemonic == "mov":
            values[mov[1]] = int(mov[2], 0)
        elif i.mnemonic == "str":
            mem = re.fullmatch(r"(w\d+), \[(x\d+)(?:, #(\w+))?\]", i.op_str)
            if mem and mem[1] in values:
                stores[int(mem[3] or "0", 0)].add(values[mem[1]])
        elif i.mnemonic == "bl":
            values.clear()
        elif i.mnemonic not in ("cmp", "cbz", "cbnz", "stp", "strb", "tbnz", "tbz"):
            values.pop(i.op_str.split(",")[0], None)
    return stores


def recover_structure(img):
    owners = defaultdict(list)
    for m in img.all:
        owners[m["name"].split("$$")[0]].append(m)
    report = []
    for owner, members in owners.items():
        layout = img.layouts.get(img.types[owner])
        if not layout:
            continue
        async_type = "IAsyncStateMachine" in layout["header"]
        iterator = "IEnumerator" in layout["header"] and "IEnumerable" in layout["header"]
        if not async_type and not iterator:
            continue
        entry = dict(type=owner, kind="async" if async_type else "iterator", status="unresolved")
        report.append(entry)
        try:
            parent = owner.rpartition(".")[0]
            parents = [m for m in owners[parent] if m["static"]]
            fields = layout["fields"]
            roles = {}
            renames = {}

            def role(fn, alias):
                if alias in roles:
                    raise Unsupported("duplicate role: " + alias)
                if len(img.names[fn["pc"]]) != 1:
                    raise Unsupported("shared entry")
                roles[alias] = fn

            def field(off, alias, t):
                f = one((v for v in fields if v["offset"] == off and v["type"] == t), "ambiguous " + alias)
                if off in renames:
                    raise Unsupported("field role collision")
                renames[off] = alias
                return f

            def calls(m):
                return [s for c in img.calls(m["pc"]) for s in c["names"]]

            candidates = []
            if async_type:
                builder = one(
                    (f for f in fields if f["type"] == "AsyncTaskMethodBuilder<int>"), "builder type"
                )
                field(builder["offset"], "$builder", builder["type"])
                tokens = [f for f in fields if f["type"] == "CancellationToken"]
                if len(tokens) > 1:
                    raise Unsupported("unknown cancellation token")
                if tokens:
                    field(tokens[0]["offset"], "token", "CancellationToken")
                for m in members:
                    if m["slot"] is None:
                        continue
                    targets = calls(m)
                    if any("$$SetStateMachine" in t for t in targets) and m["arity"] == 1:
                        role(m, "SetStateMachine")
                    if (
                        any("$$SetResult" in t for t in targets)
                        and any("$$SetException" in t for t in targets)
                        and m["arity"] == 0
                    ):
                        role(m, "MoveNext")
                if not {"SetStateMachine", "MoveNext"} <= roles.keys():
                    raise Unsupported("ambiguous builder calls")
                states = state_store(img.asm(roles["MoveNext"]["pc"]))
                pc = one(
                    (
                        f["offset"]
                        for f in fields
                        if f["type"] == "int"
                        and -1 in states[f["offset"]]
                        and any(k > 0 for k in states[f["offset"]])
                    ),
                    "unknown state writes",
                )
                field(pc, "$PC", "int")
                for k in parents:
                    if "Task" not in k["signature"].split()[0]:
                        continue
                    links = [s for s in calls(k) if "$$Start<" in s and owner.rsplit(".", 1)[1] + ">" in s]
                    if links:
                        candidates.append((k, links))
            else:
                for m in members:
                    rt = m["signature"].split()[0]
                    if m["name"].endswith("$$.ctor"):
                        role(m, ".ctor")
                    elif m["slot"] is not None and m["arity"] == 0:
                        if rt == "bool":
                            role(m, "MoveNext")
                        elif rt == "int32_t":
                            role(m, "IEnumerator.Generic.get_Current")
                        elif rt == "Il2CppObject*" and any("BoxP" in t for t in calls(m)):
                            role(m, "IEnumerator.get_Current")
                        elif "IEnumerator" in rt and any("$$CompareExchange" in t for t in calls(m)):
                            role(m, ("Generic" if "Generic" in rt else "Plain") + ".GetEnumerator")
                        elif rt == "void":
                            if any("raise_exception" in t for t in calls(m)):
                                role(m, "Reset")
                            elif any(i.mnemonic == "strb" for i in img.asm(m["pc"])):
                                role(m, "Dispose")
                if len(roles) != 8:
                    raise Unsupported("incomplete iterator protocol")
                stores = state_store(img.asm(roles["Dispose"]["pc"]))
                pc = one(
                    (f["offset"] for f in fields if f["type"] == "int" and -1 in stores[f["offset"]]),
                    "unknown disposed state",
                )
                field(pc, "$PC", "int")
                dispose = one((f for f in fields if f["type"] == "bool"), "unknown disposal flag")
                field(dispose["offset"], "$disposing", "bool")
                reads = [
                    re.fullmatch(r"w0, \[x0, #(\w+)\]", i.op_str)
                    for i in img.asm(roles["IEnumerator.Generic.get_Current"]["pc"])
                    if i.mnemonic == "ldr"
                ]
                current = one((int(m[1], 0) for m in reads if m), "Current access not unique")
                field(current, "$current", "int")
                for k in parents:
                    if "IEnumerable" not in k["signature"].split()[0]:
                        continue
                    evidence = [x for x in refs(img, k) if x == owner + "_TypeInfo"]
                    if evidence and any("object_new" in t for t in calls(k)):
                        candidates.append((k, evidence))
            kick, link = one(candidates, "missing or ambiguous kickoff")
            for name, fn in roles.items():
                fn["role_key"] = name
            entry.update(
                status="inferred",
                kickoff=kick["name"],
                link=link,
                methods={
                    name: dict(observed=v["name"], slot=v["slot"], token=v["token"])
                    for name, v in roles.items()
                },
                fields=[
                    dict(observed=f["name"], alias=renames[f["offset"]], offset=f["offset"])
                    for f in fields
                    if f["offset"] in renames
                ],
            )
            for f in fields:
                if f["offset"] in renames:
                    f["name"] = renames[f["offset"]]
            img.machine_links[owner] = dict(kickoff=kick, setter=roles.get("SetStateMachine"))
        except (ValueError, KeyError, IndexError) as exc:
            entry["reason"] = str(exc)
    return report
