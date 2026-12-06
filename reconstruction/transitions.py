"""Explicit iterator and async transition recovery. Unresolved calls stay in the evidence."""

import re
from bisect import bisect_right

import capstone

from static._elf import rva_to_offset

from .lift import Unsupported


def machine(ctx, m):
    owner = m["name"].split("$$")[0]
    match = re.fullmatch(r"(.+)\.<([^>]+)>(?:c__Iterator\d+|c__async\d+|d__\d+)", owner)
    linked = getattr(ctx, "machine_links", {}).get(owner)
    if not match and not linked:
        raise Unsupported("unknown generated type convention")
    kickoff = linked["kickoff"] if linked else ctx.get(match[1] + "$$" + match[2])
    layout = ctx.layouts[m["type_index"]]
    if int(m["addresses"][0], 0) not in layout["addresses"]:
        raise Unsupported("state machine layout mismatch")
    members = layout["fields"]
    state = [f for f in members if f["name"] in ("$PC", "<>1__state")]
    if len(state) != 1:
        raise Unsupported("missing state discriminator")
    return dict(kickoff=kickoff["name"], move_next=m["name"], discriminator=state[0], captured=members)


def iterator(ctx, m, rows, label):
    from .advanced import object_ir, object_source, verify_state

    machine_info = machine(ctx, m)
    fields = machine_info["captured"]
    indexes = {f["name"]: i for i, f in enumerate(fields)}
    current = next((indexes[k] for k in ("$current", "<>2__current") if k in indexes), None)
    state = indexes[machine_info["discriminator"]["name"]]
    if current is None or fields[current]["type"] != "int":
        raise Unsupported("non-int yield or missing Current")
    cfg = ctx.cfg(m)
    ir = object_ir(cfg, fields, 0)
    records = verify_state(ctx, cfg, ir, rows)
    edges = [
        dict(
            before=r["input"][state],
            after=r["expected"][state + 1],
            yielded=r["expected"][current + 1] if r["expected"][0] else None,
        )
        for r in records
    ]
    if not {x["expected"][0] for x in records} == {0, 1}:
        raise Unsupported("missing suspension/completion path")
    src = object_source(label + "Step", ir)
    src += f"""
public static System.Collections.Generic.IEnumerable<int> {label}(int[] fields) {{
    while ({label}Step(fields)!=0) yield return fields[{current}];
}}"""
    return dict(machine=machine_info, ir=ir, edges=edges, observations=records, source=src)


def async_method(ctx, m, label):
    """Identify the compiler's state, continuation, cancellation and result sites, including exception tails."""
    info = machine(ctx, m)
    first = int(m["addresses"][0], 0)
    entries = sorted(ctx.names)
    pos = bisect_right(entries, first)
    limit = entries[pos] if pos < len(entries) else first + 16384
    end = min(first + 16384, limit)
    if rva_to_offset(ctx.elf, end - 1) - rva_to_offset(ctx.elf, first) != end - first - 1:
        raise Unsupported("discontinuous machine extent")
    p = rva_to_offset(ctx.elf, first)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    code = list(md.disasm(ctx.blob[p : p + end - first], first))
    calls = []
    aliases = {"x0"}
    known = {}
    loads = {}
    writes = []
    guards = []
    state = info["discriminator"]["offset"]
    inputs = {f["offset"]: f["name"] for f in info["captured"] if f["type"] == "int" and f["offset"] != state}
    for ins in code:
        op, text = ins.mnemonic, ins.op_str
        args = text.split(", ")
        dst = args[0]
        if op == "bl":
            target = int(text[1:], 0)
            calls.append(
                dict(
                    at=hex(ins.address),
                    target=hex(target),
                    symbols=ctx.names.get(target, []),
                    result_argument=loads.get("w1"),
                )
            )
            aliases = {x for x in aliases if int(x[1:]) >= 19}
            for r in range(19):
                known.pop("w" + str(r), None)
                loads.pop("w" + str(r), None)
            continue
        if op == "mov" and args[1] in aliases:
            aliases.add(dst)
        if op in ("mov", "add", "sub", "ldr") and dst.startswith("w"):
            value = None
            if op == "mov" and args[1].startswith("#"):
                known[dst] = int(args[1][1:], 0)
            else:
                known.pop(dst, None)
            if op == "mov":
                value = loads.get(args[1])
            if op in ("add", "sub") and args[1] in loads and len(args) == 3 and args[2].startswith("#"):
                value = dict(
                    loads[args[1]],
                    delta=loads[args[1]]["delta"] + (1 if op == "add" else -1) * int(args[2][1:], 0),
                )
            loads.pop(dst, None)
            if value:
                loads[dst] = value
        mem = re.fullmatch(r"(w\d+), \[(x\d+)(?:, #(0x[0-9a-f]+|\d+))?\]", text)
        if mem and mem[2] in aliases:
            off = int(mem[3] or "0", 0)
            if op == "ldr" and off in inputs:
                loads[mem[1]] = dict(field=inputs[off], delta=0)
            if op == "str" and off == state:
                writes.append(dict(at=hex(ins.address), value=known.get(mem[1])))
        if op == "tbnz" and args[0] in loads and int(args[1][1:], 0) == 31:
            guards.append(
                dict(at=hex(ins.address), target=int(args[2][1:], 0), field=loads[args[0]]["field"])
            )

    def sites(s):
        return [int(c["at"], 0) for c in calls if any(s in n for n in c["symbols"])]

    markers = {
        s: sites(s)
        for s in [
            "Task$$Yield",
            "$$GetAwaiter",
            "$$get_IsCompleted",
            "$$AwaitUnsafeOnCompleted",
            "$$GetResult",
            "$$SetResult",
            "$$SetException",
            "$$ThrowIfCancellationRequested",
            "ArgumentException$$.ctor",
        ]
    }
    result_sites = [c for c in calls if int(c["at"], 0) in markers["$$SetResult"]]
    candidate = None
    yields = markers["Task$$Yield"]
    resumes = markers["$$GetResult"]
    cancellation = markers["$$ThrowIfCancellationRequested"]
    states = sorted({w["value"] for w in writes if w["value"] is not None and w["value"] > 0})
    phases = [[] for _ in range(len(yields) + 1)]
    consistent = (
        1 <= len(yields) <= 16
        and len(yields) == len(resumes)
        and len(markers["$$GetAwaiter"]) == len(yields)
        and len(markers["$$get_IsCompleted"]) == len(yields)
        and 1 <= len(markers["$$AwaitUnsafeOnCompleted"]) <= len(yields)
        and len(states) == len(yields)
        and len(markers["$$SetException"]) == 1
        and len(result_sites) == 1
        and result_sites[0]["result_argument"] is not None
    )
    # Code layout alone is not sufficient: demand ordered yield/resume pairs, state writes
    # and matching builder calls. Non-linear layouts remain structural-only.
    if consistent:
        consistent = all(
            pc < resumes[i] < (yields[i + 1] if i + 1 < len(yields) else int(result_sites[0]["at"], 0))
            for i, pc in enumerate(yields)
        )
        for pc in cancellation:
            phase = sum(resume < pc for resume in resumes)
            if phase < len(yields) and pc >= yields[phase]:
                consistent = False
            phases[phase].append(hex(pc))
        arg = result_sites[0]["result_argument"]
        throws = markers["ArgumentException$$.ctor"]
        catch_guard = any(
            g["field"] == arg["field"] and any(0 <= pc - g["target"] < 64 for pc in throws) for g in guards
        )
        if consistent and len(inputs) == 1 and (not throws or catch_guard):
            param = ", System.Threading.CancellationToken token" if cancellation else ""
            body = [f"public static async System.Threading.Tasks.Task<int> {label}(int value{param}) {{"]
            for j, events in enumerate(phases):
                body.extend("    token.ThrowIfCancellationRequested();" for event in events)
                if j < len(yields):
                    body.append("    await System.Threading.Tasks.Task.Yield();")
            if catch_guard:
                body.append("    if (value < 0) throw new System.ArgumentException();")
            body.append("    return unchecked(value + (" + str(arg["delta"]) + "));")
            candidate = "\n".join(body + ["}"])
    return dict(
        machine=info,
        state_writes=writes,
        suspension_states=states,
        cancellation_by_phase=phases,
        calls=calls,
        markers=markers,
        guards=guards,
        source=candidate,
        observations=[],
        status="async_candidate" if candidate else "structural_only",
        limitation="Static evidence only. Native builder, unwinder and scheduler not emulated.",
    )
