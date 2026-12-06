"""Join generic owners, closed arguments, EH regions and memory effects without merging aliases."""

import re
from bisect import bisect_right
from collections import defaultdict


def type_args(part):
    """Parse the final argument list; nested generic commas are not separators."""
    if not part.endswith(">") or "<" not in part:
        return part, []
    depth = 0
    for i in range(len(part) - 1, -1, -1):
        if part[i] == ">":
            depth += 1
        if part[i] == "<":
            depth -= 1
        if not depth:
            break
    if i == 0 or depth:
        return part, []
    values = []
    start = i + 1
    for pos in range(start, len(part) - 1):
        ch = part[pos]
        if ch in "<[(":
            depth += 1
        elif ch in ">])":
            depth -= 1
        elif ch == "," and depth == 0:
            values.append(part[start:pos].strip())
            start = pos + 1
        if depth < 0:
            return part, []
    values.append(part[start:-1].strip())
    if depth or not all(values):
        return part, []
    return part[:i], values


def generic_context(name):
    owner, sep, method = name.partition("$$")
    if not sep:
        return name, [], []
    owner, declared = type_args(owner)
    method, applied = type_args(method)
    if declared and not re.search(r"\x60\d+$", owner):
        owner += chr(96) + str(len(declared))
    return owner + sep + method, declared, applied


def summarize_il(meta):
    calls = []
    cleanups = []
    custom = []
    synchronization = []
    risks = []
    groups = defaultdict(list)
    for row in meta["records"]:
        name = row["label"]
        events = row["events"]
        active = set()
        for event in events:
            target = event.get("target") or ""
            if event["op"] in ("ldfld", "ldsfld"):
                active.add(target)
            if event["op"] in ("stfld", "stsfld") and target in active:
                risks.append(
                    dict(
                        method=name,
                        field=target,
                        at=event["offset"],
                        status="read_modify_write_candidate",
                        reason="requires synchronization and alias review",
                    )
                )
            if (
                "System.Threading.Monitor::" in target
                or "System.Threading.Interlocked::" in target
                or event["op"] == "volatile."
            ):
                synchronization.append(dict(method=name, **event))
            if event["op"] in ("call", "callvirt", "newobj"):
                if "System.Threading.Monitor::Enter" in target:
                    active.clear()
                if "::" in target:
                    owner, method = target.rsplit("::", 1)
                    definition, declared, applied = generic_context(owner + "$$" + method)
                    if declared or applied:
                        groups[definition].append(
                            dict(caller=name, at=event["offset"], type_args=declared, method_args=applied)
                        )
                calls.append(dict(caller=name, **event))
        regions = row["exceptions"]
        if regions:
            cleanups.append(
                dict(
                    method=name,
                    regions=regions,
                    exits=[
                        e
                        for e in events
                        if e["op"] in ("leave", "leave.s", "throw", "rethrow", "endfinally", "endfilter")
                        or "::Dispose" in (e["target"] or "")
                        or "::Exit" in (e["target"] or "")
                    ],
                )
            )
        if name.endswith("$$MoveNext"):
            lifecycle = [
                e
                for e in events
                if re.search(
                    r"::(GetAwaiter|get_IsCompleted|Await(?:Unsafe)?OnCompleted|GetResult|SetResult|SetException)(?:<|$)",
                    e["target"] or "",
                )
            ]
            if lifecycle:
                custom.append(
                    dict(
                        method=name,
                        events=lifecycle,
                        awaiter_types=sorted(
                            {e["target"].split("::")[0] for e in lifecycle if "::GetResult" in e["target"]}
                        ),
                    )
                )
    return dict(
        assembly=meta["assembly"],
        generic_contexts=dict(groups),
        awaiters=custom,
        exception_regions=cleanups,
        synchronization=synchronization,
        possible_rmw=risks,
        calls=calls,
        scope="Events are IL evidence. Lock coverage and races require schedule tests.",
    )


def native_summary(records, methods):
    """Use the matched method table; an address alone never proves a closed generic instantiation."""
    groups = defaultdict(list)
    sync = []
    awaiters = []
    handoffs = []
    candidates = []
    boundaries = sorted({int(a, 0) for m in methods for a in m["addresses"]})
    for m in methods:
        if not m["selected"]:
            continue
        mid = m["id"]
        if mid not in records:
            continue
        rec = records[mid]
        definition, declared, applied = generic_context(m["name"])
        if declared or applied:
            groups[definition].append(
                dict(
                    id=mid,
                    name=m["name"],
                    token=m["token"],
                    type_args=declared,
                    method_args=applied,
                    addresses=m["addresses"],
                    shared_representation="object" in declared + applied,
                )
            )
        for impl in rec["implementations"]:
            cfg = impl["cfg"]
            # Throw helpers sometimes fall through in a linear disassembly. Do not attribute
            # the next method's lock, call or memory accesses to this one.
            idx = bisect_right(boundaries, cfg["start"])
            end = boundaries[idx] if idx < len(boundaries) else 1 << 64
            for call in cfg["calls"]:
                if not cfg["start"] <= call["at"] < end:
                    continue
                for label in call["methods"]:
                    item = dict(method=m["name"], pc=hex(call["at"]), target=label)
                    if label.startswith(("System.Threading.Interlocked$$", "System.Threading.Monitor$$")):
                        sync.append(item)
                    if re.search(
                        r"\$\$(GetResult|GetAwaiter|get_IsCompleted|Await(?:Unsafe)?OnCompleted|SetException|SetResult)(<|$)",
                        label,
                    ):
                        awaiters.append(item)
                    if "<" in label and "$$" in label:
                        handoffs.append(item)
            for block in cfg["blocks"]:
                origins = {"x0"}
                reads = {}
                barrier = None
                for ins in block["instructions"]:
                    if not cfg["start"] <= ins["address"] < end:
                        continue
                    op = ins["asm"]
                    alias = re.fullmatch(r"mov (x\d+), (x\d+)", op)
                    if alias and alias[2] in origins:
                        origins.add(alias[1])
                    mem = re.fullmatch(r"(ldr|str) w\d+, \[(x\d+), #(\w+)\]", op)
                    if op.startswith(("blr ", "bl ")):
                        barrier = ins["address"]
                    if mem and mem[2] in origins:
                        offset = int(mem[3], 0)
                        if mem[1] == "ldr":
                            reads[offset] = ins["address"]
                        elif offset in reads and barrier and reads[offset] < barrier:
                            candidates.append(
                                dict(
                                    method=m["name"],
                                    offset=offset,
                                    read=hex(reads[offset]),
                                    call=hex(barrier),
                                    write=hex(ins["address"]),
                                    status="possible_interleaving",
                                )
                            )
    return dict(
        generic_definitions=dict(groups),
        call_sites=handoffs,
        synchronization=sync,
        awaiter_calls=awaiters,
        possible_interleavings=candidates,
        scope="Direct evidence and potential interleavings only",
    )
