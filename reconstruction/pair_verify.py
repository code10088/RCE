"""Independent backend observations. Only arguments, never expected answers, go to the C# process."""

from collections import Counter

from .lift import Unsupported
from .pair_codegen import require
from .pair_vm import HANDLE, MACHINE, TASK, TOKEN, Runner, i32

DATA = [-2147483648, -17, -1, 0, 1, 2, 9, 31, 2147483646, 2147483647]


def inputs(kind, role):
    if kind in ("constructor", "cursor_ctor"):
        yield [0]
    elif kind == "setter":
        yield from [[0], [1], [2]]
    elif kind in ("select_string", "select_int"):
        for i, x in enumerate(DATA):
            for flag in [0, 1]:
                yield [flag, x, DATA[-1 - i]]
        yield from [[0, 0, 0], [1, 0, 0], [0, 4, 4], [1, 4, 4]]
    elif kind == "async_entry":
        for x in DATA:
            yield [x, -1]
            if role["token"]:
                for i in range(len(role["states"]) + 2):
                    yield [x, i]
    elif kind == "iterator_factory":
        for x in DATA:
            yield [x]
    elif kind in ("generic_enum", "plain_enum"):
        for x in DATA:
            for state in (-2, -1, 0, 1, 2):
                yield [x, state]
    else:
        for x in DATA:
            for steps in range(4):
                yield [x, steps]


def async_trace(vm, pc, r, n, phase):
    returned = vm.run(pc, n, TOKEN)
    require(returned == TASK and vm.async_state is not None, "no task handle")
    require(vm.builder_offset == r["builder"], "state machine builder offset mismatch")
    vm.uc.mem_write(MACHINE, vm.async_state)
    off = r["offsets"]
    require(vm.int(MACHINE + off[r["seed"]]) == n, "argument was not captured")
    require(vm.int(MACHINE + off["$PC"]) == 0, "initial async state")
    if r["token"]:
        require(vm.u64(MACHINE + off["token"]) == TOKEN and vm.cancel_field is not None, "unknown token")
    states = []
    for tick in range(20):
        if tick and not vm.scheduled:
            raise Unsupported("resume without pending continuation")
        vm.scheduled = False
        vm.terminal = None
        vm.cancel = phase >= 0 and tick >= phase
        vm.run(r["move"], MACHINE, landing=r["landing"])
        require(vm.terminal is not None, "no completion or continuation")
        index = vm.int(MACHINE + off["$PC"])
        vm.events.append(("resume_state", index))
        states.append(vm.terminal)
        if vm.terminal != "pending":
            require(index == -1, "non-terminal task state")
            return ">".join(states)
        require(index > 0, "invalid suspension")
    raise Unsupported("continuation loop")


def execute(vm, role, pc, args):
    k = role["kind"]
    vm.begin()
    if k in ("constructor", "cursor_ctor"):
        p = vm.new()
        vm.run(pc, p)
        return "default" if not any(vm.uc.mem_read(p, 128)) else "nonzero"
    if k == "setter":
        p = vm.new()
        if args[0] == 2:
            vm.run(pc, p, HANDLE)
            require(not vm.thrown and vm.u64(p + role["builder"]) == HANDLE, "setup association failed")
        vm.run(pc, p, 0 if args[0] == 0 else HANDLE + 8)
        expected = 0 if args[0] == 0 else HANDLE if args[0] == 2 else HANDLE + 8
        require(vm.u64(p + role["builder"]) == expected, "state reference mutation mismatch")
        return vm.thrown or "assigned"
    if k == "async_entry":
        return async_trace(vm, pc, role, *args)
    if k.startswith("select_"):
        flag, a, b = args
        if k == "select_int":
            return str(i32(vm.run(pc, flag, a, b)))
        # Two equal strings at distinct addresses, plus null and true alias cases.
        if a and a == b:
            left = right = HANDLE + 11
        else:
            left, right = (HANDLE + 16 if a else 0), (HANDLE + 32 if b else 0)
        value = vm.run(pc, flag, left, right)
        if value == 0:
            return "null"
        if left == right and value == left:
            return "alias"
        if value == left:
            return "left"
        if value == right:
            return "right"
        raise Unsupported("unexpected returned pointer")
    off = role["offsets"]

    def snapshot(p):
        return ",".join(
            map(
                str,
                [
                    vm.int(p + off[role["seed"]]),
                    vm.int(p + off["$current"]),
                    vm.uc.mem_read(p + off["$disposing"], 1)[0],
                    vm.int(p + off["$PC"]),
                ],
            )
        )

    if k == "iterator_factory":
        obj = vm.run(pc, args[0])
        result = [snapshot(obj)]
        vm.put(obj + off["$PC"], 0, 4)
        for _ in range(4):
            ok = vm.run(role["move"], obj) & 1
            result.append(f"{ok}:" + snapshot(obj))
        return "|".join(result)
    obj = vm.new()
    vm.put(obj + off[role["seed"]], args[0], 4)
    if k in ("generic_enum", "plain_enum"):
        vm.put(obj + off["$PC"], args[1], 4)
        replies = []
        for _ in range(2):
            p = vm.run(pc, obj)
            replies.append(("same" if p == obj else "new") + ":" + snapshot(p))
        require(len(vm.cas) == 2, "missing compare-exchange")
        return "|".join(replies)
    for _ in range(args[1]):
        vm.run(role["move"], obj)
    value = vm.run(pc, obj)
    if k == "typed_current":
        return str(i32(value))
    if k == "boxed_current":
        require(vm.types.get(vm.u64(value)) == "int_TypeInfo", "wrong boxed value")
        return "Int32:" + str(vm.int(value + 16))
    if k == "dispose":
        s = snapshot(obj)
        vm.run(pc, obj)
        return s + "|" + snapshot(obj) + "|" + str(vm.run(role["move"], obj) & 1)
    if k == "reset":
        return (vm.thrown or "no_throw") + "|" + snapshot(obj)
    raise Unsupported("unknown helper kind")


def observe(family):
    img = family.img
    vm = Runner(img)
    for p in family.helpers:
        vm.enable(p, "support")
    for name in family.roles:
        vm.enable(img.get(name)["pc"])
    vm.install_runtime()
    entries = []
    for i, (name, r) in enumerate(family.roles.items()):
        # Reinitialize relocated data, BSS and synthetic descriptors between target methods.
        vm.reset_globals()
        method = img.get(name)
        pc = method["pc"]
        tests = []
        models = Counter()
        support = set()
        for j, values in enumerate(inputs(r["kind"], r)):
            row = dict(id=f"{i}-{j}", args=values, initialization="cold" if j == 0 else "warm")
            try:
                row["native"] = execute(vm, r, pc, values)
                require(pc in vm.executed, "target entry not reached")
            except (Unsupported, KeyError, ValueError) as exc:
                row["incomparable"] = str(exc)
            models.update(vm.trace)
            support.update(vm.executed - {pc})
            row["boundaries"] = dict(vm.trace)
            row["events"] = vm.events
            if vm.cas:
                row["compare_exchange"] = vm.cas
            tests.append(row)
        entries.append(
            dict(
                name=name,
                kind=r["kind"],
                token=method["token"],
                address=hex(pc),
                source=r["source"],
                cases=tests,
                coverage=vm.coverage_for(pc),
                models=dict(models),
                dependencies=[img.names.get(a, [hex(a)])[0] for a in sorted(support)],
                calls=img.calls(pc),
                instructions=[
                    dict(
                        pc=hex(t.address),
                        asm=(t.mnemonic + " " + t.op_str).strip(),
                        visited=t.address in vm.coverage[pc],
                    )
                    for t in img.asm(pc)
                ],
            )
        )
    return entries


def compare(entries, actual):
    expected = {v["id"] for m in entries for v in m["cases"]}
    if set(actual) != expected:
        raise ValueError("Candidate response IDs differ from frozen test set")
    for e in entries:
        for t in e["cases"]:
            t["candidate"] = actual[t["id"]]
            t["match"] = "incomparable" not in t and t["native"] == t["candidate"]
        e["matched"] = sum(t["match"] for t in e["cases"])
        e["passed"] = bool(e["cases"]) and e["matched"] == len(e["cases"])
    return dict(
        methods=len(entries),
        passed=sum(m["passed"] for m in entries),
        comparisons=sum(len(m["cases"]) for m in entries),
        matched=sum(m["matched"] for m in entries),
        without_model=sum(not e["models"] and e["passed"] for e in entries),
        incomparable=sum("incomparable" in t for m in entries for t in m["cases"]),
        instructions_seen=sum(e["coverage"]["executed"] for e in entries),
        instructions_total=sum(e["coverage"]["total"] for e in entries),
    )
