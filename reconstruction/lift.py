"""Typed, path-sensitive SSA for a deliberately small, pure AArch64 subset."""

import re

from static import _elf, logic

from .store import key


class Unsupported(ValueError):
    pass


OPS = {
    "add": "+",
    "sub": "-",
    "mul": "*",
    "and": "&",
    "orr": "|",
    "eor": "^",
    "lsl": "<<",
    "asr": ">>",
    "lsr": ">>",
}
COND = {
    "gt": ">",
    "lt": "<",
    "ge": ">=",
    "le": "<=",
    "eq": "==",
    "ne": "!=",
    "hi": ">",
    "ls": "<=",
    "hs": ">=",
    "lo": "<",
    "cs": ">=",
    "cc": "<",
}


def constant(n):
    n = ((n + 2**31) % 2**32) - 2**31
    return str(n) if n >= 0 else f"({n})"


def infer(signature):
    """Infer only the simple int32 ABI. No assumptions about this, pointers or structs."""
    m = re.fullmatch(r"\s*(?:int32_t|int)\s+\w+\s*\(([^()]*)\)\s*;?\s*", signature or "")
    if not m:
        return None
    params = [x.strip() for x in m[1].split(",") if x.strip() and x.strip() != "void"]
    if params and re.fullmatch(
        r"(?:const )?(?:RuntimeMethod|MethodInfo|Il2CppMethodInfo)\s*\*\s*\w*", params[-1]
    ):
        params.pop()
    if len(params) <= 6 and all(re.fullmatch(r"(?:int32_t|int)(?:\s+\w+)?", p) for p in params):
        return len(params)


def decode(blob, elf, address, names, window):
    import capstone as cs

    segment = next(
        (
            s
            for s in elf["segments"]
            if s["flags"] & _elf.PF_X and s["vaddr"] <= address < s["vaddr"] + s["filesz"]
        ),
        None,
    )
    if segment is None or address % 4 or address <= 0:
        raise Unsupported("no aligned executable entry")
    offset = _elf.rva_to_offset(elf, address)
    size = min(window, segment["vaddr"] + segment["filesz"] - address)
    md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    cfg = logic.method(md, blob[offset : offset + size], address, names, {})
    instructions = [i for b in cfg["blocks"] for i in b["instructions"]]
    for row in instructions:
        pc = row["address"]
        if pc != address and pc in names:
            cfg["issues"].append(f"overlapping known entry at {pc:#x}")
    if not instructions:
        raise Unsupported("no instructions")
    return cfg


def lift(
    cfg,
    arity,
    callees=None,
    *,
    fields=(),
    stack_frame=False,
    return_field=None,
    constants=None,
    pointers=None,
):
    if cfg["issues"]:
        raise Unsupported("; ".join(cfg["issues"][:3]))
    if arity is None:
        raise Unsupported("unknown or unsupported native calling convention")
    blocks = {b["start"]: b for b in cfg["blocks"]}
    nodes, probes, sources = [], [], []
    accesses = []
    slots = {f["offset"]: f for f in fields}
    constants = constants or {}
    pointers = pointers or {}
    callees = callees or {}

    def node(op, expr, pc, args, typ="i32"):
        if len(nodes) >= 512 or len(expr) > 4096:
            raise Unsupported("SSA limit")
        i = len(nodes)
        nodes.append(dict(id=i, op=op, inputs=[x[0] for x in args], type=typ, expr=expr, pc=hex(pc)))
        return (i, expr)

    def select(cond, yes, no, pc):
        if yes[1] == no[1] and fields:
            return yes
        if cond[1] not in probes:
            probes.append(cond[1])
            sources.append(hex(pc))
        return node("phi", f"({cond[1]} ? {yes[1]} : {no[1]})", pc, [cond, yes, no])

    def path(entry, regs, flags, stack):
        if entry in stack or len(stack) > 48 or entry not in blocks:
            raise Unsupported("loop or missing successor")
        stack = stack | {entry}
        b = blocks[entry]
        for ins in b["instructions"]:
            pc = ins["address"]
            op, _, text = ins["asm"].partition(" ")
            args = text.split(", ") if text else []

            def val(k):
                if k.startswith("#"):
                    return node("constant", constant(int(k[1:], 0)), pc, [])
                if k == "wzr":
                    return node("constant", "0", pc, [])
                if k not in regs:
                    raise Unsupported("unproven register: " + k)
                return regs[k]

            def binary(kind, x, y):
                if kind not in OPS:
                    raise Unsupported("unsupported operator " + kind)
                expr = f"({x[1]} {OPS[kind]} {y[1]})"
                if kind == "lsr":
                    expr = f"((int)((uint){x[1]} >> {y[1]}))"
                return node(kind, expr, pc, [x, y])

            def condition(cc):
                if flags is None or cc not in COND:
                    raise Unsupported("unresolved flags: " + cc)
                x, y = flags
                cast = "(uint)" if cc in ("hi", "ls", "hs", "lo", "cs", "cc") else ""
                return node("cmp." + cc, f"({cast}{x[1]} {COND[cc]} {cast}{y[1]})", pc, [x, y], "bool")

            if op == "ret" and text in ("", "x30"):
                if stack_frame and regs.get("@sp", 0):
                    raise Unsupported("unbalanced stack")
                out = val("w0" if return_field is None else "@field" + str(return_field))
                return node("return", out[1], pc, [out])
            if op == "nop":
                continue
            if fields or stack_frame:
                if op in ("sub", "add") and args[:2] == ["sp", "sp"] and len(args) == 3 and stack_frame:
                    regs["@sp"] = regs.get("@sp", 0) + (1 if op == "add" else -1) * int(args[2][1:], 0)
                    if not -4096 <= regs["@sp"] <= 0:
                        raise Unsupported("stack limit")
                    continue
                if (
                    op == "mov"
                    and len(args) == 2
                    and args[0].startswith("x")
                    and "@" + args[1] in regs
                    and args[1].startswith("x")
                ):
                    regs["@" + args[0]] = regs["@" + args[1]]
                    regs.pop("w" + args[0][1:], None)
                    continue
                if op in ("ldr", "ldrb", "str", "strb", "ldp", "stp"):
                    mem = re.fullmatch(
                        r"([wx](?:\d+|zr))(?:, ([wx]\d+))?, \[(x\d+|sp)(?:, #(-?(?:0x[0-9a-f]+|\d+)))?\]",
                        text,
                    )
                    if not mem:
                        raise Unsupported("unsupported addressing: " + text)
                    first, second, base, off = mem.groups()
                    if (second is not None) != (op in ("ldp", "stp")):
                        raise Unsupported("invalid load/store")
                    is_stack = base == "sp" and stack_frame
                    origin = regs.get("@" + base)
                    if not is_stack and origin is None:
                        raise Unsupported("unknown object base " + base)
                    for j, reg in enumerate([first, second] if second else [first]):
                        width = 1 if op.endswith("b") else 8 if reg.startswith("x") else 4
                        k = int(off or "0", 0) + width * j
                        if is_stack:
                            k += regs.get("@sp", 0)
                            if k < regs.get("@sp", 0) or k + width > 0:
                                raise Unsupported("out of stack frame")
                            loc = f"@stack{k}/{width}"
                        else:
                            if k < 0 or k + width > 4096:
                                raise Unsupported("receiver offset exceeds region")
                            k += origin
                            if width == 8 and k in pointers and op in ("ldp", "ldr"):
                                regs["@" + reg] = pointers[k]
                                regs.pop("w" + reg[1:], None)
                                accesses.append(
                                    dict(pc=hex(pc), location="@ref" + str(k), width=8, write=False)
                                )
                                continue
                            if k not in slots or slots[k]["width"] != width:
                                raise Unsupported(f"untyped field {k:#x}/{width}")
                            loc = "@field" + str(k)
                        store = op.startswith("st")
                        accesses.append(dict(pc=hex(pc), location=loc, width=width, write=store))
                        target = "w" + reg[1:]
                        if not store:
                            x = val(loc)
                            regs.pop("@x" + reg[1:], None)
                            regs[target] = node("load", x[1], pc, [x])
                        elif target not in regs and reg.startswith("x") and is_stack and target != "wzr":
                            # Spilled hidden metadata argument: cannot read it as an integer later.
                            regs.pop(loc, None)
                        else:
                            x = val(target)
                            expr = f"({x[1]} & 255)" if width == 1 and stack_frame else x[1]
                            regs[loc] = node("store", expr, pc, [x])
                    continue
                if op == "subs" and len(args) == 3:
                    flags = (val(args[1]), val(args[2]))
                    op = "sub"
                if (
                    args
                    and re.fullmatch(r"w\d+", args[0])
                    and op not in ("cbnz", "cbz", "cmp", "tbz", "tbnz")
                ):
                    regs.pop("@x" + args[0][1:], None)
                if op in ("tbz", "tbnz") and stack_frame:
                    x = val(args[0])
                    bit = int(args[1].lstrip("#"), 0)
                    if bit >= 32:
                        raise Unsupported("non-int bit test")
                    cmp = "!=" if op == "tbnz" else "=="
                    pred = node(op, f"(({x[1]} & (1 << {bit})) {cmp} 0)", pc, [x], "bool")
                    yes, no = b["successors"]
                    return select(
                        pred, path(yes, regs.copy(), flags, stack), path(no, regs.copy(), flags, stack), pc
                    )
                if op == "bl":
                    raise Unsupported("stateful call without effect summary")
            if op == "cmp" and len(args) == 2:
                flags = (val(args[0]), val(args[1]))
                continue
            if op == "b" and len(b["successors"]) == 1:
                return path(b["successors"][0], regs, flags, stack)
            if op.startswith("b.") or op in ("cbz", "cbnz"):
                if len(b["successors"]) != 2:
                    raise Unsupported("bad branch")
                if op in ("cbz", "cbnz"):
                    x = val(args[0])
                    pred = node(op, f"({x[1]} {'==' if op == 'cbz' else '!='} 0)", pc, [x], "bool")
                else:
                    pred = condition(op[2:])
                yes, no = b["successors"]
                left = path(yes, regs.copy(), flags, stack)
                right = path(no, regs.copy(), flags, stack)
                return select(pred, left, right, pc)
            if op == "bl":
                addr = int(text.lstrip("#"), 0)
                if addr not in callees:
                    raise Unsupported("unverified callee")
                callee = callees[addr]
                vs = [val(f"w{i}") for i in range(callee["arity"])]
                expr = re.sub(r"\bp(\d+)\b", lambda m: vs[int(m[1])][1], callee["expr"])
                regs = {"w0": node("call", expr, pc, vs)}
                flags = None
                continue
            if not args or not re.fullmatch(r"w(?:[0-9]|[12][0-9]|30)", args[0]):
                raise Unsupported("side effect or unsupported instruction: " + ins["asm"])
            dst = args[0]
            if op in OPS and len(args) in (3, 4):
                x, y = val(args[1]), val(args[2])
                if len(args) == 4:
                    shift, amount = args[3].split()
                    if shift not in ("lsl", "lsr", "asr"):
                        raise Unsupported("extension")
                    y = binary(shift, y, val(amount))
                regs[dst] = binary(op, x, y)
            elif op in ("mov", "mvn", "neg") and len(args) == 2:
                x = val(args[1])
                sign = {"mov": "", "mvn": "~", "neg": "-"}[op]
                regs[dst] = node(op, f"({sign}{x[1]})", pc, [x])
            elif op == "csel" and len(args) == 4:
                regs[dst] = select(condition(args[3]), val(args[1]), val(args[2]), pc)
            elif op == "cset" and len(args) == 2:
                regs[dst] = select(condition(args[1]), val("#1"), val("#0"), pc)
            else:
                raise Unsupported("unsupported: " + ins["asm"])
        if len(b["successors"]) != 1:
            raise Unsupported("missing return")
        return path(b["successors"][0], regs, flags, stack)

    addr = cfg["start"]
    registers = {f"w{i + int(bool(fields))}": node("arg", f"p{i}", addr, []) for i in range(arity)}
    if fields:
        registers["@x0"] = 0
        for i, f in enumerate(fields):
            v = constant(constants[f["offset"]]) if f["offset"] in constants else f"p{arity + i}"
            registers["@field" + str(f["offset"])] = node("input_field", v, addr, [])
    result = path(addr, registers, None, set())
    return dict(
        nodes=nodes,
        result=result[0],
        arity=arity,
        expr=result[1],
        probes=probes,
        probe_locations=sources,
        effects=[x for x in accesses if x["write"] and x["location"].startswith("@field")],
        accesses=accesses,
        cfg_hash=key(cfg),
    )
