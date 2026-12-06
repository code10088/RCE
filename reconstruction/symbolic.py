"""Opt-in bit-vector lifting for pure ARM64 leaves. Never fill an unresolved path with a guess."""

import re
import sys
import time
from collections import defaultdict
from dataclasses import dataclass

from .lift import Unsupported, constant
from .store import ROOT, key


def solver_library():
    vendor = ROOT / "tools/solver"
    if vendor.exists() and str(vendor) not in sys.path:
        sys.path.insert(0, str(vendor))
    try:
        import z3
    except ImportError as exc:
        raise Unsupported("Install the optional Z3 solver; see requirements-solver.txt") from exc
    return z3


@dataclass(frozen=True)
class Value:
    bits: object
    text: str


class Explorer:
    def __init__(self, code, arity, seconds=3):
        self.z = solver_library()
        self.arity = arity
        self.ins = {i.address: i for i in code}
        self.start = code[0].address
        self.deadline = time.monotonic() + seconds
        self.edges = defaultdict(set)
        self.dead = []
        self.indirect = []
        self.returns = []
        self.probes = []
        self.visits = defaultdict(int)
        self.budget = 2048
        self.pending = []
        self.params = {f"w{i}": Value(self.z.BitVec(f"p{i}", 32), f"p{i}") for i in range(arity)}
        self.rewrites = []
        self.predicates = []

    def sat(self, condition):
        z = self.z
        condition = z.simplify(condition)
        if z.is_false(condition):
            return False
        if z.is_true(condition):
            return True
        ms = int(1000 * (self.deadline - time.monotonic()))
        if ms <= 0:
            raise Unsupported("symbolic proof budget")
        solver = z.SolverFor("QF_BV")
        solver.set(timeout=min(ms, 250))
        solver.add(condition)
        answer = solver.check()
        if answer == z.unknown:
            raise Unsupported("SMT proof incomplete")
        return answer == z.sat

    def const(self, x, width=32):
        return Value(self.z.BitVecVal(x, width), constant(x) if width == 32 else hex(x & ((1 << 64) - 1)))

    def op(self, x, operator, y):
        z = self.z
        a, b = x.bits, y.bits
        if a.size() != b.size():
            raise Unsupported("mixed widths")
        width = a.size()
        if operator in ("<<", ">>", ">>>"):
            b = b & (width - 1)
        calc = {
            "+": lambda: a + b,
            "-": lambda: a - b,
            "*": lambda: a * b,
            "&": lambda: a & b,
            "|": lambda: a | b,
            "^": lambda: a ^ b,
            "<<": lambda: a << b,
            ">>": lambda: a >> b,
            ">>>": lambda: z.LShR(a, b),
        }
        value = z.simplify(calc[operator]())
        if z.is_bv_value(value):
            return self.const(value.as_long(), width)
        if operator == ">>>":
            expr = f"((int)((uint){x.text} >> {y.text}))"
        else:
            expr = f"({x.text} {operator} {y.text})"
        if len(expr) > 4096:
            raise Unsupported("expression size limit")
        return Value(value, expr)

    def condition(self, flags, code):
        z = self.z
        if not flags:
            raise Unsupported("unresolved NZCV flags")
        x, y = flags
        if x.bits.size() != 32 or y.bits.size() != 32:
            raise Unsupported("wide predicate")
        unsigned = code in ("hi", "hs", "lo", "ls", "cs", "cc")
        names = {
            "eq": "==",
            "ne": "!=",
            "gt": ">",
            "ge": ">=",
            "lt": "<",
            "le": "<=",
            "hi": ">",
            "hs": ">=",
            "cs": ">=",
            "cc": "<",
            "lo": "<",
            "ls": "<=",
        }
        if code not in names:
            raise Unsupported("unsupported condition: " + code)
        op = names[code]
        a, b = x.bits, y.bits
        compare = {"==": a == b, "!=": a != b, ">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b}
        if unsigned:
            compare = {">": z.UGT(a, b), ">=": z.UGE(a, b), "<": z.ULT(a, b), "<=": z.ULE(a, b)}
        cast = "(uint)" if unsigned else ""
        return Value(z.simplify(compare[op]), f"({cast}{x.text} {op} {cast}{y.text})")

    def simplify_result(self, value, guard):
        # Small algebraic candidates; a rewrite is accepted only with an UNSAT proof.
        if value.bits.size() != 32:
            raise Unsupported("not an int32 result")
        if len(value.text) < 12:
            return value
        params = list(self.params.values())
        trials = params[:]
        if self.arity == 2:
            trials.extend(self.op(params[0], op, params[1]) for op in ("+", "-", "^", "&", "|"))
        for t in trials:
            if len(t.text) < len(value.text) and not self.sat(self.z.And(guard, t.bits != value.bits)):
                self.rewrites.append(dict(original=value.text, replacement=t.text, proof="UNSAT on path"))
                return t
        return value

    def run(self):
        z = self.z
        choices = {}
        self.pending = [(self.start, dict(self.params), None, z.BoolVal(True), [])]
        while self.pending:
            pc, regs, flags, guard, tests = self.pending.pop()
            while True:
                self.budget -= 1
                if (
                    self.budget < 0
                    or time.monotonic() > self.deadline
                    or len(self.pending) > 64
                    or len(self.returns) > 64
                ):
                    raise Unsupported("incomplete symbolic exploration")
                if pc not in self.ins:
                    raise Unsupported("edge outside validated extent")
                self.visits[pc] += 1
                if self.visits[pc] > 64:
                    raise Unsupported("loop or path limit")
                ins = self.ins[pc]
                op = ins.mnemonic
                args = ins.op_str.split(", ")
                dst = args[0]
                next_pc = pc + 4

                def value(name, width=32):
                    if name.startswith("#"):
                        return self.const(int(name[1:], 0), width)
                    if name in ("wzr", "xzr"):
                        return self.const(0, 32 if name == "wzr" else 64)
                    if name not in regs:
                        raise Unsupported("unknown value: " + name)
                    return regs[name]

                def put(reg, v):
                    if not re.fullmatch("[wx](?:[0-9]|[12][0-9]|30)", reg):
                        raise Unsupported("unknown destination")
                    if reg in ("x30", "w30"):
                        raise Unsupported("link register modified")
                    if len(v.text) > 4096:
                        raise Unsupported("expression budget")
                    if v.bits.size() != (32 if reg[0] == "w" else 64):
                        raise Unsupported("register width mismatch")
                    if reg[0] == "w":
                        regs[reg] = v
                        regs["x" + reg[1:]] = Value(z.ZeroExt(32, v.bits), v.text)
                    else:
                        regs[reg] = v
                        regs["w" + reg[1:]] = Value(z.Extract(31, 0, v.bits), v.text)

                def branch(pred, taken, fall):
                    if len(pred.text) > 14:
                        for prev in self.predicates[-16:]:
                            if len(prev.text) >= len(pred.text):
                                continue
                            if not self.sat(z.And(guard, prev.bits != pred.bits)):
                                self.rewrites.append(
                                    dict(original=pred.text, replacement=prev.text, proof="UNSAT on path")
                                )
                                pred = prev
                                break
                    feasible = []
                    for yes, target in [(True, taken), (False, fall)]:
                        c = pred.bits if yes else z.Not(pred.bits)
                        path = z.simplify(z.And(guard, c))
                        if not self.sat(path):
                            self.dead.append(
                                dict(pc=hex(pc), target=hex(target), proof="UNSAT", guard=str(path)[:256])
                            )
                        else:
                            feasible.append((yes, target, path))
                    for yes, target, path in feasible:
                        self.edges[pc].add(target)
                        test = pred.text if yes else "(!" + pred.text + ")"
                        self.pending.append(
                            (target, regs.copy(), flags, path, tests + ([test] if len(feasible) == 2 else []))
                        )
                    if len(feasible) == 2 and pred.text not in self.probes:
                        self.probes.append(pred.text)

                if op == "ret" and ins.op_str in ("", "x30"):
                    v = self.simplify_result(value("w0"), guard)
                    self.returns.append((guard, tests, v))
                    break
                if op in ("nop", "bti"):
                    pass
                elif op == "b":
                    next_pc = int(dst[1:], 0)
                elif op.startswith("b."):
                    branch(self.condition(flags, op[2:]), int(dst[1:], 0), next_pc)
                    break
                elif op in ("cbnz", "cbz", "tbz", "tbnz"):
                    v = value(dst)
                    if op.startswith("tb"):
                        bit = int(args[1][1:], 0)
                        if bit >= 32:
                            raise Unsupported("wide bit test")
                        v = self.op(v, "&", self.const(1 << bit))
                    cond = self.condition((v, self.const(0)), "ne" if op in ("cbnz", "tbnz") else "eq")
                    branch(cond, int(args[-1][1:], 0), next_pc)
                    break
                elif op == "br":
                    v = value(dst)
                    if v.bits.size() != 64:
                        raise Unsupported("invalid branch register")
                    targets = []
                    s = z.SolverFor("QF_BV")
                    s.set(timeout=120)
                    s.add(guard)
                    while True:
                        result = s.check()
                        if result == z.unsat:
                            break
                        if result != z.sat or len(targets) >= 8:
                            raise Unsupported("unresolved indirect targets")
                        target = s.model().eval(v.bits, model_completion=True).as_long()
                        if target not in self.ins:
                            raise Unsupported("indirect escape")
                        targets.append(target)
                        s.add(v.bits != target)
                    self.indirect.append(dict(pc=hex(pc), targets=[hex(i) for i in sorted(targets)]))
                    if len(targets) == 1:
                        next_pc = targets[0]
                    elif len(targets) == 2 and isinstance(v.text, str) and " ? " in v.text:
                        sel = choices.get((pc, dst, str(v.bits)))
                        if not sel:
                            raise Unsupported("indirect target provenance missing")
                        pred, x, y = sel
                        branch(pred, x, y)
                        break
                    else:
                        raise Unsupported("opaque indirect branch")
                elif op in ("adr", "adrp"):
                    put(dst, self.const(int(args[1][1:], 0), 64))
                elif op == "mov":
                    put(dst, value(args[1], 64 if dst.startswith("x") else 32))
                elif op in ("cmp", "tst") and len(args) == 2:
                    x, y = value(dst), value(args[1])
                    flags = (x, y) if op == "cmp" else (self.op(x, "&", y), self.const(0))
                elif op in ("csel", "cset"):
                    cond = self.condition(flags, args[-1])
                    self.predicates.append(cond)
                    x, y = (
                        (value(args[1]), value(args[2])) if op == "csel" else (self.const(1), self.const(0))
                    )
                    if x.bits.size() != y.bits.size():
                        raise Unsupported("mixed conditional widths")
                    bits = z.simplify(z.If(cond.bits, x.bits, y.bits))
                    if z.is_bv_value(bits):
                        put(dst, self.const(bits.as_long(), bits.size()))
                    else:
                        put(dst, Value(bits, f"({cond.text} ? {x.text} : {y.text})"))
                        if dst.startswith("x") and z.is_bv_value(x.bits) and z.is_bv_value(y.bits):
                            choices[(next_pc, dst, str(bits))] = (cond, x.bits.as_long(), y.bits.as_long())
                elif op in ("add", "sub", "mul", "and", "orr", "eor", "lsl", "lsr", "asr", "subs", "ands"):
                    width = 64 if dst.startswith("x") else 32
                    x, y = value(args[1], width), value(args[2], width)
                    if len(args) == 4:
                        shift, imm = args[3].split()
                        if shift not in ("lsl", "asr", "lsr"):
                            raise Unsupported("unsupported shift")
                        y = self.op(y, {"lsl": "<<", "asr": ">>", "lsr": ">>>"}[shift], value(imm, width))
                    if len(args) not in (3, 4):
                        raise Unsupported("unexpected operands")
                    result = self.op(
                        x,
                        {
                            "add": "+",
                            "sub": "-",
                            "subs": "-",
                            "mul": "*",
                            "and": "&",
                            "ands": "&",
                            "orr": "|",
                            "eor": "^",
                            "lsl": "<<",
                            "lsr": ">>>",
                            "asr": ">>",
                        }[op],
                        y,
                    )
                    if op == "subs":
                        flags = (x, y)
                    if op == "ands":
                        flags = (result, self.const(0))
                    put(dst, result)
                elif op in ("neg", "mvn") and dst.startswith("w"):
                    put(
                        dst,
                        self.op(
                            self.const(0 if op == "neg" else -1), "-" if op == "neg" else "^", value(args[1])
                        ),
                    )
                else:
                    raise Unsupported("unmodelled symbolic instruction: " + op)
                self.edges[pc].add(next_pc)
                pc = next_pc
        if not self.returns or self.sat(z.Not(z.Or(*[p[0] for p in self.returns]))):
            raise Unsupported("incomplete return domain")
        expr = self.returns[-1][2].text
        for _, tests, value in reversed(self.returns[:-1]):
            if not tests:
                raise Unsupported("unconditional overlapping paths")
            if expr != value.text:
                if len(tests) == 1 and tests[0].startswith("(!") and tests[0].endswith(")"):
                    expr = f"({tests[0][2:-1]} ? {expr} : {value.text})"
                else:
                    expr = f"({' && '.join(tests)} ? {value.text} : {expr})"
        if len(expr) > 4096:
            raise Unsupported("result too large")
        blocks = []
        for pc in sorted(self.visits):
            ins = self.ins[pc]
            blocks.append(
                dict(
                    start=pc,
                    successors=sorted(self.edges[pc]),
                    instructions=[
                        dict(
                            address=pc, asm=(ins.mnemonic + " " + ins.op_str).strip(), operation=ins.mnemonic
                        )
                    ],
                )
            )
        cfg = dict(start=self.start, blocks=blocks, issues=[], calls=[], instructions=len(blocks))
        ir = dict(
            arity=self.arity,
            expr=expr,
            nodes=[dict(pc=hex(pc), visits=n) for pc, n in self.visits.items()],
            probes=self.probes,
            effects=[],
            cfg_hash=key(cfg),
            symbolic=dict(
                solver=z.get_version_string(),
                paths=len(self.returns),
                discarded=self.dead,
                indirect=self.indirect,
                revisited=sum(n - 1 for n in self.visits.values()),
                rewrites=self.rewrites,
            ),
        )
        return cfg, ir
