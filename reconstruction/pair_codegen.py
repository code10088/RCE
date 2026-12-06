"""Recognize narrow ARM64 helper families and emit reviewable C# from checked instruction patterns."""

import re

from .lift import Unsupported, lift
from .transitions import async_method


def ident(name):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", name):
        raise Unsupported("invalid generated identifier")
    return name


def require(test, reason):
    if not test:
        raise Unsupported(reason)


def landing_pad(img, pc):
    code = img.asm(pc)
    entries = []
    for k, i in enumerate(code):
        if i.mnemonic == "bl" and img.plt.get(int(i.op_str[1:], 0)) == "__cxa_begin_catch" and k >= 4:
            a, b, c, d = code[k - 4 : k]
            if (
                a.mnemonic == "mov"
                and a.op_str.endswith(", x0")
                and b.op_str == "w1, #1"
                and c.mnemonic == "b.ne"
                and d.op_str == "x0, " + a.op_str.split(",")[0]
            ):
                entries.append(a.address)
    require(len(entries) == 1, "ambiguous catch entry")
    return entries[0]


def field_map(img, owner):
    return {x["name"]: x["offset"] for x in img.layout(owner)["fields"]}


def generic_body(img, addr):
    cfg = img.cfg(dict(pc=addr))
    ir = lift(cfg, 3, stack_frame=True)
    expr = ir["expr"]
    arms = re.fullmatch(r"\(([()p0-9 &!<=>]+) \? (p[12]) : (p[12])\)", expr)
    require(
        arms and "p1" not in arms[1] and "p2" not in arms[1] and arms[2] != arms[3], "not a pure selector"
    )
    return expr


class Family:
    def __init__(self, img):
        self.img = img
        self.roles = {}
        self.groups = {}
        self.helpers = set()
        self.methods = []
        self.extra = []
        self.classes = []
        self.failures = []
        self.picks = {}
        self.register()

    def targets(self, m):
        return [s for c in self.img.calls(m["pc"]) for s in c["names"]]

    def add(self, m, kind, source, **details):
        self.roles[m["name"]] = dict(kind=kind, source=source, **details)

    def register(self):
        img = self.img
        machines = [m for m in img.all if m.get("role_key") == "MoveNext" or m["name"].endswith("$$MoveNext")]
        for move in machines:
            owner = move["name"].split("$$")[0]
            result = re.fullmatch(r"(.+)\.<(\w+)>(c__Iterator\d+|c__async\d+|d__\d+)", owner)
            linked = img.machine_links.get(owner)
            if not result and not linked:
                continue
            try:
                if linked:
                    kickoff = linked["kickoff"]
                    parent, name = kickoff["name"].split("$$")
                else:
                    parent, name, _ = result.groups()
                    kickoff = img.get(parent + "$$" + name)
                name = ident(name)
                namespace, _, container = parent.rpartition(".")
                require(
                    namespace and (not self.groups or parent in self.groups),
                    "multiple containers not supported in one file",
                )
                self.groups[parent] = True
                self.namespace = ".".join(map(ident, namespace.split(".")))
                self.owner = ident(container)
                self.helpers.add(move["pc"])
                if "IAsyncStateMachine" in img.layout(owner)["header"]:
                    self.async_group(name, kickoff, move, owner)
                elif "IEnumerator" in img.layout(owner)["header"]:
                    self.iterator(name, kickoff, move, owner)
            except (KeyError, Unsupported, ValueError) as exc:
                self.failures.append([move["name"], str(exc)])
        require(self.groups, "no supported compiler-generated machines")
        for m in img.all:
            owner, fn = m["name"].split("$$")
            if m["name"] in self.roles:
                continue
            try:
                if fn == ".ctor" and "<" not in owner and owner.rpartition(".")[0] == self.namespace:
                    self.ctor(m, owner)
                if owner in self.groups and m["static"] and "(bool " in m["signature"]:
                    self.selector(m, owner, fn)
            except (KeyError, Unsupported, ValueError) as exc:
                self.failures.append([m["name"], str(exc)])

    def assert_empty_ctor(self, m):
        ins = self.img.asm(m["pc"])
        require(
            len(ins) == 2
            and ins[0].mnemonic == "mov"
            and ins[0].op_str == "x1, xzr"
            and ins[1].mnemonic == "b"
            and self.targets(m) == ["System.Object$$.ctor"],
            "nontrivial constructor",
        )

    def ctor(self, m, owner):
        self.assert_empty_ctor(m)
        cls = ident(owner.split(".")[-1])
        layout = self.img.layout(owner)
        base = layout["base"]
        if base:
            ident(base)
            self.assert_empty_ctor(self.img.get(self.namespace + "." + base + "$$.ctor"))
        fields = [f"    public {ident(f['type'])} {ident(f['name'])};" for f in layout["fields"]]
        body = f"public {cls}() : base() {{ }}"
        self.classes.append(
            "public "
            + ("sealed " if "sealed class" in layout["header"] else "")
            + "class "
            + cls
            + (" : " + base if base else "")
            + " {\n"
            + "\n".join(fields)
            + "\n    "
            + body
            + "\n}"
        )
        self.add(m, "constructor", body, cs=cls, base=base or "object")

    def selector(self, m, owner, fn):
        calls = self.img.calls(m["pc"])
        tails = [c for c in calls if c["tail"] and len(c["names"]) == 1]
        require(len(tails) == 1, "missing selector tailcall")
        tail = tails[0]
        target, method = tail["names"][0].split("$$")
        match = re.fullmatch(r"(\w+)<(int|object)>", method)
        require(target == owner and match, "unrecognized generic target")
        addr = int(tail["target"], 0)
        actual = generic_body(self.img, addr)
        kind = match[2]
        call_name = ident(match[1])
        sig = m["signature"]
        t = "int" if kind == "int" else "string"
        require(
            (kind == "int" and sig.startswith("int32_t ") and sig.count("int32_t ") == 3)
            or (kind == "object" and sig.count("System_String_o*") == 3),
            "wrapper types not proven",
        )
        require(
            any(x == f"Method${owner}.{call_name}<{t}>()" for x in self.img.cells.values()),
            "missing generic context",
        )
        if call_name in self.picks:
            require(self.picks[call_name] == actual, "conflicting generic bodies")
        else:
            self.picks[call_name] = actual
            self.extra.append(
                f"public static T {call_name}<T>(bool first, T p1, T p2) {{ int p0=first?1:0; return {actual}; }}"
            )
        self.helpers.add(addr)
        body = f"public static {t} {ident(fn)}(bool first, {t} a, {t} b) {{ return {call_name}<{t}>(first,a,b); }}"
        self.methods.append(body)
        self.add(m, "select_" + t, body, cs=fn, tail=hex(addr), logical_type=t)

    def iterator(self, name, kick, move, owner):
        img = self.img
        slots = field_map(img, owner)
        fields = img.layout(owner)["fields"]
        names = [f["name"] for f in fields]
        captures = [n for n in names if not n.startswith(("$", "<"))]
        require(
            len(captures) == 1 and set(names) == set(captures + ["$current", "$disposing", "$PC"]),
            "unsupported iterator state",
        )
        captured = captures[0]
        require(
            all(f["type"] == ("bool" if f["name"] == "$disposing" else "int") for f in fields),
            "non-int iterator",
        )
        members = {
            m.get("role_key", m["name"].split("$$")[1]): m
            for m in img.all
            if m["name"].split("$$")[0] == owner
        }
        self.assert_empty_ctor(members[".ctor"])
        require(any("object_new" in x for x in self.targets(kick)), "no iterator allocation")
        code = img.asm(kick["pc"])

        def immediates(ins):
            return [
                int(i.op_str.split("#")[1], 0)
                for i in ins
                if i.mnemonic == "mov" and i.op_str.startswith("w") and "#" in i.op_str
            ]

        init = [n for n in immediates(code) if n < 0]
        require(len(init) == 1, "initial state not unique")
        initial = init[0]
        cfg = img.cfg(move)
        expr = [
            lift(cfg, 0, fields=fields, return_field=k)["expr"]
            for k in [None] + [f["offset"] for f in fields]
        ]
        aliases = {captured: "seed", "$PC": "state", "$current": "current", "$disposing": "disposing"}
        model = dict(owner=owner, offsets=slots, seed=captured, initial=initial, move=move["pc"])
        cls = ident(name + "Cursor")
        model["cursor"] = cls
        assignments = [
            f"int p{i} = {aliases[n]}" + (" ? 1 : 0;" if n == "$disposing" else ";")
            for i, n in enumerate(names)
        ]
        for i, n in enumerate(names):
            if expr[i + 1] != f"p{i}":
                assignments.append(
                    aliases[n] + " = " + expr[i + 1] + (" != 0;" if n == "$disposing" else ";")
                )
        assignments.append("return " + expr[0] + " != 0;")
        helper = (
            "public bool MoveNext() { unchecked {\n        " + "\n        ".join(assignments) + "\n    } }"
        )
        parts = []
        pending = []
        for member, m in members.items():
            if member == "MoveNext":
                continue
            asm = img.asm(m["pc"])
            targets = self.targets(m)
            if member == ".ctor":
                kind = "cursor_ctor"
                body = f"public {cls}() : base() {{ }}"
            elif member.endswith(".get_Current"):
                boxed = any("BoxP" in s for s in targets)
                require(
                    any(
                        i.mnemonic == "ldr" and i.op_str.endswith(f", #{slots['$current']:#x}]") for i in asm
                    ),
                    "current layout",
                )
                kind = "boxed_current" if boxed else "typed_current"
                body = (
                    "object IEnumerator.Current { get { return current; } }"
                    if boxed
                    else "int IEnumerator<int>.Current { get { return current; } }"
                )
            elif member == "Reset":
                exceptions = [x for x in targets if x.endswith("Exception$$.ctor")]
                require(
                    len(exceptions) == 1
                    and exceptions[0] == "System.NotSupportedException$$.ctor"
                    and any("raise_exception" in x for x in targets),
                    "unknown reset contract",
                )
                kind = "reset"
                body = "public void Reset() { throw new NotSupportedException(); }"
            elif member == "Dispose":
                ir = img.cfg(m)
                d = lift(ir, 0, fields=fields, return_field=slots["$disposing"])["expr"]
                end = lift(ir, 0, fields=fields, return_field=slots["$PC"])["expr"]
                require(
                    set(re.findall(r"p\d+", d + end)) == set() and int(d.strip("()")) == 1, "unknown disposal"
                )
                kind = "dispose"
                body = (
                    "public void Dispose() { disposing = true; state = " + str(int(end.strip("()"))) + "; }"
                )
            elif member.endswith(".GetEnumerator"):
                require(
                    "System.Threading.Interlocked$$CompareExchange" in targets
                    and any("object_new" in t for t in targets)
                    and initial in immediates(asm),
                    "unknown cursor reuse",
                )
                generic = "Generic" in member
                kind = "generic_enum" if generic else "plain_enum"
                body = (
                    "IEnumerator<int> IEnumerable<int>.GetEnumerator()"
                    if generic
                    else "IEnumerator IEnumerable.GetEnumerator()"
                )
                body += (
                    " {\n        if (Interlocked.CompareExchange(ref state, 0, "
                    + str(initial)
                    + ")=="
                    + str(initial)
                    + ") return this;\n        return new "
                    + cls
                    + " { seed=this.seed };\n    }"
                )
            else:
                raise Unsupported("unrecognized iterator member")
            parts.append(body)
            pending.append((m, kind, body))
        require(len(pending) == 7, "iterator family incomplete")
        body = f"public static IEnumerable<int> {name}(int value) {{ return new {cls} {{ seed=value, state={initial} }}; }}"
        self.methods.append(body)
        self.extra.append(
            "public sealed class "
            + cls
            + " : IEnumerable<int>, IEnumerator<int> {\n    internal int seed, current, state;\n    internal bool disposing;\n    "
            + "\n    ".join(parts + [helper])
            + "\n}"
        )
        self.add(kick, "iterator_factory", body, cs=name, **model)
        for m, kind, s in pending:
            self.add(m, kind, s, cs=cls, **model)

    def async_group(self, name, kick, move, owner):
        img = self.img
        setter = (
            img.machine_links[owner]["setter"]
            if owner in img.machine_links
            else img.get(owner + "$$SetStateMachine")
        )
        require(
            any("AsyncTaskMethodBuilder<int>$$SetStateMachine" in n for n in self.targets(setter)),
            "setter target",
        )
        calls = self.targets(kick)
        require(
            all(
                any("AsyncTaskMethodBuilder<int>$$" + n in c for c in calls)
                for n in ("Create", "Start<", "get_Task")
            ),
            "not a task kickoff",
        )
        require(any(owner.split(".")[-1] in c and "$$Start<" in c for c in calls), "wrong machine")
        info = async_method(img, move, name)
        require(info["source"], "unresolved async structure")
        fields = field_map(img, owner)
        inputs = [f for f in info["machine"]["captured"] if f["type"] == "int" and f["name"] != "$PC"]
        require(len(inputs) == 1, "ambiguous argument")
        token = bool(info["markers"]["$$ThrowIfCancellationRequested"])
        states = info["suspension_states"]
        require(states == list(range(1, len(states) + 1)), "unsupported state labels")
        require(len(states) == len(info["markers"]["Task$$Yield"]), "awaiter count conflict")
        output = next(
            c["result_argument"] for c in info["calls"] if int(c["at"], 0) in info["markers"]["$$SetResult"]
        )
        cls = ident(name + "Machine")
        setup = (
            f"public static Task<int> {name}(int value"
            + (", CancellationToken token" if token else "")
            + ") {\n"
        )
        setup += (
            "    var sm = new "
            + cls
            + " { value=value, builder=AsyncTaskMethodBuilder<int>.Create()"
            + (", token=token" if token else "")
            + " };\n    sm.builder.Start(ref sm);\n    return sm.builder.Task;\n}"
        )
        setcode = (
            "public void SetStateMachine(IAsyncStateMachine machine) { builder.SetStateMachine(machine); }"
        )
        body = [
            "public struct " + cls + " : IAsyncStateMachine {",
            "    internal int value, state;",
            "    internal AsyncTaskMethodBuilder<int> builder;",
            "    private YieldAwaitable.YieldAwaiter awaiter;",
        ]
        if token:
            body.append("    internal CancellationToken token;")
        body += [
            "    " + setcode,
            "    public void MoveNext() {",
            "        try {",
            "            switch(state) {",
            "                case 0: break;",
        ]
        for state in states:
            body.append(f"                case {state}: goto Resume{state};")
        body += ["                default: return;", "            }", "            state = -1;"]
        for index, phase in enumerate(info["cancellation_by_phase"]):
            for _ in phase:
                body.append("            token.ThrowIfCancellationRequested();")
            if index < len(states):
                state = states[index]
                body += [
                    "            awaiter = Task.Yield().GetAwaiter();",
                    "            if (!awaiter.IsCompleted) {",
                    f"                state = {state};",
                    "                builder.AwaitUnsafeOnCompleted(ref awaiter, ref this);",
                    "                return;",
                    "            }",
                    f"            Resume{state}:",
                    "            state = -1;",
                    "            awaiter.GetResult();",
                ]
        if "throw new System.ArgumentException" in info["source"]:
            body.append("            if (value<0) throw new ArgumentException();")
        body += [
            "            builder.SetResult(unchecked(value + (" + str(output["delta"]) + ")));",
            "        } catch (Exception e) { state = -1; builder.SetException(e); }",
            "    }",
            "}",
        ]
        model = dict(
            owner=owner,
            offsets=fields,
            move=move["pc"],
            builder=fields["$builder"],
            token=token,
            seed=inputs[0]["name"],
            states=states,
            landing=landing_pad(img, move["pc"]),
            machine=cls,
        )
        self.methods.append(setup)
        self.extra.append("\n".join(body))
        self.add(kick, "async_entry", setup, cs=name, **model)
        self.add(setter, "setter", setcode, cs=cls, **model)

    def source(self):
        return (
            """// Review-only reconstruction from native instructions and IL2CPP metadata.
// Supporting types are scoped to the recognized helper methods.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
namespace Recovered."""
            + self.namespace
            + " {\n"
            + "\n\n".join(self.classes)
            + "\npublic static class "
            + self.owner
            + " {\n"
            + "\n\n".join(self.methods + self.extra)
            + "\n}\n}\n"
        )
