"""Emit named review-only C# from checked layouts. Never splice arbitrary source strings."""

import re
from collections import defaultdict

from .lift import Unsupported


def ident(s):
    if not re.fullmatch(r"[A-Za-z_]\w*", s, re.ASCII):
        raise Unsupported("non-C# identifier: " + s)
    return s


def qualify(s):
    return ".".join(ident(x) for x in s.split("."))


def state_body(ir, helper):
    n = ir["arity"]
    names = [
        ("g{}.".format(f["local"]) if "local" in f else "this.") + qualify(f["name"]) for f in ir["fields"]
    ]
    args = [f"p{i}" for i in range(n)] + ["state"]
    lines = [
        "var state = new int[] { " + ", ".join(names) + " };",
        f"int result = RecoveredTransitions.{ident(helper)}(" + ", ".join(args) + ");",
    ]
    for j, (name, expr) in enumerate(zip(names, ir["expressions"][1:])):
        if expr != f"p{j + n}":
            lines.append(f"{name} = state[{j}];")
    return lines + ["return result;"]


def object_method(ctx, name, ir, label):
    owner, method = name.split("$$")
    m = ctx.get(name)
    lineage = ctx.lineage(owner)
    inherited = (
        any(x["slot"] == m["slot"] and x["name"].split("$$")[0] in lineage[1:] for x in ctx.all)
        if m["slot"] is not None
        else False
    )
    mod = "override " if inherited else "virtual " if m["slot"] is not None else ""
    args = ", ".join(f"int p{i}" for i in range(ir["arity"]))
    return f"public {mod}int {ident(method)}({args})", state_body(ir, label)


def emit(ctx, records):
    classes = defaultdict(dict)
    generic = defaultdict(list)
    issues = []

    def put(owner, signature, lines):
        qualify(owner)
        classes[owner].setdefault(signature, lines)

    for r in records:
        if r["status"] not in ("native_samples_match", "async_candidate"):
            continue
        try:
            kind, label = r["kind"], ident(r["label"])
            owner, method = r["name"].split("$$")
            if kind == "object":
                put(owner, *object_method(ctx, r["name"], r["ir"], label))
            elif kind == "heap":
                lines = []
                for j, scenario in enumerate(r["variants"]):
                    graph = scenario["graph"]
                    for t in graph["types"]:
                        classes.setdefault(qualify(t), {})
                    count = scenario["ir"]["arity"]
                    args = ", ".join(f"int p{i}" for i in range(count))
                    lines.extend(
                        [
                            "{",
                            "    var g0 = this;",
                            "    bool valid = true;",
                            "    var known = new System.Collections.Generic.HashSet<object>();",
                            "    known.Add(g0);",
                        ]
                    )
                    for e in graph["edges"]:
                        ref = f"g{e['parent']}?.{ident(e['name'])}"
                        target = f"g{e['target']}"
                        if e["existing"]:
                            lines.append(f"    valid &= object.ReferenceEquals({target}, {ref});")
                        else:
                            lines.append(f"    var {target} = {ref};")
                            lines.append(f"    valid &= {target} != null && known.Add({target});")
                    lines.append("    if (valid) {")
                    lines.extend("        " + s for s in state_body(scenario["ir"], label + "_" + str(j)))
                    lines.extend(["    }", "}"])
                lines.append('throw new System.NotSupportedException("Unverified heap identity");')
                put(owner, f"public int {ident(method)}({args})", lines)
            elif kind == "graph":
                refs = ctx.layouts[ctx.by_type[owner]]["fields"]
                keys = [ident(f["name"]) for f in refs if f["width"] is None]
                if len(keys) != 2:
                    raise Unsupported("named graph supports exactly two reference fields")
                variants = r["variants"]
                count = variants[0]["ir"]["arity"]
                args = ", ".join(f"int p{i}" for i in range(count))
                lines = []
                for j, case in enumerate(variants):
                    same = case["aliases"][keys[0]] == case["aliases"][keys[1]]
                    op = "" if same else "!"
                    lines.append(f"if ({op}object.ReferenceEquals(this.{keys[0]}, this.{keys[1]})) {{")
                    lines.extend("    " + s for s in state_body(case["ir"], label + "_" + str(j)))
                    lines.append("}")
                lines.append('throw new System.NotSupportedException("Unverified alias layout");')
                put(owner, f"public int {ident(method)}({args})", lines)
            elif kind == "virtual":
                receivers = r["receivers"]
                targets = {x["target"].split("$$")[1] for x in receivers}
                base = {
                    t
                    for t in ctx.lineage(receivers[0]["receiver"])
                    if t.replace(".", "_") + "_o*" in ctx.get(r["name"])["signature"]
                }
                if len(base) != 1 or len(targets) != 1:
                    raise Unsupported("uncertain receiver signature")
                root = base.pop()
                n = receivers[0]["ir"]["arity"]
                args = [f"{qualify(root)} target"] + [f"int p{i}" for i in range(n)]
                for j, item in enumerate(receivers):
                    typename = item["target"].split("$$")[0]
                    if typename == item["receiver"]:
                        put(typename, *object_method(ctx, item["target"], item["ir"], label + "_" + str(j)))
                call = ident(targets.pop()) + "(" + ", ".join(f"p{i}" for i in range(n)) + ")"
                put(
                    owner,
                    f"public static int {ident(method)}(" + ", ".join(args) + ")",
                    ["return target." + call + ";"],
                )
            elif kind == "generic":
                generic[owner, method.split("<")[0]].append(r)
            elif kind == "iterator":
                kickoff, fn = r["machine"]["kickoff"].split("$$")
                cols = r["machine"]["captured"]
                data = [
                    i
                    for i, f in enumerate(cols)
                    if not f["name"].startswith(("$", "<")) and f["type"] == "int"
                ]
                if len(data) != 1:
                    raise Unsupported("iterator arguments ambiguous")
                put(
                    kickoff,
                    "public static System.Collections.Generic.IEnumerable<int> " + ident(fn) + "(int n)",
                    [
                        f"var fields = new int[{len(cols)}];",
                        f"fields[{data[0]}] = n;",
                        f"return RecoveredTransitions.{label}(fields);",
                    ],
                )
            elif kind == "async":
                kickoff, fn = r["machine"]["kickoff"].split("$$")
                has_token = bool(r["markers"]["$$ThrowIfCancellationRequested"])
                args = "int value" + (", System.Threading.CancellationToken token" if has_token else "")
                put(
                    kickoff,
                    f"public static System.Threading.Tasks.Task<int> {ident(fn)}({args})",
                    [f"return RecoveredTransitions.{label}(value" + (", token" if has_token else "") + ");"],
                )
        except (ValueError, KeyError, IndexError) as ex:
            issues.append(dict(method=r["name"], reason=str(ex)))
    for (owner, name), group in generic.items():
        if len({x["ir"]["expr"] for x in group}) != 1:
            issues.append(dict(method=name, reason="generic implementations disagree"))
            continue
        put(
            owner,
            f"public static T {ident(name)}<T>(bool first, T x, T y)",
            ["return RecoveredTransitions." + ident(group[0]["label"]) + "<T>(first, x, y);"],
        )
    lines = ["// Review copy. Only tested non-null receiver shapes are represented."]
    for owner, methods in classes.items():
        ns, _, name = owner.rpartition(".")
        table = ctx.layouts[ctx.by_type[owner]]
        try:
            extends = " : " + qualify(table["base"]) if table["base"] and table["base"] != "object" else ""
            fields = []
            for f in table["fields"]:
                field_type = qualify(f["type"])
                fields.append("    public " + field_type + " " + ident(f["name"]) + ";")
        except ValueError as exc:
            issues.append(dict(method=owner, reason=str(exc)))
            continue
        lines.extend(
            [
                "namespace Recovered" + ("." + ns if ns else "") + " {",
                "public "
                + ("static " if "static class" in table["header"] else "")
                + "class "
                + name
                + extends
                + " {",
                *fields,
            ]
        )
        for sig, body in methods.items():
            lines.append("    " + sig + " {")
            lines.extend("        " + s for s in body)
            lines.append("    }")
        lines.append("}\n}")
    return "\n".join(lines), issues
