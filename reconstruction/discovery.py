"""Generate deterministic starter cases from matched metadata; never infer vtable ABI by name."""

from itertools import product

from .lift import Unsupported


def seed_rows(arity, fields):
    seeds = [0, 1, -1, 2, 17, 2147483647, -2147483648, 11]
    return [
        seeds[i : i + arity]
        + [
            int((i + j) % 2) if f["width"] == 1 else seeds[(i + j + 3) % len(seeds)]
            for j, f in enumerate(fields)
        ]
        for i in range(6)
        if i + arity <= len(seeds)
    ]


def discover(ctx, offset):
    tasks = []
    skipped = []

    def all_fields(t):
        return [f for base in reversed(ctx.lineage(t)) for f in ctx.layouts[ctx.by_type[base]]["fields"]]

    for m in ctx.all:
        if not m["selected"]:
            continue
        owner, sep, fn = m["name"].partition("$$")
        if not sep:
            continue
        task = dict(name=m["name"], label="Method_" + m["id"][:16])
        try:
            if not m["unique"] or not m["token"]:
                raise Unsupported("ambiguous implementation or unknown token")
            if m.get("generic") and "(bool " in m["signature"]:
                task.update(kind="generic", rows=[[0, 0, 1], [1, 1, 0], [1, -7, 19], [0, 1, 2147483647]])
            elif fn == "MoveNext" and "<" in owner:
                layout = ctx.layouts[m["type_index"]]
                if "IAsyncStateMachine" in layout["header"]:
                    task.update(kind="async")
                elif "IEnumerator" in layout["header"]:
                    fields = layout["fields"]
                    rows = []
                    for state, flag, start in product(range(-1, 5), (0, 1), (-7, 10)):
                        rows.append(
                            [
                                state
                                if f["name"] in ("$PC", "<>1__state")
                                else flag
                                if f["width"] == 1
                                else 0
                                if "current" in f["name"]
                                else start
                                for f in fields
                            ]
                        )
                    task.update(kind="iterator", rows=rows)
                else:
                    raise Unsupported("unrecognised MoveNext")
            elif m["signature"].startswith("int32_t ") and m["static"] is False and "<" not in owner:
                fields = all_fields(owner)
                arity = m["signature"].count("int32_t ") - 1
                if not 0 <= arity <= 6:
                    raise Unsupported("unsupported instance arity")
                refs = [f for f in fields if not f["width"]]
                if not refs:
                    task.update(kind="object", rows=seed_rows(arity, fields))
                elif len(refs) == 2 and refs[0]["type"] == refs[1]["type"] and len(fields) == 2:
                    children = all_fields((owner.rpartition(".")[0] + "." + refs[0]["type"]).lstrip("."))
                    task.update(
                        kind="graph",
                        scenarios=[
                            dict(
                                aliases={refs[0]["name"]: "A", refs[1]["name"]: alias},
                                rows=seed_rows(arity, children * (1 if alias == "A" else 2)),
                            )
                            for alias in ("A", "B")
                        ],
                    )
                else:
                    raise Unsupported("needs explicit reference shape")
            elif m["static"] and "_o* " in m["signature"] and m["signature"].startswith("int32_t "):
                cfg = ctx.cfg(m)
                if not any(ins["asm"].startswith("br ") for b in cfg["blocks"] for ins in b["instructions"]):
                    continue
                if not offset:
                    raise Unsupported("provide the independently measured --vtable-offset")
                possible = [
                    t for t in ctx.by_type if t.replace(".", "_") + "_o*" in m["signature"].split(",")[0]
                ]
                if len(possible) != 1:
                    raise Unsupported("unknown receiver")
                receivers = {}
                for t in ctx.by_type:
                    try:
                        if possible[0] in ctx.lineage(t):
                            receivers[t] = seed_rows(m["signature"].count("int32_t ") - 1, all_fields(t))
                    except (KeyError, Unsupported):
                        continue
                    if len(receivers) > 32:
                        raise Unsupported("restrict receiver set with an explicit suite")
                task.update(kind="virtual", receivers=receivers)
            else:
                continue
            if len(tasks) < 500:
                tasks.append(task)
            else:
                raise Unsupported("automatic task limit")
        except (ValueError, KeyError, IndexError) as exc:
            skipped.append(dict(name=m["name"], reason=str(exc)))
    return dict(vtable_offset=offset, methods=tasks, skipped=skipped)
