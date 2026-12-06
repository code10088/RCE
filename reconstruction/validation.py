"""Roslyn compilation and independent Unicorn comparison with frozen, disjoint vectors."""

import json
import os
import subprocess
from pathlib import Path

from .pipeline import methods
from .store import ROOT, encode, key, load, save, sha, write

WORKER = ROOT / "workers/Rce.Compiler"
DLL = WORKER / "bin/Release/net10.0/Rce.Compiler.dll"


def build_worker():
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    subprocess.run(
        ["dotnet", "build", str(WORKER), "-c", "Release", "--nologo", "-v:q"],
        cwd=ROOT,
        check=True,
        timeout=150,
        env=env,
    )
    return {p.name: sha(p) for p in sorted(DLL.parent.glob("*.dll"))}


def compile_rows(rows):
    results = []
    for offset in range(0, len(rows), 50):
        group = rows[offset : offset + 50]
        r = subprocess.run(
            ["dotnet", str(DLL)], input=encode(group), capture_output=True, timeout=90, cwd=ROOT
        )
        if r.returncode:
            raise ValueError("Compiler worker failed: " + r.stderr.decode("utf8", "replace")[:350])
        data = json.loads(r.stdout)
        if len(data) != len(group):
            raise ValueError("Truncated compiler reply")
        results.extend(data)
    return results


def vectors(suite, m):
    selected = suite.get("methods", {}).get(m["id"], suite.get("by_arity", {}).get(str(m["arity"])))
    if not selected:
        return []
    out, seen = [], set()
    for kind in ("train", "holdout"):
        for vals in selected.get(kind, []):
            if (
                not isinstance(vals, list)
                or len(vals) != m["arity"]
                or not all(type(x) is int and -(2**31) <= x < 2**31 for x in vals)
            ):
                raise ValueError("Vector requires signed int32 arguments: " + m["name"])
            if tuple(vals) in seen:
                raise ValueError("Duplicate vector or train/holdout overlap")
            seen.add(tuple(vals))
            out.append(dict(id=key([m["id"], kind, vals]), split=kind, args=vals))
    if len(out) > 4096:
        raise ValueError("Suite exceeds 4096 cases per method")
    return out


def suggestion(ir, model):
    """Explicit loopback only. No files, names, urls from a case, oracle or credentials."""
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=45)
    try:
        prompt = (
            "Simplify this unchecked C# int32 expression without changing behavior. "
            "Only parameters p0..p5, int operators, casts and ternary expressions are allowed. "
            "Reply as JSON with a single string property expr. Input: " + ir["expr"]
        )
        conn.request(
            "POST",
            "/api/generate",
            encode(
                dict(
                    model=model,
                    stream=False,
                    format="json",
                    prompt=prompt,
                    options=dict(temperature=0, num_predict=512),
                )
            ),
            {"Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Local model returned HTTP " + str(response.status))
        return json.loads(json.loads(response.read(65536))["response"])["expr"]
    finally:
        conn.close()


def generate(case, args):
    parent, doc, _ = case.chain("analyze")
    worker = build_worker()
    inputs = dict(parent=parent, worker=worker, ai=args.ai, model=args.model, budget=args.ai_limit)
    if args.resume and case.cached("generate", inputs):
        return 0 if case.require("generate")[1]["details"]["compiled"] == doc["selected"] else 3
    entries, rows, files = [], [], []
    calls = 0
    for m in methods(case):
        if not m["selected"]:
            continue
        mid = m["id"]
        rec = load(case.root / "evidence" / (mid + ".json"))
        if not rec.get("ir"):
            continue
        ir = rec["ir"]
        path = case.root / "candidates" / mid
        entry = dict(
            method=mid,
            ir=key(ir),
            origin="deterministic",
            expr=ir["expr"],
            arity=ir["arity"],
            probes=ir["probes"],
            source_map=[x["pc"] for x in ir["nodes"]],
            name=m["name"],
        )
        if args.ai == "local" and calls < args.ai_limit:
            calls += 1
            try:
                expr = suggestion(ir, args.model)
                if not isinstance(expr, str):
                    raise ValueError("Invalid model output")
                entry["alternative"] = expr
            except (KeyError, OSError, ValueError, TypeError) as exc:
                entry["model_error"] = str(exc)[:250]
        entries.append((entry, path))
        rows.append(dict(expr=entry["expr"], arity=ir["arity"], probes=ir["probes"], inputs=[]))
    successes = 0
    for (entry, path), result in zip(entries, compile_rows(rows)):
        entry["compiled"] = result["ok"]
        if result["ok"]:
            source = path / "candidate.cs"
            write(
                source,
                "public static class Method_" + entry["method"] + " {\n    " + result["body"] + "\n}\n",
            )
            entry["candidate"] = sha(source)
            successes += 1
            files.append(source)
        else:
            entry["error"] = result["error"]
        if "alternative" in entry:
            alt = compile_rows([dict(expr=entry["alternative"], arity=entry["arity"], probes=[], inputs=[])])[
                0
            ]
            entry["alternative_compiled"] = alt["ok"]
            if alt["ok"]:
                entry["alternative_body"] = alt["body"]
        save(path / "compile.json", entry)
        files.append(path / "compile.json")
    case.publish(
        "generate", inputs, files, dict(compiled=successes, attempted=len(entries), model_calls=calls)
    )
    print(f"Roslyn compiled {successes}/{len(entries)} candidates")
    return 0 if successes == doc["selected"] else 3


def oracle(blob, elf, entry, items, allowed):
    """Only executable pages are mapped. No system calls, external reads, writes or runtime stubs."""
    from unicorn import (
        UC_ARCH_ARM64,
        UC_HOOK_CODE,
        UC_HOOK_MEM_WRITE,
        UC_MODE_ARM,
        UC_PROT_EXEC,
        UC_PROT_READ,
        Uc,
    )
    from unicorn import arm64_const as a

    from static._elf import rva_to_offset

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    sentinel = 0x7FFF00000000
    pages = set()
    for pc in allowed:
        page = pc & ~4095
        if page not in pages:
            uc.mem_map(page, 4096, UC_PROT_EXEC | UC_PROT_READ)
            pages.add(page)
        off = rva_to_offset(elf, pc)
        uc.mem_write(pc, blob[off : off + 4])
    uc.reg_write(a.UC_ARM64_REG_LR, sentinel)
    clean = uc.context_save()
    trace = []

    def step(cpu, pc, size, _):
        trace.append(pc)
        if pc not in allowed:
            cpu.emu_stop()

    def store(cpu, *_):
        cpu.emu_stop()

    uc.hook_add(UC_HOOK_CODE, step)
    uc.hook_add(UC_HOOK_MEM_WRITE, store)
    results = []
    for item in items:
        trace.clear()
        uc.context_restore(clean)
        for i, x in enumerate(item["args"]):
            uc.reg_write(a.UC_ARM64_REG_X0 + i, x & 0xFFFFFFFF)
        uc.emu_start(entry, sentinel, timeout=100000, count=2048)
        if uc.reg_read(a.UC_ARM64_REG_PC) != sentinel:
            raise ValueError("Unmodelled edge, timeout or side effect in oracle")
        value = uc.reg_read(a.UC_ARM64_REG_X0) & 0xFFFFFFFF
        results.append((value if value < 2**31 else value - 2**32, tuple(trace)))
    return results


def verify(case, args):
    import unicorn

    from static._elf import load_segments

    parent, doc, stages = case.chain("generate")
    src = doc["sources"]
    if not src.get("suite"):
        raise ValueError("Freeze a suite with plan --suite BEFORE generation")
    if args.suite and sha(args.suite) != src["suite"]["hash"]:
        raise ValueError("Suite has changed; re-plan before generation")
    compiler = build_worker()
    if compiler != stages["generate"]["inputs"]["worker"]:
        raise ValueError("Compiler changed; regenerate")
    suite = load(src["suite"]["path"])
    inputs = dict(parent=parent, suite=src["suite"]["hash"], compiler=compiler, unicorn=unicorn.__version__)
    if args.resume and case.cached("verify", inputs):
        return 0 if case.require("verify")[1]["details"]["passed"] == doc["selected"] else 3
    blob = Path(src["binary"]["path"]).read_bytes()
    elf = load_segments(blob)
    report, rows, selected = [], [], []
    for m in methods(case):
        if not m["selected"]:
            continue
        mid = m["id"]
        status = dict(method=mid, name=m["name"], passed=False)
        report.append(status)
        path = case.root / "candidates" / mid
        if f"candidates/{mid}/candidate.cs" not in stages["generate"]["files"]:
            status["reason"] = "no compiled candidate"
            continue
        c = load(path / "compile.json")
        items = vectors(suite, m)
        if not items:
            status["reason"] = "no test vectors"
            continue
        selected.append((m, c, status, items))
        rows.append(
            dict(arity=c["arity"], expr=c["expr"], probes=c["probes"], inputs=[i["args"] for i in items])
        )
    for (m, c, status, items), compiled in zip(selected, compile_rows(rows)):
        mid = m["id"]
        if not compiled["ok"]:
            status["reason"] = "compiler rejected candidate"
            continue
        expected = "public static class Method_" + mid + " {\n    " + compiled["body"] + "\n}\n"
        if (case.root / "candidates" / mid / "candidate.cs").read_bytes() != expected.encode():
            raise ValueError("Candidate text does not match compiled expression")
        evidence = load(case.root / "evidence" / (mid + ".json"))
        cfg = evidence["implementations"][0]["cfg"]
        allowed = {i["address"] for b in cfg["blocks"] for i in b["instructions"]}
        try:
            truth = oracle(blob, elf, cfg["start"], items, allowed)
        except (unicorn.UcError, ValueError) as exc:
            status["reason"] = "incomparable: " + str(exc)
            continue
        values = compiled["values"]
        if len(values) != len(items):
            raise ValueError("Missing observations")
        result = [
            dict(**item, expected=t[0], actual=v["value"], trace=[hex(p) for p in t[1]], mutant=v["mutant"])
            for item, t, v in zip(items, truth, values)
        ]
        failed = [r for r in result if r["actual"] != r["expected"]]
        seen = {(a, b) for _, trace in truth for a, b in zip(trace, trace[1:])}
        required = {
            (b["instructions"][-1]["address"], s)
            for b in cfg["blocks"]
            if len(b["successors"]) > 1
            for s in b["successors"]
        }
        branches = all({v["branches"][i] for v in values} == {True, False} for i in range(len(c["probes"])))
        checks = dict(
            holdout_frozen={i["split"] for i in items} == {"train", "holdout"},
            branches_covered=branches and required <= seen,
            mutant_rejected=any(r["expected"] != r["mutant"] for r in result),
            all_required_pass=not failed,
            effects_compared=not evidence["ir"]["effects"],
            oracle_independent=True,
        )
        status.update(
            candidate=c["candidate"],
            checks=checks,
            passed=all(checks.values()),
            cases=result,
            required=len(items),
            matched=len(items) - len(failed),
            counterexamples=failed,
            oracle=key([(x["id"], x["expected"], x["trace"]) for x in result]),
        )
        if c.get("alternative_compiled"):
            alt = compile_rows(
                [
                    dict(
                        rows[0],
                        arity=c["arity"],
                        expr=c["alternative"],
                        probes=[],
                        inputs=[x["args"] for x in items],
                    )
                ]
            )[0]
            status["alternative_matches"] = alt["ok"] and [x["value"] for x in alt["values"]] == [
                x[0] for x in truth
            ]
    path = case.root / "verification.json"
    save(path, report)
    count = sum(r["passed"] for r in report)
    case.publish("verify", inputs, [path], dict(passed=count, total=len(report)))
    print(f"Differential checks: {count}/{len(report)} methods passed")
    return 0 if count == len(report) else 3
