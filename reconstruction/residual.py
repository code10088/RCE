"""Recover remaining declarations from matching IL without executing target code."""

import json
import subprocess
from bisect import bisect_right
from pathlib import Path

from static._elf import load_segments, rva_to_offset
from static.trusted import check

from .adapters import metadata_index
from .contextual import summarize_il
from .lift import decode
from .store import ROOT, key, load, save, sha

DECOMPILER_SHA = "2e47c9b7557d071935f4730d5cd692162bd0f6266ce7d29f1d13ffeb6b2dae75"


def prior_snapshot(path):
    """Check historical hashes, including pre-upgrade cases. This grants no trial permission."""
    base = path.resolve() / "reconstruction"

    def stage(name):
        record = load(base / (name + ".stage.json"))
        h = record.pop("digest")
        if key(record) != h or record["stage"] != name:
            raise ValueError("Invalid prior stage: " + name)
        for rel, digest in record["files"].items():
            p = (base / rel).resolve(strict=True)
            if not p.is_relative_to(base) or sha(p) != digest:
                raise ValueError("Changed prior artifact: " + rel)
        return h, record

    stamp, plan = stage("plan")
    info = load(base / "build.json")
    for src in info["sources"].values():
        if sha(src["path"]) != src["hash"]:
            raise ValueError("Original inputs changed")
    if not info["build_match"]:
        raise ValueError("Unpaired original build")
    a, an = stage("analyze")
    g, gen = stage("generate")
    _, verify = stage("verify")
    _, adv = stage("advanced")
    expected_parent = key(
        [
            plan["engine"],
            info["build"],
            info["filter"],
            info["limit"],
            info["assembly"],
            sha(base / "methods.jsonl"),
            {k: v["hash"] for k, v in info["sources"].items() if k not in ("suite", "public_key")},
        ]
    )
    if an["inputs"]["parent"] != expected_parent:
        raise ValueError("Analysis does not belong to this plan")
    if gen["inputs"]["parent"] != a or verify["inputs"]["parent"] != g or adv["inputs"]["parent"] != stamp:
        raise ValueError("Stale historical inputs")
    if not all(s["engine"] == plan["engine"] for s in (an, gen, verify, adv)):
        raise ValueError("Mixed historical revisions")
    if verify["inputs"]["suite"] != info["sources"]["suite"]["hash"]:
        raise ValueError("Stale test vectors")
    typed = load(base / "advanced/transitions.json")
    if typed["build"] != info["build"]:
        raise ValueError("Advanced build mismatch")
    with (base / "methods.jsonl").open(encoding="utf8") as f:
        methods = [json.loads(s) for s in f]
    selected = {m["id"]: m for m in methods if m["selected"]}
    tests = load(base / "verification.json")
    if {v["method"] for v in tests} != set(selected):
        raise ValueError("Incomplete prior verification")
    basic = {v["method"] for v in tests if v["passed"]}
    advanced = {
        x["method"] for x in typed["records"] if x["status"] in ("native_samples_match", "async_candidate")
    }
    if not (basic | advanced) <= selected.keys():
        raise ValueError("Unknown prior methods")
    remaining = [m for i, m in selected.items() if i not in basic | advanced]
    return (
        info,
        methods,
        remaining,
        dict(
            selected=len(selected),
            basic=len(basic),
            advanced=len(advanced),
            remaining=len(remaining),
            snapshot=stamp,
        ),
    )


def managed_sources(dll, dest, tokens):
    """PEReader/ILSpy run out of process. Do not execute decompiled code or target DLLs."""
    candidates = list((ROOT / "tools/ilspycmd").rglob("ICSharpCode.Decompiler.dll"))
    lib = next((x for x in candidates if sha(x) == DECOMPILER_SHA), None)
    if not lib:
        raise ValueError("Install the pinned ILSpyCmd 9.1.0.7988 under tools/ilspycmd")
    worker = ROOT / "workers/Rce.Managed"
    subprocess.run(
        [
            "dotnet",
            "build",
            str(worker),
            "-c",
            "Release",
            "-p:DecompilerPath=" + str(lib),
            "--nologo",
            "-v:q",
        ],
        cwd=ROOT,
        check=True,
        timeout=150,
    )
    home = worker / "bin/Release/net10.0"
    check(home / "ICSharpCode.Decompiler.dll", DECOMPILER_SHA)
    if dest.exists():
        raise ValueError("Use a fresh managed output directory")
    run = subprocess.run(
        ["dotnet", str(home / "Rce.Managed.dll"), str(dll.resolve()), str(dest.resolve())],
        input=json.dumps(tokens).encode(),
        capture_output=True,
        cwd=ROOT,
        timeout=240,
    )
    if run.returncode:
        raise ValueError("Managed recovery rejected the input: " + run.stderr.decode("utf8", "replace")[:400])
    data = load(dest / "metadata.json")
    save(dest / "semantics.json", summarize_il(data))
    return data


def replay_check(info, dll, replayed):
    original = info["sources"]
    if not replayed:
        return "token_and_signature_only"
    data = {"binary": replayed / "registered.so", "metadata": replayed / "data/Metadata/global-metadata.dat"}
    for name, path in data.items():
        if sha(path) != original[name]["hash"]:
            raise ValueError("Replay does not match original " + name)
    if sha(replayed / "managed" / dll.name) != sha(dll):
        raise ValueError("Different replay DLL")
    return "reproduced_elf_and_metadata"


def main(args):
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    if args.case is None:
        meta = managed_sources(args.managed, output / "managed", [])
        print(meta["assembly"], len(meta["records"]), "IL bodies; no native pairing")
        return 0
    info, methods, targets, scope = prior_snapshot(args.case)
    if not targets:
        raise ValueError("No remaining methods")
    pairing = replay_check(info, args.managed, args.replay)
    data = managed_sources(
        args.managed, output / "managed", [int(m["token"], 0) for m in targets if m["token"]]
    )
    table = {r["token"]: r for r in data["records"]}
    binary = Path(info["sources"]["binary"]["path"]).read_bytes()
    elf = load_segments(binary)
    catalog = metadata_index(info["sources"]["metadata"]["path"])
    names = {}
    for m in methods:
        for pc in m["addresses"]:
            names.setdefault(int(pc, 0), []).append(m["name"])
    boundaries = sorted(names)
    entries = []
    for m in targets:
        entry = dict(
            method=m["id"], name=m["name"], token=m["token"], assembly=m["assembly"], status="unresolved"
        )
        entries.append(entry)
        if not m["token"] or not m["unique"] or m["assembly"] != data["assembly"]:
            continue
        row = table.get(int(m["token"], 0))
        facts = [
            v
            for v in catalog.get(m["name"], [])
            if v["assembly"] == data["assembly"] and v["token"] == m["token"]
        ]
        if (
            not row
            or row["label"] != m["name"]
            or not row["il"]
            or not row["code"].strip()
            or len(facts) != 1
            or facts[0]["arity"] != row["parameters"]
        ):
            continue
        addr = int(m["addresses"][0], 0)
        i = bisect_right(boundaries, addr)
        end = boundaries[i] if i < len(boundaries) else addr + 8192
        cfg = decode(binary, elf, addr, names, min(8192, end - addr))
        entry.update(
            status="il_reconstructed",
            rva=hex(addr),
            offset=hex(rva_to_offset(elf, addr)),
            il_sha256=row["il_sha256"],
            instructions=cfg["instructions"],
            native_issues=cfg["issues"],
            code=row["code"],
            exception_regions=row["exceptions"],
            source="managed_il",
            native_equivalence_proven=False,
        )
        save(output / "methods" / (m["token"] + ".json"), dict(record=entry, native_cfg=cfg, il=row["il"]))
    count = sum(x["status"] == "il_reconstructed" for x in entries)
    result = dict(
        build=info["build"],
        scope=scope,
        pairing=pairing,
        assembly_hash=sha(args.managed),
        mvid=data["mvid"],
        reconstructed=count,
        entries=entries,
        lowered_sha256=sha(output / "managed/lowered.cs"),
        executed=False,
    )
    save(output / "residual.json", result)
    print("Recovered", count, "of", len(targets), "via managed IL.", pairing)
    return 0 if count == len(targets) else 3
