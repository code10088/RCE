"""Self-fixture verification only. Never run an external target in this harness."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(*cmd):
    proc = subprocess.run(
        [str(x) for x in cmd],
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=180,
        cwd=ROOT,
    )
    return proc.stdout.decode("utf-8-sig").strip("\ufeff")


def record(lines):
    result = defaultdict(list)
    for line in lines.splitlines():
        if not line:  # legacy Windows CR-CR-LF captures
            continue
        label, value = line.split("\t", 1)
        result[label].append(value)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("unity", "fixture", "stress", "case", "replay", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    mono = args.unity.resolve().parent / "Data/MonoBleedingEdge"
    runtime = mono / "bin/mono.exe"
    mcs = mono / "lib/mono/4.5/mcs.exe"

    def build(target, *inputs):
        execute(
            runtime,
            mcs,
            "-langversion:latest",
            "-target:" + ("library" if target.suffix == ".dll" else "exe"),
            "-out:" + str(target),
            *inputs,
        )

    results = {}
    for group, src, driver in [
        ("residual", args.fixture, "VerifyResidual.cs"),
        ("stress", args.stress, "VerifyStress.cs"),
    ]:
        folder = dest / group
        dll = src.resolve() / "managed/GameCode.dll"
        # Restrict execution to this repository's known fixtures, never an uploaded assembly.
        known = {
            "residual": "e02b2b5739dca39e56db5cef49b1489b75ce4061d22de4b0fd9c8271e6c7b9bf",
            "stress": "eabaa51ad712ba403fd7b63e5deb18ff9bf22c17c00bd58b826b23cc9084f050",
        }
        if digest(dll) != known[group]:
            raise ValueError(
                "Unrecognised fixture. Review its provenance separately before registering a new digest."
            )
        extra = (
            ["--case", args.case.resolve(), "--replay", args.replay.resolve()] if group == "residual" else []
        )
        execute(
            sys.executable,
            ROOT / "tool.py",
            "reconstruct",
            "residual",
            "--managed",
            dll,
            "--out",
            folder,
            *extra,
        )
        runs = []
        for side in ("original", "candidate"):
            run = folder / side
            run.mkdir()
            target = run / "GameCode.dll"
            if side == "original":
                shutil.copyfile(dll, target)
            else:
                build(target, folder / "managed/lowered.cs")
            build(run / "Check.exe", "-r:" + str(target), HERE / driver)
            rows = execute(runtime, run / "Check.exe")
            (run / "observations.tsv").write_bytes(rows.encode("utf8"))
            runs.append(record(rows))
        if digest(folder / "candidate/GameCode.dll") == digest(folder / "original/GameCode.dll"):
            raise ValueError("Control and recompiled assemblies must differ")
        if not runs[0] or runs[0] != runs[1]:
            raise ValueError("Differential mismatch: " + group)
        if group == "residual":
            info = json.loads((folder / "residual.json").read_bytes())
            if len(runs[0]) != 19 or set(runs[0]) != {x["name"] for x in info["entries"]}:
                raise ValueError("Incomplete residual coverage")
        results[group] = dict(
            counts={k: len(v) for k, v in runs[0].items()},
            comparisons=sum(map(len, runs[0].values())),
            original_sha256=digest(folder / "original/GameCode.dll"),
            recompiled_sha256=digest(folder / "candidate/GameCode.dll"),
        )
        print(group, len(runs[0]), "groups", results[group]["comparisons"], "comparisons")
    (dest / "verified.json").write_text(json.dumps(results, indent=2), "utf8")


if __name__ == "__main__":
    main()
