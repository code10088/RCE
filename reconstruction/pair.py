"""Rebuild supported IL2CPP helper families using exclusively an ELF and global metadata."""

import os
import subprocess
import tempfile
import time
from pathlib import Path

from .pair_codegen import Family
from .pair_driver import driver
from .pair_image import Image, extract
from .store import save, sha, write


def vectors(entries):
    return "".join(
        t["id"] + " " + str(i) + " " + " ".join(map(str, t["args"])) + "\n"
        for i, m in enumerate(entries)
        for t in m["cases"]
    )


def compiled(source, harness, requests, unity, folder):
    mono = unity.resolve(strict=True).parent / "Data/MonoBleedingEdge"
    exe = mono / "bin/mono.exe"
    mcs = mono / "lib/mono/4.5/mcs.exe"
    # No references to sample assemblies, no build files, no access to the expected results via stdin.
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        write(base / "Recovered.cs", source)
        write(base / "Probe.cs", harness)
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in {"MONO_PATH", "MONO_ENV_OPTIONS", "MONO_GAC_PREFIX", "MONO_CFG_DIR", "MONO_CONFIG"}
        }
        result = subprocess.run(
            [
                str(exe),
                str(mcs),
                "-langversion:latest",
                "-optimize+",
                "-out:Probe.exe",
                "Recovered.cs",
                "Probe.cs",
            ],
            cwd=base,
            env=env,
            capture_output=True,
            timeout=90,
        )
        write(folder / "compile.log", result.stdout + result.stderr)
        if result.returncode:
            raise ValueError("C# compilation failed; inspect compile.log")
        proc = subprocess.run(
            [str(exe), "Probe.exe"],
            cwd=base,
            env=env,
            input=requests.encode(),
            timeout=60,
            capture_output=True,
        )
        if proc.returncode:
            write(folder / "probe-error.log", proc.stderr)
            raise ValueError("C# comparison process failed")
    rows = {}
    for line in proc.stdout.decode("utf-8-sig").lstrip("\ufeff").splitlines():
        token, value = line.split("\t", 1)
        if token in rows:
            raise ValueError("Duplicate comparison ID")
        rows[token] = value
    return rows


def main(args):
    start = time.monotonic()
    binary, metadata = args.binary.resolve(strict=True), args.metadata.resolve(strict=True)
    out = args.out.resolve()
    if out.exists():
        raise ValueError("Use a fresh output directory")
    inputs = dict(binary=sha(binary), metadata=sha(metadata))
    out.mkdir(parents=True)
    status = dict(
        inputs=inputs,
        assembly=args.assembly,
        game_inputs=2,
        managed_game_assembly=False,
        old_case=False,
        parser="Il2CppDumper 6.7.46",
        generated_dummy_dll=False,
        status="failed",
        limit="ARM64 execution with explicit runtime contracts, not a complete Android Player.",
    )
    try:
        extract(binary, metadata, out / "symbols")
        image = Image(binary, metadata, out / "symbols", args.assembly)
        save(
            out / "identity.json",
            dict(
                binary=inputs["binary"],
                metadata=inputs["metadata"],
                symbols=sha(out / "symbols/script.json"),
                dump_sha256=sha(out / "symbols/dump.cs"),
            ),
        )
        family = Family(image)
        if not family.roles:
            raise ValueError("No supported helper families")
        source = family.source()
        write(out / "Recovered.cs", source)
        save(out / "roles.json", dict(methods=family.roles, failures=family.failures))
        status.update(
            source_sha256=sha(out / "Recovered.cs"),
            discovered=len(family.roles),
            failures=family.failures,
            symbols_sha256=sha(out / "symbols/script.json"),
        )
        if args.verify or args.emulate:
            from .pair_verify import compare, observe

            entries = observe(family)
            save(out / "native.json", entries)
            save(out / "native-map.json", image.mapping())
            status["runtime"] = dict(
                cases=sum(len(e["cases"]) for e in entries),
                incomparable=sum("incomparable" in c for e in entries for c in e["cases"]),
                simulated_boundaries=sorted({k for e in entries for k in e["models"]}),
            )
        if args.verify:
            # Limit execution to the local self-fixture CLI. Other inputs support static export only.
            if not fixture(inputs):
                raise ValueError("Only the registered two-file self-fixture may be executed by this verifier")
            harness = driver(family)
            write(out / "Probe.cs", harness)
            requests = vectors(entries)
            write(out / "vectors.txt", requests)
            status.update(vectors_sha256=sha(out / "vectors.txt"), oracle_sha256=sha(out / "native.json"))
            actual = compiled(source, harness, requests, args.unity, out)
            summary = compare(entries, actual)
            status.update(summary=summary, verified=True)
            save(out / "comparisons.json", entries)
            status["status"] = (
                "sample_match"
                if summary["passed"] == summary["methods"] and not family.failures
                else "partial"
            )
            from .pair_controls import editor, negatives

            if args.negative_controls:
                summary["detected_mutants"] = negatives(family, entries, source, harness, args.unity, out)
                if summary["detected_mutants"] != len(entries):
                    status["status"] = "partial"
            if args.editor_check:
                summary["editor_matched"] = editor(args.unity, source, harness, requests, entries, out)
                if summary["editor_matched"] != summary["comparisons"]:
                    status["status"] = "partial"
        else:
            status["status"] = "emulated" if args.emulate else "static_only"
            if family.failures or status.get("runtime", {}).get("incomparable"):
                status["status"] = "partial"
        if inputs != {"binary": sha(binary), "metadata": sha(metadata)}:
            raise ValueError("The input files changed")
        print(status.get("summary", status["status"]))
        return 3 if status["status"] == "partial" else 0
    except Exception as exc:
        status.update(status="failed", verified=False, error=str(exc))
        raise
    finally:
        status["elapsed_seconds"] = round(time.monotonic() - start, 2)
        save(out / "pair.json", status)


# Exact hashes authorize the built-in local fixture test only. They never select source, logic or expected values.
SELF_FIXTURE = {
    "binary": "5b3713492317ff9bdb58a049b63fd29ef3ff33c8fe150b4c8c77504a6a2e676e",
    "metadata": "66d727b7be354e7808ec13c598a7673e8b9047aaa1696ef99172019861c8e3ce",
}


# Only selects whether host-side self-tests may execute. Not consulted by the loader or recognizer.
FIXTURE_VARIANTS = {
    "combined.so": "76a9a0c5ae699dd1f7d8a98302fd782bb12c3d374bfdfb999f5331830f68e038",
    "global-metadata.dat": "66d727b7be354e7808ec13c598a7673e8b9047aaa1696ef99172019861c8e3ce",
    "hidden.so": "7f37c1b3848da35f26951591cd88bdcb7075068a4cda2e2fcc88f144a88d97d3",
    "masked.dat": "114e622b0f9467930d279e5e8e432656d6f33de42c10e187126a83d4dea7b27d",
    "no-frames.so": "1d1f66a58c96196308c6d5ba767f28cbbcd6556c0b8ca39b891cd293e73a8e8c",
    "no-index.so": "fd9632223ff06c52383a23f8980d2e6e2babc164405bbb3e3769c5275a76c93d",
    "sectionless.so": "ec69688384632f713f6b0540be04a39e2ad83d56cea50625cab47b0faaa41c04",
    "stripped.so": "a988e819c17f6db4ce0a37a406afc6a7d03b45ba65caed8d37fb4e6f475ec1e5",
}


def fixture(inputs):
    return inputs == SELF_FIXTURE or (
        inputs["binary"] in {sha for name, sha in FIXTURE_VARIANTS.items() if name.endswith(".so")}
        and inputs["metadata"] in {sha for name, sha in FIXTURE_VARIANTS.items() if name.endswith(".dat")}
    )
