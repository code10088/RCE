"""Reconstruct Android ARM64 methods as evidence-bound, isolated C# candidates."""

import argparse
import re
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

from . import adapters, pipeline, report, review, validation
from . import advanced as complex_methods
from .store import Case


def run(case, args):
    pipeline.plan(case, args)
    codes = [pipeline.analyze(case, args), validation.generate(case, args)]
    if args.suite:
        codes.append(validation.verify(case, args))
    if args.advanced_suite or args.advanced:
        options = argparse.Namespace(
            dump=args.dump, suite=args.advanced_suite, vtable_offset=args.vtable_offset, resume=args.resume
        )
        codes.append(complex_methods.analyze(case, options))
    report.report(case, args)
    return max(codes)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tool.py reconstruct", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text, fn):
        p = commands.add_parser(name, help=help_text)
        p.set_defaults(handler=fn)
        p.add_argument("--case", type=Path, required=True)
        return p

    batch = command("run", "Plan, analyze, compile, optionally verify and report", run)
    plan = command("plan", "Freeze build, scope, symbol identities and input vectors", pipeline.plan)
    for name in (
        "binary",
        "symbols",
        "metadata",
        "suite",
        "identity",
        "public-key",
        "ghidra",
        "cpp2il",
        "managed",
    ):
        for sub in (plan, batch):
            sub.add_argument("--" + name, type=Path)
    plan.add_argument("--assembly")
    plan.add_argument("--filter", default=".*")
    plan.add_argument("--limit", type=int, default=50)
    analyze = command("analyze", "Recover typed SSA and source evidence", pipeline.analyze)
    analyze.add_argument("--window", type=int, default=16384)
    for sub in (analyze, batch):
        sub.add_argument(
            "--symbolic", action="store_true", help="Use bounded ARM64 bit-vector analysis for integer leaves"
        )
    gen = command("generate", "Compile restricted C# candidates with Roslyn", validation.generate)
    gen.add_argument("--ai", choices=["off", "local"], default="off")
    gen.add_argument("--model")
    gen.add_argument("--ai-limit", type=int, default=5)
    verify = command("verify", "Compare frozen inputs against native code", validation.verify)
    verify.add_argument("--suite", type=Path)
    for p in (analyze, gen, verify):
        p.add_argument("--resume", action="store_true")
    command("report", "Show evidence and independent scope denominators", report.report)
    advanced = command(
        "advanced",
        "Analyze object effects, vtables, generic calls and state machines",
        complex_methods.analyze,
    )
    advanced.add_argument("--suite", type=Path, help="Frozen scenarios; omit for automatic discovery")
    advanced.add_argument(
        "--vtable-offset",
        type=lambda x: int(x, 0),
        help="Measured Il2CppClass vtable offset for auto discovery",
    )
    advanced.add_argument("--dump", type=Path)
    advanced.add_argument("--resume", action="store_true")
    trial = command("integrate", "Preview or create a reviewed trial copy", review.integrate)
    for name in ("project", "mapping", "approval", "out"):
        trial.add_argument("--" + name, type=Path, required=name in ("project", "mapping"))
    trial.add_argument("--dry-run", action="store_true")
    sign = commands.add_parser("sign", help="Sign a reviewed digest with an external Ed25519 private key")
    sign.set_defaults(handler=review.sign)
    for name in ("key", "out", "challenge", "reviewer"):
        sign.add_argument("--" + name, required=True, type=Path if name in ("key", "out") else str)
    undo = commands.add_parser("rollback", help="Restore the baseline to a fresh directory")
    undo.set_defaults(handler=review.rollback)
    undo.add_argument("--trial", type=Path, required=True)
    undo.add_argument("--out", type=Path, required=True)
    cpp = commands.add_parser("cpp2il", help="Probe optional Cpp2IL and collect build-bound ISIL")
    cpp.set_defaults(handler=adapters.cpp2il)
    for opt in ("binary", "metadata", "out"):
        cpp.add_argument("--" + opt, type=Path, required=True)
    cpp.add_argument("--unity-version", required=True)
    cpp.add_argument("--assembly")
    cpp.add_argument("--exe", type=Path, default=adapters.CPP)
    cpp.add_argument("--install", action="store_true")
    cpp.add_argument("--timeout", type=int, default=600)
    batch.add_argument("--advanced", action="store_true")
    batch.add_argument("--advanced-suite", type=Path)
    batch.add_argument("--dump", type=Path)
    batch.add_argument("--vtable-offset", type=lambda x: int(x, 0))
    batch.add_argument("--assembly")
    batch.add_argument("--limit", type=int, default=50)
    batch.add_argument("--filter", default=".*")
    batch.add_argument("--window", type=int, default=16384)
    batch.add_argument("--ai", choices=["off", "local"], default="off")
    batch.add_argument("--model")
    batch.add_argument("--ai-limit", type=int, default=5)
    batch.add_argument("--resume", action="store_true")
    from . import pair, residual

    pair_cmd = commands.add_parser(
        "pair", help="ARM64 helper recovery from just libil2cpp.so and global metadata"
    )
    pair_cmd.set_defaults(handler=pair.main)
    for option in ("binary", "metadata", "out"):
        pair_cmd.add_argument("--" + option, type=Path, required=True)
    pair_cmd.add_argument("--assembly", default="GameCode")
    pair_cmd.add_argument(
        "--emulate", action="store_true", help="Bounded ARM64 observation only, without running generated C#"
    )
    pair_cmd.add_argument(
        "--verify", action="store_true", help="Run the isolated repository self-fixture checks"
    )
    pair_cmd.add_argument(
        "--negative-controls", action="store_true", help="Test a separate incorrect implementation per method"
    )
    pair_cmd.add_argument(
        "--editor-check",
        action="store_true",
        help="Replay the generated source in a temporary editor project",
    )
    pair_cmd.add_argument("--unity", type=Path, help="Trusted Unity editor path for Mono/mcs")

    extra = commands.add_parser(
        "residual", help="Recover historical outstanding methods or inspect a real managed DLL"
    )
    extra.add_argument("--case", type=Path)
    extra.add_argument("--managed", type=Path, required=True)
    extra.add_argument("--replay", type=Path, help="Optional independent IL2CPP rebuild directory")
    extra.add_argument("--out", type=Path, required=True)
    extra.set_defaults(handler=residual.main)
    args = parser.parse_args(argv)
    if args.command == "pair" and (args.negative_controls or args.editor_check) and not args.verify:
        parser.error("Pair replay and negative controls require --verify")
    if args.command == "pair" and args.verify and not args.unity:
        parser.error("--verify requires --unity")
    if getattr(args, "ai", None) == "local" and not args.model:
        parser.error("--ai local requires --model")
    if not 1 <= getattr(args, "limit", 1) <= 5000 or not 0 <= getattr(args, "ai_limit", 0) <= 100:
        parser.error("invalid budget")
    try:
        if args.command == "residual" or not hasattr(args, "case"):
            return args.handler(args)
        case = Case(args.case)
        try:
            return args.handler(case, args)
        finally:
            case.db.close()
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        ImportError,
        struct.error,
        subprocess.SubprocessError,
        sqlite3.Error,
        re.error,
        RuntimeError,
    ) as exc:
        print("[reconstruct]", exc, file=sys.stderr)
        return 2
