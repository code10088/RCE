"""Recompute review records from sealed stages; never consume caller-supplied check flags."""

import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .pipeline import methods
from .store import ROOT, encode, key, load, save, sha, tree, write
from .validation import DLL, build_worker, vectors

SCHEMA = ROOT / "docs/reconstruction/review.schema.json"


def reasons(r):
    spec = load(SCHEMA)
    fields = set(spec["required"])
    check_fields = set(spec["properties"]["checks"]["required"])
    if (
        not isinstance(r, dict)
        or set(r) != fields
        or r["version"] != "1.0"
        or not isinstance(r["checks"], dict)
        or set(r["checks"]) != check_fields
        or any(type(v) is not bool for v in r["checks"].values())
        or any(
            type(r[k]) is not int or r[k] < int(k == "required_cases")
            for k in ("required_cases", "passed_cases")
        )
        or any(
            not isinstance(r[k], str) or not re.fullmatch("[0-9a-f]{64}", r[k])
            for k in fields - {"version", "checks", "required_cases", "passed_cases"}
        )
    ):
        return ["invalid_record"]
    blocked = [k for k, v in r["checks"].items() if not v]
    if r["passed_cases"] != r["required_cases"]:
        blocked.append("count_mismatch")
    if r["tested_candidate"] != r["candidate"]:
        blocked.append("stale_test")
    if r["reviewed_project"] != r["project"] or r["reviewed_candidate"] != r["candidate"]:
        blocked.append("stale_review")
    return blocked


def public_key(path):
    from Crypto.PublicKey import ECC

    k = ECC.import_key(path.read_bytes())
    if k.curve != "Ed25519" or k.has_private():
        raise ValueError("Supply an Ed25519 public key only")
    return k


def signature_valid(doc, approval, challenge):
    from Crypto.Signature import eddsa

    if not approval or "public_key" not in doc["sources"]:
        return False
    a = load(approval)
    signed = a["payload"]
    if (
        signed["challenge"] != challenge
        or not signed["reviewer"].strip()
        or not time.time() < signed["expires"] <= time.time() + 86400
    ):
        return False
    pub = public_key(Path(doc["sources"]["public_key"]["path"]))
    eddsa.new(pub, "rfc8032").verify(encode(signed), bytes.fromhex(a["signature"]))
    return True


def sign(args):
    """An explicit local reviewer action, never called by analyze/generate/verify."""
    from Crypto.PublicKey import ECC
    from Crypto.Signature import eddsa

    if not args.reviewer.strip() or args.out.exists():
        raise ValueError("Reviewer and new output path required")
    k = ECC.import_key(args.key.read_bytes())
    if not k.has_private() or k.curve != "Ed25519":
        raise ValueError("Expected a private Ed25519 signing key")
    if not re.fullmatch("[0-9a-f]{64}", args.challenge):
        raise ValueError("Invalid review digest")
    payload = dict(challenge=args.challenge, reviewer=args.reviewer, expires=int(time.time()) + 3600)
    save(args.out, dict(payload=payload, signature=eddsa.new(k, "rfc8032").sign(encode(payload)).hex()))
    return 0


def bind(text, edits):
    r = subprocess.run(
        ["dotnet", str(DLL), "--bind"],
        input=encode(dict(text=text, edits=edits)),
        capture_output=True,
        timeout=30,
        cwd=ROOT,
    )
    if r.returncode:
        raise ValueError("Roslyn binding refused: " + r.stderr.decode("utf8", "replace")[:300])
    return json.loads(r.stdout)["text"]


def target_assembly(project, rel):
    path = Path(rel)
    if "Editor" in path.parts:
        return None
    for folder in path.parents:
        if folder == Path("."):
            break
        files = list((project / folder).glob("*.asmdef"))
        if len(files) > 1 or any((project / folder).glob("*.asmref")):
            return None
        if files:
            return load(files[0]).get("name")
    return "Assembly-CSharp"


def integrate(case, args):
    import capstone
    import unicorn

    stamp, doc, stages = case.chain("verify")
    env = stages["verify"]["inputs"]
    if (
        build_worker() != env["compiler"]
        or env["unicorn"] != unicorn.__version__
        or stages["analyze"]["inputs"]["capstone"] != capstone.__version__
    ):
        raise ValueError("Toolchain changed; repeat analysis and verification")
    project = args.project.resolve(strict=True)
    if case.root.is_relative_to(project) or project.is_relative_to(case.root):
        raise ValueError("Use a separate baseline directory")
    before = tree(project)
    project_hash = key(before)
    targets = load(args.mapping)
    if not isinstance(targets, dict) or not targets:
        raise ValueError("Need a method ID to relative C# path map")
    selected = {m["id"]: m for m in methods(case) if m["selected"]}
    tests = {r["method"]: r for r in load(case.root / "verification.json")}
    suite = load(doc["sources"]["suite"]["path"])
    edits, records, blocked = {}, [], {}
    for mid, rel in sorted(targets.items()):
        if (
            mid not in selected
            or rel not in before
            or not rel.startswith("Assets/")
            or not rel.endswith(".cs")
        ):
            raise ValueError("Target must identify a selected method and an existing Assets/*.cs file")
        m = selected[mid]
        if target_assembly(project, rel) != m["assembly"]:
            blocked[mid] = ["assembly_mismatch"]
            continue
        status = tests[mid]
        if not status.get("cases"):
            blocked[mid] = [status.get("reason", "unverified")]
            continue
        path = case.root / "candidates" / mid
        c = load(path / "compile.json")
        ev = load(case.root / "evidence" / (mid + ".json"))
        cases = status["cases"]
        expected = vectors(suite, m)
        matched = sum(x["actual"] == x["expected"] for x in cases)
        checks = dict(status["checks"])
        checks.update(
            build_match=bool(doc["build_match"]),
            method_unique=bool(
                m["unique"] and m["token"] and m["static"] is True and m["assembly"] != "unknown"
            ),
            semantic_closure=bool(
                not ev["issues"]
                and ev["ir"]["expr"] == c["expr"]
                and key(ev["ir"]) == c["ir"]
                and not ev["ir"]["effects"]
            ),
            compiles=bool(c["compiled"]),
            mutant_rejected=any(x.get("mutant") != x["expected"] for x in cases if "mutant" in x),
            holdout_frozen={x["split"] for x in expected} == {"train", "holdout"},
            effects_compared=not ev["ir"]["effects"],
            review_bound=False,
            rollback_ready=True,
            all_required_pass=bool(
                status["passed"]
                and matched == len(expected)
                and [{k: x[k] for k in ("id", "split", "args")} for x in cases] == expected
            ),
        )
        owner, sep, name = m["name"].partition("$$")
        if not sep or not re.fullmatch(r"[\w.]+", owner) or not re.fullmatch(r"\w+", name):
            blocked[mid] = ["ambiguous_target_name"]
            continue
        edits.setdefault(rel, []).append(dict(owner=owner, name=name, arity=c["arity"], expr=c["expr"]))
        candidate = sha(path / "candidate.cs")
        records.append(
            dict(
                version="1.0",
                build=doc["build"],
                method=mid,
                candidate=candidate,
                tested_candidate=status["candidate"],
                suite=env["suite"],
                oracle=status["oracle"],
                environment=key(env),
                project=project_hash,
                reviewed_project=project_hash,
                reviewed_candidate=candidate,
                rollback=key(before),
                required_cases=len(expected),
                passed_cases=matched,
                checks=checks,
            )
        )
    changed = {p: bind((project / p).read_bytes().decode("utf8"), tasks) for p, tasks in edits.items()}
    challenge = key(
        dict(
            pipeline=stamp,
            plan=case.require("plan")[0],
            targets=targets,
            project=project_hash,
            patches=changed,
            records=records,
            blocked=blocked,
            policy=sha(SCHEMA),
        )
    )
    approved = signature_valid(doc, args.approval, challenge)
    for r in records:
        r["checks"]["review_bound"] = approved
        errors = reasons(r)
        if errors:
            blocked[r["method"]] = errors
    plan = dict(
        challenge=challenge,
        status="blocked" if blocked else "eligible_for_trial_copy",
        project=project_hash,
        records=records,
        blocked=blocked,
        targets=targets,
        proposed_changes=changed,
        verification=stamp,
        editor_validated=False,
    )
    save(case.root / "integration-plan.json", plan)
    print("Review challenge:", challenge)
    print("Blocked:", len(blocked), "/", len(targets))
    if args.dry_run:
        return 0 if all(reasons_ == ["review_bound"] for reasons_ in blocked.values()) else 3
    if blocked or not approved:
        return 3
    if not args.out:
        raise ValueError("Trial requires --out NEW_DIRECTORY")
    output = args.out.resolve()
    if output.exists() or output.is_relative_to(project) or output.is_relative_to(case.root):
        raise ValueError("Trial requires a new directory outside baseline and case store")
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        stage = Path(scratch) / "trial"
        copy = stage / "Project"
        for name in ("Assets", "ProjectSettings", "Packages"):
            if (project / name).is_dir():
                shutil.copytree(project / name, copy / name)
        if tree(copy) != before:
            raise ValueError("Baseline changed while staging")
        for rel, content in changed.items():
            write(stage / "originals" / rel, (copy / rel).read_bytes())
            write(copy / rel, content)
        after = tree(copy)
        save(
            stage / "rollback.json",
            dict(before=before, after=after, changes=sorted(changed), challenge=challenge),
        )
        save(stage / "trial.json", plan)
        if (
            tree(project) != before
            or case.chain("verify")[0] != stamp
            or not signature_valid(doc, args.approval, challenge)
        ):
            raise ValueError("Approval or input changed")
        stage.rename(output)
    print("Created trial copy only:", output / "Project")
    return 0


def rollback(args):
    trial = args.trial.resolve(strict=True)
    record = load(trial / "rollback.json")
    if tree(trial / "Project") != record["after"]:
        raise ValueError("Trial was edited; preserve it and restore from the original baseline")
    output = args.out.resolve()
    if output.exists() or output.is_relative_to(trial):
        raise ValueError("Restore into a fresh directory outside trial")
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        work = Path(scratch) / "restored"
        for rel, expected in record["before"].items():
            source = trial / ("originals" if rel in record["changes"] else "Project") / rel
            if (
                not (work / rel).resolve().is_relative_to(work)
                or not source.resolve().is_relative_to(trial)
                or sha(source) != expected
            ):
                raise ValueError("Invalid rollback artifact")
            write(work / rel, source.read_bytes())
        if tree(work) != record["before"]:
            raise ValueError("Rollback validation failed")
        work.rename(output)
    print("Restored a verified baseline copy:", output)
    return 0
