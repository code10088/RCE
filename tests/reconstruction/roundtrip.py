"""Synthetic fixture only: test key, native reference, isolated trial, rollback and optional Unity smoke."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from reconstruction.store import load, save, tree, write


def run(fixture, out, unity=None, registered=False):
    from Crypto.PublicKey import ECC

    out.mkdir(parents=True, exist_ok=False)
    fixture = fixture.resolve()
    root = out / "reconstruction"

    def cli(action, *args, code=0):
        case = [] if action in ("sign", "rollback") else ["--case", str(out)]
        status = subprocess.run(
            [sys.executable, str(ROOT / "tool.py"), "reconstruct", action, *case, *map(str, args)],
            cwd=ROOT,
            timeout=300,
        ).returncode
        if code != status:
            raise RuntimeError(f"{action}: expected {code}, got {status}")

    # The test reviewer key exists only for the generated throwaway project.
    with tempfile.TemporaryDirectory() as tmp:
        key = ECC.generate(curve="Ed25519")
        private = Path(tmp) / "fixture-key.pem"
        write(private, key.export_key(format="PEM"))
        write(out / "reviewer.pem", key.public_key().export_key(format="PEM"))
        binary = fixture / ("registered.so" if registered else "libil2cpp.so")
        symbols = fixture / ("recovered/script.json" if registered else "script.json")
        identity = fixture / ("recovered/recovery-status.json" if registered else "identity.json")
        cli(
            "plan",
            "--binary",
            binary,
            "--metadata",
            fixture / "data/Metadata/global-metadata.dat",
            "--symbols",
            symbols,
            "--identity",
            identity,
            "--assembly",
            "GameCode",
            "--suite",
            Path(__file__).with_name("vectors.json").resolve(),
            "--public-key",
            out / "reviewer.pem",
        )
        for action in ("analyze", "generate", "verify", "report"):
            cli(action)
        rows = [json.loads(x) for x in (root / "methods.jsonl").read_text("utf8").splitlines()]
        rows = [r for r in rows if r["selected"]]
        assert len(rows) == 20 and all(x["passed"] for x in load(root / "verification.json"))
        cli("analyze", "--resume")
        project = out / "baseline"
        filename = "Assets/Game/Rewards.cs"
        save(project / "Assets/Game/GameCode.asmdef", dict(name="GameCode"))
        stubs = []
        for row in rows:
            name = row["name"].split("$$")[1]
            params = ", ".join("int arg" + str(i) for i in range(row["arity"]))
            stubs.append(
                f"public static int {name}({params}) {{ throw new System.NotImplementedException(); }}"
            )
        write(
            project / filename,
            "namespace Fixture { public static class Rewards {\n" + "\n".join(stubs) + "\n}}\n",
        )
        write(project / "ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 2021.3.45f2\n")
        save(project / "Packages/manifest.json", dict(dependencies={}))
        save(out / "map.json", {r["id"]: filename for r in rows})
        args = ["--project", project, "--mapping", out / "map.json"]
        cli("integrate", *args, "--dry-run")
        digest = load(root / "integration-plan.json")["challenge"]
        approval = out / "fixture-approval.json"
        cli(
            "sign",
            "--key",
            private,
            "--out",
            approval,
            "--reviewer",
            "GENERATED TEST BASELINE ONLY",
            "--challenge",
            digest,
        )
        cli("integrate", *args, "--out", out / "unsigned", code=3)
        assert not (out / "unsigned").exists()
        base = (project / filename).read_bytes()
        write(project / filename, base + b"\n")
        cli("integrate", *args, "--out", out / "stale", "--approval", approval, code=3)
        assert not (out / "stale").exists()
        write(project / filename, base)
        cli("integrate", *args, "--out", out / "trial", "--approval", approval)
        cli("rollback", "--trial", out / "trial", "--out", out / "restored")
        assert tree(project) == tree(out / "restored")
        assert "NotImplementedException" not in (out / "trial/Project" / filename).read_text()
        if unity:
            # Compile the original source only in the independent reference namespace.
            check = out / "editor-verification"
            shutil.copytree(out / "trial/Project", check)
            source = Path(__file__).with_name("Rewards.cs").read_text("utf8")
            write(check / "Assets/Original.cs", source.replace("namespace Fixture", "namespace Reference"))
            vectors = load(Path(__file__).with_name("vectors.json"))["by_arity"]
            tests = []
            for r in rows:
                name = r["name"].split("$$")[1]
                if not name.isidentifier():
                    raise ValueError("Invalid fixture name")
                for xs in vectors[str(r["arity"])].values():
                    for x in xs:
                        call = "Rewards." + name + "(" + ",".join(map(str, x)) + ")"
                        tests.append(
                            "if(Fixture."
                            + call
                            + "!=Reference."
                            + call
                            + ') throw new System.Exception("'
                            + name
                            + '");'
                        )
            write(
                check / "Assets/Editor/ValidateFixture.cs",
                "public static class ValidateFixture { public static void Run(){\n"
                + "\n".join(tests)
                + '\nUnityEngine.Debug.Log("RCE_METHODS_OK '
                + str(len(tests))
                + '"); }}',
            )
            log = out / "editor.log"
            subprocess.run(
                [
                    str(unity),
                    "-batchmode",
                    "-quit",
                    "-nographics",
                    "-projectPath",
                    str(check),
                    "-executeMethod",
                    "ValidateFixture.Run",
                    "-logFile",
                    str(log),
                ],
                timeout=360,
                check=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            assert "RCE_METHODS_OK " + str(len(tests)) in log.read_text("utf8", errors="replace")
            print("Unity original vs trial matched", len(tests), "cases")
        print("Review, stale-input rejection and rollback verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--unity", type=Path)
    parser.add_argument("--registered", action="store_true")
    a = parser.parse_args()
    run(a.fixture, a.out.resolve(), a.unity, a.registered)
