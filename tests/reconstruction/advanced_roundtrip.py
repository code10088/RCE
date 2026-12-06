"""Use only the local --advanced fixture. Never import code from another game's directory."""

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--unity", type=Path, required=True)
    args = parser.parse_args()
    d = args.fixture.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)

    def run(*options):
        subprocess.run(
            [sys.executable, str(ROOT / "tool.py"), "reconstruct", *options],
            cwd=ROOT,
            check=True,
            timeout=240,
        )

    run(
        "plan",
        "--case",
        out,
        "--binary",
        d / "registered.so",
        "--symbols",
        d / "recovered/script.json",
        "--metadata",
        d / "data/Metadata/global-metadata.dat",
        "--identity",
        d / "recovered/recovery-status.json",
        "--assembly",
        "GameCode",
        "--limit",
        "100",
    )
    run("advanced", "--case", out, "--suite", HERE / "advanced.json")
    run("report", "--case", out)
    adv = out / "reconstruction/advanced"
    data = json.loads((adv / "transitions.json").read_bytes())
    assert data["compiler"]["ok"] and data["summary"]["native_verified"] == 8
    assert data["summary"]["matched_vectors"] == 72 and data["summary"]["async_candidates"] == 3
    project = out / "editor-check"
    for folder in ("Assets/Editor", "Packages", "ProjectSettings"):
        (project / folder).mkdir(parents=True)
    (project / "Packages/manifest.json").write_text('{"dependencies":{}}', "utf8")
    (project / "ProjectSettings/ProjectVersion.txt").write_text("m_EditorVersion: 2021.3.45f2\n", "utf8")
    shutil.copyfile(HERE / "Advanced.cs", project / "Assets/Advanced.cs")
    shutil.copyfile(adv / "RecoveredTransitions.cs", project / "Assets/RecoveredTransitions.cs")
    shutil.copyfile(HERE / "VerifyAdvanced.cs", project / "Assets/Editor/VerifyAdvanced.cs")
    log = out / "editor.log"
    subprocess.run(
        [
            str(args.unity),
            "-batchmode",
            "-quit",
            "-nographics",
            "-projectPath",
            str(project),
            "-executeMethod",
            "VerifyAdvanced.Run",
            "-logFile",
            str(log),
        ],
        check=True,
        timeout=360,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    rows = log.read_text("utf8", errors="replace").splitlines()
    assert "RCE_ADVANCED_OK 273" in rows
    trace = [r for r in rows if r.startswith("RCE_TRACE ")]
    assert len(trace) == 56
    print("Unity: 273 comparisons passed, including", len(trace), "async outcomes")
    (out / "editor-results.json").write_text(
        json.dumps(
            dict(
                unity="2021.3.45f2",
                comparisons=273,
                async_traces=trace,
                build=data["build"],
                fixture_only=True,
            ),
            indent=2,
        ),
        "utf8",
    )


if __name__ == "__main__":
    main()
