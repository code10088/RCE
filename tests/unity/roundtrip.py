"""Optional round trip using only locally generated Android bundles, never third-party code."""
import argparse
import json
import re
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def unity(exe, project, method, log, marker):
    subprocess.run([str(exe), "-batchmode", "-quit", "-nographics", "-projectPath", str(project),
                    "-executeMethod", method, "-logFile", str(log)], check=True, timeout=420,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if marker not in log.read_text(encoding="utf8", errors="replace"):
        raise RuntimeError("Unity did not confirm " + marker + ", see " + str(log))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unity", type=Path, required=True)
    parser.add_argument("--version", help="Exact editor version, e.g. 6000.5.3f1")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    work = args.out.resolve()
    work.mkdir(parents=True, exist_ok=False)
    source = work / "fixture"
    for folder in ("Assets/Editor", "ProjectSettings", "Packages"):
        (source / folder).mkdir(parents=True)
    (source / "Packages/manifest.json").write_text('{"dependencies":{}}', encoding="utf8")
    version = args.version or "2021.3.45f2"
    if not re.fullmatch(r"\d+\.\d+\.\d+[abfp]\d+(?:c\d+)?", version):
        parser.error("invalid editor version")
    matrix = dict(editor=version, platform="Android", fixture="scene-prefab-bundles",
                  build="not_run", export="not_run", editor_readback="not_run")
    def record(stage, status, detail=None):
        matrix[stage] = status
        if detail:
            matrix["detail"] = str(detail)
        (work / "matrix.json").write_text(json.dumps(matrix, indent=2), "utf8")
    (source / "ProjectSettings/ProjectVersion.txt").write_text(f"m_EditorVersion: {version}\n", encoding="utf8")
    shutil.copy(HERE / "RceFixture.cs", source / "Assets/Editor")
    try:
        unity(args.unity, source, "RceFixture.Build", work / "build.log", "RCE_ANDROID_FIXTURE_OK")
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        record("build", "failed", exc)
        raise
    if not (source / "ProjectSettings/ProjectVersion.txt").read_text("utf8").splitlines()[0].endswith(" " + version):
        record("build", "failed", "Wrong editor version")
        raise RuntimeError(matrix["detail"])
    record("build", "passed")
    # The containers exercise split handling. These are not signed, installable applications.
    with ZipFile(work / "sample.apks", "w") as package:
        for name, asset in (("split", "stage"), ("base", "props")):
            apk = work / (name + ".apk")
            with ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", name)
                z.write(source / "Build" / (asset + ".bundle"), "assets/aa/Android/" + asset + ".bundle")
            package.write(apk, apk.name)
    run = work / "result"
    result = subprocess.run([sys.executable, str(ROOT / "tool.py"), "static", "--apk", str(work / "sample.apks"),
                             "--out", str(run), "--unity-project"])
    if result.returncode:
        record("export", "failed", "See result/unity/rebuild.json and engine.log")
        raise RuntimeError(matrix["detail"])
    report = json.loads((run / "unity/rebuild.json").read_text("utf8"))
    if report["status"] != "exported" or report["inventory"]["scripts_and_plugins"]:
        record("export", "failed", "Unexpected export contents")
        raise RuntimeError("Unexpected export, inspect rebuild.json before opening")
    record("export", "passed")
    project = run / "unity/export/ExportedProject"
    (project / "Assets/Editor").mkdir()
    shutil.copy(HERE / "RceVerify.cs", project / "Assets/Editor")
    try:
        unity(args.unity, project, "RceVerify.Run", work / "verify.log", "RCE_VERIFY_OK")
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        record("editor_readback", "failed", exc)
        raise
    record("editor_readback", "passed")
    print("Android scene and prefab round trip verified:", project)


if __name__ == "__main__":
    main()
