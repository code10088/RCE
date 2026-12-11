"""Opt-in import of a trusted export in a disposable editor project."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager


@contextmanager
def inspection_copy():
    temp = tempfile.TemporaryDirectory(prefix="rce-import-")
    try:
        yield temp.name
    finally:
        # On Windows, Unity's compiler and package manager can release handles after the editor exits.
        for attempt in range(16):
            try:
                temp.cleanup()
                break
            except PermissionError:
                if attempt == 15:
                    raise
                time.sleep(0.5)


def inspect(project, output, version, editor, timeout):
    result = dict(status="not_requested", version=version, scenes=[])
    if editor is None:
        return result
    result["status"] = "unverified"
    if str(editor) == "auto":
        base = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
        choices = [base / ("Unity " + version) / "Editor/Unity.exe",
                   base / "Unity/Hub/Editor" / version / "Editor/Unity.exe"]
        editor = next((p for p in choices if p.is_file()), choices[0])
    exe = Path(editor).resolve()
    if not exe.is_file():
        return dict(result, reason="Matching Unity editor unavailable")
    try:
        probe = subprocess.run([str(exe), "-version"], capture_output=True, text=True, timeout=30)
        if probe.returncode or not re.match(re.escape(version) + r"(?:\.git\.|\s|$)", probe.stdout.strip()):
            return dict(result, reason="Editor version does not match " + version)
        log = output / "editor.log"
        result.update(status="failed", log=log.name)
        with inspection_copy() as scratch:
            copy = Path(scratch) / "Project"
            for name in ("Assets", "Packages", "ProjectSettings"):
                if (project / name).is_dir():
                    shutil.copytree(project / name, copy / name)
            folder = Path(tempfile.mkdtemp(prefix="RceInspection", dir=copy / "Assets")) / "Editor"
            folder.mkdir()
            shutil.copy2(Path(__file__).with_name("RceExportInspection.cs"), folder)
            receipt = Path(scratch) / "inspection.json"
            run = subprocess.run([str(exe), "-batchmode", "-quit", "-nographics", "-projectPath", str(copy),
                                  "-executeMethod", "Rce.ProjectInspection.ExportInspection.Inspect", "-logFile", str(log)],
                                 timeout=timeout, env=dict(os.environ, RCE_INSPECTION_RESULT=str(receipt)))
            lines = log.read_text("utf8", errors="replace").splitlines() if log.exists() else []
            error = next((s for s in lines if re.search(r"\berror CS\d+:", s)), None)
            result.update(exit_code=run.returncode, first_compile_error=error)
            if run.returncode or error or not receipt.exists():
                return dict(result, reason=error or "Editor did not complete inspection")
            data = json.loads(receipt.read_text("utf-8-sig"))
            result.update(scenes=data["scenes"], actual_version=data["version"])
            bad = any(not s["opened"] or s.get("error") or s["missingComponents"] for s in data["scenes"])
            if bad or data["version"] != version:
                return dict(result, reason="Scene or version check failed")
            return dict(result, status="passed")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        return dict(result, reason=str(exc))

