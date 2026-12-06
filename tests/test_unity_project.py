"""Offline tests for split handling, Unity export checks and error paths."""
import argparse
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from static import collect, unity_project as up


def archive(files):
    data = io.BytesIO()
    with ZipFile(data, "w") as z:
        for name, contents in files.items():
            z.writestr(name, contents)
    return data.getvalue()


class RebuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.apk = self.root / "sample.apk"
        self.apk.write_bytes(archive({"assets/props.bundle": "data"}))
        self.out = self.root / "run"

    def fixture(self, path):
        assets = path / "Assets"
        assets.mkdir(parents=True)
        (path / "ProjectSettings").mkdir()
        (path / "ProjectSettings/ProjectVersion.txt").write_text("m_EditorVersion: 2021.3.45f2")
        return assets

    def test_split_priority_and_hash(self):
        apks = self.root / "game.apks"
        apks.write_bytes(archive({
            "a.apk": archive({"AndroidManifest.xml": "split", "assets/a": "new", "META-INF/S.RSA": "other"}),
            "base.apk": archive({"AndroidManifest.xml": "base", "assets/a": "old", "META-INF/S.RSA": "base"})
        }))
        report = dict(conflicts=[])
        src = up.prepare([apks], self.out, report)
        self.assertEqual((src / "AndroidManifest.xml").read_text(), "base")
        self.assertEqual((src / "META-INF/S.RSA").read_text(), "base")
        self.assertEqual((src / "assets/a").read_text(), "new")
        self.assertEqual(report["inputs"][0]["sha256"], collect.digest(apks))
        self.assertEqual(len(report["conflicts"]), 3)

    def test_reject_paths_before_writing(self):
        for path in ("../outside.txt", "C:/evil", "a/../etc", "NUL.dat", "x:ads", "/root",
                     "assets/..\\outside", "foo./asset"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                collect.safe_extract(io.BytesIO(archive({"ok": "x", path: "y"})), self.out, "a", {}, [])
            self.assertFalse((self.out / "ok").exists())

    def test_no_device_package_is_failure(self):
        args = argparse.Namespace(input=[], output=self.out, package="com.example.game", device="test")
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "Error: package absent")):
            with self.assertRaisesRegex(ValueError, "No installed APK"):
                collect.discover(args)

    def test_reference_audit(self):
        assets = self.fixture(self.out)
        g = "a" * 32
        missing = "b" * 32
        for name in ("one", "two"):
            (assets / (name + ".meta")).write_text("guid: " + g)
        scene = assets / "Level.unity"
        scene.write_text("%YAML 1.1\nm_Script: {fileID: 0}\n" + "\n".join(
            "mat: {guid: " + uid + "}" for uid in [g, missing, *up.BUILTINS]))
        report = up.inspect_project(self.out)
        self.assertEqual(list(report["unresolved_guids"]), [missing])
        self.assertEqual(len(report["duplicate_guids"][g]), 2)
        for key in ("missing_meta", "scenes", "missing_scripts"):
            self.assertEqual(report[key], ["Assets/Level.unity"])

    def test_reject_empty_export(self):
        self.fixture(self.out)
        with self.assertRaisesRegex(ValueError, "no asset"):
            up.inspect_project(self.out)

    def test_failure_keeps_status(self):
        with patch.object(up, "export", side_effect=TimeoutError("timeout")):
            with self.assertRaises(TimeoutError):
                up.rebuild([self.apk], self.out, Path(sys.executable), 3)
        self.assertEqual(json.loads((self.out / "rebuild.json").read_text())["status"], "failed")

    def test_asset_only_export_warns(self):
        assets = self.fixture(self.root / "result")
        (assets / "item.txt").write_text("asset")
        def fake_export(exe, source, output, timeout):
            (output / "engine.log").write_text("Finished exporting assets")
            return assets.parent

        with patch.object(up, "export", side_effect=fake_export):
            up.rebuild([self.apk], self.out, Path(sys.executable), 3)
        info = json.loads((self.out / "rebuild.json").read_text())
        self.assertEqual(info["status"], "exported_with_warnings")
        self.assertFalse(info["editor_validated"])

    def test_nested_output_and_existing_directory(self):
        with self.assertRaises(ValueError):
            up.rebuild([self.root], self.out, Path(sys.executable), 1)
        self.assertFalse(self.out.exists())
        with self.assertRaises(ValueError):
            up.rebuild([self.apk], self.root, Path(sys.executable), 1)
        self.assertTrue(self.apk.is_file())

    def test_directory_collect_result(self):
        package = self.root / "collect"
        (package / "extracted").mkdir(parents=True)
        (package / "package-manifest.json").write_text('{"extracted":"untrusted","non_archives":["main.obb"]}')
        report = dict(warnings=[])
        self.assertEqual(up.prepare([package], self.out, report), package / "extracted")
        self.assertTrue(report["warnings"])

    @unittest.skipUnless(shutil.which("powershell"), "Windows PowerShell required")
    def test_static_audit_rejects_traversal(self):
        self.apk.write_bytes(archive({"../escape.json": "{}"}))
        run = subprocess.run([sys.executable, str(ROOT / "tool.py"), "static", "--apk", str(self.apk),
                              "--out", str(self.out)], capture_output=True, timeout=30)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(b"Unsafe archive path", run.stdout + run.stderr)
        self.assertFalse((self.out / "escape.json").exists())
