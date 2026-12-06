"""Offline, generated samples only. No managed assembly is loaded into this process."""
import base64
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from static import addressables, android_sets, logic, trusted, unity_links, unity_project, unity_report


def pack(*xs):
    return struct.pack("<" + "i"*len(xs), *xs)


def encoded(data):
    return base64.b64encode(data).decode()


class Extensions(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        self.assets = self.project / "Assets"
        self.assets.mkdir(parents=True)
        self.src = self.root / "source"
        self.src.mkdir()
        self.out = self.root / "out"

    def test_checksum_before_extraction_and_cache_recheck(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("engine.exe", b"example")
        data = b.getvalue()
        sha = sha256(data).hexdigest()
        with patch("urllib.request.urlopen", return_value=io.BytesIO(data)):
            with self.assertRaises(ValueError):
                trusted.install_zip("https://invalid", self.out, "f"*64)
        self.assertFalse(self.out.exists())
        with patch("urllib.request.urlopen", return_value=io.BytesIO(data)):
            trusted.install_zip("https://invalid", self.out, sha)
        (self.out / "engine.exe").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            trusted.install_zip("https://invalid", self.out, sha)

    def test_target_selection_passes_spec(self):
        spec = self.root / "phone.json"
        spec.write_text(json.dumps(dict(supportedAbis=["arm64-v8a"], supportedLocales=["zh"],
                                        screenDensity=480, sdkVersion=34)))
        app = self.root / "input.aab"
        app.write_bytes(b"fixture")
        def fake(command, **kwargs):
            self.assertIn("--device-spec=" + str(spec), command)
            if "extract-apks" in command:
                folder = self.out / "matched"
                folder.mkdir()
                for name in ("base-zh.apk", "base-master.apk"):
                    (folder / name).write_bytes(b"apk")
        with patch.object(android_sets, "download"), patch("subprocess.run", side_effect=fake):
            paths, report = android_sets.targeted(app, self.out, spec)
        self.assertEqual(paths[0].name, "base-master.apk")
        self.assertEqual(report["device_spec"]["screenDensity"], 480)

    def test_compact_catalog_transitive_and_missing(self):
        rows = [pack(i, 0, dep, 0, -1, 0, 0) for i, dep in enumerate([0, 1, 0])]
        doc = dict(m_InternalIdPrefixes=["https://example.invalid/"],
                   m_InternalIds=["Assets/Intro.unity", "0#intro.bundle", "0#shared.bundle"],
                   m_BucketDataString=encoded(pack(2, 0, 1, 1, 0, 1, 2)),
                   m_EntryDataString=encoded(pack(3) + b"".join(rows)))
        (self.assets / "catalog.json").write_text(json.dumps(doc))
        (self.src / "intro.bundle").write_bytes(b"example")
        report = addressables.inventory(self.assets, [self.src])
        self.assertEqual(report["dependent_assets"][0]["bundle_indices"], [0, 1])
        self.assertEqual([b["status"] for b in report["bundles"]], ["matched", "missing"])
        self.assertTrue(report["bundles"][0]["remote"])

    def test_malformed_catalog_is_not_complete(self):
        (self.assets / "catalog.json").write_text('{"m_InternalIds":["a"],"m_EntryDataString":"bad!"}')
        (self.assets / "catalog.bin").touch()
        report = addressables.inventory(self.assets)
        self.assertTrue(report["issues"])
        self.assertTrue(report["unsupported"])

    def broken(self, identity="Demo.Score"):
        path = self.assets / "Test.prefab"
        path.write_bytes(("%YAML 1.1\r\n--- !u!114 &52\r\nMonoBehaviour:\r\n"
                          "  m_Script: {fileID: 0}\r\n  m_EditorClassIdentifier: " + identity +
                          "\r\n  value: 98\r\n").encode())
        return path

    def test_source_repair_keeps_fields_and_backup(self):
        path = self.broken("Assembly-CSharp::Demo.Score")
        before = path.read_bytes()
        (self.src / "Score.cs").write_text("namespace Demo { public class Score : MonoBehaviour {} }")
        result = unity_links.reconcile(self.project, self.out, scripts=self.src)
        self.assertEqual(result["bound"], 1)
        self.assertIn(b"fileID: 11500000", path.read_bytes())
        self.assertIn(b"\r\n  value: 98\r\n", path.read_bytes())
        self.assertEqual((self.out / "binding-backup/Assets/Test.prefab").read_bytes(), before)
        self.assertEqual(unity_links.reconcile(self.project, self.out)["retained"], 1)

    def test_ambiguous_script_and_explicit_map(self):
        path = self.broken()
        before = path.read_bytes()
        for sub in ("One", "Two"):
            d = self.assets / sub
            d.mkdir()
            (d / "Score.cs").write_text("namespace Demo { public class Score : MonoBehaviour {} }")
            (d / "Score.cs.meta").write_text("guid: " + sha256(sub.encode()).hexdigest()[:32])
            (d / "Test.asmdef").write_text(json.dumps(dict(name=sub)))
        result = unity_links.reconcile(self.project, self.out)
        self.assertEqual(result["bindings"][0]["status"], "ambiguous")
        self.assertEqual(path.read_bytes(), before)
        mapping = self.root / "map.json"
        mapping.write_text('{"Assets/Test.prefab#52":"Two::Demo.Score"}')
        result = unity_links.reconcile(self.project, self.out, mapping=mapping)
        self.assertEqual(result["bindings"][0]["target"], "Assets/Two/Score.cs")

    def test_managed_conflicts_not_overwritten(self):
        for k in ("a", "b"):
            (self.src / (k + ".dll")).write_text(k)
        def inspect(path):
            return dict(assembly="HotUpdate", sha256=trusted.digest(path))
        with patch.object(unity_links, "managed", side_effect=inspect):
            report = unity_links.reconcile(self.project, self.out, hotfix=[self.src])
        self.assertTrue(report["issues"])
        self.assertFalse(report["assemblies"])
        self.assertFalse(list(self.assets.rglob("*.dll")))

    def test_partial_score(self):
        info = dict(files=2, missing_meta=["broken"], guid_count=0, duplicate_guids={},
                    reference_count=0, unresolved_guids={})
        score = unity_report.score(info, dict(scanned=0, unresolved=0), dict(bundles=[], unresolved=0))
        self.assertEqual(score["static_integrity"], 50)
        self.assertEqual(score["evaluated_weight"], 20)

    def test_arm64_paths(self):
        try:
            import capstone as cs
        except ImportError:
            self.skipTest("capstone not installed")
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        # cbz w0, +12 / bl +16 / ret / mov w0, #3 / ret
        blob = bytes.fromhex("60000034 04000094 c0035fd6 60008052 c0035fd6")
        rec = logic.method(md, blob, 0x1000, {0x1014: ["Bonus"]}, {})
        self.assertEqual(len(rec["blocks"]), 3)
        self.assertEqual(rec["calls"][0]["methods"], ["Bonus"])
        self.assertIn(0x100c, rec["blocks"][0]["successors"])
        self.assertIn("w0 = #3", rec["blocks"][-1]["instructions"][0]["operation"])

    def test_isolated_repair(self):
        p = self.broken()
        settings = self.project / "ProjectSettings"
        settings.mkdir()
        (settings / "ProjectVersion.txt").write_text("m_EditorVersion: 2021.3.45f2")
        (self.src / "Score.cs").write_text("namespace Demo { public class Score : MonoBehaviour {} }")
        unity_project.rebuild([self.project], self.out, None, 5, scripts=self.src, repair=True)
        self.assertIn("fileID: 0", p.read_text())
        self.assertIn("fileID: 11500000", (self.out / "export/ExportedProject/Assets/Test.prefab").read_text())
        self.assertTrue((self.out / "integrity.html").is_file())
        self.assertIn("Assets/Test.prefab", (self.out / "project.sha256").read_text())
