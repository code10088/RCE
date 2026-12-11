"""Rebuild Android Unity projects with a private, short-lived AssetRipper instance."""
import argparse
from collections import Counter, defaultdict
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile

if __package__:
    from . import addressables, editor_check, scene_index, unity_links, unity_report, trusted
    from .collect import digest, discover, safe_extract
else:
    import addressables, editor_check, scene_index, unity_links, unity_report, trusted
    from collect import digest, discover, safe_extract

ROOT = Path(__file__).resolve().parents[1]
VERSION = "2.0.0"
CACHE = ROOT / "tools" / ("AssetRipper-" + VERSION)
DEFAULT = CACHE / "AssetRipper.GUI.Free.exe"
URL = f"https://github.com/AssetRipper/AssetRipper/releases/download/{VERSION}/AssetRipper_win_x64.zip"
SHA256 = "9a7ef0e7c5c3ea5b90b4e6d855e2d98d5f7ec8c3f9e26fccbc194c6a7b01baf7"
GUID = re.compile(rb"\bguid:\s*([0-9a-fA-F]{32})\b")
BUILTINS = {"0" * 32, "0000000000000000e000000000000000", "0000000000000000f000000000000000"}


def check_engine(exe):
    if exe == DEFAULT.resolve():
        trusted.check(exe, "58bb4c6a78507d77ea115db236ae7286b097979fba7f77aa247c16a471499fff")
        trusted.check(exe.parent / "capstone.dll", "f03321188a1615d044314b1183dcd9a7ffda09286c31c369d109165d4892dcbb")


def install():
    if DEFAULT.is_file():
        check_engine(DEFAULT)
        return
    if os.name != "nt" or CACHE.exists():
        raise ValueError("Provide --asset-ripper PATH (automatic installation requires Windows x64 and a fresh cache)")
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE.parent) as tmp:
        archive = Path(tmp) / "download.zip"
        with urllib.request.urlopen(URL, timeout=90) as response, archive.open("xb") as out:
            shutil.copyfileobj(response, out)
        if digest(archive) != SHA256:
            raise ValueError("AssetRipper release checksum mismatch")
        folder = Path(tmp) / "engine"
        safe_extract(archive, folder, archive.name, {}, [])
        if not (folder / DEFAULT.name).is_file():
            raise ValueError("AssetRipper executable missing in download")
        folder.rename(CACHE)


def post(port, endpoint, path, timeout):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        data = urllib.parse.urlencode({"Path": [str(p) for p in path] if isinstance(path, list) else str(path),
                                       "CreateSubfolder": "false"}, doseq=True)
        client.request("POST", endpoint, data, {"Content-Type": "application/x-www-form-urlencoded"})
        response = client.getresponse()
        if response.status not in (200, 302, 303) or response.getheader("Location", "/") != "/":
            raise ValueError(f"AssetRipper {endpoint}: HTTP {response.status}, see engine.log")
    finally:
        client.close()


def export(exe, source, output, timeout):
    # Never point the export endpoint at a caller-supplied nonempty directory.
    target = output / "export"
    if target.exists():
        raise ValueError("Export destination already exists")
    log = output / "engine.log"
    command = [str(exe), "--headless", "--log=false", "--port", "0"]
    with log.open("xb") as stream, log.open("rb") as reader:
        proc = subprocess.Popen(command, cwd=output, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        deadline = time.monotonic() + timeout
        timer = threading.Timer(timeout, proc.kill)
        timer.start()
        try:
            startup = b""
            while proc.poll() is None and time.monotonic() < deadline:
                startup = (startup + reader.read(65536))[-131072:]
                match = re.search(rb"Now listening on: http://127\.0\.0\.1:(\d+)\s", startup)
                if match:
                    port = int(match[1])
                    break
                time.sleep(0.1)
            else:
                raise ValueError("AssetRipper did not start on loopback, see engine.log")
            for route, folder in [("/LoadFolder", source), ("/Export/UnityProject", target)]:
                post(port, route, folder, max(1, deadline - time.monotonic()))
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"AssetRipper timed out after {timeout}s, see engine.log") from exc
            raise
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    return target / "ExportedProject"


def prepare(inputs, temp, report, device_spec=None):
    if len(inputs) == 1 and inputs[0].is_dir():
        if device_spec:
            raise ValueError("Use --device-spec on an AAB or APKS, before extraction")
        folder = inputs[0]
        if (folder / "package-manifest.json").is_file():
            manifest = json.loads((folder / "package-manifest.json").read_text("utf-8-sig"))
            if manifest.get("non_archives"):
                report["warnings"].append("collect omitted raw inputs; review package-manifest.json")
            report["conflicts"] = manifest.get("conflicts", [])
            report["selections"] = manifest.get("selections", [])
            report["collected_inputs"] = manifest.get("inputs", [])
            folder = folder / "extracted"
        if not folder.is_dir() or (folder / "ProjectSettings/ProjectVersion.txt").exists():
            raise ValueError("Expected extracted Android data, not an editor project")
        report["inputs"] = [{"directory": str(folder)}]
        return folder

    output = temp / "payload"
    owners = {}
    report["inputs"] = [{"path": str(p), "sha256": digest(p)} for p in inputs]
    args = argparse.Namespace(input=inputs, package=None, output=temp, device_spec=device_spec)
    expanded = discover(args)
    report["selections"] = args.selections
    if not expanded:
        raise ValueError("No APK or OBB in the supplied container")
    for path in expanded:
        if path.suffix.lower() in (".apk", ".obb", ".zip") and zipfile.is_zipfile(path):
            safe_extract(path, output, path.name, owners, report["conflicts"])
        elif path.suffix.lower() in (".bundle", ".unity3d", ".obb", ".assets", ".ress"):
            raw = output / "extra"
            raw.mkdir(parents=True, exist_ok=True)
            if (raw / path.name).exists():
                raise ValueError("Duplicate loose asset name: " + path.name)
            shutil.copyfile(path, raw / path.name)
        else:
            raise ValueError("Not an Android archive or supported Unity input: " + path.name)
    return output


def inspect_project(project):
    assets = project / "Assets"
    version = project / "ProjectSettings/ProjectVersion.txt"
    if not assets.is_dir() or not version.is_file():
        raise ValueError("Missing Assets or ProjectSettings/ProjectVersion.txt; see engine.log")
    match = re.search(r"^m_EditorVersion:\s*(\S+)", version.read_text("utf-8-sig"), re.M)
    if not match or match[1].startswith("0.0.0"):
        raise ValueError("Missing or unknown Unity editor version")
    counts, guids, references = Counter(), defaultdict(list), defaultdict(set)
    scenes, missing_meta, scripts, missing_scripts = [], [], [], []
    for file in sorted(assets.rglob("*")):
        if not file.is_file():
            continue
        rel = file.relative_to(project).as_posix()
        ext = file.suffix.lower()
        if ext == ".meta":
            with file.open("rb") as f:
                m = GUID.search(f.read(4096))
            if m:
                guids[m[1].decode().lower()].append(rel)
            continue
        counts[ext or "(none)"] += 1
        if not Path(str(file) + ".meta").is_file():
            missing_meta.append(rel)
        if ext == ".unity":
            scenes.append(rel)
        if ext in (".cs", ".dll", ".so", ".aar", ".jar", ".exe"):
            scripts.append(rel)
        if ext in (".unity", ".prefab", ".mat", ".asset", ".controller", ".anim"):
            with file.open("rb") as f:
                if f.read(5) != b"%YAML":
                    continue
                for line in f:
                    if re.search(rb"^\s*m_Script:\s*\{fileID:\s*0\s*\}", line):
                        missing_scripts.append(rel)
                    for value in GUID.findall(line):
                        references[value.decode().lower()].add(rel)
    if not counts:
        raise ValueError("Export contains no asset payload")
    unresolved = {k: sorted(v) for k, v in references.items() if k not in guids and k not in BUILTINS}
    return dict(guid_count=len(guids), reference_count=len(set(references) - BUILTINS),
                unity_version=match[1], files=sum(counts.values()), by_extension=dict(counts),
                scenes=scenes, missing_meta=missing_meta, scripts_and_plugins=scripts,
                missing_scripts=missing_scripts,
                duplicate_guids={k: v for k, v in guids.items() if len(v) > 1},
                unresolved_guids=unresolved)


def rebuild(inputs, output, exe, timeout, *, device_spec=None, caches=(), hotfix=(), scripts=None,
            mapping=None, repair=False, editor=None, method_report=None):
    if not inputs or timeout <= 0:
        raise ValueError("Supply an input and a positive timeout")
    inputs = [p.expanduser().resolve(strict=True) for p in inputs]
    output = output.expanduser().resolve()
    if any(p.is_dir() and output.is_relative_to(p) for p in inputs):
        raise ValueError("Output must be outside input folders")
    output.mkdir(exist_ok=True, parents=True)
    if any(output.iterdir()):
        raise ValueError("Choose a new or empty output directory")
    report = dict(status="failed", warnings=[], conflicts=[], editor_validated=False,
                  scope="Asset export only. IL2CPP method bodies and runtime behavior are not restored.")
    try:
        caches = [p.resolve(strict=True) for p in caches]
        if any(not c.is_dir() or output.is_relative_to(c) for c in caches):
            raise ValueError("--asset-cache must be a separate directory")
        if repair:
            if len(inputs) != 1 or device_spec:
                raise ValueError("--repair requires one existing project")
            if not (inputs[0] / "ProjectSettings/ProjectVersion.txt").is_file():
                raise ValueError("Expected an existing Unity project")
            project = output / "export/ExportedProject"
            for name in ("Assets", "Packages", "ProjectSettings"):
                folder = inputs[0] / name
                if folder.is_dir():
                    shutil.copytree(folder, project / name)
            report["inputs"] = [{"project": str(inputs[0])}]
            catalog = addressables.inventory(inputs[0] / "Assets", caches)
        else:
            exe = exe.expanduser().resolve()
            if not exe.is_file():
                raise ValueError("Run python tool.py unity-project --install or use --asset-ripper PATH")
            check_engine(exe)
            report.update(engine=str(exe), engine_sha256=digest(exe))
            with tempfile.TemporaryDirectory(prefix="rce-unity-") as scratch:
                source = prepare(inputs, Path(scratch), report, device_spec)
                if not any(p.is_file() for p in source.rglob("*")):
                    raise ValueError("No input files")
                catalog = addressables.inventory(source, caches)
                project = export(exe, [source, *caches] if caches else source, output, timeout)
        report["asset_caches"] = [str(p) for p in caches]
        if not (project / "Assets").is_dir() or not (project / "ProjectSettings/ProjectVersion.txt").is_file():
            raise ValueError("Export did not produce a Unity project")
        links = unity_links.reconcile(project, output, hotfix, scripts, mapping)
        info = inspect_project(project)
        report.update(project=str(project), inventory=info)
        report["warnings"].extend(links["issues"] + catalog["issues"])
        if links["unresolved"]:
            report["warnings"].append(f"Unresolved script links: {links['unresolved']}")
        if catalog["unsupported"] or catalog["unresolved"]:
            report["warnings"].append(f"Unresolved bundles: {catalog['unresolved']}, binary catalogs: {len(catalog['unsupported'])}")
        for key in ("missing_meta", "missing_scripts", "unresolved_guids", "duplicate_guids"):
            if info[key]:
                report["warnings"].append(f"{key}: {len(info[key])}")
        if not info["scenes"]:
            report["warnings"].append("No scenes were exported; this may be an asset-only package")
        if any(not item.get("kept_previous") for item in report["conflicts"]):
            report["warnings"].append("Overlapping payloads in split inputs; see conflicts")
        errors = 0
        if not repair:
            with (output / "engine.log").open(encoding="utf8", errors="replace") as f:
                errors = sum(1 for line in f if re.search(r"(?i)(?:\berror\b|\bexception:|failed to (?:read|load|export))", line))
        if errors:
            report["warnings"].append(f"Review {errors} possible error lines in engine.log")
        scene_index.publish(output, scene_index.inspect(project, links, method_report))
        inspection = editor_check.inspect(project, output, info["unity_version"], editor, timeout)
        report["editor_check"] = inspection
        report["editor_validated"] = inspection["status"] == "passed"
        (output / "editor-check.json").write_text(json.dumps(inspection, ensure_ascii=False, indent=2), "utf8")
        if inspection["status"] in ("failed", "unverified"):
            report["warnings"].append("Editor inspection: " + inspection.get("reason", inspection["status"]))
        unity_report.publish(project, output, report, links, catalog)
        print("Integrity:", report["score"]["static_integrity"], "Evaluated weight:", report["score"]["evaluated_weight"])
        report["status"] = "exported_with_warnings" if report["warnings"] else "exported"
        print("Unity project:", project)
        print("Version:", info["unity_version"], "Assets:", info["files"], "Scenes:", len(info["scenes"]))
        for warning in report["warnings"]:
            print("[warning]", warning)
        print("Editor inspection:", inspection["status"])
        return inspection["status"]
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        (output / "rebuild.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), "utf8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device-spec", type=Path, help="bundletool device JSON for AAB or APKS")
    parser.add_argument("--asset-cache", type=Path, action="append", default=[], help="Additional local Addressables data")
    parser.add_argument("--hotfix", type=Path, action="append", default=[], help="Trusted hot-update DLL or folder")
    parser.add_argument("--scripts", type=Path, help="Trusted C# source folder")
    parser.add_argument("--script-map", type=Path, help="JSON object key or old GUID to qualified type name")
    parser.add_argument("--repair", action="store_true", help="Copy and reconcile a Unity project instead of exporting")
    parser.add_argument("--check-editor", nargs="?", const="auto", metavar="UNITY", help="Import a trusted disposable copy in a matching editor")
    parser.add_argument("--method-report", type=Path, help="Same-build reconstruction/report.json for scene events")
    parser.add_argument("--input", type=Path, action="append", default=[],
                        help="AAB, APK, split APK, APKS/XAPK, OBB, bundle, extracted directory or collect result. Repeat for splits.")
    parser.add_argument("--out", type=Path, help="New or empty output directory")
    parser.add_argument("--asset-ripper", type=Path, default=DEFAULT, help="AssetRipper GUI executable (tested 2.0.0)")
    parser.add_argument("--timeout", type=int, default=900, help="Engine timeout in seconds")
    parser.add_argument("--install", action="store_true", help="Cache the verified Windows x64 engine")
    args = parser.parse_args(argv)
    install_only = args.install and not args.input and args.out is None
    if not install_only and (not args.input or args.out is None):
        parser.error("provide --input and --out")
    try:
        if args.install:
            install()
            print("Cached:", DEFAULT)
        if args.input:
            status = rebuild(args.input, args.out, args.asset_ripper, args.timeout, device_spec=args.device_spec,
                    caches=args.asset_cache, hotfix=args.hotfix, scripts=args.scripts, mapping=args.script_map,
                    repair=args.repair, editor=args.check_editor, method_report=args.method_report)
            if status in ("failed", "unverified"):
                return 2
        return 0
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, http.client.HTTPException, subprocess.SubprocessError) as exc:
        print("[error]", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
