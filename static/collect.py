"""Collect base/split APK, APKS/XAPK, and OBB inputs into one evidence set."""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path
import subprocess
import zipfile


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_extract(archive, destination, source_name, owners, conflicts):
    """Validate paths before writing and apply split precedence to actual extraction."""
    root = destination.resolve()
    with zipfile.ZipFile(archive) as zf:
        planned = []
        seen = set()
        for item in zf.infolist():
            key = item.filename.replace("\\", "/").removesuffix("/")
            parts = key.split("/")
            if any(not part or part in (".", "..") or part.endswith((".", " "))
                   or ":" in part or re.fullmatch(r"(?i)(con|aux|prn|nul|com[0-9]|lpt[0-9])(\..*)?", part)
                   for part in parts):
                raise ValueError("unsafe archive member: " + item.filename)
            target = (root / key).resolve()
            if not target.is_relative_to(root) or target == root:
                raise ValueError("unsafe archive member: " + item.filename)
            if item.is_dir():
                continue
            canonical = key.casefold()
            if canonical in seen:
                raise ValueError("duplicate archive member: " + key)
            seen.add(canonical)
            planned.append((item, target, key, canonical))

        destination.mkdir(parents=True, exist_ok=True)
        if sum(entry.file_size for entry, *_ in planned) > shutil.disk_usage(destination).free:
            raise ValueError("Insufficient free space for archive: " + source_name)
        for item, target, key, canonical in planned:
            if canonical in owners:
                keep = canonical in ("androidmanifest.xml", "resources.arsc") or canonical.startswith("meta-inf/")
                conflicts.append({"path": key, "previous": owners[canonical],
                                  "replacement": source_name, "kept_previous": keep})
                if keep:
                    continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(item) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            owners[canonical] = source_name


def discover(args):
    paths = list(args.input)
    if args.package:
        if not args.device:
            raise ValueError("--package requires --device")
        if not re.fullmatch(r"[A-Za-z0-9_]+(?:[.][A-Za-z0-9_]+)*", args.package):
            raise ValueError("Invalid Android package name")
        result = subprocess.run(["adb", "-s", args.device, "shell", "pm", "path", args.package],
                                capture_output=True, text=True, check=True)
        remotes = [line.strip()[8:] for line in result.stdout.splitlines()
                   if line.strip().startswith("package:/") and line.strip().endswith(".apk")]
        if not remotes:
            raise ValueError("No installed APK paths returned by pm path")
        for remote in sorted(remotes, key=lambda r: Path(r).name != "base.apk"):
            local = Path(args.output) / "pulled" / Path(remote).name
            local.parent.mkdir(parents=True, exist_ok=True)
            if local.exists():
                raise ValueError("Conflicting device APK name: " + local.name)
            subprocess.run(["adb", "-s", args.device, "pull", remote, str(local)], check=True)
            paths.append(local)
    expanded = []
    spec = getattr(args, "device_spec", None)
    if spec and not any(Path(x).suffix.lower() in (".aab", ".apks") for x in paths):
        raise ValueError("--device-spec needs an AAB or bundletool APKS with toc.pb")
    args.selections = []
    for index, raw in enumerate(paths):
        path = Path(raw).expanduser().resolve()
        if path.suffix.lower() == ".aab" or (spec and path.suffix.lower() == ".apks"):
            if __package__:
                from .android_sets import targeted
            else:
                from android_sets import targeted
            chosen, details = targeted(path, Path(args.output) / "targeted" / str(index), spec)
            args.selections.append(details)
            expanded.extend(chosen)
        elif path.suffix.lower() in (".apks", ".xapk"):
            unpack = Path(args.output) / "containers" / (str(index) + "-" + path.stem)
            unpack.mkdir(parents=True, exist_ok=True)
            safe_extract(path, unpack, path.name, {}, [])
            expanded.extend(sorted(unpack.rglob("*.apk"), key=lambda p: (p.name.lower() != "base.apk", str(p))))
            expanded.extend(sorted(unpack.rglob("*.obb")))
        else:
            expanded.append(path)
    return expanded


def collect(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", action="append", type=Path, default=[],
                        help="AAB, APK, split APK, APKS, XAPK, or OBB; repeatable")
    parser.add_argument("--device-spec", type=Path, help="bundletool device-spec JSON for AAB/APKS")
    parser.add_argument("--package", help="installed package to collect all pm path entries")
    parser.add_argument("--device", default="127.0.0.1:7555")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    if not args.input and not args.package:
        parser.error("provide --input or --package")
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("choose a new or empty output directory")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    extracted = args.output / "extracted"
    extracted.mkdir(exist_ok=True)
    entries = []
    owners = {}
    conflicts = []
    non_archives = []
    discovered = discover(args)
    if not discovered:
        parser.error("no APK or OBB payloads found")
    for path in discovered:
        if not path.is_file():
            raise ValueError("input not found: " + str(path))
        record = {"path": str(path), "name": path.name, "size": path.stat().st_size,
                  "sha256": digest(path)}
        entries.append(record)
        if path.suffix.lower() in (".apk", ".obb", ".zip"):
            try:
                safe_extract(path, extracted, path.name, owners, conflicts)
            except zipfile.BadZipFile:
                non_archives.append({"path": str(path), "reason": "not a ZIP archive; retained as raw input"})
    merged = args.output / "merged-input.apk"
    extracted_files = [file for file in sorted(extracted.rglob("*")) if file.is_file()]
    if extracted_files:
        with zipfile.ZipFile(merged, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for file in extracted_files:
                archive.write(file, file.relative_to(extracted).as_posix())
        merged_value = str(merged.resolve())
    else:
        merged_value = None
    manifest = {"selections": args.selections, "inputs": entries, "extracted": str(extracted.resolve()),
                "merged_apk": merged_value,
                "conflicts": conflicts, "non_archives": non_archives,
                "note": "Later inputs replace duplicate payloads. First AndroidManifest.xml, resources.arsc and META-INF entries are retained."}
    (args.output / "package-manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                                                        encoding="utf-8")
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


def main(argv=None):
    try:
        return collect(argv)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        import sys
        print("[error]", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
