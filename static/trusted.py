"""Download into staging, validate before use, publish only complete tools."""
import hashlib
import json
from pathlib import Path
import re
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check(path, expected):
    value = (expected or "").removeprefix("sha256:").lower()
    if not re.fullmatch("[0-9a-f]{64}", value) or digest(path) != value:
        raise ValueError("Missing or mismatched SHA-256 for " + path.name)
    return value


def download(url, target, expected):
    if not url.startswith("https://"):
        raise ValueError("HTTPS required")
    if target.is_file():
        return check(target, expected)
    target.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        part = Path(tmp) / target.name
        with urllib.request.urlopen(url, timeout=120) as response, part.open("xb") as out:
            for chunk in iter(lambda: response.read(1024 * 1024), b""):
                out.write(chunk)
        sha = check(part, expected)
        part.replace(target)
        return sha


def release_digest(repo, tag, asset):
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", tag):
        raise ValueError("Invalid release tag")
    with urllib.request.urlopen(f"https://api.github.com/repos/{repo}/releases/tags/{tag}", timeout=30) as r:
        matches = [a.get("digest") for a in json.load(r)["assets"] if a["name"] == asset]
    if len(matches) != 1 or not matches[0]:
        raise ValueError("Release lacks SHA-256; supply an independently verified digest")
    return matches[0]


def install_zip(url, folder, expected):
    """Store a receipt for later cache validation. Never execute a partial install."""
    if folder.exists():
        receipt = folder / ".verified.json"
        if not receipt.is_file():
            raise ValueError(f"Unverified cache {folder}; move it aside before reinstalling")
        info = json.loads(receipt.read_text("utf8"))
        if not info.get("files") or info["sha256"] != expected.removeprefix("sha256:").lower():
            raise ValueError("Cached tool release differs from expected digest")
        actual = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file() and p != receipt}
        # Ghidra creates per-language lock files beside its verified Sleigh definitions.
        if folder.name == "ghidra":
            actual -= {s for s in actual if s.endswith(".sla.lock") and s[:-5] in info["files"]
                       and s not in info["files"] and not (folder / s).is_symlink()}
        if actual != set(info["files"]):
            raise ValueError("Cached tool file list changed: " + str(folder))
        for name, sha in info["files"].items():
            check(folder / name, sha)
        return info["sha256"]
    folder.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        archive = Path(tmp) / "archive.zip"
        sha = download(url, archive, expected)
        dest = Path(tmp) / "files"
        with zipfile.ZipFile(archive) as z:
            for entry in z.infolist():
                if ":" in entry.filename or not (dest / entry.filename).resolve().is_relative_to(dest.resolve()):
                    raise ValueError("Unsafe ZIP entry")
            z.extractall(dest)
        files = {p.relative_to(dest).as_posix(): digest(p) for p in dest.rglob("*") if p.is_file()}
        if not files:
            raise ValueError("Empty tool archive")
        (dest / ".verified.json").write_text(json.dumps(dict(sha256=sha, files=files, url=url)), "utf8")
        dest.rename(folder)
        return sha
