"""Hash-bound stages; the SQLite index is disposable, never a source of approval."""

import hashlib
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def encode(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def key(x):
    return hashlib.sha256(encode(x)).hexdigest()


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for buf in iter(lambda: f.read(1 << 20), b""):
            h.update(buf)
    return h.hexdigest()


def load(path):
    return json.loads(Path(path).read_text("utf-8-sig"))


def write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf8"))
    os.replace(f.name, path)


def save(path, doc):
    write(path, json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n")


def tree(path):
    path = Path(path).resolve(strict=True)
    files = {}
    for name in ("Assets", "Packages", "ProjectSettings"):
        folder = path / name
        if not folder.exists():
            continue
        for p in [folder, *sorted(folder.rglob("*"))]:
            if (
                p.is_symlink()
                or getattr(p, "is_junction", lambda: False)()
                or not p.resolve().is_relative_to(path)
            ):
                raise ValueError("Linked project inputs are not supported: " + str(p))
            if p.is_file():
                files[p.relative_to(path).as_posix()] = sha(p)
    if "ProjectSettings/ProjectVersion.txt" not in files or not (path / "Assets").is_dir():
        raise ValueError("Expected a Unity project")
    return files


def revision():
    paths = [
        *sorted((ROOT / "reconstruction").glob("*.py")),
        ROOT / "static/logic.py",
        ROOT / "static/_elf.py",
        ROOT / "workers/Rce.Compiler/Program.cs",
        ROOT / "workers/Rce.Compiler/Rce.Compiler.csproj",
    ]
    return key([(p.name, sha(p)) for p in paths])


class Case:
    def __init__(self, path):
        self.root = Path(path).resolve() / "reconstruction"
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.root / "case.sqlite", timeout=5)
        self.db.executescript("""
        create table if not exists stages(stage text, input_hash text, manifest text, created integer,
                                          primary key(stage,input_hash));
        create table if not exists methods(build text, method text, name text, assembly text,
                                           primary key(build,method));
        create table if not exists implementations(method text, code text, rva text,
                                                   primary key(method,code));
        create table if not exists evidence(id text primary key, method text, source text, artifact text);
        create table if not exists calls(caller text, callee text, primary key(caller,callee));
        """)
        self.version = revision()

    def publish(self, name, inputs, files, extra=None):
        stamps = {str(Path(p).relative_to(self.root).as_posix()): sha(p) for p in files}
        record = dict(
            version=1, engine=self.version, stage=name, inputs=inputs, files=stamps, details=extra or {}
        )
        h = key(record)
        with self.db:
            self.db.execute(
                "insert or replace into stages values (?,?,?,?)",
                (name, key(inputs), json.dumps(record), int(time.time())),
            )
        save(self.root / (name + ".stage.json"), dict(record, digest=h))
        return h

    def require(self, stage, inputs=None):
        p = self.root / (stage + ".stage.json")
        if not p.is_file():
            raise ValueError("Run reconstruct " + stage + " first")
        doc = load(p)
        h = doc.pop("digest")
        if key(doc) != h or doc["engine"] != self.version or doc["stage"] != stage:
            raise ValueError(f"Stale or invalid {stage} manifest; run plan again")
        if inputs is not None and doc["inputs"] != inputs:
            raise ValueError(f"Stale {stage} inputs")
        for rel, expected in doc["files"].items():
            path = (self.root / rel).resolve(strict=True)
            if not path.is_relative_to(self.root) or sha(path) != expected:
                raise ValueError(f"Modified {stage} output: {rel}")
        return h, doc

    def cached(self, name, inputs):
        try:
            self.require(name, inputs)
            print("Reused verified stage:", name)
            return True
        except (OSError, ValueError, KeyError):
            return False

    def plan(self):
        stamp, _ = self.require("plan")
        plan = load(self.root / "build.json")
        for item in plan["sources"].values():
            if sha(item["path"]) != item["hash"]:
                raise ValueError("Build input changed: " + item["path"])
        return stamp, plan

    def analysis_parent(self):
        _, plan = self.plan()
        # The native analysis and generated code must not see test answers or reviewer credentials.
        return key(
            [
                self.version,
                plan["build"],
                plan["filter"],
                plan["limit"],
                plan["assembly"],
                sha(self.root / "methods.jsonl"),
                {k: v["hash"] for k, v in plan["sources"].items() if k not in ("suite", "public_key")},
            ]
        )

    def chain(self, through):
        _, plan = self.plan()
        previous = self.analysis_parent()
        records = {}
        for stage in ("analyze", "generate", "verify"):
            h, doc = self.require(stage)
            if stage == "verify" and doc["inputs"].get("suite") != plan["sources"].get("suite", {}).get(
                "hash"
            ):
                raise ValueError("Stale verification suite")
            if doc["inputs"]["parent"] != previous:
                raise ValueError("Stale evidence chain: " + stage)
            records[stage] = doc
            previous = h
            if through == stage:
                break
        return previous, plan, records
