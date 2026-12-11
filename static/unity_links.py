"""Static Unity project reconciliation. Do not import, invoke, or compile game code."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

if __package__:
    from .trusted import digest, ROOT
else:
    from trusted import digest, ROOT

GUID = re.compile(r"(?m)^guid:\s*([a-f0-9]{32})\b", re.I)
SECTION = re.compile(r"(?m)^--- !u!114 &(-?\d+)[^\r\n]*\r?\n[\s\S]*?(?=^--- !u!|\Z)")
REFERENCE = re.compile(r"(?m)^([ \t]*m_Script:[ \t]*)\{([^}\r\n]*)\}")


def metadata(path):
    meta = Path(str(path) + ".meta")
    if meta.is_file():
        match = GUID.search(meta.read_text("utf-8-sig", errors="replace"))
        if match:
            return match[1].lower()
    return None


def managed(path):
    """Read ECMA-335 metadata without loading the PE into a runtime."""
    vendor = str(ROOT / "tools/managed-python")
    if vendor not in sys.path:
        sys.path.insert(0, vendor)
    try:
        import dnfile
        from Crypto.Hash import MD4
    except ImportError as e:
        raise ValueError("Install requirements-managed.txt and pycryptodome to inspect DLLs") from e
    dll = dnfile.dnPE(str(path))
    try:
        if not dll.net or not dll.net.mdtables.Assembly:
            raise ValueError("Not a managed assembly")
        tables = dll.net.mdtables
        assembly = str(tables.Assembly.rows[0].Name)
        refs = [str(x.Name) for x in tables.AssemblyRef.rows] if tables.AssemblyRef else []
        if "Il2CppDummyDll" in refs or assembly == "Il2CppDummyDll":
            raise ValueError("IL2CPP placeholder assemblies cannot be used as hot updates")
        if not re.fullmatch(r"[\w.-]+", assembly) or assembly in (".", ".."):
            raise ValueError("Invalid assembly name")
        components = {}
        for row in tables.TypeDef.rows:
            if row.Flags.tdAbstract or row.Flags.tdNestedPublic or row.Flags.tdNestedPrivate:
                continue
            parent = row
            seen = set()
            while parent and getattr(parent, "Extends", None) and parent.Extends.row_index:
                if id(parent) in seen:
                    break
                seen.add(id(parent))
                parent = parent.Extends.row
                if not parent or not hasattr(parent, "TypeName"):
                    break
                if str(parent.TypeNamespace) == "UnityEngine" and str(parent.TypeName) in ("MonoBehaviour", "ScriptableObject"):
                    ns, name = str(row.TypeNamespace), str(row.TypeName)
                    if chr(96) not in name:
                        key = ".".join(filter(None, (ns, name)))
                        raw = MD4.new(("s\0\0\0" + ns + name).encode()).digest()
                        components[key] = int.from_bytes(raw[:4], "little", signed=True)
                    break
        return dict(assembly=assembly, references=refs, components=components, sha256=digest(path))
    finally:
        dll.close()


def _install(src, dst, guid):
    if dst.exists() or Path(str(dst) + ".meta").exists():
        raise ValueError("Refusing to overwrite " + str(dst))
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    Path(str(dst) + ".meta").write_text(f"fileFormatVersion: 2\nguid: {guid}\n", "utf8")


def _guid(key):
    return hashlib.sha256(("RCE Unity import/" + key).encode()).hexdigest()[:32]


def reconcile(project, output, hotfix=(), scripts=None, mapping=None):
    assets = project / "Assets"
    report = dict(assemblies=[], sources=[], issues=[], bindings=[], retained=0, scanned=0)
    rules = json.loads(mapping.read_text("utf-8-sig")) if mapping else {}
    if not isinstance(rules, dict) or not all(isinstance(x, str) for x in rules.values()):
        raise ValueError("Script map must be a JSON object of string targets")
    guids = set()
    duplicate_guids = set()
    for p in assets.rglob("*.meta"):
        if p.with_suffix("").exists():
            g = metadata(p.with_suffix(""))
            if g:
                if g in guids:
                    duplicate_guids.add(g)
                guids.add(g)
    index = defaultdict(set)
    report["component_types"] = []

    def add(assembly, name, g, file_id, rel):
        report["component_types"].append(dict(assembly=assembly, type=name, guid=g, file_id=file_id, path=rel))
        for key in (assembly + "::" + name, name, rel):
            index[key].add((g, file_id, rel))

    if scripts:
        if not scripts.is_dir() or project.resolve().is_relative_to(scripts.resolve()):
            raise ValueError("--scripts requires a separate source directory")
        for src in sorted(scripts.rglob("*.cs")):
            rel = src.relative_to(scripts)
            dst = assets / "RCERecovered/Scripts" / rel
            guid = metadata(src) or _guid(rel.as_posix())
            if guid in guids:
                report["issues"].append("Existing GUID, skipped: " + str(rel))
                continue
            _install(src, dst, guid)
            guids.add(guid)
            report["sources"].append(dst.relative_to(project).as_posix())

    asmdefs = {}
    for f in assets.rglob("*.asmdef"):
        try:
            asmdefs[f.parent] = json.loads(f.read_text("utf-8-sig"))["name"]
        except (ValueError, KeyError, TypeError):
            report["issues"].append("Invalid assembly definition: " + f.name)
    for f in assets.rglob("*.cs"):
        guid = metadata(f)
        if not guid or guid in duplicate_guids or "Editor" in f.relative_to(assets).parts:
            continue
        source = f.read_text("utf-8-sig", errors="replace")
        source = re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.S)
        namespaces = re.findall(r"\bnamespace\s+([\w.]+)", source)
        if len(namespaces) > 1 or not re.search(r"\bclass\s+" + re.escape(f.stem) + r"\s*:\s*(?:global::)?(?:UnityEngine\.)?(?:MonoBehaviour|ScriptableObject)\b", source):
            continue
        name = ".".join(namespaces + [f.stem])
        assembly = next((asmdefs[x] for x in f.parents if x in asmdefs), "Assembly-CSharp")
        add(assembly, name, guid, 11500000, f.relative_to(project).as_posix())

    existing = {p.stem.casefold() for p in assets.rglob("*.dll")}
    existing.update(str(x).casefold() for x in asmdefs.values())
    existing.update(("assembly-csharp", "assembly-csharp-editor", "mscorlib", "netstandard"))
    pending = {}
    for folder in hotfix:
        if not folder.exists() or (folder.is_dir() and project.resolve().is_relative_to(folder.resolve())):
            raise ValueError("Invalid hotfix path: " + str(folder))
        files = [folder] if folder.is_file() else sorted(p for p in folder.rglob("*") if p.is_file()
                                                        and p.name.lower().endswith((".dll", ".dll.bytes")))
        if not files:
            report["issues"].append("No managed DLL candidates: " + folder.name)
        for path in files:
            try:
                info = managed(path)
            except Exception as e:
                report["issues"].append(f"Skipped {path.name}: {e}")
                continue
            name = info["assembly"].casefold()
            if name in existing or name.startswith(("unityengine.", "unityeditor.", "system.")):
                report["issues"].append("Existing or reserved assembly: " + name)
                continue
            pending.setdefault(name, {})[info["sha256"]] = (path, info)
    for key, group in pending.items():
        if len(group) != 1:
            report["issues"].append("Conflicting DLL versions: " + key)
            continue
        path, info = next(iter(group.values()))
        assembly = info["assembly"]
        dst = assets / "RCERecovered/Plugins" / (assembly + ".dll")
        g = metadata(path) or _guid("dll/" + key)
        if g in guids:
            report["issues"].append("DLL GUID collision: " + assembly)
            continue
        _install(path, dst, g)
        guids.add(g)
        info["path"] = dst.relative_to(project).as_posix()
        info["guid"] = g
        report["assemblies"].append(info)
        for name, file_id in info["components"].items():
            add(assembly, name, g, file_id, info["path"])
    available = existing | {a["assembly"].casefold() for a in report["assemblies"]}
    for a in report["assemblies"]:
        a["unresolved_references"] = [r for r in a["references"] if r.casefold() not in available
                                      and r.split(".")[0] not in ("UnityEngine", "UnityEditor", "System", "Microsoft")]
        if a["unresolved_references"]:
            report["issues"].append("Check managed dependencies for " + a["assembly"])

    for file in sorted(assets.rglob("*")):
        if file.suffix.lower() not in (".prefab", ".unity", ".asset") or not file.is_file():
            continue
        with file.open("rb") as stream:
            if stream.read(5) != b"%YAML":
                continue
        rel = file.relative_to(project).as_posix()
        text = file.read_bytes().decode("utf8")

        def resolve(match):
            block = match[0]
            ref = REFERENCE.search(block)
            if not ref:
                return block
            report["scanned"] += 1
            g = re.search(r"guid:\s*([0-9a-fA-F]{32})", ref[2])
            old = g[1].lower() if g else ""
            fid = re.search(r"fileID:\s*(-?\d+)", ref[2])
            if old in guids and old not in duplicate_guids and fid and int(fid[1]):
                report["retained"] += 1
                return block
            identity = re.search(r"(?m)^[ \t]*m_EditorClassIdentifier:[ \t]*([^\r\n]*)", block)
            identifier = identity[1].strip().strip("'\"") if identity else ""
            record = rel + "#" + match[1]
            requested = rules.get(record) or (rules.get(old) if old else None) or identifier
            choices = index.get(requested, set()) if old not in duplicate_guids else set()
            status = "unresolved" if not choices else "ambiguous" if len(choices) != 1 else "bound"
            row = dict(object=record, original=ref[2], requested=requested, status=status)
            report["bindings"].append(row)
            if status != "bound":
                return block
            guid, file_id, path = next(iter(choices))
            row.update(guid=guid, fileID=file_id, target=path)
            new = ref[1] + f"{{fileID: {file_id}, guid: {guid}, type: 3}}"
            return block[:ref.start()] + new + block[ref.end():]

        updated = SECTION.sub(resolve, text)
        if updated != text:
            backup = output / "binding-backup" / rel
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, backup)
            file.write_bytes(updated.encode())
    report["bound"] = sum(x["status"] == "bound" for x in report["bindings"])
    report["unresolved"] = len(report["bindings"]) - report["bound"]
    return report
