"""Inventory, multi-source evidence and typed lifting. The selected set is frozen before generation."""

import collections
import json
import re
from pathlib import Path

from static import _elf
from static.logic import number

from .adapters import import_isil, metadata_index
from .alignment import reconcile
from .contextual import generic_context, native_summary
from .lift import Unsupported, decode, infer, lift
from .store import ROOT, key, load, save, sha, write


def plan(case, args):
    base = Path(args.case).resolve()
    prior = base / "recovered"
    binary = args.binary or base / "extracted/lib/arm64-v8a/libil2cpp.so"
    symbols = args.symbols or prior / "script.json"
    metadata = args.metadata or base / "extracted/assets/bin/Data/Managed/Metadata/global-metadata.dat"
    if args.binary and args.metadata and not args.symbols and not args.identity:
        import tempfile

        from .pair_image import extract

        # Never combine an explicit pair with an older case's symbols.
        identity = {"binary": sha(binary), "metadata": sha(metadata)}
        with tempfile.TemporaryDirectory(dir=case.root) as tmp:
            temp = Path(tmp) / "symbols"
            extract(binary, metadata, temp)
            identity["symbols"] = sha(temp / "script.json")
            identity["dump_sha256"] = sha(temp / "dump.cs")
            if identity["binary"] != sha(binary) or identity["metadata"] != sha(metadata):
                raise ValueError("Inputs changed during symbol extraction")
            folder = case.root / "derived" / key(identity)
            folder.mkdir(parents=True, exist_ok=True)
            for fname in ("script.json", "dump.cs", "parser.log"):
                write(folder / fname, (temp / fname).read_bytes())
            symbols = folder / "script.json"
            args.identity = folder / "identity.json"
            save(args.identity, identity)
    files = dict(binary=binary, symbols=symbols)
    if args.metadata or metadata.is_file():
        files["metadata"] = metadata
    for field in ("identity", "suite", "public_key", "ghidra", "cpp2il", "managed"):
        if getattr(args, field, None):
            files[field] = getattr(args, field)
    if "cpp2il" in files:
        old = load(files["cpp2il"])
        raw = files["cpp2il"].parent / "raw"
        if raw.is_dir() and any("disassembly" not in r for r in old["methods"]):
            # Upgrade only rows whose previous address, metadata, mnemonic and ISIL all agree.
            def fingerprint(r):
                return tuple(
                    r.get(k) for k in ("address", "name", "managed_signature", "disassembly_first", "isil")
                )

            rows = collections.defaultdict(list)
            for row in import_isil(raw, args.assembly):
                rows[fingerprint(row)].append(row)
            refreshed = 0
            for i, r in enumerate(old["methods"]):
                found = rows.get(fingerprint(r), [])
                if len(found) == 1 and "disassembly" not in r:
                    old["methods"][i] = found[0]
                    refreshed += 1
            if refreshed:
                files["cpp2il_original"] = files["cpp2il"]
                upgraded = case.root / ("cpp2il-" + key(old) + ".json")
                save(upgraded, old)
                files["cpp2il"] = upgraded
    if "identity" not in files and (prior / "recovery-status.json").exists():
        files["identity"] = prior / "recovery-status.json"
    sources = {k: dict(path=str(Path(p).resolve(strict=True)), hash=sha(p)) for k, p in files.items()}
    hashes = {k: v["hash"] for k, v in sources.items()}
    identity = load(files["identity"]) if "identity" in files else {}
    if "binary_sha256" in identity:
        identity = dict(
            binary=identity["binary_sha256"],
            metadata=identity["metadata_sha256"],
            symbols=identity.get("symbols_sha256"),
        )
    for k in ("binary", "symbols", "metadata"):
        if identity.get(k) and identity[k] != hashes.get(k):
            raise ValueError("Build identity mismatch: " + k)
    attested = all(
        identity.get(k) and identity[k] == hashes.get(k) for k in ("binary", "symbols", "metadata")
    )
    mod = {k: v for k, v in hashes.items() if k in ("binary", "metadata", "managed")}
    build = key(dict(abi="arm64-v8a", modules=mod))
    rows = load(symbols)["ScriptMethod"]
    meta = metadata_index(files.get("metadata")) if attested else {}
    methods, addresses = {}, collections.defaultdict(set)
    pattern = re.compile(args.filter)
    for idx, row in enumerate(rows):
        name = row["Name"]
        addr = number(row.get("Address") or 0)
        sig = row.get("Signature") or ""
        arity = infer(sig)
        definition, owner_args, method_args = generic_context(name)
        generic_args = row.get("GenericArgs") or owner_args + method_args
        matches = meta.get(name, [])
        if not matches and (owner_args or method_args):
            matches = [f for f in meta.get(definition, []) if f["generic"]]
        if len(matches) > 1 and arity is not None:
            matches = [v for v in matches if v["arity"] == arity and v["static"]]
        fact = matches[0] if len(matches) == 1 else {}
        asm = fact.get("assembly") or row.get("Assembly") or "unknown"
        token = fact.get("token") or row.get("Token")
        if fact and fact["static"] and arity is not None and fact["arity"] != arity:
            arity = None
        if fact and fact.get("generic") and not generic_args:
            token = None
        identity_row = dict(
            build=build,
            assembly=asm,
            name=name,
            token=token,
            signature=sig,
            generic=generic_args,
            owner_args=owner_args,
            method_args=method_args,
        )
        mid = key(identity_row if token else dict(identity_row, ordinal=idx))
        scoped = not args.assembly or asm == args.assembly
        m = methods.setdefault(
            mid,
            dict(
                identity_row,
                id=mid,
                addresses=[],
                scope=scoped,
                static=fact.get("static", row.get("Static")),
                slot=fact.get("slot"),
                type_index=fact.get("type_index"),
                selected=False,
                arity=arity,
            ),
        )
        if addr > 0:
            if hex(addr) not in m["addresses"]:
                m["addresses"].append(hex(addr))
            addresses[addr].add(mid)
    selected = 0
    for m in methods.values():
        m["unique"] = len(m["addresses"]) == 1 and len(addresses[int(m["addresses"][0], 16)]) == 1
        if m["scope"] and pattern.search(m["name"]) and selected < args.limit:
            m["selected"] = True
            selected += 1
    if not selected:
        raise ValueError("No matching method")
    if args.suite:
        from .validation import vectors

        suite = load(args.suite)
        for m in methods.values():
            if m["selected"] and m["arity"] is not None:
                vectors(suite, m)
    scope = sum(m["scope"] for m in methods.values())
    doc = dict(
        build=build,
        sources=sources,
        build_match=attested,
        selected=selected,
        scope=scope,
        physical_entries=len(addresses),
        abi="arm64-v8a",
        filter=args.filter,
        limit=args.limit,
        assembly=args.assembly,
        aliases={hex(k): sorted(v) for k, v in addresses.items() if len(v) > 1},
    )
    out = case.root
    save(out / "build.json", doc)
    write(out / "methods.jsonl", "".join(json.dumps(m, ensure_ascii=False) + "\n" for m in methods.values()))
    with case.db:
        case.db.executemany(
            "insert or replace into methods values (?,?,?,?)",
            ((build, m["id"], m["name"], m["assembly"]) for m in methods.values()),
        )
    case.publish("plan", hashes, [out / "build.json", out / "methods.jsonl"])
    print(f"Scope: {scope}, selected: {selected}, physical entries: {len(addresses)}, paired: {attested}")
    return 0


def methods(case):
    with (case.root / "methods.jsonl").open(encoding="utf8") as f:
        return [json.loads(line) for line in f]


def evidence(doc):
    extras = {}
    for name in ("cpp2il", "ghidra"):
        if name not in doc["sources"]:
            continue
        data = load(doc["sources"][name]["path"])
        if data.get("metadata_sha256") and data["metadata_sha256"] != doc["sources"].get("metadata", {}).get(
            "hash"
        ):
            raise ValueError("Mismatched evidence metadata")
        if data.get("symbols_sha256") and data["symbols_sha256"] != doc["sources"]["symbols"]["hash"]:
            raise ValueError("Mismatched adapter symbols")
        if not isinstance(data, dict) or data.get("binary_sha256") != doc["sources"]["binary"]["hash"]:
            raise ValueError(f"Missing/mismatched {name} binary_sha256")
        table = {}
        for row in data["methods"]:
            address = number(row["address"])
            if address in table and table[address] != row:
                table[address] = dict(address=address, name="<ambiguous adapter records>", ambiguous=True)
            else:
                table[address] = row
        extras[name] = table
    return extras


def analyze(case, args):
    import capstone

    parent, doc = case.plan()
    inputs = dict(parent=case.analysis_parent(), window=args.window, capstone=capstone.__version__)
    symbolic = getattr(args, "symbolic", False)
    if symbolic:
        from .elf_runtime import RuntimeELF
        from .symbolic import Explorer, solver_library

        inputs["solver"] = solver_library().get_version_string()
    if args.resume and case.cached("analyze", inputs):
        return 0 if case.require("analyze")[1]["details"]["lifted"] == doc["selected"] else 3
    if not 4 <= args.window <= 65536:
        raise ValueError("Window must be 4..65536")
    blob = Path(doc["sources"]["binary"]["path"]).read_bytes()
    elf = _elf.load_segments(blob)
    if elf["machine"] != 183 or not elf["little"]:
        raise ValueError("Expected Android ARM64 ELF")
    all_rows = methods(case)
    names = collections.defaultdict(list)
    for m in all_rows:
        for a in m["addresses"]:
            names[int(a, 16)].append(m["name"])
    if symbolic:
        loader = RuntimeELF(blob)
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        loader.infer(names, md)
    sources = evidence(doc)
    managed = {}
    managed_files = []
    if "managed" in doc["sources"]:
        import subprocess

        from .validation import DLL, build_worker

        build_worker()
        r = subprocess.run(
            ["dotnet", str(DLL), "--inspect", doc["sources"]["managed"]["path"]],
            timeout=60,
            capture_output=True,
        )
        if r.returncode:
            raise ValueError("Managed metadata inspection failed")
        info = json.loads(r.stdout)
        path = case.root / "managed-inventory.json"
        save(path, info)
        managed_files.append(path)
        managed = {(info["assembly"], row["token"]): row for row in info["methods"]}
        if not info["placeholder"]:
            import sys
            import tempfile

            with tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "static/decompile_managed.py"),
                        "--dll",
                        doc["sources"]["managed"]["path"],
                        "--out",
                        tmp,
                    ],
                    timeout=360,
                    cwd=ROOT,
                    capture_output=True,
                )
                if not result.returncode:
                    for src in Path(tmp, "src").rglob("*.cs"):
                        dest = (
                            case.root
                            / "managed-source"
                            / doc["sources"]["managed"]["hash"]
                            / src.relative_to(Path(tmp, "src"))
                        )
                        write(dest, src.read_bytes())
                        managed_files.append(dest)
                else:
                    path = case.root / "managed-error.log"
                    write(path, (result.stdout + result.stderr)[-3000:])
                    managed_files.append(path)
    cfgs, records, files, queue = {}, {}, managed_files, {}
    alignments = []
    solved = {}
    for m in all_rows:
        if not m["selected"]:
            continue
        mid = m["id"]
        rec = records[mid] = dict(method=mid, name=m["name"], issues=[], implementations=[], observations=[])
        if m["token"] and managed:
            observed = managed.get((m["assembly"], number(m["token"])))
            if observed and observed["name"] == m["name"]:
                rec["observations"].append(dict(source="managed", data=observed, verified_same_build=False))
        if not m["unique"]:
            rec["issues"].append("ambiguous or missing implementation")
        if m["arity"] is None or m["static"] is False:
            rec["issues"].append("unsupported ABI or instance method")
        for a in m["addresses"]:
            addr = int(a, 16)
            try:
                if addr not in cfgs:
                    cfgs[addr] = decode(blob, elf, addr, names, args.window)
                cfg = cfgs[addr]
            except (Unsupported, ValueError, IndexError) as e:
                rec["issues"].append(str(e))
                continue
            if symbolic and not rec["issues"]:
                try:
                    size = loader.extents.get(addr)
                    if not size or size > args.window or size > 8192:
                        raise Unsupported("no bounded symbolic extent")
                    start = loader.offset(addr, size)
                    if any(pc in names for pc in range(addr + 4, addr + size, 4)):
                        raise Unsupported("overlapping entry in symbolic extent")
                    code_list = list(md.disasm(blob[start : start + size], addr))
                    if not code_list or len(code_list) * 4 != size:
                        raise Unsupported("partial disassembly")
                    rec["pre_symbolic_issues"] = cfg["issues"]
                    cfg, ir = Explorer(code_list, m["arity"]).run()
                    ir["symbolic"]["extent"] = loader.sources[addr]
                    solved[addr] = ir
                except (
                    ValueError,
                    KeyError,
                    IndexError,
                    RecursionError,
                    solver_library().Z3Exception,
                ) as exc:
                    rec["issues"].append("symbolic: " + str(exc))
            code = key([doc["sources"]["binary"]["hash"], a, key(cfg)])
            rec["implementations"].append(dict(code=code, rva=a, cfg=cfg))
            case.db.execute("insert or replace into implementations values (?,?,?)", (mid, code, a))
            for origin, items in sources.items():
                if addr in items:
                    row = items[addr]
                    rec["observations"].append(dict(source=origin, data=row))
                    if origin == "ghidra" and (not row.get("bytes_checked") or row.get("truncated")):
                        rec["issues"].append("Ghidra mapping not checked or truncated")
                    if origin == "cpp2il":
                        alignment = reconcile(blob, elf, addr, row)
                        rec["observations"][-1]["alignment"] = alignment
                        alignments.append(dict(method=mid, name=m["name"], **alignment))
                        if alignment["status"] == "conflict":
                            rec["issues"].append(origin + " disassembly conflict with ELF bytes")
                    if row.get("name") and row["name"] not in names[addr]:
                        rec["issues"].append(origin + " name conflict")
                    if (
                        row.get("signature", row.get("metadata_signature"))
                        and row.get("signature", row.get("metadata_signature")) != m["signature"]
                    ):
                        rec["issues"].append(origin + " signature conflict")
            rec["issues"].extend(cfg["issues"])
            if not rec["issues"]:
                queue[addr] = (m, cfg)
    lifted = {}
    while queue:
        count = len(queue)
        for addr, (m, cfg) in list(queue.items()):
            deps = [c["target"] for c in cfg["calls"]]
            if any(d in queue for d in deps):
                continue
            rec = records[m["id"]]
            try:
                rec["ir"] = solved.get(addr) or lift(cfg, m["arity"], lifted)
                lifted[addr] = rec["ir"]
            except (Unsupported, ValueError, IndexError, RecursionError) as e:
                rec["issues"].append(str(e))
            del queue[addr]
        if len(queue) == count:
            for m, _ in queue.values():
                records[m["id"]]["issues"].append("recursive or unresolved call group")
            break
    address_map = collections.defaultdict(set)
    for m in all_rows:
        for a in m["addresses"]:
            address_map[int(a, 16)].add(m["id"])
    for mid, rec in records.items():
        for impl in rec["implementations"]:
            for call in impl["cfg"]["calls"]:
                for target in address_map.get(call["target"], ()):
                    case.db.execute("insert or ignore into calls values (?,?)", (mid, target))
        path = case.root / "evidence" / (mid + ".json")
        save(path, rec)
        files.append(path)
        case.db.execute(
            "insert or replace into evidence values (?,?,?,?)", (key(rec), mid, "ARM64", sha(path))
        )
    case.db.commit()
    summary_path = case.root / "native-semantics.json"
    save(summary_path, native_summary(records, all_rows))
    files.append(summary_path)
    if "cpp2il" in sources:
        path = case.root / "alignment.json"
        save(
            path, dict(counts=dict(collections.Counter(r["status"] for r in alignments)), methods=alignments)
        )
        files.append(path)
    details = dict(lifted=len(lifted), selected=len(records), adapters=list(sources))
    case.publish("analyze", inputs, files, details)
    print("Typed methods:", len(lifted), "/", len(records))
    return 0 if len(lifted) == len(records) else 3
