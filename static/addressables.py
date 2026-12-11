"""Offline Addressables inventory for compact JSON catalogs. Never fetch a remote URL."""
import base64
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
from urllib.parse import unquote, urlsplit
if __package__:
    from . import bundle_check, catalog_binary
else:
    import bundle_check, catalog_binary


def _unpack(value):
    return base64.b64decode(value, validate=True)


def locations(catalog):
    ids = catalog["m_InternalIds"]
    prefixes = catalog.get("m_InternalIdPrefixes") or []
    if not isinstance(ids, list) or not all(isinstance(s, str) for s in ids):
        raise ValueError("Invalid internal IDs")
    ids = [prefixes[int(m[1])] + m[2] if prefixes and (m := re.fullmatch(r"(\d+)#(.*)", s)) else s
           for s in ids]
    if not catalog.get("m_EntryDataString"):
        return [(s, []) for s in ids], False
    entries = _unpack(catalog["m_EntryDataString"])
    buckets = _unpack(catalog["m_BucketDataString"])
    n, = struct.unpack_from("<i", entries)
    if len(entries) != 4 + 28 * n:
        raise ValueError("Invalid compact entry table")
    rows = list(struct.iter_unpack("<7i", entries[4:]))
    count, = struct.unpack_from("<i", buckets)
    pos, links = 4, []
    for _ in range(count):
        _, length = struct.unpack_from("<ii", buckets, pos)
        pos += 8
        if length < 0 or pos + length * 4 > len(buckets):
            raise ValueError("Invalid bucket length")
        targets = struct.unpack_from(f"<{length}i", buckets, pos)
        if any(i < 0 or i >= n for i in targets):
            raise ValueError("Invalid dependency target")
        links.append(targets)
        pos += length * 4
    if pos != len(buckets) or count < 0:
        raise ValueError("Invalid bucket count")
    result = []
    for idx, _, dep, *_ in rows:
        if idx < 0 or idx >= len(ids) or dep < -1 or dep >= count:
            raise ValueError("Invalid location index")
        result.append((ids[idx], links[dep] if dep >= 0 else []))
    return result, True


def compact_options(doc):
    if not doc.get("m_ExtraDataString") or not doc.get("m_EntryDataString"):
        return {}
    data = _unpack(doc["m_ExtraDataString"])
    entries = _unpack(doc["m_EntryDataString"])
    result = {}
    for i, row in enumerate(struct.iter_unpack("<7i", entries[4:])):
        pos = row[4]
        if pos < 0 or data[pos] != 7:
            continue
        pos += 1
        pos += 1 + data[pos]
        size = data[pos]
        name = data[pos+1:pos+1+size]
        pos += 1 + size
        if not name.endswith(b".AssetBundleRequestOptions"):
            continue
        length, = struct.unpack_from("<I", data, pos)
        if pos+4+length > len(data):
            raise ValueError("Truncated bundle options")
        options = json.loads(data[pos+4:pos+4+length].decode("utf-16-le"))
        result[i] = dict(crc=options.get("m_Crc",0), size=options.get("m_BundleSize",0),
                         hash=options.get("m_Hash",""))
    return result


def inventory(source, extras=()):
    catalogs, unsupported = [], []
    by_name = defaultdict(list)
    files = {}
    verified = {}
    for index, root in enumerate([source, *extras]):
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            name = p.name.lower()
            rel = str(index) + "/" + p.relative_to(root).as_posix()
            if "catalog" in name and name.endswith((".json", ".bin")):
                catalogs.append((p, rel))
            if name.endswith((".bundle", ".unity3d")):
                by_name[name].append(rel)
            elif name == "__data" and p.parent.parent.name:
                by_name[p.parent.parent.name.lower()].append(rel)
            files[rel] = p
    result = dict(catalogs=[], unsupported=unsupported, bundles=[], issues=[], dependent_assets=[])
    for path, label in catalogs:
        try:
            if path.suffix.lower() == ".bin":
                if path.stat().st_size > 256*1024**2:
                    raise ValueError("Binary catalog exceeds verification budget")
                rows, options = catalog_binary.decode(path.read_bytes())
                complete = True
            else:
                doc = json.loads(path.read_text("utf-8-sig"))
                if not isinstance(doc, dict) or "m_InternalIds" not in doc:
                    continue
                rows, complete = locations(doc)
                options = compact_options(doc)
            result["catalogs"].append(dict(path=label, locations=len(rows), dependency_table=complete))
            if not complete:
                result["issues"].append(label + ": missing dependency table")
            bundle_nodes = {}
            for i, (uri, _) in enumerate(rows):
                path_id = unquote(urlsplit(uri.replace("\\", "/")).path)
                leaf = path_id.rsplit("/", 1)[-1].lower()
                if not leaf.endswith((".bundle", ".unity3d")):
                    continue
                choices = by_name.get(leaf, [])
                expected = options.get(i, {})
                comparisons = {}
                for candidate in choices:
                    key = (candidate, json.dumps(expected, sort_keys=True))
                    if key not in verified:
                        verified[key] = bundle_check.compare(files[candidate], expected)
                    comparisons[candidate] = verified[key]
                compatible = [c for c in choices if False not in comparisons[c].values()]
                mismatch = bool(choices and not compatible)
                choices = compatible or choices
                if len(choices) > 1:
                    suffix = path_id.split("}")[-1].strip("/").lower()
                    exact = [x for x in choices if x.lower().endswith("/" + suffix)]
                    if len(exact) == 1:
                        choices = exact
                state = "matched" if len(choices) == 1 else ("ambiguous" if choices else "missing")
                if mismatch:
                    state = "version_mismatch"
                elif state == "matched" and expected.get("crc") and comparisons[choices[0]].get("crc") is None:
                    state = "unverified_crc"
                elif state == "matched" and "version_id" in comparisons[choices[0]] and not expected.get("crc") and comparisons[choices[0]]["version_id"] is None:
                    state = "unverified_hash"
                bundle_nodes[i] = len(result["bundles"])
                result["bundles"].append(dict(catalog=label, entry=i, name=leaf, candidates=choices,
                                              remote=uri.lower().startswith(("http://", "https://")), status=state,
                                              expected=expected, checks=comparisons, affected_assets=[]))
            # Follow bucket edges transitively, including shared dependencies and cycles.
            memo = {}
            for i, (uri, deps) in enumerate(rows):
                if not deps:
                    continue
                if deps not in memo:
                    seen, stack = set(), list(deps)
                    while stack:
                        j = stack.pop()
                        if j in seen:
                            continue
                        seen.add(j)
                        stack.extend(rows[j][1])
                    memo[deps] = sorted(bundle_nodes[j] for j in seen if j in bundle_nodes)
                if memo[deps]:
                    result["dependent_assets"].append(dict(asset=uri.split("?")[0], catalog=label,
                                                           bundle_indices=memo[deps]))
                    for idx in memo[deps]:
                        if result["bundles"][idx]["status"] != "matched":
                            result["bundles"][idx]["affected_assets"].append(uri.split("?")[0])
        except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error, RecursionError) as exc:
            if path.suffix.lower() == ".bin":
                unsupported.append(label)
            result["issues"].append(f"{label}: {exc}")
    result["matched"] = sum(b["status"] == "matched" for b in result["bundles"])
    result["unresolved"] = len(result["bundles"]) - result["matched"]
    return result
