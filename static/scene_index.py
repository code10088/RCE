"""Navigate text-serialized scenes and prefabs without loading user scripts."""
from collections import defaultdict
from html import escape
import json
from pathlib import Path
import re
from urllib.parse import quote

DOCUMENT = re.compile(r"^--- !u!(\d+) &(-?\d+)[^\n]*\n", re.M)
SCRIPT_ID = re.compile(r"\bguid:\s*([a-fA-F0-9]{32})")
FILE_ID = re.compile(r"\bfileID:\s*(-?\d+)")


def field(block, name):
    match = re.search(r"^[ \t]*" + name + r":[ \t]*([^\r\n]*)", block, re.M)
    return match[1].strip() if match else ""


def pointer(value):
    fid, guid = FILE_ID.search(value), SCRIPT_ID.search(value)
    return (fid[1] if fid else "", guid[1].lower() if guid else "")


def inspect(project, links, method_report=None):
    assets = project / "Assets"
    paths = defaultdict(list)
    for meta in assets.rglob("*.meta"):
        with meta.open("rb") as stream:
            guid = field(stream.read(4096).decode("utf8", "replace"), "guid")
        if guid:
            paths[guid.lower()].append(meta.with_suffix("").relative_to(project).as_posix())
    types = {(x["guid"], str(x["file_id"])): x for x in links.get("component_types", [])}
    evidence = defaultdict(list)
    if method_report:
        report_path = Path(method_report)
        doc = json.loads(report_path.read_text("utf-8-sig"))
        identities = {}
        counts = defaultdict(int)
        identity_path = report_path.with_name("methods.jsonl")
        if identity_path.is_file():
            with identity_path.open(encoding="utf8") as stream:
                for line in stream:
                    identity = json.loads(line)
                    if identity.get("build") == doc.get("build") and identity.get("build"):
                        identities[identity["id"]] = identity
                        counts[(identity["assembly"],identity["name"])] += 1
        for row in doc["methods"]:
            identity = identities.get(row["id"])
            if identity and identity["name"] == row["name"]:
                row.setdefault("assembly",identity["assembly"])
                if counts[(identity["assembly"],identity["name"])] > 1:
                    row = dict(row,unique=False)
            evidence[row["name"]].append(row)
    records, skipped, instances, documents = [], [], [], []
    for file in sorted(assets.rglob("*")):
        if file.suffix.lower() not in (".unity", ".prefab"):
            continue
        path = file.relative_to(project).as_posix()
        documents.append(path)
        with file.open("rb") as stream:
            if not stream.read(5) == b"%YAML":
                skipped.append(path)
                continue
        source = file.read_text("utf-8-sig")
        headers = list(DOCUMENT.finditer(source))
        blocks = {h[2]: (h[1], source[h.end():headers[i+1].start() if i+1 < len(headers) else None])
                  for i, h in enumerate(headers)}
        parents, owners = {}, {}
        for fid, (kind, block) in blocks.items():
            if kind in ("4", "224"):
                go = pointer(field(block, "m_GameObject"))[0]
                parents[go] = pointer(field(block, "m_Father"))[0]
                owners[fid] = go

        def object_path(go):
            parts, seen = [], set()
            while go in blocks and go not in seen:
                seen.add(go)
                parts.append(field(blocks[go][1], "m_Name") or "#" + go)
                go = owners.get(parents.get(go))
            return "/".join(reversed(parts))

        for fid, (kind, block) in blocks.items():
            if kind == "1001":
                guid = pointer(field(block, "m_SourcePrefab"))[1]
                origins = paths.get(guid, [])
                name_override = re.search(r"(?m)^\s*propertyPath: m_Name\r?\n\s*value: ([^\r\n]*)",block)
                label = name_override[1] if name_override else (Path(origins[0]).stem if len(origins)==1 else "#"+fid)
                parent = owners.get(pointer(field(block,"m_TransformParent"))[0])
                instances.append(dict(asset=path,object="/".join(filter(None,[object_path(parent),label])),
                                      file_id=fid,prefabs=origins,guid=guid))
            if kind != "114":
                continue
            go = pointer(field(block, "m_GameObject"))[0]
            sfid, guid = pointer(field(block, "m_Script"))
            instance = pointer(field(block, "m_PrefabInstance"))[0]
            if instance in (None, "", "0"):
                instance = pointer(field(blocks.get(go, ("", ""))[1], "m_PrefabInstance"))[0]
            source_guid = pointer(field(blocks.get(instance, ("",""))[1], "m_SourcePrefab"))[1]
            events = []
            for call in re.finditer(r"^[ \t]*- m_Target:\s*(\{[^\n}]*\})(.*?)(?=^[ \t]*- m_Target:|\Z)", block, re.M | re.S):
                target, external = pointer(call[1])
                method = field(call[2], "m_MethodName")
                if not method:
                    continue
                target_ref = pointer(field(blocks.get(target, ("", ""))[1], "m_Script")) if not external else ("","")
                target_type = types.get((target_ref[1], target_ref[0]), {})
                declared = field(call[2], "m_TargetAssemblyTypeName").split(",")
                typename = target_type.get("type") or declared[0].strip()
                assembly = target_type.get("assembly") or (declared[1].strip() if len(declared)>1 else "")
                candidates = [m for m in evidence.get(typename + "$$" + method, [])
                              if assembly and m.get("assembly") == assembly]
                state = "事件声明"
                if len(candidates) == 1 and candidates[0].get("unique"):
                    state = candidates[0]["stage"]
                elif candidates:
                    state = "候选有歧义"
                events.append(dict(target_id=target, target_guid=external, type=typename, method=method,
                                   stage=state, candidates=[m["id"] for m in candidates]))
            records.append(dict(asset=path, object=object_path(go), file_id=fid, script_guid=guid,
                                scripts=paths.get(guid, []), component=types.get((guid,sfid),{}).get("type",""),
                                prefabs=paths.get(source_guid, []), events=events))
    return dict(components=records, prefab_instances=instances, documents=documents, skipped_binary=skipped,
                method_report=str(method_report) if method_report else None)


def publish(output, data):
    (output / "scene-index.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf8")
    rows = []
    assets = set()
    def asset_cell(path):
        anchor = "" if path in assets else ' id="' + escape(path) + '"'
        assets.add(path)
        return "<td" + anchor + ">" + escape(path) + "</td>"
    def prefab_links(paths):
        return ", ".join('<a href="#'+escape(quote(p,safe=""))+'">'+escape(p)+'</a>' for p in paths)
    for row in data["components"]:
        events = [e["type"] + "." + e["method"] + " · " + e["stage"] for e in row["events"]]
        cells = [escape(row["object"] or "#" + row["file_id"]), prefab_links(row["prefabs"]),
                 escape(", ".join(row["scripts"]) or "缺失或未解析"), escape("\n".join(events))]
        rows.append("<tr>" + asset_cell(row["asset"]) + "".join("<td>" + v + "</td>" for v in cells) + "</tr>")
    for i in data["prefab_instances"]:
        rows.append("<tr>" + asset_cell(i["asset"]) + "<td>" + escape(i["object"]) +
                    "</td><td>" + (prefab_links(i["prefabs"]) or escape(i["guid"])) + "</td><td></td><td></td></tr>")
    for path in sorted(set(data["documents"]) - assets):
        rows.append("<tr>" + asset_cell(path) + '<td colspan="4">无已索引的脚本组件</td></tr>')
    (output / "scene-index.html").write_text('<!doctype html><meta charset="utf-8"><title>场景索引</title>'
        '<style>body{font:15px system-ui}td,th{padding:.4em;text-align:left;border:1px solid #ccc;white-space:pre-line}</style>'
        '<h1>场景与预制体</h1><table><tr><th>资源</th><th>对象</th><th>Prefab 来源</th><th>组件脚本</th><th>序列化事件与方法</th></tr>'
        + "".join(rows) + "</table><p>跳过的二进制资源：" + escape(", ".join(data["skipped_binary"]) or "无") + "</p>", "utf8")

