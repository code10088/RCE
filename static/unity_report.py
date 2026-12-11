"""A reproducible static integrity score. Unknown checks carry no points or denominator."""
import json
from pathlib import Path
from html import escape

if __package__:
    from .trusted import digest
else:
    from trusted import digest


def score(info, links, catalog):
    checks = {}

    def ratio(key, weight, total, failures):
        checks[key] = dict(weight=weight, total=total, failed=failures,
                           fraction=max(0, 1 - failures / total) if total else None)

    ratio("asset_meta", 20, info["files"], len(info["missing_meta"]))
    ratio("unique_guids", 10, info["guid_count"], len(info["duplicate_guids"]))
    ratio("yaml_references", 25, info["reference_count"], len(info["unresolved_guids"]))
    ratio("script_references", 25, links["scanned"], links["unresolved"])
    ratio("addressables", 20, len(catalog["bundles"]), catalog["unresolved"])
    weight = sum(v["weight"] for v in checks.values() if v["total"])
    points = sum(v["weight"] * (v["fraction"] or 0) for v in checks.values())
    return dict(static_integrity=round(100 * points / weight, 1) if weight else None,
                evaluated_weight=weight, checks=checks,
                scope="Inspected references only. Not source recovery, editor import or gameplay coverage.")


def publish(project, output, report, links, catalog):
    integrity = score(report["inventory"], links, catalog)
    report["score"] = integrity
    for name, doc in [("addressables", catalog), ("bindings", links), ("integrity", integrity)]:
        (output / (name + ".json")).write_text(json.dumps(doc, ensure_ascii=False, indent=2), "utf8")
    with (output / "project.sha256").open("w", encoding="utf8") as f:
        for folder in ("Assets", "Packages", "ProjectSettings"):
            for p in sorted((project / folder).rglob("*")):
                if p.is_file():
                    f.write(f"{digest(p)}  {p.relative_to(project).as_posix()}\n")
    labels = ["资源元数据", "GUID 唯一性", "YAML 外部引用", "脚本引用", "Addressables 包"]
    rows = ""
    for label, stat in zip(labels, integrity["checks"].values()):
        count = stat["total"]
        status = f'{count - stat["failed"]:,} / {count:,}' if count else "未评估"
        rows += f'<tr><td>{label}</td><td>{status}</td><td>{stat["weight"]}</td></tr>'
    warnings = "".join("<li>" + escape(msg) + "</li>" for msg in report["warnings"])
    check = report.get("editor_check", {})
    status = {"passed":"通过", "failed":"失败", "unverified":"未验证", "not_requested":"未验证（未请求）"}.get(check.get("status"), "未验证")
    scene_rows = "".join("<li>" + escape(s["path"]) + " · " + ("已打开" if s["opened"] else "打开失败")
                         + " " + escape(s.get("error") or "") + " " + escape(", ".join(s["missingComponents"])) + "</li>"
                         for s in check.get("scenes", []))
    html = f"""<!doctype html><meta charset="utf-8"><html lang="zh-CN"><title>RCE · 工程检查</title>
<style>body{{font:16px/1.7 system-ui;max-width:850px;margin:3em auto;padding:1em;color:#1b3841}}
table{{width:100%;text-align:left;border-collapse:collapse}}td,th{{border-bottom:1px solid #ddd;padding:.55em}}
strong{{font-size:2em;color:#167563}}p{{overflow-wrap:anywhere}}</style>
<h1>Unity 工程静态检查</h1><p>Unity {escape(report['inventory']['unity_version'])} · {report['inventory']['files']} 个资源 · {len(report['inventory']['scenes'])} 个场景</p>
<strong>{integrity['static_integrity']} / 100</strong>　参与评分的权重为 {integrity['evaluated_weight']} / 100
<p>只对有样本的项目按权重归一化。分数描述可检查的引用，不代表原始源码恢复率、场景完整度或游戏可运行性。</p>
<table><tr><th>检查项</th><th>通过 / 已检查</th><th>权重</th></tr>{rows}</table>
<p>本次补绑 {links['bound']} 个引用，整合 {len(links['assemblies'])} 个托管程序集。详情见 bindings.json 和 addressables.json。</p>
<ul>{warnings}</ul><h2>编辑器验收 · {status}</h2><p>{escape(check.get('reason',''))}</p><ul>{scene_rows}</ul>
<p><a href="scene-index.html">场景与脚本索引</a> · <a href="editor-check.json">验收明细</a>
{(' · <a href="editor.log">编辑器日志</a>' if check.get('log') else '')}</p></html>"""
    (output / "integrity.html").write_text(html, "utf8")
