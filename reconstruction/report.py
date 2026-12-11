"""Independent denominators: a static project score is not a behavior score."""

from html import escape

from .pipeline import methods
from .store import load, save, write


def report(case, args):
    plan_stamp, doc = case.plan()
    stamp = case.analysis_parent()
    states = {}
    for name in ("analyze", "generate", "verify"):
        try:
            h, record = case.require(name)
        except FileNotFoundError:
            break
        except ValueError:
            if (case.root / (name + ".stage.json")).exists():
                raise
            break
        if name == "verify" and record["inputs"]["suite"] != doc["sources"].get("suite", {}).get("hash"):
            break
        if record["inputs"]["parent"] != stamp:
            break
        stamp = h
        states[name] = record
    ver = {r["method"]: r for r in load(case.root / "verification.json")} if "verify" in states else {}
    records = []
    samples = {}
    totals = dict(
        scope=doc["scope"],
        selected=doc["selected"],
        unique=0,
        lifted=0,
        compiled=0,
        compared=0,
        behavior_pass=0,
        observations=0,
        model_compared=0,
        model_pass=0,
    )
    for m in methods(case):
        if not m["scope"]:
            continue
        totals["unique"] += int(m["unique"])
        if not m["selected"]:
            continue
        mid = m["id"]
        vr = ver.get(mid, {})
        stage = "声明"
        reason = vr.get("reason", "")
        if "analyze" in states:
            ev = load(case.root / "evidence" / (mid + ".json"))
            if ev["issues"]:
                reason = " / ".join(ev["issues"])
            if "ir" in ev:
                totals["lifted"] += 1
                stage = "类型化表达式"
        if "generate" in states and "candidates/" + mid + "/candidate.cs" in states["generate"]["files"]:
            totals["compiled"] += 1
            stage = "独立编译通过"
            code = (case.root / "candidates" / mid / "candidate.cs").read_text("utf8")
            examples = "\n".join(
                str(c["args"]) + " → " + str(c["actual"]) + "  /  " + str(c["expected"])
                for c in vr.get("cases", [])[:16]
            )
            samples[mid] = (
                "<details><summary>" + escape(m["name"]) + "</summary><pre>" + escape(code) + "</pre>"
            )
            if examples:
                samples[mid] += (
                    "<small>输入 → C# 结果 / ARM64 参照</small><pre>" + escape(examples) + "</pre>"
                )
            samples[mid] += "</details>"
        if "cases" in vr:
            totals["compared"] += 1
            totals["observations"] += vr["required"]
            if vr["passed"]:
                totals["behavior_pass"] += 1
                stage = "样本一致"
            else:
                stage = "验证未通过"
                reason = ", ".join(k for k, v in vr["checks"].items() if not v)
        if "alternative_matches" in vr:
            totals["model_compared"] += 1
            totals["model_pass"] += int(vr["alternative_matches"])
        records.append(
            dict(
                id=mid,
                name=m["name"],
                assembly=m["assembly"],
                stage=stage,
                reason=reason,
                matched=vr.get("matched"),
                required=vr.get("required"),
                unique=m["unique"],
            )
        )
    advanced, alignment = None, None
    panel = ""
    if "alignment.json" in states.get("analyze", {}).get("files", {}):
        alignment = load(case.root / "alignment.json")["counts"]
        panel += (
            "<h2>Cpp2IL 地址核验</h2><p>逐条证实虚拟地址误作文件偏移的记录 "
            + str(alignment.get("va_used_as_file_offset", 0))
            + "，未解决冲突 "
            + str(alignment.get("conflict", 0))
            + "。重建依据为 ELF 可执行段中的原始字节。</p>"
        )
    if (case.root / "advanced.stage.json").is_file():
        _, stage = case.require("advanced")
        if stage["inputs"]["parent"] == plan_stamp:
            data = load(case.root / "advanced/transitions.json")
            advanced = data["summary"]
            panel += (
                "<h2>对象、泛型和状态机</h2><p>高级路径单独统计。原生样本一致 "
                + str(advanced["native_verified"])
                + " 项，匹配 "
                + str(advanced["matched_vectors"])
                + " 组。异步候选 "
                + str(advanced["async_candidates"])
                + " 项，尚需独立验证调度与异常。Roslyn 编译"
                + ("通过" if data["compiler"]["ok"] else "未通过")
                + "。</p>"
            )
            panel += "<table><thead><tr><th>目标</th><th>状态</th><th>原生样例数</th></tr></thead><tbody>"
            for item in data["records"]:
                status = {
                    "native_samples_match": "原生样本一致",
                    "async_candidate": "异步候选",
                    "structural_only": "仅结构",
                    "counterexample": "发现反例",
                    "blocked": "已阻止",
                }.get(item["status"], item["status"])
                panel += (
                    "<tr><td><details><summary>"
                    + escape(item["name"])
                    + "</summary><pre>"
                    + escape(item.get("source") or item.get("reason", ""))
                    + "</pre></details></td><td>"
                    + escape(status)
                    + "</td><td>"
                    + str(len(item.get("observations", [])))
                    + "</td></tr>"
                )
            panel += "</tbody></table>"
    save(
        case.root / "report.json",
        dict(
            build=doc["build"],
            pipeline=stamp,
            totals=totals,
            methods=records,
            build_match=doc["build_match"],
            editor_validated=None,
            advanced=advanced,
            alignment=alignment,
        ),
    )
    cards = "".join(
        f"<div>{title}<b>{totals[k]} / {doc['scope']}</b></div>"
        for title, k in [
            ("选中方法", "selected"),
            ("类型化重建", "lifted"),
            ("独立编译", "compiled"),
            ("差分通过", "behavior_pass"),
        ]
    )
    rows = "".join(
        "<tr><td>"
        + samples.get(r["id"], escape(r["name"]))
        + "</td><td>"
        + r["stage"]
        + "</td><td>"
        + (f"{r['matched']} / {r['required']}" if r["required"] else "—")
        + "</td><td>"
        + escape(r["reason"] or "—")
        + "</td></tr>"
        for r in records
    )
    html = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>RCE · 方法重建记录</title><style>body{{max-width:1080px;margin:36px auto;padding:0 20px;font:15px/1.65 system-ui;color:#16333e;background:#f6f8f7}}
header{{background:#163e44;color:white;padding:22px 30px;border-radius:14px}}h1{{margin:6px 0;font-size:26px}}small{{color:#86e4cd}}
main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-top:18px}}div{{background:#dfeee9;padding:16px;border-radius:10px}}
b{{display:block;font-size:23px}}table{{border-collapse:collapse;background:white;width:100%;font-size:14px}}th,td{{text-align:left;border-bottom:1px solid #e2ebeb;padding:9px 12px;overflow-wrap:anywhere}}th{{background:#e7edeb}}
summary{{cursor:pointer;color:#14624e}}pre{{max-width:540px;white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f6f5;padding:12px}}details small{{color:#48655c}}td:first-child{{font-family:Consolas,monospace}}p{{color:#405a63}}</style>
<header><small>RCE　/　ANDROID ARM64　·　{doc["build"][:16]}</small><h1>方法重建与行为验证</h1>
构建配对{"已核对" if doc["build_match"] else "缺独立配对清单"}　·　全库物理入口 {doc["physical_entries"]}　·　比较用例 {totals["observations"]}</header>
<main>{cards}</main><p>点击已编译的方法名可查看实现和输入样例。分母为冻结范围中从符号表识别出的逻辑方法总数。差分只覆盖列出的样本，不能证明全部输入等价。编译针对受限整型表达式，Unity 试装与原始工程运行需要另行验收。</p>
{panel}<h2>基础整型路径</h2><table><thead><tr><th>方法</th><th>状态</th><th>匹配用例</th><th>阻塞原因</th></tr></thead><tbody>{rows}</tbody></table></html>"""
    write(case.root / "report.html", html)
    print(totals)
    print(case.root / "report.html")
    return 0
