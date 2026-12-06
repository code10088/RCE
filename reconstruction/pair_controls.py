"""Independent negative controls and disposable editor run for the built-in native fixture."""

import subprocess
import tempfile
from pathlib import Path

from .pair_codegen import require
from .store import save, sha, write


def mutate(source, role):
    kind = role["kind"]
    before = role["source"]
    if kind in ("constructor", "cursor_ctor"):
        after = before.replace("{ }", "{ throw new InvalidOperationException(); }")
        fault = "throw on construction"
    elif kind in ("typed_current", "boxed_current"):
        after = before.replace("return current;", "return unchecked(current + 1);")
        fault = "shift the current value"
    elif kind in ("plain_enum", "generic_enum"):
        after = before.replace("ref state, 0,", "ref state, 1,")
        fault = "store the wrong resume state"
    elif kind == "dispose":
        after = before.replace("disposing = true;", "disposing = false;")
        fault = "omit the disposal flag"
    elif kind == "reset":
        after = before.replace("NotSupportedException", "InvalidOperationException")
        fault = "change exception type"
    elif kind == "setter":
        after = before.replace("builder.SetStateMachine(machine);", "return;")
        fault = "ignore registration"
    elif kind == "iterator_factory":
        after = before.replace("seed=value", "seed=unchecked(value+1)")
        fault = "change captured seed"
    elif kind == "async_entry":
        after = before.replace("value=value", "value=unchecked(value+1)")
        fault = "capture the wrong argument"
    elif kind.startswith("select_"):
        after = before.replace("(first,a,b)", "(!first,a,b)")
        fault = "invert selector"
    else:
        raise ValueError("No negative control for " + kind)
    start = (
        source.index("public struct " + role["machine"] + " : IAsyncStateMachine {")
        if kind == "setter"
        else 0
    )
    pos = source.index(before, start)
    require(after != before, "Mutation failed")
    return source[:pos] + after + source[pos + len(before) :], fault


def negatives(family, entries, source, harness, unity, out):
    from .pair import compiled

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for index, entry in enumerate(entries):
            role = family.roles[entry["name"]]
            changed, fault = mutate(source, role)
            requests = "".join(
                c["id"] + " " + str(index) + " " + " ".join(map(str, c["args"])) + "\n"
                for c in entry["cases"]
            )
            actual = compiled(changed, harness, requests, unity, Path(tmp))
            expected = {c["id"]: c["native"] for c in entry["cases"] if "native" in c}
            require(set(actual) == set(expected), "Incomplete negative control")
            caught = [i for i in expected if actual[i] != expected[i]]
            first = caught[0] if caught else None
            rows.append(
                dict(
                    name=entry["name"],
                    fault=fault,
                    detected=bool(caught),
                    different=len(caught),
                    case=first,
                    reference=expected.get(first),
                    mutated=actual.get(first),
                )
            )
    save(out / "negative-controls.json", rows)
    return sum(r["detected"] for r in rows)


def editor(unity, source, harness, requests, entries, out):
    # Editor helper processes may briefly keep the temp root open after exit on Windows.
    # Keep all verification and marker checks strict; a locked temp directory is not a failed comparison.
    with tempfile.TemporaryDirectory(prefix="RcePair-", ignore_cleanup_errors=True) as temp:
        root = Path(temp)
        write(root / "Assets/Recovered.cs", source)
        write(root / "Assets/Probe.cs", harness)
        write(root / "vectors.txt", requests)
        write(root / "ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 2021.3.45f2\n")
        save(root / "Packages/manifest.json", dict(dependencies={}))
        write(
            root / "Assets/Editor/ReplayPair.cs",
            r"""
using System;
using System.IO;
public static class ReplayPair {
    public static void Run() {
        var input=Console.In;
        var output=Console.Out;
        using(var reader=new StringReader(File.ReadAllText("vectors.txt")))
        using(var capture=new StringWriter()) {
            try { Console.SetIn(reader); Console.SetOut(capture); CandidateProbe.Main(); }
            finally { Console.SetIn(input); Console.SetOut(output); }
            File.WriteAllText("observations.tsv",capture.ToString());
            UnityEngine.Debug.Log("RCE_PAIR_REPLAY_OK");
        }
    }
}
""",
        )
        log = out / "editor.log"
        subprocess.run(
            [
                str(unity.resolve()),
                "-batchmode",
                "-quit",
                "-nographics",
                "-projectPath",
                str(root),
                "-executeMethod",
                "ReplayPair.Run",
                "-logFile",
                str(log.resolve()),
            ],
            timeout=360,
            check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        require("RCE_PAIR_REPLAY_OK" in log.read_text("utf8", errors="replace"), "Missing editor marker")
        rows = [
            x.split("\t", 1) for x in (root / "observations.tsv").read_text("utf-8-sig").splitlines() if x
        ]
        info = dict(rows)
        expected = {c["id"]: c["native"] for m in entries for c in m["cases"] if "native" in c}
        require(len(rows) == len(info) and set(info) == set(expected), "Incomplete editor results")
        record = dict(
            compiler_input=sha(out / "Recovered.cs"),
            values=info,
            matches=sum(expected[i] == info[i] for i in info),
            count=len(rows),
        )
        save(out / "editor.json", record)
        return record["matches"]
