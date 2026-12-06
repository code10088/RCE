"""Isolated editor replay of the two repository self-fixtures. Not a general DLL runner."""

import argparse
import json
import shutil
import subprocess
from pathlib import Path

from verify_residual import HERE, digest, record


def run(unity, root):
    status = json.loads((root / "verified.json").read_bytes())
    for group, driver in [("residual", "VerifyResidual"), ("stress", "VerifyStress")]:
        src = root / group
        candidate = src / "managed/lowered.cs"
        # Only the two known self-fixture outputs can enter the editor.
        pins = {
            "residual": "90770650b0d832e288b5660138f027c0a8d3ab4dcd664b133557cee14fb602c1",
            "stress": "647a9e10df6e7d32f2043cdafa254b7f611f37f44148f0822611baf8791019c1",
        }
        if digest(candidate) != pins[group]:
            raise ValueError("Unknown input, refusing to import")
        proj = src / "editor"
        proj.mkdir()
        for d in ("Assets/Editor", "Packages", "ProjectSettings"):
            (proj / d).mkdir(parents=True)
        (proj / "ProjectSettings/ProjectVersion.txt").write_text("m_EditorVersion: 2021.3.45f2\n", "utf8")
        (proj / "Packages/manifest.json").write_text('{"dependencies":{}}', "utf8")
        shutil.copyfile(candidate, proj / "Assets/Recovered.cs")
        shutil.copyfile(HERE / (driver + ".cs"), proj / "Assets/Editor" / (driver + ".cs"))
        (proj / "Assets/Editor/EditorReplay.cs").write_text(
            """
using System;
using System.IO;
public static class EditorReplay {
    public static void Run() {
        var original=Console.Out;
        using(var buffer=new StringWriter()) {
            try {Console.SetOut(buffer); DRIVER.Main();}
            finally {Console.SetOut(original);}
            File.WriteAllText("observations.tsv",buffer.ToString());
        }
        UnityEngine.Debug.Log("RCE_EDITOR_REPLAY_OK");
    }
}
""".replace("DRIVER", driver),
            "utf8",
        )
        log = src / "editor.log"
        subprocess.run(
            [
                str(unity),
                "-batchmode",
                "-quit",
                "-nographics",
                "-projectPath",
                str(proj),
                "-executeMethod",
                "EditorReplay.Run",
                "-logFile",
                str(log),
            ],
            timeout=360,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=True,
        )
        ref = record((src / "original/observations.tsv").read_text("utf-8-sig"))
        actual = record((proj / "observations.tsv").read_text("utf-8-sig"))
        if (
            not actual
            or ref != actual
            or "RCE_EDITOR_REPLAY_OK" not in log.read_text("utf8", errors="replace")
        ):
            raise ValueError("Unity replay mismatch: " + group)
        print(group, "Unity editor verified", status[group]["comparisons"], flush=True)
        status[group]["editor"] = True
        (root / "editor-verified.json").write_text(json.dumps(status, indent=2), "utf8")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--unity", type=Path, required=True)
    p.add_argument("--results", type=Path, required=True)
    args = p.parse_args()
    run(args.unity, args.results.resolve())
