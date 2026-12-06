"""Exercise independent clean two-input runs, then compare results by token. Never feed control answers into recovery."""
from pathlib import Path
import argparse
import json
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]


def run(out,unity,variants,flow,editor):
    out.mkdir(parents=True,exist_ok=False)
    def call(*args):
        proc=subprocess.run([sys.executable,str(ROOT/"tool.py"),"reconstruct",*map(str,args)],
                            cwd=ROOT,capture_output=True,timeout=460,text=True,errors="replace")
        if proc.returncode:
            raise RuntimeError(f"failed {args}: {proc.stdout[-600:]} {proc.stderr[-600:]}")
    def read(p):
        return json.loads(p.read_bytes())
    matrix=[]
    baseline=None
    plain=ROOT/"out/pair-only-v1/input/libil2cpp.so"
    for name,file,meta in [
        ("baseline",plain,"global-metadata.dat"),("strip",variants/"stripped.so","global-metadata.dat"),
        ("hidden",variants/"hidden.so","global-metadata.dat"),("sectionless",variants/"sectionless.so","global-metadata.dat"),
        ("no_index",variants/"no-index.so","masked.dat"),("no_frames",variants/"no-frames.so","masked.dat"),
        ("combined",flow/"combined.so","masked.dat")]:
        d=out/name
        args=["pair","--binary",file,"--metadata",variants/meta,"--verify","--unity",unity,"--out",d]
        if name=="combined":
            args.append("--negative-controls")
            if editor:args.append("--editor-check")
        call(*args)
        status=read(d/"pair.json")
        mapping=read(d/"native-map.json")
        entries=read(d/"comparisons.json")
        values={(x["token"],tuple(t["args"])):t["native"] for x in entries for t in x["cases"]}
        if baseline is None:baseline=values
        if status["status"]!="sample_match" or len(entries)!=19 or len(values)!=431 or values!=baseline:
            raise ValueError("Different or incomplete observations: "+name)
        if list(d.rglob("*.dll")):raise ValueError("Unexpected generated DLL")
        matrix.append(dict(case=name,summary=status["summary"],inputs=status["inputs"],
                           sizes=mapping["sizes"],warnings=mapping["warnings"],
                           matched_control=len(values),roles=sum(r["status"]=="inferred" for r in mapping["structures"])))
        print(name,status["summary"],flush=True)
        (out/"matrix.json").write_text(json.dumps(matrix,indent=2),"utf8")
    controls=None
    for label,elf,meta in [("regular",plain,"global-metadata.dat"),("obfuscated",flow/"combined.so","masked.dat")]:
        case=out/label
        call("run","--case",case,"--binary",elf,"--metadata",variants/meta,"--assembly","GameCode",
             "--limit","20","--symbolic","--suite",ROOT/"tests/reconstruction/vectors.json")
        root=case/"reconstruction"
        tokens={x["id"]:x["token"] for x in map(json.loads,(root/"methods.jsonl").read_text("utf8").splitlines()) if x["selected"]}
        rows=read(root/"verification.json")
        frozen={(tokens[x["method"]],tuple(c["args"])):c["expected"] for x in rows for c in x["cases"]}
        if controls is None:controls=frozen
        if len(frozen)!=219 or controls!=frozen or not all(r["passed"] for r in rows):
            raise ValueError("Symbolic output disagrees with independent baseline")
        print(label,"219 matched native inputs",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for arg in ("unity","out","variants","flow"):parser.add_argument("--"+arg,type=Path,required=True)
    parser.add_argument("--editor-check",action="store_true")
    a=parser.parse_args()
    run(a.out.resolve(),a.unity.resolve(),a.variants.resolve(),a.flow.resolve(),a.editor_check)
