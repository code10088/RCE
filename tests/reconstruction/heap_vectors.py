"""Generate bounded test data without expanding every root-to-node path."""

import argparse
import json
from pathlib import Path


def scenario(size, shared):
    nodes = {str(i): dict(type="Stress.Node", refs={"Next": str((i + 1) % size)}) for i in range(size)}
    tail = str(16 % size)
    other = tail if shared else "0"
    nodes["0"]["refs"]["Other"] = other
    cases = []
    for amount in (0, -1, 17, 2147483647):
        values = {k: {"Value": int(k)} for k in {tail, other}}
        cases.append(dict(args=[amount], values=values))
    return dict(root="0", nodes=nodes, cases=cases)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    scenarios = [scenario(n, flag) for n in (1, 2, 17, 257, 4096, 32768) for flag in (False, True)]
    args.out.write_text(
        json.dumps(
            dict(
                methods=[
                    dict(name="Stress.Node$$Transfer", label="Transfer", kind="heap", scenarios=scenarios)
                ]
            )
        ),
        "utf8",
    )
