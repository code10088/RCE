"""Bounded ARM64 control-flow recovery from IL2CPP virtual addresses. No target execution."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import sys

if __package__:
    from . import _elf, trusted
else:
    import _elf, trusted


def number(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def method(md, code, start, names, labels):
    """Walk reachable instructions, splitting paths at branches and actual jump targets."""
    from capstone.arm64 import ARM64_OP_IMM
    end = start + len(code)
    pending, decoded, leaders = [start], {}, {start}
    calls, issues = [], set()
    while pending:
        pc = pending.pop()
        if pc in decoded:
            continue
        if not (start <= pc < end) or pc % 4:
            issues.add(f"edge outside analysis window: {pc:#x}")
            continue
        ins = next(md.disasm(code[pc-start:pc-start+4], pc, count=1), None)
        if not ins:
            issues.add(f"undecodable instruction: {pc:#x}")
            continue
        op, operands = ins.mnemonic, ins.operands
        target = operands[-1].imm if operands and operands[-1].type == ARM64_OP_IMM else None
        nxt = [pc + 4]
        text = op + " " + ins.op_str
        if op in ("bl", "blr"):
            label = names.get(target, [])
            calls.append(dict(at=pc, target=target, methods=label, operand=ins.op_str))
            text = "call " + (" | ".join(label) if label else ins.op_str)
        elif op in ("ret", "retaa", "retab", "brk", "udf"):
            nxt = []
            text = "return" if op.startswith("ret") else text
        elif op == "br":
            issues.add(f"indirect jump: {pc:#x}")
            nxt = []
        elif op == "b" or op.startswith("b.") or op in ("cbz", "cbnz", "tbz", "tbnz"):
            if target is None:
                issues.add(f"unresolved branch: {pc:#x}")
                nxt = []
            elif op == "b" and target in names and target != start:
                calls.append(dict(at=pc, target=target, methods=names[target], tail=True))
                text, nxt = "tailcall " + " | ".join(names[target]), []
            else:
                nxt = [target] if op == "b" else [target, pc + 4]
                leaders.update(nxt)
                if op.startswith("b."):
                    text = f"if flags.{op[2:]} goto L_{target:x}"
                elif op in ("cbz", "cbnz"):
                    cond = "==" if op == "cbz" else "!="
                    text = f"if {ins.op_str.split(',')[0]} {cond} 0 goto L_{target:x}"
        elif op in ("add", "sub", "mul", "and", "orr", "eor") and len(ins.op_str.split(", ")) == 3:
            dst, lhs, rhs = ins.op_str.split(", ")
            sign = {"add": "+", "sub": "-", "mul": "*", "and": "&", "orr": "|", "eor": "^"}[op]
            text = f"{dst} = {lhs} {sign} {rhs}"
        elif op == "mov" and ", " in ins.op_str:
            text = ins.op_str.replace(", ", " = ", 1)
        decoded[pc] = dict(address=pc, asm=(op + " " + ins.op_str).strip(), operation=text, next=nxt)
        pending.extend(nxt)

    blocks = []
    for pc in sorted(decoded):
        if not blocks or pc in leaders or blocks[-1]["successors"] != [pc]:
            blocks.append(dict(start=pc, instructions=[]))
        block = blocks[-1]
        row = decoded[pc]
        block["successors"] = row.pop("next")
        block["instructions"].append(row)
    for block in blocks:
        # Resolve page-relative metadata addresses only across adjacent instructions.
        seq = block["instructions"]
        for prev, cur in zip(seq, seq[1:]):
            page = re.fullmatch(r"adrp (x\d+), #?(0x[0-9a-f]+)", prev["asm"])
            if not page:
                continue
            match = re.fullmatch(r"(?:ldr|add) \w+, \[?" + page[1] + r"(?:, #(0x[\da-f]+|\d+))?\]?", cur["asm"])
            if match:
                address = int(page[2], 16) + int(match[1] or "0", 0)
                if address in labels:
                    cur["metadata"] = labels[address]
    returns = []
    for block in blocks:
        seq = block["instructions"]
        if not seq or seq[-1]["operation"] != "return":
            continue
        # Only summarize immediate, unambiguous local writes. No cross-branch constant propagation.
        last = next((x for x in reversed(seq[:-1]) if not x["asm"].startswith(("ldp x29, x30, [sp", "nop"))), None)
        if last and re.match(r"^[wx]0 = ", last["operation"]):
            returns.append({"at": seq[-1]["address"], "register_value": last["operation"].split(" = ", 1)[1]})
    return dict(start=start, blocks=blocks, calls=calls, issues=sorted(issues),
                return_registers=returns, instructions=len(decoded))


def analyze(binary, symbols, output, pattern, limit, window=16384, native=None):
    import capstone as cs
    if limit < 1 or not 4 <= window <= 1048576:
        raise ValueError("Expected positive method limit and 4..1048576 bytes per method")
    if output.exists() and any(output.iterdir()):
        raise ValueError("Use a fresh output directory")
    blob = binary.read_bytes()
    elf = _elf.load_segments(blob)
    if elf["machine"] != 183 or not elf["little"]:
        raise ValueError("Expected a little-endian ARM64 Android ELF")
    md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    mapping = json.loads(symbols.read_text("utf-8-sig"))
    names, selected, labels = defaultdict(list), {}, {}
    rx = re.compile(pattern)
    for entry in mapping["ScriptMethod"]:
        addr = number(entry["Address"])
        if addr <= 0:
            continue
        names[addr].append(entry["Name"])
        if rx.search(entry["Name"]) and len(selected) < limit:
            selected.setdefault(addr, entry)
    if not selected:
        raise ValueError("No mapped methods match filter")
    for key in ("ScriptString", "ScriptMetadata", "ScriptMetadataMethod"):
        for row in mapping.get(key, []):
            labels[number(row["Address"])] = row.get("Name", row.get("Value"))
    pseudo = {}
    if native:
        for row in json.loads((native / "index.json").read_text("utf8")):
            if row.get("success") and row.get("file"):
                f = (native / row["file"]).resolve()
                if f.is_relative_to(native.resolve()) and f.is_file():
                    pseudo[number(row["address"])] = str(f)
    all_addresses = sorted(names)
    records, failures, lines = [], [], ["ARM64 register-level reconstruction. Not original C#."]
    for addr, entry in selected.items():
        segment = next((s for s in elf["segments"] if s["flags"] & _elf.PF_X and
                        s["vaddr"] <= addr < s["vaddr"] + s["filesz"]), None)
        if not segment or addr % 4:
            failures.append(dict(address=addr, name=entry["Name"], reason="not aligned executable code"))
            continue
        idx = bisect_right(all_addresses, addr)
        end = min(addr + window, segment["vaddr"] + segment["filesz"])
        if idx < len(all_addresses):
            end = min(end, all_addresses[idx])
        offset = segment["offset"] + addr - segment["vaddr"]
        record = method(md, blob[offset:offset+end-addr], addr, names, labels)
        if not record["instructions"]:
            failures.append(dict(address=addr, name=entry["Name"], reason="no decoded instructions"))
            continue
        record.update(names=names[addr], signature=entry.get("Signature"), pseudo_c=pseudo.get(addr))
        records.append(record)
        lines.extend(["", f"{entry['Name']} @ {addr:#x}", entry.get("Signature") or ""])
        for block in record["blocks"]:
            lines.append(f"L_{block['start']:x}:")
            for ins in block["instructions"]:
                lines.append(f"  {ins['address']:#x}  {ins['operation']}  {ins.get('metadata') or ''}")
            lines.append("  -> " + ", ".join(hex(i) for i in block["successors"]))
        for ret in record["return_registers"]:
            lines.append(f"  return register at {ret['at']:#x}: {ret['register_value']}")
        lines.extend(record["issues"])
    output.mkdir(exist_ok=True, parents=True)
    report = dict(binary_sha256=trusted.digest(binary), symbols_sha256=trusted.digest(symbols),
                  methods=records, failures=failures, method_limit=limit, byte_limit=window,
                  scope="Bounded ARM64 paths. Indirect dispatch and unresolved edges require manual review.")
    (output / "logic.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), "utf8")
    (output / "logic.txt").write_text("\n".join(lines), "utf8")
    if not records:
        raise ValueError("No selected method decoded. Verify binary and address mapping")
    print(f"Decoded {len(records)}/{len(selected)} methods, {sum(len(r['calls']) for r in records)} calls.")
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "symbols", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--filter", default=".*")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--window", type=int, default=16384)
    p.add_argument("--native", type=Path, help="Optional RCE native-decompiled directory")
    args = p.parse_args(argv)
    try:
        analyze(args.binary, args.symbols, args.out, args.filter, args.limit, args.window, args.native)
        return 0
    except (OSError, ValueError, ImportError, KeyError, struct.error, re.error) as exc:
        print("[error]", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
