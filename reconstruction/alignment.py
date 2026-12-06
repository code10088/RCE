"""Compare Cpp2IL's display disassembly with ELF executable bytes, retaining both views."""

import re

from static._elf import rva_to_offset


def canonical(text):
    s = text.lower().strip()
    s = re.sub(r"^movz\b", "mov", s)
    s = re.sub(r"\b(?:sp|xzr)\b", "x31", s)
    s = re.sub(r"\bwzr\b", "w31", s)
    s = re.sub(r"\b0x[0-9a-f]+\b", lambda m: str(int(m[0], 16)), s)
    s = re.sub(r"[\s#]", "", s)
    return re.sub(r"\[(x\d+)([+-])", lambda m: "[" + m[1] + "," + ("-" if m[2] == "-" else ""), s)


def reconcile(blob, elf, addr, row):
    """A proven address-space error invalidates the display column, never the ELF."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def dis(off, pc):
        if off < 0 or off + 4 > len(blob):
            return None
        ins = next(md.disasm(blob[off : off + 4], pc, count=1), None)
        return (ins.mnemonic + " " + ins.op_str).strip() if ins else None

    rows = row.get("disassembly", [])
    checks = []
    if not rows:
        # Older observations only carry the first mnemonic. This cannot prove the mapping.
        return dict(
            status="conflict",
            reason="Regenerate observations with reconstruct cpp2il for full instruction checks",
        )
    if len(rows) > 8192 or row.get("truncated"):
        return dict(status="conflict", reason="incomplete disassembly")
    for i, observed in enumerate(rows):
        pc = int(observed["pc"], 0)
        if pc != addr + 4 * i or not any(
            s["flags"] & 1 and s["vaddr"] <= pc and pc + 4 <= s["vaddr"] + s["filesz"]
            for s in elf["segments"]
        ):
            return dict(status="conflict", reason="non-contiguous or non-executable observation")
        off = rva_to_offset(elf, pc)
        good = dis(off, pc)
        wrong = dis(pc, pc)
        if not good:
            return dict(status="conflict", reason="undecodable ELF instruction")
        checks.append(
            dict(
                pc=hex(pc),
                offset=hex(off),
                expected_bytes=blob[off : off + 4].hex(),
                observed=observed["asm"],
                elf=good,
                unmapped=wrong,
                matches_elf=canonical(good) == canonical(observed["asm"]),
                matches_raw=bool(wrong and canonical(wrong) == canonical(observed["asm"])),
            )
        )
    if all(x["matches_elf"] for x in checks):
        state = "aligned"
    elif len(checks) >= 2 and all(x["matches_raw"] and x["offset"] != x["pc"] for x in checks):
        state = "va_used_as_file_offset"
    else:
        state = "conflict"
    return dict(
        status=state,
        checked=len(checks),
        instructions=checks,
        isil_incomplete="NotImplemented" in row.get("isil", ""),
        authority="ELF via PT_LOAD",
        isil_used_for_generation=False,
    )
