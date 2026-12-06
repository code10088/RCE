"""Execute bounded ARM64 leaves with a private object, vtable and stack for each case."""

import struct

from static._elf import rva_to_offset

from .lift import Unsupported

OBJ = 0x700000000000
CLASS = OBJ + 0x20000000
STACK = CLASS + 0x6000
END = CLASS + 0x9000


def native(blob, elf, cfgs, inputs, fields=(), dispatch=None, wide=False, pointers=None):
    from unicorn import (
        UC_ARCH_ARM64,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MODE_ARM,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        UcError,
    )
    from unicorn import arm64_const as a

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    allowed = {i["address"] for cfg in cfgs for b in cfg["blocks"] for i in b["instructions"]}
    for page in {pc & ~4095 for pc in allowed}:
        uc.mem_map(page, 4096, UC_PROT_EXEC | UC_PROT_READ)
    for pc in allowed:
        off = rva_to_offset(elf, pc)
        uc.mem_write(pc, blob[off : off + 4])
    uc.mem_map(STACK - 4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(OBJ, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(CLASS, 4096, UC_PROT_READ)
    uc.mem_write(OBJ, struct.pack("<Q", CLASS))
    if dispatch:
        uc.mem_write(CLASS + dispatch, struct.pack("<QQ", cfgs[1]["start"], 0))
    pointers = pointers or {}
    pages = {off // 4096 for off in [*pointers, *pointers.values(), *[f["offset"] for f in fields]]}
    if not all(0 <= page < 65536 for page in pages):
        raise Unsupported("object outside heap")
    for page in pages - {0}:
        uc.mem_map(OBJ + page * 4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    for k, offset in pointers.items():
        if not 16 <= k % 4096 <= 4088 or offset % 512 != 0:
            raise Unsupported("bad heap layout")
        uc.mem_write(OBJ + k, struct.pack("<Q", OBJ + offset))
    public = {OBJ + k + j for k in pointers for j in range(8)}
    permitted = {OBJ + f["offset"] + j for f in fields for j in range(f["width"])}
    dirty = set()
    trace = []
    writes = []
    reads = []
    violations = []

    def step(cpu, pc, size, _):
        if pc not in allowed:
            violations.append("escaped declared method")
            cpu.emu_stop()
        trace.append(pc)

    def memory(cpu, access, addr, size, value, _):
        from unicorn import UC_MEM_WRITE

        if STACK - 4096 <= addr and addr + size <= STACK:
            if access == UC_MEM_WRITE:
                dirty.update(range(addr, addr + size))
            elif not all(k in dirty for k in range(addr, addr + size)):
                violations.append("uninitialized stack")
            return
        if access != UC_MEM_WRITE and all(k in public for k in range(addr, addr + size)):
            return
        if (
            dispatch
            and access != UC_MEM_WRITE
            and (
                (addr == OBJ and size == 8) or CLASS + dispatch <= addr < addr + size <= CLASS + dispatch + 16
            )
        ):
            reads.append(hex(addr))
            return
        if not all(k in permitted for k in range(addr, addr + size)):
            violations.append("unmodelled object access")
            cpu.emu_stop()
        if access == UC_MEM_WRITE:
            writes.append(dict(pc=hex(cpu.reg_read(a.UC_ARM64_REG_PC)), offset=addr - OBJ, bytes=size))

    uc.hook_add(UC_HOOK_CODE, step)
    uc.hook_add(UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ, memory)
    uc.reg_write(a.UC_ARM64_REG_LR, END)
    uc.reg_write(a.UC_ARM64_REG_SP, STACK)
    clean = uc.context_save()
    result = []
    for test in inputs:
        dirty.clear()
        trace.clear()
        writes.clear()
        reads.clear()
        violations.clear()
        uc.context_restore(clean)
        if fields:
            uc.reg_write(a.UC_ARM64_REG_X0, OBJ)
        for f, x in zip(fields, test["state"]):
            uc.mem_write(OBJ + f["offset"], struct.pack("<i" if f["width"] == 4 else "<B", x))
        for j, x in enumerate(test["args"]):
            uc.reg_write(
                a.UC_ARM64_REG_X0 + j + int(bool(fields)), x & (0xFFFFFFFFFFFFFFFF if wide else 0xFFFFFFFF)
            )
        try:
            uc.emu_start(cfgs[0]["start"], END, timeout=150000, count=2048)
        except UcError as exc:
            raise Unsupported("Unicorn: " + str(exc)) from exc
        if (
            violations
            or uc.reg_read(a.UC_ARM64_REG_PC) != END
            or uc.reg_read(a.UC_ARM64_REG_SP) != STACK
            or (dispatch and cfgs[1]["start"] not in trace)
        ):
            raise Unsupported("incomparable execution: " + str(violations))
        val = uc.reg_read(a.UC_ARM64_REG_X0)
        if not wide:
            val = (val + 2**31) % 2**32 - 2**31
        obj = [
            int.from_bytes(uc.mem_read(OBJ + f["offset"], f["width"]), "little", signed=f["width"] == 4)
            for f in fields
        ]
        result.append(
            dict(
                value=val,
                state=obj,
                writes=writes.copy(),
                reads=reads.copy(),
                trace=[hex(pc) for pc in trace],
            )
        )
    return result
