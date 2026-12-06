"""Section-independent Android ARM64 image loading. All lookups use link-time VAs."""

import re
import struct
from collections import Counter

from static._elf import load_segments

from .lift import Unsupported


def require(test, reason):
    if not test:
        raise Unsupported(reason)


def sleb(buf, pos):
    n = 0
    for shift in range(0, 70, 7):
        require(pos < len(buf), "Truncated LEB128")
        t = buf[pos]
        pos += 1
        n |= (t & 127) << shift
        if not t & 128:
            return (n - (1 << (shift + 7)) if t & 64 else n), pos
    raise Unsupported("LEB128 overflow")


def packed_rela(buf):
    """Android APS2 grouped RELA. Reject corrupt lengths and unsupported flag sets."""
    require(bytes(buf[:4]) == b"APS2", "Bad Android packed relocations")
    left, pos = sleb(buf, 4)
    offset, pos = sleb(buf, pos)
    require(0 <= left <= 4000000, "Invalid relocation count")
    addend = 0
    while left:
        n, pos = sleb(buf, pos)
        flags, pos = sleb(buf, pos)
        require(0 < n <= left and 0 <= flags <= 15 and (not flags & 4 or flags & 8), "Bad APS2 group")
        if flags & 2:
            delta, pos = sleb(buf, pos)
        if flags & 1:
            tag, pos = sleb(buf, pos)
        if flags & 4:
            step, pos = sleb(buf, pos)
        for _ in range(n):
            if not flags & 2:
                delta, pos = sleb(buf, pos)
            offset += delta
            if not flags & 1:
                tag, pos = sleb(buf, pos)
            if flags & 8:
                if not flags & 4:
                    step, pos = sleb(buf, pos)
                addend += step
            else:
                addend = 0
            require(offset >= 0 and tag >= 0, "Negative relocation")
            yield offset, tag, addend
        left -= n
    require(pos == len(buf), "Trailing APS2 bytes")


def relr_words(words):
    cursor = None
    for word in words:
        if not word & 1:
            require(word % 8 == 0, "Unaligned RELR address")
            yield word
            cursor = word + 8
        else:
            require(cursor is not None, "RELR bitmap without base")
            bitmap = word >> 1
            while bitmap:
                bit = bitmap & -bitmap
                yield cursor + 8 * (bit.bit_length() - 1)
                bitmap ^= bit
            cursor += 504


def stub_slot(pc, words):
    # AArch64 linker veneer: adrp x16; ldr x17,[x16,...]; add x16,...; [autia1716]; br x17.
    a, b, c = words
    if a & 0x9F00001F != 0x90000010 or b & 0xFFC003FF != 0xF9400211 or c & 0xFFC003FF != 0x91000210:
        return None
    pages = ((a >> 29) & 3) | (((a >> 5) & 0x7FFFF) << 2)
    if pages & (1 << 20):
        pages -= 1 << 21
    offset = ((b >> 10) & 4095) * 8
    if ((c >> 10) & 4095) != offset:
        return None
    return (pc & ~4095) + (pages << 12) + offset


class RuntimeELF:
    def __init__(self, b):
        require(len(b) >= 64 and b[:6] == b"\x7fELF\x02\x01", "Expected ELF64 little-endian")
        self.b = b
        self.phoff = struct.unpack_from("<Q", b, 32)[0]
        stride, n = struct.unpack_from("<HH", b, 54)
        require(
            stride >= 56 and 0 < n <= 4096 and self.phoff + n * stride <= len(b),
            "Invalid program header table",
        )
        self.ph = [struct.unpack_from("<II6Q", b, self.phoff + i * stride) for i in range(n)]
        for h in self.ph:
            require(h[2] + h[5] <= len(b), "Truncated program segment")
        self.elf = load_segments(b)
        require(self.elf["machine"] == 183, "ARM64 only")
        self.loads = self.elf["segments"]
        require(all(s["filesz"] <= s["memsz"] for s in self.loads), "Invalid PT_LOAD size")
        self.rx = [(s["vaddr"], s["vaddr"] + s["filesz"]) for s in self.loads if s["flags"] & 1]
        self.symbols = {}
        self.extents = {}
        self.sources = {}
        self.conflicts = set()
        self.slots = {}
        self.plt = {}
        self.relocations = {}
        self.warnings = []
        self.stats = Counter()
        self.section_symbols()
        self.dynamic()
        self.unwind()

    def offset(self, addr, size=1):
        for s in self.loads:
            if size >= 0 and s["vaddr"] <= addr and addr + size <= s["vaddr"] + s["filesz"]:
                return s["offset"] + addr - s["vaddr"]
        raise Unsupported(f"Out-of-range VA {addr:#x} (+{size})")

    def span(self, addr, n):
        i = self.offset(addr, n)
        return memoryview(self.b)[i : i + n]

    def executable(self, addr, size):
        return (
            addr % 4 == 0
            and size % 4 == 0
            and 0 < size <= 1048576
            and any(lo <= addr and addr + size <= hi for lo, hi in self.rx)
        )

    def add_extent(self, a, n, source):
        if not self.executable(a, n):
            return
        if a in self.conflicts:
            return
        if a in self.extents and self.extents[a] != n:
            self.conflicts.add(a)
            self.extents.pop(a)
            self.sources.pop(a)
            return
        self.extents[a] = n
        self.sources.setdefault(a, source)

    def section_symbols(self):
        start = struct.unpack_from("<Q", self.b, 40)[0]
        step, n = struct.unpack_from("<HH", self.b, 58)
        if not start or not n:
            return
        if step < 64 or start + n * step > len(self.b):
            self.warnings.append("Invalid optional section table ignored")
            return
        for j in range(n):
            h = struct.unpack_from("<IIQQQQIIQQ", self.b, start + j * step)
            if h[1] not in (2, 11) or h[9] != 24 or h[5] % 24 or h[4] + h[5] > len(self.b):
                continue
            for _, flags, _, idx, addr, size in struct.iter_unpack(
                "<IBBHQQ", memoryview(self.b)[h[4] : h[4] + h[5]]
            ):
                if flags & 15 == 2 and idx and addr and size:
                    self.add_extent(addr, size, "ELF symbols")

    def dynamic(self):
        entries = {}
        for h in self.ph:
            if h[0] != 2:
                continue
            require(h[5] % 16 == 0, "Invalid PT_DYNAMIC")
            for off in range(h[2], h[2] + h[5], 16):
                k, v = struct.unpack_from("<QQ", self.b, off)
                if not k:
                    break
                entries[k] = v
        require(entries, "Missing PT_DYNAMIC")

        def sym(idx):
            require(entries.get(11, 24) == 24 and 6 in entries, "No usable dynamic symbol table")
            return struct.unpack_from("<IBBHQQ", self.b, self.offset(entries[6] + idx * 24, 24))

        def name(idx):
            i = sym(idx)[0]
            require(i < entries.get(10, 0) and 5 in entries, "Invalid dynamic symbol string")
            start = self.offset(entries[5] + i, entries[10] - i)
            end = self.b.find(b"\0", start, start + entries[10] - i)
            require(end >= start, "Missing import terminator")
            return self.b[start:end].decode("utf8", "replace")

        def apply(rows):
            for slot, tag, value in rows:
                kind = tag & 0xFFFFFFFF
                self.stats[f"relocation_{kind}"] += 1
                if kind not in (257, 1025, 1026, 1027):
                    continue
                require(
                    any(s["vaddr"] <= slot and slot + 8 <= s["vaddr"] + s["memsz"] for s in self.loads),
                    "Relocation target outside image",
                )
                if kind == 1026:
                    self.slots[slot] = name(tag >> 32)
                elif kind == 1027:
                    self.relocations[slot] = value
                else:
                    address = sym(tag >> 32)[4]
                    if address:
                        self.relocations[slot] = address + value

        for key, length in ((7, 8), (23, 2)):
            if not entries.get(length):
                continue
            require(
                key in entries and entries[length] % 24 == 0 and entries.get(9, 24) == 24, "Bad RELA table"
            )
            if key == 23:
                require(entries.get(20, 7) == 7, "Only RELA PLT supported")
            apply(struct.iter_unpack("<QQq", self.span(entries[key], entries[length])))
        if entries.get(0x60000012):
            apply(packed_rela(self.span(entries[0x60000011], entries[0x60000012])))
        for base, size in ((36, 35), (0x6FFFE000, 0x6FFFE001)):
            if not entries.get(size):
                continue
            require(entries[size] % 8 == 0 and base in entries, "Bad RELR table")
            words = (x[0] for x in struct.iter_unpack("<Q", self.span(entries[base], entries[size])))
            for slot in relr_words(words):
                # At link base zero the in-place addend is already the correct link VA.
                self.relocations[slot] = struct.unpack_from("<Q", self.b, self.offset(slot, 8))[0]
                self.stats["relr"] += 1
        for lo, hi in self.rx:
            start = self.offset(lo, hi - lo)
            for hit in re.finditer(b"\x20\x02\x1f\xd6", memoryview(self.b)[start : start + hi - lo]):
                i = hit.start()
                if i < 12 or i % 4:
                    continue
                pos = i - 12
                if pos >= 4 and self.b[start + i - 4 : start + i] == b"\x9f\x21\x03\xd5":
                    pos -= 4
                slot = stub_slot(lo + pos, struct.unpack_from("<III", self.b, start + pos))
                if slot not in self.slots:
                    continue
                self.plt[lo + pos] = self.slots[slot]
                if pos >= 4 and self.b[start + pos - 4 : start + pos] == b"\x5f\x24\x03\xd5":
                    self.plt[lo + pos - 4] = self.slots[slot]
        if len(self.plt) < len(self.slots):
            self.warnings.append("Some imported calls have no recognized PLT stub")

    def unwind(self):
        # Android clang/lld: pcrel signed 32-bit FDE start, unsigned 32-bit range.
        accepted = set()
        for h in self.ph:
            if h[0] != 0x6474E550:
                continue
            start = h[2]
            if h[5] < 12 or self.b[start : start + 4] != b"\x01\x1b\x03\x3b":
                self.warnings.append("Unrecognized unwind index encoding")
                continue
            count = struct.unpack_from("<I", self.b, start + 8)[0]
            require(count * 8 + 12 <= h[5], "Truncated unwind index")
            for a, f in struct.iter_unpack("<ii", memoryview(self.b)[start + 12 : start + 12 + 8 * count]):
                pc, frame = h[3] + a, h[3] + f
                try:
                    off = self.offset(frame, 16)
                    size, cie, delta, extent = struct.unpack_from("<IIiI", self.b, off)
                    if size < 12 or not cie or frame + 8 + delta != pc:
                        continue
                    self.offset(frame, size + 4)
                    ciepos = self.offset(frame + 4 - cie, 9)
                    if self.b[ciepos + 4 : ciepos + 9] != b"\0\0\0\0\x01":
                        continue
                    if not self.executable(pc, extent):
                        continue
                except Unsupported:
                    continue
                self.add_extent(pc, extent, "GNU EH index")
                accepted.add(pc)
        self.stats["eh_index_entries"] = len(accepted)
        if accepted:
            return
        # The index may be removed while its .eh_frame records survive. Accept only a
        # whole linked chain of FDEs pointing back to a supported, read-only CIE.
        for seg in self.loads:
            if seg["flags"] != 4:
                continue
            start = seg["offset"]
            end = start + seg["filesz"]
            for hit in re.finditer(rb"\0\0\0\0\x01z(?:PL)?R\0", memoryview(self.b)[start:end]):
                p = start + hit.start() - 4
                if p < start or p % 4:
                    continue
                length = struct.unpack_from("<I", self.b, p)[0]
                if not 12 <= length <= 256 or p + 4 + length > end:
                    continue
                z = self.b.find(b"\0", p + 9, p + 4 + length)
                if z < 0 or self.b[z + 1 : z + 4] != b"\x01\x7c\x1e":
                    continue
                aug = self.b[z + 4] if z + 4 < p + 4 + length else 0
                if not aug or z + 4 + aug >= p + 4 + length or self.b[z + 4 + aug] != 0x1B:
                    continue
                j = p + 4 + length
                found = []
                while j + 16 <= end:
                    n, back, delta, extent = struct.unpack_from("<IIiI", self.b, j)
                    if n < 12 or j + n + 4 > end or j + 4 - back != p:
                        break
                    pc = seg["vaddr"] + j - start + 8 + delta
                    if self.executable(pc, extent):
                        found.append((pc, extent))
                    j += 4 + n
                if len(found) >= 3:
                    for pc, size in found:
                        self.add_extent(pc, size, "linked FDE")
        self.stats["scanned_fdes"] = sum(s == "linked FDE" for s in self.sources.values())

    def infer(self, names, md):
        """Last resort: cap a reachable method at its next *distinct* executable entry.
        Provisional boundaries are reported and never promoted to symbol evidence.
        """
        order = sorted(a for a in names if self.executable(a, 4))
        for a, nxt in zip(order, order[1:]):
            if a in self.extents or a in self.conflicts:
                continue
            if not self.executable(a, nxt - a) or nxt - a > 65536:
                continue
            # Reject adjacent-data gaps, including functions whose apparent end is not terminal.
            end = self.offset(nxt - 4, 4)
            last = next(md.disasm(self.b[end : end + 4], nxt - 4, count=1), None)
            if last and last.mnemonic in ("ret", "br", "b", "brk", "bl", "retab", "retaa"):
                self.add_extent(a, nxt - a, "provisional metadata interval")
        if "provisional metadata interval" in self.sources.values():
            self.warnings.append("Inferred function intervals; coverage denominators are provisional")

    def leaf(self, addr, md):
        """Bound a short anonymous runtime thunk ending at a return, not an arbitrary gap."""
        if addr in self.extents:
            return True
        if addr in self.conflicts or not self.executable(addr, 128):
            return False
        start = self.offset(addr, 128)
        targets = []
        for i in md.disasm(self.b[start : start + 128], addr):
            if i.address != addr and i.address in self.extents:
                return False
            if i.mnemonic.startswith(("b.", "cb", "tb")) or i.mnemonic == "b":
                try:
                    targets.append(int(i.op_str.split(", ")[-1].lstrip("#"), 0))
                except ValueError:
                    return False
            if i.mnemonic in ("br", "blr", "brk"):
                return False
            if i.mnemonic == "ret":
                if any(t < addr or t > i.address for t in targets):
                    return False
                self.add_extent(addr, i.address + 4 - addr, "provisional bounded thunk")
                return True
        return False
