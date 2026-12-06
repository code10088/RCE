"""Build destructive-layout tests on disposable copies of the repository self-fixture only."""

import argparse
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from reconstruction.pair import SELF_FIXTURE
from reconstruction.store import save, sha


def masked_fixture(data):
    # Change only GameCode identifiers. Appending an independent heap avoids changing
    # shared framework strings, literal IDs, method tokens, signatures and offsets.
    blob = bytearray(data)
    h = struct.unpack_from("<64I", blob)
    if h[1] != 31 or hashlib.sha256(blob).hexdigest() != SELF_FIXTURE["metadata"]:
        raise ValueError("Expected the registered local v31 fixture")
    heap = bytearray(blob[h[6] : h[6] + h[7]])
    totals = {}

    def mask(k, tag):
        idx = struct.unpack_from("<I", blob, k)[0]
        orig = heap[idx : heap.index(0, idx)]
        if orig in (b".ctor", b".cctor", b"<Module>", b""):
            return
        label = tag + hashlib.sha256(str(k).encode() + orig).hexdigest()[:9]
        struct.pack_into("<I", blob, k, len(heap))
        heap.extend(label.encode() + b"\0")
        totals[tag] = totals.get(tag, 0) + 1

    for pos in range(h[42], h[42] + h[43], 40):
        img, _, start, count = struct.unpack_from("<4I", blob, pos)
        if heap[img : heap.index(0, img)] != b"GameCode.dll":
            continue
        for i in range(start, start + count):
            offset = h[40] + i * 88
            t = struct.unpack_from("<16i8HII", blob, offset)
            mask(offset, "T")
            for j in range(t[8], t[8] + t[18]):
                mask(h[24] + 12 * j, "F")
            for j in range(t[9], t[9] + t[16]):
                m = h[12] + 36 * j
                mask(m, "M")
                fields = struct.unpack_from("<7i4H", blob, m)
                for a in range(fields[4], fields[4] + fields[-1]):
                    mask(h[22] + 12 * a, "P")
    struct.pack_into("<II", blob, 24, len(blob), len(heap))
    blob.extend(heap)
    return blob, totals


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--ndk", type=Path, required=True)
    args = p.parse_args()
    tools = args.ndk.resolve() / "toolchains/llvm/prebuilt/windows-x86_64/bin"
    d = args.out.resolve()
    d.mkdir(parents=True, exist_ok=False)
    source = ROOT / "out/pair-only-v1/input"
    elf = source / "libil2cpp.so"
    if sha(elf) != SELF_FIXTURE["binary"]:
        raise ValueError("Expected local fixture ELF")
    meta = (source / "global-metadata.dat").read_bytes()
    masked, counts = masked_fixture(meta)
    (d / "masked.dat").write_bytes(masked)
    (d / "global-metadata.dat").write_bytes(meta)
    (d / "local.map").write_text("{ local: *; };", encoding="ascii")
    subprocess.run([tools / "llvm-strip.exe", "--strip-all", elf, "-o", d / "stripped.so"], check=True)
    objects = sorted((ROOT / "out/multi-r3/o").glob("*.o"))
    if not objects:
        raise ValueError("First build the advanced fixture")
    subprocess.run(
        [
            tools / "clang++.exe",
            "--target=aarch64-linux-android24",
            "-shared",
            "-nostdlib",
            "-Wl,--unresolved-symbols=ignore-all",
            "-Wl,-Bsymbolic",
            "-Wl,--version-script=" + str(d / "local.map"),
            "-Wl,--strip-all",
            *objects,
            "-o",
            d / "hidden.so",
        ],
        check=True,
    )
    b = bytearray((d / "hidden.so").read_bytes())
    struct.pack_into("<Q", b, 40, 0)
    struct.pack_into("<HHH", b, 58, 0, 0, 0)
    off = struct.unpack_from("<Q", b, 32)[0]
    stride, n = struct.unpack_from("<HH", b, 54)
    headers = [struct.unpack_from("<II6Q", b, off + i * stride) for i in range(n)]
    end = max(h[2] + h[5] for h in headers)
    b = b[:end]
    (d / "sectionless.so").write_bytes(b)
    for i, h in enumerate(headers):
        if h[0] == 0x6474E550:
            struct.pack_into("<I", b, off + i * stride, 0)
    (d / "no-index.so").write_bytes(b)
    # Remove the read-only unwind records from the inspection copy, keeping load segments intact.
    original = (d / "hidden.so").read_bytes()
    sh = struct.unpack_from("<Q", original, 40)[0]
    stride, n, table = struct.unpack_from("<HHH", original, 58)

    def section(i):
        return struct.unpack_from("<IIQQQQIIQQ", original, sh + i * stride)

    strings = section(table)[4]
    for i in range(n):
        row = section(i)
        start = strings + row[0]
        if original[start : original.index(0, start)] in (b".eh_frame_hdr", b".eh_frame"):
            b[row[4] : row[4] + row[5]] = bytes(row[5])
    (d / "no-frames.so").write_bytes(b)
    report = dict(
        identifiers=counts, sha256={p.name: sha(p) for p in d.iterdir() if p.suffix in (".so", ".dat")}
    )
    save(d / "fixture.json", report)
    print(report)


if __name__ == "__main__":
    main()
