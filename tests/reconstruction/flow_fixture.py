"""Link named self-fixture test methods to known ARM64 control-flow examples."""

import argparse
import hashlib
import re
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    tools = args.ndk.resolve() / "toolchains/llvm/prebuilt/windows-x86_64/bin"
    src = ROOT / "out/multi-r3/o"
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    decl = subprocess.check_output([tools / "llvm-nm.exe", src / "GameCode_CodeGen.c.o"], text=True)
    flags = []
    for name in ("Offset", "Total", "Bonus", "Max"):
        (sym,) = re.findall(r"\b(Rewards_" + name + r"_m[A-F0-9]+)", decl)
        flags.append("-Wl,--wrap=" + sym)
        flags.append("-Wl,--defsym=__wrap_" + sym + "=" + name.lower() + "_case")
    (out / "private.map").write_text("{ local: *; };", "ascii")
    subprocess.run(
        [
            tools / "clang++.exe",
            "--target=aarch64-linux-android24",
            "-shared",
            "-nostdlib",
            "-Wl,--unresolved-symbols=ignore-all",
            "-Wl,-Bsymbolic",
            "-Wl,--strip-all",
            "-Wl,--version-script=" + str(out / "private.map"),
            *flags,
            *sorted(src.glob("*.o")),
            Path(__file__).with_name("ControlFlow.S"),
            "-o",
            out / "test.so",
        ],
        check=True,
    )
    data = bytearray((out / "test.so").read_bytes())
    start = struct.unpack_from("<Q", data, 32)[0]
    stride, n = struct.unpack_from("<HH", data, 54)
    end = max(h[2] + h[5] for h in (struct.unpack_from("<II6Q", data, start + i * stride) for i in range(n)))
    struct.pack_into("<Q", data, 40, 0)
    struct.pack_into("<HHH", data, 58, 0, 0, 0)
    (out / "combined.so").write_bytes(data[:end])
    print(hashlib.sha256(data[:end]).hexdigest())


if __name__ == "__main__":
    main()
