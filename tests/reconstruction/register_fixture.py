"""Compile all generated tables and IL2CPP translation units for static inspection.

No player runtime or Android APK is linked. Runtime imports remain unresolved; only
the closed arithmetic leaves are eligible for Unicorn verification.
"""

import argparse
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--unity", type=Path, required=True)
    p.add_argument("--ndk", type=Path, required=True)
    p.add_argument("--fixture", type=Path, required=True)
    a = p.parse_args()
    il = a.unity.resolve().parent / "Data/il2cpp"
    lib = il / "external/baselib"
    tools = a.ndk.resolve() / "toolchains/llvm/prebuilt/windows-x86_64/bin"
    base = a.fixture.resolve(strict=True)
    out = base / "o"
    out.mkdir()

    def compile_unit(src):
        cpp = src.suffix == ".cpp"
        dst = out / (src.name + ".o")
        args = [
            tools / ("clang++.exe" if cpp else "clang.exe"),
            "--target=aarch64-linux-android24",
            "-std=c++17" if cpp else "-std=c11",
            *(["-DBASELIB_INLINE_NAMESPACE=il2cpp_baselib"] if cpp else []),
            "-Wno-atomic-memory-ordering",
            "-fwrapv",
            "-O2" if src.name == "GameCode.cpp" else "-O0",
            "-fPIC",
            "-DIL2CPP_MONO_DEBUGGER=0",
            "-DIL2CPP_ENABLE_WRITE_BARRIERS=1",
            *[
                "-I" + str(x)
                for x in [
                    il / "libil2cpp",
                    il / "libil2cpp/pch",
                    lib / "Include",
                    lib / "Platforms/Android/Include",
                    base / "cpp",
                ]
            ],
            "-c",
            src,
            "-o",
            dst,
        ]
        subprocess.run(args, timeout=240, check=True)
        return dst

    with ThreadPoolExecutor(4) as pool:
        units = sorted(p for p in (base / "cpp").iterdir() if p.suffix in (".c", ".cpp"))
        objects = list(pool.map(compile_unit, units))
    subprocess.run(
        [
            tools / "clang++.exe",
            "--target=aarch64-linux-android24",
            "-shared",
            "-nostdlib",
            "-Wl,--unresolved-symbols=ignore-all",
            "-Wl,-Bsymbolic",
            *objects,
            "-o",
            base / "registered.so",
        ],
        timeout=180,
        check=True,
    )
    for src, rel in [
        ("registered.so", "lib/arm64-v8a/libil2cpp.so"),
        ("data/Metadata/global-metadata.dat", "assets/bin/Data/Managed/Metadata/global-metadata.dat"),
    ]:
        dest = base / "input" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base / src, dest)
    subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[2] / "static/recover.py"),
            "--input",
            base / "input",
            "--output",
            base / "recovered",
        ],
        check=True,
        timeout=300,
    )


if __name__ == "__main__":
    main()
