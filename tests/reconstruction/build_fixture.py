"""Build a small Android IL2CPP translation unit, no APK, player runtime or test answers in script.json."""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from reconstruction.store import save, sha


def run(*args, **kw):
    return subprocess.run([str(x) for x in args], check=True, timeout=300, **kw)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--unity", required=True, type=Path)
    p.add_argument("--ndk", required=True, type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument(
        "--advanced", action="store_true", help="Include object, generic and state-machine samples"
    )
    p.add_argument(
        "--stress", action="store_true", help="Build the separate graph, awaiter and concurrency sample"
    )
    args = p.parse_args()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    u = args.unity.resolve().parent / "Data"
    mono = u / "MonoBleedingEdge"
    il = u / "il2cpp"
    base = il / "external/baselib"
    ndk = args.ndk.resolve() / "toolchains/llvm/prebuilt/windows-x86_64/bin"
    dlls, cpp = dest / "managed", dest / "cpp"
    dlls.mkdir()
    import shutil

    shutil.copyfile(mono / "lib/mono/unityaot-win32/mscorlib.dll", dlls / "mscorlib.dll")
    source = Path(__file__).with_name("Rewards.cs")
    run(
        mono / "bin/mono.exe",
        mono / "lib/mono/4.5/mcs.exe",
        "-target:library",
        "-optimize+",
        "-out:" + str(dlls / "GameCode.dll"),
        source,
        *([source.with_name("Stress.cs")] if args.stress else []),
        *([source.with_name("Advanced.cs")] if args.advanced else []),
    )
    run(
        il / "build/deploy/il2cpp.exe",
        "--convert-to-cpp",
        "--directory=" + str(dlls),
        "--generatedcppdir=" + str(cpp),
        "--data-folder=" + str(dest / "data"),
        "--jobs=4",
        "--dotnetprofile=unityaot-win32",
        "--platform=Android",
        "--architecture=ARM64",
    )
    run(
        ndk / "clang++.exe",
        "--target=aarch64-linux-android24",
        "-std=c++17",
        "-fwrapv",
        "-O2",
        "-shared",
        "-fPIC",
        "-nostdlib",
        "-Wno-atomic-memory-ordering",
        "-DIL2CPP_MONO_DEBUGGER=0",
        "-DIL2CPP_ENABLE_WRITE_BARRIERS=1",
        *[
            "-I" + str(x)
            for x in [
                il / "libil2cpp",
                il / "libil2cpp/pch",
                base / "Include",
                base / "Platforms/Android/Include",
                cpp,
            ]
        ],
        cpp / "GameCode.cpp",
        "-o",
        dest / "libil2cpp.so",
    )
    if not args.advanced and not args.stress:
        inventory(dest, ndk)


def inventory(dest, ndk):
    binary = dest / "libil2cpp.so"
    nm = run(ndk / "llvm-nm.exe", "--defined-only", str(binary), capture_output=True, text=True).stdout
    addresses = {name: int(addr, 16) for addr, name in re.findall(r"^(\w+) [tT] (Rewards_\w+)$", nm, re.M)}
    declarations = (dest / "cpp/GameCode.cpp").read_text("utf8")
    scripts = []
    for i, (native, name, args) in enumerate(
        re.findall(r"IL2CPP_METHOD_ATTR int32_t (Rewards_(\w+)_m[A-F0-9]+) \(([^)]*)\)", declarations)
    ):
        arity = args.count("int32_t ")
        scripts.append(
            dict(
                Address=addresses[native],
                Name="Fixture.Rewards$$" + name,
                Signature=f"int32_t {native}({args})",
                Assembly="GameCode",
                Token=hex(0x06000001 + i),
                Static=True,
                Arity=arity,
            )
        )
    assert len(scripts) == 20
    save(dest / "script.json", dict(ScriptMethod=scripts))
    save(
        dest / "identity.json",
        {
            k: sha(dest / f)
            for k, f in [
                ("binary", "libil2cpp.so"),
                ("symbols", "script.json"),
                ("metadata", "data/Metadata/global-metadata.dat"),
            ]
        },
    )
    print("Fixture contains", len(scripts), "IL2CPP methods")


if __name__ == "__main__":
    main()
