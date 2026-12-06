"""Read-only bridges. Secondary analyses never substitute for the original bytes."""

import re
import struct
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from static.trusted import check, download

from .store import ROOT, save, sha, write

CPP = ROOT / "tools/Cpp2IL/Cpp2IL.exe"
CPP_SHA = "663fb432433b4371fd1ee0ebc321a8fff2a9aac5ac4230c843f9e03ddee4e04c"
CPP_RELEASE = "2022.1.0-pre-release.21"
CPP_URL = (
    f"https://github.com/SamboyCoding/Cpp2IL/releases/download/{CPP_RELEASE}/Cpp2IL-{CPP_RELEASE}-Windows.exe"
)


def metadata_index(path):
    """Conservative Unity v29/v31 lookup. Never infer an overload from its name alone."""
    result = defaultdict(list)
    if not path:
        return result
    data = Path(path).read_bytes()
    if len(data) < 256:
        return result
    h = struct.unpack_from("<64I", data)
    if h[0] != 0xFAB11BAF or h[1] not in (29, 31) or h[2] != 256:
        return result
    method_size = 36 if h[1] == 31 else 32
    for index, stride in ((6, 1), (12, method_size), (40, 88), (42, 40)):
        if h[index] + h[index + 1] > len(data) or h[index + 1] % stride:
            raise ValueError("Invalid metadata table")

    def string(n):
        if not 0 <= n < h[7]:
            raise ValueError("Invalid metadata string")
        pos = h[6] + n
        return data[pos : data.index(0, pos, h[6] + h[7])].decode()

    types = [struct.unpack_from("<16i8HII", data, h[40] + i * 88) for i in range(h[41] // 88)]
    owners = {t[2]: i for i, t in enumerate(types)}

    def type_name(i, chain=()):
        if i in chain or len(chain) > 32:
            raise ValueError("Invalid declaring type chain")
        t = types[i]
        parent = type_name(owners[t[3]], chain + (i,)) if t[3] in owners else string(t[1])
        return ".".join(filter(None, [parent, string(t[0])]))

    for pos in range(h[42], h[42] + h[43], 40):
        image, _, first, count = struct.unpack_from("<4I", data, pos)
        assembly = string(image).removesuffix(".dll")
        if first + count > h[41] // 88:
            raise ValueError("Invalid type span")
        for i in range(first, first + count):
            t = types[i]
            if not t[16]:
                continue
            owner = type_name(i)
            if t[9] < 0 or t[9] + t[16] > h[13] // method_size:
                raise ValueError("Invalid method span")
            for j in range(t[9], t[9] + t[16]):
                if h[1] == 31:
                    m = struct.unpack_from("<7i4H", data, h[12] + method_size * j)
                else:
                    fields = struct.unpack_from("<6i4H", data, h[12] + method_size * j)
                    m = (*fields[:3], None, *fields[3:])
                if m[1] != i:
                    raise ValueError("Metadata owner mismatch")
                name = owner + "$$" + string(m[0])
                result[name].append(
                    dict(
                        assembly=assembly,
                        token=hex(m[6]),
                        static=bool(m[7] & 16),
                        generic=m[5] >= 0 or t[6] >= 0,
                        arity=m[-1],
                        slot=m[-2] if m[-2] != 65535 else None,
                        type_index=i,
                    )
                )
    return result


def import_isil(folder, assembly):
    rows = []
    for path in sorted(folder.rglob("*.txt")):
        if assembly and assembly not in path.relative_to(folder).parts:
            continue
        if path.stat().st_size > 32 * 1024**2:
            continue
        text = path.read_text("utf-8-sig", errors="replace")
        header = re.search(r"^Type: (.+)$", text, re.M)
        if not header:
            continue
        for segment in re.split("^Method: ", text, flags=re.M)[1:]:
            sig = segment.splitlines()[0]
            name = re.search(r"([^\s(]+)\(", sig)
            address = re.search(r"^\s*(0x[\da-fA-F]+) +(\w+)", segment, re.M)
            if not name or not address or "ISIL:" not in segment:
                continue
            text_lines = segment.split("ISIL:", 1)[0]
            ins = re.findall(r"^[ \t]*(0x[\da-fA-F]+)[ \t]+([^\r\n]+)", text_lines, re.M)
            rows.append(
                dict(
                    disassembly=[dict(pc=pc, asm=asm.strip()) for pc, asm in ins[:8192]],
                    truncated=len(ins) > 8192,
                    name=header[1].strip() + "$$" + name[1],
                    address=address[1],
                    managed_signature=sig,
                    disassembly_first=address[2].lower(),
                    isil=segment.split("ISIL:", 1)[1].strip()[:16384],
                )
            )
    return rows


def cpp2il(args):
    exe = args.exe.resolve()
    if exe == CPP.resolve():
        if args.install:
            download(CPP_URL, CPP, CPP_SHA)
        check(exe, CPP_SHA)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    info = dict(
        binary_sha256=sha(args.binary),
        metadata_sha256=sha(args.metadata),
        engine_sha256=sha(exe),
        unity=args.unity_version,
        status="failed",
        methods=[],
    )
    try:
        with tempfile.TemporaryDirectory() as cwd:

            def run(*opts, timeout=30):
                return subprocess.run(
                    [str(exe), *opts],
                    cwd=cwd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                    encoding="utf8",
                    errors="replace",
                )

            formats = run("--list-output-formats")
            write(out / "capabilities.log", formats.stdout)
            info["formats"] = re.findall(r"ID:\s*(\S+)", formats.stdout)
            if "isil" not in info["formats"]:
                raise ValueError("Cpp2IL does not advertise ISIL")
            proc = run(
                "--force-binary-path",
                str(args.binary.resolve()),
                "--force-metadata-path",
                str(args.metadata.resolve()),
                "--force-unity-version",
                args.unity_version,
                "--output-as",
                "isil",
                "--output-to",
                str(out / "raw"),
                timeout=args.timeout,
            )
            write(out / "cpp2il.log", proc.stdout)
            if proc.returncode:
                raise ValueError("Cpp2IL failed; see cpp2il.log")
            info["methods"] = import_isil(out / "raw", args.assembly)
            info["status"] = "observed" if info["methods"] else "empty"
            print("Cpp2IL observations:", len(info["methods"]))
            return 0 if info["methods"] else 3
    finally:
        save(out / "observations.json", info)
