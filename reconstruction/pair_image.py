"""ELF and metadata only. No old case directory, IL, source, test vectors or debug files."""

import os
import shutil
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

import capstone

from static._elf import load_segments, rva_to_offset
from static.trusted import install_zip

from .adapters import metadata_index
from .advanced import layouts
from .elf_runtime import RuntimeELF
from .lift import Unsupported, decode
from .store import ROOT, load, save, sha, write
from .structure import recover_structure


def extract(binary, metadata, out):
    out.mkdir(parents=True, exist_ok=False)
    # Only the external parser itself is a .NET tool. Never produce a DummyDll.
    version = "6.7.46"
    parser = ROOT / "tools" / ("Il2CppDumper-" + version)
    install_zip(
        f"https://github.com/Perfare/Il2CppDumper/releases/download/v{version}/Il2CppDumper-net6-v{version}.zip",
        parser,
        "db9bbbc538e33abfb057c7757ae5d6c1f16a05fdc0d13af8a5a67ea31faaba0c",
    )
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        shutil.copytree(parser, t / "parser")
        c = load(t / "parser/config.json")
        c.update(GenerateDummyDll=False, RequireAnyKey=False, GenerateStruct=True)
        save(t / "parser/config.json", c)
        for src, dst in [(binary, "libil2cpp.so"), (metadata, "global-metadata.dat")]:
            shutil.copyfile(src, t / dst)
            if sha(src) != sha(t / dst):
                raise ValueError("Input changed while copying")
        run = subprocess.run(
            [
                "dotnet",
                str(t / "parser/Il2CppDumper.dll"),
                str(t / "libil2cpp.so"),
                str(t / "global-metadata.dat"),
                str(out.resolve()),
            ],
            cwd=t,
            env=dict(os.environ, DOTNET_ROLL_FORWARD="Major"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=150,
        )
        write(out / "parser.log", run.stdout)
        if run.returncode or not (out / "script.json").exists() or list(out.rglob("*.dll")):
            raise ValueError("Symbol derivation failed, inspect parser.log")


def sections(blob):
    loader = RuntimeELF(blob)
    return loader.plt, loader.extents, loader.relocations


class Image:
    def __init__(self, binary, metadata, folder, assembly):
        self.blob = Path(binary).read_bytes()
        self.elf = load_segments(self.blob)
        if self.elf["machine"] != 183 or not self.elf["little"]:
            raise Unsupported("ARM64 only")
        self.loader = RuntimeELF(self.blob)
        self.plt, self.sizes, self.relocations = self.loader.plt, self.loader.extents, self.loader.relocations
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        data = load(folder / "script.json")
        self.cells = {
            r["Address"]: r["Name"] for k in ("ScriptMetadata", "ScriptMetadataMethod") for r in data[k]
        }
        meta = metadata_index(metadata)
        self.names = defaultdict(list)
        self.addresses = defaultdict(list)
        self.by_name = {}
        self.all = []
        self.types = {}
        for row in data["ScriptMethod"]:
            addr = row["Address"]
            name = row["Name"]
            if not addr:
                continue
            self.names[addr].append(name)
            self.addresses[name].append(addr)
            match = [m for m in meta.get(name, []) if m["assembly"] == assembly]
            if len(match) != 1:
                continue
            m = dict(match[0], name=name, signature=row["Signature"], addresses=[hex(addr)], pc=addr)
            self.by_name[name] = m
            self.all.append(m)
            self.types[name.split("$$")[0]] = m["type_index"]
        self.layouts = layouts(folder / "dump.cs", self.all)
        if not self.all:
            raise Unsupported("No unambiguous methods in requested assembly")
        self.cache = {}
        self.loader.infer(self.names, self.md)
        import re

        self.parents = {}
        for cls, base in re.findall(
            r"(?m)^public (?:sealed |abstract )?class (\w*Exception) : (\w+)",
            (folder / "dump.cs").read_text("utf-8-sig"),
        ):
            self.parents.setdefault(cls, set()).add(base)
        self.machine_links = {}
        self.structure = recover_structure(self)
        save(folder.parent / "native-map.json", self.mapping())

    def assignable(self, actual, expected):
        seen = set()
        while actual != expected:
            if actual in seen:
                raise Unsupported("cyclic exception hierarchy")
            if actual == "Exception":
                return False
            seen.add(actual)
            options = self.parents.get(actual, set())
            if len(options) != 1:
                raise Unsupported("ambiguous exception base")
            actual = next(iter(options))
        return True

    def mapping(self):
        from collections import Counter

        return dict(
            segments=self.elf["segments"],
            sizes=dict(Counter(self.loader.sources.values())),
            imports=len(self.plt),
            relocations=len(self.relocations),
            stats=dict(self.loader.stats),
            ambiguous=[hex(v) for v in sorted(self.loader.conflicts)],
            warnings=self.loader.warnings,
            structures=self.structure,
            methods=[
                dict(
                    name=m["name"],
                    token=m["token"],
                    va=hex(m["pc"]),
                    extent=self.sizes.get(m["pc"]),
                    source=self.loader.sources.get(m["pc"], "unknown"),
                    role=m.get("role_key"),
                )
                for m in self.all
            ],
        )

    def get(self, name):
        m = self.by_name[name]
        if len(self.addresses[name]) != 1 or len(self.names[m["pc"]]) != 1:
            raise Unsupported("Aliased entry: " + name)
        return m

    def asm(self, addr):
        if addr not in self.cache:
            size = self.sizes.get(addr, 0)
            if not 0 < size <= 1048576 or size % 4:
                raise Unsupported(f"Ambiguous extent at {addr:#x}")
            pos = rva_to_offset(self.elf, addr)
            if rva_to_offset(self.elf, addr + size - 1) != pos + size - 1:
                raise Unsupported("Discontinuous function")
            code = list(self.md.disasm(self.blob[pos : pos + size], addr))
            if len(code) * 4 != size:
                raise Unsupported(f"Partial decode at {addr:#x}")
            self.cache[addr] = code
        return self.cache[addr]

    def cfg(self, m):
        pc = m["pc"]
        return decode(self.blob, self.elf, pc, self.names, self.sizes[pc])

    def calls(self, pc):
        result = []
        for i in self.asm(pc):
            if i.mnemonic not in ("b", "bl") or not i.op_str.startswith("#"):
                continue
            target = int(i.op_str[1:], 0)
            if pc <= target < pc + self.sizes[pc]:
                continue
            names = self.names.get(target) or [self.plt.get(target, "unknown")]
            result.append(dict(at=hex(i.address), target=hex(target), names=names, tail=i.mnemonic == "b"))
        return result

    def layout(self, owner):
        return self.layouts[self.types[owner]]
