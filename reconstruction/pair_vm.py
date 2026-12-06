"""Bounded ARM64 execution with explicit, logged IL2CPP runtime contracts.

Only selected instructions run. This is not a Unity Player or a C++ unwinder.
"""

import struct
from collections import Counter, defaultdict

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_MODE_ARM,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn import arm64_const as reg

from .lift import Unsupported

HEAP = 0x6000000000
STACK = HEAP + 0x1000000
STOP = STACK + 0x10000
TOKEN = HEAP + 0x8000
HANDLE = HEAP + 0x8100
WRAPPER = HEAP + 0x8500
TASK = HEAP + 0x8700
MACHINE = HEAP + 0x9000
MASK = 2**64 - 1


def i32(x):
    return (x + 2**31) % 2**32 - 2**31


class Runner:
    def __init__(self, img):
        self.img = img
        u = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mapped = set()
        if sum(s["memsz"] for s in img.elf["segments"]) > 512 * 1024**2:
            raise Unsupported("Large ELF: exceed VM memory budget")
        for s in img.elf["segments"]:
            a = s["vaddr"]
            end = a + s["memsz"]
            if end >= HEAP or s["filesz"] > s["memsz"] or s["offset"] + s["filesz"] > len(img.blob):
                raise Unsupported("Invalid PT_LOAD layout")
            lo = a & ~4095
            hi = (end + 4095) & ~4095
            if lo == hi:
                continue
            if lo in mapped:
                lo += 4096
            if hi > lo:
                u.mem_map(lo, hi - lo, UC_PROT_READ | (UC_PROT_EXEC if s["flags"] & 1 else UC_PROT_WRITE))
            mapped.add(hi - 4096)
            raw = bytearray(img.blob[s["offset"] : s["offset"] + s["filesz"]])
            for cell, value in img.relocations.items():
                if a <= cell <= a + len(raw) - 8:
                    struct.pack_into("<Q", raw, cell - a, value & MASK)
            if raw:
                u.mem_write(a, bytes(raw))
        u.mem_map(HEAP, 0x800000, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_map(STACK - 0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.globals = [
            (s["vaddr"], bytes(u.mem_read(s["vaddr"], s["memsz"])))
            for s in img.elf["segments"]
            if s["flags"] & 2 and s["memsz"]
        ]
        self.alloc = HEAP + 0x10000
        self.types = {}
        self.materialized = {}
        self.func = {}
        self.allow = set()
        self.counts = Counter()
        self.coverage = defaultdict(set)
        self.active = {}
        self.support = set()
        self.cancel_entry = None
        self.cancel_field = None
        self.clean = u.context_save()
        u.hook_add(UC_HOOK_CODE, self.step)
        self.begin()

    def reset_globals(self):
        for addr, raw in self.globals:
            self.uc.mem_write(addr, raw)
        self.uc.mem_write(HEAP, bytes(0x200000))
        self.types.clear()
        self.materialized.clear()

    def begin(self):
        self.trace = Counter()
        self.executed = set()
        self.thrown = None
        self.exception_object = None
        self.scheduled = False
        self.events = []
        self.cas = []
        self.async_state = None
        self.cancel = False
        self.terminal = None
        self.alloc = HEAP + 0x200000

    def enable(self, addr, role="target"):
        if addr in self.func:
            return
        code = self.img.asm(addr)
        for ins in code:
            self.allow.add(ins.address)
            self.active[ins.address] = addr
        self.func[addr] = len(code)
        if role == "support":
            self.support.add(addr)

    def bind(self, name):
        addrs = self.img.addresses[name]
        if len(addrs) != 1:
            raise Unsupported("Non-unique native helper: " + name)
        self.enable(addrs[0], "support")

    def u64(self, a):
        return int.from_bytes(self.uc.mem_read(a, 8), "little")

    def int(self, a):
        return int.from_bytes(self.uc.mem_read(a, 4), "little", signed=True)

    def put(self, a, n, w=8):
        self.uc.mem_write(a, (n % (1 << (8 * w))).to_bytes(w, "little"))

    def new(self, cls=0):
        self.alloc += 0x100
        if self.alloc >= HEAP + 0x7F0000:
            raise Unsupported("heap budget")
        self.uc.mem_write(self.alloc, bytes(256))
        self.put(self.alloc, cls)
        return self.alloc

    def x(self, i):
        return self.uc.reg_read(reg.UC_ARM64_REG_X0 + i)

    def setx(self, i, v):
        self.uc.reg_write(reg.UC_ARM64_REG_X0 + i, v & MASK)

    def step(self, uc, pc, size, _):
        if pc == self.cancel_entry:
            self.unwind = uc.context_save()
            self.events.append(("token", self.cancel))
        if pc in self.allow:
            self.coverage[self.active[pc]].add(pc)
            self.executed.add(self.active[pc])
            return
        self.boundary = pc
        uc.emu_stop()

    def run(self, entry, *args, landing=None):
        if entry not in self.func:
            raise Unsupported("Unknown entry")
        u = self.uc
        u.context_restore(self.clean)
        u.reg_write(reg.UC_ARM64_REG_LR, STOP)
        u.reg_write(reg.UC_ARM64_REG_SP, STACK)
        u.mem_write(STACK - 0x10000, bytes(0x10000))
        for i, x in enumerate(args):
            self.setx(i, x)
        if self.cancel_field is not None:
            self.put(TOKEN + self.cancel_field, 3 if self.cancel else 1, 4)
        self.unwind = None
        pc = entry
        for _ in range(128):
            self.boundary = None
            try:
                u.emu_start(pc, STOP, count=5000)
            except UcError as exc:
                raise Unsupported(f"ARM64 fault at {u.reg_read(reg.UC_ARM64_REG_PC):#x}: {exc}") from exc
            pc = u.reg_read(reg.UC_ARM64_REG_PC)
            if pc == STOP:
                if u.reg_read(reg.UC_ARM64_REG_SP) != STACK:
                    raise Unsupported("unbalanced native stack")
                return self.x(0)
            if pc != self.boundary:
                raise Unsupported(f"VM budget exceeded {pc:#x}")
            names = self.img.names.get(pc, [])
            name = self.img.plt.get(pc) or (names[0] if len(names) == 1 else "")
            if not name:
                raise Unsupported(f"Unresolved call at {pc:#x}")
            self.counts[name] += 1
            self.trace[name] += 1
            try:
                exc = self.call(name)
            except UcError as err:
                raise Unsupported(f"Model memory error {name}: {err}") from err
            if exc:
                self.thrown = exc
                if not landing:
                    return None
                # A single verified landing pad is required. The host never unwinds guest stack frames.
                self.trace["model:transfer-to-catch"] += 1
                if exc == "OperationCanceledException":
                    if not self.unwind:
                        raise Unsupported("missing caller frame")
                    u.context_restore(self.unwind)
                obj = self.exception_object
                if not obj:
                    raise Unsupported("missing thrown object")
                self.put(WRAPPER, obj)
                self.setx(0, WRAPPER)
                self.setx(1, 1)
                pc = landing
                landing = None
            else:
                pc = u.reg_read(reg.UC_ARM64_REG_LR)
        raise Unsupported("Too many runtime boundaries")

    def call(self, name):
        a, b, c = self.x(0), self.x(1), self.x(2)
        if "il2cpp_codegen_initialize_runtime_metadata" in name:
            if a not in self.materialized:
                addr = HEAP + 0x10000 + len(self.materialized) * 512
                if addr >= HEAP + 0x1FFF00:
                    raise Unsupported("too many metadata slots")
                self.materialized[a] = addr
                self.types[addr] = self.img.cells.get(a, hex(a))
                self.put(a, addr)
            if "_inline" in name:
                self.setx(0, self.materialized[a])
        elif "il2cpp_codegen_object_new" in name:
            if a not in self.types:
                raise Unsupported("unknown allocation descriptor")
            self.setx(0, self.new(a))
            self.events.append(("allocate", self.types[a]))
        elif name == "memset":
            if not (0 <= c <= 128 and STACK - 0x10000 <= a <= STACK - c):
                raise Unsupported("bad stack memset")
            self.uc.mem_write(a, bytes([b & 255]) * c)
        elif "il2cpp_codegen_memory_barrier" in name:
            pass
        elif "Il2CppCodeGenWriteBarrier" in name:
            self.events.append(("write_barrier", hex(a), hex(self.u64(a))))
        elif "il2cpp_codegen_runtime_class_init" in name:
            if a not in self.types or self.class_flag is None:
                raise Unsupported("unproven class initializer")
            self.put(a + self.class_flag, 1, 4)
            self.events.append(("class_init", self.types[a], hex(self.class_flag)))
        elif "Interlocked15CompareExchangeEPiii" in name:
            old = self.int(a)
            self.cas.append([a, i32(b), i32(c), old])
            if old == i32(c):
                self.put(a, b, 4)
            self.setx(0, old)
        elif name.startswith("_Z3Box"):
            if self.types.get(a) != "int_TypeInfo":
                raise Unsupported("unknown boxing type")
            ptr = self.new(a)
            self.put(ptr + 16, self.int(b), 4)
            self.setx(0, ptr)
        elif name.endswith("Exception$$.ctor"):
            self.types[a] = name.split("$$")[0].split(".")[-1]
        elif name == "System.Environment$$GetResourceString":
            self.setx(0, HANDLE)
        elif "il2cpp_codegen_raise_exception" in name:
            if a not in self.types:
                raise Unsupported("untyped exception")
            self.exception_object = a
            return self.types[a]
        elif "AsyncTaskMethodBuilder<int>$$Start<" in name:
            self.events.append(("start", name))
            self.async_state = bytes(self.uc.mem_read(b, 96))
            self.builder_offset = a - b
            self.builder_ptr = a
        elif name.endswith("AsyncTaskMethodBuilder<int>$$get_Task"):
            if a != self.builder_ptr:
                raise Unsupported("get_Task receiver mismatch")
            self.setx(0, TASK)
        elif "AsyncTaskMethodBuilder<int>$$AwaitUnsafeOnCompleted" in name:
            if c != MACHINE or a != MACHINE + self.builder_offset:
                raise Unsupported("bad continuation receiver")
            self.events.append(("suspend", b - MACHINE))
            if self.scheduled or self.terminal is not None:
                raise Unsupported("duplicate continuation")
            self.scheduled = True
            self.terminal = "pending"
        elif name.endswith("AsyncTaskMethodBuilder<int>$$SetResult"):
            if a != MACHINE + self.builder_offset:
                raise Unsupported("wrong result receiver")
            self.terminal = "result=" + str(i32(b))
        elif name.endswith("AsyncTaskMethodBuilder<int>$$SetException"):
            if a != MACHINE + self.builder_offset or b != self.u64(WRAPPER) or not self.thrown:
                raise Unsupported("unmatched exception completion")
            self.terminal = (
                "canceled" if self.thrown == "OperationCanceledException" else "fault=" + self.thrown
            )
        elif name == "__cxa_begin_catch":
            if a != WRAPPER:
                raise Unsupported("bad exception wrapper")
        elif name == "__cxa_end_catch":
            pass
        elif "il2cpp_codegen_class_is_assignable_from" in name and self.thrown:
            expected = self.types.get(a, "").removesuffix("_TypeInfo").split(".")[-1]
            actual = self.types.get(b, "").removesuffix("_TypeInfo").split(".")[-1]
            if not expected or not actual or actual != self.thrown:
                raise Unsupported("unproven exception type")
            match = self.img.assignable(actual, expected)
            self.events.append(("catch", actual, expected, match))
            self.setx(0, int(match))
        else:
            raise Unsupported("No model for " + name)

    def coverage_for(self, pc):
        seen = self.coverage[pc]
        return dict(
            executed=len(seen),
            total=self.func[pc],
            unvisited=[hex(i.address) for i in self.img.asm(pc) if i.address not in seen],
        )

    def install_runtime(self):
        import re

        offsets = Counter()
        for m in self.img.all:
            if m["pc"] not in self.allow or m["pc"] not in self.img.sizes:
                continue
            code = self.img.asm(m["pc"])
            for j, ins in enumerate(code):
                if (
                    j < 2
                    or ins.mnemonic != "bl"
                    or "runtime_class_init" not in self.img.plt.get(int(ins.op_str[1:], 0), "")
                ):
                    continue
                if code[j - 1].mnemonic != "cbnz" or code[j - 2].mnemonic != "ldr":
                    continue
                flag = re.fullmatch(r"(w\d+), \[x0, #(\w+)\]", code[j - 2].op_str)
                if flag and code[j - 1].op_str.startswith(flag[1] + ","):
                    off = int(flag[2], 0)
                    if 0 <= off <= 508:
                        offsets[off] += 1
        self.class_flag = next(iter(offsets)) if len(offsets) == 1 else None
        helpers = [
            "System.Object$$.ctor",
            "System.Runtime.CompilerServices.AsyncTaskMethodBuilder<int>$$SetStateMachine",
            "System.Runtime.CompilerServices.AsyncMethodBuilderCore$$SetStateMachine",
            "System.Runtime.CompilerServices.AsyncTaskMethodBuilder<int>$$Create",
            "System.Threading.Tasks.Task$$Yield",
            "System.Runtime.CompilerServices.YieldAwaitable$$GetAwaiter",
            "System.Runtime.CompilerServices.YieldAwaitable.YieldAwaiter$$get_IsCompleted",
            "System.Runtime.CompilerServices.YieldAwaitable.YieldAwaiter$$GetResult",
            "System.Threading.CancellationToken$$ThrowIfCancellationRequested",
            "System.Threading.CancellationToken$$get_IsCancellationRequested",
            "System.Threading.CancellationTokenSource$$get_IsCancellationRequested",
            "System.Threading.CancellationToken$$ThrowOperationCanceledException",
        ]
        for name in helpers:
            if len(self.img.addresses.get(name, [])) != 1:
                continue
            self.bind(name)
            a = self.img.addresses[name][0]
            if name.endswith("Token$$ThrowIfCancellationRequested"):
                self.cancel_entry = a
            if name.endswith("Source$$get_IsCancellationRequested"):
                import re

                mem = [
                    re.fullmatch(r"w\d+, \[x\d+, #(\w+)\]", i.op_str)
                    for i in self.img.asm(a)
                    if i.mnemonic == "ldr"
                ]
                match = [int(m[1], 0) for m in mem if m]
                if len(match) == 1 and 0 < match[0] < 256:
                    self.cancel_field = match[0]
            for call in self.img.calls(a):
                target = int(call["target"], 0)
                if call["names"] == ["unknown"] and self.img.loader.leaf(target, self.img.md):
                    leaf = self.img.calls(target)
                    if leaf and all(
                        "memset" in k["names"][0] or "runtime_class_init" in k["names"][0] for k in leaf
                    ):
                        self.enable(target, "support")
        for addr in self.img.addresses.get("System.Threading.Interlocked$$CompareExchange", []):
            if any("CompareExchangeEPiii" in c["names"][0] for c in self.img.calls(addr)):
                self.enable(addr, "support")
