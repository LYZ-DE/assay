from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from time import monotonic

import unicorn as uc
from unicorn import arm64_const, x86_const

from .abi import ABIS, MAX_CALL_ARGS, argument_locations
from .case import MAX_IMAGE, MAX_SPANS, Case, Span, normalize_checkpoints, number
from .stop_info import RESUMABLE_STOPS, summarize_stop
from .stubs import (ANGR_ONLY, BEHAVIORS, MAX_STUB_CALLS, Stub, StubContext, StubError, bind_stubs,
                    new_stub_state)
from .syscalls import SyscallContext, SyscallError, SyscallState, apply_syscall, parse_syscalls


_SYSCALL_ARGUMENTS = {
    "x86_64": ("rdi", "rsi", "rdx", "r10", "r8", "r9"),
    "x86": ("ebx", "ecx", "edx", "esi", "edi", "ebp"),
}


PAGE = 4096
STACK_SIZE = 16 * PAGE
MAX_STEPS = 100_000
MAX_TRACE = 1024
MAX_TIMEOUT_MS = 1000
MAX_MEMORY_EVENTS_PER_INSTRUCTION = 16
ACCESS_CHUNK = 256
MAX_ACCESSED_CHUNKS = 8192

SPAN_PROTECTIONS = {
    "code": uc.UC_PROT_READ | uc.UC_PROT_EXEC,
    "data": uc.UC_PROT_READ,
    "writable_data": uc.UC_PROT_READ | uc.UC_PROT_WRITE,
    "buffer": uc.UC_PROT_READ | uc.UC_PROT_WRITE,
}


@dataclass(frozen=True)
class Architecture:
    engine: int
    mode: int
    bits: int
    registers: dict[str, int]
    pc: str
    sp: str
    return_register: str


def registers(module, prefix, names):
    return {name: getattr(module, prefix + name.upper()) for name in names.split()}


ARCHITECTURES = {
    "x86": Architecture(uc.UC_ARCH_X86, uc.UC_MODE_32, 32, registers(
        x86_const, "UC_X86_REG_", "eax ebx ecx edx esi edi ebp esp eip eflags"
    ), "eip", "esp", "eax"),
    "x86_64": Architecture(uc.UC_ARCH_X86, uc.UC_MODE_64, 64, registers(
        x86_const, "UC_X86_REG_", "rax rbx rcx rdx rsi rdi rbp rsp rip rflags r8 r9 r10 r11 r12 r13 r14 r15"
    ), "rip", "rsp", "rax"),
    "arm64": Architecture(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM, 64, registers(
        arm64_const, "UC_ARM64_REG_", " ".join(f"x{i}" for i in range(31)) + " sp pc nzcv"
    ), "pc", "sp", "x0"),
}

VECTOR_REGISTERS = {
    "x86": registers(x86_const, "UC_X86_REG_", " ".join(f"xmm{i}" for i in range(8))),
    "x86_64": registers(x86_const, "UC_X86_REG_", " ".join(f"xmm{i}" for i in range(16))),
    "arm64": registers(arm64_const, "UC_ARM64_REG_", " ".join(f"q{i}" for i in range(32))),
}

ACCESS = {
    uc.UC_MEM_READ: "read", uc.UC_MEM_WRITE: "write", uc.UC_MEM_FETCH: "fetch",
    uc.UC_MEM_READ_UNMAPPED: "read", uc.UC_MEM_WRITE_UNMAPPED: "write", uc.UC_MEM_FETCH_UNMAPPED: "fetch",
    uc.UC_MEM_READ_PROT: "read", uc.UC_MEM_WRITE_PROT: "write", uc.UC_MEM_FETCH_PROT: "fetch",
}


def pages(start: int, end: int) -> range:
    return range(start // PAGE * PAGE, (end + PAGE - 1) // PAGE * PAGE, PAGE)


def within(ranges: list[tuple[int, int]], address: int, size: int) -> bool:
    return any(start <= address and address + size <= end for start, end in ranges)


def merge_ranges(spans: list[Span]) -> list[tuple[int, int]]:
    merged = []
    for span in sorted(spans, key=lambda item: item.start):
        if merged and span.start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], span.end))
        else:
            merged.append((span.start, span.end))
    return merged


class _RegisterTrace:
    def __init__(self, inline: dict[str, int], saved: dict[str, int], limit: int,
                 sink: Callable[[dict], None] | None, capture_memory: bool, capture_arguments: bool,
                 capture_stack: bool):
        selected = inline | saved
        self.names = tuple(selected)
        self.ids = tuple(selected.values())
        self.inline_names = inline
        self.saved_names = saved
        self.events = deque(maxlen=limit)
        self.sink = sink
        self.capture_memory = capture_memory
        self.capture_arguments = capture_arguments
        self.capture_stack = capture_stack
        self.count = 0
        self.pending = None
        self.memory = []
        self.memory_omitted = 0

    def snapshot(self, engine) -> tuple[int, ...]:
        return engine.reg_read_batch(self.ids) if self.ids else ()

    def start(self, address: int, size: int, values: tuple[int, ...]) -> None:
        self.pending = (address, size, values)

    def access(self, kind: str, address: int, size: int, value: int | None, argument=None,
               stack_offset=None) -> None:
        if len(self.memory) == MAX_MEMORY_EVENTS_PER_INSTRUCTION:
            self.memory_omitted += 1
            return
        item = {"kind": kind, "address": hex(address), "size": size}
        if argument is not None:
            item["argument"], item["offset"] = argument
        elif stack_offset is not None:
            item["stack_offset"] = stack_offset
        if value is not None:
            item["value"] = hex(value)
        self.memory.append(item)

    def finish(self, next_pc: int, after: tuple[int, ...], status: str) -> None:
        if self.pending is None:
            return
        address, size, before = self.pending
        self.count += 1
        row = {"address": hex(address), "size": size, "next_pc": hex(next_pc), "status": status}
        changes = {name: {"before": hex(old), "after": hex(new)}
                   for name, old, new in zip(self.names, before, after) if old != new}
        memory = {}
        if self.memory:
            memory["memory"] = self.memory
            if self.memory_omitted:
                memory["memory_omitted"] = self.memory_omitted
            self.memory = []
            self.memory_omitted = 0
        if self.events.maxlen:
            inline = dict(row, changes={k: v for k, v in changes.items() if k in self.inline_names})
            if (self.capture_arguments or self.capture_stack) and self.sink is None:
                inline.update(memory)
            self.events.append(inline)
        self.pending = None
        if self.sink is not None:
            row.update(memory)
            row["changes"] = {k: v for k, v in changes.items() if k in self.saved_names}
            self.sink(row)


class Session:
    def __init__(self, case: Case, extra: tuple[Span, ...] = (), initial_regs: dict | None = None, *,
                 args: Sequence[int | str] = (), stubs: Sequence[Stub] = (), syscalls=None):
        if case.arch not in ARCHITECTURES or case.abi not in ABIS[case.arch]:
            raise ValueError(f"Unsupported architecture or ABI: {case.arch}/{case.abi}")
        self.case = case
        self.arch = ARCHITECTURES[case.arch]
        self._trace_names = self.arch.registers | VECTOR_REGISTERS[case.arch]
        self.extra = extra
        self.stubs = tuple(stubs)
        self.syscalls = parse_syscalls(syscalls)
        self.initial_regs = dict(initial_regs or {})
        self._arg_locations = argument_locations(case.arch, case.abi, len(args))
        self.initial_args = tuple(number(value) for value in args)
        if any(value >= 1 << self.arch.bits for value in self.initial_args):
            raise ValueError(f"Integer arguments must fit {self.arch.bits} bits")
        if self.initial_args:
            fixed = {location for location in self._arg_locations if isinstance(location, str)}
            fixed.add(self.arch.sp)
            if case.arch == "arm64":
                fixed.add("x30")
            if conflicts := sorted(fixed.intersection(name.lower() for name in self.initial_regs)):
                raise ValueError(f"Initial register overrides conflict with the call frame: {', '.join(conflicts)}")
        self.breakpoints: set[int] = set()
        self._checkpoint_labels: dict[int, str] = {}
        self.coverage: set[tuple[int | None, int]] | None = None
        self.touched: set[tuple[int, int]] | None = None
        self._deadline: float | None = None
        self._memory_events = 0
        self.probes: list[tuple[str, int, int]] = []
        self.watched_branches: set[int] = set()
        self.branch_assertions: dict[int, int] = {}
        self.forced_branches: dict[int, int] = {}
        self.reset()

    def reset(self):
        spans = [*self.case.spans, *self.extra]
        limit = 1 << self.arch.bits
        if len(spans) > MAX_SPANS or sum(len(item.data) for item in spans) > MAX_IMAGE:
            raise ValueError("Too much mapped input data")
        page_permissions = {}
        buffer_pages = set()
        for span in spans:
            protection = SPAN_PROTECTIONS.get(span.kind)
            if not (0 <= span.start < span.end <= limit) or protection is None:
                raise ValueError("Invalid memory span")
            is_buffer = span.kind == "buffer"
            for page in pages(span.start, span.end):
                existing = page_permissions.get(page, 0)
                if existing and (page in buffer_pages) != is_buffer:
                    raise ValueError(f"Writable buffer overlaps an image page at {page:#x}")
                combined = existing | protection
                if combined & uc.UC_PROT_WRITE and combined & uc.UC_PROT_EXEC:
                    raise ValueError(f"Writable data shares an executable image page at {page:#x}")
                page_permissions[page] = combined
                if is_buffer:
                    buffer_pages.add(page)

        self.code = merge_ranges([item for item in spans if item.kind == "code"])
        if not within(self.code, self.case.start, 1) or not self.case.start < self.case.end < limit:
            raise ValueError("Entry must be in exported code and precede the stop address")
        if self.case.arch == "arm64" and (self.case.start % 4 or self.case.end % 4):
            raise ValueError("ARM64 entry and stop addresses must be 4-byte aligned")

        self.uc = uc.Uc(self.arch.engine, self.arch.mode)
        for page, protection in sorted(page_permissions.items()):
            self.uc.mem_map(page, PAGE, protection)
        for span in spans:
            self.uc.mem_write(span.start, span.data)
        self.return_pc = None
        if self.case.debugger_stack is None:
            self.stack = self._prepare_call_frame(page_permissions)
            spans.append(self.stack)
        else:
            self.stack = next((span for span in self.extra if span.start == self.case.debugger_stack), None)
            register_values = {name.lower(): number(value) for name, value in self.initial_regs.items()}
            sp = register_values.get(self.arch.sp)
            if (self.initial_args or self.stack is None or self.stack.kind != "buffer"
                    or sp is None or not self.stack.start <= sp < self.stack.end):
                raise ValueError("调试快照需要包含暂停时的栈指针与该地址的栈数据。")
        self.readable = merge_ranges(spans)
        self.writable = merge_ranges([item for item in spans if item.is_writable])
        self.user_buffers = [(item.start, item.end) for item in (*self.case.spans, *self.extra)
                             if item.kind == "buffer"]
        # Only label unambiguous base pointers. A debugger stack is never an argument buffer.
        self.argument_buffers = [(start, end, self.initial_args.index(start) + 1)
                                 for start, end in self.user_buffers
                                 if start != self.case.debugger_stack and self.initial_args.count(start) == 1]
        self._prepare_stubs()
        self.syscall_state = (None if self.syscalls is None else
                              SyscallState(seed=self.syscalls["seed"],
                                           stdin=bytes.fromhex(self.syscalls["stdin"])))
        self.set_registers(self.initial_regs)
        self.initial_sp = self.uc.reg_read(self.arch.registers[self.arch.sp])
        self.uc.reg_write(self.arch.registers[self.arch.pc], self.case.start)

        self.reason = "ready"
        self.detail = {}
        self.events: deque = deque()
        self.seen_events = 0
        self.executed = 0
        self._last_dispatched_pc: int | None = None
        self._register_trace: _RegisterTrace | None = None
        self._stub_redirect: int | None = None
        self._stub_calls: list[dict] = []
        self._last_got_read: tuple[int, int] | None = None
        self._syscalls: list[dict] = []
        self._branch_checks: list[dict] = []
        self._forced: list[dict] = []
        self.accessed: set[int] = set()
        self.uc.hook_add(uc.UC_HOOK_CODE, self._code)
        self.uc.hook_add(uc.UC_HOOK_MEM_INVALID, self._invalid)
        self.uc.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self._memory)
        self.uc.hook_add(uc.UC_HOOK_INTR, self._interrupt)
        if self.arch.engine == uc.UC_ARCH_X86:
            self.uc.hook_add(uc.UC_HOOK_INSN, self._syscall, aux1=x86_const.UC_X86_INS_SYSCALL)
            self.uc.hook_add(uc.UC_HOOK_INSN, self._syscall, aux1=x86_const.UC_X86_INS_SYSENTER)

    def _prepare_call_frame(self, page_permissions) -> Span:
        stack = 0x70000000 if self.arch.bits == 32 else 0x700000000000
        while any(page in page_permissions for page in pages(stack, stack + STACK_SIZE + PAGE)):
            stack -= STACK_SIZE + PAGE
        self.return_pc = stack + STACK_SIZE
        self.uc.mem_map(stack, STACK_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.uc.mem_map(self.return_pc, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        self.uc.mem_write(self.return_pc, b"\x1f\x20\x03\xd5" if self.case.arch == "arm64" else b"\x90")

        # Keep caller SP aligned, with room for arguments and the Win64 home area.
        sp = self.return_pc - MAX_CALL_ARGS * 8
        width = self.arch.bits // 8
        if self.case.arch == "arm64":
            self.uc.reg_write(self.arch.registers["x30"], self.return_pc)
        else:
            sp -= width
            self.uc.mem_write(sp, self.return_pc.to_bytes(width, "little"))
        self.uc.reg_write(self.arch.registers[self.arch.sp], sp)
        for location, value in zip(self._arg_locations, self.initial_args):
            if isinstance(location, str):
                self.uc.reg_write(self.arch.registers[location], value)
            else:
                self.uc.mem_write(sp + location, value.to_bytes(width, "little"))
        return Span(stack, bytes(STACK_SIZE), "buffer")

    def _prepare_stubs(self) -> None:
        """Resolve import names and bind the configured stubs to transfer addresses."""
        table, by_name, self.imports = bind_stubs(self.case, self.stubs)
        self._stub_table = {address: stub for address, stub in table.items()
                            if stub.behavior not in ANGR_ONLY}
        self._stub_by_name = {name: stub for name, stub in by_name.items()
                              if stub.behavior not in ANGR_ONLY}
        self._stub_warnings = [f"桩 {stub.name} 使用 angr 过程模型，Unicorn 复跑不会应用它。"
                               for stub in self.stubs if stub.behavior in ANGR_ONLY]
        self.stub_state = new_stub_state(self.stubs)

    def _import_name(self, address: int) -> str | None:
        """Name the import a transfer belongs to, directly or through the last GOT read."""
        name = self.imports.name_for(address)
        if name:
            return name
        read = self._last_got_read
        if read is not None and read[1] == address:
            return self.imports.got.get(read[0])
        return None

    def _stub_arguments(self, count: int) -> tuple[int, ...]:
        width = self.arch.bits // 8
        sp = self.uc.reg_read(self.arch.registers[self.arch.sp])
        values = []
        for location in argument_locations(self.case.arch, self.case.abi, count):
            if isinstance(location, str):
                values.append(self.uc.reg_read(self.arch.registers[location]))
            else:
                values.append(int.from_bytes(self.uc.mem_read(sp + location, width), "little"))
        return tuple(values)

    def _apply_stub(self, address: int, stub: Stub) -> None:
        """Model one external call and redirect execution to its caller."""
        if len(self._stub_calls) >= MAX_STUB_CALLS:
            self._stop("stub_limit", address=hex(address), name=stub.name)
            return
        arity, behavior = BEHAVIORS[stub.behavior]
        width = self.arch.bits // 8
        sp = self.uc.reg_read(self.arch.registers[self.arch.sp])
        try:
            if self.case.arch == "arm64":
                return_address = self.uc.reg_read(self.arch.registers["x30"])
            else:
                return_address = int.from_bytes(self.uc.mem_read(sp, width), "little")
            args = self._stub_arguments(arity)
            value = behavior(StubContext(stub, args, self.read, self.write, self.stub_state, width))
        except (StubError, ValueError, OSError, uc.UcError) as error:
            self._stop("stub_error", address=hex(address), name=stub.name, error=str(error))
            return
        mask = (1 << self.arch.bits) - 1
        value &= mask
        self.uc.reg_write(self.arch.registers[self.arch.return_register], value)
        if self.case.arch != "arm64":
            self.uc.reg_write(self.arch.registers[self.arch.sp], sp + width)
        self._stub_calls.append({"address": hex(address), "name": stub.name, "behavior": stub.behavior,
                                 "args": [hex(item) for item in args], "return": hex(value)})
        self._stub_redirect = return_address
        self.uc.emu_stop()

    @property
    def pc(self) -> int:
        return self.uc.reg_read(self.arch.registers[self.arch.pc])

    def read_registers(self) -> dict[str, str]:
        return {name: hex(self.uc.reg_read(register)) for name, register in self.arch.registers.items()}

    @property
    def trace_register_names(self) -> tuple[str, ...]:
        return tuple(self._trace_names)

    def _select_trace_registers(self, names: list[str]) -> dict[str, int]:
        if not names:
            return {name: reg for name, reg in self.arch.registers.items() if name != self.arch.pc}
        selected = {}
        for name in names:
            key = name.lower()
            if key not in self._trace_names:
                raise ValueError(f"Unknown trace register: {name}")
            selected[key] = self._trace_names[key]
        return selected

    def read_trace_registers(self, names: list[str]) -> dict[str, str]:
        selected = self._select_trace_registers(names)
        return {name: hex(value) for name, value in zip(selected, self.uc.reg_read_batch(tuple(selected.values())))}

    def set_registers(self, values: dict) -> None:
        changes = []
        for name, raw in values.items():
            register = self.arch.registers.get(name.lower())
            if register is None or name.lower() == self.arch.pc:
                raise ValueError(f"Unknown or read-only register: {name}")
            value = number(raw)
            if value >= 1 << self.arch.bits:
                raise ValueError(f"Value does not fit register {name}")
            changes.append((register, value))
        for register, value in changes:
            self.uc.reg_write(register, value)

    def read(self, address: int, size: int) -> bytes:
        if not 1 <= size <= PAGE or not within(self.readable, address, size):
            raise ValueError("Read must be within a mapped interval and at most 4096 bytes")
        return bytes(self.uc.mem_read(address, size))

    def write(self, address: int, data: bytes) -> None:
        if not 1 <= len(data) <= PAGE or not within(self.writable, address, len(data)):
            raise ValueError("Write must be within a writable buffer or stack and at most 4096 bytes")
        self.uc.mem_write(address, data)

    def configure(self, breakpoints: list[int], probes: list[tuple[str, int, int]]) -> None:
        if len(breakpoints) > 64 or any(not within(self.code, address, 1) for address in breakpoints):
            raise ValueError("Use up to 64 breakpoints in exported code")
        if len(probes) > 32 or any(kind not in {"code", "read", "write"} or start >= end
                                  for kind, start, end in probes):
            raise ValueError("Use up to 32 nonempty code/read/write address ranges")
        self.breakpoints = set(breakpoints)
        self.probes = probes

    def copy_run_controls(self, source):
        """Retain configured observation and stop points when expanding the same code scope."""
        self.configure(list(source.breakpoints), list(source.probes))
        self.set_checkpoints(source.checkpoints)
        self.set_watched_branches(source.watched_branches)
        self.set_branch_assertions(source.branch_assertions)
        self.set_forced_branches(source.forced_branches)

    def _branch_target(self, address: int, target: int, label: str) -> None:
        if not within(self.code, address, 1):
            raise ValueError(f"{label}的地址 {address:#x} 必须在已捕获代码内。")
        if target != self.case.end and not within(self.code, target, 1):
            raise ValueError(f"{label}的目标 {target:#x} 必须在已捕获代码内或等于选区末尾。")

    def set_watched_branches(self, addresses) -> None:
        """Record which side each watched branch takes, without constraining execution."""
        watched = {number(address) for address in addresses}
        if len(watched) > 32 or any(not within(self.code, address, 1) for address in watched):
            raise ValueError("最多观察 32 个已捕获代码内的分支地址。")
        self.watched_branches = watched

    def set_branch_assertions(self, assertions: dict) -> None:
        """Expect the instruction at each address to be followed by the given address."""
        normalized = {}
        for address, target in (assertions or {}).items():
            address, target = number(address), number(target)
            self._branch_target(address, target, "分支断言")
            normalized[address] = target
        self.branch_assertions = normalized

    def set_forced_branches(self, forced: dict) -> None:
        """Force the program counter after the instruction at each address, skipping it."""
        normalized = {}
        for address, target in (forced or {}).items():
            address, target = number(address), number(target)
            self._branch_target(address, target, "强制分支")
            normalized[address] = target
        self.forced_branches = normalized

    @property
    def checkpoints(self) -> dict[str, int]:
        return {name: address for address, name in self._checkpoint_labels.items()}

    def set_checkpoints(self, checkpoints: dict) -> None:
        self._checkpoint_labels = {address: name for name, address in normalize_checkpoints(self.case, checkpoints).items()}

    def set_coverage(self, enabled: bool = True) -> None:
        """Collect the edge between each pair of dispatched instructions, for coverage-guided fuzzing.

        The set is not cleared by run(); a caller that wants one run's edges clears it first.
        """
        self.coverage = set() if enabled else None

    def set_touched(self, enabled: bool = True) -> None:
        """Record the exact address and size of every read and write, for input discovery."""
        self.touched = set() if enabled else None

    def _stop(self, reason: str, **detail):
        self.reason = reason
        self.detail = detail
        self.uc.emu_stop()

    def _boundary(self, address: int, size: int) -> bool:
        if address == self.return_pc:
            self._stop("returned")
        elif address == self.case.end:
            self._stop("range_end")
        elif not within(self.code, address, size):
            self._outside_code(address)
        else:
            return False
        return True

    def _outside_code(self, address: int) -> None:
        detail = {"address": hex(address)}
        name = self._import_name(address)
        if name:
            detail["import"] = name
        self._stop("outside_code", **detail)

    def _record(self, kind: str, address: int, size: int, **fields):
        if not any(k == kind and address < end and start < address + size for k, start, end in self.probes):
            return
        self.seen_events += 1
        self.events.append({"kind": kind, "pc": hex(self.pc), "address": hex(address), "size": size, **fields})

    def _code(self, engine, address, size, _):
        trace = self._register_trace
        if trace is not None:
            values = trace.snapshot(engine)
            # At the next code hook the previous dispatch has finished, even when
            # this address is a breakpoint or the end of the loaded range.
            trace.finish(address, values, "completed")
        previous = self._last_dispatched_pc
        coverage = self.coverage
        if coverage is not None:
            coverage.add((previous, address))
        stub = self._stub_table.get(address)
        if stub is not None:
            # A configured stub may replace code at a replay breakpoint.
            if address in self.breakpoints and not (self.executed == 0 and self.skip_break == address):
                self._stop("breakpoint", address=hex(address))
                return
            self._apply_stub(address, stub)
            return
        if previous is not None and (previous in self.watched_branches or previous in self.branch_assertions):
            expected = self.branch_assertions.get(previous)
            matched = expected is None or expected == address
            self._branch_checks.append({"address": hex(previous), "actual": hex(address),
                                        "expected": None if expected is None else hex(expected),
                                        "matched": matched})
            if not matched:
                self._stop("branch_mismatch", address=hex(previous), expected=hex(expected), actual=hex(address))
                return
        forced = self.forced_branches.get(address)
        if forced is not None:
            self.executed += 1
            self._last_dispatched_pc = address
            self._forced.append({"address": hex(address), "target": hex(forced)})
            self._stub_redirect = forced
            self.uc.emu_stop()
            return
        valid_length = size == 4 if self.case.arch == "arm64" else 1 <= size <= 15
        if self._boundary(address, size if valid_length else 1):
            return
        if not valid_length:
            self._stop("invalid_instruction", address=hex(address))
            return
        checkpoint = self._checkpoint_labels.get(address)
        if (checkpoint or address in self.breakpoints) and not (self.executed == 0 and self.skip_break == address):
            detail = {"checkpoint": {"kind": checkpoint, "address": hex(address)}} if checkpoint else {}
            self._stop("breakpoint", address=hex(address), **detail)
            return
        if self.executed >= self.budget:
            self._stop("instruction_limit")
            return
        if self._deadline is not None and (trace is not None or not self.executed & 0xFF) and monotonic() >= self._deadline:
            self._stop("timeout")
            return
        self.executed += 1
        self._last_dispatched_pc = address
        if trace is not None:
            trace.start(address, size, values)
        self._record("code", address, size)

    def _memory(self, engine, access, address, size, value, _):
        if self.reason != "running":
            return
        if self._deadline is not None:
            # A string instruction repeats inside one dispatched instruction, so the deadline
            # has to be watched here as well as in the code hook.
            self._memory_events += 1
            if not self._memory_events & 0x3FF and monotonic() >= self._deadline:
                self._stop("timeout")
                return
        touched = self.touched
        if touched is not None:
            touched.add((address, size))
        kind = ACCESS[access]
        if len(self.accessed) < MAX_ACCESSED_CHUNKS:
            self.accessed.add(address // ACCESS_CHUNK * ACCESS_CHUNK)
        valid = self.writable if kind == "write" else self.readable
        if not within(valid, address, size):
            self._memory_fault(kind, address, size)
            return
        # Unicorn's callback value is at most 64 bits, even for a wider write.
        fields = {"value": hex(value & ((1 << (8 * size)) - 1))} if kind == "write" and size <= 8 else {}
        self._record(kind, address, size, **fields)
        if kind == "read" and size <= 8 and address in self.imports.got:
            self._last_got_read = (address, int.from_bytes(engine.mem_read(address, size), "little"))
        trace = self._register_trace
        if trace is None or trace.pending is None or not (
                trace.capture_memory or trace.capture_arguments or trace.capture_stack):
            return
        argument = stack_offset = None
        if trace.capture_stack and self.stack.start <= address and address + size <= self.stack.end:
            stack_offset = address - self.initial_sp
        else:
            argument = next(((index, address - start) for start, end, index in self.argument_buffers
                             if start <= address and address + size <= end), None)
            if not (trace.capture_arguments and argument is not None) and not (
                    trace.capture_memory and within(self.user_buffers, address, size)
                    and any(k == kind and start <= address and address + size <= end for k, start, end in self.probes)):
                return
        captured = None
        if size <= 8 and len(trace.memory) < MAX_MEMORY_EVENTS_PER_INSTRUCTION:
            captured = (value & ((1 << (8 * size)) - 1) if kind == "write"
                        else int.from_bytes(engine.mem_read(address, size), "little"))
        trace.access(kind, address, size, captured, argument, stack_offset)

    def _invalid(self, engine, access, address, size, value, _):
        kind = ACCESS[access]
        if self.reason == "running" and kind == "fetch":
            stub = self._stub_table.get(address)
            if stub is None:
                name = self._import_name(address)
                stub = self._stub_by_name.get(name) if name else None
            if stub is not None:
                self._apply_stub(address, stub)
                return False
        if self.reason == "running" and not (kind == "fetch" and self._boundary(address, 1)):
            self._memory_fault(kind, address, size)
        return False

    def _memory_fault(self, kind, address, size):
        if not within(self.readable, address, size):
            cause = "unmapped_memory"
        elif kind == "write" and not within(self.writable, address, size):
            cause = "read_only_memory"
        else:
            cause = "memory_access_denied"
        detail = {"access": kind, "address": hex(address), "size": size, "pc": hex(self.pc),
                  "evidence_kind": cause}
        argument = self._argument_at(address)
        if argument is not None:
            # A small argument value used as an address is the usual sign of a pointer
            # parameter that was filled with a plain integer.
            detail["argument_index"] = argument
            detail["hint"] = (f"访存地址与参数 {argument} 的初始值相同，"
                              f"该参数可能被当作指针使用。")
        self._stop("memory_fault", **detail)

    def _argument_at(self, address: int) -> int | None:
        """Return the 1-based argument whose initial value covers this address."""
        width = self.arch.bits // 8
        for index, value in enumerate(self.initial_args, 1):
            if value and value <= address < value + width:
                return index
        return None

    def _interrupt(self, engine, interrupt, _):
        if interrupt == 0x80 and self.syscalls is not None and self.case.arch == "x86":
            self._apply_syscall()
            return
        self._stop("cpu_interrupt", number=interrupt, pc=hex(self.pc))

    def _syscall(self, engine, _):
        self._apply_syscall()

    def _apply_syscall(self) -> None:
        """Model one Linux syscall; an unmodeled number still stops the run."""
        if self.syscalls is None or self.case.arch not in _SYSCALL_ARGUMENTS:
            self._stop("unmodeled_system_call", pc=hex(self.pc))
            return
        number_register = self.arch.registers[self.arch.return_register]
        number = self.uc.reg_read(number_register)
        args = tuple(self.uc.reg_read(self.arch.registers[name])
                     for name in _SYSCALL_ARGUMENTS[self.case.arch])
        context = SyscallContext(number, args, self.read, self.write, self.syscall_state, self._allocate)
        try:
            value = apply_syscall(self.syscalls["model"], context)
        except (SyscallError, ValueError, OSError, uc.UcError) as error:
            self._stop("syscall_error", pc=hex(self.pc), number=number, error=str(error))
            return
        if value is None:
            self._stop("unmodeled_system_call", pc=hex(self.pc), number=number)
            return
        value &= (1 << self.arch.bits) - 1
        self.uc.reg_write(number_register, value)
        self._syscalls.append({"pc": hex(self.pc), "number": number, "return": hex(value)})

    def _allocate(self, address: int, size: int) -> int:
        """Map guest memory for a modeled mmap and report the address."""
        length = (max(size, 1) + PAGE - 1) // PAGE * PAGE
        base = address if address and address % PAGE == 0 else self._next_free_page()
        try:
            self.uc.mem_map(base, length, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        except uc.UcError as error:
            raise SyscallError(f"无法映射 {base:#x} 起的 {length} 字节：{error}") from error
        self.readable = sorted([*self.readable, (base, base + length)])
        self.writable = sorted([*self.writable, (base, base + length)])
        return base

    def _next_free_page(self) -> int:
        candidate = 0x20000000 if self.arch.bits == 32 else 0x200000000000
        taken = [*self.readable, *self.writable]
        while any(start <= candidate < end for start, end in taken):
            candidate += PAGE
        return candidate

    def run(self, steps: int = 10_000, timeout_ms: int = 250, trace_limit: int = 64,
            register_trace: list[str] | None = None, *,
            register_trace_sink: Callable[[dict], None] | None = None,
            sink_registers: Sequence[str] | None = None, capture_memory: bool = False,
            capture_arguments: bool = False, capture_stack: bool = False,
            inline_timeout: bool = False, snapshot_registers: bool = True) -> dict:
        """Run until the function returns, a configured stop is reached or a limit applies.

        Pass inline_timeout to enforce the time limit from the hooks instead of Unicorn's own
        timer, which costs a thread round trip per run on Windows; a caller that runs many short
        fresh sessions wants that. Pass snapshot_registers=False to skip the full register
        snapshots a caller that only reads the stop reason does not use.
        """
        if not 1 <= steps <= MAX_STEPS or not 1 <= timeout_ms <= MAX_TIMEOUT_MS or not 0 <= trace_limit <= MAX_TRACE:
            raise ValueError("Limits: 1–100000 instructions, 1–1000 ms, 0–1024 trace events")
        if self.reason != "ready" and self.reason not in RESUMABLE_STOPS:
            raise ValueError(f"Session stopped with {self.reason}; reset it before running again")
        trace = None
        if register_trace is not None or register_trace_sink is not None:
            implicit_inline = register_trace_sink is not None and sink_registers is None
            has_inline = register_trace is not None or implicit_inline
            inline = self._select_trace_registers(register_trace or []) if has_inline else {}
            if sink_registers is None:
                saved = inline
            else:
                saved = self._select_trace_registers(list(sink_registers)) if sink_registers else {}
            trace = _RegisterTrace(inline, saved, trace_limit if has_inline else 0, register_trace_sink,
                                   capture_memory, capture_arguments and bool(self.argument_buffers),
                                   capture_stack and self.case.debugger_stack is None)
        before = self.read_registers() if snapshot_registers else {}
        self.skip_break = self.pc if self.reason == "breakpoint" else None
        self.reason = "running"
        self.detail = {}
        self.budget = steps
        self.executed = 0
        self._memory_events = 0
        self._last_dispatched_pc = None
        self.events = deque(maxlen=trace_limit)
        self.seen_events = 0
        self._register_trace = trace
        self._stub_redirect = None
        self._stub_calls = []
        self._syscalls = []
        self._branch_checks = []
        self._forced = []
        self.accessed = set()
        end = self.case.end if self.return_pc is None else self.return_pc + PAGE - 1
        deadline = monotonic() + timeout_ms / 1000
        self._deadline = deadline if inline_timeout else None
        try:
            while True:
                remaining = max(1, int((deadline - monotonic()) * 1000))
                try:
                    self.uc.emu_start(self.pc, end, timeout=0 if inline_timeout else remaining * 1000)
                except uc.UcError as error:
                    if self._stub_redirect is None:
                        if self.reason == "running":
                            self.reason = "engine_error"
                            self.detail = {"error": str(error)}
                        break
                    # The stub stopped an invalid fetch; the redirect below resumes the run.
                if self._stub_redirect is None or self.reason != "running":
                    break
                if self._deadline is not None and monotonic() >= self._deadline:
                    self._stop("timeout")
                    break
                self.uc.reg_write(self.arch.registers[self.arch.pc], self._stub_redirect)
                self._stub_redirect = None
        finally:
            self._register_trace = None
            self._deadline = None
        if self.reason == "running":
            if self.uc.query(uc.UC_QUERY_TIMEOUT):
                self.reason = "timeout"
            elif not self._boundary(self.pc, 1):
                self.reason = "engine_stop"
        after = self.read_registers() if snapshot_registers else {
            self.arch.return_register: hex(self.uc.reg_read(self.arch.registers[self.arch.return_register]))}
        result = {
            "reason": self.reason, "pc": hex(self.pc), "instructions_dispatched": self.executed,
            "detail": self.detail, "return_register": self.arch.return_register,
            "return_value": after[self.arch.return_register],
            "changed_registers": ({name: val for name, val in after.items() if val != before[name]}
                                  if snapshot_registers else {}),
            "trace": list(self.events), "trace_events_omitted": self.seen_events - len(self.events),
            "stubs": list(self._stub_calls), "stub_output": list(self.stub_state.output),
            "stub_warnings": list(self._stub_warnings),
            "syscalls": list(self._syscalls),
            "syscall_output": [] if self.syscall_state is None else list(self.syscall_state.output),
            "branches": list(self._branch_checks), "forced": list(self._forced),
        }
        if trace is not None:
            if trace.pending is not None:
                status = "unconfirmed"
                if self.reason in {"returned", "range_end", "outside_code"}:
                    # A branch can finish and then stop on an out-of-range fetch,
                    # without a code hook at the destination.
                    status = "completed"
                elif self.reason in {"memory_fault", "cpu_interrupt", "unmodeled_system_call"}:
                    status = "partial"
                trace.finish(self.pc, trace.snapshot(self.uc), status)
            result["register_trace"] = list(trace.events)
            result["register_trace_events_omitted"] = trace.count - len(trace.events)
        result["stop"] = summarize_stop(
            result,
            last_dispatched_pc=hex(self._last_dispatched_pc) if self._last_dispatched_pc is not None else None,
            can_resume=self.reason in RESUMABLE_STOPS,
        )
        return result
