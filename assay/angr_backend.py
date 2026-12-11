"""Execute a local IDA case as one concrete angr path with an ABI call frame."""

from collections import deque
from time import monotonic

from .case import IMAGE_SPAN_KINDS, MAX_IMAGE, MAX_SPANS, Case, number
from .stop_info import summarize_stop


STACK_SIZE = 0x10000
MAX_INSTRUCTIONS = 10_000
MAX_TIMEOUT_MS = 10_000
MAX_TRACE = 1024
MAX_ARGS = 32

ARCHITECTURES = {
    "x86": ("X86", "eip", "esp", "eax", "eax ebx ecx edx esi edi ebp esp eip"),
    "x86_64": ("AMD64", "rip", "rsp", "rax", "rax rbx rcx rdx rsi rdi rbp rsp rip r8 r9 r10 r11 r12 r13 r14 r15"),
    "arm64": ("AARCH64", "pc", "sp", "x0", " ".join(f"x{i}" for i in range(31)) + " sp pc"),
}

CALL_CONVENTIONS = {
    ("x86", "cdecl"): "SimCCCdecl",
    ("x86_64", "sysv64"): "SimCCSystemVAMD64",
    ("x86_64", "win64"): "SimCCMicrosoftAMD64",
    ("arm64", "aapcs64"): "SimCCAArch64",
    # For non-variadic full-width integer arguments, Windows follows AAPCS64.
    ("arm64", "winarm64"): "SimCCAArch64",
}


class _StateStop(Exception):
    def __init__(self, reason, detail, state):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail
        self.state = state


def _ranges(intervals):
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _stack_base(case):
    base = 0x70000000 if case.arch == "x86" else 0x700000000000
    while (base <= case.end <= base + STACK_SIZE
           or any(base < span.end and span.start <= base + STACK_SIZE for span in case.spans)):
        base -= STACK_SIZE * 2
    return base


def _validate_case(case, bits):
    limit = 1 << bits
    if len(case.spans) > MAX_SPANS or sum(len(span.data) for span in case.spans) > MAX_IMAGE:
        raise ValueError("Case exceeds the mapped image size limit")
    if any(not 0 <= span.start < span.end <= limit or span.kind not in (IMAGE_SPAN_KINDS | {"buffer"})
           for span in case.spans):
        raise ValueError("Invalid memory span")
    code = _ranges((span.start, span.end) for span in case.spans if span.kind == "code")
    if not (case.start < case.end < limit and any(start <= case.start < end for start, end in code)):
        raise ValueError("Entry must be inside exported code and precede the stop address")
    if case.arch == "arm64" and (case.start % 4 or case.end % 4):
        raise ValueError("ARM64 entry and stop addresses must be 4-byte aligned")
    return code


PIN_CANDIDATES = 8


def _inspect_field(state, name):
    """Read an in-flight inspect attribute without tripping angr's deprecation warning."""
    attrs = getattr(state.inspect, "attrs", None)
    return getattr(state.inspect if attrs is None else attrs, name)


def _set_inspect_field(state, name, value):
    attrs = getattr(state.inspect, "attrs", None)
    setattr(state.inspect if attrs is None else attrs, name, value)


def _pin_pc(state):
    try:
        return hex(state.solver.eval(state.regs.ip))
    except Exception:  # noqa: BLE001 - diagnostics only
        return None


def _without(ranges, excluded):
    """Remove the excluded intervals from the given ranges."""
    pieces = list(ranges)
    for cut_start, cut_end in excluded:
        remaining = []
        for start, end in pieces:
            if cut_end <= start or cut_start >= end:
                remaining.append((start, end))
                continue
            if start < cut_start:
                remaining.append((start, cut_start))
            if cut_end < end:
                remaining.append((cut_end, end))
        pieces = remaining
    return pieces


def _within(expression, ranges):
    """Constrain an expression to the given address ranges."""
    from angr import claripy

    parts = [claripy.And(claripy.UGE(expression, start), claripy.ULT(expression, end))
             for start, end in ranges]
    return parts[0] if len(parts) == 1 else claripy.Or(*parts)


def _added(state, constraint):
    """Return the constraints a solver add produced.

    The solver groups constraints by variable, so a new one is not appended at the end of the
    flat list. The objects that were not in the solver before are the ones just added.
    """
    before = {id(item) for item in state.solver.constraints}
    state.solver.add(constraint)
    return [item for item in state.solver.constraints if id(item) not in before]


def _pin_expression(state, expression, ranges, pins, kind, preferred=None):
    """Replace a symbolic address, size or jump target with one satisfying value.

    The value is constrained, so the state stays feasible. The expression is first restricted
    to the preferred ranges when that is satisfiable, and to the allowed ranges otherwise, so
    the search keeps following pointers into memory it actually captured instead of an
    arbitrary value. The constraint objects are kept with the record so the caller can tell
    its own pins apart from the conditions the program itself produced.
    """
    from angr import claripy

    added = []
    for candidate_ranges in ([preferred, ranges] if preferred else [ranges]):
        if not candidate_ranges:
            continue
        restriction = _within(expression, candidate_ranges)
        if state.solver.satisfiable(extra_constraints=[restriction]):
            added.extend(_added(state, restriction))
            break
    candidates = state.solver.eval_upto(expression, PIN_CANDIDATES)
    concrete = next((item for item in candidates
                     if any(start <= item < end for start, end in ranges)), candidates[0])
    added.extend(_added(state, expression == concrete))
    pins.append({"kind": kind, "value": hex(concrete),
                 "mapped": any(start <= concrete < end for start, end in ranges),
                 "pc": _pin_pc(state), "constraints": added})
    return claripy.BVV(concrete, expression.size())


MAX_PIN_EVENTS = 8


def pin_summary(pins) -> dict:
    """Report the pointer dereferences a search had to pin, without the solver objects."""
    kinds: dict[str, int] = {}
    for item in pins:
        kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
    return {"count": len(pins), "kinds": kinds,
            "events": [{"kind": item["kind"], "value": item["value"], "mapped": item["mapped"],
                        "pc": item["pc"]} for item in pins[:MAX_PIN_EVENTS]]}


def _guard_memory(state, event, readable, writable=None, pins=None, code=()):
    address = _inspect_field(state, f"mem_{event}_address")
    length = _inspect_field(state, f"mem_{event}_length")
    if pins is not None:
        allowed = writable if (event == "write" and writable is not None) else readable
        # A data pointer is far more likely to address data than the captured instructions.
        preferred = _without(allowed, code)
        if address is not None and not isinstance(address, int) and address.symbolic:
            address = _pin_expression(state, address, allowed, pins, "address", preferred)
            _set_inspect_field(state, f"mem_{event}_address", address)
        if length is not None and not isinstance(length, int) and length.symbolic:
            length = _pin_expression(state, length, (), pins, "size")
            _set_inspect_field(state, f"mem_{event}_length", length)
    if isinstance(address, int):
        concrete_address = address
    else:
        concrete_address = None if address is None or address.symbolic else state.solver.eval(address)
    if not isinstance(length, int):
        length = None if length is None or length.symbolic else state.solver.eval(length)
    if concrete_address is None or length is None:
        if pins is not None:
            # A search may reach an access whose size angr has not resolved yet; the concrete
            # replay still checks every access, so let the search keep going.
            return
        raise _StateStop("symbolic_state", {"access": event, "description": "Address or size is symbolic"}, state)
    if length and not any(start <= concrete_address and concrete_address + length <= end for start, end in readable):
        cause = "unmapped_memory"
    elif length and writable is not None and not any(start <= concrete_address and concrete_address + length <= end
                                                     for start, end in writable):
        cause = "read_only_memory"
    else:
        return
    raise _StateStop("memory_fault", {"access": event, "address": hex(concrete_address), "size": length,
                                      "evidence_kind": cause}, state)


def _registers(state, names):
    values = {}
    for name in names:
        register = state.regs.eflags if name == "rflags" else state.registers.load(name, inspect=False, disable_actions=True)
        values[name] = "symbolic" if register.symbolic else hex(state.solver.eval(register))
    return values


def prepare_state(case, args=None, registers=None, pins=None):
    """Build the same captured machine state for execution and path search.

    Pass a list as pins to let the memory guard concretize a symbolic access address instead of
    stopping the path; the guard records every choice in that list.
    """
    import angr
    from angr import calling_conventions, sim_type

    if (case.arch, case.abi) not in CALL_CONVENTIONS:
        raise ValueError(f"Unsupported architecture or ABI: {case.arch}/{case.abi}")
    arch_name, pc_name, sp_name, return_register, names = ARCHITECTURES[case.arch]
    names = names.split()
    # CLE only needs an architecture and a minimal blob. The captured bytes
    # below are the source for both VEX instruction lifting and data reads.
    project = angr.load_shellcode(b"\x00", arch_name, load_address=case.start, auto_load_libs=False)
    bits = project.arch.bits
    code = _validate_case(case, bits)
    arguments = [number(value) for value in args or []]
    if any(value >= 1 << bits for value in arguments):
        raise ValueError(f"Integer arguments must fit {bits} bits")

    snapshot = case.debugger_stack is not None
    stack_start = _stack_base(case)
    return_pc = stack_start + STACK_SIZE
    options = {angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS}
    base = project.factory.blank_state(addr=case.start, stack_end=return_pc, stack_size=STACK_SIZE,
                                       add_options=options, remove_options={angr.options.UNICORN})
    if not snapshot:
        base.memory.store(stack_start, bytes(STACK_SIZE), inspect=False, disable_actions=True)
    for span in case.spans:
        base.memory.store(span.start, span.data, inspect=False, disable_actions=True)
    if snapshot:
        if arguments:
            raise ValueError("调试快照沿用捕获时的参数位置，请通过寄存器和缓冲区提供固定输入。")
        if not registers or sp_name not in registers:
            raise ValueError("调试快照缺少栈指针。")
        if pc_name in registers and number(registers[pc_name]) != case.start:
            raise ValueError("快照指令指针必须与配置起点一致。")
        state = base
        stack_start = case.debugger_stack
        return_pc = None
    else:
        cc = getattr(calling_conventions, CALL_CONVENTIONS[(case.arch, case.abi)])(project.arch)
        word = sim_type.SimTypeNum(bits, signed=False)
        prototype = sim_type.SimTypeFunction([word] * len(arguments), word).with_arch(project.arch)
        # call_state treats an explicit stack_base as callee SP. Leave room for
        # stack arguments above it and account for the return slot on x86.
        entry_sp = return_pc - 0x400 - (bits // 8 if case.arch != "arm64" else 0)
        state = project.factory.call_state(case.start, *arguments, prototype=prototype, cc=cc, base_state=base,
                                           stack_base=entry_sp, ret_addr=return_pc)

    fixed = {pc_name, sp_name, "x30"} if case.arch == "arm64" else {pc_name, sp_name}
    if snapshot:
        fixed = set()
        names = names + ["rflags"] if case.arch == "x86_64" else names
    for name, raw in (registers or {}).items():
        name = name.lower()
        value = number(raw)
        if name not in names or name in fixed or value >= 1 << bits:
            raise ValueError(f"Invalid initial register value for {name}; PC, SP and return link are set by the ABI frame")
        if name == "rflags":
            state.regs.eflags = value
        else:
            state.registers.store(name, value, inspect=False, disable_actions=True)

    stack_ranges = [] if snapshot else [(stack_start, return_pc)]
    readable = _ranges([*stack_ranges, *((span.start, span.end) for span in case.spans)])
    writable = _ranges([*stack_ranges, *((span.start, span.end) for span in case.spans if span.is_writable)])
    state.inspect.b("mem_read", when=angr.BP_BEFORE,
                    action=lambda current: _guard_memory(current, "read", readable, pins=pins, code=code))
    state.inspect.b("mem_write", when=angr.BP_BEFORE,
                    action=lambda current: _guard_memory(current, "write", readable, writable,
                                                          pins=pins, code=code))

    return project, state, code, stack_start, return_pc, names


def run(case: Case, args: list[int | str] | None = None, *, instructions: int = 1024,
        timeout_ms: int = 1500, registers: dict[str, int | str] | None = None,
        register_trace: list[str] | None = None, trace_limit: int = 64, stubs=()) -> dict:
    """Run one concrete path with integer ABI arguments and bounded execution.

    The selected bytes and their loaded data are the complete guest image. A
    transfer or access outside that image and its synthetic stack stops the run
    unless a configured stub models the call at that address.
    """
    try:
        import angr
        from angr import calling_conventions, sim_type
    except ImportError as error:
        raise RuntimeError("Install angr in the Assay angr runtime to use this backend") from error

    from .stubs import (apply_stub_state, bind_stubs, new_stub_state, parse_stubs, prepare_angr_stubs,
                        state_arguments)

    if (case.arch, case.abi) not in CALL_CONVENTIONS:
        raise ValueError(f"Unsupported architecture or ABI: {case.arch}/{case.abi}")
    if not 1 <= instructions <= MAX_INSTRUCTIONS or not 1 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise ValueError("Use 1–10000 instructions and 1–10000 ms")
    if not 0 <= trace_limit <= MAX_TRACE:
        raise ValueError("Use a trace limit of 0–1024 events")
    if len(args or []) > MAX_ARGS:
        raise ValueError("Use at most 32 integer arguments")
    arch_name, pc_name, sp_name, return_register, names = ARCHITECTURES[case.arch]
    names = names.split()
    if register_trace is not None:
        tracked = list(dict.fromkeys(name.lower() for name in register_trace)) or [name for name in names if name != pc_name]
        if invalid := set(tracked) - set(names):
            raise ValueError(f"Unknown angr trace register: {sorted(invalid)[0]}")

    configured = parse_stubs(list(stubs or ()))
    project, state, code, stack_start, return_pc, names = prepare_state(case, args, registers)
    direct, hooked, missing = prepare_angr_stubs(project, case, configured)
    table, _, imports = bind_stubs(case, direct)
    hooked_names = {int(item["address"], 16): item["name"] for item in hooked}
    stub_state = new_stub_state(direct)
    initial = _registers(state, names)
    rows = deque(maxlen=trace_limit)
    deadline = monotonic() + timeout_ms / 1000
    executed = 0
    last_dispatched_pc = None
    detail = {}
    stub_calls = []
    while True:
        pc = state.addr
        if table and pc in table:
            try:
                state, record = apply_stub_state(state, case, table[pc], stub_state, pc)
            except _StateStop as error:
                reason, detail = error.reason, {**error.detail, "pc": hex(pc)}
                break
            except Exception as error:  # a stub that cannot model the call stops the run
                reason, detail = "stub_error", {"pc": hex(pc), "error": str(error)}
                break
            stub_calls.append(record)
            executed += 1
            last_dispatched_pc = pc
            continue
        if pc == return_pc or pc == case.end:
            reason = "returned" if pc == return_pc else "range_end"
            break
        if project.is_hooked(pc):
            # An angr procedure model stands in for the code here, so angr has to step it.
            if executed == instructions or monotonic() >= deadline:
                reason = "instruction_limit" if executed == instructions else "timeout"
                break
            procedure = project.hooked_by(pc)
            prototype = getattr(procedure, "prototype", None)
            try:
                args, _ = state_arguments(state, case, len(getattr(prototype, "args", ()) or ()))
            except Exception:  # noqa: BLE001 - the record must not stop a step that works
                args = []
            before = _registers(state, tracked) if register_trace is not None else {}
            status = "completed"
            executed += 1
            last_dispatched_pc = pc
            try:
                successors = project.factory.successors(state)
                if len(successors.flat_successors) != 1 or successors.unconstrained_successors:
                    reason, detail = "symbolic_state", {"pc": hex(pc), "description": "No unique concrete successor"}
                    status = "unconfirmed"
                else:
                    state = successors.flat_successors[0]
            except _StateStop as error:
                reason, detail = error.reason, {**error.detail, "pc": hex(pc)}
                state = error.state
                status = "partial"
            except (angr.errors.SimError, angr.errors.AngrError) as error:
                reason, detail = "engine_error", {"pc": hex(pc), "error": str(error)}
                status = "unconfirmed"
            if register_trace is not None:
                after = _registers(state, tracked)
                rows.append({"address": hex(pc), "size": 0, "next_pc": hex(state.addr), "status": status,
                             "changes": {name: {"before": before[name], "after": after[name]}
                                         for name in tracked if before[name] != after[name]}})
            if status != "completed":
                break
            stub_calls.append({"address": hex(pc), "name": hooked_names.get(pc, ""), "behavior": "angr",
                               "args": [hex(item) for item in args],
                               "return": _registers(state, [return_register])[return_register]})
            continue
        end = next((end for start, end in code if start <= pc < end), None)
        if end is None:
            reason, detail = "outside_code", {"address": hex(pc)}
            name = imports.name_for(last_dispatched_pc) if last_dispatched_pc is not None else None
            if name is None and last_dispatched_pc is not None:
                name = imports.calls.get(last_dispatched_pc)
            if name:
                detail["import"] = name
            break
        if executed == instructions or monotonic() >= deadline:
            reason = "instruction_limit" if executed == instructions else "timeout"
            break
        if pc < case.end < end:
            end = case.end
        count = min(end - pc, 4 if case.arch == "arm64" else 15)
        memory = state.memory.load(pc, count, inspect=False, disable_actions=True)
        if memory.symbolic:
            reason, detail = "symbolic_state", {"pc": hex(pc), "description": "Instruction bytes are symbolic"}
            break
        data = state.solver.eval(memory, cast_to=bytes)
        try:
            block = project.factory.block(pc, insn_bytes=data, num_inst=1).vex
        except (angr.errors.SimError, angr.errors.AngrError) as error:
            reason, detail = "invalid_instruction", {"address": hex(pc), "error": str(error)}
            break
        if not 1 <= block.size <= count or block.instructions != 1 or block.jumpkind == "Ijk_NoDecode":
            reason, detail = "invalid_instruction", {"address": hex(pc)}
            break
        if block.jumpkind.startswith("Ijk_Sys"):
            reason, detail = "unmodeled_system_call", {"pc": hex(pc)}
            break
        if not block.jumpkind in {"Ijk_Boring", "Ijk_Call", "Ijk_Ret", "Ijk_InvalICache"}:
            reason, detail = "cpu_interrupt", {"pc": hex(pc), "description": block.jumpkind}
            break

        before = _registers(state, tracked) if register_trace is not None else {}
        status = "completed"
        executed += 1
        last_dispatched_pc = pc
        try:
            successors = project.factory.successors(state, irsb=block)
            if len(successors.flat_successors) != 1 or successors.unconstrained_successors:
                reason, detail = "symbolic_state", {"pc": hex(pc), "description": "No unique concrete successor"}
                status = "unconfirmed"
            else:
                state = successors.flat_successors[0]
        except _StateStop as error:
            reason, detail = error.reason, {**error.detail, "pc": hex(pc)}
            state = error.state
            status = "partial"
        except (angr.errors.SimError, angr.errors.AngrError) as error:
            reason, detail = "engine_error", {"pc": hex(pc), "error": str(error)}
            status = "unconfirmed"
        if register_trace is not None:
            after = _registers(state, tracked)
            rows.append({"address": hex(pc), "size": block.size, "next_pc": hex(state.addr), "status": status,
                         "changes": {name: {"before": before[name], "after": after[name]}
                                     for name in tracked if before[name] != after[name]}})
        if status != "completed":
            break

    values = _registers(state, names)
    result = {"backend": "angr", "reason": reason, "pc": hex(state.addr), "instructions_dispatched": executed,
              "detail": detail, "return_register": return_register, "return_value": values[return_register],
              "initial_frame": {sp_name: initial[sp_name], "stack_base": hex(stack_start),
                                "return_address": hex(return_pc) if return_pc is not None else None},
              "registers": values, "changed_registers": {name: value for name, value in values.items()
                                                         if initial[name] != value},
              "stubs": stub_calls, "angr_procedures": hooked,
              "missing_angr_procedures": missing,
              "trace": [], "trace_events_omitted": 0}
    if register_trace is not None:
        result.update(register_trace=list(rows), register_trace_events_omitted=executed - len(rows),
                      initial_registers={name: initial[name] for name in tracked},
                      trace_register_names=tracked)
    result["stop"] = summarize_stop(
        result, last_dispatched_pc=hex(last_dispatched_pc) if last_dispatched_pc is not None else None,
    )
    return result
