"""Model selected external calls so emulated code can run past its imports.

A stub is applied when execution reaches a configured transfer address. The address
comes from an explicit request, from a PLT stub found in the captured ELF image, or
from the GOT slot an indirect call read. Unconfigured imports still stop the run and
report the resolved import name.
"""

from dataclasses import dataclass, field

from .abi import arm64_branch, argument_locations, pointer_slot
from .case import Case, number


MAX_STUBS = 64
MAX_STUB_CALLS = 10_000
MAX_STRING = 4096
MAX_VIRTUAL_FILE = 65536
MAX_OUTPUT = 256
HANDLE_BASE = 0x1000
_STUB_FIELDS = {"name", "address", "behavior", "return_value", "params"}
_REQUIRED_FIELDS = {"name", "behavior"}

# A paused process reads these fields to decide whether a debugger is attached.
_PROC_STATUS = (
    b"Name:\tassay\n"
    b"State:\tR (running)\n"
    b"Tgid:\t1\n"
    b"Pid:\t1\n"
    b"PPid:\t0\n"
    b"TracerPid:\t0\n"
    b"Uid:\t0\t0\t0\t0\n"
    b"Gid:\t0\t0\t0\t0\n"
    b"FDSize:\t64\n"
    b"Groups:\t0\n"
)


class StubError(Exception):
    """A stub cannot model the call with the memory the session mapped."""


@dataclass(frozen=True)
class Stub:
    name: str
    behavior: str
    address: int | None = None
    return_value: int | None = None
    params: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Imports:
    """Import names resolved from the captured image."""

    got: dict[int, str] = field(default_factory=dict)
    plt: dict[int, str] = field(default_factory=dict)
    # Call instructions that transfer through a named slot, kept for reporting only.
    calls: dict[int, str] = field(default_factory=dict)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.got.values())))

    def name_for(self, address: int) -> str | None:
        return self.plt.get(address) or self.got.get(address)


def parse_stubs(value) -> tuple[Stub, ...]:
    """Validate an explicit stub list from a run configuration or a tool call."""
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_STUBS:
        raise ValueError(f"Use at most {MAX_STUBS} stubs")
    stubs = []
    for index, raw in enumerate(value, 1):
        try:
            if (not isinstance(raw, dict) or not _REQUIRED_FIELDS <= raw.keys() <= _STUB_FIELDS
                    or not isinstance(raw["name"], str) or not 1 <= len(raw["name"]) <= 64):
                raise ValueError("桩需要名称和行为，可选地址、返回值和参数。")
            behavior = raw["behavior"]
            if behavior not in BEHAVIORS:
                raise ValueError(f"未知行为 {behavior!r}，可用：{', '.join(sorted(BEHAVIORS))}")
            params = raw.get("params", {})
            if not isinstance(params, dict) or any(not isinstance(key, str) for key in params):
                raise ValueError("桩参数必须是对象。")
            return_value = raw.get("return_value")
            stubs.append(Stub(raw["name"], behavior,
                              None if raw.get("address") is None else number(raw["address"]),
                              None if return_value is None else number(return_value), dict(params)))
        except (TypeError, ValueError) as error:
            raise ValueError(f"第 {index} 个桩。{error}") from error
    return tuple(stubs)


def stubs_to_json(stubs: tuple[Stub, ...]) -> list[dict]:
    result = []
    for stub in stubs:
        item = {"name": stub.name, "behavior": stub.behavior}
        if stub.address is not None:
            item["address"] = hex(stub.address)
        if stub.return_value is not None:
            item["return_value"] = hex(stub.return_value)
        if stub.params:
            item["params"] = dict(stub.params)
        result.append(item)
    return result


class StubState:
    """Virtual files, handles and captured output shared by the stubs of one session."""

    def __init__(self, files: dict[str, bytes] | None = None, stdin: bytes = b""):
        self.files = {"/proc/self/status": _PROC_STATUS}
        for path, data in (files or {}).items():
            self.files[path] = bytes(data)[:MAX_VIRTUAL_FILE]
        self.stdin = bytes(stdin)[:MAX_VIRTUAL_FILE]
        self.stdin_offset = 0
        self.handles: dict[int, dict] = {}
        self.next_handle = HANDLE_BASE
        self.output: list[str] = []

    def open(self, path: str) -> int:
        if path == "/dev/stdin" or path == "stdin":
            handle = self.next_handle
            self.next_handle += 1
            self.handles[handle] = {"path": path, "data": self.stdin, "offset": 0, "stdin": True}
            return handle
        data = self.files.get(path)
        if data is None:
            return 0
        handle = self.next_handle
        self.next_handle += 1
        self.handles[handle] = {"path": path, "data": data, "offset": 0, "stdin": False}
        return handle

    def stream(self, handle: int) -> dict | None:
        if handle == 1 or handle == 0:
            return {"path": "stdout", "data": b"", "offset": 0, "stdin": False, "write_only": True}
        return self.handles.get(handle)

    def read(self, handle: int, size: int) -> bytes:
        stream = self.stream(handle)
        if stream is None or stream.get("write_only"):
            return b""
        chunk = stream["data"][stream["offset"]:stream["offset"] + size]
        stream["offset"] += len(chunk)
        return chunk

    def read_line(self, handle: int, limit: int) -> bytes:
        stream = self.stream(handle)
        if stream is None or stream.get("write_only"):
            return b""
        data = stream["data"]
        start = stream["offset"]
        end = data.find(b"\n", start)
        end = len(data) if end < 0 else end + 1
        chunk = data[start:min(end, start + limit)]
        stream["offset"] = start + len(chunk)
        return chunk

    def write_output(self, text: str) -> None:
        if len(self.output) < MAX_OUTPUT:
            self.output.append(text)


class StubContext:
    """The guest state a behavior may read and write."""

    def __init__(self, stub: Stub, args: tuple[int, ...], read, write, state: StubState, width: int = 8):
        self.stub = stub
        self.args = args
        self._read = read
        self._write = write
        self.state = state
        self.params = stub.params
        self.width = width  # the pointer width of the guest, for values a stub writes back

    def arg(self, index: int) -> int:
        return self.args[index] if index < len(self.args) else 0

    def read(self, address: int, size: int) -> bytes:
        return self._read(address, size)

    def write(self, address: int, data: bytes) -> None:
        self._write(address, data)

    def string(self, address: int) -> bytes:
        if not address:
            return b""
        data = bytearray()
        while len(data) < MAX_STRING:
            chunk = self._read(address + len(data), 1)
            if not chunk or chunk == b"\0":
                break
            data += chunk
        return bytes(data)


def _ptrace(context: StubContext) -> int:
    # PTRACE_TRACEME succeeds only when no tracer is attached; returning 0 hides a debugger.
    return number(context.params.get("return", 0))


def _fopen(context: StubContext) -> int:
    return context.state.open(context.string(context.arg(0)).decode("utf-8", "replace"))


def _fgets(context: StubContext) -> int:
    buffer, size, stream = context.arg(0), context.arg(1), context.arg(2)
    if not buffer or size < 2:
        return 0
    line = context.state.read_line(stream, size - 1)
    if not line:
        return 0
    context.write(buffer, line[:size - 1] + b"\0")
    return buffer


def _fread(context: StubContext) -> int:
    buffer, size, count, stream = context.arg(0), context.arg(1), context.arg(2), context.arg(3)
    if not buffer or size < 1 or count < 1:
        return 0
    data = context.state.read(stream, size * count)
    if not data:
        return 0
    context.write(buffer, data)
    return len(data) // size


def _fclose(context: StubContext) -> int:
    context.state.handles.pop(context.arg(0), None)
    return 0


def _fflush(context: StubContext) -> int:
    return 0


def _puts(context: StubContext) -> int:
    text = context.string(context.arg(0)).decode("utf-8", "replace")
    context.state.write_output(text)
    return len(text.encode("utf-8")) + 1


def _printf(context: StubContext) -> int:
    text = context.string(context.arg(0)).decode("utf-8", "replace")
    context.state.write_output(text)
    return len(text.encode("utf-8"))


def _fprintf(context: StubContext) -> int:
    text = context.string(context.arg(1)).decode("utf-8", "replace")
    context.state.write_output(text)
    return len(text.encode("utf-8"))


def _strlen(context: StubContext) -> int:
    return len(context.string(context.arg(0)))


def _memcmp(context: StubContext) -> int:
    left, right, size = context.arg(0), context.arg(1), context.arg(2)
    if not size:
        return 0
    first, second = context.read(left, size), context.read(right, size)
    return (first > second) - (first < second)


def _strstr(context: StubContext) -> int:
    haystack, needle = context.string(context.arg(0)), context.string(context.arg(1))
    if not needle:
        return context.arg(0)
    index = haystack.find(needle)
    return 0 if index < 0 else context.arg(0) + index


def _strcspn(context: StubContext) -> int:
    text, reject = context.string(context.arg(0)), context.string(context.arg(1))
    for index, byte in enumerate(text):
        if byte in reject:
            return index
    return len(text)


def _strtol(context: StubContext) -> int:
    text = context.string(context.arg(0)).decode("ascii", "replace")
    body = text.lstrip()
    base = context.arg(2)
    sign = 1
    if body[:1] in ("+", "-"):
        sign = -1 if body[0] == "-" else 1
        body = body[1:]
    # A 0x prefix only counts when a hexadecimal digit follows it; a lone 0 is octal.
    prefixed = (base in (0, 16) and len(body) > 2 and body[:2].lower() == "0x"
                and body[2] in "0123456789abcdefABCDEF")
    if prefixed:
        body, base = body[2:], 16
    elif base == 0:
        base = 8 if body[:1] == "0" else 10
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"[:base]
    value, consumed = 0, 0
    for character in body.lower():
        if character not in digits:
            break
        value, consumed = value * base + digits.index(character), consumed + 1
    end = context.arg(1)
    if end:
        # The leading whitespace, the sign and the prefix are consumed along with the digits.
        offset = len(text) - len(body) + consumed
        context.write(end, (context.arg(0) + offset).to_bytes(context.width, "little"))
    return sign * value


def _clock_gettime(context: StubContext) -> int:
    timespec = context.arg(1)
    if timespec:
        context.write(timespec, bytes(16))
    return 0


def _return(context: StubContext) -> int:
    return number(context.stub.return_value or 0)


def _stop(context: StubContext) -> int:
    raise StubError(f"桩 {context.stub.name} 被配置为停止执行。")


def _angr_only(context: StubContext) -> int:
    raise StubError(f"桩 {context.stub.name} 使用 angr 过程模型，只能用于 angr 求解与 angr 运行。")


BEHAVIORS = {
    "ptrace": (4, _ptrace),
    "fopen": (2, _fopen),
    "fgets": (3, _fgets),
    "fread": (4, _fread),
    "fclose": (1, _fclose),
    "fflush": (1, _fflush),
    "puts": (1, _puts),
    "printf": (1, _printf),
    "fprintf": (2, _fprintf),
    "strlen": (1, _strlen),
    "memcmp": (3, _memcmp),
    "strstr": (2, _strstr),
    "strcspn": (2, _strcspn),
    "strtol": (3, _strtol),
    "clock_gettime": (2, _clock_gettime),
    "return": (0, _return),
    "stop": (0, _stop),
    "angr": (0, _angr_only),
}

# Behaviors only the angr interpreter can apply.
ANGR_ONLY = frozenset({"angr"})

# What a client needs to write a stub without reading the source.
BEHAVIOR_DOCS = {
    "ptrace": {"args": 4, "summary": "反调试：按未附加调试器返回", "params": {"return": "返回值，默认 0"}},
    "fopen": {"args": 2, "summary": "打开虚拟文件并返回句柄，未知路径返回 0",
              "params": {"files": "{路径: 十六进制内容}，与内置的 /proc/self/status 合并"}},
    "fgets": {"args": 3, "summary": "从句柄读一行写入缓冲区并返回缓冲区地址",
              "params": {"stdin": "标准输入的十六进制字节"}},
    "fread": {"args": 4, "summary": "从句柄读字节写入缓冲区并返回元素个数", "params": {}},
    "fclose": {"args": 1, "summary": "关闭句柄并返回 0", "params": {}},
    "fflush": {"args": 1, "summary": "返回 0", "params": {}},
    "puts": {"args": 1, "summary": "把文本记入 stub_output 并返回长度加一", "params": {}},
    "printf": {"args": 1, "summary": "把格式串记入 stub_output 并返回长度", "params": {}},
    "fprintf": {"args": 2, "summary": "把第二个参数（格式串）记入 stub_output 并返回长度", "params": {}},
    "strlen": {"args": 1, "summary": "按客体内存计算字符串长度", "params": {}},
    "memcmp": {"args": 3, "summary": "按客体内存比较字节，返回 -1、0 或 1", "params": {}},
    "strstr": {"args": 2, "summary": "返回子串地址，未找到返回 0", "params": {}},
    "strcspn": {"args": 2, "summary": "返回首个被拒绝字符的位置", "params": {}},
    "strtol": {"args": 3, "summary": "解析整数并在第二个参数处写入结束指针", "params": {}},
    "clock_gettime": {"args": 2, "summary": "写入全零的 timespec 并返回 0", "params": {}},
    "return": {"args": 0, "summary": "返回桩的 return_value 字段", "params": {}},
    "stop": {"args": 0, "summary": "停止执行并报告桩错误", "params": {}},
    "angr": {"args": 0, "summary": "改用 angr 自带的过程模型（仅 angr 求解与 angr 运行可用）", "params": {}},
}

_RETURN_REGISTERS = {"x86": "eax", "x86_64": "rax", "arm64": "x0"}
_STACK_REGISTERS = {"x86": "esp", "x86_64": "rsp", "arm64": "sp"}
_PC_REGISTERS = {"x86": "eip", "x86_64": "rip", "arm64": "pc"}
_WIDTHS = {"x86": 4, "x86_64": 8, "arm64": 8}


class SymbolicInputs:
    """Stub-provided bytes as symbolic vectors, with everything else left concrete.

    A capture rarely holds the file a program reads, so the bytes come from a stub. Making
    them symbolic lets a search decide a goal by changing what the stub hands over, which is
    the only way to solve a target whose input is a file or standard input.
    """

    def __init__(self, sources: dict[str, bytes], regions: list[tuple[str, int, int]]):
        from angr import claripy

        self.sources = dict(sources)
        self.regions = list(regions)
        self.variables: dict[str, tuple[str, int, int]] = {}
        self._symbols = []
        for index, (source, offset, size) in enumerate(self.regions):
            name = f"stubinput_{index}"
            self._symbols.append(claripy.BVS(name, size * 8))
            self.variables[name] = (source, offset, size)

    def read(self, source: str, offset: int, size: int):
        """The bytes of one source in address order, symbolic where a region covers them."""
        from angr import claripy

        data = self.sources.get(source, b"")
        chunk = data[offset:offset + size]
        if not chunk:
            return b""
        parts = []
        for index in range(len(chunk)):
            position = offset + index
            found = next(((symbol, start, length) for symbol, (name, start, length)
                          in zip(self._symbols, self.regions)
                          if name == source and start <= position < start + length), None)
            if found is None:
                parts.append(claripy.BVV(chunk[index], 8))
                continue
            symbol, start, length = found
            parts.append(symbol.get_byte(position - start))
        return claripy.Concat(*parts) if len(parts) > 1 else parts[0]


def _state_string(state, address: int, limit: int = MAX_STRING) -> str:
    """Read a C string from an angr state, concretizing each byte."""
    if not address:
        return ""
    endness = state.arch.memory_endness
    data = bytearray()
    while len(data) < limit:
        byte = state.solver.eval(state.memory.load(address + len(data), 1, endness=endness,
                                                   inspect=False, disable_actions=True), cast_to=bytes)
        if byte == b"\0":
            break
        data += byte
    return data.decode("utf-8", "replace")


def _stub_string(state, address: int, case, limit: int = MAX_STRING) -> str:
    """Read a C string the way a stub sees it: from the captured image when it has the bytes.

    A search symbolizes captured memory, so reading the argument from the state would hand
    the stub whatever model the solver picked. The path is not what such a search solves for.
    """
    read = _image_reader(case)
    if read(address, 1) is None:
        return _state_string(state, address, limit)
    data = bytearray()
    while len(data) < limit:
        chunk = read(address + len(data), 1)
        if not chunk or chunk == b"\0":
            break
        data += chunk
    return data.decode("utf-8", "replace")


def _symbolic_input_behavior(state, stub: Stub, args: list[int], symbolic: SymbolicInputs,
                             case=None) -> int:
    """Model fopen, fgets and fread over symbolic stub input, with per-state handles."""
    from angr import claripy

    key = "assay_stub_handles"
    handles = dict(state.globals[key]) if key in state.globals else {}
    if stub.behavior == "fopen":
        path = _stub_string(state, args[0], case)
        source = "stdin" if path in ("/dev/stdin", "stdin") else path
        if source not in symbolic.sources:
            return 0
        handle = HANDLE_BASE + len(handles) + 1
        handles[handle] = {"source": source, "offset": 0}
        state.globals[key] = handles
        return handle
    entry = handles.get(args[-1])
    if entry is None:
        return 0
    data = symbolic.sources[entry["source"]]
    offset = entry["offset"]
    if offset >= len(data):
        return 0
    if stub.behavior == "fgets":
        buffer, size = args[0], args[1]
        if not buffer or size < 2:
            return 0
        end = data.find(b"\n", offset)
        end = len(data) if end < 0 else end + 1
        length = min(end - offset, size - 1)
        if length <= 0:
            return 0
        payload = symbolic.read(entry["source"], offset, length)
        state.memory.store(buffer, claripy.Concat(payload, claripy.BVV(0, 8)),
                          inspect=False, disable_actions=True)
        handles[args[-1]] = {**entry, "offset": offset + length}
        state.globals[key] = handles
        return buffer
    buffer, size, count = args[0], args[1], args[2]
    if not buffer or size < 1 or count < 1:
        return 0
    length = min(size * count, len(data) - offset)
    state.memory.store(buffer, symbolic.read(entry["source"], offset, length),
                      inspect=False, disable_actions=True)
    handles[args[-1]] = {**entry, "offset": offset + length}
    state.globals[key] = handles
    return length // size


def state_arguments(state, case: Case, arity: int) -> tuple[list[int], list[int]]:
    """Read the integer ABI arguments of a call from an angr state, and the symbolic ones."""
    width = _WIDTHS[case.arch]
    endness = state.arch.memory_endness
    sp = state.solver.eval(getattr(state.regs, _STACK_REGISTERS[case.arch]))
    args, symbolic = [], []
    for index, location in enumerate(argument_locations(case.arch, case.abi, arity)):
        if isinstance(location, str):
            expression = getattr(state.regs, location)
        else:
            expression = state.memory.load(sp + location, width, endness=endness, inspect=False,
                                           disable_actions=True)
        if expression.symbolic:
            symbolic.append(index)
        args.append(state.solver.eval(expression))
    return args, symbolic


def apply_stub_state(state, case, stub: Stub, stub_state: StubState, address: int,
                      symbolic_inputs=None):
    """Model one external call on an angr state and return to its caller."""
    arity, behavior = BEHAVIORS[stub.behavior]
    width = _WIDTHS[case.arch]
    endness = state.arch.memory_endness
    sp_name, pc_name = _STACK_REGISTERS[case.arch], _PC_REGISTERS[case.arch]
    sp = state.solver.eval(getattr(state.regs, sp_name))
    if case.arch == "arm64":
        return_address = state.solver.eval(state.regs.x30)
    else:
        return_address = state.solver.eval(state.memory.load(sp, width, endness=endness, inspect=False,
                                                            disable_actions=True))

    def read(where, size):
        return state.solver.eval(state.memory.load(where, size, endness=endness, inspect=False,
                                                   disable_actions=True), cast_to=bytes)

    def write(where, data):
        state.memory.store(where, data, inspect=False, disable_actions=True)

    args, symbolic = state_arguments(state, case, arity)
    if symbolic_inputs is not None and stub.behavior in ("fopen", "fgets", "fread"):
        value = _symbolic_input_behavior(state, stub, args, symbolic_inputs, case) & ((1 << (width * 8)) - 1)
    else:
        value = behavior(StubContext(stub, tuple(args), read, write, stub_state, width)) & ((1 << (width * 8)) - 1)
    state.registers.store(_RETURN_REGISTERS[case.arch], value, inspect=False, disable_actions=True)
    if case.arch != "arm64":
        state.registers.store(sp_name, sp + width, inspect=False, disable_actions=True)
    state.registers.store(pc_name, return_address, inspect=False, disable_actions=True)
    record = {"address": hex(address), "name": stub.name, "behavior": stub.behavior,
              "args": [hex(item) for item in args], "return": hex(value)}
    if symbolic:
        # A symbolic argument was pinned to one model, so fields can stop influencing the path here.
        record["symbolic_args"] = symbolic
    return state, record

# The name an ELF import usually carries for each behavior.
IMPORT_ALIASES = {
    "ptrace": "ptrace",
    "fopen": "fopen", "fopen64": "fopen",
    "fgets": "fgets",
    "fread": "fread",
    "fclose": "fclose",
    "fflush": "fflush",
    "puts": "puts",
    "printf": "printf", "fprintf": "fprintf",
    "strlen": "strlen",
    "memcmp": "memcmp",
    "strstr": "strstr",
    "strcspn": "strcspn",
    "strtol": "strtol", "__isoc23_strtol": "strtol",
    "clock_gettime": "clock_gettime",
}


def _import_candidates(name: str) -> tuple[str, ...]:
    """Names a stub may be written against for an import IDA suffixed with a number."""
    if "_" in name:
        base, _, suffix = name.rpartition("_")
        if base and suffix.isdigit():
            return (name, base)
    return (name,)


def behavior_for_import(name: str) -> str | None:
    """Return the builtin behavior that models an import name."""
    for candidate in _import_candidates(name):
        behavior = IMPORT_ALIASES.get(candidate)
        if behavior is not None:
            return behavior
    return None


def describe_imports(case: Case) -> dict:
    """Report the imports of a captured image and the behaviors that can model them."""
    resolved = resolve_imports(case)
    return {
        "names": list(resolved.names),
        "plt": {hex(address): name for address, name in sorted(resolved.plt.items())},
        "got": {hex(address): name for address, name in sorted(resolved.got.items())},
        "behaviors": sorted(BEHAVIORS),
        "behavior_docs": BEHAVIOR_DOCS,
        "aliases": dict(IMPORT_ALIASES),
        "suggested_stubs": {"unicorn": suggested_stubs(case, engine="unicorn"),
                            "angr": suggested_stubs(case, engine="angr")},
    }


def suggested_stubs(case: Case, *, engine: str = "unicorn") -> list[dict]:
    """Build one stub per resolved import for the chosen engine."""
    if engine not in ("unicorn", "angr"):
        raise ValueError("引擎应为 unicorn 或 angr。")
    stubs = []
    for name in resolve_imports(case).names:
        behavior = "angr" if engine == "angr" else behavior_for_import(name)
        if behavior is not None:
            stubs.append({"name": name, "behavior": behavior})
    return stubs


def describe_stub_bindings(case: Case, stubs: tuple[Stub, ...]) -> list[dict]:
    """Report where each configured stub actually binds, so an unmatched stub is visible."""
    table, _, _ = bind_stubs(case, stubs)
    result = []
    for stub in stubs:
        bound = sorted(address for address, item in table.items() if item is stub)
        result.append({"name": stub.name, "behavior": stub.behavior,
                       "engine": "angr" if stub.behavior in ANGR_ONLY else "unicorn",
                       "address": None if stub.address is None else hex(stub.address),
                       "bound": [hex(address) for address in bound], "matched": bool(bound)})
    return result


def bind_stubs(case: Case, stubs: tuple[Stub, ...]) -> tuple[dict[int, Stub], dict[str, Stub], Imports]:
    """Map transfer addresses to stubs, resolving import names from the captured image."""
    imports = resolve_imports(case)
    table: dict[int, Stub] = {}
    by_name: dict[str, Stub] = {}
    for stub in stubs:
        by_name[stub.name] = stub
        if stub.address is not None:
            table[stub.address] = stub
            continue
        for address, name in (*imports.plt.items(), *imports.got.items()):
            if stub.name in _import_candidates(name):
                table[address] = stub
    return table, by_name, imports


def new_stub_state(stubs: tuple[Stub, ...]) -> StubState:
    """Build the virtual files and standard input the configured stubs ask for."""
    files: dict[str, bytes] = {}
    stdin = b""
    for stub in stubs:
        for path, data in (stub.params.get("files") or {}).items():
            files[str(path)] = bytes.fromhex(data) if isinstance(data, str) else bytes(data)
        if "stdin" in stub.params:
            value = stub.params["stdin"]
            stdin = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    return StubState(files, stdin)


MEMORY_BEHAVIORS = frozenset({"memcmp", "strlen", "strstr", "strcspn", "strtol"})


def symbolic_search_stubs(stubs):
    """Use angr's own models for the stubs that read guest memory, so they stay symbolic.

    A builtin model pins a symbolic argument to one model, which drops the bytes it read from
    the path constraints and makes a memory comparison look independent of the input.
    """
    requests = stubs_to_json(parse_stubs(list(stubs)))
    for item in requests:
        if item["behavior"] in MEMORY_BEHAVIORS:
            item["behavior"] = "angr"
    return requests


def prepare_angr_stubs(project, case: Case, stubs: tuple[Stub, ...]):
    """Hook angr-only stubs with angr's own procedure models.

    Returns the stubs the caller still applies itself, the hooked addresses and the import
    names angr cannot model at all. A stub angr has no model for falls back to the builtin
    behavior of the same import when one exists.
    """
    from angr import calling_conventions
    from angr.procedures import SIM_PROCEDURES

    from .angr_backend import CALL_CONVENTIONS

    # A procedure model without a calling convention falls back to the project default, which is
    # System V on AMD64 and reads the wrong registers for a Win64 target.
    convention = CALL_CONVENTIONS.get((case.arch, case.abi))
    cc = getattr(calling_conventions, convention)(project.arch) if convention else None
    table, _, _ = bind_stubs(case, stubs)
    direct, hooked, missing = [], [], []
    for stub in stubs:
        if stub.behavior not in ANGR_ONLY:
            direct.append(stub)
            continue
        names = (stub.name, behavior_for_import(stub.name))
        procedure = next((SIM_PROCEDURES[library][name]
                          for name in names if name
                          for library in ("libc", "glibc", "posix", "linux_kernel")
                          if name in SIM_PROCEDURES.get(library, {})), None)
        if procedure is None:
            builtin = behavior_for_import(stub.name)
            if builtin is None:
                missing.append(stub.name)
            else:
                direct.append(Stub(stub.name, builtin, stub.address, stub.return_value, stub.params))
            continue
        for address, item in table.items():
            if item is stub:
                project.hook(address, procedure(project=project, cc=cc))
                hooked.append({"address": hex(address), "name": stub.name})
    return tuple(direct), hooked, missing


def _image_reader(case: Case):
    spans = sorted(((span.start, span.data) for span in case.spans), key=lambda item: item[0])

    def read(address: int, size: int) -> bytes | None:
        for start, data in spans:
            if start <= address and address + size <= start + len(data):
                return data[address - start:address - start + size]
        return None

    return read


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def _u64(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 8], "little")


def _c_string(read, address: int) -> str:
    data = bytearray()
    while len(data) < MAX_STRING:
        chunk = read(address + len(data), 1)
        if not chunk or chunk == b"\0":
            break
        data += chunk
    return data.decode("ascii", "replace")


def _pe_imports(read, base: int) -> dict[int, str]:
    """Map IAT slots to import names from the import directory of a captured PE image."""
    header = read(base, 0x40)
    if header is None or header[:2] != b"MZ":
        return {}
    pe_offset = int.from_bytes(header[0x3C:0x40], "little")
    nt = read(base + pe_offset, 24)
    if nt is None or nt[:4] != b"PE\0\0":
        return {}
    optional = read(base + pe_offset + 24, 96)
    if optional is None:
        return {}
    magic = int.from_bytes(optional[:2], "little")
    if magic == 0x20B:
        directory_offset, pointer_size = 112, 8
    elif magic == 0x10B:
        directory_offset, pointer_size = 96, 4
    else:
        return {}
    directories = read(base + pe_offset + 24 + directory_offset, 16)
    if directories is None:
        return {}
    import_rva = int.from_bytes(directories[8:12], "little")  # data directory entry 1
    if not import_rva:
        return {}
    names: dict[int, str] = {}
    descriptor = base + import_rva
    for _ in range(64):
        entry = read(descriptor, 20)
        if entry is None or entry == bytes(20):
            break
        original_first_thunk = int.from_bytes(entry[0:4], "little")
        first_thunk = int.from_bytes(entry[16:20], "little")
        thunk_rva = original_first_thunk or first_thunk
        if thunk_rva and first_thunk:
            index = 0
            while index < 4096:
                thunk = read(base + thunk_rva + index * pointer_size, pointer_size)
                if thunk is None or int.from_bytes(thunk, "little") == 0:
                    break
                value = int.from_bytes(thunk, "little")
                if not value & (1 << (pointer_size * 8 - 1)) and read(base + value, 2) is not None:
                    names[base + first_thunk + index * pointer_size] = _c_string(read, base + value + 2)
                index += 1
        descriptor += 20
    return {address: name for address, name in names.items() if name}


def resolve_imports(case: Case) -> Imports:
    """Resolve the transfer addresses of a captured image to import names.

    IDA records the import slots and thunks it knows at capture time, which is the only
    source that works for an ordinary capture of a function. The ELF dynamic segment and
    the PE import directory are used when the captured image happens to contain them.
    """
    read = _image_reader(case)
    base = min((span.start for span in case.spans), default=0)
    if case.imports:
        return _imports_from_slots(case, dict(case.imports))
    header = read(base, 64)
    if header is None or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
        got = _pe_imports(read, base)
        return _imports_from_slots(case, got)
    if _u16(header, 16) not in (2, 3) or _u16(header, 18) != 62:  # ET_EXEC or ET_DYN on x86-64
        got = _pe_imports(read, base)
        return _imports_from_slots(case, got)
    phoff, phentsize, phnum = _u64(header, 32), _u16(header, 54), _u16(header, 56)
    dynamic = None
    for index in range(phnum):
        entry = read(base + phoff + index * phentsize, 56)
        if entry is None:
            return Imports()
        if int.from_bytes(entry[:4], "little") == 2:  # PT_DYNAMIC
            dynamic = (_u64(entry, 16), _u64(entry, 32))
    if dynamic is None:
        return Imports()
    tags: dict[int, int] = {}
    address = dynamic[0]
    while address < dynamic[0] + dynamic[1]:
        entry = read(address, 16)
        if entry is None:
            break
        tag = int.from_bytes(entry[:8], "little", signed=True)
        if tag == 0:
            break
        tags[tag] = _u64(entry, 8)
        address += 16
    strtab, symtab = tags.get(5), tags.get(6)
    jmprel, pltrelsz = tags.get(23), tags.get(2)
    syment = tags.get(11, 24)
    if strtab is None or symtab is None or jmprel is None or not pltrelsz:
        return Imports()
    got: dict[int, str] = {}
    for offset in range(0, pltrelsz, 24):
        entry = read(jmprel + offset, 24)
        if entry is None:
            break
        slot, info = _u64(entry, 0), _u64(entry, 8)
        if info & 0xFFFFFFFF != 7:  # R_X86_64_JUMP_SLOT
            continue
        symbol = read(symtab + (info >> 32) * syment, syment)
        if symbol is None:
            continue
        name = _c_string(read, strtab + int.from_bytes(symbol[:4], "little"))
        if name:
            got[slot] = name
    return _imports_from_slots(case, got)


def _imports_from_slots(case: Case, got: dict[int, str]) -> Imports:
    """Map the jumps and calls in captured code to the import slots they use.

    A jump through a slot (`jmp [mem]`, `br xN`) binds where it stands, because the caller has
    already placed the return address. A call through a slot (`call [mem]`, `blr xN`) binds at
    the address the slot holds: the stub models the callee, and only there is the return address
    of that call in place. Such a call instruction is recorded by name for reporting only.
    """
    plt: dict[int, str] = {}
    calls: dict[int, str] = {}
    read = _image_reader(case)
    width = _WIDTHS[case.arch]
    arm64 = case.arch == "arm64"

    def bind_callee(slot: int, name: str) -> None:
        target = read(slot, width)
        if target is not None:
            plt[int.from_bytes(target, "little")] = name

    for span in case.spans:
        if span.kind != "code":
            continue
        data, start = span.data, span.start
        index = 0
        while index + (4 if arm64 else 6) <= len(data):
            first = index  # where the instruction, or the prefix before it, starts
            at = first + (1 if not arm64 and data[first] == 0xF2 and data[first + 1] == 0xFF else 0)
            transfer = pointer_slot(data, start, at, case.arch)
            if transfer is None:
                index = first + (4 if arm64 else 1)
                continue
            slot, length, register = transfer
            index = at + length
            name = got.get(slot)
            if name is None:
                continue
            if register is None:
                if data[at + 1] == 0x15:  # call [mem]
                    calls[start + first] = name
                    bind_callee(slot, name)
                    continue
                plt[start + first] = name  # jmp [mem]
                if first >= 4 and data[first - 4:first] == b"\xf3\x0f\x1e\xfa":  # endbr64
                    plt[start + first - 4] = name
                continue
            # The pointer is in a register, so the branch through it is where the call lands.
            for offset in range(index, index + 8, 4):
                branch = arm64_branch(data, offset)
                if branch is None or branch[0] != register:
                    continue
                if branch[1]:  # blr xN
                    calls[start + offset] = name
                    bind_callee(slot, name)
                else:  # br xN
                    plt[start + offset] = name
                break
    return Imports(got=got, plt=plt, calls=calls)
