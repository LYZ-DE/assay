"""Store an explicitly exported case and its fixed initial inputs for replay."""

import re
from dataclasses import dataclass, field

from .case import (IMAGE_SPAN_KINDS, MAX_ADDRESS, MAX_IMAGE, MAX_IMPORT_NAME, MAX_IMPORTS, MAX_SPANS, Case, Span,
                   normalize_checkpoints, number)
from .local_records import load_record, save_record
from .stubs import Stub, describe_stub_bindings, parse_stubs, stubs_to_json
from .syscalls import parse_syscalls


# These limits are part of the version 1 file format.
MAX_ARGS = 32
MAX_BUFFERS = 16
MAX_REGISTERS = 64
PAGE_SIZE = 4096
MAX_CONFIG_BYTES = 2 * MAX_IMAGE + 256 * 1024
_CASE_FIELDS = {"version", "arch", "abi", "name", "start", "end", "spans"}


@dataclass(frozen=True)
class RunConfig:
    case: Case
    args: tuple[int, ...]
    registers: dict[str, int]
    buffers: tuple[Span, ...]
    signature: dict | None
    checkpoints: dict[str, int] = field(default_factory=dict)
    stubs: tuple[Stub, ...] = ()
    syscalls: dict | None = None


def _object(value, fields, label, *, optional=()):
    if not isinstance(value, dict) or not fields <= value.keys() <= fields.union(optional):
        raise ValueError(f"Invalid fields in {label}")
    return value


def _unsigned(value, label):
    if isinstance(value, str) and not re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20}", value):
        raise ValueError(f"{label} must be an unsigned decimal or hexadecimal value")
    try:
        return number(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{label} must fit an unsigned 64-bit value") from error


def _text(value, label, limit):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    return value[:limit]


def _signature(value):
    if value is None:
        return None
    raw = _object(value, {"status", "note", "parameters", "allow_positional"}, "function signature")
    status, positional, parameters = raw["status"], raw["allow_positional"], raw["parameters"]
    if (status not in ("stored", "guessed", "manual") or type(positional) is not bool
            or not isinstance(parameters, (tuple, list)) or len(parameters) > MAX_ARGS):
        raise ValueError("Invalid function signature metadata")
    clean = []
    for index, value in enumerate(parameters, 1):
        item = _object(value, {"name", "type_name", "bits", "signed", "is_pointer"}, f"parameter {index}")
        if (type(item["bits"]) is not int or item["bits"] not in (8, 16, 32, 64)
                or type(item["signed"]) is not bool or type(item["is_pointer"]) is not bool):
            raise ValueError(f"Invalid type metadata for parameter {index}")
        clean.append({**item, "name": _text(item["name"], "Parameter name", 160),
                      "type_name": _text(item["type_name"], "Parameter type", 256)})
    return {"status": status, "note": _text(raw["note"], "Signature note", 512),
            "parameters": clean, "allow_positional": positional}


def _spans(value, kinds, maximum, label):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{label} must contain at most {maximum} spans")
    spans = []
    total = 0
    for raw in value:
        item = _object(raw, {"start", "bytes", "kind"}, f"{label} span")
        start = _unsigned(item["start"], "Span address")
        encoded = item["bytes"]
        if (item["kind"] not in kinds or not isinstance(encoded, str)
                or not encoded or len(encoded) % 2 or total + len(encoded) // 2 > MAX_IMAGE):
            raise ValueError(f"Invalid or oversized {label} span")
        try:
            data = bytes.fromhex(encoded)
        except ValueError as error:
            raise ValueError(f"{label} span bytes must be hexadecimal") from error
        if len(data) * 2 != len(encoded) or start + len(data) > MAX_ADDRESS + 1:
            raise ValueError(f"Invalid address or byte range in {label}")
        spans.append(Span(start, data, item["kind"]))
        total += len(data)
    return tuple(spans)


def _decode(document):
    raw = _object(document, {"version", "case", "args", "registers", "buffers", "signature"}, "run configuration",
                  optional=("checkpoints", "stubs", "syscalls"))
    base = _object(raw["case"], _CASE_FIELDS, "case", optional=("selection", "debugger_stack", "imports"))
    if type(raw["version"]) is not int or raw["version"] != 1 or type(base["version"]) is not int or base["version"] != 1:
        raise ValueError("Unsupported run configuration version")
    selection = base.get("selection")
    debugger_stack = _unsigned(base["debugger_stack"], "Debugger stack") if "debugger_stack" in base else None
    if "selection" in base and type(selection) is not bool:
        raise ValueError("Case selection must be a boolean")
    arch, abi = base["arch"], base["abi"]
    if not all(isinstance(item, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,15}", item) for item in (arch, abi)):
        raise ValueError("Invalid case architecture or ABI")
    start, end = _unsigned(base["start"], "Entry"), _unsigned(base["end"], "End")
    image = _spans(base["spans"], IMAGE_SPAN_KINDS, MAX_SPANS, "case")
    buffers = _spans(raw["buffers"], ("buffer",), MAX_BUFFERS, "input buffer")
    if start >= end or not any(span.kind == "code" and span.start <= start < span.end for span in image):
        raise ValueError("Case entry must be in a code span and precede the end")
    if len(image) + len(buffers) > MAX_SPANS or sum(len(span.data) for span in (*image, *buffers)) > MAX_IMAGE:
        raise ValueError("Captured code, data and buffers exceed the configuration limit")
    for index, buffer in enumerate(buffers):
        if debugger_stack is None and (buffer.start % PAGE_SIZE or len(buffer.data) % PAGE_SIZE):
            raise ValueError("Input buffers must use 4096-byte address and size alignment")
        if any(buffer.start < span.end and span.start < buffer.end for span in (*image, *buffers[:index])):
            raise ValueError("Input buffers must not overlap captured code, data or other buffers")

    if not isinstance(raw["args"], (list, tuple)) or len(raw["args"]) > MAX_ARGS:
        raise ValueError(f"Use at most {MAX_ARGS} integer arguments")
    args = tuple(_unsigned(value, f"Argument {index}") for index, value in enumerate(raw["args"], 1))
    if not isinstance(raw["registers"], dict) or len(raw["registers"]) > MAX_REGISTERS:
        raise ValueError("Invalid initial register mapping")
    registers = {}
    for name, value in raw["registers"].items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,15}", name) or name.lower() in registers:
            raise ValueError("Invalid or duplicate initial register name")
        registers[name.lower()] = _unsigned(value, f"Register {name}")
    raw_imports = base.get("imports", {})
    if not isinstance(raw_imports, dict) or len(raw_imports) > MAX_IMPORTS:
        raise ValueError("Invalid import names in case")
    imports = {number(address): _text(name, "Import name", MAX_IMPORT_NAME)
               for address, name in raw_imports.items()}
    case = Case(arch, abi, start, end, image, _text(base["name"], "Case name", 1024), selection, debugger_stack,
                imports)
    checkpoints = normalize_checkpoints(case, raw.get("checkpoints", {}))
    return RunConfig(case, args, registers, buffers, _signature(raw["signature"]), checkpoints,
                     parse_stubs(raw.get("stubs")), parse_syscalls(raw.get("syscalls")))


def export_config(case: Case, *, args=(), registers=None, buffers=(), signature=None, checkpoints=None,
                  stubs=(), syscalls=None) -> str:
    """Write a new snapshot and return its opaque configuration ID."""
    config = _decode({"version": 1, "case": case.to_json(), "args": args,
                      "registers": {} if registers is None else registers,
                      "buffers": [span.to_json() for span in buffers], "signature": signature,
                      "checkpoints": {} if checkpoints is None else checkpoints,
                      "stubs": stubs_to_json(parse_stubs(list(stubs))),
                      "syscalls": parse_syscalls(syscalls)})
    return save_record("run-configs", config_document(config), limit=MAX_CONFIG_BYTES, label="Run configuration")


def config_document(config: RunConfig) -> dict:
    """Encode a configuration as the document a run configuration record stores."""
    document = {"version": 1, "case": config.case.to_json(), "args": [hex(value) for value in config.args],
                "registers": {name: hex(value) for name, value in config.registers.items()},
                "buffers": [span.to_json() for span in config.buffers], "signature": config.signature}
    if config.checkpoints:
        document["checkpoints"] = {name: hex(value) for name, value in config.checkpoints.items()}
    if config.stubs:
        document["stubs"] = stubs_to_json(config.stubs)
    if config.syscalls is not None:
        document["syscalls"] = config.syscalls
    return document


def parse_config(document: dict) -> RunConfig:
    """Validate a configuration document that did not come from the local store."""
    return _decode(document)


def load_config(config_id: str) -> RunConfig:
    """Load a bounded local snapshot selected by its ID."""
    return _decode(load_record("run-configs", config_id, limit=MAX_CONFIG_BYTES, label="Run configuration"))


def with_stubs(config: RunConfig, stubs) -> RunConfig:
    """Replace the stubs of a configuration; None keeps the saved ones."""
    if stubs is None:
        return config
    from dataclasses import replace

    return replace(config, stubs=parse_stubs(stubs))


def with_syscalls(config: RunConfig, syscalls) -> RunConfig:
    """Replace the syscall model of a configuration; None keeps the saved one."""
    if syscalls is None:
        return config
    from dataclasses import replace

    return replace(config, syscalls=parse_syscalls(syscalls))


def snapshot_diagnostics(case: Case, registers: dict[str, int], buffers: tuple[Span, ...]) -> dict | None:
    """Report what a debugger snapshot is missing, so an unfaithful capture stays visible."""
    if case.debugger_stack is None:
        return None
    from .engine import ARCHITECTURES

    architecture = ARCHITECTURES[case.arch]
    # The program counter is carried by the case entry, not by a register override.
    expected = sorted(name for name in architecture.registers if name != architecture.pc)
    report = {"missing_registers": [name for name in expected if name not in registers]}
    pointer = registers.get(architecture.sp)
    stack = next((span for span in buffers
                  if pointer is not None and span.start <= pointer < span.end), None)
    if stack is not None and pointer is not None:
        page = max(stack.start, pointer // 4096 * 4096)
        chunk = stack.data[page - stack.start:page - stack.start + 4096]
        report["stack_page_nonzero_bytes"] = sum(1 for byte in chunk if byte)
        report["stack_span_bytes"] = len(stack.data)
        report["stack_span_nonzero_bytes"] = sum(1 for byte in stack.data if byte)
    return report


def snapshot_warnings(diagnostics: dict | None) -> list[str]:
    """Turn snapshot diagnostics into lines a person can act on."""
    if not diagnostics:
        return []
    warnings = []
    if diagnostics.get("missing_registers"):
        warnings.append("调试快照缺少通用寄存器：" + ", ".join(diagnostics["missing_registers"])
                        + "。复跑状态与真实暂停状态不一致。")
    if diagnostics.get("stack_page_nonzero_bytes") == 0:
        warnings.append("栈指针所在页全部为零，复跑读不到真实的栈内容。")
    return warnings


def describe_config(config_id: str) -> dict:
    """Read the saved target and setup without opening an IDA database."""
    from .execution_context import describe_arguments, describe_initial_setup
    from .sessions import describe_target

    config = load_config(config_id)
    description = {
        **describe_target(config.case, config.buffers), "config_id": config_id, "signature": config.signature,
        "arguments": describe_arguments(config.case, len(config.args), args=config.args),
        "register_overrides": {name: hex(value) for name, value in config.registers.items()},
        "initial_setup": describe_initial_setup(config.case, config.args, config.registers, config.buffers),
        "stubs": stubs_to_json(config.stubs),
        "stub_bindings": describe_stub_bindings(config.case, config.stubs),
        "syscalls": config.syscalls,
    }
    if config.checkpoints:
        description["checkpoints"] = {name: hex(value) for name, value in config.checkpoints.items()}
    diagnostics = snapshot_diagnostics(config.case, config.registers, config.buffers)
    if diagnostics is not None:
        description["snapshot"] = diagnostics
        description["snapshot_warnings"] = snapshot_warnings(diagnostics)
    return description
