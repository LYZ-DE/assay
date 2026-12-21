"""Read bounded pages from an explicitly shared register trace."""

import json
import os
import re
import stat
from bisect import bisect_right
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from heapq import nsmallest
from itertools import chain, islice
from pathlib import Path
from uuid import uuid4

from .abi import MAX_CALL_ARGS
from .case import MAX_ADDRESS, MAX_SPANS, case_dir
from .trace_file import TraceSearch
from .trace_folding import fold_batches
from .trace_stack import touches_stack


MAX_LIMIT = 128
MAX_HEADER_BYTES = 256 * 1024
MAX_ROW_BYTES = 64 * 1024
MAX_PAGE_BYTES = 256 * 1024
MAX_SCAN_BYTES = 4 * 1024 * 1024
MAX_SCAN_ROWS = 4096
MAX_REGISTERS = 80
MAX_SEQUENCE_POINTS = 512
MAX_HISTORY_SCAN = 256
MAX_HISTORY_LIMIT = 128
MAX_MEMORY_EVENTS = 16
_REGISTER_NAME = re.compile(r"[a-z][a-z0-9_]{0,15}", re.ASCII)
_TRACE_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)


def _is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _trace_directory(*, create=False):
    directory = case_dir() / "shared-traces"
    if create:
        directory.mkdir(parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or _is_reparse(info):
        raise ValueError("Shared traces must reside in a regular local directory")
    return directory


def create_trace_path() -> tuple[str, Path]:
    """Allocate an ID and destination for the existing atomic trace writer."""
    directory = _trace_directory(create=True)
    trace_id = uuid4().hex
    return trace_id, directory / f"{trace_id}.trace"


def _validate_trace_id(trace_id):
    if not isinstance(trace_id, str) or not _TRACE_ID.fullmatch(trace_id):
        raise ValueError("Expected the 32-character trace ID shown in IDA")


@contextmanager
def _open_trace(trace_id):
    _validate_trace_id(trace_id)
    try:
        path = _trace_directory() / f"{trace_id}.trace"
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or _is_reparse(before):
            raise ValueError("Shared trace must be a regular local file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        stream = os.fdopen(os.open(path, flags), "rb")
    except FileNotFoundError as error:
        raise ValueError(f"Trace {trace_id} was not found. Copy its trace ID in IDA.") from error
    with stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened) or _is_reparse(path.lstat()):
            raise ValueError("Shared trace changed while opening it")
        yield stream, opened.st_size


def _json_line(stream, maximum, label):
    line = stream.readline(maximum + 1)
    if not line or len(line) > maximum or not line.endswith(b"\n"):
        raise ValueError(f"Missing, incomplete or oversized {label}")
    try:
        document = json.loads(line)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError(f"Invalid JSON in {label}") from error
    if not isinstance(document, dict):
        raise ValueError(f"Expected an object in {label}")
    return document


def _uint(value, label, *, minimum=0, maximum=MAX_ADDRESS):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} must be an integer between {minimum} and {maximum}")
    return value


def _address(value, label, *, maximum=MAX_ADDRESS):
    if isinstance(value, str):
        digits = 16 + (maximum > MAX_ADDRESS)
        if re.fullmatch(rf"0[xX][0-9a-fA-F]{{1,{digits}}}", value):
            value = int(value, 16)
        elif re.fullmatch(r"[0-9]{1,20}", value):
            value = int(value, 10)
    return hex(_uint(value, label, maximum=maximum))


def _maybe_address(value, label):
    return _address(value, label) if value is not None else None


def _text(value, label, maximum):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    return value[:maximum]


def _word(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,32}", value):
        raise ValueError("Invalid register value in trace")
    return value


def _stop_metadata(value):
    if not isinstance(value, dict) or not isinstance(value.get("reason"), str):
        raise ValueError("Invalid trace stop metadata")
    stop = {"reason": value["reason"][:64], "pc": _maybe_address(value.get("pc"), "Stop PC")}
    structured = value.get("summary")
    if structured is None:
        return stop
    if (not isinstance(structured, dict) or structured.get("reason") != stop["reason"]
            or structured.get("status") not in ("returned", "range_end", "paused", "blocked", "error")
            or type(structured.get("can_resume")) is not bool):
        raise ValueError("Invalid structured trace stop summary")
    stop["status"] = structured["status"]
    stop["can_resume"] = structured["can_resume"]
    for key in ("instruction_pc", "last_dispatched_pc", "target_pc"):
        if key in structured:
            stop[key] = _maybe_address(structured[key], key)
    value = structured.get("return_value")
    stop["return_value"] = _word(value) if value is not None else None
    register = structured.get("return_register_at_stop")
    if register is not None:
        name = register.get("name") if isinstance(register, dict) else None
        if not isinstance(name, str) or not _REGISTER_NAME.fullmatch(name):
            raise ValueError("Invalid stop register in trace")
        stop["return_register_at_stop"] = {"name": name, "value": _word(register.get("value"))}
    else:
        stop["return_register_at_stop"] = None
    if "memory" in structured:
        memory = structured["memory"]
        if not isinstance(memory, dict) or memory.get("access") not in ("read", "write", "fetch"):
            raise ValueError("Invalid memory stop in trace")
        stop["memory"] = {"access": memory["access"], "address": _address(memory.get("address"), "Memory address"),
                          "size": _uint(memory.get("size"), "Memory size", minimum=1)}
    if "error" in structured:
        stop["error"] = _text(structured["error"], "Stop error", 1024)
    return stop


def _code_ranges(ranges):
    if ranges is None:
        return []
    if not isinstance(ranges, list):
        raise ValueError("Invalid code range metadata")
    code = []
    for item in ranges:
        if not isinstance(item, dict):
            raise ValueError("Invalid code range metadata")
        if item.get("kind") != "code":
            continue
        start = _address(item.get("start"), "Code range start")
        end = _address(item.get("end"), "Code range end", maximum=MAX_ADDRESS + 1)
        digest = item.get("sha256")
        if (int(start, 16) >= int(end, 16)
                or (digest is not None and (not isinstance(digest, str)
                                            or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)))):
            raise ValueError("Invalid code range or fingerprint")
        code.append({"start": start, "end": end, "sha256": digest.lower() if digest is not None else None})
    return code


def _provenance(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid trace provenance")
    config_id = value.get("config_id")
    if not isinstance(config_id, str) or not _TRACE_ID.fullmatch(config_id):
        raise ValueError("Invalid run configuration ID in trace provenance")
    label = _text(value.get("label"), "Trace label", 256)
    return {"config_id": config_id, "label": label}


def _register_snapshot(value):
    if (not isinstance(value, dict) or len(value) > MAX_REGISTERS
            or any(not _REGISTER_NAME.fullmatch(name) for name in value)):
        raise ValueError("Invalid register snapshot in trace header")
    return {name: _word(word) for name, word in value.items()}


def _recording(value):
    if (not isinstance(value, dict) or value.get("mode") not in ("registers", "flow")
            or type(value.get("memory")) is not bool):
        raise ValueError("Invalid trace recording metadata")
    result = {"mode": value["mode"], "memory": value["memory"]}
    for key in ("stack", "arguments"):
        if key in value:
            if type(value[key]) is not bool:
                raise ValueError(f"Invalid {key} recording flag")
            result[key] = value[key]
    if "ended" in value:
        result["ended"] = _text(value["ended"], "Recording stop reason", 64)
    return result


def _summary(header):
    if header.get("format") != "assay.register-trace" or type(header.get("version")) is not int or header["version"] != 1:
        raise ValueError("Unsupported register trace format or version")
    case = header.get("case")
    names = header.get("register_names")
    if (not isinstance(case, dict) or not isinstance(names, list) or len(names) > MAX_REGISTERS
            or any(not isinstance(name, str) or not _REGISTER_NAME.fullmatch(name) for name in names)
            or len(set(names)) != len(names)):
        raise ValueError("Invalid case or register list in trace header")
    identity = {key: _text(case.get(key), f"Case {key}", limit) for key, limit in
                (("name", 1024), ("arch", 32), ("abi", 32))}
    identity.update(start=_address(case.get("start"), "Case start"), end=_address(case.get("end"), "Case end"))
    identity["capture_mode"] = case.get("capture_mode",
                                        "selection" if identity["name"].startswith("selection_") else "function")
    if identity["capture_mode"] not in ("selection", "function"):
        raise ValueError("Invalid trace capture mode")
    identity["code_ranges"] = _code_ranges(case.get("ranges"))
    counts = {key: _uint(header.get(key), key) for key in ("retained", "omitted", "total")}
    if counts["retained"] + counts["omitted"] != counts["total"]:
        raise ValueError("Inconsistent trace row counts")
    summary = {"case": identity, "backend": _text(header.get("backend"), "Trace backend", 32),
               "register_names": names, **counts, "stop": _stop_metadata(header.get("stop"))}
    if "provenance" in header:
        summary["provenance"] = _provenance(header["provenance"])
    if "initial_registers" in header:
        summary["initial_registers"] = _register_snapshot(header["initial_registers"])
    if "registers" in header["stop"]:
        summary["stop"]["registers"] = _register_snapshot(header["stop"]["registers"])
    if "recording" in header:
        summary["recording"] = _recording(header["recording"])
    return summary


def _memory_rows(value):
    if not isinstance(value, list) or len(value) > MAX_MEMORY_EVENTS:
        raise ValueError("Invalid instruction memory observations in trace")
    observations = []
    for access in value:
        if not isinstance(access, dict) or access.get("kind") not in ("read", "write"):
            raise ValueError("Invalid instruction memory access in trace")
        address = _address(access.get("address"), "Memory address")
        size = _uint(access.get("size"), "Memory access size", minimum=1)
        if int(address, 16) + size > MAX_ADDRESS + 1:
            raise ValueError("Memory access extends beyond the address space")
        event = {"kind": access["kind"], "address": address, "size": size}
        if "stack_offset" in access:
            offset = access["stack_offset"]
            if (type(offset) is not int or not 0 <= int(address, 16) - offset <= MAX_ADDRESS
                    or "argument" in access or "offset" in access):
                raise ValueError("Invalid stack location in trace")
            event["stack_offset"] = offset
        if "argument" in access or "offset" in access:
            event["argument"] = _uint(access.get("argument"), "Argument index", minimum=1, maximum=MAX_CALL_ARGS)
            event["offset"] = _uint(access.get("offset"), "Buffer offset", maximum=int(address, 16))
        if "value" in access:
            observed_word = _word(access["value"])
            if size > 8 or int(observed_word, 16) >= (1 << (8 * size)):
                raise ValueError("Memory value does not fit its access size")
            event["value"] = observed_word
        observations.append(event)
    return observations


def _row(value, sequence, address, names, register):
    status = value.get("status")
    changes = value.get("changes")
    if status not in ("completed", "partial", "unconfirmed") or not isinstance(changes, dict):
        raise ValueError("Invalid instruction status or register changes in trace row")
    changes = {register: changes[register]} if register else changes
    projected = {}
    for name, change in changes.items():
        if name not in names or not isinstance(change, dict):
            raise ValueError("Invalid register change in trace row")
        projected[name] = {key: _word(change.get(key)) for key in ("before", "after")}
    row = {"sequence": sequence, "address": address, "size": _uint(value.get("size"), "Instruction size", minimum=1),
           "next_pc": _address(value.get("next_pc"), "Next PC"), "status": status, "changes": projected,
           "disassembly": _text(value.get("disassembly", ""), "Disassembly", 4096)}
    if "operation" in value:
        row["operation"] = _text(value["operation"], "Instruction operands", 160)
    if "memory" in value:
        row["memory"] = _memory_rows(value["memory"])
    if "memory_omitted" in value:
        row["memory_omitted"] = _uint(value["memory_omitted"], "Omitted memory observations")
    return row


def _snapshot_stat(stream):
    info = os.fstat(stream.fileno())
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _indexed_start(stream, index, first, data_start, snapshot, total):
    # Offsets are relative to the data; the JSON header can change size at save time.
    if not isinstance(index, dict) or type(index.get("version")) is not int or index["version"] != 1:
        return data_start
    points = index.get("points")
    if not isinstance(points, list) or not 1 <= len(points) <= MAX_SEQUENCE_POINTS:
        return data_start
    size = snapshot[2]
    last_sequence, last_offset = 0, -1
    for point in points:
        if (not isinstance(point, list) or len(point) != 2
                or type(point[0]) is not int or type(point[1]) is not int
                or not last_sequence < point[0] <= total
                or not last_offset < point[1] < size - data_start):
            return data_start
        last_sequence, last_offset = point
    if points[0][1] != 0:
        return data_start
    position = bisect_right(points, [first, size]) - 1
    if position < 1:
        return data_start
    sequence, offset = points[position]
    offset += data_start
    candidate = data_start
    try:
        stream.seek(offset - 1)
        if stream.read(1) == b"\n":
            actual = _json_line(stream, MAX_ROW_BYTES, "indexed trace row").get("sequence")
            if type(actual) is int and actual == sequence:
                candidate = offset
    except ValueError:
        pass
    if _snapshot_stat(stream) != snapshot:
        raise ValueError("Shared trace changed while reading its sequence index")
    return candidate


@dataclass(frozen=True)
class TraceTarget:
    name: str
    arch: str
    abi: str


class SavedTrace(TraceSearch):
    """A read-only view of an exported trace. Offsets include its JSON header."""

    @property
    def snapshot(self):
        return self._snapshot

    def __init__(self, stream):
        self._spool = stream
        self._snapshot = _snapshot_stat(stream)
        header = _json_line(stream, MAX_HEADER_BYTES, "trace header")
        self._data_start = stream.tell()
        self._index = header.get("sequence_index")
        self.summary = _summary(header)
        case = self.summary["case"]
        self.case = TraceTarget(case["name"], case["arch"], case["abi"])
        self.initial_registers = self.summary.get("initial_registers", {})
        self.retained = self.summary["retained"]
        self.omitted = self.summary["omitted"]
        self._names = set(self.summary["register_names"])
        if self.retained and self._data_start == self._snapshot[2]:
            raise ValueError("轨迹中缺少指令记录。")

    def _search_range(self, offset, first_sequence):
        if _snapshot_stat(self._spool) != self._snapshot:
            raise ValueError("轨迹文件已更改，请重新打开。")
        start = self._data_start
        if first_sequence is not None:
            start = _indexed_start(self._spool, self._index, first_sequence, start,
                                   self._snapshot, self.summary["total"])
        return max(offset, start), self._snapshot[2]

    def _read_record(self):
        raw = _json_line(self._spool, MAX_ROW_BYTES, "trace row")
        sequence = _uint(raw.get("sequence"), "Trace sequence", minimum=1, maximum=self.summary["total"])
        address = _address(raw.get("address"), "Instruction address")
        return _row(raw, sequence, address, self._names, None)


@contextmanager
def open_saved_trace(source: str | Path):
    """Open a local file or shared trace ID for the lifetime of a history view."""
    with ExitStack() as stack:
        if isinstance(source, str) and _TRACE_ID.fullmatch(source.lower()):
            stream, _ = stack.enter_context(_open_trace(source.lower()))
        else:
            stream = stack.enter_context(Path(source).open("rb"))
        yield SavedTrace(stream)


def _matching_rows(stream, size, result, first, last, pc, register, stack_offset, stack_size):
    start = stream.tell()
    summary = result["summary"]
    names = set(summary["register_names"])
    previous = 0
    while result["scanned"] < MAX_SCAN_ROWS:
        offset = stream.tell()
        if offset >= size or offset - start >= MAX_SCAN_BYTES:
            break
        raw = _json_line(stream, MAX_ROW_BYTES, "trace row")
        sequence = _uint(raw.get("sequence"), "Trace sequence", minimum=previous + 1, maximum=summary["total"])
        previous = sequence
        if sequence > last:
            result["next_cursor"] = None
            return
        result["scanned"] += 1
        position = stream.tell()
        result["next_cursor"] = position if position < size and sequence < last else None
        if sequence >= first:
            address = _address(raw.get("address"), "Instruction address")
            changes = raw.get("changes")
            if not isinstance(changes, dict):
                raise ValueError("Invalid register changes in trace row")
            if (pc is None or pc == address) and (register is None or register in changes):
                row = _row(raw, sequence, address, names, register)
                if stack_offset is None or touches_stack(row, stack_offset, stack_size):
                    yield offset, row
        if sequence == last:
            return


def query_trace(trace_id: str, *, cursor: int | None = None, limit: int = 32, pc: int | str | None = None,
                register: str | None = None, first_sequence: int | None = None,
                last_sequence: int | None = None, fold_loops: bool = False,
                stack_offset: int | None = None, stack_size: int = 1) -> dict:
    """Return one page of shared trace rows and a byte cursor to continue scanning."""
    _uint(limit, "Limit", maximum=MAX_LIMIT)
    if stack_offset is not None and type(stack_offset) is not int:
        raise ValueError("Stack offset must be a signed byte offset")
    _uint(stack_size, "Stack size", minimum=1)
    if type(fold_loops) is not bool or (fold_loops and any(x is not None for x in (pc, register, stack_offset))):
        raise ValueError("fold_loops must be a boolean and requires an unfiltered instruction path")
    pc = _maybe_address(pc, "Instruction PC")
    first = 1 if first_sequence is None else _uint(first_sequence, "First sequence", minimum=1)
    last = MAX_ADDRESS if last_sequence is None else _uint(last_sequence, "Last sequence", minimum=1)
    if first > last:
        raise ValueError("First sequence must not exceed last sequence")
    if register is not None:
        if not isinstance(register, str) or not _REGISTER_NAME.fullmatch(register.lower()):
            raise ValueError("Invalid register name")
        register = register.lower()

    with _open_trace(trace_id) as (stream, size):
        snapshot = _snapshot_stat(stream)
        if snapshot[2] != size:
            raise ValueError("Shared trace changed before its header could be read")
        header = _json_line(stream, MAX_HEADER_BYTES, "trace header")
        summary = _summary(header)
        if register is not None and register not in summary["register_names"]:
            raise ValueError(f"Register {register} was not recorded in this trace")
        start = stream.tell()
        if cursor is not None:
            _uint(cursor, "Cursor", minimum=start, maximum=size)
            if cursor != start:
                stream.seek(cursor - 1)
                if stream.read(1) != b"\n":
                    raise ValueError("Cursor must be at a trace row boundary")
            start = cursor

        result = {"trace_id": trace_id, "summary": summary, "rows": [], "next_cursor": None, "scanned": 0}
        if not limit or first > summary["total"]:
            return result
        if cursor is None and first > 1:
            start = _indexed_start(stream, header.get("sequence_index"), first, start, snapshot, summary["total"])
        stream.seek(start)
        rows = result["rows"]
        page_bytes = 0
        source = _matching_rows(stream, size, result, first, last, pc, register, stack_offset, stack_size)
        if fold_loops:
            batches = iter(lambda: list(islice(source, 128)), [])
            events = chain.from_iterable(fold_batches(batches))
        else:
            events = source
        for offset, row in events:
            used = len(json.dumps(row, ensure_ascii=True, separators=(",", ":")))
            if len(rows) == limit or (rows and page_bytes + used > MAX_PAGE_BYTES):
                # Folding looks ahead. Resume at the first undisplayed original row.
                result["next_cursor"] = offset
                if not fold_loops:
                    result["scanned"] -= 1
                break
            rows.append(row)
            page_bytes += used
            if not fold_loops and len(rows) == limit:
                break
        return result


def _history_target(target):
    if not isinstance(target, dict) or not {"arch", "abi", "start", "end"} <= set(target) <= {
        "arch", "abi", "start", "end", "capture_mode", "code_ranges",
    }:
        raise ValueError("Expected a comparison target with arch, abi, start and end")
    match = {name: _text(target[name], f"Target {name}", 32) for name in ("arch", "abi")}
    match["start"] = _address(target["start"], "Target start")
    match["end"] = _address(target["end"], "Target end")
    if int(match["start"], 16) >= int(match["end"], 16):
        raise ValueError("Comparison target must have a nonempty range")
    if "capture_mode" in target:
        if target["capture_mode"] not in ("selection", "function"):
            raise ValueError("Expected selection or function capture mode")
        match["capture_mode"] = target["capture_mode"]
    ranges = target.get("code_ranges", [])
    if not isinstance(ranges, list) or len(ranges) > MAX_SPANS:
        raise ValueError("Invalid comparison target code ranges")
    if any(not isinstance(item, dict) or not {"start", "end", "sha256"} <= set(item) for item in ranges):
        raise ValueError("Comparison code ranges need start, end and sha256")
    code = _code_ranges([dict(item, kind="code") for item in ranges])
    if any(part["sha256"] is None for part in code):
        raise ValueError("Comparison target requires code fingerprints for all specified ranges")
    return match, _range_identities(code)


def _range_identities(ranges):
    return {(part["start"], part["end"], part["sha256"]) for part in ranges}


def list_comparisons(*, target: dict | None = None, cursor: str | None = None, limit: int = 64) -> dict:
    """List a bounded page of labeled, validated comparison snapshots in this project."""
    _uint(limit, "Limit", minimum=1, maximum=MAX_HISTORY_LIMIT)
    if cursor is not None:
        _validate_trace_id(cursor)
    match, required_ranges = _history_target(target) if target is not None else ({}, set())
    result = {"items": [], "next_cursor": None, "scanned": 0, "skipped": 0}
    try:
        directory = _trace_directory()
    except FileNotFoundError:
        return result
    with os.scandir(directory) as entries:
        # Avoid copying the whole directory into memory. UUID order is stable
        # across pages, and callers can present the returned modification time.
        candidates = nsmallest(MAX_HISTORY_SCAN + 1, (
            entry.name[:-6] for entry in entries
            if len(entry.name) == 38 and entry.name.endswith(".trace")
            and _TRACE_ID.fullmatch(entry.name[:-6]) and (cursor is None or entry.name[:-6] > cursor)
        ))
    page_bytes = 0
    for index, trace_id in enumerate(candidates[:MAX_HISTORY_SCAN]):
        result["scanned"] += 1
        try:
            with _open_trace(trace_id) as (stream, _):
                header = _json_line(stream, MAX_HEADER_BYTES, "trace header")
                if "provenance" not in header:
                    continue
                summary = _summary(header)
                if (any(summary["case"].get(name) != value for name, value in match.items())
                        or not required_ranges.issubset(_range_identities(summary["case"]["code_ranges"]))):
                    continue
                modified_ns = os.fstat(stream.fileno()).st_mtime_ns
        except (OSError, ValueError):
            result["skipped"] += 1
            continue
        item = {name: summary[name] for name in ("case", "stop", "retained", "omitted")}
        item = dict(item, trace_id=trace_id, modified_ns=modified_ns, **summary["provenance"])
        used = len(json.dumps(item, ensure_ascii=True, separators=(",", ":")))
        if result["items"] and page_bytes + used > MAX_PAGE_BYTES:
            result["next_cursor"] = candidates[index - 1]
            return result
        result["items"].append(item)
        page_bytes += used
        if len(result["items"]) == limit:
            if index + 1 < len(candidates):
                result["next_cursor"] = trace_id
            return result
    if len(candidates) > MAX_HISTORY_SCAN:
        result["next_cursor"] = candidates[MAX_HISTORY_SCAN - 1]
    return result


def comparison_trace_path(trace_id: str) -> Path:
    """Resolve a validated, labeled snapshot for the local native UI."""
    with _open_trace(trace_id) as (stream, _):
        summary = _summary(_json_line(stream, MAX_HEADER_BYTES, "trace header"))
        if "provenance" not in summary:
            raise ValueError("Trace does not contain a saved comparison label")
    return _trace_directory() / f"{trace_id}.trace"
