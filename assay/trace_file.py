"""Write a self-describing, streaming-friendly Assay register trace."""

import hashlib
import json
import os
import tempfile
from bisect import bisect_right
from collections.abc import Collection, Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

from .case import Case
from .trace_stack import stack_query, touches_stack

_INDEX_STRIDE = 256
_MAX_INDEX_POINTS = 512


def _trace_header(case: Case, retained: int, omitted: int, *, register_names: Sequence[str],
                  status: str, pc: str | None, detail: dict[str, Any] | None,
                  initial_registers: dict[str, str] | None,
                  final_registers: dict[str, str] | None,
                  stop_summary: dict[str, Any] | None = None,
                  provenance: dict[str, str] | None = None) -> dict[str, Any]:
    if omitted < 0:
        raise ValueError("Omitted instruction count cannot be negative")
    header = {
        "format": "assay.register-trace",
        "version": 1,
        "backend": "unicorn",
        "case": {
            "name": case.name,
            "arch": case.arch,
            "abi": case.abi,
            "capture_mode": "selection" if case.is_selection else "function",
            "start": hex(case.start),
            "end": hex(case.end),
            "ranges": [
                {"kind": span.kind, "start": hex(span.start), "end": hex(span.end),
                 "sha256": hashlib.sha256(span.data).hexdigest()}
                for span in case.spans
            ],
        },
        "register_names": list(register_names),
        "retained": retained,
        "omitted": omitted,
        "total": retained + omitted,
        "stop": {"reason": status, "pc": pc, "detail": detail or {}},
    }
    if initial_registers is not None:
        header["initial_registers"] = initial_registers
    if final_registers is not None:
        header["stop"]["registers"] = final_registers
    if stop_summary is not None:
        header["stop"]["summary"] = stop_summary
    if provenance is not None:
        header["provenance"] = provenance
    return header


def _json_line(record: dict[str, Any]) -> bytes:
    return (json.dumps(record, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")


def _write_trace(path: str | Path, header: dict[str, Any], chunks: Iterable[bytes]) -> None:
    destination = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent,
                                         prefix=".assay-", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(_json_line(header))
            for chunk in chunks:
                stream.write(chunk)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def save_trace(path: str | Path, case: Case, rows: Collection[dict[str, Any]], *,
               register_names: Sequence[str], omitted: int, status: str,
               pc: str | None = None, detail: dict[str, Any] | None = None,
               initial_registers: dict[str, str] | None = None,
               final_registers: dict[str, str] | None = None,
               provenance: dict[str, str] | None = None) -> int:
    """Save one UTF-8 JSON object per line, with case metadata on the first line."""
    header = _trace_header(case, len(rows), omitted, register_names=register_names, status=status,
                           pc=pc, detail=detail, initial_registers=initial_registers,
                           final_registers=final_registers, provenance=provenance)
    _write_trace(path, header, map(_json_line, rows))
    return len(rows)


class TraceSearch:
    """Common filters and byte-offset paging for seekable instruction streams."""

    def search_batches(self, text="", register="", *, offset=0, first_sequence=None, last_sequence=None):
        """Yield bounded batches of (byte offset, row) from a live or saved recording.

        Re-seek after each yield so independent views can share one file handle.
        """
        query = " ".join(text.casefold().split())
        register = register.lower()
        pcs = None
        argument = None
        stack = (None, 1) if query == "stack" else stack_query(query)
        if stack is not None:
            query = ""
        if query.startswith("arg") and query[3:].isdecimal() and len(query) <= 6:
            argument = int(query[3:])
            query = ""
        if query.startswith("pc="):
            pcs = {value.strip() for value in query[3:].split(",")}
            query = ""
        if query.startswith("#"):
            digits = query[1:]
            if not digits.isdecimal() or len(digits) > 20:
                return
            first_sequence = last_sequence = int(digits)
            query = ""
        offset, end = self._search_range(offset, first_sequence)
        while offset < end:
            self._spool.seek(offset)
            matches = []
            for _ in range(256):
                if offset >= end:
                    break
                position = offset
                row = self._read_record()
                offset = self._spool.tell()
                if last_sequence is not None and row["sequence"] > last_sequence:
                    if matches:
                        yield matches
                    return
                if first_sequence is not None and row["sequence"] < first_sequence:
                    continue
                if pcs is not None and row["address"].lower() not in pcs:
                    continue
                if stack is not None and not touches_stack(row, *stack):
                    continue
                if argument is not None and not any(a.get("argument") == argument for a in row.get("memory", ())):
                    continue
                if register and register not in row["changes"]:
                    continue
                if query:
                    fields = [row["address"], row.get("disassembly", ""), row["next_pc"]]
                    for name, change in row["changes"].items():
                        fields.extend((name, change["before"], change["after"]))
                    for access in row.get("memory", ()):
                        fields.extend((access["address"], access["kind"], access.get("value", "")))
                        if "argument" in access:
                            fields.append(f"arg{access['argument']}+{access['offset']:#x}")
                    if not any(query in " ".join(value.casefold().split()) for value in fields):
                        continue
                matches.append((position, row))
                if row["sequence"] == last_sequence:
                    yield matches
                    return
            yield matches


class TraceRecorder(TraceSearch):
    """Spool instruction records to a private file until the GUI resets the session."""

    def __init__(self, case: Case, *, directory: str | Path | None = None, max_bytes: int | None = None,
                 decode=None) -> None:
        self.case = case
        self.decode = decode
        self.initial_registers = {}
        self._spool = tempfile.TemporaryFile(mode="w+b", buffering=64 * 1024, dir=directory, prefix="assay-trace-")
        self._max_bytes = max_bytes
        self._index_stride = _INDEX_STRIDE
        self._sequence_points = []
        self._last_index_sequence = 0
        self.retained = 0
        self.omitted = 0

    def append(self, rows: Iterable[dict[str, Any]], *, omitted: int = 0) -> int:
        """Append a batch. If writing fails, preserve the previous complete batches."""
        if omitted < 0:
            raise ValueError("Omitted instruction count cannot be negative")
        offset = self._spool.seek(0, os.SEEK_END)
        position = offset
        stride = self._index_stride
        points = self._sequence_points.copy() if self._sequence_points is not None else None
        last_sequence = self._last_index_sequence
        count = 0
        try:
            for row in rows:
                if self.decode:
                    operation = self.decode(row["address"], row["size"])
                    if operation:
                        row["operation"] = operation
                data = _json_line(row)
                if self._max_bytes is not None and position + len(data) > self._max_bytes:
                    raise ValueError("Recording reached its storage limit")
                sequence = row.get("sequence")
                if points is not None:
                    if type(sequence) is not int or sequence <= last_sequence:
                        points = None
                    elif (self.retained + count) % stride == 0:
                        points.append((sequence, position))
                        if len(points) > _MAX_INDEX_POINTS:
                            points = points[::2]
                            stride *= 2
                    if points is not None:
                        last_sequence = sequence
                if self._spool.write(data) != len(data):
                    raise OSError("Could not write a complete instruction record")
                position += len(data)
                count += 1
            self._spool.flush()
        except Exception:
            self._spool.truncate(offset)
            raise
        self.retained += count
        self.omitted += omitted
        self._sequence_points = points
        self._index_stride = stride
        self._last_index_sequence = last_sequence
        return count

    def _chunks(self) -> Iterator[bytes]:
        self._spool.seek(0)
        yield from iter(lambda: self._spool.read(64 * 1024), b"")

    def _search_range(self, offset, first_sequence):
        if first_sequence is not None and self._sequence_points:
            i = bisect_right(self._sequence_points, first_sequence, key=lambda point: point[0])
            if i:
                offset = max(offset, self._sequence_points[i - 1][1])
        end = self._spool.seek(0, os.SEEK_END)
        return offset, end

    def _read_record(self):
        data = self._spool.readline()
        if not data:
            raise OSError("轨迹记录提前结束。")
        return json.loads(data)

    def save(self, path: str | Path, *, register_names: Sequence[str], status: str,
             pc: str | None = None, detail: dict[str, Any] | None = None,
             initial_registers: dict[str, str] | None = None,
             final_registers: dict[str, str] | None = None,
             stop_summary: dict[str, Any] | None = None,
             provenance: dict[str, str] | None = None,
             recording: dict[str, Any] | None = None) -> int:
        """Export the current recording, leaving the spool open for future instructions."""
        header = _trace_header(self.case, self.retained, self.omitted, register_names=register_names,
                               status=status, pc=pc, detail=detail, initial_registers=initial_registers,
                               final_registers=final_registers, stop_summary=stop_summary, provenance=provenance)
        if self._sequence_points:
            header["sequence_index"] = {"version": 1, "points": self._sequence_points}
        if recording is not None:
            header["recording"] = recording
        _write_trace(path, header, self._chunks())
        return self.retained

    def close(self) -> None:
        """Discard the temporary recording. Saved files remain available."""
        self._spool.close()
