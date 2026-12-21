"""Summarize configured inputs and observed outputs of one concrete execution."""

from array import array

from .engine import PAGE
from .execution_context import describe_arguments
from .trace_values import _aliases, _operation

MAX_RANGES = 64
PREVIEW = 16


def annotate_buffer_sizes(report, sizes):
    """Keep the logical byte count separate from the observed page mapping."""
    for arg in report["inputs"]:
        if "size" in arg and arg["index"] in sizes:
            arg["buffer_size"] = sizes[arg["index"]]


def _read(session, start, end):
    return b"".join(session.read(p, min(PAGE, end - p)) for p in range(start, end, PAGE))


class _Buffer:
    def __init__(self, session, start, end):
        self.start, self.end = start, end
        self.before = _read(session, start, end)
        self.reads = self.writes = 0
        self.first_read = self.last_write = None
        self.writers = None

    def access(self, seq, access):
        if access["kind"] == "read":
            self.reads += 1
            if self.first_read is None:
                self.first_read = seq
            return
        self.writes += 1
        self.last_write = seq
        if self.writers is None:
            self.writers = array("Q", [0]) * len(self.before)
            self.expected = bytearray(len(self.before))
        lo, size = access["offset"], access["size"]
        if "value" in access:
            self.expected[lo:lo+size] = int(access["value"], 16).to_bytes(size, "little")
            self.writers[lo:lo+size] = array("Q", [seq]) * size
        else:
            self.writers[lo:lo+size] = array("Q", [0]) * size

    def differences(self, after, gap):
        """Split net changes at unchanged bytes and at each last observed writer."""
        if after == self.before:
            return
        first = previous = None
        for offset, (old, new) in enumerate(zip(self.before, after)):
            writer = None
            if old != new and self.writers is not None and self.expected[offset] == new:
                seq = self.writers[offset]
                if seq > gap:
                    writer = seq
            if first is not None and (old == new or previous != writer):
                yield first, offset, previous
                first = None
            if old != new and first is None:
                first, previous = offset, writer
        if first is not None:
            yield first, len(after), previous


class RunOutputs:
    """Track byte provenance while rows stream past, without retaining the trace."""

    def __init__(self, session, *, arguments=True, previous=0):
        self.inputs = describe_arguments(session.case, len(session.initial_args),
                                         args=session.initial_args, stack_pointer=session.initial_sp)
        self.buffers = {i: _Buffer(session, start, end) for start, end, i in session.argument_buffers}
        self.capture_arguments = arguments
        self.reg = session.arch.return_register
        self.aliases = _aliases(session.case.arch) if session.case.arch in ("x86_64", "x86") else {}
        self.definition = self.delta = None
        self.sequence = previous
        self.gap = 0

    def observe(self, row):
        seq = row["sequence"]
        if self.sequence + 1 != seq or row["status"] != "completed":
            self.definition = self.delta = None
            self.gap = seq - 1
        self.sequence = seq
        if row["status"] != "completed":
            return
        if row.get("memory_omitted"):
            self.gap = seq
        for access in row.get("memory", ()):
            buf = self.buffers.get(access.get("argument"))
            if buf is not None:
                buf.access(seq, access)

        change = row["changes"].get(self.reg)
        if change:
            self.delta = (seq, change["after"])
            self.definition = None
        _, args = _operation(row)
        if args:
            dest = self.aliases.get(args[0])
            if dest and dest[0] == self.reg:
                self.definition = seq if dest[1] >= 32 else None
        elif row.get("operation") not in ("pass", "call", "ret"):
            self.definition = None

    def report(self, session, stop, *, total):
        result = {"reason": stop["reason"], "inputs": [], "return": None, "changes": [],
                  "changed_bytes": 0, "omitted_ranges": 0, "arguments_recorded": self.capture_arguments}
        gap = self.gap if total == self.sequence else total
        value = stop.get("return_value")
        if value is not None:
            returned = {"register": self.reg, "value": value}
            if self.definition and total == self.sequence:
                returned.update(sequence=self.definition, evidence="definition")
            elif self.delta and self.delta[1] == value and total == self.sequence:
                returned.update(sequence=self.delta[0], evidence="last_change")
            result["return"] = returned
        for item in self.inputs:
            argument = item.copy()
            result["inputs"].append(argument)
            index = item["index"]
            buf = self.buffers.get(index)
            if buf is None:
                continue
            after = _read(session, buf.start, buf.end)
            argument.update(size=len(after), changed_bytes=0)
            if self.capture_arguments:
                argument.update(reads=buf.reads, writes=buf.writes, first_read=buf.first_read,
                                last_write=buf.last_write)
            for start, end, writer in buf.differences(after, gap):
                argument["changed_bytes"] += end - start
                result["changed_bytes"] += end - start
                if len(result["changes"]) >= MAX_RANGES:
                    result["omitted_ranges"] += 1
                    continue
                preview = min(end, start + PREVIEW)
                result["changes"].append(dict(argument=index, offset=start, size=end-start,
                    before_hex=buf.before[start:preview].hex(), after_hex=after[start:preview].hex(),
                    sequence=writer, truncated=preview < end))
        return result
