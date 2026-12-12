"""Find the last observed writes covering a recorded read, without replaying code."""

from .trace_query import MAX_LIMIT, MAX_SCAN_ROWS, query_trace


def parent_register(arch, name):
    """Map common decompiler register aliases to the full registers in Assay traces."""
    name = name.lower()
    if arch == "arm64":
        if name.startswith("w") and name[1:].isdigit():
            return "x" + name[1:]
        return {"fp": "x29", "lr": "x30", "wsp": "sp"}.get(name, name)
    if arch in ("x86", "x86_64"):
        prefix = "e" if arch == "x86" else "r"
        for pair in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp"):
            aliases = (pair[0] + "l", pair[0] + "h") if pair.endswith("x") else (pair + "l",)
            if name in (pair, "e" + pair, *aliases):
                return prefix + pair
        if name.startswith("r") and name[-1:] in ("b", "w", "d") and name[1:-1].isdigit():
            return name[:-1]
    return name


def reads(row):
    return [access for access in row.get("memory", ()) if access["kind"] == "read"]


def _bytes(access, start, size):
    if "value" not in access:
        return None
    offset = start - int(access["address"], 16)
    data = int(access["value"], 16).to_bytes(access["size"], "little")
    return data[offset:offset + size].hex()


class ReadSource:
    """Scan a contiguous prefix in execution order. Only keep writers of the requested bytes."""

    def __init__(self, event, read_index=1, *, first=1):
        if event["status"] != "completed":
            raise ValueError("Choose a completed instruction with a recorded read")
        accesses = reads(event)
        if type(read_index) is not int or not 1 <= read_index <= len(accesses):
            raise ValueError("No such recorded read on this instruction (read_index starts at 1)")
        self.read = accesses[read_index - 1]
        self.start = int(self.read["address"], 16)
        self.sequence = event["sequence"]
        self.read_index = read_index
        self.first = self.expected = first
        self.gap = None
        self.writers = []

    def _write(self, row, access):
        address = int(access["address"], 16)
        lo = max(address, self.start)
        hi = min(address + access["size"], self.start + self.read["size"])
        if lo >= hi:
            return
        # Replace only the overlapping portion, preserving both sides of a partial overwrite.
        remaining = []
        for a, b, writer in self.writers:
            if a < lo:
                remaining.append((a, min(b, lo), writer))
            if b > hi:
                remaining.append((max(a, hi), b, writer))
        writer = {"sequence": row["sequence"], "pc": row["address"],
                  "disassembly": row.get("disassembly", ""), "access": access}
        remaining.append((lo, hi, writer))
        self.writers = remaining

    def observe(self, row):
        sequence = row["sequence"]
        if sequence != self.expected:
            self.gap = self.expected
            self.writers.clear()
        self.expected = sequence + 1
        if row["status"] != "completed" or (row.get("memory_omitted") and sequence != self.sequence):
            self.gap = sequence
            self.writers.clear()
            return
        read_index = 0
        for access in row.get("memory", ()):
            if access["kind"] == "read":
                read_index += 1
                if sequence == self.sequence and read_index == self.read_index:
                    break
            else:
                self._write(row, access)

    def report(self, end):
        if self.expected != end + 1:
            self.gap = self.expected
            self.writers.clear()
        fragments = []

        def fragment(start, stop, writer):
            size = stop - start
            observed = _bytes(self.read, start, size)
            written = _bytes(writer["access"], start, size) if writer else None
            if writer is None:
                status = "gap" if self.gap else "window_limit" if self.first > 1 else "no_write_seen"
            elif observed is None or written is None:
                status = "value_unavailable"
            else:
                status = "match" if observed == written else "mismatch"
            fragments.append({"offset": start - self.start, "size": size, "status": status,
                              "read_hex": observed, "written_hex": written, "writer": writer})

        position = self.start
        for start, stop, writer in sorted(self.writers):
            if start > position:
                fragment(position, start, None)
            fragment(start, stop, writer)
            position = stop
        if position < self.start + self.read["size"]:
            fragment(position, self.start + self.read["size"], None)
        return {"sequence": self.sequence, "read_index": self.read_index, "read": self.read,
                "first_sequence": self.first, "last_sequence": end, "gap_sequence": self.gap,
                "next_end_sequence": self.first - 1 if any(f["status"] == "window_limit" for f in fragments) else None,
                "fragments": fragments}


def trace_source(trace_id, sequence, *, read_index=1, end_sequence=None):
    """Inspect one bounded window. Earlier windows only fill previously unresolved byte ranges."""
    if type(sequence) is not int or sequence < 1:
        raise ValueError("Choose a positive instruction sequence")
    event = query_trace(trace_id, first_sequence=sequence, last_sequence=sequence, limit=1)
    while not event["rows"] and event["next_cursor"] is not None:
        event = query_trace(trace_id, cursor=event["next_cursor"], first_sequence=sequence,
                            last_sequence=sequence, limit=1)
    if not event["rows"]:
        raise ValueError("Requested instruction unavailable in this trace")
    end = sequence if end_sequence is None else end_sequence
    if type(end) is not int or not 1 <= end <= sequence:
        raise ValueError("end_sequence must be between 1 and the read sequence")
    first = max(1, end - MAX_SCAN_ROWS + 1)
    source = ReadSource(event["rows"][0], read_index, first=first)
    cursor = None
    while True:
        page = query_trace(trace_id, cursor=cursor, first_sequence=first, last_sequence=end, limit=MAX_LIMIT)
        for row in page["rows"]:
            source.observe(row)
        cursor = page["next_cursor"]
        if cursor is None:
            return source.report(end)
