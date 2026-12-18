"""Explain one observed x86 integer value from typed operands and recorded accesses."""

from .trace_expression import expression_report
from .trace_terms import BINARY, MOVES, UNARY, calculate, input_tokens
from .trace_query import MAX_LIMIT, MAX_SCAN_ROWS, query_trace
from .trace_source import ReadSource, reads
from .trace_stack import stack_location

_MEMORY = {"m1", "m2", "m4", "m8"}
MAX_NODES = 64


def _aliases(arch):
    result = {}
    for pair in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp"):
        base = ("r" if arch == "x86_64" else "e") + pair
        result[base] = (base, 64 if arch == "x86_64" else 32, 0)
        result["e" + pair] = (base, 32, 0)
        result[pair] = (base, 16, 0)
        if pair.endswith("x"):
            result[pair[0] + "l"] = (base, 8, 0)
            result[pair[0] + "h"] = (base, 8, 8)
        elif arch == "x86_64":
            result[pair + "l"] = (base, 8, 0)
    if arch == "x86_64":
        for i in range(8, 16):
            for suffix, bits in (("", 64), ("d", 32), ("w", 16), ("b", 8)):
                result[f"r{i}{suffix}"] = (f"r{i}", bits, 0)
    return result


def location(access):
    if "argument" in access:
        return f"arg{access['argument']}+{access['offset']:#x}"
    if "stack_offset" in access:
        return stack_location(access["stack_offset"])
    return access["address"]


def _operation(row):
    parts = row.get("operation", "").split()
    if parts:
        op, args = parts[0], parts[1:]
        if ((op in MOVES or op in BINARY or op in ("shl", "sal", "shr", "sar")) and len(args) == 2
                or op in UNARY and len(args) == 1 or op == "imul" and len(args) == 3):
            return op, args
    return None, ()


def has_output(row):
    return bool(_operation(row)[1])


def last_exact_writer(rows, arch, reg):
    """Return a 1-based write offset. A delta alone cannot establish the writer."""
    aliases = _aliases(arch)
    base = aliases[reg][0]
    for offset in range(len(rows), 0, -1):
        row = rows[offset - 1]
        _, args = _operation(row)
        if not args and row.get("operation") != "pass":
            return None, "unsupported"
        if args and args[0] in aliases and aliases[args[0]][0] == base:
            if args[0] != reg:
                return None, "alias_write"
            return offset, None
        if base in row["changes"]:
            return None, "unsupported"
    return None, "no_register_write"


class _History:
    def __init__(self, rows, initial, arch, first):
        self.rows, self.initial, self.first = rows, initial, first
        self.aliases = _aliases(arch)
        self.indices = {r["sequence"]: i for i, r in enumerate(rows)}
        self.nodes = []
        self.partial = False
        self.expanded = {}

    def node(self, i, parent, target, value, status):
        if len(self.nodes) >= MAX_NODES:
            self.partial = True
            return None
        item = dict(parent=parent, target=target, value=None if value is None else hex(value), status=status)
        if i is not None:
            row = self.rows[i]
            item.update(sequence=row["sequence"], pc=row["address"], operation=row.get("operation", ""))
        self.nodes.append(item)
        return len(self.nodes) - 1

    def stop(self, i, parent, target, reason, value=None):
        self.partial = True
        self.node(i, parent, target, value, reason)

    def register_value(self, i, reg):
        base, bits, shift = self.aliases[reg]
        expected = self.rows[i]["sequence"]
        for j in range(i, -1, -1):
            row = self.rows[j]
            if row["sequence"] != expected or row["status"] != "completed":
                return None
            if base in row["changes"]:
                value = row["changes"][base]["after"]
                break
            expected -= 1
        else:
            value = self.initial.get(base) if expected == 0 else None
        return (int(value, 16) >> shift) & ((1 << bits) - 1) if value is not None else None

    def register_input(self, i, reg, parent):
        base, bits, shift = self.aliases[reg]
        expected = self.rows[i]["sequence"] - 1
        for j in range(i - 1, -1, -1):
            row = self.rows[j]
            if row["sequence"] != expected or row["status"] != "completed":
                return self.stop(j, parent, reg, "gap")
            expected -= 1
            _, args = _operation(row)
            if row.get("operation", "").startswith("push ") and base not in ("rsp", "esp"):
                continue
            if not args and row.get("operation") != "pass":
                return self.stop(j, parent, reg, "unsupported")
            dest = self.aliases.get(args[0]) if args else None
            if dest and dest[0] == base:
                _, width, start = dest
                # A 32-bit GPR write in long mode also clears the high half.
                end = 64 if width == 32 else start + width
                if shift >= end or shift + bits <= start:
                    continue
                if shift < start or shift + bits > end:
                    return self.stop(j, parent, reg, "partial_register")
                value = self.register_value(j, reg)
                self.output(j, parent)
                return value
            if base in row["changes"]:
                return self.stop(j, parent, reg, "unsupported")
        if expected:
            return self.stop(None, parent, reg, "window_limit" if self.first > 1 else "gap")
        if base not in self.initial:
            return self.stop(None, parent, reg, "unrecorded")
        value = (int(self.initial[base], 16) >> shift) & ((1 << bits) - 1)
        self.node(None, parent, reg, value, "initial_register")
        return value

    def read(self, i, parent, index=1):
        source = ReadSource(self.rows[i], index, first=self.first)
        access = source.read
        if "value" not in access:
            return self.stop(i, parent, location(access), "unrecorded")
        value = int(access["value"], 16)
        n = self.node(i, parent, location(access), value, "read")
        if n is None:
            return value
        self.nodes[n]["bits"] = access["size"] * 8
        for j in range(i + 1):
            source.observe(self.rows[j])
        parts = source.report(self.rows[i]["sequence"])["fragments"]
        for part in parts:
            child = len(self.nodes)
            status = part["status"]
            region = f"+{part['offset']:#x} / {part['size']} B"
            if status == "match":
                writer = self.indices[part["writer"]["sequence"]]
                self.output(writer, n, region=region if len(parts) > 1 else None)
            elif status == "no_write_seen":
                self.node(None, n, region, None, "no_write_seen")
            else:
                self.stop(None, n, region, status)
            if child < len(self.nodes):
                fragment = self.nodes[child]
                fragment["read_offset"] = part["offset"]
                fragment["read_size"] = part["size"]
                if part["writer"]:
                    address = int(part["writer"]["access"]["address"], 16)
                    fragment["writer_offset"] = source.start + part["offset"] - address
        return value

    def operand(self, i, token, parent):
        if token in self.aliases:
            return self.register_input(i, token, parent)
        if token in _MEMORY:
            accesses = reads(self.rows[i])
            if len(accesses) == 1 and accesses[0]["size"] == int(token[1:]):
                return self.read(i, parent)
        if token.startswith("0x") and 2 < len(token) <= 18 and all(c in "0123456789abcdef" for c in token[2:]):
            value = int(token, 16)
            self.node(i, parent, token, value, "constant")
            return value
        return self.stop(i, parent, token, "unrecorded")

    def output(self, i, parent=None, region=None):
        row = self.rows[i]
        op, args = _operation(row)
        writes = [a for a in row.get("memory", ()) if a["kind"] == "write"]
        if not args or row.get("memory_omitted"):
            return self.stop(i, parent, region or "?", "unsupported")
        dst = args[0]
        if dst in self.aliases and not writes and not region:
            bits = self.aliases[dst][1]
            value = self.register_value(i, dst)
            target = dst
        elif dst in _MEMORY and len(writes) == 1 and writes[0]["size"] == int(dst[1:]):
            target = location(writes[0])
            bits = writes[0]["size"] * 8
            value = int(writes[0]["value"], 16) if "value" in writes[0] else None
        else:
            return self.stop(i, parent, dst, "unrecorded")
        if value is None:
            return self.stop(i, parent, target, "unrecorded")
        n = self.node(i, parent, target, value, "computed")
        if n is None:
            return
        node = self.nodes[n]
        node["bits"] = bits
        if region:
            node["region"] = region
        if i in self.expanded:
            node.update(status="reference", reference=self.expanded[i])
            return
        self.expanded[i] = n
        if op in ("xor", "sub") and dst == args[1] and dst in self.aliases:
            result = 0
            node["status"] = "zero"
        else:
            inputs = input_tokens(op, args)
            values = [self.operand(i, token, n) for token in inputs]
            if None in values:
                node["status"] = "incomplete"
                return
            result = calculate(op, inputs, values, bits, self.aliases)
        if result & ((1 << bits) - 1) != value:
            node["status"] = "mismatch"
            self.partial = True


def explain_values(rows, initial, arch, sequence, *, target="output", read_index=1, include_term=False):
    if arch not in ("x86", "x86_64"):
        raise ValueError("Calculation history requires x86 or x86-64")
    if not rows or rows[-1]["sequence"] != sequence or rows[-1]["status"] != "completed":
        raise ValueError("Choose an available, completed instruction")
    first = max(1, sequence - MAX_SCAN_ROWS + 1)
    history = _History(rows, initial, arch, first)
    if target == "read":
        history.read(len(rows) - 1, None, read_index)
    elif target == "output":
        history.output(len(rows) - 1)
    else:
        raise ValueError("Choose read or output")
    return {"status": "partial" if history.partial else "observed", "first_sequence": first,
            "sequence": sequence, "nodes": history.nodes, "node_limit": MAX_NODES,
            "expression": expression_report(history.nodes, history.aliases, history.partial, include_term=include_term)}


def trace_values(trace_id, sequence, *, target="output", read_index=1):
    if type(sequence) is not int or sequence < 1:
        raise ValueError("Choose a positive instruction sequence")
    cursor, rows = None, []
    while True:
        page = query_trace(trace_id, cursor=cursor, first_sequence=max(1, sequence - MAX_SCAN_ROWS + 1),
                           last_sequence=sequence, limit=MAX_LIMIT)
        rows.extend(page["rows"])
        cursor = page["next_cursor"]
        if cursor is None:
            summary = page["summary"]
            return explain_values(rows, summary.get("initial_registers", {}), summary["case"]["arch"],
                                  sequence, target=target, read_index=read_index)
