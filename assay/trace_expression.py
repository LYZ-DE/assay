"""Reconstruct a typed expression from the evidence tree of one recorded execution."""

from .trace_simplify import SimplificationMismatch, simplify
from .trace_terms import MOVES, Term, TextLimit, input_tokens, operation, render


class _Unavailable(Exception):
    pass


class _Builder:
    def __init__(self, nodes, aliases):
        self.nodes, self.aliases = nodes, aliases
        self.children = [[] for _ in nodes]
        for i, node in enumerate(nodes):
            if node["parent"] is not None:
                self.children[node["parent"]].append(i)
        self.cache = {}
        self.bindings = {}

    def bind(self, index, bits, offset=0):
        node = self.nodes[index]
        source = node["target"]
        value = (int(node["value"], 16) >> (offset * 8)) & ((1 << bits) - 1)
        if node["status"] == "initial_register":
            name = source
        else:
            # Separate observations of the same address need not have the same value.
            prefix = "input" if source.startswith("arg") else "read"
            number = 1 + sum(k.startswith(prefix) for k in self.bindings)
            name = prefix if number == 1 else f"{prefix}{number}"
        self.bindings.setdefault(name, dict(name=name, source=source, offset=offset, bits=bits,
                                            value=hex(value), node=index))
        return Term("var", bits, value, index, tag=name)

    def read(self, index):
        node = self.nodes[index]
        pieces = []
        width = 0
        for i in self.children[index]:
            part = self.nodes[i]
            bits = part["read_size"] * 8
            if part["status"] == "no_write_seen":
                term = self.bind(index, bits, part["read_offset"])
            else:
                term = self.build(i).extract(part["writer_offset"] * 8, bits, i)
            pieces.append(term)
            width += bits
        if width != node["bits"]:
            raise _Unavailable("missing_bytes")
        if len(pieces) == 1:
            return pieces[0]
        return operation("join", width, tuple(pieces), index)

    def operand(self, i, token, bits):
        node = self.nodes[i]
        if node["status"] == "constant":
            return Term("const", bits, int(node["value"], 16) & ((1 << bits) - 1), i)
        term = self.build(i)
        if token in self.aliases:
            _, width, offset = self.aliases[token]
            written = self.aliases[node["target"]]
            return term.extract(offset - written[2], width, i)
        return term

    def compute(self, index):
        node = self.nodes[index]
        bits = node["bits"]
        op, *args = node["operation"].split()
        inputs = input_tokens(op, args)
        terms = [self.operand(i, token, bits) for i, token in zip(self.children[index], inputs, strict=True)]
        if op in MOVES and op not in ("movsx", "movsxd"):
            return terms[0].extract(0, bits, index)
        return operation(op, bits, tuple(terms), index)

    def build(self, index):
        if index in self.cache:
            return self.cache[index]
        node = self.nodes[index]
        status = node["status"]
        if status == "read":
            term = self.read(index)
        elif status == "initial_register":
            term = self.bind(index, self.aliases[node["target"]][1])
        elif status == "reference":
            term = self.build(node["reference"])
        elif status == "zero":
            term = Term("const", node["bits"], 0, index)
        elif status == "computed":
            term = self.compute(index)
        else:
            raise _Unavailable(status)
        if term.value != int(node["value"], 16):
            raise _Unavailable("mismatch")
        self.cache[index] = term
        return term


def expression_report(nodes, aliases, partial, *, include_term=False):
    """Only publish a complete formula when every dependency is accounted for."""
    if partial:
        for i, node in enumerate(nodes):
            if node["status"] in ("gap", "window_limit", "unsupported", "unrecorded", "partial_register",
                                  "mismatch", "value_unavailable"):
                return {"status": "unavailable", "reason": node["status"], "node": i}
        return {"status": "unavailable", "reason": "node_limit"}
    builder = _Builder(nodes, aliases)
    try:
        result = builder.build(0)
    except _Unavailable as error:
        return {"status": "unavailable", "reason": str(error)}
    report = {"status": "matched", "bits": result.bits, "value": hex(result.value),
              "bindings": list(builder.bindings.values())}
    try:
        report["text"] = render(result)
    except TextLimit:
        report["original_omitted"] = "text_limit"
    try:
        compact = simplify(result)
    except SimplificationMismatch:
        if "text" not in report:
            return {"status": "unavailable", "reason": "mismatch"}
        report["simplification_error"] = "mismatch"
    except TextLimit:
        if "text" not in report:
            return {"status": "unavailable", "reason": "text_limit"}
    else:
        if compact["text"] != report.get("text"):
            report["simplified"] = compact
            report.setdefault("text", compact["text"])
    if include_term:
        report["_term"] = result
    return report
