"""Fixed-width terms shared by instruction verification and expression display."""

import operator
from dataclasses import dataclass


BINARY = {"add": ("+", operator.add), "sub": ("-", operator.sub), "xor": ("^", operator.xor),
          "and": ("&", operator.and_), "or": ("|", operator.or_), "imul": ("*", operator.mul)}
UNARY = {"inc": lambda n: n + 1, "dec": lambda n: n - 1, "neg": operator.neg, "not": operator.invert}
MOVES = {"mov", "movzx", "movsx", "movsxd"}
MAX_TEXT = 2048


def input_tokens(op, args):
    return args[1:] if op in MOVES or len(args) == 3 else args


def _mask(bits):
    return (1 << bits) - 1


def _width(token, aliases, default):
    if token in aliases:
        return aliases[token][1]
    return int(token[1:]) * 8 if token in ("m1", "m2", "m4", "m8") else default


def calculate(op, inputs, values, bits, aliases):
    """Evaluate one integer operation. The caller applies the destination width."""
    return _evaluate(op, values, bits, _width(inputs[0], aliases, bits))


def _evaluate(op, values, bits, source_bits):
    if op in UNARY:
        return UNARY[op](values[0])
    if op in BINARY:
        return BINARY[op][1](*values)
    value = values[0]
    if op in ("movsx", "movsxd", "sar"):
        sign = 1 << (source_bits - 1)
        value = (value ^ sign) - sign
    if op in MOVES:
        return value
    count = values[1] & (63 if bits == 64 else 31)
    return value << count if op in ("shl", "sal") else value >> count


@dataclass(frozen=True, eq=False)
class Term:
    """A node in a DAG. Only a literal constant may be folded using its recorded value."""
    op: str
    bits: int
    value: int
    node: int
    args: tuple = ()
    tag: str | int = 0

    def extract(self, shift, bits, node):
        if not shift and bits == self.bits:
            return self
        return Term("extract", bits, (self.value >> shift) & _mask(bits), node, (self,), shift)


def operation(op, bits, args, node):
    if op == "join":
        value = offset = 0
        for piece in args:
            value |= piece.value << offset
            offset += piece.bits
    else:
        value = _evaluate(op, [t.value for t in args], bits, args[0].bits)
    return Term(op, bits, value & _mask(bits), node, args)


class TextLimit(Exception):
    pass


def render(root, names=None):
    """Render at most MAX_TEXT characters, without expanding a shared subtree twice."""
    cache = {}

    def visit(t):
        if names and t in names:
            return names[t], False
        if t not in cache:
            text, compound = format_term(t)
            if len(text) > MAX_TEXT:
                raise TextLimit
            cache[t] = text, compound
        return cache[t]

    def grouped(t):
        text, compound = visit(t)
        return f"({text})" if compound else text

    def format_term(t):
        op, bits = t.op, t.bits
        if op == "var":
            return t.tag, False
        if op == "const":
            return str(t.value) if t.value < 10 else hex(t.value), False
        if op == "join":
            pieces = []
            for piece in t.args:
                text, compound = visit(piece)
                if compound or not text.startswith(f"u{piece.bits}("):
                    text = f"u{piece.bits}({text})"
                pieces.append(text)
            return f"join_le({', '.join(pieces)})", False
        a = t.args[0]
        text, compound = visit(a)
        if op == "extract":
            if compound and (t.tag or bits > a.bits):
                text = f"u{a.bits}({text})"
            if t.tag:
                text = f"{text} >> {t.tag}"
            return f"u{bits}({text})", False
        if op in ("movsx", "movsxd"):
            return f"u{bits}(s{a.bits}({text}))", False
        if op in ("neg", "not"):
            return ("-" if op == "neg" else "~") + grouped(a), True
        left = grouped(a)
        if op in ("inc", "dec"):
            symbol, right = ("+" if op == "inc" else "-"), "1"
        elif op in BINARY:
            symbol, right = BINARY[op][0], grouped(t.args[1])
        else:
            if op == "sar":
                left = f"s{bits}({text})"
            elif op == "shr" and compound:
                left = f"u{bits}({text})"
            symbol = "<<" if op in ("shl", "sal") else ">>"
            mask = 63 if bits == 64 else 31
            count = t.args[1]
            right = str(count.value & mask) if count.op == "const" else f"({grouped(count)} & {mask})"
        return f"{left} {symbol} {right}", True

    return visit(root)[0]
