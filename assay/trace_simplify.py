"""Local rewrites of fixed-width integer terms. Never infer constants from input samples."""

from collections import Counter, defaultdict

from .trace_terms import BINARY, MAX_TEXT, Term, TextLimit, operation, render


class SimplificationMismatch(Exception):
    """A rewritten term did not reproduce its original width or value."""


class _Simplifier:
    def __init__(self):
        self.cache = {}
        self.interned = {}
        self.origins = defaultdict(list)
        self.steps = []

    def intern(self, term):
        # Identity includes the entire typed operation and variable name, not its sample value.
        key = term.op, term.bits, term.value if term.op == "const" else term.tag, term.args
        return self.interned.setdefault(key, term)

    def visit(self, term):
        if term in self.cache:
            return self.cache[term]
        args = tuple(self.visit(t) for t in term.args)
        if not args:
            result = term
        else:
            result = self.rewrite(term, args)
        result = self.intern(result)
        if result.bits != term.bits or result.value != term.value:
            raise SimplificationMismatch
        self.cache[term] = result
        if result.args and result not in args and term.node not in self.origins[result]:
            self.origins[result].append(term.node)
        return result

    def rewrite(self, term, args):
        op, bits, node = term.op, term.bits, term.node
        mask = (1 << bits) - 1

        def literal(value):
            return self.intern(Term("const", bits, value & mask, node))

        def record(rule):
            self.steps.append({"node": node, "rule": rule})

        if all(t.op == "const" for t in args):
            record("fold_constants")
            return literal(term.value)
        a = args[0]
        if op == "extract":
            if not term.tag and a.op == "extract" and bits <= a.bits:
                record("collapse_cast")
                return a.args[0].extract(a.tag, bits, node)
            return a.extract(term.tag, bits, node)
        if op in ("neg", "not") and a.op == op and a.bits == bits:
            record("double_unary")
            return a.args[0]
        if op in ("shl", "sal", "shr", "sar"):
            count = args[1]
            if count.op == "const" and not (count.value & (63 if bits == 64 else 31)):
                record("identity")
                return a
        if op in ("inc", "dec"):
            op = "add" if op == "inc" else "sub"
            args = (a, literal(1))
        if op not in BINARY or any(t.bits != bits for t in args):
            return operation(op, bits, args, node)
        a, b = args
        if a is b:
            if op in ("sub", "xor", "and", "or"):
                record("same_operand")
                return a if op in ("and", "or") else literal(0)
            if op == "add":
                record("double")
                op, b = "imul", literal(2)
        if a.op == "const" and op != "sub":
            record("move_constant")
            a, b = b, a
        if b.op == "const":
            if a.op in BINARY and a.bits == bits and a.args[1].op == "const":
                previous = a.args[1].value
                if op in ("add", "sub") and a.op in ("add", "sub"):
                    record("combine_constants")
                    delta = (previous if a.op == "add" else -previous) + (b.value if op == "add" else -b.value)
                    delta &= mask
                    op, b = ("sub", literal(-delta)) if delta > mask // 2 else ("add", literal(delta))
                    a = a.args[0]
                elif a.op == op and op in ("and", "or", "xor", "imul"):
                    if op == "xor" and previous == b.value:
                        record("cancel_xor")
                        return a.args[0]
                    record("combine_constants")
                    a, b = a.args[0], literal(BINARY[op][1](previous, b.value))
            if ((op in ("add", "sub", "xor", "or") and b.value == 0)
                    or (op == "imul" and b.value == 1) or (op == "and" and b.value == mask)):
                record("identity")
                return a
            if ((op in ("and", "imul") and b.value == 0) or (op == "or" and b.value == mask)):
                record("absorbing_constant")
                return b
        return operation(op, bits, (a, b), node)

    def describe(self, root):
        # Count incoming edges once per unique parent. Nested sharing then needs only
        # one definition per common term, in dependency order.
        uses = Counter()
        order = []
        seen = set()

        def walk(term):
            if term not in seen:
                seen.add(term)
                uses.update(term.args)
                for arg in term.args:
                    walk(arg)
                order.append(term)

        walk(root)
        names, definitions, lines = {}, [], []
        for term in order:
            if uses[term] < 2 or not term.args:
                continue
            name = f"t{len(names) + 1}"
            text = render(term, names)
            names[term] = name
            definitions.append({"name": name, "text": text, "bits": term.bits, "value": hex(term.value),
                                "uses": uses[term], "nodes": self.origins[term] or [term.node]})
            lines.append(f"{name} = u{term.bits}({text})")
        lines.append(render(root, names))
        text = "\n".join(lines)
        if len(text) > MAX_TEXT:
            raise TextLimit
        return {"text": text, "value": hex(root.value), "bits": root.bits, "steps": self.steps,
                "temporaries": definitions}


def simplify(term):
    simplifier = _Simplifier()
    return simplifier.describe(simplifier.visit(term))
