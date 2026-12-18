"""Render only the verified value slice. Fold a loop when every operand has the same role."""

from .trace_terms import render


def _ordered(root):
    ordered = []
    seen = set()

    def visit(term):
        if term not in seen:
            seen.add(term)
            for arg in term.args:
                visit(arg)
            ordered.append(term)

    visit(root)
    return ordered


class _Program:
    def __init__(self, graph, indices):
        self.graph, self.indices = graph, indices
        self.lines, self.sources = [], []

    def index(self, term):
        return self.indices[term.node]

    def node(self, term):
        return self.graph["nodes"][self.index(term)]

    def emit(self, text, terms=()):
        self.lines.append(text)
        if terms:
            self.sources.append({"line": len(self.lines), "nodes": [self.index(t) for t in terms]})

    def finish(self, form, name, layout=None):
        root = self.graph["root"]
        value = self.graph["nodes"][root]["value"]
        self.emit(f"return {name};  // {value}")
        self.sources.append({"line": len(self.lines), "nodes": [root]})
        result = {"status": "matched", "form": form, "text": "\n".join(self.lines),
                  "lines": self.sources, "value": value}
        if layout:
            result["stages"] = layout
        return result

    def straight(self, terms):
        names = {}
        declared = set()
        temporary = 0
        self.emit("// 轨迹中的整数运算，按依赖顺序展开")
        for t in terms:
            if t.op == "const":
                continue
            if t.op == "var":
                name = t.tag
                node = self.node(t)
                source = node["target"]
                if name not in declared:
                    self.emit(f"u{t.bits} {name} = {t.value:#x};  // {source}", [t])
                    declared.add(name)
            else:
                temporary += 1
                name = f"v{temporary}"
                self.emit(f"u{t.bits} {name} = {render(t, names)};", [t])
            names[t] = name
        return self.finish("straight", render(terms[-1], names))

    def loop(self, terms):
        first, last = self.graph["first_round"], self.graph["round"]
        count = last - first + 1
        if count < 2:
            return None
        groups = [[] for _ in range(count)]
        for t in terms:
            if t.op in ("join", "extract"):
                return None
            if t.args:
                groups[self.node(t)["round"] - first].append(t)
        for group in groups:
            group.sort(key=lambda t: self.node(t)["offset"])
        shape = lambda group: [(t.op, t.bits, self.node(t)["offset"]) for t in group]
        if not groups[0] or any(shape(g) != shape(groups[0]) for g in groups[1:]):
            return None

        # A slot is a particular instruction within a round. Match identities, never equal values.
        slots = list(zip(*groups))
        seeds, streams, expressions = {}, {}, []
        for i, slot in enumerate(slots):
            operands = []
            for args in zip(*(t.args for t in slot), strict=True):
                a = args[0]
                if any(t.bits != a.bits for t in args):
                    return None
                if all(t.op == "const" and t.value == a.value for t in args):
                    operands.append(("const", a.value))
                elif args in slots[:i]:
                    operands.append(("local", slots.index(args)))
                elif all(t.op == "var" for t in args):
                    sources = [self.node(t) for t in args]
                    if (any(n["status"] != "read" or n["round"] != first + j for j, n in enumerate(sources))
                            or len({n["offset"] for n in sources}) != 1):
                        return None
                    streams.setdefault(args, len(streams))
                    operands.append(("stream", streams[args]))
                elif a.op == "var" and args[1] in groups[0]:
                    pos = groups[0].index(args[1])
                    # A late read of an already overwritten state needs separate temporaries.
                    if (pos < i or slots[pos][:-1] != args[1:] or seeds.setdefault(pos, a) is not a):
                        return None
                    operands.append(("carry", pos))
                else:
                    return None
            expressions.append(operands)
        if not seeds or terms[-1] not in groups[-1]:
            return None
        result = groups[-1].index(terms[-1])
        names = [("state" if i == result else "acc" if s[0].op == "add" else "s" + str(i + 1))
                 if i in seeds else f"v{i + 1}" for i, s in enumerate(slots)]
        if len(set(names)) != len(names):
            names = [f"state{i + 1}" if i in seeds else f"v{i + 1}" for i in range(len(slots))]
        stages = []
        self.emit(f"// 第 {first}–{last} 轮，数组按实际读取顺序排列")
        for i, seed in sorted(seeds.items()):
            self.emit(f"u{seed.bits} {names[i]} = {seed.value:#x};  // {self.node(seed)['target']}", [seed])
        inputs = []
        for stream, i in streams.items():
            name = "input" if not i else f"input{i + 1}"
            inputs.append(name)
            values = ", ".join(hex(t.value) for t in stream)
            self.emit(f"u{stream[0].bits} {name}[] = {{ {values} }};", stream)
            stages.append({"name": name, "nodes": [self.index(t) for t in stream], "operands": []})
        self.emit("")
        if result not in seeds:
            self.emit(f"u{slots[result][0].bits} {names[result]};")
        self.emit(f"for (int i = 0; i < {count}; ++i) {{")
        for i, slot in enumerate(slots):
            t = slot[0]
            labels, references = {}, []
            for arg, (kind, pos) in zip(t.args, expressions[i]):
                if kind == "const":
                    label = render(arg)
                elif kind == "stream":
                    label = inputs[pos] + "[i]"
                else:
                    label = names[pos]
                labels[arg] = label
                references.append({"kind": kind, "name": label})
            dest = names[i] if i in seeds or i == result else f"u{t.bits} {names[i]}"
            expression = render(t, labels)
            self.emit(f"    {dest} = {expression};", slot)
            stage = {"name": names[i], "nodes": [self.index(x) for x in slot], "operands": references,
                     "expression": expression}
            if i in seeds:
                stage["seed"] = self.index(seeds[i])
            if i == result:
                stage["result"] = True
            stages.append(stage)
        self.emit("}")
        return self.finish("loop", names[result], stages)


def pseudocode(graph, indices, root):
    program = _Program(graph, indices)
    terms = _ordered(root)
    return program.loop(terms) or program.straight(terms)
