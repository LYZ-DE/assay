"""Describe one page of repeated instructions using each iteration's own entry state."""

from dataclasses import dataclass

from .trace_folding import MAX_PERIOD
from .trace_query import MAX_LIMIT, query_trace
from .trace_source import parent_register
from .trace_values import explain_values, has_output, location
from .trace_program import pseudocode

PAGE_ROUNDS = 32
_FLAGS = {"eflags", "rflags", "nzcv"}


def _updates(row):
    return {name: change for name, change in row["changes"].items() if name not in _FLAGS}


def _stride(values):
    if len(values) < 2:
        return None
    steps = {b - a for a, b in zip(values, values[1:])}
    return steps.pop() if len(steps) == 1 else None


def _targets(body):
    choices = []
    for offset, row in enumerate(body, 1):
        writes = [a for a in row.get("memory", ()) if a["kind"] == "write"]
        op = row.get("operation", "").split()
        if writes:
            dst = "memory"
        elif has_output(row):
            dst = op[1]
        else:
            dst = next(iter(_updates(row)), None)
        if dst:
            choices.append({"offset": offset, "pc": row["address"], "target": dst,
                            "instruction": row.get("disassembly") or row.get("operation") or row["address"]})
    return choices


def _default_target(choices, body, steps, arch):
    def score(choice):
        row = body[choice["offset"] - 1]
        for a in row.get("memory", ()):
            if a["kind"] == "write":
                return (5 if "argument" in a else 4 if "stack_offset" not in a else 2)
        tokens = row.get("operation", "").split()
        if parent_register(arch, choice["target"]) in steps and tokens and (
                tokens[0] in ("inc", "dec") or tokens[0] in ("add", "sub") and tokens[-1].startswith("0x")):
            return 1
        return 3 if has_output(row) else 0

    return max(reversed(choices), key=score)["offset"] if choices else 1


def _feedback(rounds, formulas, arch):
    """Compare the chosen result to the next round's observed input, by name and width."""
    if len(rounds) < 2 or len(formulas) != 1 or any("formula" not in r["output"] for r in rounds):
        return []
    candidates = None
    for i, item in enumerate(rounds):
        registers = {b["name"] for b in item["output"]["bindings"]
                     if "sequence" not in b and b["bits"] == formulas[0]["bits"]
                     and parent_register(arch, b["name"]) in item["registers"]
                     and (i == 0 or b["value"] == rounds[i-1]["output"]["value"])}
        candidates = registers if candidates is None else candidates & registers
    return sorted(candidates)


def _history(body, entry, arch, offset, *, include_term=False):
    # Only this private view is rebased. The first included entry bounds the dependency search.
    local = [dict(row, sequence=i) for i, row in enumerate(body[:offset], 1)]
    return explain_values(local, entry, arch, offset, include_term=include_term)


def _round_graph(body, entry, arch, offset, number, period):
    # Reconstruct the entire selected prefix once. Shared instruction results
    # then have one identity even when used by several rounds or byte fragments.
    first = number - len(body) // period + 1
    history = _history(body, entry, arch, len(body) - period + offset, include_term=True)
    nodes, edges, indices = [], [], {}
    for i, raw in enumerate(history["nodes"]):
        parent = raw["parent"]
        fragment = {k: raw[k] for k in ("read_offset", "read_size", "writer_offset") if k in raw}
        if raw["status"] == "no_write_seen":
            nodes[indices[parent]].setdefault("no_write_seen", []).append(fragment)
            continue
        if raw["status"] == "reference":
            source = indices[raw["reference"]]
        else:
            source = len(nodes)
            node = {k: v for k, v in raw.items() if k not in fragment and k not in ("parent", "region")}
            if "sequence" in raw:
                index = raw["sequence"] - 1
                row = body[index]
                node.update(round=first + index // period, offset=index % period + 1, sequence=row["sequence"],
                            instruction=row.get("disassembly") or raw["operation"])
                if raw["status"] == "read":
                    node["address"] = next(a["address"] for a in row["memory"] if a["kind"] == "read")
            elif raw["status"] == "initial_register":
                node["round"] = first
            nodes.append(node)
        indices[i] = source
        if parent is not None:
            target = indices[parent]
            edge = {"from": source, "to": target, **fragment}
            producer, consumer = nodes[source], nodes[target]
            if ("sequence" in producer and "sequence" in consumer and producer["round"] < consumer["round"]
                    and producer["status"] in ("computed", "zero")):
                edge["cross_round"] = "memory" if consumer["status"] == "read" else "register"
            edges.append(edge)
    graph = {"round": number, "first_round": first, "target_offset": offset, "root": 0,
             "status": history["status"], "node_limit": history["node_limit"], "nodes": nodes, "edges": edges}
    if history["expression"]["status"] != "matched":
        graph.update(status="partial", reason=history["expression"]["reason"])
        graph["pseudocode"] = {"status": "unavailable", "reason": graph["reason"]}
    else:
        graph["pseudocode"] = pseudocode(graph, indices, history["expression"]["_term"])
    return graph


def _round_value(body, entry, arch, offset):
    event = body[offset - 1]
    selected = {"sequence": event["sequence"], "value": None}
    writes = [a for a in event.get("memory", ()) if a["kind"] == "write"]
    if writes:
        selected["value"] = writes[0].get("value")
    elif len(_updates(event)) == 1:
        selected["value"] = next(iter(_updates(event).values()))["after"]
    if arch not in ("x86", "x86_64") or not has_output(event):
        selected["reason"] = "unsupported"
        return selected, None
    report = _history(body, entry, arch, offset)
    expr = report["expression"]
    if expr["status"] != "matched":
        selected["reason"] = expr["reason"]
        return selected, None
    selected["value"] = expr["value"]
    selected["bindings"] = []
    for binding in expr["bindings"]:
        node = report["nodes"][binding["node"]]
        item = {k: v for k, v in binding.items() if k != "node"}
        if "sequence" in node:
            item["sequence"] = body[node["sequence"] - 1]["sequence"]
        selected["bindings"].append(item)
    formula = {"text": expr.get("simplified", expr)["text"], "bits": expr["bits"]}
    return selected, formula


def _memory(body):
    result, omitted = [], 0
    for row in body:
        omitted += row.get("memory_omitted", 0)
        for a in row.get("memory", ()):
            if len(result) >= 8:
                omitted += 1
            else:
                result.append(dict(a, sequence=row["sequence"], location=location(a)))
    return result, omitted


def _streams(rounds):
    streams = []
    for index, first in enumerate(rounds[0]["memory"]):
        offset = first["sequence"] - rounds[0]["sequence"]
        addresses = []
        for item in rounds:
            if index >= len(item["memory"]):
                break
            a = item["memory"][index]
            if (a["sequence"] - item["sequence"] != offset or a["size"] != first["size"]
                    or a["kind"] != first["kind"] or a.get("argument") != first.get("argument")):
                break
            addresses.append(int(a["address"], 16))
        if len(addresses) == len(rounds):
            streams.append({"index": index, "offset": offset + 1, "kind": first["kind"], "size": first["size"],
                            "first": first["location"], "last": rounds[-1]["memory"][index]["location"],
                            "stride": _stride(addresses)})
    return streams


@dataclass
class RoundContext:
    body: list
    entry: dict
    exit: dict

    def value(self, arch, offset):
        return _round_value(self.body, self.entry, arch, offset)


class LoopPage:
    """Read a bounded prefix for register context and adjacent rounds for shape checks."""

    def __init__(self, sequence, period, iterations, first_round=1, limit=PAGE_ROUNDS):
        if not all(type(x) is int and x > 0 for x in (sequence, period, iterations, first_round, limit)):
            raise ValueError("Loop fields must be positive integers")
        if iterations < 2 or period > MAX_PERIOD or first_round > iterations or limit > PAGE_ROUNDS:
            raise ValueError("Choose a repeated group, a valid round, and a limit of 1 to 32")
        self.sequence, self.period, self.iterations = sequence, period, iterations
        self.first = first_round
        self.last = min(iterations, first_round + limit - 1)
        self.begin = sequence + (first_round - 1) * period
        self.check = self.begin - (period if first_round > 1 else 0)
        self.start = max(1, self.check - 1024)
        self.end = sequence + max(2, self.last) * period - 1
        self.rows = []

    def _context(self, initial):
        state = dict(initial) if self.start == 1 else {}
        expected = self.start
        body = []
        for row in self.rows:
            if row["sequence"] < self.check:
                if row["sequence"] != expected or row["status"] != "completed":
                    state.clear()
                if row["status"] == "completed":
                    state.update({name: c["after"] for name, c in _updates(row).items()})
                expected = row["sequence"] + 1
            else:
                body.append(row)
        if expected != self.check:
            state.clear()
        if len(body) != self.end - self.check + 1:
            raise ValueError("循环轨迹有缺口，无法核对这些轮次。")
        for i, row in enumerate(body):
            ref = body[i % self.period]
            if (row["sequence"] != self.check + i or row["status"] != "completed"
                    or (i and body[i-1]["next_pc"] != row["address"])
                    or any(ref.get(k) != row.get(k) for k in ("address", "size", "operation", "disassembly"))):
                raise ValueError("指令路径或操作数不连续，请重新选择折叠行。")
            for name, change in _updates(row).items():
                # Before the first recorded change the same register held its before value.
                state.setdefault(name, change["before"])
        if self.end < self.sequence + self.period * self.iterations - 1:
            if body[-1]["next_pc"] != body[0]["address"]:
                raise ValueError("当前路径已经退出该循环。")
        return state, body

    def can_graph(self):
        body = self.rounds[self.first].body
        return self._arch in ("x86", "x86_64") and has_output(body[self._target_offset - 1])

    def graph(self, number):
        if type(number) is not int or not self.first <= number <= self.last:
            raise ValueError("graph_round must be a round on the requested page")
        if not self.can_graph():
            return {"round": number, "target_offset": self._target_offset, "status": "unavailable",
                    "reason": "unsupported", "nodes": [], "edges": []}
        current = self.rounds[number]
        return _round_graph(current.body, current.entry, self._arch, self._target_offset, number, self.period)

    def read_contexts(self, trace):
        """Load just this window, yielding control between trace batches."""
        for batch in trace.search_batches(first_sequence=self.start, last_sequence=self.end):
            self.rows.extend(row for _, row in batch)
            yield None
        return self.contexts(trace.initial_registers)

    def contexts(self, initial):
        """Reconstruct round boundaries, including the preceding round for cross-page links."""
        state, rows = self._context(initial)
        contexts = {}
        for i in range(0, len(rows), self.period):
            body = rows[i:i+self.period]
            entry = state
            state = entry.copy()
            for row in body:
                for name, change in _updates(row).items():
                    if state[name] != change["before"]:
                        raise ValueError("连续两条寄存器记录不一致，无法还原轮次入口。")
                    state[name] = change["after"]
            number = (body[0]["sequence"] - self.sequence) // self.period + 1
            contexts[number] = RoundContext(body, entry, state)
        return contexts

    def describe(self, initial, arch, target_offset=None):
        window = self.contexts(initial)
        registers = sorted({name for current in window.values() for row in current.body for name in _updates(row)})
        contexts = [window[n] for n in range(self.first, self.last + 1)]
        choices = _targets(contexts[0].body)
        rounds, formulas = [], []
        for current in contexts:
            seq = current.body[0]["sequence"]
            memory, omitted = _memory(current.body)
            rounds.append({"round": self.first + len(rounds), "sequence": seq,
                           "registers": {reg: [current.entry[reg], current.exit[reg]] for reg in registers},
                           "memory": memory, "memory_omitted": omitted})
        strides = {}
        for name in registers:
            steps = {int(r["registers"][name][1], 16) - int(r["registers"][name][0], 16) for r in rounds}
            if len(rounds) > 1 and len(steps) == 1 and 0 not in steps:
                strides[name] = steps.pop()
        if target_offset is None:
            target_offset = _default_target(choices, contexts[0].body, strides, arch)
        if type(target_offset) is not int or not 1 <= target_offset <= self.period:
            raise ValueError("target_offset must identify an instruction in the loop body")
        self.rounds, self._arch, self._target_offset = window, arch, target_offset
        for item, current in zip(rounds, contexts):
            selected, formula = current.value(arch, target_offset)
            if formula:
                if formula not in formulas:
                    formulas.append(formula)
                selected["formula"] = formulas.index(formula)
            item["output"] = selected
        matched = sum("formula" in r["output"] for r in rounds)
        return {"status": "observed" if matched == len(rounds) and not any(r["memory_omitted"] for r in rounds)
                else "partial", "sequence": self.sequence, "period": self.period, "iterations": self.iterations,
                "first_round": self.first, "last_round": self.last,
                "next_round": self.last + 1 if self.last < self.iterations else None,
                "target_offset": target_offset, "targets": choices, "formulas": formulas, "matched": matched,
                "register_steps": strides, "next_entry_matches": _feedback(rounds, formulas, arch),
                "streams": _streams(rounds), "rounds": rounds}


class GraphRequest:
    """Reuse the loaded contexts, or request one contiguous window spanning the page boundary."""

    def __init__(self, page, number, offset, depth):
        if type(depth) is not int or not 1 <= depth <= PAGE_ROUNDS:
            raise ValueError("graph_depth must be between 1 and 32")
        self.page, self.number, self.offset = page, number, offset
        self.first = max(1, number - depth + 1)
        self.window = None
        if self.first not in page.rounds or number not in page.rounds:
            self.window = LoopPage(page.sequence, page.period, page.iterations, self.first, number - self.first + 1)

    def build(self, initial, arch):
        contexts = self.window.contexts(initial) if self.window else self.page.rounds
        return graph_from_rounds(contexts, self.first, self.number, arch, self.offset)


def graph_from_rounds(contexts, first, number, arch, offset):
    body = [event for n in range(first, number + 1) for event in contexts[n].body]
    return _round_graph(body, contexts[first].entry, arch, offset, number, len(contexts[number].body))


def load_window(trace_id, window):
    cursor = None
    while True:
        page = query_trace(trace_id, first_sequence=window.start, last_sequence=window.end,
                           cursor=cursor, limit=MAX_LIMIT)
        window.rows.extend(page["rows"])
        cursor = page["next_cursor"]
        if cursor is None:
            return page["summary"]


def trace_loop(trace_id, sequence, period, iterations, *, first_round=1, limit=PAGE_ROUNDS, target_offset=None,
               graph_round=None, graph_depth=1):
    if graph_round is None and graph_depth != 1:
        raise ValueError("graph_depth requires graph_round")
    window = LoopPage(sequence, period, iterations, first_round, limit)
    summary = load_window(trace_id, window)
    report = window.describe(summary.get("initial_registers", {}), summary["case"]["arch"], target_offset)
    if graph_round is not None:
        if type(graph_round) is not int or not window.first <= graph_round <= window.last:
            raise ValueError("graph_round must be a round on the requested page")
        request = GraphRequest(window, graph_round, report["target_offset"], graph_depth)
        if not window.can_graph():
            report["graph"] = window.graph(graph_round)
        else:
            if request.window:
                load_window(trace_id, request.window)
            report["graph"] = request.build(summary.get("initial_registers", {}), summary["case"]["arch"])
    return report
