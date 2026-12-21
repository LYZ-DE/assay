"""Compare measured data in two folded loop groups, independently of their prefixes."""

from .trace_compare import _code_evidence
from .trace_folding import fold_batches
from .trace_loops import LoopPage, RoundContext, _default_target, _round_graph, _targets, _updates
from .trace_query import open_saved_trace, _validate_trace_id
from .trace_values import has_output, location


def _base(trace):
    return int(trace.summary["case"]["start"], 16)


def _groups(trace, sequence, reference=None):
    candidates = []
    for batch in fold_batches(trace.search_batches()):
        for _, row in batch:
            if row["status"] != "repeated":
                continue
            if sequence is not None and row["sequence"] != sequence:
                continue
            key = int(row["address"], 16) - _base(trace), row["period"]
            if reference is None or key == reference:
                candidates.append(row)
                if sequence is not None or len(candidates) == 32:
                    return candidates
        yield None
    return candidates


def _rounds(trace, group):
    """Keep one register snapshot per side. Yield control between disk batches."""
    state = trace.initial_registers.copy()
    body = []
    expected = 1
    for batch in trace.search_batches(last_sequence=group["last_sequence"]):
        for _, row in batch:
            if row["sequence"] != expected or row["status"] != "completed":
                state.clear()
            expected = row["sequence"] + 1
            updates = _updates(row)
            if row["sequence"] >= group["sequence"]:
                if not body:
                    entry = state.copy()
                body.append(row)
                for name, delta in updates.items():
                    entry.setdefault(name, delta["before"])
            state.update({name: delta["after"] for name, delta in updates.items()})
            if len(body) == group["period"]:
                yield RoundContext(body, entry, state.copy())
                body = []
        yield None


def _next_round(stream):
    for item in stream:
        if item is not None:
            return item
        yield None
    raise ValueError("循环记录不完整，请重新选择折叠行。")


def _site(row):
    return {key: row[key] for key in ("sequence", "address", "disassembly")}


def _observations(a, b, common, states, missing):
    """Memory reads precede the recorded results of the same instruction."""
    accesses = []
    if a.get("memory_omitted") or b.get("memory_omitted"):
        missing.add("memory_omitted")
    left, right = a.get("memory", []), b.get("memory", [])
    if len(left) != len(right):
        missing.add("access_count")
    for x, y in zip(left, right):
        if (x["kind"], location(x), x["size"]) != (y["kind"], location(y), y["size"]):
            missing.add("access_location")
        elif "value" not in x or "value" not in y:
            missing.add("access_value")
        else:
            accesses.append((x["kind"], location(x), x["value"], y["value"]))
    yield from (item for item in accesses if item[0] == "read")
    yield from (item for item in accesses if item[0] == "write")
    for state, row in zip(states, (a, b)):
        state.update({k: v["after"] for k, v in _updates(row).items()})
    for name in sorted(common.intersection(_updates(a).keys() | _updates(b).keys())):
        x, y = (s.get(name) for s in states)
        if x is None or y is None:
            missing.add("register_value")
        else:
            yield "register", name, x, y


def _compare_round(pair, number, bases, common, missing):
    states = [ctx.entry.copy() for ctx in pair]
    events = []
    for offset, (a, b) in enumerate(zip(pair[0].body, pair[1].body), 1):
        if (int(a["address"], 16) - bases[0] != int(b["address"], 16) - bases[1]
                or a["size"] != b["size"]):
            return events, dict(round=number, offset=offset, reason="instruction", left=_site(a), right=_site(b))
        for kind, target, x, y in _observations(a, b, common, states, missing):
            events.append(dict(round=number, offset=offset, kind=kind, target=target,
                               different=int(x, 16) != int(y, 16),
                               left=dict(_site(a), value=x), right=dict(_site(b), value=y)))
        if int(a["next_pc"], 16) - bases[0] != int(b["next_pc"], 16) - bases[1]:
            return events, dict(round=number, offset=offset, reason="next_pc",
                                left=dict(_site(a), next_pc=a["next_pc"]),
                                right=dict(_site(b), next_pc=b["next_pc"]))
    return events, None


def read_pair(traces, groups, number):
    pair = []
    for trace, group in zip(traces, groups):
        page = LoopPage(group["sequence"], group["period"], group["iterations"], number, 1)
        contexts = yield from page.read_contexts(trace)
        pair.append(contexts[number])
    return pair


def paired_graph(pair, number, arch, offset):
    body = pair[0].body
    if arch not in ("x86", "x86_64"):
        return None
    if offset is None:
        offset = _default_target(_targets(body), body, {}, arch)
    if not all(has_output(ctx.body[offset-1]) for ctx in pair):
        return None
    graphs = [_round_graph(ctx.body, ctx.entry, arch, offset, number, len(body)) for ctx in pair]
    left, right = graphs

    def shape(graph):
        return [(n.get("offset"), n["status"], n["target"], n.get("operation")) for n in graph["nodes"]]

    if shape(left) != shape(right) or left["edges"] != right["edges"]:
        return None
    for a, b in zip(left["nodes"], right["nodes"]):
        a["comparison"] = {"value": b.get("value"), "sequence": b.get("sequence")}
    left.pop("pseudocode", None)
    return left


class LoopComparison:
    """Shared incremental engine for the history window and the IDA MCP."""

    def __init__(self, left, right):
        self.traces = (left, right)
        self.bases = tuple(map(_base, self.traces))
        self.common = set(left.summary["register_names"]).intersection(right.summary["register_names"])
        self.report = dict(status="inconclusive", compared_rounds=0, different_rounds=0,
                           first_by_kind={}, first_difference=None, missing=[])
        self.missing = set()

    def scan(self, left_sequence=None, right_sequence=None):
        report = self.report
        left, right = self.traces
        for seq in (left_sequence, right_sequence):
            if seq is not None and (type(seq) is not int or seq < 1):
                raise ValueError("请填写折叠行的起始序号。")
        if (left.case.arch, left.case.abi) != (right.case.arch, right.case.abi):
            report["reason"] = "incompatible_target"
            return
        code = _code_evidence(left.summary["case"], right.summary["case"], "relative")
        report["code"] = code
        if code["status"] != "equal":
            report["reason"] = "unverified_code"
            return
        key = None
        for side, trace, sequence in zip(("left", "right"), self.traces, (left_sequence, right_sequence)):
            self.phase = side
            groups = yield from _groups(trace, sequence, key)
            if len(groups) != 1:
                report.update(reason="choose_group" if groups else "no_matching_group", side=side, candidates=groups)
                return
            report[side] = group = groups[0]
            key = int(group["address"], 16) - _base(trace), group["period"]
        self.phase = "compare"
        self.groups = report["left"], report["right"]
        if set(left.summary["register_names"]) != set(right.summary["register_names"]):
            self.missing.add("register_selection")
        for field in ("memory", "arguments", "stack"):
            policies = [trace.summary.get("recording", {}).get(field) for trace in self.traces]
            if policies[0] != policies[1]:
                self.missing.add("recording_selection")
        streams = [_rounds(t, g) for t, g in zip(self.traces, self.groups)]
        observed = 0
        for number in range(1, min(g["iterations"] for g in self.groups) + 1):
            pair = (yield from _next_round(streams[0])), (yield from _next_round(streams[1]))
            events, stop = _compare_round(pair, number, self.bases, self.common, self.missing)
            if stop and stop["reason"] == "instruction":
                report["stop"] = stop
                break
            observed += len(events)
            changes = [item for item in events if item["different"]]
            for event in changes:
                report["first_by_kind"].setdefault(event["kind"], event)
            if changes and not report["first_difference"]:
                report["first_difference"] = changes[0]
            report["compared_rounds"] = number
            report["different_rounds"] += bool(changes)
            if stop:
                report["stop"] = stop
                break
        if not observed:
            self.missing.add("no_observations")
        report["missing"] = sorted(self.missing)
        report["status"] = ("different" if report["first_difference"] else
                            "inconclusive" if self.missing or "stop" in report else "no_difference_observed")

    def detail(self, number, *, graph=False, target_offset=None):
        if type(number) is not int or not 1 <= number <= self.report["compared_rounds"]:
            raise ValueError("轮次不在已对齐范围内。")
        pair = yield from read_pair(self.traces, self.groups, number)
        events, _ = _compare_round(pair, number, self.bases, self.common, set())
        result = {"round": number, "events": events}
        if graph:
            if target_offset is not None and (type(target_offset) is not int or not 1 <= target_offset <= self.groups[0]["period"]):
                raise ValueError("轮内指令超出范围。")
            result["graph"] = paired_graph(pair, number, self.traces[0].case.arch, target_offset)
        self.report["detail"] = result


def trace_loop_compare(left_trace_id, right_trace_id, *, left_sequence=None, right_sequence=None,
                       round_number=None, graph=False, target_offset=None):
    for tid in (left_trace_id, right_trace_id):
        _validate_trace_id(tid)
    with open_saved_trace(left_trace_id) as left, open_saved_trace(right_trace_id) as right:
        comparison = LoopComparison(left, right)
        for _ in comparison.scan(left_sequence, right_sequence):
            pass
        report = comparison.report
        if report["compared_rounds"]:
            if round_number is None:
                round_number = (report["first_difference"] or {}).get("round", 1)
            for _ in comparison.detail(round_number, graph=graph, target_offset=target_offset):
                pass
        return report
