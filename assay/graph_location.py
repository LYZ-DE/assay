"""Map a pinned data-flow slice to IDA addresses and reproducible trace queries."""

import re
from contextlib import ExitStack

from .trace_loop_compare import paired_graph, read_pair
from .trace_loops import LoopPage, graph_from_rounds
from .trace_query import open_saved_trace
from .trace_values import has_output


def round_limit(pin):
    return pin.get("compared_rounds", pin["group"]["iterations"])


def load_round(pin, number, live=None):
    """Read just the selected graph window, without rerunning the alignment scan."""
    if not 1 <= number <= round_limit(pin):
        raise ValueError("轮次超出当前循环范围。")
    group, offset = pin["group"], pin["graph"]["target_offset"]
    with ExitStack() as files:
        def saved(prefix):
            trace = files.enter_context(open_saved_trace(pin[prefix + "source"]))
            if trace.snapshot != pin.get(prefix + "snapshot", trace.snapshot):
                raise ValueError("轨迹文件已更改，请重新打开。")
            return trace

        trace = saved("") if "source" in pin else live
        if trace is None:
            raise ValueError("原轨迹已重置，保留当前图。重置前可先保存并复制。")
        if "right_group" in pin:
            pair = yield from read_pair((trace, saved("right_")), (group, pin["right_group"]), number)
            graph = paired_graph(pair, number, trace.case.arch, offset)
            if not graph:
                raise ValueError("这一轮无法对齐两张图，保留原图。")
            return graph
        first = max(1, number - pin["depth"] + 1)
        page = LoopPage(group["sequence"], group["period"], group["iterations"], first, number - first + 1)
        contexts = yield from page.read_contexts(trace)
        if not has_output(contexts[number].body[offset - 1]):
            raise ValueError("这一轮缺少所选指令的输出，保留原图。")
        return graph_from_rounds(contexts, first, number, trace.case.arch, offset)


def reselect_node(previous, index, graph):
    """Follow the same operand relative to the result, even if its buffer offset advances."""
    node = previous["nodes"][index]
    if index != previous["root"]:
        relative = node.get("round", previous["round"]) - previous["round"]
        for i, item in enumerate(graph["nodes"]):
            if (item.get("round") == graph["round"] + relative
                    and item.get("offset") == node.get("offset") and item["status"] == node["status"]
                    and (node_pc(node) is not None or item["target"] == node["target"])):
                return i
    return graph["root"]


def node_pc(node):
    if "sequence" in node and node.get("pc"):
        return int(node["pc"], 16)
    return None


def value_pin(report, rows, read_index=0, focus=0):
    """Keep the original evidence indices so MCP can replay the selected node."""
    instructions = {r["sequence"]: r.get("disassembly") for r in rows}
    transfers = {edge["from"]: edge["kind"] for edge in report.get("transfers", ())}
    nodes, edges = [], []
    for i, raw in enumerate(report["nodes"]):
        node = dict(raw)
        node["instruction"] = instructions.get(node.get("sequence")) or node.get("operation", "")
        nodes.append(node)
        if node["parent"] is not None:
            edges.append({"from": i, "to": node["parent"], "cross_call": transfers.get(i)})
        if "reference" in node:
            edges.append({"from": node["reference"], "to": i})
    graph = dict(nodes=nodes, edges=edges, root=0, status=report["status"],
                 calls=report.get("calls", []), transfers=report.get("transfers", []))
    query = dict(sequence=report["sequence"], target="read" if read_index else "output", read_index=read_index or 1)
    if "windows" in report:
        query["max_windows"] = report["windows"]
    return dict(graph=graph, focus=focus, compact=False, value_query=query)


def matching_nodes(nodes, addresses, current, preferred=None):
    """Keep the current iteration, then resolve an exact ctree item and operation."""
    candidates = [i for i, node in enumerate(nodes) if node_pc(node) in addresses]
    if not candidates:
        return [], None
    current_round = nodes[current].get("round")

    def rank(i):
        node = nodes[i]
        return (node.get("round") != current_round, node_pc(node) != preferred, i != current,
                node["status"] in ("read", "constant"), -node.get("round", 0), node["sequence"])

    selected = min(candidates, key=rank)
    return sorted(candidates, key=lambda i: (nodes[i]["sequence"], i)), selected


def trace_id(source):
    if source and re.fullmatch("[0-9a-fA-F]{32}", source):
        return source.lower()
    return None


def location_request(pin, index):
    graph = pin["graph"]
    node = graph["nodes"][index]
    location = {k: node[k] for k in ("round", "offset", "pc", "sequence", "target", "value", "comparison", "call_sequence")
                if k in node}
    location["node"] = index
    tid = trace_id(pin.get("source"))
    if "value_query" in pin:
        args = pin["value_query"].copy()
        if tid:
            args["trace_id"] = tid
        return dict(location=location, tool="assay_trace_values", arguments=args, ready=bool(tid))
    group = pin["group"]
    number = graph["round"]
    if "right_group" in pin:
        tool = "assay_trace_loop_compare"
        args = dict(left_sequence=group["sequence"], right_sequence=pin["right_group"]["sequence"],
                    round_number=number, graph=True, target_offset=graph["target_offset"])
        other = trace_id(pin.get("right_source"))
        if tid:
            args["left_trace_id"] = tid
        if other:
            args["right_trace_id"] = other
        ready = bool(tid and other)
    else:
        tool = "assay_trace_loop"
        args = dict(sequence=group["sequence"], period=group["period"], iterations=group["iterations"],
                    first_round=number, limit=1, graph_round=number, target_offset=graph["target_offset"],
                    graph_depth=number - graph["first_round"] + 1)
        if tid:
            args["trace_id"] = tid
        ready = bool(tid)
    return dict(location=location, tool=tool, arguments=args, ready=ready)
