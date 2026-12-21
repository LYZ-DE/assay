"""Mixed register and memory state in an x64 rolling checksum."""

import pytest

from assay.case import Case, Span
from assay.engine import Session
from assay.graph_location import load_round, location_request, matching_nodes, node_pc, reselect_node
from assay.trace_file import save_trace
from assay.trace_folding import fold_batches
from assay.trace_loop_compare import trace_loop_compare
from assay.trace_loops import GraphRequest, LoopPage, trace_loop
from assay.trace_query import create_trace_path, open_saved_trace


@pytest.fixture
def joint(monkeypatch, tmp_path):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    return _record_joint()


def _record_joint(change_at=None):
    # sum += *input++; *state ^= sum; loop 40 times.
    setup = bytes.fromhex("c7 02 05 00 00 00 48 89 c8 4c 8d 88 a0 00 00 00 41 b8 03 00 00 00")
    body = bytes.fromhex("44 89 c1 03 08 41 89 c8 31 0a 48 83 c0 04 4c 39 c8")
    code = setup + body + bytes([0x75, 254 - len(body), 0x8b, 0x02, 0xc3])
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "joint")
    data = b"".join((i + (i == change_at)).to_bytes(4, "little") for i in range(1, 41))
    session = Session(case, (Span(0x3000, data.ljust(4096, b"\0"), "buffer"),
                             Span(0x4000, bytes(4096), "buffer")), args=(0x3000, 0x4000))
    initial = session.read_trace_registers([])
    result = session.run(400, trace_limit=400, register_trace=[], capture_arguments=True)
    assert result["reason"] == "returned"
    ops = ["mov ecx r8d", "add ecx m4", "mov r8d ecx", "xor m4 ecx", "add rax 0x4", "pass", "pass"]
    rows = result["register_trace"]
    for seq, row in enumerate(rows, 1):
        row["sequence"] = seq
        if 5 <= seq < 285:
            row["operation"] = ops[(seq - 5) % 7]
    tid, path = create_trace_path()
    save_trace(path, case, rows, register_names=list(initial), initial_registers=initial,
               omitted=0, status="returned")
    return tid


def test_pinned_locations_preserve_round_and_query_the_same_node(joint):
    graph = trace_loop(joint, 5, 7, 40, first_round=40, graph_round=40, graph_depth=2)["graph"]
    nodes = graph["nodes"]
    read = next(i for i, n in enumerate(nodes) if n.get("sequence") == 272 and n["status"] == "read")
    matches, selected = matching_nodes(nodes, {node_pc(nodes[read])}, read)
    assert selected == read and [nodes[i]["sequence"] for i in matches] == [272, 272, 279, 279]
    target = node_pc(nodes[graph["root"]])
    choices, selected = matching_nodes(nodes, {target}, read, target)
    assert nodes[selected]["round"] == 39 and nodes[selected]["sequence"] == 274
    assert nodes[selected]["status"] == "computed"
    assert matching_nodes(nodes, {0x999}, selected) == ([], None)
    assert node_pc(next(n for n in nodes if n["status"] == "initial_register")) is None
    pin = dict(graph=graph, source=joint, group=dict(sequence=5, period=7, iterations=40))
    query = location_request(pin, selected)
    assert query["ready"] and query["location"]["round"] == 39
    replay = trace_loop(**query["arguments"])["graph"]
    assert replay["nodes"][query["location"]["node"]] == nodes[selected]
    pin["source"] = "A.trace"
    assert not location_request(pin, selected)["ready"]


def _switch_round(pin, number, focus):
    task = load_round(pin, number)
    try:
        while True:
            next(task)
    except StopIteration as done:
        graph = done.value
    selected = reselect_node(pin["graph"], focus, graph)
    pin["graph"] = graph
    return location_request(pin, selected)


def test_dock_tracks_previous_read_and_replays_after_crossing_pages(joint):
    graph = trace_loop(joint, 5, 7, 40, first_round=40, graph_round=40, graph_depth=2)["graph"]
    pin = dict(graph=graph, source=joint, group=dict(sequence=5, period=7, iterations=40), depth=2)
    read = next(i for i, n in enumerate(graph["nodes"]) if n.get("sequence") == 272 and n["status"] == "read")
    query = _switch_round(pin, 33, read)
    assert query["location"]["sequence"] == 223 and query["location"]["value"] == "0x20"
    assert trace_loop(**query["arguments"])["graph"] == pin["graph"]
    first = _switch_round(pin, 1, query["location"]["node"])
    assert first["location"]["node"] == pin["graph"]["root"] and first["arguments"]["graph_depth"] == 1
    last = _switch_round(pin, 40, first["location"]["node"])
    assert last["arguments"]["graph_depth"] == 2 and pin["graph"] == graph


def test_compare_two_executions_across_page_boundary(joint):
    other = _record_joint(change_at=33)
    result = trace_loop_compare(joint, other, graph=True)
    assert result["status"] == "different" and result["compared_rounds"] == 40
    assert result["different_rounds"] == 8
    first = result["first_difference"]
    assert (first["round"], first["offset"], first["target"]) == (33, 2, "arg1+0x80")
    assert first["left"]["value"] == "0x21" and first["right"]["value"] == "0x22"
    assert first["left"]["sequence"] == 230
    assert result["first_by_kind"]["write"]["left"]["sequence"] == 232
    assert result["first_by_kind"]["register"]["target"] == "rcx"
    graph = result["detail"]["graph"]
    root = graph["nodes"][graph["root"]]
    assert root["value"] != root["comparison"]["value"]
    pin = dict(source=joint, right_source=other, graph=graph, group=result["left"], right_group=result["right"])
    query = location_request(pin, graph["root"])
    paired = trace_loop_compare(**query["arguments"])["detail"]["graph"]
    assert paired["nodes"][query["location"]["node"]] == root
    pin["compared_rounds"] = result["compared_rounds"]
    moved = _switch_round(pin, 32, graph["root"])
    previous = trace_loop_compare(**moved["arguments"])
    assert previous["detail"]["graph"] == pin["graph"]
    assert all(n["value"] == n["comparison"]["value"] for n in pin["graph"]["nodes"])
    assert not any(item["different"] for item in previous["detail"]["events"])
    same = trace_loop_compare(joint, joint)
    assert same["status"] == "no_difference_observed" and same["first_difference"] is None


def test_align_after_extra_instruction_and_stop_at_early_exit(monkeypatch, tmp_path):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # test edx, edx; jz loop; nop; loop: inc eax; dec ecx; jnz loop; ret
    code = bytes.fromhex("85 d2 74 01 90 ff c0 ff c9 75 fa c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "count")
    ids = []
    for count, extra in ((12, 0), (8, 1)):
        session = Session(case, args=(count, extra))
        initial = session.read_trace_registers([])
        result = session.run(100, trace_limit=100, register_trace=[])
        assert result["reason"] == "returned"
        rows = result["register_trace"]
        for i, event in enumerate(rows, 1):
            event["sequence"] = i
        tid, path = create_trace_path()
        ids.append(tid)
        save_trace(path, case, rows, register_names=list(initial), initial_registers=initial,
                   omitted=0, status="returned")
    report = trace_loop_compare(*ids)
    assert report["left"]["sequence"] == 3 and report["right"]["sequence"] == 4
    assert report["compared_rounds"] == 8
    assert report["stop"]["reason"] == "next_pc" and report["stop"]["round"] == 8
    assert report["stop"]["left"]["sequence"] == 26 and report["stop"]["right"]["sequence"] == 27
    assert report["stop"]["left"]["next_pc"] == "0x1005" and report["stop"]["right"]["next_pc"] == "0x100b"


def test_saved_trace_reopens_same_loop_from_file_and_id(joint, tmp_path):
    path = tmp_path / "shared-traces" / f"{joint}.trace"
    expected = trace_loop(joint, 5, 7, 40, first_round=9, graph_round=40, graph_depth=2)["graph"]
    for source in (path, joint):
        with open_saved_trace(source) as trace:
            folded = fold_batches(trace.search_batches())
            group, = [r for batch in folded for _, r in batch if r["status"] == "repeated"]
            assert (group["sequence"], group["period"], group["iterations"]) == (5, 7, 40)
            page = LoopPage(5, 7, 40, first_round=9)
            for batch in trace.search_batches(first_sequence=page.start, last_sequence=page.end):
                page.rows.extend(row for _, row in batch)
            report = page.describe(trace.initial_registers, trace.case.arch)
            request = GraphRequest(page, 40, report["target_offset"], 2)
            assert request.build(trace.initial_registers, trace.case.arch) == expected
            accesses = trace.search_batches("arg2", first_sequence=group["sequence"],
                                            last_sequence=group["last_sequence"])
            updates = [item for batch in accesses for item in batch]
            assert len(updates) == 40
            offset, final = updates[-1]
            assert next(trace.search_batches(offset=offset))[0][1] == final
            assert [row for batch in trace.search_batches("#281") for _, row in batch] == [final]


def test_joint_graph_crosses_page_and_preserves_shared_add(joint):
    page = trace_loop(joint, 5, 7, 40, first_round=40, limit=1, graph_round=40, graph_depth=3)
    graph = page["graph"]
    assert len(page["rounds"]) == 1 and graph["first_round"] == 38
    assert graph["status"] == "observed" and graph["round"] == 40
    nodes = graph["nodes"]
    assert nodes[graph["root"]]["sequence"] == 281
    links = [(e["cross_round"], nodes[e["from"]]["sequence"], nodes[e["to"]]["sequence"])
             for e in graph["edges"] if "cross_round" in e]
    assert sorted(links) == [("memory", 267, 274), ("memory", 274, 281),
                              ("register", 266, 271), ("register", 273, 278)]
    additions = [i for i, n in enumerate(nodes) if n.get("operation") == "add ecx m4" and n["status"] == "computed"]
    assert len(additions) == 3
    assert sorted(sum(e["from"] == i for e in graph["edges"]) for i in additions) == [1, 2, 2]
    state, total = 5, 3
    for n in range(1, 41):
        total += n
        state ^= total
    assert nodes[0]["value"] == hex(state)
    code = graph["pseudocode"]
    assert code["form"] == "loop" and code["value"] == hex(state)
    assert "for (int i = 0; i < 3; ++i)" in code["text"]
    assert "acc = acc + input[i];" in code["text"] and "state = state ^ acc;" in code["text"]
    assert "input[] = { 0x26, 0x27, 0x28 };" in code["text"]
    add = next(line for line in code["lines"] if "acc = acc +" in code["text"].splitlines()[line["line"] - 1])
    assert [nodes[i]["sequence"] for i in add["nodes"]] == [265, 272, 279]
    assert code["stages"][-1]["nodes"][-1] == graph["root"]
    assert all(n["address"] == "0x4000" for n in nodes if n["status"] == "read" and n["offset"] == 4)


def test_joint_graph_stops_at_group_and_reports_truncation(joint):
    first = trace_loop(joint, 5, 7, 40, graph_round=1, graph_depth=3)["graph"]
    assert first["first_round"] == 1
    assert first["pseudocode"]["form"] == "straight"
    assert "for (" not in first["pseudocode"]["text"]
    assert not any("cross_round" in e for e in first["edges"])
    long = trace_loop(joint, 5, 7, 40, first_round=40, graph_round=40, graph_depth=32)["graph"]
    assert long["status"] == "partial" and long["reason"] == "node_limit"
    assert long["pseudocode"] == {"status": "unavailable", "reason": "node_limit"}
    with pytest.raises(ValueError, match="graph_depth"):
        trace_loop(joint, 5, 7, 40, graph_round=1, graph_depth=33)
