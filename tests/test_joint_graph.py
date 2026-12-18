"""Mixed register and memory state in an x64 rolling checksum."""

import pytest

from assay.case import Case, Span
from assay.engine import Session
from assay.trace_file import save_trace
from assay.trace_loops import trace_loop
from assay.trace_query import create_trace_path


@pytest.fixture
def joint(monkeypatch, tmp_path):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # sum += *input++; *state ^= sum; loop 40 times.
    setup = bytes.fromhex("c7 02 05 00 00 00 48 89 c8 4c 8d 88 a0 00 00 00 41 b8 03 00 00 00")
    body = bytes.fromhex("44 89 c1 03 08 41 89 c8 31 0a 48 83 c0 04 4c 39 c8")
    code = setup + body + bytes([0x75, 254 - len(body), 0x8b, 0x02, 0xc3])
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "joint")
    data = b"".join(i.to_bytes(4, "little") for i in range(1, 41))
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
