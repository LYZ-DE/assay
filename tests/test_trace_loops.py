"""Loop analysis using a real x64 accumulator and its saved Unicorn trace."""

import pytest

from assay.case import Case, Span
from assay.engine import Session
from assay.trace_chain import chain_window, describe_chain, trace_chain
from assay.trace_file import save_trace
from assay.trace_loops import LoopPage, trace_loop
from assay.trace_query import create_trace_path, query_trace


def _accumulate():
    # eax = 3, r8 = 0. For 40 words, out[i] = eax = (eax ^ input[i]) + 7.
    code = bytes.fromhex("b8 03 00 00 00 45 31 c0 42 33 04 01 83 c0 07 42 89 04 02 "
                         "49 83 c0 04 49 81 f8 a0 00 00 00 75 e8 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "accumulate")
    data = b"".join(i.to_bytes(4, "little") for i in range(1, 41))
    session = Session(case, (Span(0x3000, data.ljust(4096, b"\0"), "buffer"),
                             Span(0x4000, bytes(4096), "buffer")), args=(0x3000, 0x4000))
    initial = session.read_trace_registers([])
    result = session.run(500, trace_limit=500, register_trace=[], capture_arguments=True)
    assert result["reason"] == "returned"
    rows = result["register_trace"]
    operations = ["xor eax m4", "add eax 0x7", "mov m4 eax", "add r8 0x4", "pass", "pass"]
    for seq, row in enumerate(rows, 1):
        row["sequence"] = seq
        if 3 <= seq < 243:
            row["operation"] = operations[(seq - 3) % 6]
    return case, initial, rows


def test_loop_query_matches_every_round_and_switches_output(monkeypatch, tmp_path):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    case, initial, rows = _accumulate()
    tid, path = create_trace_path()
    save_trace(path, case, rows, register_names=list(initial), initial_registers=initial,
               omitted=0, status="returned")
    loop = query_trace(tid, fold_loops=True)["rows"][2]
    assert loop["iterations"] == 40
    group = {k: loop[k] for k in ("sequence", "period", "iterations")}
    state, first = 3, 1
    while first:
        page = trace_loop(tid, **group, first_round=first)
        assert "graph" not in page
        assert page["status"] == "observed" and page["target_offset"] == 3
        assert page["register_steps"] == {"r8": 4} and page["next_entry_matches"] == ["eax"]
        assert [a["stride"] for a in page["streams"]] == [4, 4]
        assert page["formulas"] == [{"text": "(eax ^ input) + 7", "bits": 32}]
        for row in page["rounds"]:
            item = row["output"]
            assert item["bindings"][0]["value"] == hex(state)
            state = (state ^ row["round"]) + 7
            assert item["value"] == row["memory"][1]["value"] == hex(state)
            assert item["sequence"] == row["sequence"] + 2
        first = page["next_round"]
    assert page["last_round"] == 40
    graph = trace_loop(tid, **group, first_round=39, limit=2, graph_round=40)["graph"]
    assert graph["status"] == "observed" and graph["round"] == 40
    nodes = graph["nodes"]
    assert nodes[graph["root"]]["target"] == "arg2+0x9c"
    assert [(n["sequence"], n["offset"], n["value"]) for n in nodes[:3]] == [
        (239, 3, hex(state)), (238, 2, hex(state)), (237, 1, hex(state - 7))]
    assert nodes[3]["status"] == "initial_register" and "sequence" not in nodes[3]
    assert nodes[4]["no_write_seen"] == [{"read_offset": 0, "read_size": 4}]
    assert nodes[4]["target"] == "arg1+0x9c" and nodes[4]["value"] == "0x28"
    assert [(e["from"], e["to"]) for e in graph["edges"]] == [(1, 0), (2, 1), (3, 2), (4, 2), (5, 1)]
    with pytest.raises(ValueError, match="graph_round"):
        trace_loop(tid, **group, first_round=39, limit=1, graph_round=40)
    other = trace_loop(tid, **group, first_round=40, limit=1, target_offset=1, graph_round=40)
    assert other["graph"]["nodes"][0]["sequence"] == 237
    assert other["formulas"][0]["text"] == "eax ^ input"
    assert other["rounds"][0]["output"]["value"] == hex(state - 7)
    assert other["register_steps"] == {} and other["next_entry_matches"] == []


def test_missing_read_stays_unresolved_and_path_breaks_are_not_combined():
    case, initial, rows = _accumulate()
    window = LoopPage(3, 6, 40, limit=3)
    window.rows = rows[:window.end]
    del window.rows[8]["memory"]
    page = window.describe(initial, case.arch)
    assert page["status"] == "partial" and page["matched"] == 2
    assert "formula" not in page["rounds"][1]["output"]
    assert window.graph(2)["status"] == "partial"
    assert any(n["status"] == "unrecorded" for n in window.graph(2)["nodes"])
    assert window.graph(3)["status"] == "observed"
    assert page["next_entry_matches"] == []
    window.rows[10]["status"] = "partial"
    with pytest.raises(ValueError, match="不连续"):
        window.describe(initial, case.arch)


def test_shared_operand_keeps_both_uses_of_one_producer():
    # Repeatedly increment eax then double it, reading the increment twice.
    code = bytes.fromhex("b9 03 00 00 00 ff c0 01 c0 ff c9 75 f8 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "double")
    session = Session(case)
    initial = session.read_trace_registers([])
    rows = session.run(32, trace_limit=32, register_trace=[])["register_trace"]
    window = LoopPage(2, 4, 3)
    for seq, row in enumerate(rows[:window.end], 1):
        op = ("inc eax", "add eax eax", "dec ecx", "pass")[(seq - 2) % 4]
        window.rows.append(dict(row, sequence=seq, operation=op))
    window.describe(initial, case.arch, 2)
    graph = window.graph(3)
    assert graph["nodes"][0]["value"] == "0xe"
    assert len(graph["nodes"]) == 3
    assert graph["edges"].count({"from": 1, "to": 0}) == 2
    window.describe(initial, case.arch, 4)
    assert window.graph(3)["status"] == "unavailable"


def test_chain_pages_follow_actual_writes_instead_of_store_values(monkeypatch, tmp_path):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    case, initial, rows = _accumulate()
    tid, path = create_trace_path()
    save_trace(path, case, rows, register_names=list(initial), initial_registers=initial,
               omitted=0, status="returned")
    result = trace_chain(tid, 3, 6, 40, limit=1)
    assert result["status"] == "more"
    assert result["rows"][0]["sequence"] == 239
    assert result["continuation"] == {"end_round": 39, "target_offset": 2, "register": "eax"}
    observed = result["rows"]
    while result["continuation"]:
        result = trace_chain(tid, 3, 6, 40, limit=7, **result["continuation"])
        observed.extend(result["rows"])
    assert result["reason"] == "group_start" and len(observed) == 40
    assert observed[-1]["entry"] == "0x3"
    for item, previous in zip(observed, observed[1:]):
        assert item["entry"] == previous["value"] == item["writer"]["value"]
        assert item["writer"]["sequence"] == previous["sequence"] == 4 + (previous["round"] - 1) * 6
    window = chain_window(3, 6, 40, end_round=3)
    window.rows = rows[:window.end]
    del window.rows[8]["memory"]
    incomplete = describe_chain(window, initial, case.arch, 3)
    assert incomplete["status"] == "partial" and incomplete["continuation"] is None
    assert incomplete["blocked_round"] == 2 and incomplete["blocked_sequence"] == 10
    assert len(incomplete["rows"]) == 1 and "writer" not in incomplete["rows"][0]


def _three_rounds(code, ops):
    # mov ecx,3 / <body> / dec ecx / jnz / ret
    body = bytes.fromhex(code) + b"\xff\xc9"
    data = bytes.fromhex("b9 03 00 00 00") + body + bytes((0x75, 254 - len(body), 0xc3))
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(data), (Span(0x1000, data, "code"),), "chain")
    session = Session(case)
    initial = session.read_trace_registers([])
    rows = session.run(40, trace_limit=40, register_trace=[])["register_trace"]
    ops = ops + ["dec ecx", "pass"]
    window = chain_window(2, len(ops), 3)
    for seq, row in enumerate(rows[:window.end], 1):
        window.rows.append(dict(row, sequence=seq, operation=ops[(seq - 2) % len(ops)]))
    return window, initial


def test_chain_distinguishes_operands_and_same_value_writes():
    window, initial = _three_rounds("01 c8 89 c0", ["add eax ecx", "mov eax eax"])
    choice = describe_chain(window, initial, "x86_64", 1)
    assert choice["status"] == "choose_register" and choice["candidates"] == ["eax", "ecx"]
    eax = describe_chain(window, initial, "x86_64", 1, "EAX")
    assert eax["rows"][0]["writer"]["offset"] == 2
    assert [r["value"] for r in eax["rows"]] == ["0x6", "0x5", "0x3"]
    ecx = describe_chain(window, initial, "x86_64", 1, "ecx")
    assert ecx["rows"][0]["writer"]["offset"] == 3
    assert [r["entry"] for r in ecx["rows"]] == ["0x1", "0x2", "0x3"]


def test_chain_stops_at_independent_or_partial_register_writes():
    window, initial = _three_rounds("ff c0 b8 07 00 00 00", ["inc eax", "mov eax 0x7"])
    result = describe_chain(window, initial, "x86_64", 1)
    assert result["reason"] == "independent_write"
    assert len(result["rows"]) == 1 and result["rows"][0]["writer"]["value"] == "0x7"
    window, initial = _three_rounds("ff c0 b0 07", ["inc eax", "mov al 0x7"])
    result = describe_chain(window, initial, "x86_64", 1)
    assert result["reason"] == "alias_write" and result["status"] == "partial"
    assert "writer" not in result["rows"][0]
