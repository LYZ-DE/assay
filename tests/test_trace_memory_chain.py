"""Exercise memory-carried state in real x64 Unicorn loops."""

import pytest

from assay.case import Case, Span
from assay.engine import Session
from assay.trace_chain import chain_window, describe_chain, trace_chain
from assay.trace_file import save_trace
from assay.trace_loops import GraphRequest
from assay.trace_query import create_trace_path


def _run(stack=False, split=False):
    # Keep state in *rdx or [rsp-4], update it with each word of arg1.
    mem = "44 24 fc" if stack else "02"
    prefix = bytes.fromhex(f"c7 {mem} 03 00 00 00 45 31 c0")
    body = bytes.fromhex(f"8b {mem} 42 33 04 01 83 c0 07 89 {mem}")
    ops = ["mov eax m4", "xor eax m4", "add eax 0x7", "mov m4 eax"]
    if split:
        body += bytes.fromhex("88 02")  # Same low byte, new writer.
        ops.append("mov m1 al")
    body += bytes.fromhex("49 83 c0 04 49 83 f8 10")
    ops.extend(["add r8 0x4", "pass", "pass"])
    data = prefix + body + bytes((0x75, 254 - len(body), 0xc3))
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(data), (Span(0x1000, data, "code"),), "memory")
    words = b"".join(n.to_bytes(4, "little") for n in range(1, 5))
    session = Session(case, (Span(0x3000, words.ljust(4096, b"\0"), "buffer"),
                             Span(0x4000, bytes(4096), "buffer")), args=(0x3000, 0x4000))
    initial = session.read_trace_registers([])
    result = session.run(100, register_trace=[], capture_stack=True, capture_arguments=True)
    assert result["reason"] == "returned"
    window = chain_window(3, len(ops), 4)
    for seq, row in enumerate(result["register_trace"][:window.end], 1):
        row["sequence"] = seq
        if seq >= 3:
            row["operation"] = ops[(seq - 3) % len(ops)]
        window.rows.append(row)
    return case, initial, window


@pytest.mark.parametrize("stack", [False, True])
def test_memory_chain_survives_paging_and_tracks_data_not_input_stream(monkeypatch, tmp_path, stack):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    case, initial, window = _run(stack)
    tid, path = create_trace_path()
    save_trace(path, case, window.rows, register_names=list(initial), initial_registers=initial,
               omitted=0, status="returned")
    page = trace_chain(tid, 3, 7, 4, limit=2)
    # For the stack case the selected final result is the ADD, not the spill.
    assert page["target_offset"] == (3 if stack else 4)
    assert page["continuation"] == {"end_round": 2, "target_offset": 4, "memory_offset": 1}
    assert [m["status"] for m in page["memory_candidates"]] == ["match", "no_write_seen"]
    rest = trace_chain(tid, 3, 7, 4, **page["continuation"])
    assert rest["reason"] == "group_start"
    state = 3
    for n, row in enumerate(reversed(page["rows"] + rest["rows"]), 1):
        assert row["read"]["location"] == ("stack-0x4" if stack else "arg2+0x0")
        assert row["read"]["sequence"] == 3 + 7 * (n - 1)
        assert row["entry"] == hex(state)
        if n > 1:
            assert row["writer"]["sequence"] == 6 + 7 * (n - 2)
        else:
            assert "writer" not in row
        state = (state ^ n) + 7
        assert row["value"] == hex(state)
    other = trace_chain(tid, 3, 7, 4, memory_offset=2)
    assert other["status"] == "partial" and other["reason"] == "no_write_seen"
    assert "writer" not in other["rows"][0]


def test_partial_overwrite_with_identical_bytes_preserves_all_writers():
    case, initial, window = _run(split=True)
    report = describe_chain(window, initial, case.arch, 4, memory_offset=1)
    assert report["status"] == "partial" and report["reason"] == "split_write"
    row = report["rows"][0]
    assert "writer" not in row
    parts = row["read"]["fragments"]
    assert [(p["size"], p["writer"]["sequence"]) for p in parts] == [(1, 23), (3, 22)]
    assert all(p["status"] == "match" for p in parts)
    window.describe(initial, case.arch, 4)
    graph = GraphRequest(window, 4, 4, 2).build(initial, case.arch)
    assert graph["status"] == "observed"
    transfers = [(graph["nodes"][e["from"]]["sequence"], e["read_offset"], e["read_size"], e["writer_offset"])
                 for e in graph["edges"] if e.get("cross_round") == "memory"]
    assert transfers == [(23, 0, 1, 0), (22, 1, 3, 1)]
    assert graph["pseudocode"]["form"] == "straight"
    assert "join_le(" in graph["pseudocode"]["text"]


def test_mismatched_read_and_recording_gap_do_not_create_a_link():
    case, initial, window = _run()
    write = window.rows[19]
    assert write["sequence"] == 20
    write["memory"][0]["value"] = "0x42"
    report = describe_chain(window, initial, case.arch, 4, memory_offset=1)
    assert report["reason"] == "mismatch" and report["blocked_sequence"] == 24
    window.describe(initial, case.arch, 4)
    graph = GraphRequest(window, 4, 4, 2).build(initial, case.arch)
    assert graph["status"] == "partial" and graph["reason"] == "mismatch"
    assert graph["pseudocode"]["status"] == "unavailable"
    assert not any("cross_round" in e for e in graph["edges"])
    window.rows[20]["memory_omitted"] = 1
    report = describe_chain(window, initial, case.arch, 4, memory_offset=1)
    assert report["reason"] == "gap" and not report["continuation"]


def test_each_round_resolves_its_own_address_in_a_sliding_buffer():
    # Four rounds of state[i+1] = state[i] + 1.
    code = bytes.fromhex("8b 02 83 c0 01 89 42 04 48 83 c2 04 ff c9 75 f0 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "sliding")
    session = Session(case, (Span(0x4000, bytes(4096), "buffer"),), args=(4, 0x4000))
    initial = session.read_trace_registers([])
    result = session.run(100, register_trace=[], capture_arguments=True)
    assert result["reason"] == "returned"
    ops = ["mov eax m4", "add eax 0x1", "mov m4 eax", "add rdx 0x4", "dec ecx", "pass"]
    window = chain_window(1, 6, 4)
    for i, row in enumerate(result["register_trace"][:window.end]):
        window.rows.append(dict(row, sequence=i+1, operation=ops[i % 6]))
    report = describe_chain(window, initial, case.arch, 3)
    assert report["reason"] == "group_start"
    assert [r["read"]["address"] for r in report["rows"]] == ["0x400c", "0x4008", "0x4004", "0x4000"]
    assert [r["value"] for r in report["rows"]] == ["0x4", "0x3", "0x2", "0x1"]
