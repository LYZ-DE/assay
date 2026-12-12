"""Loop analysis using a real x64 accumulator and its saved Unicorn trace."""

import pytest

from assay.case import Case, Span
from assay.engine import Session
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
    other = trace_loop(tid, **group, first_round=40, limit=1, target_offset=1)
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
    assert page["next_entry_matches"] == []
    window.rows[10]["status"] = "partial"
    with pytest.raises(ValueError, match="不连续"):
        window.describe(initial, case.arch)
