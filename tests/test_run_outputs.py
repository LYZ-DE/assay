"""Exercise the result page's data model using actual Win64 execution."""

from assay.case import Case, Span
from assay.sessions import Sessions
from assay.trace_values import trace_values


class TypedSessions(Sessions):
    @staticmethod
    def _record_decoder(case):
        operations = {0: "mov m4 0x44332211", 6: "mov m1 0xaa", 10: "mov m1 0x0",
                      14: "mov eax m4", 16: "mov eax eax", 18: "ret"}
        return lambda address, size: operations[int(address, 16) - case.start]


def prepare(tmp_path, monkeypatch):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # Store four bytes, overwrite byte 1, restore byte 2, load and reassign the same result.
    code = bytes.fromhex("c7 01 11 22 33 44 c6 41 01 aa c6 41 02 00 8b 01 89 c0 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "results")
    api = TypedSessions()
    sid = api.open_prepared(case, buffers=(Span(0x3000, bytes(4096), "buffer"),), args=(0x3000, 5))["session_id"]
    return api, sid


def test_outputs_match_final_bytes_and_exact_writers(tmp_path, monkeypatch):
    api, sid = prepare(tmp_path, monkeypatch)
    run = api.run(sid, record_values=True, trace_limit=1)
    report = run["outputs"]
    assert report["changed_bytes"] == 3
    assert [(x["offset"], x["after_hex"], x["sequence"]) for x in report["changes"]] == [
        (0, "11", 1), (1, "aa", 2), (3, "44", 1)]
    buf, scalar = report["inputs"]
    assert (buf["reads"], buf["writes"], buf["first_read"]) == (1, 3, 4)
    assert scalar == {"index": 2, "value": "0x5", "register": "rdx"}
    assert report["return"] == dict(register="rax", value="0x4400aa11", sequence=5, evidence="definition")
    assert trace_values(run["trace_id"], report["return"]["sequence"])["expression"]["value"] == "0x4400aa11"


def test_step_and_finish_keep_different_baselines(tmp_path, monkeypatch):
    api, sid = prepare(tmp_path, monkeypatch)
    early = api.run(sid, instructions=1, record_values=True)["outputs"]
    assert early["return"] is None and early["changed_bytes"] == 4
    api.record(sid, "start", arguments=True)
    api.run(sid, instructions=1)
    api.run(sid)
    final = api.record(sid, "finish")
    assert final["outputs"]["return"]["sequence"] == 5
    assert final["outputs"]["changed_bytes"] == 2
    assert [(x["before_hex"], x["after_hex"]) for x in final["outputs"]["changes"]] == [
        ("22", "aa"), ("33", "00")]


def test_continuous_results_survive_a_short_time_slice(tmp_path, monkeypatch):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # Count down through repeated dispatches before returning 42.
    code = bytes.fromhex("b9 00 04 00 00 ff c9 75 fc b8 2a 00 00 00 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "slices")
    api = Sessions()
    sid = api.open(case)["session_id"]
    api.record(sid, "start", arguments=True)
    run = api.run(sid, timeout_ms=1)
    while run["stop"]["can_resume"]:
        assert run["recording"]["active"]
        run = api.run(sid, timeout_ms=1000)
    assert run["reason"] == "returned"
    saved = api.record(sid, "finish")
    assert (saved["retained"], saved["omitted"]) == (2051, 0)
    assert saved["outputs"]["return"]["value"] == "0x2a"
