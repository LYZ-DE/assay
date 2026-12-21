"""Win64 arguments emitted by GCC for a six-integer function and several callers."""

import importlib.util
import os
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

from assay.call_inputs import call_options, recover_arguments
from assay.case import Case, Span

# total(a,b,c,d,e,f) and the code generated for total(3,7,11,13,17,19).
TOTAL = bytes.fromhex("44034c2428 44034c2430 4501c1 4101d1 418d0409 c3")
FIXED = "4883ec38 41b90d000000 ba07000000 b903000000 41b80b000000 c744242813000000 c744242011000000"
MIXED = "4883ec38 41b9ff000000 41b82a000000 31d2 c7442428c8000000 c744242064000000"
CASE = Case("x86_64", "win64", 0x1000, 0x1000 + len(TOTAL), (Span(0x1000, TOTAL, "code"),), "total")


def instructions(start, listing):
    result = {}
    for op in listing.split():
        result[start] = bytes.fromhex(op)
        start += len(result[start])
    return result, start


def values(code, count, *, bits=32, abi="win64", pointer=False, signed=False):
    parameters = [SimpleNamespace(name="a", bits=bits, signed=signed, is_pointer=pointer)] * count
    insns, call = instructions(0x2000, code)
    rows = recover_arguments(abi, parameters, call, reversed(insns.items()))
    return [row.get("value") for row in rows]


def test_transfers_and_ambiguous_writes():
    assert values("bf03000000 89fe 31d2", 3, abi="sysv64") == ["0x3", "0x3", "0x0"]
    assert values("48c7c1ffffffff", 1, bits=64) == ["0xffffffffffffffff"]
    assert values("b9ffffffff", 1, bits=64) == ["0xffffffff"]
    assert values("b9ffffffff", 1, signed=True) == ["0xffffffffffffffff"]
    assert values("b901000000 4889c1", 1) == [None]
    assert values("b901000000 e800000000 31d2", 2) == [None, "0x0"]
    assert values("b901000000", 1, pointer=True) == [None]
    assert values(FIXED, 6, bits=64)[4:] == [None, None]
    assert values("48c744242001000000 c744242407000000", 5, bits=64)[4] is None


@pytest.fixture
def callers(tmp_path, monkeypatch):
    # Keep Qt's extension modules alive across the temporary IDA module table.
    if importlib.util.find_spec("PySide6"):
        from PySide6 import QtCore, QtGui, QtWidgets

    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    names = ("ida_bytes ida_funcs ida_ida ida_idaapi ida_typeinf ida_name ida_nalt idautils ida_kernwin "
             "ida_gdl ida_segment idc assay.ida_capture")
    modules = {name: mock.Mock() for name in names.split()}
    raw, starts, labels, sites = {}, {CASE.start: CASE.start}, {}, []
    modules["assay.ida_capture"]._architecture.return_value = ("x86_64", "win64")
    modules["ida_gdl"].FlowChart.return_value = ()
    for i, listing in enumerate((FIXED, MIXED)):
        start = 0x2000 + 0x100 * i
        block, pc = instructions(start, listing)
        block[pc] = b"\xe8" + (CASE.start - pc - 5).to_bytes(4, "little", signed=True)
        raw.update(block)
        starts.update(dict.fromkeys(block, start))
        labels.update(dict.fromkeys(block, ("fixed", "mixed")[i]))
        sites.append(pc)
    prev = {addr + len(data): addr for addr, data in raw.items()}
    modules["ida_funcs"].get_func.side_effect = lambda pc: SimpleNamespace(start_ea=starts[pc]) if pc in starts else None
    modules["ida_funcs"].get_func_name.side_effect = labels.get
    modules["idautils"].CodeRefsTo.side_effect = lambda ea, flow: sites if ea == CASE.start else [0xFFFF]
    modules["ida_funcs"].func_contains.side_effect = lambda func, ea: starts.get(ea) == func.start_ea
    db = modules["ida_bytes"]
    db.get_bytes.side_effect = lambda pc, size: raw[pc][:size]
    db.get_item_end.side_effect = lambda pc: pc + len(raw[pc])
    db.prev_head.side_effect = lambda pc, start: prev[pc]
    db.get_flags.side_effect = lambda pc: pc
    db.is_code.return_value = db.is_flow.return_value = True
    db.has_xref.return_value = False
    modules["assay.ida_capture"].capture.return_value = CASE
    with mock.patch.dict(sys.modules, modules):
        from assay.ida_signature import FunctionSignature, Parameter
        params = tuple(Parameter(name, "int", 32, True, False) for name in "abcdef")
        yield FunctionSignature("stored", "测试签名", params, True), sites, db


def test_preview_select_and_execute(callers, monkeypatch):
    from assay import ida_api
    signature, (first, second), db = callers
    monkeypatch.setattr(ida_api, "trial_signature", lambda case: signature)
    api = ida_api.Emulator()
    preview = api.trial(CASE.start, preview_only=True)
    assert [site["resolved"] for site in preview["call_sites"]] == [6, 5]
    partial = api.trial(CASE.start, call_site=second)
    assert partial["status"] == "needs_input" and not api._sessions
    assert "value" not in partial["arguments"][0] and partial["arguments"][1]["value"] == "0x0"
    selected = api.trial(CASE.start, call_site=first, preview_only=True)
    assert api.trial(call_site=first, preview_only=True) == selected
    sys.modules["assay.ida_capture"].capture.assert_called_with(CASE.start)
    sys.modules["assay.ida_capture"].capture_current.assert_not_called()
    assert not selected["sample_inputs"] and not api._sessions
    assert selected["open_options"]["args"] == ["0x3", "0x7", "0xb", "0xd", "0x11", "0x13"]
    assert selected["arguments"][4]["stack_offset"] == 40
    assert selected["arguments"][4]["sources"] == [hex(first - 8)]
    run = api.trial(call_site=first)
    assert run["stop"]["return_value"] == "0x46" and run["trace_id"]
    api.close(run["session_id"])
    db.has_xref.return_value = True
    assert api.trial(CASE.start, call_site=first)["resolved"] == 0


def test_open_call_from_caller(callers, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtCore, QtWidgets
    from assay.ida_call_action import prepare_call

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    signature, (fixed, mixed), _ = callers
    monkeypatch.setattr(sys.modules["assay.ida_signature"], "trial_signature", lambda case: signature)
    case, _, inputs, run = prepare_call(None, fixed)
    assert case == CASE and inputs.args == (3, 7, 11, 13, 17, 19) and not run
    QtCore.QTimer.singleShot(0, lambda: app.activeModalWidget().reject())
    assert prepare_call(None, mixed) is None

    def complete():
        dialog = app.activeModalWidget()
        dialog.parameters.item(0, 3).setText("7")
        dialog.apply_run.click()

    QtCore.QTimer.singleShot(0, complete)
    _, _, inputs, run = prepare_call(None, mixed)
    assert inputs.args == (7, 0, 42, 255, 100, 200) and run


def test_call_must_target_function_entry(callers):
    from assay.ida_call_inputs import capture_call
    _, (fixed, _), _ = callers
    sys.modules["ida_funcs"].get_func.side_effect = lambda pc: SimpleNamespace(start_ea=pc - 1)
    with pytest.raises(ValueError, match="函数入口"):
        capture_call(fixed)
    sys.modules["assay.ida_capture"].capture.assert_not_called()


def test_edit_caller_in_dialog(callers):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtCore, QtWidgets
    from assay.ida_inputs_dialog import InputsDialog, RunInputs

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    signature, _, _ = callers
    dialog = InputsDialog(None, CASE, RunInputs(), signature=signature)
    dialog.parameters.item(0, 3).setText("9")
    observed = []

    def choose():
        picker = app.activeModalWidget()
        observed.append(len(picker.changes))
        picker.replace.setChecked(True)
        observed.append(len(picker.changes))
        picker.calls.setCurrentIndex(1)
        observed.append(len(picker.changes))
        picker.fill.click()

    QtCore.QTimer.singleShot(0, choose)
    dialog._caller_inputs()
    assert observed == [5, 6, 5]
    dialog.apply_run.click()
    assert dialog.run_after_apply and dialog.inputs.args == (9, 0, 42, 255, 100, 200)
    dialog.close()


def test_lea_keeps_address_provenance():
    param = SimpleNamespace(name="src", bits=64, is_pointer=True)
    for tail in ("4889c1", "89c1"):
        insns, pc = instructions(0x2000, "488d05f9efffff " + tail)
        row, = recover_arguments("win64", (param,), pc, reversed(insns.items()))
        assert "value" not in row
        if tail == "4889c1":
            assert row["source_address"] == "0x1000"
            assert row["sources"] == ["0x2000", "0x2007"]
        else:
            assert "source_address" not in row


def test_idb_bytes_replay_and_unconfirmed_length(callers):
    import ida_segment
    from assay.ida_call_buffers import resolve_buffers
    from assay.ida_capture import _image_bytes
    from assay.parameters import parse_argument_buffers
    from assay.sessions import Sessions

    _, _, db = callers
    seg = SimpleNamespace(perm=4, end_ea=0x5000)
    ida_segment.SEGPERM_READ, ida_segment.SEGPERM_WRITE, ida_segment.SEGPERM_EXEC = 4, 2, 1
    ida_segment.getseg.return_value = seg
    db.get_item_head.side_effect = lambda ea: ea
    db.is_byte.return_value = True
    db.is_strlit.return_value = False
    db.get_item_size.return_value = 6
    db.is_unknown.return_value = True
    db.has_any_name.return_value = False
    _image_bytes.return_value = bytes.fromhex("a1 00 b2 33 77 00")
    params = (SimpleNamespace(name="src", bits=64, is_pointer=True),
              SimpleNamespace(name="n", bits=32, signed=False, is_pointer=False))
    insns, pc = instructions(0x2000, "ba06000000 488d0df41f0000")

    def recover():
        rows = recover_arguments("win64", params, pc, reversed(insns.items()))
        resolve_buffers(rows, params)
        return rows

    rows = recover()
    assert rows[0]["source_address"] == "0x4000"
    options = call_options(rows)
    assert options["args"] == [None, "0x6"]
    assert options["arg_buffers"] == [{"index": 1, "size": 6, "data_hex": "a100b2337700"}]
    # Read src[n - 2] from a new guest allocation.
    raw = bytes.fromhex("0f b6 44 11 fe c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(raw), (Span(0x1000, raw, "code"),), "read")
    api = Sessions()
    opened = api.open(case, args=options["args"], arg_buffers=parse_argument_buffers(options["arg_buffers"]))
    assert opened["arguments"][0]["value"] != "0x4000"
    assert api.run(opened["session_id"])["stop"]["return_value"] == "0x77"

    db.get_item_size.return_value = 1
    rows = recover()
    assert rows[0]["candidate_buffer"]["length_argument"] == 2
    assert call_options(rows, include_candidates=True) == options
    with pytest.raises(ValueError):
        call_options(rows)
    seg.perm = 6
    row = recover()[0]
    assert "buffer" not in row and "candidate_buffer" not in row and "可写" in row["reason"]
