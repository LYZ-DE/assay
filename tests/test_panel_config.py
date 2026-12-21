"""Exercise the Qt panel with a captured function and no live IDA database."""

import json
import os
import sys
from unittest import mock

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
from PySide6 import QtWidgets

from assay.case import Case, Span
from assay.run_config import export_config, load_config
from assay.verification import snapshot_config
from examples.headless_tour import CALLER, CASE, ENTRY, KEY


@pytest.fixture
def dock(tmp_path, monkeypatch):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    names = ("ida_funcs ida_kernwin ida_lines ida_name ida_segment ida_bytes ida_ida ida_typeinf "
             "ida_nalt ida_gdl idc assay.ida_capture assay.ida_scope_highlight assay.ida_range_actions")
    modules = {name: mock.Mock() for name in names.split()}
    modules["ida_kernwin"].PluginForm = object
    modules["ida_funcs"].get_func.return_value = None
    modules["ida_name"].get_ea_name.return_value = "caller"
    modules["ida_lines"].generate_disasm_line.return_value = "call  mystery"
    modules["assay.ida_capture"]._architecture.return_value = (CALLER.arch, CALLER.abi)
    modules["assay.ida_capture"]._image_bytes.return_value = CALLER.spans[0].data
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    with mock.patch.dict(sys.modules, modules):
        from assay.ida_panel import AssayPanel
        panel = AssayPanel()
        widget = QtWidgets.QWidget()
        panel.FormToPySideWidget = lambda form: widget
        panel.OnCreate(None)
        try:
            yield panel
        finally:
            panel.OnClose(None)
            widget.close()
            app.processEvents()


def test_invalid_range_cannot_run_previous_session_and_cancel_restores_it(dock):
    dock.load(CALLER)
    old = dock.session
    dock.mark_boundary("end", ENTRY)
    assert not dock.run_button.isEnabled()
    assert "待选起点" in dock.status_title.text()
    assert "call mystery" in dock.pending_preview.text()
    dock.mark_boundary("start", ENTRY + 5)
    assert "终点须在起点之后" in dock.footer.text()
    assert not dock.step_button.isEnabled() and not dock.inputs_shortcut.isEnabled()
    dock.cancel_range.click()
    assert not dock.pending_boundaries and dock.session is old
    assert dock.run_button.isEnabled() and dock.inputs_shortcut.isEnabled()


def test_primary_button_uses_trial_for_an_unconfigured_whole_function(dock):
    dock.load(CASE)
    assert dock.run_button.text() == "试运行"
    assert not dock.raw_run_button.isHidden()
    with mock.patch.object(dock, "_trial") as trial:
        dock.run_button.click()
        trial.assert_called_once_with()
    with mock.patch.object(dock, "_trial") as trial, mock.patch.object(dock, "_run_chunk") as run:
        dock.raw_run_button.click()
        assert not trial.called
        run.assert_called_once_with()
    assert dock.running


def test_trace_selection_shows_the_matching_register_change_after_resize(dock):
    code = bytes.fromhex("55 48 89 e5 5d c3")  # push rbp, mov rbp,rsp, pop rbp, ret
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "frame")
    dock.load(case)
    dock.widget.resize(348, 640)
    dock.widget.show()
    with mock.patch.object(dock, "_instruction", side_effect=["push rbp", "mov rbp, rsp"]):
        dock.step_button.click()
        dock.step_button.click()
    detail = dock.panel_layout.detail
    assert detail.isVisible() and "RBP" in detail.toPlainText() and "0x1004" in detail.toPlainText()
    dock.trace_table.setCurrentCell(0, 0)
    assert "RSP" in detail.toPlainText() and "0x1001" in detail.toPlainText()
    dock.widget.resize(1100, 300)
    assert not detail.isVisible() and not dock.trace_table.isColumnHidden(3)
    dock.widget.resize(348, 640)
    assert detail.isVisible() and "RSP" in detail.toPlainText()


def test_saved_environment_follows_the_panel_and_its_angr_requests(dock):
    from assay.ida_angr_dialog import AngrDialog
    from assay.ida_path_dialog import PathDialog

    panel = dock
    widget = panel.widget
    assert not panel.inputs_shortcut.isEnabled()
    stubs = [{"name": "mystery", "address": "0x5000", "behavior": "return", "return_value": "0x2a"}]
    saved = load_config(export_config(CALLER, stubs=stubs, syscalls={"seed": 42, "stdin": "41"},
                                     buffers=(Span(KEY, bytes(4096), "buffer"),),
                                     signature={"status": "manual", "note": "test", "parameters": [],
                                                "allow_positional": True}))
    panel._apply_saved_config(saved)
    panel._show_configured_scope()
    assert panel.inputs_shortcut.isEnabled()
    assert panel.session.run(100, 250, 0)["stop"]["return_value"] == "0x2b"
    panel._reset()
    assert load_config(panel._export_run_config()) == saved
    for dialog_type in (AngrDialog, PathDialog):
        dialog = dialog_type(widget, CALLER, inputs=snapshot_config(panel.session))
        with mock.patch.object(dialog, "_start") as launch:
            dialog._run()
            payload = json.loads(launch.call_args.args[0])
            assert payload["options"]["stubs"][0]["name"] == "mystery"
        assert any("系统调用模型" in label.text() for label in dialog.findChildren(QtWidgets.QLabel))
        dialog.close()
    panel.load(CASE)
    assert not panel.session.stubs and panel.session.syscalls is None


def test_filter_searches_past_the_live_tail_and_keeps_real_sequence_numbers(dock):
    code = bytes.fromhex("31 c0") + bytes.fromhex("ff c0") * 600 + b"\xc3"
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "counter")
    dock.load(case)
    with mock.patch.object(dock, "_instruction", side_effect=["xor eax, eax"] + ["inc eax"] * 600 + ["ret"]):
        assert dock._execute(800) == "returned"
    browser = dock.trace_browser
    table = dock.trace_table

    def finish_page():
        while browser.scan is not None:
            browser.timer.stop()
            browser._scan_batch()

    assert table.rowCount() == 64 and table.verticalHeaderItem(0).text() == "539"
    browser.search.setText("INC   eax")
    browser.register.setCurrentIndex(browser.register.findData("rax"))
    finish_page()
    assert table.rowCount() == 64 and table.verticalHeaderItem(0).text() == "2"
    browser.following.click()
    finish_page()
    assert table.verticalHeaderItem(0).text() == "66"
    browser.previous.click()
    finish_page()
    assert table.verticalHeaderItem(0).text() == "2"
    browser.search.setText("#517")
    finish_page()
    assert table.rowCount() == 1 and table.verticalHeaderItem(0).text() == "517"
    browser.search.setText("#1")
    finish_page()
    assert table.rowCount() == 0 and not browser.pseudo.isEnabled()
    browser.latest.click()
    assert table.rowCount() == 64 and not browser.previous.isHidden()
    assert dock.session.reason == "returned" and dock.recorder.retained == 602


def test_compare_continues_past_first_page_and_distinguishes_missing_evidence(dock):
    from assay.ida_comparison_dialog import TraceDifferenceDialog
    from assay.ida_inputs_dialog import RunInputs
    from assay.trace_file import save_trace
    from assay.trace_query import create_trace_path

    code = b"\x90" * 540 + bytes.fromhex("89 c8 c3")  # mov eax, ecx / ret
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "identity")
    captures = []
    for arg in (41, 42):
        dock._replace_session(case, RunInputs(args=(arg,)))
        with mock.patch.object(dock, "_instruction", side_effect=["nop"] * 540 + ["mov eax, ecx", "ret"]):
            assert dock._execute(800) == "returned"
        trace_id, path = create_trace_path()
        dock._write_trace_snapshot(path)
        captures.append({"trace_id": trace_id, "label": str(arg)})

    def finish(dialog):
        while dialog.timer.isActive():
            dialog.timer.stop()
            dialog._advance()

    dialog = TraceDifferenceDialog(dock.widget, *captures)
    finish(dialog)
    assert dialog.report["evidence"]["control_flow"]["status"] == "equal"
    assert dialog.report["evidence"]["return_value"]["status"] == "different"
    assert dialog.observations["initial_registers"]["rcx"] == {"left": "0x29", "right": "0x2a"}
    assert dialog.observations["register"]["sequence"] == 541
    dialog.mode.setCurrentIndex(dialog.mode.findData("rax"))
    finish(dialog)
    assert dialog.report["reason"] == "register_change"
    assert dialog.report["difference"]["sequence"] == 541
    dialog.buttons["left", True].click()
    assert dialog.destination == (ENTRY + 540, True)

    short_id, path = create_trace_path()
    save_trace(path, case, list(dock.trace), register_names=dock._tracked_names(),
               omitted=542 - len(dock.trace), status="returned")
    dialog = TraceDifferenceDialog(dock.widget, captures[0], {"trace_id": short_id, "label": "仅末尾"})
    finish(dialog)
    assert dialog.report["status"] == "inconclusive" and "证据不足" in dialog.heading.text()
    assert not dialog.buttons["right", False].isEnabled()
    dialog.close()


def test_parameter_read_and_write_across_pages_with_relocated_buffers(dock):
    from assay.ida_comparison_dialog import TraceDifferenceDialog
    from assay.ida_inputs_dialog import RunInputs
    from assay.trace_compare import compare_traces
    from assay.trace_query import create_trace_path, query_trace

    # Copy a word between two arguments, with the store on the next comparison page.
    code = bytes.fromhex("8b 41 01") + b"\x90" * 515 + bytes.fromhex("89 42 02 c3")
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "copy")
    captures = []
    for base, key, enabled in ((0x4000, b"A", True), (0x6000, b"B", True), (0x6000, b"B", False)):
        inputs = RunInputs(args=(base, base + 4096), buffers=(
            Span(base, (b"abc" + key).ljust(4096, b"\0"), "buffer"),
            Span(base + 4096, bytes(4096), "buffer")))
        dock._replace_session(case, inputs)
        dock.trace_arguments.setChecked(enabled)
        assert dock._execute(800) == "returned"
        trace_id, path = create_trace_path()
        dock._write_trace_snapshot(path)
        captures.append({"trace_id": trace_id, "label": str(base)})
    ids = [item["trace_id"] for item in captures]
    page = compare_traces(*ids[:2])
    assert page["status"] == "partial" and "write" not in page["observations"]
    assert page["observations"]["read"]["byte_offsets"] == [2]
    assert page["observations"]["read"]["left"]["access"]["offset"] == 1
    dialog = TraceDifferenceDialog(dock.widget, *captures[:2])
    while dialog.timer.isActive():
        dialog.timer.stop()
        dialog._advance()
    assert dialog.report["status"] == "equal" and "数据差异" in dialog.heading.text()
    assert dialog.observations["read"]["sequence"] == 1
    assert dialog.observations["write"]["sequence"] == 517
    assert "参数 1 + 0x3" in dialog.sites.item(dialog.site_keys.index("read")).text()
    dialog.sites.setCurrentRow(dialog.site_keys.index("write"))
    assert "arg2+0x2" in dialog.details["right"].toPlainText()
    dialog.buttons["right", False].click()
    assert dialog.destination == (ENTRY + 518, False)
    disabled = query_trace(ids[2], limit=1)
    assert not disabled["summary"]["recording"]["memory"] and "memory" not in disabled["rows"][0]
    assert "read" not in compare_traces(ids[0], ids[2])["observations"]


def test_stack_history_in_panel_and_continuous_recording(dock):
    from assay.sessions import Sessions
    from assay.trace_query import create_trace_path, query_trace
    from assay.trace_source import trace_source

    # Reserve 40 bytes, write a word at RSP+16, replace byte 1, read the word and unwind.
    code = bytes.fromhex("48 83 ec 28 c7 44 24 10 11 22 33 44 c6 44 24 11 aa 8b 44 24 10 48 83 c4 28 c3")
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "local")
    dock.load(case)
    dock.trace_arguments.setChecked(False)
    assert dock._execute(100) == "returned"
    dock.show_stack_trace("word", -0x18, 4)
    browser = dock.trace_browser
    while browser.scan is not None:
        browser.timer.stop()
        browser._scan_batch()
    assert browser.search.text() == "stack-0x18/4"
    assert [row["sequence"] for row in browser.visible] == [2, 3, 4]
    trace_id, path = create_trace_path()
    dock._write_trace_snapshot(path)

    sessions = Sessions()
    sid = sessions.open_prepared(case)["session_id"]
    sessions.record(sid, "start", stack=True, mode="flow")
    sessions.run(sid, instructions=2)
    sessions.run(sid)
    continuous = sessions.record(sid, "finish")["trace_id"]
    for tid in (trace_id, continuous):
        page = query_trace(tid, stack_offset=-0x18, stack_size=4, limit=2)
        assert page["summary"]["recording"]["stack"]
        assert [row["sequence"] for row in page["rows"]] == [2, 3]
        rest = query_trace(tid, cursor=page["next_cursor"], stack_offset=-0x18, stack_size=4)
        assert [row["sequence"] for row in rest["rows"]] == [4]
        assert rest["rows"][0]["memory"][0]["value"] == "0x4433aa11"
        assert [row["sequence"] for row in query_trace(tid, stack_offset=-0x16)["rows"]] == [2, 4]
        assert not query_trace(tid, stack_offset=-0x14)["rows"]
        fragments = trace_source(tid, 4)["fragments"]
        assert [(f["writer"]["sequence"], f["written_hex"]) for f in fragments] == [
            (2, "11"), (3, "aa"), (2, "3344")]

    dock.load(case)
    dock.trace_stack.setChecked(False)
    assert dock._execute(100) == "returned"
    assert not any(row.get("memory") for row in dock.trace)


def test_stack_comparison_reports_the_changed_byte(dock):
    from assay.ida_comparison_dialog import TraceDifferenceDialog
    from assay.ida_inputs_dialog import RunInputs
    from assay.trace_query import create_trace_path

    # Save ECX at RSP-4 and read it back into EAX.
    code = bytes.fromhex("48 83 ec 28 89 4c 24 24 8b 44 24 24 48 83 c4 28 c3")
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "local")
    captures = []
    for arg in (0x44332211, 0x4433aa11):
        dock._replace_session(case, RunInputs(args=(arg,)))
        assert dock._execute(100) == "returned"
        tid, path = create_trace_path()
        dock._write_trace_snapshot(path)
        captures.append({"trace_id": tid, "label": hex(arg)})
    dialog = TraceDifferenceDialog(dock.widget, *captures)
    while dialog.timer.isActive():
        dialog.timer.stop()
        dialog._advance()
    for kind in ("write", "read"):
        assert dialog.observations[kind]["byte_offsets"] == [1]
        assert "stack-0x3" in dialog.sites.item(dialog.site_keys.index(kind)).text()
    dialog.close()


def test_loop_overview_keeps_rounds_search_and_saved_trace_in_sync(dock):
    from assay.trace_query import create_trace_path, query_trace

    # xor eax,eax / mov ecx,300 / inc eax / dec ecx / jnz loop / ret
    code = bytes.fromhex("31 c0 b9 2c 01 00 00 ff c0 ff c9 75 fa c3")
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "count")
    dock.load(case)
    assert dock._execute(1000) == "returned"
    browser = dock.trace_browser

    def finish():
        while browser.scan is not None:
            browser.timer.stop()
            browser._scan_batch()

    browser.fold.click()
    finish()
    assert len(browser.visible) == 4
    loop = browser.visible[2]
    assert loop == {"status": "repeated", "period": 3, "iterations": 300,
                    "sequence": 3, "last_sequence": 902, "address": hex(ENTRY + 7), "next_pc": hex(ENTRY + 13)}
    dock.trace_table.cellDoubleClicked.emit(2, 0)
    finish()
    assert browser.visible[0]["changes"]["rax"]["after"] == "0x1"
    browser.round_number.setValue(299)
    browser.round_number.setValue(300)
    finish()
    assert [r["sequence"] for r in browser.visible] == [900, 901, 902]
    assert browser.visible[0]["changes"]["rax"]["after"] == "0x12c"
    assert browser.visible[-1]["next_pc"] == loop["next_pc"]
    assert dock.coverage.label({ENTRY + 7, ENTRY + 9}) == "×300"
    assert dock.coverage.label({ENTRY + 7, ENTRY + 13}) == "×1–300"
    with mock.patch.object(dock, "_jump_pseudocode") as jump:
        browser.pseudo.click()
        jump.assert_called_once_with(ENTRY + 7)
    assert "#900" in dock.coverage.label({ENTRY + 7})
    assert "RAX=0x12c" in dock.coverage.label({ENTRY + 7})
    browser.latest.click()
    assert dock.trace_table.currentRow() == 2 and browser.visible[2] == loop
    browser.search.setText("#517")
    finish()
    assert [r["sequence"] for r in browser.visible] == [517]
    browser.search.clear()
    finish()
    assert browser.visible[2] == loop
    trace_id, path = create_trace_path()
    dock._write_trace_snapshot(path)
    page = query_trace(trace_id, limit=2, fold_loops=True)
    assert page["summary"]["total"] == 903 and [r["sequence"] for r in page["rows"]] == [1, 2]
    page = query_trace(trace_id, cursor=page["next_cursor"], limit=1, fold_loops=True)
    assert page["rows"] == [loop]
    assert query_trace(trace_id, cursor=page["next_cursor"])["rows"][0]["sequence"] == 903
    assert query_trace(trace_id, first_sequence=900, last_sequence=902)["rows"][0]["changes"]["rax"]["after"] == "0x12c"
    browser.fold.click()
    assert len(browser.visible) == 64 and browser.visible[-1]["sequence"] == 903
    dock.show_line_trace({ENTRY + 7, ENTRY + 9})
    finish()
    assert [r["sequence"] for r in browser.visible[:4]] == [3, 4, 6, 7]
    assert len(browser.visible) == 64 and browser.following.isEnabled()
    dock._reset()
    assert not dock.coverage.counts and not dock.coverage.selected


def test_f5_excludes_shared_anchors_and_incomplete_instructions():
    from assay.trace_coverage import TraceCoverage, unique_lines

    mapping = unique_lines([(6, {ENTRY, ENTRY + 2}), (7, {ENTRY, ENTRY + 48})])
    trace = TraceCoverage()
    trace.append([{"address": hex(ENTRY), "status": "completed"},
                  {"address": hex(ENTRY + 2), "status": "completed"},
                  {"address": hex(ENTRY + 48), "status": "unconfirmed"}])
    trace.focus(divergence=(ENTRY + 2, 2))
    assert trace.label(mapping[6]) == "×1  分歧 #2"
    assert trace.label(mapping[7]) == ""


def test_read_source_after_partial_overwrite_and_register_filter(dock):
    from assay.ida_inputs_dialog import RunInputs
    from assay.ida_read_source import ReadSourceDialog
    from assay.trace_query import create_trace_path
    from assay.trace_source import trace_source

    # Write 11 22 33 44, replace byte 1 with AA, read the resulting 32-bit word.
    code = bytes.fromhex("c7 01 11 22 33 44 c6 41 01 aa 8b 01 c3")
    case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "update")
    dock._replace_session(case, RunInputs(args=(KEY,), buffers=(Span(KEY, bytes(4096), "buffer"),)))
    assert dock._execute(100) == "returned"
    browser = dock.trace_browser

    def finish():
        while browser.scan is not None:
            browser.timer.stop()
            browser._scan_batch()

    dock.show_variable_trace("a1", "rcx", 1)
    finish()
    assert [row["sequence"] for row in browser.visible] == [1, 2, 3]
    assert not browser.source.isEnabled()
    browser.table.setCurrentCell(2, 0)
    assert browser.source.isEnabled()
    dialog = ReadSourceDialog(dock.widget, dock.recorder, browser.visible[2])
    while dialog.timer.isActive():
        dialog.timer.stop()
        dialog._advance()
    tid, path = create_trace_path()
    dock._write_trace_snapshot(path)
    assert trace_source(tid, 3)["fragments"] == dialog.fragments
    assert [(f["writer"]["sequence"], f["status"], f["read_hex"]) for f in dialog.fragments] == [
        (1, "match", "11"), (2, "match", "aa"), (1, "match", "3344")]
    dialog.table.setCurrentCell(1, 0)
    dialog.locate.click()
    assert dialog.destination == 2
    dock.show_variable_trace("result", "eax", None)
    finish()
    assert browser.register.currentData() == "rax"
    assert [row["sequence"] for row in browser.visible] == [3]
