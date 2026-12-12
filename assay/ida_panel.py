import json
from collections import deque
from dataclasses import asdict, replace
from datetime import datetime
from hashlib import sha256
from pathlib import Path

import ida_funcs
import ida_kernwin
import ida_lines
import ida_name
import ida_segment
from PySide6 import QtCore, QtGui, QtWidgets

from . import PRODUCT_NAME
from .case import number
from .engine import MAX_TRACE, Session
from .execution_context import describe_session_setup
from .ida_capture import capture, export, include_target
from .ida_present import annotate_ida_stop, describe, initial_setup_text, outside_target, stop_address
from .stop_info import RESUMABLE_STOPS
from .trace_file import TraceRecorder


CONTINUABLE = RESUMABLE_STOPS | {"ready"}
TRACE_ROWS = 64
TRACE_CHUNK = 256
RESUME_AFTER_CHUNK = {"instruction_limit", "timeout"}
TRACE_STATUS = {"partial": "本条执行中断，差值可能不完整", "unconfirmed": "本条是否执行完成未确认"}


def _label(text="", *, wrap=False, prominent=False):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setWordWrap(wrap)
    if prominent:
        font = label.font()
        font.setBold(True)
        font.setPointSizeF(max(11.0, font.pointSizeF() + 2))
        label.setFont(font)
    return label


def _button(text, name, handler):
    button = QtWidgets.QPushButton(text)
    button.setObjectName(name)
    button.clicked.connect(handler)
    return button


def _action(menu, text, name, handler):
    action = menu.addAction(text, handler)
    action.setObjectName(name)
    return action


def _table(headers):
    table = QtWidgets.QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
    table.setMinimumHeight(64)
    table.setShowGrid(False)
    table.verticalHeader().hide()
    table.verticalHeader().setDefaultSectionSize(max(22, table.fontMetrics().height() + 8))
    header = table.horizontalHeader()
    header.setDefaultAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter)
    header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
    header.setStretchLastSection(True)
    return table


class AssayPanel(ida_kernwin.PluginForm):
    def __init__(self):
        super().__init__()
        self.widget = None
        self.session = None
        self.run_inputs = None
        self.run_signature = None
        self.stubs = ()
        self.analysis_preferences = {}
        self.last_result = None
        self.trace = deque(maxlen=TRACE_ROWS)
        self.recorder = None
        self.timer = None
        self.running = False
        self.scope_highlight = None
        self.primary_code = set()
        self.from_pseudocode = False
        self.capture_error = None
        self.register_filter = None
        self.initial_registers = None
        self.disassembly = {}
        self.total = 0
        self.range_actions = None
        self.pending_boundaries = {}
        self.disassembly_view = None

    def load(self, case, *, preserve_source=False, from_pseudocode=False):
        same_case = self.session is not None and self.session.case == case
        reuse_inputs = preserve_source or same_case
        self._replace_session(case, self.run_inputs if reuse_inputs else None,
                              signature=self.run_signature if reuse_inputs else None)
        self.capture_error = None
        if not preserve_source:
            self.pending_boundaries.clear()
            self.primary_code = {(span.start, span.end) for span in case.spans if span.kind == "code"}
            self.from_pseudocode = from_pseudocode
        if self.widget is not None:
            self._render_scope()
            self._render()
            if not preserve_source:
                self.tabs.setCurrentWidget(self.scope_page)

    def _replace_session(self, case, inputs, *, signature=None):
        session = (Session(case, stubs=self.stubs) if inputs is None
                   else Session(case, inputs.buffers, inputs.registers, args=inputs.args, stubs=self.stubs))
        if inputs is not None:
            session.set_checkpoints(inputs.checkpoints)
        if self.register_filter and not set(self.register_filter).issubset(session.trace_register_names):
            self.register_filter = None
        self._release_trace()
        self.session = session
        self.run_inputs = inputs
        self.run_signature = signature
        self.last_result = None
        self.trace.clear()
        self.initial_registers = None
        self.disassembly.clear()
        self.total = 0

    def OnCreate(self, form):
        self.widget = self.FormToPySideWidget(form)
        self.timer = QtCore.QTimer(self.widget)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._run_chunk)
        root = QtWidgets.QVBoxLayout(self.widget)
        root.setContentsMargins(8, 7, 8, 6)
        root.setSpacing(5)

        self.source = _label(wrap=True, prominent=True)
        self.scope = _label(wrap=True)
        self.scope.setObjectName("assayScopeAddress")
        self.range_hint = _label(wrap=True)
        self.range_hint.setObjectName("assayPendingRange")
        self.range_hint.hide()
        self.mono = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont)
        self.scope.setFont(self.mono)
        self.header = QtWidgets.QGridLayout()
        self.header.setSpacing(5)
        root.addLayout(self.header)
        root.addWidget(self.range_hint)

        self.controls = QtWidgets.QWidget()
        controls = QtWidgets.QHBoxLayout(self.controls)
        controls.setContentsMargins(0, 0, 0, 0)
        controls.setSpacing(4)
        self.run_button = _button("运行", "assayRun", self._run)
        self.run_button.setStyleSheet(
            "QPushButton:enabled { background-color: #167282; color: #ffffff;"
            " border: 1px solid #167282; border-radius: 3px; font-weight: bold; padding: 3px 8px; }"
            " QPushButton:focus { border: 2px solid palette(text); padding: 2px 7px; }"
        )
        self.step_button = _button("单步", "assayStep", lambda: self._execute(1))
        self.range_button = _button("范围…", "assayRange", self._edit_range)
        self.range_button.setToolTip("输入起点和终点。也可在代码视图用 Alt+Shift+J 和 Alt+Shift+K 标记。")
        self.layout_button = QtWidgets.QPushButton("布局")
        self.layout_button.setObjectName("assayLayout")
        layout_menu = QtWidgets.QMenu(self.layout_button)
        self.layout_columns = _action(layout_menu, "三窗并排", "assayLayoutColumns", lambda: self._arrange_views(False))
        self.layout_bottom = _action(layout_menu, "代码并排，插件在下", "assayLayoutBottom", lambda: self._arrange_views(True))
        self.pseudocode_button = _action(layout_menu, "在伪代码中查看", "assayViewScopeInPseudocode", self._show_scope_pseudocode)
        self.layout_button.setMenu(layout_menu)
        self.tools_button = QtWidgets.QPushButton("工具")
        self.tools_button.setObjectName("assayTools")
        tools = QtWidgets.QMenu(self.tools_button)
        self.tools_button.setMenu(tools)
        self.inputs_button = _action(tools, "运行参数…", "assayInputs", self._open_inputs)
        self.inputs_button.setToolTip("读取 IDA 函数签名，填写参数值、初始寄存器和访存缓冲区")
        self.reset_button = _action(tools, "重置", "assayReset", self._reset)
        self.snapshot_button = _action(tools, "从调试停点…", "assayDebugSnapshot", self._open_debug_snapshot)
        self.evidence_button = _action(tools, "运行依据…", "assayRunEvidence", self._open_run_evidence)
        self.stubs_button = _action(tools, "外部调用桩…", "assayStubs", self._open_stubs)
        self.stubs_button.setToolTip("为导入函数配置桩，让执行跨过外部调用")
        self.branches_button = _action(tools, "分支…", "assayBranches", self._open_branches)
        self.branches_button.setToolTip("观察、断言或强制分支走向")
        analysis = tools.addMenu("分析与验证")
        self.analysis_button = _action(analysis, "分析函数…", "assayAnalyzeFunction", self._open_function_analysis)
        self.verify_button = _action(analysis, "验证固定输入…", "assayVerifyFixedInput", self._open_verification)
        self.verify_batch_button = _action(analysis, "批量验证…", "assayVerifyBatch", self._open_batch_verification)
        self.angr_button = _action(analysis, "用 angr 运行…", "assayAngr", self._open_angr)
        self.path_button = _action(analysis, "路径求解…", "assayPathSolve", self._open_path_solver)
        self.model_button = _action(analysis, "计算模型…", "assayModel", self._open_model)
        self.branch_solve_button = _action(analysis, "按分支求解…", "assayBranchSolve", self._open_branch_solver)
        self.discover_button = _action(analysis, "发现输入字段…", "assayDiscoverFields", self._open_discover)
        self.discover_button.setToolTip("不声明输入位置，找出决定目标地址的内存字节并复跑核对")
        self.fuzz_button = _action(analysis, "模糊测试…", "assayFuzz", self._open_fuzz)
        self.fuzz_button.setToolTip("对当前运行配置做覆盖率引导的仿真模糊测试，报告崩溃、挂起和失败分支的输入")
        self.regression_button = _action(analysis, "回归测试…", "assayRegression", self._open_regression)
        _action(analysis, "整数约束求解…", "assayIntegerGoal", self._open_integer_goal)
        trace_menu = tools.addMenu("轨迹")
        self.trace_paths_button = _action(trace_menu, "路径归并…", "assayTracePaths", self._open_trace_paths)
        self.trace_paths_button.setToolTip("载入完整函数，汇总同一函数的多份 Trace")
        self.trace_register_button = _action(trace_menu, "选择寄存器…", "assayTraceRegisters", self._choose_registers)
        self.trace_save_button = _action(trace_menu, "保存 Trace…", "assaySaveTrace", self._save_trace)
        self.trace_copy_button = _action(trace_menu, "复制轨迹 ID", "assayCopyTrace", self._copy_trace_id)
        self.comparison_menu = tools.addMenu("配置与对照")
        self.export_button = _action(self.comparison_menu, "复制案例 ID", "assayCopy", self._copy_case)
        self.config_button = _action(self.comparison_menu, "复制运行配置 ID", "assayCopyRunConfig", self._copy_run_config)
        self.comparison_menu.addAction("打开运行配置…", self._open_saved_config)
        self.keep_run = _action(self.comparison_menu, "保留本次为对照…", "assayKeepRun", self._keep_comparison_run)
        self.replay_run = _action(self.comparison_menu, "复跑对照…", "assayReplayComparison", self._replay_comparison_run)
        for button in (self.run_button, self.step_button, self.range_button, self.layout_button, self.tools_button):
            controls.addWidget(button)
        controls.addStretch(1)
        self._layout_header(False)

        status = QtWidgets.QFrame()
        status.setObjectName("assayStatus")
        status.setStyleSheet(
            "QFrame#assayStatus { border-left: 3px solid #368d97; }"
        )
        status_layout = QtWidgets.QVBoxLayout(status)
        status_layout.setContentsMargins(8, 4, 5, 4)
        status_layout.setSpacing(3)
        self.status_title = _label(wrap=True, prominent=True)
        self.status_title.setObjectName("assayStatusTitle")
        self.status_detail = _label(wrap=True)
        self.status_detail.setObjectName("assayStatusDetail")
        self.status_detail.setMaximumHeight(self.status_detail.fontMetrics().lineSpacing() * 2 + 2)
        status_layout.addWidget(self.status_title)
        status_layout.addWidget(self.status_detail)
        actions = QtWidgets.QHBoxLayout()
        self.jump_button = _button("跳到停点", "assayJump", self._jump_stop)
        self.include_button = _button("纳入并重跑", "assayInclude", self._include)
        self.include_button.setToolTip("把 IDA 已识别的目标函数加入仿真范围，再从原入口运行")
        actions.addWidget(self.jump_button)
        actions.addWidget(self.include_button)
        actions.addStretch(1)
        status_layout.addLayout(actions)
        root.addWidget(status)

        self.tabs = QtWidgets.QTabWidget()
        self.tabs.setObjectName("assayTabs")
        self.scope_page = QtWidgets.QWidget()
        scope_layout = QtWidgets.QVBoxLayout(self.scope_page)
        scope_layout.setContentsMargins(4, 4, 4, 4)
        self.scope_note = _label(wrap=True)
        self.scope_note.setObjectName("assayScopeNote")
        scope_layout.addWidget(self.scope_note)
        self.scope_table = _table(["区间", "起点", "终点（不含）", "大小", "名称"])
        self.scope_table.setObjectName("assayScopeTable")
        for column in (1, 2, 3):
            self.scope_table.horizontalHeader().setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        self.scope_table.cellDoubleClicked.connect(self._jump_scope)
        self.scope_table.setToolTip("双击跳到区间的起始地址")
        scope_layout.addWidget(self.scope_table)
        self.tabs.addTab(self.scope_page, "仿真范围")

        self.trace_table = _table(["指令地址", "指令", "执行后 PC", "寄存器变化"])
        self.trace_table.setObjectName("assayTrace")
        self.trace_table.cellDoubleClicked.connect(self._jump_trace)
        trace_header = self.trace_table.horizontalHeader()
        trace_header.resizeSection(1, 230)
        trace_header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        self.trace_table.setToolTip("双击跳到该指令。悬停查看完整的寄存器变化。")
        self.tabs.addTab(self.trace_table, "执行轨迹")
        self.register_table = _table(["寄存器", "当前值"])
        self.register_table.setObjectName("assayRegisters")
        self.register_table.setToolTip("本次执行发生变化的寄存器以粗体显示")
        self.tabs.addTab(self.register_table, "寄存器")
        root.addWidget(self.tabs, 1)

        self.footer = _label(wrap=True)
        self.footer.setMaximumHeight(self.footer.fontMetrics().lineSpacing() * 2 + 2)
        root.addWidget(self.footer)
        from .ida_scope_highlight import ScopeHighlight
        from .ida_range_actions import RangeActions

        self.scope_highlight = ScopeHighlight()
        self.range_actions = RangeActions(self)
        self._render_scope()
        self._render()

    def OnClose(self, form):
        self._release_trace()
        if self.range_actions is not None:
            self.range_actions.close()
            self.range_actions = None
        if self.scope_highlight is not None:
            self.scope_highlight.close()
            self.scope_highlight = None
        self.timer = None
        self.widget = None
        self.session = None
        self.run_inputs = None
        self.run_signature = None
        self.last_result = None
        self.trace.clear()
        self.disassembly.clear()

    def _release_trace(self):
        self.running = False
        if self.timer is not None:
            self.timer.stop()
        if self.recorder is not None:
            self.recorder.close()
            self.recorder = None

    def show_error(self, message):
        text = str(message)
        self.footer.setText(text)
        self.footer.setToolTip(text)

    def note_code_view(self, widget):
        if widget and ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_DISASM:
            self.disassembly_view = ida_kernwin.get_widget_title(widget)

    def _show_pending_boundaries(self):
        self.range_hint.setVisible(bool(self.pending_boundaries))
        if self.pending_boundaries:
            start = self.pending_boundaries.get("start")
            end = self.pending_boundaries.get("end")
            self.range_hint.setText(f"待载入  起 {hex(start) if start is not None else '待选'}  "
                                    f"止 {hex(end) if end is not None else '待选'}")

    def mark_boundary(self, endpoint, address):
        self.pending_boundaries[endpoint] = address
        self._show_pending_boundaries()
        if self.pending_boundaries.keys() != {"start", "end"}:
            self.footer.setText("再标记另一端即可载入。终点在指令执行前停止。")
            return
        start, end = (self.pending_boundaries[name] for name in ("start", "end"))
        try:
            self._load_address_range(start, end)
        except (OSError, ValueError, RuntimeError) as error:
            self.show_error(error)

    def _load_address_range(self, start, end):
        if end <= start:
            raise ValueError("终点须在起点之后。请重新标记或打开「范围」修改。")
        self.load(capture(start, (start, end)))
        self.footer.setText("已载入选定范围，终点指令执行前停止。")

    def _edit_range(self):
        dialog = QtWidgets.QDialog(self.widget)
        dialog.setWindowTitle("设置仿真范围")
        layout = QtWidgets.QVBoxLayout(dialog)
        form = QtWidgets.QFormLayout()
        values = []
        for name, caption in (("start", "起点"), ("end", "终点（执行前）")):
            address = self.pending_boundaries.get(name)
            if address is None and self.session is not None:
                address = getattr(self.session.case, name)
            field = QtWidgets.QLineEdit(hex(address) if address is not None else "")
            field.setPlaceholderText("0x 地址")
            field.setObjectName(f"assayRange{name.title()}")
            form.addRow(caption, field)
            values.append(field)
        layout.addLayout(form)
        error_label = _label(wrap=True)
        layout.addWidget(error_label)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Cancel).setText("取消")
        buttons.rejected.connect(dialog.reject)
        apply = buttons.addButton("载入范围", QtWidgets.QDialogButtonBox.ButtonRole.AcceptRole)
        layout.addWidget(buttons)

        def apply_range():
            try:
                self._load_address_range(*(number(field.text().strip()) for field in values))
            except (OSError, ValueError, RuntimeError) as error:
                error_label.setText(str(error))
                return
            dialog.accept()

        apply.clicked.connect(apply_range)
        dialog.exec()

    def capture_failed(self, message):
        self.capture_error = str(message)
        self.running = False
        if self.timer is not None:
            self.timer.stop()
        self._render_scope()
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)

    def _run(self):
        if self.running:
            self.running = False
            self.timer.stop()
            self._render()
            return
        self.running = True
        self._run_chunk()

    def _run_chunk(self):
        reason = self._execute(TRACE_CHUNK)
        if reason is None:
            return
        if reason in RESUME_AFTER_CHUNK and self.running:
            self.timer.start(0)
        else:
            self.running = False
            self._render()

    def _execute(self, instructions):
        if self.last_result is None:
            self.tabs.setCurrentWidget(self.trace_table)
        try:
            if self.recorder is None:
                case = self.session.case
                if self.session.extra:
                    case = replace(case, spans=case.spans + self.session.extra)
                self.recorder = TraceRecorder(case)
            if self.initial_registers is None:
                self.initial_registers = self.session.read_trace_registers(self._tracked_names())
            result = self.session.run(instructions, trace_limit=MAX_TRACE,
                                      register_trace=self.register_filter or [])
        except Exception as error:
            self.running = False
            self._render()
            self.show_error(error)
            return None
        self.last_result = annotate_ida_stop(result)
        missing = result["register_trace_events_omitted"]
        start_sequence = self.total + missing + 1
        self.total += result["instructions_dispatched"]
        try:
            rows = [{"sequence": sequence, **row, "disassembly": self._instruction(row["address"])}
                    for sequence, row in enumerate(result["register_trace"], start_sequence)]
            self.recorder.append(rows, omitted=missing)
        except Exception as error:
            self.recorder.omitted += result["instructions_dispatched"]
            self.running = False
            self._render()
            self.show_error(f"写入 Trace 失败  {error}")
            return None
        self.trace.extend(rows)
        self._render()
        return result["reason"]

    def _reset(self):
        try:
            self.load(self.session.case, preserve_source=True)
        except Exception as error:
            self.show_error(error)

    def _open_inputs(self):
        from .ida_inputs_dialog import InputsDialog, RunInputs

        case = self.session.case
        previous = self.run_inputs or RunInputs()
        dialog = InputsDialog(self.widget, case, previous)
        if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
            return
        signature = asdict(dialog.signature)
        try:
            self._replace_session(case, dialog.inputs, signature=signature)
        except Exception as error:
            self.show_error(error)
            return
        self._render_scope()
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)
        self.footer.setText("已应用运行参数。运行或单步将从选定入口开始。")

    def _open_path_solver(self):
        from .ida_path_dialog import PathDialog

        dialog = PathDialog(self.widget, self.session.case, inputs=self.run_inputs)
        dialog.exec()

    def _open_stubs(self):
        from .ida_stubs_dialog import StubsDialog

        dialog = StubsDialog(self.widget, self.stubs)
        if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
            return
        self.stubs = dialog.stubs
        try:
            self._replace_session(self.session.case, self.run_inputs, signature=self.run_signature)
        except Exception as error:
            self.show_error(error)
            return
        self._render()
        self.footer.setText(f"已应用 {len(self.stubs)} 个外部调用桩。运行或单步将从选定入口开始。")

    def _open_model(self):
        from .ida_model_dialog import ModelDialog

        try:
            config_id = self._export_run_config()
        except Exception as error:
            self.show_error(error)
            return
        ModelDialog(self.widget, config_id).exec()

    def _open_branches(self):
        from .ida_branch_dialog import BranchDialog

        if self.session is None:
            return
        BranchDialog(self.widget, self.session, self.trace).exec()

    def _open_branch_solver(self):
        from .ida_branch_dialog import BranchSolveDialog

        try:
            config_id = self._export_run_config()
        except Exception as error:
            self.show_error(error)
            return
        BranchSolveDialog(self.widget, config_id, self.trace).exec()

    def _open_discover(self):
        from .ida_discover_dialog import DiscoverDialog

        try:
            config_id = self._export_run_config()
        except Exception as error:
            self.show_error(error)
            return
        DiscoverDialog(self.widget, config_id, self.trace).exec()

    def _open_fuzz(self):
        from .ida_fuzz_dialog import FuzzDialog

        try:
            config_id = self._export_run_config()
        except Exception as error:
            self.show_error(error)
            return
        FuzzDialog(self.widget, config_id, open_config=self._open_finding_config).exec()

    def _open_finding_config(self, config_id):
        from .run_config import load_config

        self._apply_saved_config(load_config(config_id))
        self._render_scope()
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)
        self.footer.setText(f"已载入模糊测试发现的运行配置 {config_id[:8]}。运行或单步即可复现。")

    def _open_angr(self):
        from .ida_angr_dialog import AngrDialog

        dialog = AngrDialog(self.widget, self.session.case, inputs=self.run_inputs)
        dialog.exec()

    def _verification_buffer_details(self):
        inputs = self.run_inputs
        if inputs is None:
            return {}
        sizes = dict(inputs.pointer_buffer_sizes)
        mapped = {span.start: len(span.data) for span in inputs.buffers}
        return {address: (f"参数 {index + 1}", sizes.get(index, mapped[address]))
                for index, address in inputs.pointer_buffers if address in mapped}

    def _open_debug_snapshot(self):
        from .ida_debug_snapshot import paused_location
        from .ida_debug_snapshot_dialog import DebugSnapshotDialog
        from .ida_inputs_dialog import RunInputs

        try:
            dialog = DebugSnapshotDialog(self.widget, paused_location())
            if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
                return
            case, registers, buffers = dialog.snapshot
            self._replace_session(case, RunInputs(registers=registers, buffers=buffers))
        except (ValueError, RuntimeError) as error:
            self.show_error(error)
            return
        self._show_configured_scope()
        self._copy_run_config()

    def _open_saved_config(self):
        from .run_config import load_config

        config_id, accepted = QtWidgets.QInputDialog.getText(self.widget, "打开运行配置", "运行配置 ID")
        if not accepted:
            return
        try:
            self._apply_saved_config(load_config(config_id.strip()))
        except (OSError, ValueError, RuntimeError) as error:
            self.show_error(error)
            return
        self._show_configured_scope()

    def _show_configured_scope(self):
        self.capture_error = None
        self.from_pseudocode = False
        self.primary_code = {(span.start, span.end) for span in self.session.case.spans if span.kind == "code"}
        self._render_scope()
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)

    def _open_verification(self):
        from .ida_verification_dialog import VerificationDialog
        from .verification import snapshot_config

        VerificationDialog(self.widget, snapshot_config(self.session),
                           buffer_details=self._verification_buffer_details()).exec()

    def _open_batch_verification(self):
        from .ida_batch_verification_dialog import BatchVerificationDialog
        from .verification import snapshot_config

        BatchVerificationDialog(self.widget, snapshot_config(self.session),
                                buffer_details=self._verification_buffer_details()).exec()

    def _open_run_evidence(self):
        setup = describe_session_setup(self.session)
        report = {"initial_setup": setup}
        text = initial_setup_text(setup)
        if self.last_result is not None:
            report["stop"] = self.last_result["stop"]
            title, detail = describe(self.last_result)
            text += f"\n\n最近停止  {title}\n{detail}"

        dialog = QtWidgets.QDialog(self.widget)
        dialog.setWindowTitle("运行依据")
        dialog.resize(620, 380)
        layout = QtWidgets.QVBoxLayout(dialog)
        contents = QtWidgets.QPlainTextEdit(text)
        contents.setObjectName("assayRunEvidenceText")
        contents.setReadOnly(True)
        layout.addWidget(contents)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Close).setText("关闭")
        buttons.rejected.connect(dialog.reject)
        copy = buttons.addButton("复制 JSON", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        copy.clicked.connect(lambda: QtGui.QGuiApplication.clipboard().setText(json.dumps(report, ensure_ascii=False, indent=2)))
        layout.addWidget(buttons)
        dialog.exec()

    def _open_regression(self):
        from .ida_regression_dialog import RegressionDialog

        dialog = RegressionDialog(self.widget, self.session.case, inputs=self.run_inputs)
        dialog.exec()

    def _open_integer_goal(self):
        from .ida_integer_goal_dialog import IntegerGoalDialog

        IntegerGoalDialog(self.widget).exec()

    def _open_function_analysis(self):
        from .ida_analysis_context import function_context
        from .ida_analysis_dialog import FunctionAnalysisDialog

        case = self.session.case
        try:
            context = function_context(case)
            dialog = FunctionAnalysisDialog(self.widget, case, context, preferences=self.analysis_preferences)
        except (ValueError, RuntimeError) as error:
            self.show_error(error)
            return
        dialog.exec()

    def _open_trace_paths(self):
        from .ida_capture import function_flowchart
        from .ida_trace_paths_dialog import TracePathsDialog

        case = self.session.case
        case = replace(case, spans=tuple(span for span in case.spans if span.kind == "code"
                                         and (span.start, span.end) in self.primary_code))
        try:
            blocks, edges = function_flowchart(case)
        except (ValueError, RuntimeError) as error:
            self.show_error(error)
            return
        TracePathsDialog(self.widget, case, blocks, edges,
                         choose_comparisons=self._choose_comparison_paths).exec()

    def _stop_ea(self):
        if self.last_result is None:
            return None
        ea = stop_address(self.last_result)
        return ea if ida_segment.getseg(ea) else None

    def _target_ea(self):
        if self.last_result is None:
            return None
        ea = outside_target(self.last_result)
        return ea if ea is not None and ida_funcs.get_func_start(ea) == ea else None

    def _jump_stop(self):
        ea = self._stop_ea()
        if ea is not None:
            ida_kernwin.jumpto(ea)

    def _jump_trace(self, row, _column):
        item = self.trace_table.item(row, 0)
        if item is not None:
            ida_kernwin.jumpto(int(item.text(), 16))

    def _jump_scope(self, row, _column):
        item = self.scope_table.item(row, 1)
        address = item.data(QtCore.Qt.ItemDataRole.UserRole) if item is not None else None
        if address is not None:
            ida_kernwin.jumpto(int(address, 16))

    def _open_scope_pseudocode(self):
        import ida_hexrays

        entry = ida_funcs.get_func_start(self.session.case.start)
        if not ida_hexrays.init_hexrays_plugin() or not ida_hexrays.is_decompiler_usable():
            self.show_error("当前数据库的 Hex-Rays 反编译器不可用。")
            return
        view = ida_hexrays.open_pseudocode(entry, ida_hexrays.OPF_REUSE)
        if not view:
            self.show_error("IDA 无法反编译这个函数。")
        return view

    def _show_scope_pseudocode(self):
        view = self._open_scope_pseudocode()
        if not view:
            return
        if not self.scope_highlight.show_pseudocode(view):
            self.footer.setText("这段指令没有可标出的伪代码行。双击范围表中的代码行可查看反汇编。")

    def _layout_header(self, inline):
        for widget in (self.source, self.scope, self.controls):
            self.header.removeWidget(widget)
        self.header.setColumnStretch(1, int(inline))
        if inline:
            self.header.addWidget(self.source, 0, 0)
            self.header.addWidget(self.scope, 0, 1)
            self.header.addWidget(self.controls, 0, 2)
        else:
            for row, widget in enumerate((self.source, self.scope, self.controls)):
                self.header.addWidget(widget, row, 0, 1, 3)

    def _arrange_views(self, bottom):
        view = self._open_scope_pseudocode()
        if not view:
            return
        assembly_name = self.disassembly_view or "IDA View-A"
        assembly = ida_kernwin.find_widget(assembly_name) or ida_kernwin.open_disasm_window(assembly_name)
        if not assembly:
            self.show_error("无法打开反汇编视图。")
            return
        ida_kernwin.activate_widget(assembly, True)
        ida_kernwin.jumpto(self.session.case.start)
        assembly_name = ida_kernwin.get_widget_title(assembly)
        pseudocode_name = ida_kernwin.get_widget_title(view.ct)
        code_width = max(360, (self.widget.window().width() - (0 if bottom else 330)) // 2)
        self._layout_header(bottom)
        if bottom:
            panel_docked = ida_kernwin.set_dock_pos(PRODUCT_NAME, assembly_name, ida_kernwin.DP_BOTTOM, 0, 0, 0, 230)
        code_docked = ida_kernwin.set_dock_pos(pseudocode_name, assembly_name, ida_kernwin.DP_RIGHT, 0, 0, code_width, 0)
        if not bottom:
            panel_docked = ida_kernwin.set_dock_pos(PRODUCT_NAME, pseudocode_name, ida_kernwin.DP_RIGHT, 0, 0, 330, 0)
        self.scope_highlight.show_pseudocode(view)
        if not (panel_docked and code_docked):
            self.show_error("IDA 未能排好全部窗口。可以拖动窗口标题或切换布局。")
            return
        peer = self.FormToPySideWidget(view.ct)
        QtCore.QTimer.singleShot(0, self.widget, lambda: self._resize_panel_dock(peer, bottom))

    def _resize_panel_dock(self, peer, bottom):
        orientation = QtCore.Qt.Orientation.Vertical if bottom else QtCore.Qt.Orientation.Horizontal
        target = 238 if bottom else 348
        child = self.widget
        while child is not None and (parent := child.parentWidget()) is not None:
            if (isinstance(parent, QtWidgets.QSplitter) and parent.orientation() == orientation
                    and parent.isAncestorOf(peer) and not child.isAncestorOf(peer)):
                position = parent.indexOf(child)
                sizes = parent.sizes()
                shared = sum(sizes) - sizes[position]
                if shared and sizes[position] > target:
                    ratio = (sum(sizes) - target) / shared
                    parent.setSizes([target if index == position else round(size * ratio)
                                     for index, size in enumerate(sizes)])
                return
            child = parent

    def _include(self):
        ea = self._target_ea()
        if ea is None:
            return
        try:
            case = include_target(self.session.case, ea)
            self.load(case, preserve_source=True)
        except Exception as error:
            self.show_error(error)
            return
        self._run()

    def _copy_case(self):
        try:
            case_id = export(self.session.case)
        except Exception as error:
            self.show_error(error)
            return
        QtGui.QGuiApplication.clipboard().setText(case_id)
        self.footer.setText(f"已复制案例 ID  {case_id}")

    def _copy_run_config(self):
        try:
            config_id = self._export_run_config()
        except (OSError, ValueError) as error:
            self.show_error(error)
            return
        QtGui.QGuiApplication.clipboard().setText(config_id)
        self.footer.setText(f"已复制运行配置 ID  {config_id}")

    def _export_run_config(self):
        from .ida_signature import detect_signature
        from .run_config import export_config

        case = self.session.case
        inputs = self.run_inputs
        signature = self.run_signature or asdict(detect_signature(case))
        from .stubs import stubs_to_json

        stubs = stubs_to_json(self.stubs)
        if inputs is None:
            return export_config(case, signature=signature, stubs=stubs)
        return export_config(case, args=inputs.args, registers=inputs.registers,
                             buffers=inputs.buffers, signature=signature, checkpoints=self.session.checkpoints,
                             stubs=stubs)

    def _comparison_target(self):
        case = self.session.case
        spans = [{"start": hex(span.start), "end": hex(span.end), "sha256": sha256(span.data).hexdigest()}
                 for span in case.spans
                 if span.kind == "code" and (span.start, span.end) in self.primary_code]
        return {"arch": case.arch, "abi": case.abi, "start": hex(case.start), "end": hex(case.end),
                "capture_mode": "selection" if case.is_selection else "function", "code_ranges": spans}

    def _choose_comparisons(self, parent, *, multiple=False):
        from .ida_comparison_dialog import ComparisonHistoryDialog

        dialog = ComparisonHistoryDialog(parent, self._comparison_target(), multiple=multiple)
        return list(dialog.selected.values()) if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted else []

    def _choose_comparison_paths(self, parent):
        from .trace_query import comparison_trace_path

        paths = {}
        for row in self._choose_comparisons(parent, multiple=True):
            try:
                path = comparison_trace_path(row["trace_id"])
            except (OSError, ValueError) as error:
                self.show_error(error)
                continue
            paths[str(path)] = row["label"]
        return paths

    def _keep_comparison_run(self):
        from .trace_query import create_trace_path

        if self.running or not self.recorder or not self.recorder.retained:
            return
        label, accepted = QtWidgets.QInputDialog.getText(
            self.widget, "保留本次为对照", "运行标签",
            text=datetime.now().strftime("运行 %m-%d %H:%M:%S"),
        )
        if not accepted:
            return
        label = label.strip()
        if not label or len(label) > 120 or not label.isprintable():
            self.show_error("运行标签需包含 1–120 个可打印字符。")
            return
        config_id = None
        try:
            trace_id, path = create_trace_path()
            config_id = self._export_run_config()
            self._write_trace_snapshot(path, provenance={"config_id": config_id, "label": label})
        except (OSError, ValueError) as error:
            detail = f"。运行配置 ID {config_id}" if config_id else ""
            self.show_error(f"保存对照失败  {error}{detail}")
            return
        self.footer.setText(f"已保留「{label}」 · Trace ID {trace_id} · 运行配置 ID {config_id}")

    def _replay_comparison_run(self):
        from .run_config import load_config

        selected = self._choose_comparisons(self.widget)
        if not selected:
            return
        try:
            saved = load_config(selected[0]["config_id"])
            if saved.case.is_selection != self.session.case.is_selection:
                raise ValueError("对照的函数或选区模式与当前捕获不同。")
            self._apply_saved_config(saved)
        except (OSError, ValueError, RuntimeError) as error:
            self.show_error(error)
            return
        self._render_scope()
        self._run()

    def _apply_saved_config(self, saved):
        from .ida_capture import _architecture, _image_bytes
        from .ida_inputs_dialog import RunInputs
        from .ida_signature import Parameter

        code = [span for span in saved.case.spans if span.kind == "code"]
        # A saved debugger address may disappear from the IDB when ASLR rebasing is undone.
        mapped = [span for span in code if ida_segment.getseg(span.start)] if saved.case.debugger_stack is not None else code
        if (_architecture() != (saved.case.arch, saved.case.abi)
                or any(_image_bytes(span.start, len(span.data)) != span.data for span in mapped)):
            raise ValueError("当前 IDB 与保存的代码不匹配。")
        signature = saved.signature or {}
        parameters = tuple(Parameter(**item) for item in signature.get("parameters", ()))
        buffers = {span.start for span in saved.buffers}
        links = tuple((index, value) for index, (value, parameter) in enumerate(zip(saved.args, parameters))
                      if parameter.is_pointer and value in buffers)
        overrides = parameters if signature.get("status") == "manual" and parameters else None
        self._replace_session(saved.case, RunInputs(saved.args, saved.registers, saved.buffers, links, overrides,
                                                    checkpoints=saved.checkpoints), signature=saved.signature)

    def _tracked_names(self):
        if self.register_filter:
            return self.register_filter
        return [name for name in self.session.arch.registers if name != self.session.arch.pc]

    def _choose_registers(self):
        selected = set(self._tracked_names())
        dialog = QtWidgets.QDialog(self.widget)
        dialog.setWindowTitle("选择记录的寄存器")
        layout = QtWidgets.QVBoxLayout(dialog)
        layout.addWidget(_label("每条指令都记录执行地址和执行后 PC。勾选要比较的寄存器。", wrap=True))
        choices = QtWidgets.QListWidget()
        choices.setFont(self.mono)
        for name in self.session.trace_register_names:
            item = QtWidgets.QListWidgetItem(name.upper(), choices)
            item.setData(QtCore.Qt.ItemDataRole.UserRole, name)
            item.setCheckState(QtCore.Qt.CheckState.Checked if name in selected else QtCore.Qt.CheckState.Unchecked)
        layout.addWidget(choices)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok
                                             | QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        ok = buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Ok)
        ok.setText("应用")
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Cancel).setText("取消")
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)

        def checked_names():
            return [choices.item(index).data(QtCore.Qt.ItemDataRole.UserRole) for index in range(choices.count())
                    if choices.item(index).checkState() == QtCore.Qt.CheckState.Checked]

        choices.itemChanged.connect(lambda _item: ok.setEnabled(bool(checked_names())))
        dialog.resize(360, 430)
        if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
            self.register_filter = checked_names()
            self.initial_registers = None
            self._render()

    def _instruction(self, address):
        if address not in self.disassembly:
            if len(self.disassembly) >= 2048:
                self.disassembly.clear()
            line = ida_lines.generate_disasm_line(int(address, 16), ida_lines.GENDSM_REMOVE_TAGS) or ""
            self.disassembly[address] = line.strip()
        return self.disassembly[address]

    def _save_trace(self):
        filename, _ = QtWidgets.QFileDialog.getSaveFileName(
            self.widget, "保存执行 Trace", f"assay-{self.session.case.start:x}.trace",
            "Assay Trace (*.trace);;JSON Lines (*.jsonl)",
        )
        if not filename:
            return
        path = Path(filename)
        try:
            saved = self._write_trace_snapshot(path)
        except Exception as error:
            self.show_error(f"保存 Trace 失败  {error}")
            return
        self.footer.setText(f"已保存 {saved} 条轨迹到 {path}")

    def _copy_trace_id(self):
        from .trace_query import create_trace_path

        try:
            trace_id, path = create_trace_path()
            saved = self._write_trace_snapshot(path)
        except Exception as error:
            self.show_error(f"保存轨迹快照失败  {error}")
            return
        QtGui.QGuiApplication.clipboard().setText(trace_id)
        self.footer.setText(f"已复制轨迹 ID  {trace_id}（{saved} 条）")

    def _write_trace_snapshot(self, path, *, provenance=None):
        names = self._tracked_names()
        result = self.last_result
        return self.recorder.save(path, register_names=names, status=result["reason"],
                                  pc=result["pc"], detail=result["detail"],
                                  initial_registers=self.initial_registers,
                                  final_registers=self.session.read_trace_registers(names),
                                  stop_summary=result.get("stop"), provenance=provenance)

    def _render(self):
        session = self.session
        available = session is not None and self.capture_error is None
        ready = available and session.reason in CONTINUABLE
        self.run_button.setText("暂停" if self.running else "运行")
        self.run_button.setEnabled(ready or self.running)
        self.range_button.setEnabled(not self.running)
        self._show_pending_boundaries()
        self.step_button.setEnabled(ready and not self.running)
        self.reset_button.setEnabled(available and not self.running)
        self.inputs_button.setEnabled(available and not self.running)
        self.snapshot_button.setEnabled(not self.running)
        self.verify_button.setEnabled(available and not self.running)
        self.verify_batch_button.setEnabled(available and not self.running)
        can_decompile = available and ida_funcs.get_func(session.case.start) is not None
        self.pseudocode_button.setEnabled(can_decompile)
        self.layout_columns.setEnabled(can_decompile)
        self.layout_bottom.setEnabled(can_decompile)
        self.evidence_button.setEnabled(available and not self.running)
        self.angr_button.setEnabled(available and not self.running)
        self.path_button.setEnabled(available and not self.running)
        self.analysis_button.setEnabled(available and not self.running)
        self.trace_paths_button.setEnabled(available and not self.running and not session.case.is_selection)
        self.regression_button.setEnabled(available and not self.running)
        self.discover_button.setEnabled(available and not self.running)
        self.export_button.setEnabled(available)
        self.config_button.setEnabled(available and not self.running)
        self.trace_register_button.setEnabled(available and self.last_result is None)
        can_save_trace = bool(self.recorder and self.recorder.retained) and not self.running
        self.trace_save_button.setEnabled(can_save_trace)
        self.trace_copy_button.setEnabled(can_save_trace)
        self.keep_run.setEnabled(available and can_save_trace)
        self.replay_run.setEnabled(available and not self.running)
        self.comparison_menu.setEnabled(not self.running)
        self.jump_button.setVisible(self._stop_ea() is not None and not self.running)
        target = self._target_ea() if available else None
        self.include_button.setVisible(target is not None)
        self.trace_table.setRowCount(0)
        self.register_table.setRowCount(0)
        self.footer.clear()
        self.footer.setToolTip("")
        if session is None:
            self.source.setText("未载入指令")
            self.scope.clear()
            self.status_title.setText("选区未载入" if self.capture_error else "选择要执行的代码")
            self.status_detail.setText(self.capture_error or "选区可以只包含几条指令。光标位于函数内时会载入该函数。")
            return

        case = session.case
        title_prefix = "上次载入  " if self.capture_error else ""
        source = "调试停点" if case.debugger_stack is not None else ("指令范围" if case.is_selection else f"函数 {case.name}")
        self.source.setText(title_prefix + source)
        self.scope.setText(f"[{case.start:#x}, {case.end:#x})   {case.arch}")
        result = self.last_result
        self.jump_button.setText("跳到分支" if result and outside_target(result) is not None else "跳到停点")
        if self.capture_error:
            title, detail = "新选区未载入", self.capture_error
        elif self.running:
            title, detail = "运行中", "执行轨迹正在写入磁盘。点击暂停可查看或保存。"
        elif result is None:
            title, detail = "已载入", "可通过运行参数准备输入，也可以直接运行或单步。"
            inputs = self.run_inputs
            if inputs is not None:
                detail = (f"已准备 {len(inputs.args)} 个参数、{len(inputs.registers)} 个初始寄存器"
                          f"和 {len(inputs.buffers)} 个缓冲区。")
            if session.checkpoints:
                branches = [f"{'成功' if kind == 'success' else '失败'} {ea:#x}" for kind, ea in session.checkpoints.items()]
                detail += "\n分支判断点  " + "   ".join(branches)
        else:
            title, detail = describe(result)
            stop = result.get("stop") or {}
            if stop.get("import"):
                detail = f"{detail}\n未配置的导入 {stop['import']}，可在 工具 → 外部调用桩… 中配置。"
            applied = result.get("stubs") or []
            if applied:
                names = ", ".join(sorted({item["name"] for item in applied}))
                detail = f"{detail}\n已应用 {len(applied)} 次桩调用：{names}"
            printed = result.get("stub_output") or []
            if printed:
                detail = f"{detail}\n桩输出：{' | '.join(printed[:4])}"
        if target is not None:
            name = ida_name.get_ea_name(target)
            if name:
                detail = f"{detail}\n目标函数 {name}"
        self.status_title.setText(title)
        self.status_detail.setText(detail)
        self.status_detail.setToolTip(detail)
        self._render_tables(session, result)
        if self.recorder and self.recorder.retained:
            text = f"显示最近 {len(self.trace)} 条，已记录 {self.recorder.retained} 条。"
            if self.recorder.omitted:
                text += f"本次执行有 {self.recorder.omitted} 条未捕获。"
            self.footer.setText(text)

    def _render_scope(self):
        self.scope_table.setRowCount(0)
        if self.session is None:
            self.scope_highlight.clear()
            self.scope_note.setText("在反汇编中选中指令，然后按 Alt+Shift+U。")
            return
        case = self.session.case
        visible_spans = [span for span in case.spans if ida_segment.getseg(span.start)]
        function_entry = None if case.is_selection or not any(span.start == case.start for span in visible_spans) else case.start
        highlighting = self.scope_highlight.set_spans(visible_spans if not self.capture_error else (),
                                                      function_entry=function_entry)
        code = sorted((span for span in case.spans if span.kind == "code"), key=lambda span: span.start)
        data = sorted((span for span in case.spans if span.kind != "code"), key=lambda span: span.start)
        buffers = self.session.extra
        if self.capture_error:
            mode = "下表是上一次成功载入的范围。重新选择后可运行。"
        elif self.from_pseudocode:
            mode = f"从 F5 载入整函数 {case.name}。"
        elif case.debugger_stack is not None:
            mode = f"从调试停点 {case.start:#x} 复跑。"
        elif case.is_selection:
            mode = "已载入指令范围。"
        else:
            mode = "按 IDA 识别的函数块载入。"
        total = sum(len(span.data) for span in code)
        highlight_hint = "反汇编和 F5 中对应的行会高亮。" if highlighting else ""
        buffer_hint = f"另有 {len(buffers)} 个仿真缓冲区。" if buffers else ""
        self.scope_note.setText(f"{mode} {len(code)} 个代码区间（{total:,} 字节），{len(data)} 个数据区间。"
                                f"{buffer_hint}{highlight_hint}")
        captured = [*code, *data]
        self.scope_table.setRowCount(len(captured) + len(buffers))
        for row, span in enumerate([*captured, *buffers]):
            if span.kind == "code":
                kind = "起始代码" if (span.start, span.end) in self.primary_code else "纳入的代码"
            else:
                kind = {"data": "只读数据", "writable_data": "可写数据", "buffer": "数据缓冲区"}[span.kind]
            in_idb = row < len(captured)
            name = (ida_name.get_ea_name(span.start) or "") if in_idb else "运行参数"
            values = (kind, hex(span.start), hex(span.end), f"{len(span.data):,} B", name)
            for column, value in enumerate(values):
                item = QtWidgets.QTableWidgetItem(value)
                if column in (1, 2, 3):
                    item.setFont(self.mono)
                if column == 1 and in_idb and ida_segment.getseg(span.start):
                    item.setData(QtCore.Qt.ItemDataRole.UserRole, hex(span.start))
                self.scope_table.setItem(row, column, item)

    def _render_tables(self, session, result):
        rows = list(self.trace)
        self.trace_table.setRowCount(len(rows))
        for row, event in enumerate(rows):
            instruction = event["disassembly"]
            changes = [f"{name.upper()}  {values['before']} → {values['after']}"
                       for name, values in event["changes"].items()]
            status = TRACE_STATUS.get(event["status"], "")
            for column, text in enumerate((event["address"], instruction, event["next_pc"],
                                           "   ".join(changes) or "—")):
                item = QtWidgets.QTableWidgetItem(text)
                item.setFont(self.mono)
                item.setToolTip("\n".join([*changes, status]).strip() if column == 3 else text)
                if status and column == 3:
                    item.setText(f"{text}  [{status}]")
                self.trace_table.setItem(row, column, item)
        self.trace_table.scrollToBottom()

        registers = session.read_registers()
        extra = [name for name in self._tracked_names() if name not in registers]
        if extra:
            registers.update(session.read_trace_registers(extra))
        changed = {name for event in result["register_trace"] for name in event["changes"]} if result else set()
        self.register_table.setRowCount(len(registers))
        for row, (name, value) in enumerate(registers.items()):
            font = QtGui.QFont(self.mono)
            font.setBold(name in changed)
            for column, text in enumerate((name, value)):
                item = QtWidgets.QTableWidgetItem(text)
                item.setFont(font)
                self.register_table.setItem(row, column, item)
