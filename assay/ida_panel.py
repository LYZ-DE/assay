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
from .ida_panel_layout import PanelLayout
from .ida_run_outputs import OutputTable
from .ida_present import (AUTO_TARGETS, annotate_ida_stop, describe, initial_setup_text, internal_target,
                          outside_target, stop_address)
from .ida_trace_browser import TRACE_ROWS, TraceBrowser
from .ida_trace_ops import trace_decoder
from .stop_info import RESUMABLE_STOPS
from .run_outputs import RunOutputs, annotate_buffer_sizes
from .trace_coverage import TraceCoverage
from .trace_file import TraceRecorder
from .trial_inputs import TRIAL_INSTRUCTIONS
from .verification import snapshot_config


CONTINUABLE = RESUMABLE_STOPS | {"ready"}
TRACE_CHUNK = 256
RESUME_AFTER_CHUNK = {"instruction_limit", "timeout"}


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


def _menu_button(text, name):
    button = QtWidgets.QPushButton(text)
    button.setObjectName(name)
    button.setMenu(QtWidgets.QMenu(button))
    return button


def _shortcut(text, name, action):
    button = _button(text, name, action.trigger)
    button.setToolTip(action.toolTip())
    button.setEnabled(action.isEnabled())
    action.enabledChanged.connect(button.setEnabled)
    return button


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


def _trace_table():
    table = _table(["指令地址", "指令", "执行后 PC", "寄存器与访存"])
    header = table.horizontalHeader()
    header.resizeSection(1, 230)
    header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
    table.setToolTip("选择行查看执行后的 PC 和寄存器变化。双击跳到该指令。")
    return table


class AssayPanel(ida_kernwin.PluginForm):
    def __init__(self):
        super().__init__()
        self.widget = None
        self.session = None
        self.run_inputs = None
        self.run_signature = None
        self.input_signature = None
        self.call_origin = None
        self.using_examples = False
        self.trial_remaining = None
        self.analysis_preferences = {}
        self.auto_targets = []
        self.follow_internal = False
        self.last_result = None
        self.trace = deque(maxlen=TRACE_ROWS)
        self.coverage = TraceCoverage()
        self.recorder = None
        self.trace_browser = None
        self.trace_history = None
        self.graph_dock = None
        self.outputs = self.output_table = None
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

    def load(self, case, *, preserve_source=False, from_pseudocode=False, call=None):
        same_case = self.session is not None and self.session.case == case
        reuse_inputs = preserve_source or same_case
        source = self.session if reuse_inputs else None
        if call is not None:
            pc, signature, inputs = call
            self._replace_session(case, inputs, signature=asdict(signature))
            self.call_origin, self.input_signature = pc, signature
        else:
            self._replace_session(case, self.run_inputs if reuse_inputs else None,
                                  signature=self.run_signature if reuse_inputs else None,
                                  stubs=source.stubs if source else (), syscalls=source.syscalls if source else None,
                                  controls=source if preserve_source else None)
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

    def _replace_session(self, case, inputs, *, signature=None, stubs=(), syscalls=None, controls=None):
        session = (Session(case, stubs=stubs, syscalls=syscalls) if inputs is None
                   else Session(case, inputs.buffers, inputs.registers, args=inputs.args,
                                stubs=stubs, syscalls=syscalls))
        if inputs is not None:
            session.set_checkpoints(inputs.checkpoints)
        if controls is not None:
            session.copy_run_controls(controls)
        if self.register_filter and not set(self.register_filter).issubset(session.trace_register_names):
            self.register_filter = None
        self._release_trace()
        self.session = session
        if inputs is not self.run_inputs:
            self.call_origin = None
            self.input_signature = None
            self.using_examples = False
        self.trial_remaining = None
        self.run_inputs = inputs
        self.run_signature = signature
        self.last_result = None
        self.auto_targets = []
        self.follow_internal = False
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
        self.mono = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont)
        self.scope.setFont(self.mono)
        self.header = QtWidgets.QGridLayout()
        self.header.setSpacing(5)
        root.addLayout(self.header)

        self.controls = QtWidgets.QWidget()
        # Override IDA's wide dialog-button minimum only inside the dock toolbar.
        self.controls.setStyleSheet("QPushButton { min-width: 0px; padding: 3px 4px; }")
        controls = QtWidgets.QHBoxLayout(self.controls)
        controls.setContentsMargins(0, 0, 0, 0)
        controls.setSpacing(4)
        self.run_button = _button("运行", "assayRun", self._run_default)
        self.run_button.setStyleSheet(
            "QPushButton:enabled { background-color: #167282; color: #ffffff;"
            " border: 1px solid #167282; border-radius: 3px; font-weight: bold; padding: 3px 8px; }"
            " QPushButton:focus { border: 2px solid palette(text); padding: 2px 7px; }"
        )
        self.step_button = _button("单步", "assayStep", lambda: self._execute(1))
        self.range_button = _button("范围…", "assayRange", self._edit_range)
        self.range_button.setToolTip("输入起点和终点。也可在代码视图用 Alt+Shift+J 和 Alt+Shift+K 标记。")
        self.layout_button = _menu_button("布局", "assayLayout")
        layout_menu = self.layout_button.menu()
        self.layout_columns = _action(layout_menu, "三窗并排", "assayLayoutColumns", lambda: self._arrange_views(False))
        self.layout_bottom = _action(layout_menu, "代码并排，插件在下", "assayLayoutBottom", lambda: self._arrange_views(True))
        self.pseudocode_button = _action(layout_menu, "在伪代码中查看", "assayViewScopeInPseudocode", self._show_scope_pseudocode)
        self.execution_marks = layout_menu.addAction("F5 显示本次执行次数")
        self.execution_marks.setCheckable(True)
        self.execution_marks.setChecked(True)
        self.execution_marks.setToolTip("仅统计已完成的映射指令。同一行各地址次数不一致时显示最小值到最大值。")
        self.execution_marks.toggled.connect(self._show_execution)
        self.tools_button = _menu_button("工具", "assayTools")
        tools = self.tools_button.menu()
        self.inputs_button = _action(tools, "运行参数…", "assayInputs", self._open_inputs)
        self.inputs_button.setToolTip("读取 IDA 函数签名，填写参数值、初始寄存器和访存缓冲区")
        self.inputs_shortcut = _shortcut("参数…", "assayInputsShortcut", self.inputs_button)
        self.reset_button = _action(tools, "重置", "assayReset", self._reset)
        self.auto_include = tools.addAction("运行时自动纳入内部函数")
        self.auto_include.setCheckable(True)
        self.auto_include.setToolTip(f"从原入口重跑，每次运行最多自动纳入 {AUTO_TARGETS} 个已识别的内部函数。")
        self.snapshot_button = _action(tools, "从调试停点…", "assayDebugSnapshot", self._open_debug_snapshot)
        self.evidence_button = _action(tools, "运行依据…", "assayRunEvidence", self._open_run_evidence)
        self.stubs_button = _action(tools, "外部调用桩…", "assayStubs", self._open_stubs)
        self.stubs_button.setToolTip("为导入函数配置桩，让执行跨过外部调用")
        self.branches_button = _action(tools, "分支…", "assayBranches", self._open_branches)
        self.branches_button.setToolTip("观察、断言或强制分支走向")
        analysis = tools.addMenu("分析与验证")
        self.analysis_button = _action(analysis, "分析函数…", "assayAnalyzeFunction", self._open_function_analysis)
        self.angr_button = _action(analysis, "用 angr 运行…", "assayAngr", self._open_angr)
        analysis.addSeparator()
        self.verify_button = _action(analysis, "验证固定输入…", "assayVerifyFixedInput", self._open_verification)
        self.verify_batch_button = _action(analysis, "批量验证…", "assayVerifyBatch", self._open_batch_verification)
        self.regression_button = _action(analysis, "回归测试…", "assayRegression", self._open_regression)
        analysis.addSeparator()
        self.path_button = _action(analysis, "路径求解…", "assayPathSolve", self._open_path_solver)
        self.model_button = _action(analysis, "计算模型…", "assayModel", self._open_model)
        self.branch_solve_button = _action(analysis, "按分支求解…", "assayBranchSolve", self._open_branch_solver)
        self.discover_button = _action(analysis, "发现输入字段…", "assayDiscoverFields", self._open_discover)
        self.discover_button.setToolTip("不声明输入位置，找出决定目标地址的内存字节并复跑核对")
        _action(analysis, "整数约束求解…", "assayIntegerGoal", self._open_integer_goal)
        analysis.addSeparator()
        self.fuzz_button = _action(analysis, "模糊测试…", "assayFuzz", self._open_fuzz)
        self.fuzz_button.setToolTip("查看覆盖率、仿真异常、失败分支和未完成的运行")
        trace_menu = tools.addMenu("轨迹")
        self.trace_open_button = _action(trace_menu, "打开历史轨迹…", "assayOpenTrace", self._open_trace_history)
        self.trace_paths_button = _action(trace_menu, "路径归并…", "assayTracePaths", self._open_trace_paths)
        self.trace_paths_button.setToolTip("载入完整函数，汇总同一函数的多份 Trace")
        self.trace_register_button = _action(trace_menu, "选择寄存器…", "assayTraceRegisters", self._choose_registers)
        self.trace_arguments = trace_menu.addAction("记录参数缓冲区读写和值")
        self.trace_arguments.setCheckable(True)
        self.trace_arguments.setChecked(True)
        self.trace_arguments.setToolTip("轨迹会保存参数缓冲区的访问地址和最多 8 字节的读写值。可在运行前关闭。")
        self.trace_stack = trace_menu.addAction("记录仿真栈读写和值")
        self.trace_stack.setCheckable(True)
        self.trace_stack.setChecked(True)
        self.trace_stack.setToolTip("记录相对起始 SP 的栈访问和最多 8 字节的值。调试器快照不启用。")
        self.trace_save_button = _action(trace_menu, "保存 Trace…", "assaySaveTrace", self._save_trace)
        self.trace_copy_button = _action(trace_menu, "复制轨迹 ID", "assayCopyTrace", self._copy_trace_id)
        self.comparison_menu = tools.addMenu("配置与对照")
        self.export_button = _action(self.comparison_menu, "复制案例 ID", "assayCopy", self._copy_case)
        self.config_button = _action(self.comparison_menu, "复制运行配置 ID", "assayCopyRunConfig", self._copy_run_config)
        self.comparison_menu.addAction("打开运行配置…", self._open_saved_config)
        self.keep_run = _action(self.comparison_menu, "保留本次为对照…", "assayKeepRun", self._keep_comparison_run)
        self.replay_run = _action(self.comparison_menu, "复跑对照…", "assayReplayComparison", self._replay_comparison_run)
        self.compare_current = _action(self.comparison_menu, "本次与历史对照…", "assayCompareCurrent",
                                       lambda: self._compare_runs(current=True))
        self.compare_saved = _action(self.comparison_menu, "比较两份历史对照…", "assayCompareSaved",
                                     lambda: self._compare_runs(current=False))
        for button in (self.run_button, self.step_button, self.range_button, self.inputs_shortcut,
                       self.layout_button, self.tools_button):
            padding = 26 if button.menu() or button is self.run_button else 16
            label = "试运行" if button is self.run_button else button.text()
            button.setFixedWidth(button.fontMetrics().horizontalAdvance(label) + padding)
            controls.addWidget(button)
        controls.addStretch(1)

        status = QtWidgets.QFrame()
        status.setObjectName("assayStatus")
        status.setStyleSheet(
            "QFrame#assayStatus { border-left: 3px solid #368d97; }"
        )
        status_layout = QtWidgets.QVBoxLayout(status)
        self.status_layout = status_layout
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
        self.raw_run_button = _button("直接运行", "assayRawRun", self._run)
        self.raw_run_button.setToolTip("沿用当前初始状态运行，不自动填入示例参数。")
        actions.addWidget(self.raw_run_button)
        self.caller_jump = _button("回到调用点", "assayCallerJump", lambda: self._jump_assembly(self.call_origin))
        actions.addWidget(self.caller_jump)
        self.jump_button = _button("跳到停点", "assayJump", self._jump_stop)
        self.include_button = _button("纳入并重跑", "assayInclude", self._include)
        self.include_button.setToolTip("把 IDA 已识别的目标函数加入仿真范围，再从原入口运行")
        self.auto_button = _button("自动纳入", "assayAutoInclude", self._auto_run)
        self.auto_button.setToolTip(f"仅本次连续纳入内部函数并重跑，最多 {AUTO_TARGETS} 个。遇到外部导入时停下。")
        self.stub_shortcut = _shortcut("外部调用桩…", "assayStubShortcut", self.stubs_button)
        self.cancel_range = _button("取消选取", "assayCancelRange", self._cancel_range)
        self.cancel_range.setToolTip("清除待选标记，恢复原来的仿真会话")
        actions.addWidget(self.cancel_range)
        actions.addWidget(self.jump_button)
        actions.addWidget(self.include_button)
        actions.addWidget(self.auto_button)
        actions.addWidget(self.stub_shortcut)
        actions.addStretch(1)
        status_layout.addLayout(actions)
        root.addWidget(status)
        self.pending_preview = _label(wrap=True)
        self.pending_preview.setObjectName("assayPendingRange")
        self.pending_preview.setFont(self.mono)
        self.pending_preview.setAlignment(QtCore.Qt.AlignmentFlag.AlignTop | QtCore.Qt.AlignmentFlag.AlignLeft)
        root.addWidget(self.pending_preview, 1)

        self.tabs = QtWidgets.QTabWidget()
        self.tabs.setObjectName("assayTabs")
        self.scope_page = QtWidgets.QWidget()
        scope_layout = QtWidgets.QVBoxLayout(self.scope_page)
        scope_layout.setContentsMargins(4, 4, 4, 4)
        self.scope_note = _label(wrap=True)
        self.scope_note.setObjectName("assayScopeNote")
        self.scope_summary = QtWidgets.QVBoxLayout()
        self.scope_summary.addWidget(self.scope_note)
        self.boundary_preview = _label(wrap=True)
        self.boundary_preview.setFont(self.mono)
        self.boundary_preview.setObjectName("assayRangeInstructions")
        self.scope_summary.addWidget(self.boundary_preview)
        scope_layout.addLayout(self.scope_summary)
        self.scope_table = _table(["区间", "起点", "终点（不含）", "大小", "名称"])
        self.scope_table.setObjectName("assayScopeTable")
        for column in (1, 2, 3):
            self.scope_table.horizontalHeader().setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        self.scope_table.cellDoubleClicked.connect(self._jump_scope)
        self.scope_table.setToolTip("双击跳到区间的起始地址")
        scope_layout.addWidget(self.scope_table)
        self.tabs.addTab(self.scope_page, "仿真范围")

        self.trace_table = _trace_table()
        self.trace_table.setObjectName("assayTrace")
        self.trace_table.cellDoubleClicked.connect(self._jump_trace)
        self.footer = _label(wrap=True)
        self.footer.setMaximumHeight(self.footer.fontMetrics().lineSpacing() * 2 + 2)
        root.addWidget(self.tabs, 1)
        root.addWidget(self.footer)
        self.panel_layout = PanelLayout(self.widget, self.scope_table, self.trace_table, self.mono, self._layout_header)
        self.trace_browser = TraceBrowser(self.panel_layout.page, self.trace_table, self.mono, self._jump_event,
                                          (self.keep_run, self.compare_current, self.compare_saved), self._jump_assembly)
        self.trace_browser.pin_requested.connect(self._pin_graph)
        self.tabs.addTab(self.panel_layout.page, "执行轨迹")
        self.register_table = _table(["寄存器", "当前值"])
        self.register_table.setObjectName("assayRegisters")
        self.register_table.setToolTip("本次执行发生变化的寄存器以粗体显示")
        self.tabs.addTab(self.register_table, "寄存器")
        self.output_table = OutputTable(self.mono)
        self.output_table.locate.connect(self._locate_output)
        self.output_table.explain.connect(self._explain_output)
        self.output_tab = self.tabs.addTab(self.output_table, "运行结果")
        self.tabs.setTabEnabled(self.output_tab, False)
        from .ida_scope_highlight import ScopeHighlight
        from .ida_range_actions import RangeActions

        self.scope_highlight = ScopeHighlight()
        self.range_actions = RangeActions(self)
        self._render_scope()
        self._render()

    def OnClose(self, form):
        if self.graph_dock is not None:
            self.graph_dock.shutdown()
            self.graph_dock = None
        if self.trace_history is not None:
            self.trace_history.close()
            self.trace_history = None
        self._release_trace()
        self.widget.removeEventFilter(self.panel_layout)
        self.trace_browser = None
        self.output_table = None
        self.panel_layout = None
        self.pending_boundaries.clear()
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
        self.call_origin = None
        self.input_signature = None
        self.using_examples = False
        self.last_result = None
        self.trace.clear()
        self.disassembly.clear()

    def _release_trace(self):
        self.outputs = None
        if self.output_table is not None:
            self.output_table.reset_run()
            self.tabs.setTabEnabled(self.output_tab, False)
        if self.scope_highlight is not None:
            self.scope_highlight.set_execution(None)
        self.coverage = TraceCoverage()
        if self.trace_browser is not None:
            self.trace_browser.clear()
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

    def _cancel_range(self):
        self.pending_boundaries.clear()
        self._render_scope()
        self._render()

    def _boundary_text(self, start, end):
        lines = []
        for label, address in (("起点", start), ("终点", end)):
            if address is None:
                continue
            instruction = " ".join(self._instruction(hex(address)).split()) if ida_segment.getseg(address) else ""
            instruction = instruction.split(" ;", 1)[0]
            lines.append(f"{label}  {address:#x}  {instruction or '无对应指令'}")
        return "\n".join(lines)

    def _show_pending_boundaries(self):
        start, end = (self.pending_boundaries.get(name) for name in ("start", "end"))
        self.source.setText("正在选取范围")
        self.scope.setToolTip("终点指令不执行。")
        self.scope.setText(f"起 {hex(start) if start is not None else '待选'}    "
                           f"止 {hex(end) if end is not None else '待选'}")
        self.pending_preview.setText(self._boundary_text(start, end))
        if start is None:
            title, detail = "待选起点", "在汇编或 F5 中按 Alt+Shift+J 标记起点。"
        elif end is None:
            title, detail = "待选终点", "在汇编或 F5 中按 Alt+Shift+K 标记终点。终点指令不执行。"
        else:
            title, detail = "范围未载入", "重新标记任一端，或点「范围…」修改地址。"
        self.status_title.setText(title)
        self.status_detail.setText(detail)
        self.status_detail.setToolTip(detail)

    def mark_boundary(self, endpoint, address):
        if self.running:
            return
        self.pending_boundaries[endpoint] = address
        error = None
        if self.pending_boundaries.keys() == {"start", "end"}:
            try:
                self._load_address_range(**self.pending_boundaries)
                return
            except (OSError, ValueError, RuntimeError) as exc:
                error = str(exc)
        self._render_scope()
        self._render()
        if error:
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
        self.pending_boundaries.clear()
        self.capture_error = str(message)
        self.running = False
        if self.timer is not None:
            self.timer.stop()
        self._render_scope()
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)

    def _can_trial(self):
        return (self.session is not None and not self.capture_error and not self.pending_boundaries
                and not self.running and self.last_result is None and self.run_inputs is None
                and not self.session.case.is_selection and self.session.case.debugger_stack is None)

    def _run_default(self):
        if self._can_trial():
            self._trial()
        else:
            self._run()

    def _run(self):
        self.trial_remaining = None
        if self.running:
            self.running = False
            self.timer.stop()
            self._render()
            return
        self.running = True
        self.follow_internal = self.auto_include.isChecked()
        self._run_chunk()

    def _auto_run(self):
        self.trial_remaining = None
        self.auto_targets = []
        self.follow_internal = True
        self._expand_scope()

    def _expand_scope(self):
        target = internal_target(self.last_result)
        if target is None or target in self.auto_targets or len(self.auto_targets) >= AUTO_TARGETS:
            return False
        previous = self.auto_targets
        remaining = self.trial_remaining
        try:
            case = include_target(self.session.case, target)
            self.load(case, preserve_source=True)
            self.trial_remaining = remaining
        except (ValueError, RuntimeError, OSError) as error:
            self.running = False
            self._render()
            self.show_error(error)
            return True
        self.auto_targets = [*previous, target]
        self.follow_internal = self.running = True
        self._render()
        self.timer.start(0)
        return True

    def _run_chunk(self):
        remaining = self.trial_remaining
        reason = self._execute(TRACE_CHUNK if remaining is None else min(TRACE_CHUNK, remaining))
        if reason is None:
            return
        if remaining is not None:
            self.trial_remaining -= self.last_result["instructions_dispatched"]
            if self.trial_remaining <= 0 or reason == "timeout":
                self.running = False
        if reason in RESUME_AFTER_CHUNK and self.running:
            self.timer.start(0)
        elif self.running and self.follow_internal and self._expand_scope():
            return
        else:
            self.running = False
            self._render()
            if reason in ("returned", "range_end") and self.output_table.report:
                self.tabs.setCurrentWidget(self.output_table)

    def _execute(self, instructions):
        if self.last_result is None:
            self.tabs.setCurrentWidget(self.panel_layout.page)
        try:
            if self.recorder is None:
                case = self.session.case
                if self.session.extra:
                    case = replace(case, spans=case.spans + self.session.extra)
                self.recorder = TraceRecorder(case, decode=trace_decoder(case))
                self.outputs = RunOutputs(self.session, arguments=self.trace_arguments.isChecked())
            if self.initial_registers is None:
                self.initial_registers = self.session.read_trace_registers(self._tracked_names())
                self.recorder.initial_registers = self.initial_registers
            result = self.session.run(instructions, trace_limit=MAX_TRACE, inline_timeout=True,
                                      register_trace=self.register_filter or [],
                                      capture_arguments=self.trace_arguments.isChecked(),
                                      capture_stack=self.trace_stack.isChecked())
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
            for row in rows:
                self.outputs.observe(row)
            self.output_table.report = None
        except Exception as error:
            self.recorder.omitted += result["instructions_dispatched"]
            self.running = False
            self._render()
            self.show_error(f"写入 Trace 失败  {error}")
            return None
        self.trace.extend(rows)
        self.coverage.append(rows)
        self._render()
        return result["reason"]

    def _locate_output(self, sequence):
        self.tabs.setCurrentWidget(self.panel_layout.page)
        self.trace_browser.show_filter(f"#{sequence}")

    def _explain_output(self, event, read_index):
        from .ida_trace_values import ValueHistoryDialog

        dialog = ValueHistoryDialog(self.widget, self.recorder, event, read_index or None)
        dialog.exec()
        if dialog.pinned:
            self._pin_graph(dialog.pinned)
        elif dialog.destination is not None:
            self._locate_output(dialog.destination)
        dialog.deleteLater()

    def _reset(self):
        try:
            self.load(self.session.case, preserve_source=True)
        except Exception as error:
            self.show_error(error)

    def _trial(self):
        from .ida_inputs_dialog import example_inputs
        from .ida_signature import trial_signature

        case = self.session.case
        try:
            signature = trial_signature(case)
            if signature.status == "manual":
                self._edit_inputs(signature)
                return
            inputs = example_inputs(case, signature, self.session.checkpoints)
        except Exception as error:
            self.show_error(error)
            return
        self._apply_inputs(inputs, signature, run=True, trial=True)

    def _open_inputs(self):
        self._edit_inputs(self.input_signature)

    def _edit_inputs(self, signature):
        from .ida_inputs_dialog import InputsDialog, RunInputs

        case = self.session.case
        previous = self.run_inputs or RunInputs(checkpoints=self.session.checkpoints)
        dialog = InputsDialog(self.widget, case, previous, signature=signature)
        if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
            return
        self._apply_inputs(dialog.inputs, dialog.signature, run=dialog.run_after_apply)

    def _apply_inputs(self, inputs, signature, *, run, trial=False):
        source = self.session
        try:
            self._replace_session(source.case, inputs, signature=asdict(signature),
                                  stubs=source.stubs, syscalls=source.syscalls, controls=source)
            self.session.set_checkpoints(inputs.checkpoints)
        except Exception as error:
            self.show_error(error)
            return
        self.input_signature = signature
        self.using_examples = trial
        self._render_scope()
        if run:
            self.trial_remaining = TRIAL_INSTRUCTIONS if trial else None
            self.running = True
            self.follow_internal = self.auto_include.isChecked()
            self._run_chunk()
            return
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)
        self.footer.setText("已应用运行参数。运行或单步将从选定入口开始。")

    def _open_path_solver(self):
        from .ida_path_dialog import PathDialog

        dialog = PathDialog(self.widget, self.session.case, inputs=snapshot_config(self.session))
        dialog.exec()

    def _open_stubs(self):
        from .ida_stubs_dialog import StubsDialog

        dialog = StubsDialog(self.widget, self.session.stubs)
        if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
            return
        try:
            self._replace_session(self.session.case, self.run_inputs, signature=self.run_signature,
                                  stubs=dialog.stubs, syscalls=self.session.syscalls)
        except Exception as error:
            self.show_error(error)
            return
        self._render()
        self.footer.setText(f"已应用 {len(self.session.stubs)} 个外部调用桩。运行或单步将从选定入口开始。")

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

        dialog = AngrDialog(self.widget, self.session.case, inputs=snapshot_config(self.session))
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
        self.pending_boundaries.clear()
        self.capture_error = None
        self.from_pseudocode = False
        self.primary_code = {(span.start, span.end) for span in self.session.case.spans if span.kind == "code"}
        self._render_scope()
        self._render()
        self.tabs.setCurrentWidget(self.scope_page)

    def _open_verification(self):
        from .ida_verification_dialog import VerificationDialog

        VerificationDialog(self.widget, snapshot_config(self.session),
                           buffer_details=self._verification_buffer_details()).exec()

    def _open_batch_verification(self):
        from .ida_batch_verification_dialog import BatchVerificationDialog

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

        dialog = RegressionDialog(self.widget, self.session.case, inputs=snapshot_config(self.session))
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

    def _pin_graph(self, pin):
        from .ida_graph_dock import GraphDock

        if self.graph_dock is None:
            self.graph_dock = GraphDock(self)
        if "target" not in pin:
            pin["target"] = self._comparison_target(primary_only=False)
        self.graph_dock.show_graph(pin)

    def _open_trace_history(self):
        from .ida_trace_history import TraceHistoryDialog

        if self.trace_history is None:
            self.trace_history = TraceHistoryDialog(self.widget, _trace_table(), self.mono,
                                                    self._jump_assembly, self._jump_pseudocode)
            self.trace_history.pin_requested.connect(self._pin_graph)
        self.trace_history.show()
        self.trace_history.raise_()
        self.trace_history.activateWindow()
        self.trace_history.location.setFocus()
        self.trace_history.location.selectAll()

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
        if self.trace_browser.expand(row):
            return
        item = self.trace_table.item(row, 0)
        if item is not None:
            self._jump_assembly(int(item.text(), 16))

    def _jump_assembly(self, address):
        if not ida_segment.getseg(address):
            return False
        assembly = ida_kernwin.find_widget(self.disassembly_view or "IDA View-A")
        if assembly:
            ida_kernwin.activate_widget(assembly, True)
        return ida_kernwin.jumpto(address)

    def _jump_scope(self, row, _column):
        item = self.scope_table.item(row, 1)
        address = item.data(QtCore.Qt.ItemDataRole.UserRole) if item is not None else None
        if address is not None:
            ida_kernwin.jumpto(int(address, 16))

    def _show_execution(self):
        active = (self.execution_marks.isChecked() and not self.running
                  and not self.pending_boundaries and not self.capture_error)
        self.scope_highlight.set_execution(self.coverage if active else None)

    def _jump_event(self, event):
        self.coverage.focus(event, self.coverage.divergence)
        self._show_execution()
        self._jump_pseudocode(int(event["address"], 16))

    def show_line_trace(self, addresses):
        if not addresses:
            self.show_error("这行没有可单独定位的指令。请从汇编行查看。")
            return
        self.tabs.setCurrentWidget(self.panel_layout.page)
        self.trace_browser.show_addresses(addresses)
        self.footer.setText(f"已按本行的 {len(addresses)} 个指令地址筛选，保留原始序号。")

    def show_stack_trace(self, name, offset, size):
        from .trace_stack import stack_location

        if self.session.case.debugger_stack is not None:
            self.show_error("调试器快照不记录栈变量。可查看本行执行轨迹。")
            return
        if not self.trace_stack.isChecked():
            self.show_error("本次未记录仿真栈。重置后可在「工具 → 轨迹」开启并复跑。")
            return
        location = stack_location(offset)
        self.trace_browser.show_filter(f"{location}/{size}")
        self.tabs.setCurrentWidget(self.panel_layout.page)
        self.footer.setText(f"{name}  ·  {location}  ·  {size} B，栈槽可能被复用。")

    def show_variable_trace(self, name, register, argument):
        from .trace_source import parent_register

        if argument is not None:
            if not self.trace_arguments.isChecked():
                self.show_error("本次未记录参数访存。重置后可在「工具 → 轨迹」开启并复跑。")
                return
            self.trace_browser.show_filter(f"arg{argument}")
            note = f"{name}  ·  参数 {argument} 的初始缓冲区读写"
        elif register:
            tracked = parent_register(self.session.case.arch, register)
            if tracked not in self._tracked_names():
                self.show_error(f"本次没有记录 {tracked.upper()}。请核对「工具 → 轨迹 → 选择寄存器」。")
                return
            self.trace_browser.show_filter(register=tracked)
            initial = self.initial_registers.get(tracked, "未知")
            note = f"{name}  ·  {tracked.upper()} 初值 {initial}，变化可能含寄存器复用。"
        else:
            self.show_error(f"{name} 无法映射到单个存储位置。可查看本行执行轨迹。")
            return
        self.tabs.setCurrentWidget(self.panel_layout.page)
        self.footer.setText(note)

    def _jump_pseudocode(self, address):
        view = self._open_scope_pseudocode(address)
        if view and self.scope_highlight.show_pseudocode(view, address=address):
            self.footer.setText(f"已定位 {address:#x} 对应的伪代码。")
            return
        if self._jump_assembly(address):
            self.footer.setText(f"{address:#x} 没有可定位的伪代码行，已跳到汇编。")
        else:
            self.show_error(f"当前数据库无法定位指令 {address:#x}。")

    def _open_scope_pseudocode(self, address=None):
        import ida_hexrays

        address = self.session.case.start if address is None else address
        if not ida_funcs.get_func(address):
            return None
        entry = ida_funcs.get_func_start(address)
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
        direction = QtWidgets.QBoxLayout.Direction
        for layout in (self.status_layout, self.scope_summary):
            layout.setDirection(direction.LeftToRight if inline else direction.TopToBottom)
            layout.setSpacing(10 if inline else 3)
        self.status_layout.setStretch(1, int(inline))
        if inline:
            self.status_layout.addWidget(self.footer, 1)
        else:
            self.widget.layout().addWidget(self.footer)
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
        from .stubs import stubs_to_json

        config = snapshot_config(self.session)
        signature = self.run_signature or asdict(detect_signature(config.case))
        return export_config(config.case, args=config.args, registers=config.registers,
                             buffers=config.buffers, signature=signature, checkpoints=config.checkpoints,
                             stubs=stubs_to_json(config.stubs), syscalls=config.syscalls)

    def _comparison_target(self, *, primary_only=True):
        case = self.session.case
        spans = [{"start": hex(span.start), "end": hex(span.end), "sha256": sha256(span.data).hexdigest()}
                 for span in case.spans
                 if span.kind == "code" and (not primary_only or (span.start, span.end) in self.primary_code)]
        return {"arch": case.arch, "abi": case.abi, "start": hex(case.start), "end": hex(case.end),
                "capture_mode": "selection" if case.is_selection else "function", "code_ranges": spans}

    def _choose_comparisons(self, parent, *, multiple=False, compare_count=None):
        from .ida_comparison_dialog import ComparisonHistoryDialog

        dialog = ComparisonHistoryDialog(parent, self._comparison_target(), multiple=multiple,
                                         compare_count=compare_count)
        return list(dialog.selected.values()) if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted else []

    def _compare_runs(self, *, current):
        from .ida_comparison_dialog import TraceDifferenceDialog
        from .trace_query import create_trace_path

        count = 1 if current else 2
        selected = self._choose_comparisons(self.widget, multiple=not current, compare_count=count)
        if len(selected) != count:
            return
        snapshot = None
        try:
            if current:
                trace_id, path = create_trace_path()
                self._write_trace_snapshot(path)
                snapshot = path
                selected.append({"label": "本次运行", "trace_id": trace_id})
            dialog = TraceDifferenceDialog(self.widget, *selected)
            dialog.exec()
            if dialog.destination is not None:
                address, pseudo = dialog.destination
                if pseudo:
                    if current and dialog.report["evidence"]["code"]["status"] == "equal":
                        self.coverage.focus(divergence=dialog.flow_divergence, observations=dialog.observations)
                    else:
                        self.coverage.focus()
                    self._show_execution()
                    self._jump_pseudocode(address)
                elif not self._jump_assembly(address):
                    self.show_error(f"当前数据库无法定位指令 {address:#x}。")
        except (OSError, ValueError, RuntimeError) as error:
            self.show_error(f"轨迹对比失败。{error}")
        finally:
            if snapshot is not None:
                try:
                    snapshot.unlink(missing_ok=True)
                except OSError as error:
                    self.show_error(f"临时轨迹未清除。{error}")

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
                                                    checkpoints=saved.checkpoints), signature=saved.signature,
                              stubs=saved.stubs, syscalls=saved.syscalls)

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
        arguments = self.trace_arguments.isChecked() and bool(self.session.argument_buffers)
        return self.recorder.save(path, register_names=names, status=result["reason"],
                                  pc=result["pc"], detail=result["detail"],
                                  initial_registers=self.initial_registers,
                                  final_registers=self.session.read_trace_registers(names),
                                  stop_summary=result.get("stop"), provenance=provenance,
                                  recording={"mode": "registers", "memory": arguments, "arguments": arguments,
                                             "stack": self.trace_stack.isChecked()
                                             and self.session.case.debugger_stack is None})

    def _render(self):
        session = self.session
        pending = bool(self.pending_boundaries)
        available = session is not None and self.capture_error is None and not pending
        ready = available and session.reason in CONTINUABLE
        can_try = self._can_trial()
        self.raw_run_button.setVisible(can_try)
        self.caller_jump.setVisible(available and self.call_origin is not None and not self.running)
        self.run_button.setText("暂停" if self.running else "试运行" if can_try else "运行")
        self.run_button.setToolTip("识别签名，使用示例参数执行最多 10,000 条指令。" if can_try else "运行或暂停当前仿真。")
        self.run_button.setEnabled(ready or self.running)
        self.range_button.setEnabled(not self.running)
        self.cancel_range.setVisible(pending)
        self.pending_preview.setVisible(pending)
        self.tabs.setVisible(not pending)
        self.step_button.setEnabled(ready and not self.running)
        self.reset_button.setEnabled(available and not self.running)
        self.auto_include.setEnabled(not self.running)
        self.tabs.setTabEnabled(self.output_tab, bool(available and self.last_result and self.outputs and not self.running))
        self.inputs_button.setEnabled(available and not self.running)
        for action in (self.stubs_button, self.branches_button, self.model_button,
                       self.branch_solve_button, self.fuzz_button):
            action.setEnabled(available and not self.running)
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
        self.trace_arguments.setEnabled(available and self.last_result is None)
        self.trace_stack.setVisible(not available or self.session.case.debugger_stack is None)
        self.trace_stack.setEnabled(available and self.last_result is None)
        can_save_trace = bool(self.recorder and self.recorder.retained) and not self.running
        self.trace_save_button.setEnabled(can_save_trace)
        self.trace_copy_button.setEnabled(can_save_trace)
        self.keep_run.setEnabled(available and can_save_trace)
        self.compare_current.setEnabled(available and can_save_trace)
        self.compare_saved.setEnabled(available and not self.running)
        self.replay_run.setEnabled(available and not self.running)
        self.comparison_menu.setEnabled(not self.running)
        self.jump_button.setVisible(available and not self.running and self._stop_ea() is not None)
        target = self._target_ea() if available and not self.running else None
        self.include_button.setVisible(target is not None)
        self.auto_button.setVisible(target is not None and internal_target(self.last_result) is not None)
        stop = (self.last_result or {}).get("stop") or {}
        self.stub_shortcut.setVisible(available and not self.running and stop.get("reason") == "outside_code"
                                      and bool(stop.get("import")))
        self.footer.clear()
        self.footer.setToolTip("")
        if pending:
            self._show_pending_boundaries()
            return
        self.register_table.setRowCount(0)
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
        bounds = f"起 {case.start:#x}   止 {case.end:#x}" if case.is_selection else f"入口 {case.start:#x}"
        origin = f"   调用点 {self.call_origin:#x}" if self.call_origin is not None else ""
        self.scope.setText(f"{bounds}   {case.arch}{origin}")
        self.scope.setToolTip("终点指令不执行。完整函数可能包含多个不连续的代码区间。")
        result = self.last_result
        current = stop_address(result) if result and available and not self.running else None
        self.scope_highlight.set_current(current)
        self._show_execution()
        self.jump_button.setText("跳到分支" if result and outside_target(result) is not None else "跳到停点")
        if self.capture_error:
            title, detail = "新选区未载入", self.capture_error
        elif self.running:
            title, detail = "运行中", "执行轨迹正在写入磁盘。点击暂停可查看或保存。"
        elif result is None:
            title, detail = "已载入", "点「参数…」准备输入，或直接运行、单步。"
            if can_try:
                detail = ("试运行使用示例。点「参数…」可从调用点填入整数和缓冲区。" if case.arch == "x86_64"
                          else "试运行会自动识别参数并填入示例。点「参数…」可自行设置。")
            inputs = self.run_inputs
            if inputs is not None:
                detail = (f"已准备 {len(inputs.args)} 个参数、{len(inputs.registers)} 个初始寄存器"
                          f"和 {len(inputs.buffers)} 个缓冲区。")
                if self.call_origin is not None and inputs.args:
                    sizes = dict(inputs.pointer_buffer_sizes)
                    values = [f"{sizes[i]} B" if i in sizes else hex(v) for i, v in enumerate(inputs.args)]
                    detail = "参数  " + "  ·  ".join(values)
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
        names = [ida_name.get_ea_name(ea) or hex(ea) for ea in self.auto_targets]
        if names:
            summary = f"已自动纳入 {len(names)} 个函数"
            if len(self.auto_targets) >= AUTO_TARGETS and internal_target(result) is not None:
                summary += "（本次达到上限）"
            elif len("、".join(names)) <= 32:
                summary += "  " + "、".join(names)
            detail = f"{detail}  ·  {summary}"
        if self.using_examples:
            origin = "推测签名" if self.input_signature.status == "guessed" else "已知签名"
            title = f"试运行 · {title}"
            detail = f"{detail}  ·  {origin}，示例输入可在「参数…」修改。"
        elif self.call_origin is not None and self.input_signature.status == "guessed":
            title += " · 推测签名"
        self.status_title.setToolTip("\n".join(f"{ea:#x}  {name}" for ea, name in zip(self.auto_targets, names)))
        self.status_title.setText(title)
        self.status_detail.setText(detail)
        self.status_detail.setToolTip(detail)
        self._render_tables(session, result)
        if self.outputs and result and not self.running and self.output_table.report is None:
            report = self.outputs.report(session, result["stop"], total=self.total)
            if self.run_inputs:
                annotate_buffer_sizes(report, {i + 1: size for i, size in self.run_inputs.pointer_buffer_sizes})
            self.output_table.present(report, self.recorder)
            self.tabs.setTabToolTip(self.output_tab, f"参数缓冲区共改变 {report['changed_bytes']} 字节，点击序号定位轨迹。")
        if self.recorder and self.recorder.retained:
            text = f"已记录 {self.recorder.retained} 条指令。"
            if self.recorder.omitted:
                text += f"本次执行有 {self.recorder.omitted} 条未捕获。"
            self.footer.setText(text)

    def _render_scope(self):
        self.scope_table.setRowCount(0)
        self.boundary_preview.hide()
        if self.pending_boundaries:
            self.scope_highlight.set_execution(None)
            self.scope_highlight.set_spans((), **self.pending_boundaries)
            return
        if self.session is None:
            self.scope_highlight.clear()
            self.scope_note.setText("在反汇编中选中指令，然后按 Alt+Shift+U。")
            return
        case = self.session.case
        visible_spans = [span for span in case.spans if ida_segment.getseg(span.start)]
        function_entry = None if case.is_selection or not any(span.start == case.start for span in visible_spans) else case.start
        if self.capture_error:
            self.scope_highlight.clear()
            highlighting = False
        else:
            highlighting = self.scope_highlight.set_spans(
                visible_spans, function_entry=function_entry,
                start=case.start if ida_segment.getseg(case.start) else None,
                end=case.end if case.is_selection and ida_segment.getseg(case.end) else None,
                current=stop_address(self.last_result) if self.last_result and not self.running else None)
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
            self.boundary_preview.setText(self._boundary_text(case.start, case.end))
            self.boundary_preview.show()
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
                item.setToolTip(f"{name or kind}   {span.start:#x} – {span.end:#x}   {len(span.data):,} B")
                if column in (1, 2, 3):
                    item.setFont(self.mono)
                if column == 1 and in_idb and ida_segment.getseg(span.start):
                    item.setData(QtCore.Qt.ItemDataRole.UserRole, hex(span.start))
                self.scope_table.setItem(row, column, item)

    def _render_tables(self, session, result):
        self.trace_browser.sync(self.recorder, self.trace, self._tracked_names(), self.running)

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
