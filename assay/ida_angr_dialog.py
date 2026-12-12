"""Native IDA dialog for executing a case with an automatic angr call frame."""

from dataclasses import replace

import ida_kernwin
import ida_lines
import ida_segment
from PySide6 import QtCore, QtGui, QtWidgets

from .angr_runner import command, environment_notes, request, response, symbolic_demo_request, symbolic_path_request
from .case import number
from .ida_present import describe, stop_address
from .stubs import stubs_to_json
from .symbolic_demo import PATH_AVOIDS, PATH_GOALS


DIALOG_STYLE = """
    QPushButton[assayRole="primary"]:enabled {
        background-color: #226568;
        color: #ffffff;
        border: 2px solid transparent;
        border-radius: 4px;
        padding: 5px 13px;
    }
    QPushButton[assayRole="primary"]:hover:enabled { background-color: #195659; }
    QPushButton[assayRole="primary"]:focus:enabled { border-color: #a9e4e6; }
    QLabel[assayRole="status"] {
        background-color: palette(base);
        border-left: 3px solid #559b9d;
        padding: 6px 9px;
    }
"""


def _label(text, *, title=False):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    if title:
        font = label.font()
        font.setBold(True)
        if font.pointSizeF() > 0:
            font.setPointSizeF(font.pointSizeF() + 2)
        label.setFont(font)
        label.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def _button(text, name, handler, *, primary=False):
    button = QtWidgets.QPushButton(text)
    button.setObjectName(name)
    button.setProperty("assayRole", "primary" if primary else "secondary")
    button.setMinimumHeight(28)
    button.setAutoDefault(primary)
    button.clicked.connect(handler)
    return button


def _result_area(layout, status, placeholder=""):
    summary = _label(status)
    summary.setProperty("assayRole", "status")
    summary.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
    output = QtWidgets.QPlainTextEdit()
    output.setReadOnly(True)
    output.setTabChangesFocus(True)
    output.setPlaceholderText(placeholder)
    output.setLineWrapMode(QtWidgets.QPlainTextEdit.LineWrapMode.NoWrap)
    output.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
    layout.addWidget(summary)
    layout.addWidget(output, 1)
    return summary, output


class AngrDialog(QtWidgets.QDialog):
    def __init__(self, parent, case, *, inputs=None):
        super().__init__(parent)
        self.case = case
        self.inputs = inputs
        self.stubs = stubs_to_json(getattr(inputs, "stubs", ()))
        self.result = None
        self.concrete_result = None
        self.timed_out = False
        self.closing = False
        self.mode = "concrete"
        self.setWindowTitle("用 angr 运行")
        self.setStyleSheet(DIALOG_STYLE)
        self.resize(700, 420)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        self.tabs = QtWidgets.QStackedWidget()
        self.tabs.setObjectName("assayAngrTabs")
        self.concrete_page = QtWidgets.QWidget()
        self.demo_page = QtWidgets.QWidget()
        self.tabs.addWidget(self.concrete_page)
        self.tabs.addWidget(self.demo_page)
        layout.addWidget(self.tabs, 1)
        self.concrete_summary, self.concrete_output = self._setup_concrete_page()
        self.demo_summary, self.demo_output = self._setup_demo_page()
        self.summary, self.output = self.concrete_summary, self.concrete_output
        footer = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close |
                                           QtWidgets.QDialogButtonBox.StandardButton.Help)
        close_button = footer.button(QtWidgets.QDialogButtonBox.StandardButton.Close)
        close_button.setText("关闭")
        close_button.setAutoDefault(False)
        self.help_button = footer.button(QtWidgets.QDialogButtonBox.StandardButton.Help)
        self.help_button.setObjectName("assayAngrHelp")
        self.help_button.setAutoDefault(False)
        self.help_button.setToolTip("F1")
        help_shortcut = QtGui.QShortcut(QtGui.QKeySequence("F1"), self)
        help_shortcut.activated.connect(self._toggle_help)
        footer.helpRequested.connect(self._toggle_help)
        footer.rejected.connect(self.reject)
        layout.addWidget(footer)
        self.tabs.currentChanged.connect(self._page_changed)
        self._page_changed(0)

        self.process = QtCore.QProcess(self)
        self.process.started.connect(self._send)
        self.process.finished.connect(self._finished)
        self.process.errorOccurred.connect(self._process_error)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._timeout)

    def _setup_concrete_page(self):
        layout = QtWidgets.QVBoxLayout(self.concrete_page)
        layout.setContentsMargins(0, 0, 0, 2)
        layout.setSpacing(9)
        layout.addWidget(_label(self.case.name or "选定代码范围", title=True))
        layout.addWidget(_label(f"入口 {self.case.start:#x}   调用约定 {self.case.abi}"))
        form = QtWidgets.QFormLayout()
        self.arguments = QtWidgets.QLineEdit()
        if self.inputs is not None:
            self.arguments.setText(", ".join(hex(value) for value in self.inputs.args))
        self.arguments.setReadOnly(self.case.debugger_stack is not None)
        form.addRow("&参数（逗号分隔）", self.arguments)
        if self.inputs is not None and (self.inputs.registers or self.inputs.buffers or self.stubs):
            form.addRow(_label(f"已带入 {len(self.inputs.registers)} 个初始寄存器、"
                               f"{len(self.inputs.buffers)} 个缓冲区、{len(self.stubs)} 个外部调用桩。"))
        for message in environment_notes(self.inputs).get("environment_warnings", ()):
            form.addRow(_label(message))
        self.limit = QtWidgets.QSpinBox()
        self.limit.setRange(1, 10_000)
        self.limit.setValue(1024)
        self.limit.setMaximumWidth(120)
        form.addRow("最多执行&指令", self.limit)
        layout.addLayout(form)
        actions = QtWidgets.QHBoxLayout()
        self.run_button = _button("执行选定代码", "assayAngrExecute", self._run, primary=True)
        self.jump_button = _button("跳转到停止位置", "assayAngrJump", self._jump)
        self.jump_button.setEnabled(False)
        self.jump_button.hide()
        actions.addWidget(self.run_button)
        actions.addWidget(self.jump_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        return _result_area(layout, "等待执行")

    def _setup_demo_page(self):
        layout = QtWidgets.QVBoxLayout(self.demo_page)
        layout.setContentsMargins(0, 0, 0, 2)
        layout.setSpacing(9)
        layout.addWidget(_label("执行时填写用逗号分隔的整数参数。angr 按调用约定布置栈和返回地址。"))
        layout.addWidget(_label("内置限幅函数 min(x, 255)", title=True))
        layout.addWidget(_label("选择要到达或避开的分支，求得一组输入后用同一个函数复跑。"))
        form = QtWidgets.QFormLayout()
        self.path_goal = QtWidgets.QComboBox()
        self.path_goal.setObjectName("assayAngrPathGoal")
        self.path_avoid = QtWidgets.QComboBox()
        self.path_avoid.setObjectName("assayAngrPathAvoid")
        for selector in (self.path_goal, self.path_avoid):
            selector.setMaximumWidth(300)
        for goal, label in PATH_GOALS.items():
            self.path_goal.addItem(label, goal)
        for branch, label in PATH_AVOIDS.items():
            self.path_avoid.addItem(label, branch)
        form.addRow("&目标位置", self.path_goal)
        form.addRow("&避开分支", self.path_avoid)
        layout.addLayout(form)
        actions = QtWidgets.QHBoxLayout()
        self.path_button = _button("求解并复跑", "assayAngrPathSolve", self._solve_path, primary=True)
        self.demo_button = _button("符号执行自检", "assayAngrSymbolicDemo", self._demo)
        self.demo_button.setToolTip("检查内置函数的全部分支并验证复跑结果")
        actions.addWidget(self.path_button)
        actions.addWidget(self.demo_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        return _result_area(layout, "可试试目标「函数返回」，并避开「保留原值」。",
                            "求解后可在这里查看输入和复跑结果。")

    def _page_changed(self, index):
        showing_help = index == 1
        self.help_button.setText("返回执行" if showing_help else "帮助")
        self.run_button.setDefault(not showing_help)
        self.path_button.setDefault(showing_help)
        first_field = self.path_goal if showing_help else self.arguments
        first_field.setFocus()

    def _toggle_help(self):
        self.tabs.setCurrentIndex(1 if self.tabs.currentIndex() == 0 else 0)

    def _run(self):
        try:
            raw = self.arguments.text().strip()
            args = [number(value.strip()) for value in raw.split(",")] if raw else []
        except ValueError as error:
            self.summary = self.concrete_summary
            self.output = self.concrete_output
            self.concrete_summary.setText(str(error))
            return
        case = self.case
        registers = None
        if self.inputs is not None:
            case = replace(case, spans=case.spans + self.inputs.buffers)
            registers = self.inputs.registers
        payload = request(case, args=args, registers=registers, instructions=self.limit.value(), register_trace=[],
                          stubs=self.stubs)
        self._start(payload, mode="concrete")

    def _demo(self):
        self._start(symbolic_demo_request(), mode="self_test")

    def _solve_path(self):
        self._start(symbolic_path_request(goal=self.path_goal.currentData(), avoid=self.path_avoid.currentData()),
                    mode="path")

    def _start(self, payload, *, mode):
        if self.process.state() != QtCore.QProcess.ProcessState.NotRunning:
            return
        concrete = mode == "concrete"
        self.summary, self.output = ((self.concrete_summary, self.concrete_output) if concrete
                                     else (self.demo_summary, self.demo_output))
        try:
            program, arguments, directory = command()
        except (ValueError, OSError) as error:
            self.summary.setText(str(error))
            return
        self.payload = payload
        self.mode = mode
        self._set_ready(False)
        if concrete:
            self.concrete_result = None
            self.jump_button.setEnabled(False)
            self.jump_button.hide()
        self.summary.setText("正在执行选定代码…" if concrete else "正在对内置函数求解并复跑…")
        self.output.clear()
        self.result = None
        self.timed_out = False
        self.process.setWorkingDirectory(str(directory))
        self.timer.start(20_000)
        self.process.start(program, arguments)

    def _set_ready(self, enabled):
        self.run_button.setEnabled(enabled)
        self.arguments.setEnabled(enabled)
        self.limit.setEnabled(enabled)
        self.demo_button.setEnabled(enabled)
        self.path_goal.setEnabled(enabled)
        self.path_avoid.setEnabled(enabled)
        self.path_button.setEnabled(enabled)

    def _send(self):
        self.process.write(self.payload)
        self.process.closeWriteChannel()

    def _finished(self, _code, _status):
        self.timer.stop()
        if self.closing:
            return
        self._set_ready(True)
        if self.timed_out:
            self.summary.setText("angr 工作进程在 20 秒内没有返回，已停止。")
            return
        try:
            self.result = response(bytes(self.process.readAllStandardOutput()), bytes(self.process.readAllStandardError()))
        except RuntimeError as error:
            self.summary.setText(str(error))
            return
        if self.mode == "self_test":
            self._show_demo(self.result)
            return
        if self.mode == "path":
            self._show_path(self.result)
            return
        self.concrete_result = self.result
        title, detail = describe(self.result)
        self.summary.setText(f"{title}  {detail}")
        can_jump = bool(ida_segment.getseg(stop_address(self.result)))
        self.jump_button.setEnabled(can_jump)
        self.jump_button.setVisible(can_jump)
        lines = ["初始状态 " + "  ".join(f"{name.upper()}={value}" for name, value in self.result["initial_frame"].items())]
        omitted = self.result["register_trace_events_omitted"]
        if omitted:
            lines.append(f"显示最近的指令，省略前 {omitted} 条。")
        for row in self.result["register_trace"]:
            assembly = ida_lines.generate_disasm_line(int(row["address"], 16), ida_lines.GENDSM_REMOVE_TAGS) or ""
            changes = ", ".join(f"{name.upper()} {value['before']} → {value['after']}"
                                for name, value in row["changes"].items())
            lines.append(f"{row['address']}  {assembly.strip()}  →  {row['next_pc']}  {changes}")
        self.output.setPlainText("\n".join(lines))

    def _show_demo(self, result):
        status = "通过" if result["status"] == "passed" else "未通过"
        self.summary.setText(f"符号执行自检{status}  {result['fixture_label']}")
        lines = []
        for path in result["paths"]:
            bounds, model, replay = path["input_range"], path["model"], path["replay"]
            match = "一致" if replay["match"] else "不一致"
            lines.extend([
                f"{path['branch']}  输入区间 {bounds['min']}–{bounds['max']}",
                f"输入 {model['arg']}  符号返回 {model['return_value']}  具体复跑 {replay['return_value']}（{match}）",
                "",
            ])
        lines.extend(result["errors"])
        self.output.setPlainText("\n".join(lines).rstrip())

    def _show_path(self, result):
        descriptions = {"found": "已找到路径，具体复跑一致", "no_path": "没有满足条件的路径", "failed": "求解或复跑失败"}
        self.summary.setText(descriptions[result["status"]])
        lines = []
        if result["model"]:
            lines.extend([
                f"求解输入  {result['model']['arg']}",
                f"求解路径  {PATH_GOALS.get(result['branch'], '未识别')}，预期返回 {result['model']['return_value']}",
            ])
        if result["replay"]:
            replay = result["replay"]
            lines.append(f"具体复跑  {PATH_GOALS.get(replay['branch'], '未识别')}，返回 {replay['return_value'] or '—'}")
        if lines:
            lines.append("")
        lines.extend([
            f"起点  {result['fixture_label']} 的函数入口",
            f"目标  {PATH_GOALS[result['goal']]}",
            f"避开  {PATH_AVOIDS[result['avoid']]}",
        ])
        lines.extend(result["errors"])
        self.output.setPlainText("\n".join(lines))

    def _process_error(self, error):
        if not self.closing and error == QtCore.QProcess.ProcessError.FailedToStart:
            self.timer.stop()
            self._set_ready(True)
            self.summary.setText(f"无法启动 angr 工作进程。{self.process.errorString()}")

    def _timeout(self):
        self.timed_out = True
        self.process.kill()

    def _jump(self):
        if self.concrete_result is not None:
            ida_kernwin.jumpto(stop_address(self.concrete_result))

    def done(self, result):
        self.closing = True
        self.timer.stop()
        if self.process.state() != QtCore.QProcess.ProcessState.NotRunning:
            self.process.kill()
            self.process.waitForFinished(1000)
        super().done(result)
