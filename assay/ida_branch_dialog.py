"""Configure watched, asserted and forced branches, and solve for the other side of one."""

from concurrent.futures import ThreadPoolExecutor

from PySide6 import QtCore, QtWidgets

from .branches import observed_branches
from .case import number
from .model_solver import solve_branch
from .models import list_models, parse_model
from .run_config import load_config


def _addresses(text):
    return [number(item) for item in text.split() if item.strip()]


def _pairs(text):
    pairs = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            pairs[number(parts[0])] = number(parts[1])
        elif parts:
            raise ValueError(f"无法解析这一行：{line}")
    return pairs


class BranchDialog(QtWidgets.QDialog):
    """Edit the branch observations, assertions and forced sides of the current session."""

    def __init__(self, parent, session, rows=()):
        super().__init__(parent)
        self.session = session
        self.setWindowTitle("分支")
        self.resize(760, 520)
        layout = QtWidgets.QVBoxLayout(self)
        note = QtWidgets.QLabel(
            "观察会记录分支的实际走向；断言在走向不符时以 branch_mismatch 停机；"
            "强制直接跳到指定地址，用来在不求解的情况下查看另一侧。"
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        self.candidates = QtWidgets.QListWidget()
        self.found = observed_branches(session.case, rows)
        for address, taken, other in self.found:
            self.candidates.addItem(f"{address:#x}    当前 {taken:#x}    另一侧 {other:#x}")
        self.candidates.setMaximumHeight(140)
        layout.addWidget(self.candidates)
        actions = QtWidgets.QHBoxLayout()
        for label, slot in (("加入观察", self._add_watch), ("断言另一侧", self._add_assertion),
                            ("强制另一侧", self._add_forced)):
            button = QtWidgets.QPushButton(label)
            button.clicked.connect(slot)
            actions.addWidget(button)
        actions.addStretch()
        layout.addLayout(actions)
        self.watch = self._editor("观察地址，每行一个", layout)
        self.assertions = self._editor("断言，每行「地址 必须到达的地址」", layout)
        self.forced = self._editor("强制，每行「地址 跳转到的地址」", layout)
        self.message = QtWidgets.QLabel()
        self.message.setWordWrap(True)
        layout.addWidget(self.message)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok
                                             | QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._apply)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.watch.setPlainText("\n".join(hex(address) for address in sorted(session.watched_branches)))
        self.assertions.setPlainText("\n".join(f"{hex(a)} {hex(t)}"
                                               for a, t in sorted(session.branch_assertions.items())))
        self.forced.setPlainText("\n".join(f"{hex(a)} {hex(t)}"
                                           for a, t in sorted(session.forced_branches.items())))

    def _editor(self, label, layout):
        layout.addWidget(QtWidgets.QLabel(label))
        editor = QtWidgets.QPlainTextEdit()
        editor.setMaximumHeight(80)
        layout.addWidget(editor)
        return editor

    def _selected(self):
        row = self.candidates.currentRow()
        if not 0 <= row < len(self.found):
            return None
        return self.found[row]

    def _append(self, editor, text):
        editor.setPlainText((editor.toPlainText() + "\n" + text).strip())

    def _add_watch(self):
        selected = self._selected()
        if selected:
            self._append(self.watch, hex(selected[0]))

    def _add_assertion(self):
        selected = self._selected()
        if selected:
            self._append(self.assertions, f"{hex(selected[0])} {hex(selected[2])}")

    def _add_forced(self):
        selected = self._selected()
        if selected:
            self._append(self.forced, f"{hex(selected[0])} {hex(selected[2])}")

    def _apply(self):
        try:
            self.session.set_watched_branches(_addresses(self.watch.toPlainText()))
            self.session.set_branch_assertions(_pairs(self.assertions.toPlainText()))
            self.session.set_forced_branches(_pairs(self.forced.toPlainText()))
        except ValueError as error:
            self.message.setText(str(error))
            return
        self.accept()


class BranchSolveDialog(QtWidgets.QDialog):
    """Solve the declared fields so that one branch takes its other side."""

    def __init__(self, parent, config_id, rows=()):
        super().__init__(parent)
        self.config = load_config(config_id)
        self.future = None
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.setWindowTitle("按分支求解")
        self.resize(860, 580)
        layout = QtWidgets.QVBoxLayout(self)
        note = QtWidgets.QLabel(
            "先用基线运行确定该分支当前走哪一侧，再求到达另一侧且不经过当前侧的输入，"
            f"最后复跑核对。当前目标为运行配置 {config_id[:8]}。"
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        form = QtWidgets.QFormLayout()
        self.address = QtWidgets.QLineEdit()
        self.other = QtWidgets.QLineEdit()
        self.other.setPlaceholderText("留空则自动解码另一侧")
        form.addRow("分支地址", self.address)
        form.addRow("另一侧地址", self.other)
        layout.addLayout(form)
        self.candidates = QtWidgets.QListWidget()
        self.found = observed_branches(self.config.case, rows)
        for address, taken, other in self.found:
            self.candidates.addItem(f"{address:#x}    当前 {taken:#x}    另一侧 {other:#x}")
        self.candidates.setMaximumHeight(120)
        self.candidates.currentRowChanged.connect(self._picked)
        layout.addWidget(self.candidates)
        self.models = QtWidgets.QListWidget()
        self.entries = list_models()
        for entry in self.entries:
            self.models.addItem(f"{entry['name']}   {entry['model_id'][:8]}")
        self.models.setMaximumHeight(90)
        layout.addWidget(self.models)
        self.editor = QtWidgets.QPlainTextEdit()
        self.editor.setPlaceholderText('{"name": "模型名", "fields": [{"name": "key", "address": "0x...", '
                                       '"type": "u8"}], "find": "0x..."}')
        layout.addWidget(self.editor)
        actions = QtWidgets.QHBoxLayout()
        solve = QtWidgets.QPushButton("求解并验证")
        solve.clicked.connect(self._solve)
        actions.addWidget(solve)
        actions.addStretch()
        layout.addLayout(actions)
        self.output = QtWidgets.QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self._poll)

    def closeEvent(self, event):
        self.timer.stop()
        self.pool.shutdown(wait=False)
        super().closeEvent(event)

    def _picked(self, row):
        if 0 <= row < len(self.found):
            self.address.setText(hex(self.found[row][0]))

    def _model(self):
        row = self.models.currentRow()
        if 0 <= row < len(self.entries):
            from .models import load_model

            return load_model(self.entries[row]["model_id"])
        import json

        return parse_model(json.loads(self.editor.toPlainText() or "{}"),
                           case=self.config.case, buffers=self.config.buffers)

    def _solve(self):
        if self.future is not None and not self.future.done():
            return
        try:
            address = number(self.address.text())
            other = self.other.text().strip()
            model = self._model()
        except (ValueError, KeyError) as error:
            self.output.setPlainText(str(error))
            return
        self.output.setPlainText("正在求解并复跑候选…")
        self.future = self.pool.submit(solve_branch, self.config, model, address,
                                       other=number(other) if other else None)
        self.timer.start(200)

    def _poll(self):
        if self.future is None or not self.future.done():
            return
        self.timer.stop()
        try:
            report = self.future.result()
        except Exception as error:  # the solver or the replay could not run
            self.output.setPlainText(f"求解失败：{error}")
            return
        self.output.setPlainText(render_branch_report(report))


def render_branch_report(report: dict) -> str:
    branch = report.get("branch", {})
    lines = [f"状态 {report['status']}"]
    if report.get("detail"):
        lines.append(report["detail"])
    lines.append(f"分支 {branch.get('address')}  当前 {branch.get('taken')}  另一侧 {branch.get('other')}")
    if branch.get("sides"):
        lines.append(f"两侧  直落 {branch['sides']['fallthrough']}  跳转 {branch['sides']['target']}")
    for item in report.get("candidate") or []:
        lines.append(f"候选 {item['name']}  {item['address']}  {item['hex']}")
    diagnostics = report.get("diagnostics") or {}
    for field in diagnostics.get("fields", []):
        lines.append(f"字段 {field['name']} 影响分支 {len(field['branches'])} 个")
    if diagnostics.get("unused_fields"):
        lines.append(f"未影响任何分支的字段：{', '.join(diagnostics['unused_fields'])}")
    replay = report.get("replay")
    if replay and replay.get("observed"):
        lines.append(f"复跑走向 {replay['observed']['actual']}  匹配 {replay['observed']['matched']}")
    for item in report.get("differences") or []:
        lines.append(f"差异 {item}")
    return "\n".join(lines)
