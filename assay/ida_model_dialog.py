"""Inspect saved computation models and solve one against the current target."""

import json
from concurrent.futures import ThreadPoolExecutor

from PySide6 import QtCore, QtWidgets

from .model_solver import solve_model
from .models import list_models, parse_model, save_model
from .run_config import load_config


_STATUS_LABELS = {
    "verified": "已验证候选：复跑到达目标",
    "candidate_pending": "待复跑候选：复跑未确认，差异见下",
    "no_solution": "模型无解",
    "missing_state": "缺少状态或模型",
    "budget_exhausted": "预算耗尽",
    "blocked": "搜索受阻",
}


class ModelDialog(QtWidgets.QDialog):
    """View, save and solve the explicit models shared with MCP."""

    def __init__(self, parent, config_id):
        super().__init__(parent)
        self.config_id = config_id
        self.config = load_config(config_id)
        self.entries = []
        self.future = None
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.setWindowTitle("计算模型")
        self.resize(880, 580)
        layout = QtWidgets.QVBoxLayout(self)
        note = QtWidgets.QLabel(
            "模型声明待求解字段、目标地址、避开地址和附加条件。求解后把候选字节交给固定输入验证复跑，"
            f"当前目标为运行配置 {config_id[:8]}。"
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        body = QtWidgets.QHBoxLayout()
        self.list = QtWidgets.QListWidget()
        self.list.currentRowChanged.connect(self._selected)
        body.addWidget(self.list, 1)
        self.editor = QtWidgets.QPlainTextEdit()
        self.editor.setPlaceholderText('{"name": "模型名", "fields": [{"name": "key", "address": "0x...", '
                                       '"type": "u8"}], "find": "0x..."}')
        body.addWidget(self.editor, 2)
        layout.addLayout(body)
        actions = QtWidgets.QHBoxLayout()
        refresh = QtWidgets.QPushButton("刷新")
        save = QtWidgets.QPushButton("保存模型")
        solve = QtWidgets.QPushButton("求解并验证")
        refresh.clicked.connect(self._refresh)
        save.clicked.connect(self._save)
        solve.clicked.connect(self._solve)
        for button in (refresh, save, solve):
            actions.addWidget(button)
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
        self._refresh()

    def closeEvent(self, event):
        self.timer.stop()
        self.pool.shutdown(wait=False)
        super().closeEvent(event)

    def _refresh(self):
        self.entries = list_models()
        self.list.clear()
        for entry in self.entries:
            self.list.addItem(f"{entry['name']}   {entry['model_id'][:8]}")

    def _selected(self, row):
        if 0 <= row < len(self.entries):
            entry = {key: value for key, value in self.entries[row].items() if key != "model_id"}
            self.editor.setPlainText(json.dumps(entry, indent=2, ensure_ascii=False))

    def _document(self):
        return parse_model(json.loads(self.editor.toPlainText() or "{}"),
                           case=self.config.case, buffers=self.config.buffers)

    def _save(self):
        try:
            model = self._document()
        except (ValueError, json.JSONDecodeError) as error:
            self.output.setPlainText(str(error))
            return
        model_id = save_model(model)
        self.output.setPlainText(f"已保存模型 {model.name}，ID {model_id}")
        self._refresh()

    def _solve(self):
        if self.future is not None and not self.future.done():
            return
        try:
            model = self._document()
        except (ValueError, json.JSONDecodeError) as error:
            self.output.setPlainText(str(error))
            return
        self.output.setPlainText("正在求解并复跑候选…")
        self.future = self.pool.submit(solve_model, self.config, model)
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
        self.output.setPlainText(_render(report))


def _render(report: dict) -> str:
    lines = [_STATUS_LABELS.get(report["status"], report["status"])]
    if report.get("detail"):
        lines.append(report["detail"])
    for item in report.get("candidate") or []:
        lines.append(f"候选 {item['name']}  {item['address']}  {item['hex']}")
    solver = report.get("solver") or {}
    search = solver.get("search") or {}
    if search:
        lines.append(f"搜索 {search.get('status')}  调度 {search.get('dispatched')}  "
                     f"剩余 {search.get('remaining', 0)}")
        for item in search.get("blocked", []):
            lines.append(f"  受阻 {item.get('pc', '')}  {item['reason']}  {item.get('detail', '')}")
    replay = report.get("replay")
    if replay:
        stop = replay["stop"]
        lines.append(f"复跑 {replay['status']}  停点 {stop['reason']}  {stop.get('instruction_pc', stop.get('pc'))}")
    for item in report.get("differences") or []:
        lines.append(f"差异 {item}")
    return "\n".join(lines)
