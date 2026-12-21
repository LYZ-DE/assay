"""Modeless, read-only history for traces saved by IDA or MCP."""

from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path

from PySide6 import QtCore, QtWidgets

from .case import MAX_IMAGE
from .ida_capture import _architecture, _image_bytes
from .ida_trace_browser import TraceBrowser
from .trace_query import open_saved_trace


def _matches_idb(target, address):
    """Check just the code span being visited. A trace may belong to a different IDB."""
    if _architecture() != (target["arch"], target["abi"]):
        return False
    for span in target["code_ranges"]:
        start, end = int(span["start"], 16), int(span["end"], 16)
        if start <= address < end and span["sha256"] and end - start <= MAX_IMAGE:
            data = _image_bytes(start, end - start)
            return data is not None and sha256(data).hexdigest() == span["sha256"]
    return False


class TraceHistoryDialog(QtWidgets.QDialog):
    pin_requested = QtCore.Signal(object)

    def __init__(self, parent, table, mono, assembly, pseudo):
        super().__init__(parent)
        self.setWindowTitle("历史轨迹  ·  只读")
        self.resize(960, 550)
        self.files = ExitStack()
        self.assembly, self.pseudo = assembly, pseudo
        root = QtWidgets.QVBoxLayout(self)
        bar = QtWidgets.QHBoxLayout()
        self.location = QtWidgets.QLineEdit()
        self.location.setPlaceholderText("粘贴轨迹 ID 或 .trace 文件路径，按回车打开")
        self.location.setClearButtonEnabled(True)
        self.location.returnPressed.connect(self._open)
        bar.addWidget(self.location, 1)
        for text, callback in (("打开", self._open), ("选择文件…", self._browse)):
            button = QtWidgets.QPushButton(text)
            button.clicked.connect(callback)
            bar.addWidget(button)
        root.addLayout(bar)
        self.summary = QtWidgets.QLabel("打开已保存的轨迹，可查看循环和数据来源。当前仿真会保持原状。")
        self.summary.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        status = QtWidgets.QHBoxLayout()
        status.addWidget(self.summary, 1)
        self.compare = QtWidgets.QPushButton("逐轮对比…")
        self.compare.setToolTip("将所选循环与另一份文件或轨迹 ID 对齐，查看首次出现差异的轮次")
        self.compare.clicked.connect(self._compare)
        self.compare.hide()
        status.addWidget(self.compare)
        self.last_graph = QtWidgets.QPushButton("末轮数据流图")
        self.last_graph.setToolTip("直接查看所选循环的最后一轮。缺少运算记录时显示归纳表。")
        self.last_graph.clicked.connect(lambda: self.browser.open_loop(last_graph=True))
        self.last_graph.hide()
        status.addWidget(self.last_graph)
        root.addLayout(status)
        self.message = QtWidgets.QLabel()
        self.message.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.message.setWordWrap(True)
        self.message.hide()
        root.addWidget(self.message)
        self.page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(self.page)
        layout.setContentsMargins(0, 0, 0, 0)
        self.table = table
        table.setParent(self.page)
        layout.addWidget(table)
        self.browser = TraceBrowser(self.page, table, mono, self._show_pseudo, (), self._show_assembly)
        self.browser.pin_requested.connect(self._pin)
        table.currentCellChanged.connect(self._selection)
        table.cellDoubleClicked.connect(self._activate)
        root.addWidget(self.page, 1)
        for button in self.findChildren(QtWidgets.QPushButton):
            button.setAutoDefault(False)

    def _browse(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "打开历史轨迹", "", "Assay 轨迹 (*.trace);;所有文件 (*)")
        if path:
            self.location.setText(path)
            self._open()

    def _error(self, text):
        self.message.setText(text)
        self.message.show()

    def _open(self):
        source = self.location.text().strip().strip('"')
        if not source:
            self._error("请选择 .trace 文件或输入轨迹 ID。")
            return
        with ExitStack() as pending:
            try:
                trace = pending.enter_context(open_saved_trace(source))
            except (OSError, ValueError) as error:
                self._error(f"打开失败  ·  {error}")
                return
            self.browser.clear()
            self.files.close()
            self.files = pending.pop_all()
        self.message.hide()
        meta = trace.summary
        self.setWindowTitle(f"历史轨迹  ·  {Path(source).name}  ·  只读")
        self.summary.setToolTip(source)
        reason = meta["stop"]["reason"]
        stop = {"returned": "函数已返回", "range_end": "已到达终点"}.get(reason, reason)
        text = (f"{trace.case.name}    {meta['case']['start']}    {trace.case.arch} / {trace.case.abi}"
                f"    ·    {trace.retained:,} 条指令    ·    {stop}")
        if trace.omitted:
            text += f"    ·    {trace.omitted:,} 条未记录"
        self.summary.setText(text)
        self.browser.sync(trace, None, meta["register_names"], False)
        self.table.setFocus()

    def _selection(self):
        row = self.table.currentRow()
        event = self.browser.visible[row] if 0 <= row < len(self.browser.visible) else {}
        count = event.get("iterations")
        self.compare.setVisible(bool(count))
        self.last_graph.setVisible(bool(count))
        if count:
            self.last_graph.setText(f"第 {count:,} 轮数据流图")

    def _compare(self):
        from .ida_loop_compare import LoopCompareDialog

        group = self.browser.visible[self.table.currentRow()]
        dialog = LoopCompareDialog(self, self.browser.recorder, group, self.summary.toolTip())
        dialog.exec()
        if dialog.pinned:
            self._pin(dialog.pinned)
        elif dialog.destination:
            address, pseudo = dialog.destination
            self._navigate(address, self.pseudo if pseudo else self.assembly)
        dialog.deleteLater()

    def _pin(self, pin):
        self.hide()
        self.pin_requested.emit(dict(pin, target=self.browser.recorder.summary["case"],
                                     source=self.summary.toolTip(), snapshot=self.browser.recorder.snapshot))

    def _activate(self, row, column):
        if not self.browser.expand(row) and 0 <= row < len(self.browser.visible):
            self._show_assembly(int(self.browser.visible[row]["address"], 16))

    def _show_assembly(self, address):
        self._navigate(address, self.assembly)

    def _show_pseudo(self, event):
        self._navigate(int(event["address"], 16), self.pseudo)

    def _navigate(self, address, jump):
        try:
            if not _matches_idb(self.browser.recorder.summary["case"], address):
                self._error(f"无法确认 {address:#x} 的代码与当前数据库一致，已保留在轨迹中。")
                return
        except (ValueError, RuntimeError, OverflowError) as error:
            self._error(str(error))
            return
        self.message.hide()
        jump(address)

    def done(self, result):
        self.browser.clear()
        self.files.close()
        self.summary.setText("按回车重新打开，或选择另一份轨迹。")
        self.summary.setToolTip("")
        self.setWindowTitle("历史轨迹  ·  只读")
        self.message.hide()
        super().done(result)
