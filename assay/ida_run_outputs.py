"""IDA's result page for a concrete run. No replay or trace-wide scan is needed."""

from PySide6 import QtCore, QtGui, QtWidgets

from .ida_flow_style import palette
from .trace_values import has_output
from .trace_source import reads

Qt = QtCore.Qt


class OutputTable(QtWidgets.QTableWidget):
    locate = QtCore.Signal(int)
    explain = QtCore.Signal(object, int)

    def __init__(self, mono):
        super().__init__(0, 4)
        self.mono = mono
        self.setObjectName("assayOutputs")
        self.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setMinimumHeight(58)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(self.fontMetrics().height() + 11)
        header = self.horizontalHeader()
        header.hide()
        mode = QtWidgets.QHeaderView.ResizeMode
        header.setSectionResizeMode(mode.ResizeToContents)
        header.setSectionResizeMode(1, mode.Fixed)
        self.cellDoubleClicked.connect(self._activate)
        self.report = None

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit_values()

    def _fit_values(self):
        if self.report is None:
            return
        space = self.viewport().width() - sum(self.columnWidth(c) for c in (0, 2, 3))
        self.setColumnWidth(1, max(64, min(space - 2, self.value_width)))

    def _button(self, row, column, label, tooltip, callback):
        button = QtWidgets.QPushButton(label)
        button.setToolTip(tooltip)
        button.setFlat(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setStyleSheet("QPushButton {min-width: 0; padding: 2px 8px; border: none; color: "
                             + self.colors["op"] + ";} QPushButton:hover {background: "
                             + self.colors["selection"] + ";}")
        button.clicked.connect(callback)
        self.setCellWidget(row, column, button)

    def _row(self, label, text, tone, seq=None, *, read=False, note="", explain=True):
        row = self.rowCount()
        self.insertRow(row)
        for col, value in enumerate((label, text)):
            item = QtWidgets.QTableWidgetItem(value)
            if col == 0:
                item.setForeground(QtGui.QColor(self.colors[tone]))
            else:
                item.setFont(self.mono)
                self.value_width = max(self.value_width, QtGui.QFontMetrics(self.mono).horizontalAdvance(value) + 26)
            item.setToolTip(f"{label}    {text}\n{note}".strip())
            self.setItem(row, col, item)
        if seq:
            self._button(row, 2, f"#{seq}", "在执行轨迹中查看原始指令", lambda: self.locate.emit(seq))
            if explain and self.recorder.case.arch in ("x86", "x86_64"):
                self._button(row, 3, "读取来源" if read else "计算过程",
                             "从已记录的读取或写入展开计算过程",
                             lambda: self._open(seq, read))
        if note:
            item = QtWidgets.QTableWidgetItem(note)
            item.setToolTip(note)
            self.setItem(row, 3, item)

    def _activate(self, row, column):
        button = self.cellWidget(row, 3) or self.cellWidget(row, 2)
        if button:
            button.click()

    def _open(self, seq, read):
        for batch in self.recorder.search_batches(first_sequence=seq, last_sequence=seq):
            for _, event in batch:
                if read:
                    index = next((i for i, access in enumerate(reads(event), 1)
                                  if access.get("argument") == read), None)
                    if index:
                        self.explain.emit(event, index)
                        return
                elif has_output(event):
                    self.explain.emit(event, 0)
                    return
        self.locate.emit(seq)

    def reset_run(self):
        self.report = self.recorder = None
        self.setRowCount(0)

    def present(self, report, recorder):
        self.reset_run()
        self.value_width = 155
        self.report, self.recorder = report, recorder
        self.colors = palette(self)
        returned = report["return"]
        if returned:
            change = returned.get("evidence") == "last_change"
            note = "最后变化" if change else "" if returned.get("sequence") else "未定位写入"
            self._row("返回 · " + returned["register"].upper(), returned["value"], "output",
                      returned.get("sequence"), note=note, explain=not change)
        else:
            self._row("尚未返回", "仅展示截至停点的变化", "mute")
        for diff in report["changes"]:
            label = f"参数 {diff['argument']} +{diff['offset']:#x}"
            suffix = "…" if diff["truncated"] else ""
            text = f"{diff['before_hex']}{suffix}  →  {diff['after_hex']}{suffix}   ·   {diff['size']} B"
            note = "" if diff["sequence"] else "未定位写入"
            self._row(label, text, "memory", diff["sequence"], note=note)
        if report["omitted_ranges"]:
            self._row("其余变化", f"另有 {report['omitted_ranges']} 段未展开", "memory")
        for arg in report["inputs"]:
            label = f"参数 {arg['index']} · " + (arg.get("register") or f"SP+{arg['stack_offset']:#x}")
            text = arg["value"]
            if "size" in arg:
                activity = (f"读 {arg['reads']}  写 {arg['writes']}" if "reads" in arg else "未记录读写")
                size = f"映射 {arg['size']} B"
                if "buffer_size" in arg:
                    size = f"{arg['buffer_size']} B，{size}"
                text = f"{activity}   ·   改变 {arg['changed_bytes']} B   ·   {text}  ({size})"
            self._row(label, text, "input", arg.get("first_read"), read=arg["index"])
        if not report["inputs"]:
            self._row("输入", "未配置位置参数", "mute")
        self._fit_values()
