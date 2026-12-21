"""Inspect one recorded read and navigate to its previous writes."""

from PySide6 import QtCore, QtWidgets

from .trace_source import ReadSource, reads
from .trace_stack import stack_location


_STATUS = {
    "match": "字节一致", "mismatch": "字节不一致", "value_unavailable": "未记录值",
    "gap": "记录有缺口", "no_write_seen": "未见此前写入",
}


class ReadSourceDialog(QtWidgets.QDialog):
    def __init__(self, parent, recorder, event):
        super().__init__(parent)
        self.setWindowTitle(f"读取来源 · 第 {event['sequence']:,} 条指令")
        self.resize(660, 285)
        self.trace_event, self.recorder = event, recorder
        self.destination = None
        self.pinned = None
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        root = QtWidgets.QVBoxLayout(self)
        self.access = QtWidgets.QComboBox()
        for access in reads(event):
            target = access["address"]
            if "argument" in access:
                target = f"参数 {access['argument']} + {access['offset']:#x}   [{target}]"
            elif "stack_offset" in access:
                target = f"{stack_location(access['stack_offset'])}   [{target}]"
            self.access.addItem(f"读取 {target}    {access['size']} B    {access.get('value', '未记录值')}")
        root.addWidget(self.access)
        self.table = QtWidgets.QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["字节偏移", "读取字节", "写入字节", "核对", "最近记录的写入"])
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.currentCellChanged.connect(self._select)
        self.table.cellDoubleClicked.connect(self._jump)
        root.addWidget(self.table)
        self.note = QtWidgets.QLabel()
        self.note.setWordWrap(True)
        root.addWidget(self.note)
        buttons = QtWidgets.QDialogButtonBox()
        if recorder.case.arch in ("x86", "x86_64"):
            self.history = buttons.addButton("计算过程", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
            self.history.clicked.connect(self._history)
        self.locate = buttons.addButton("查看写入指令", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        buttons.addButton("关闭", QtWidgets.QDialogButtonBox.ButtonRole.RejectRole)
        self.locate.clicked.connect(self._jump)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)
        self.access.currentIndexChanged.connect(self._start)
        self._start()

    def _history(self):
        from .ida_trace_values import ValueHistoryDialog

        dialog = ValueHistoryDialog(self, self.recorder, self.trace_event, self.access.currentIndex() + 1)
        dialog.exec()
        if dialog.pinned:
            self.pinned = dialog.pinned
            self.accept()
        elif dialog.destination is not None:
            self.destination = dialog.destination
            self.accept()
        dialog.deleteLater()

    def _start(self):
        self.table.setRowCount(0)
        self.locate.setEnabled(False)
        self.source = ReadSource(self.trace_event, self.access.currentIndex() + 1)
        self.scan = self.recorder.search_batches(last_sequence=self.trace_event["sequence"])
        self.note.setText("正在核对写入记录…")
        self.timer.start(0)

    def _advance(self):
        try:
            batch = next(self.scan, None)
        except (OSError, ValueError) as error:
            self.note.setText(f"读取轨迹失败。{error}")
            return
        if batch is not None:
            for _, row in batch:
                self.source.observe(row)
            self.note.setText(f"已核对至第 {self.source.expected - 1:,} 条")
            self.timer.start(0)
            return
        report = self.source.report(self.trace_event["sequence"])
        self.fragments = report["fragments"]
        self.table.setRowCount(len(self.fragments))
        selection = None
        for i, fragment in enumerate(self.fragments):
            start = fragment["offset"]
            span = f"+{start:#x}"
            if fragment["size"] > 1:
                span += f" – +{start + fragment['size'] - 1:#x}"
            writer = fragment["writer"]
            location = "—"
            if writer:
                if selection is None:
                    selection = i
                location = f"#{writer['sequence']}   {writer['pc']}  {writer['disassembly']}"
            for j, text in enumerate((span, fragment["read_hex"], fragment["written_hex"],
                                      _STATUS[fragment["status"]], location)):
                item = QtWidgets.QTableWidgetItem(text or "—")
                item.setToolTip(item.text())
                self.table.setItem(i, j, item)
        if selection is not None:
            self.table.setCurrentCell(selection, 0)
        gap = f"第 {report['gap_sequence']} 条附近记录不完整。" if report["gap_sequence"] else ""
        self.note.setText(gap + "字节按内存地址递增排列。只核对已记录的访问，未见写入时无法确认来源。")

    def _select(self):
        i = self.table.currentRow()
        self.locate.setEnabled(i >= 0 and bool(self.fragments[i]["writer"]))

    def _jump(self):
        if self.locate.isEnabled():
            self.destination = self.fragments[self.table.currentRow()]["writer"]["sequence"]
            self.accept()

    def done(self, result):
        self.timer.stop()
        self.scan = None
        super().done(result)
