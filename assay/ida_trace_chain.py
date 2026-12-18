"""Browse observed loop inputs without blocking IDA on long traces."""

from PySide6 import QtCore, QtWidgets

from .ida_trace_values import VALUE_STATUS_LABELS
from .trace_chain import chain_sources, chain_window, describe_chain

Qt = QtCore.Qt
_REASONS = {
    **VALUE_STATUS_LABELS,
    "group_start": "已到折叠组首轮",
    "no_register_write": "上一轮没有写入该寄存器",
    "independent_write": "该写入不再使用所选输入",
    "not_an_input": "该结果未使用所选输入",
    "alias_write": "上一轮写入的寄存器范围不同",
    "multiple_inputs": "请选择要追踪的寄存器或内存读取",
    "ambiguous_read": "无法确定单次读取",
    "split_write": "读取范围由多段字节组成",
    "local_write": "来自本轮写入",
    "width_mismatch": "读写范围不同",
    "no_write_seen": "上一轮未见相应写入",
}


class ChainModel(QtCore.QAbstractTableModel):
    headers = ("轮次", "入口值", "其他操作数", "结果", "结果指令", "入口来自")

    def __init__(self, parent):
        super().__init__(parent)
        self.rows = []

    def rowCount(self, parent=QtCore.QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QtCore.QModelIndex()):
        return len(self.headers)

    def headerData(self, section, orientation, role):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.headers[section]

    def data(self, index, role):
        if not index.isValid() or role not in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return None
        row = self.rows[index.row()]
        writer = row.get("writer")
        source = f"第 {writer['round']} 轮  #{writer['sequence']}" if writer else "—"
        return (str(row["round"]), row.get("entry", "—"), row["others"], row["value"] or "—",
                f"#{row['sequence']}   {row['instruction']}", source)[index.column()]

    def clear(self):
        self.beginResetModel()
        self.rows.clear()
        self.endResetModel()

    def append(self, report):
        rows = report["rows"]
        if not rows:
            return
        self.beginInsertRows(QtCore.QModelIndex(), len(self.rows), len(self.rows) + len(rows) - 1)
        for row in rows:
            operands = []
            for b in row.get("bindings", ()):
                if b["name"] == report["register"] or (
                        "read" in row and b.get("sequence") == row["read"]["sequence"]):
                    continue
                name = b["source"] + (f"+{b['offset']:#x}" if b["offset"] else "")
                operands.append(f"{name} = {b['value']}")
            self.rows.append(dict(row, others="   ·   ".join(operands) or "—"))
        self.endInsertRows()


class ChainDialog(QtWidgets.QDialog):
    def __init__(self, parent, recorder, page, report, number, preferred=None):
        super().__init__(parent)
        self.destination = None
        self.recorder, self.page, self.number = recorder, page, number
        self.offset = report["target_offset"]
        self.setWindowTitle(f"跨轮追踪   ·   从第 {number} 轮回看")
        self.resize(900, 520)
        root = QtWidgets.QVBoxLayout(self)
        bar = QtWidgets.QHBoxLayout()
        bar.addWidget(QtWidgets.QLabel("追踪来源"))
        self.register = QtWidgets.QComboBox()
        output = report["rounds"][number - page.first]["output"]
        inputs, memory, default = chain_sources(page.rounds, number, output)
        if default is None:
            self.register.addItem("请选择", None)
        for name in inputs:
            self.register.addItem(name.upper(), name)
        for read in memory:
            label = read.get("location", "读取")
            self.register.addItem(f"{label}   ·   第 {read['offset']} 条", read["offset"])
        select = self.register.findData(preferred) if preferred is not None else -1
        self.register.setCurrentIndex(select if select >= 0 else self.register.findData(default))
        self.register.setMinimumContentsLength(5)
        bar.addWidget(self.register)
        self.status = QtWidgets.QLabel()
        self.status.setWordWrap(True)
        bar.addWidget(self.status, 1)
        self.pause = QtWidgets.QPushButton("暂停")
        self.pause.setCheckable(True)
        self.pause.toggled.connect(self._pause)
        bar.addWidget(self.pause)
        root.addLayout(bar)
        self.table = QtWidgets.QTableView()
        self.model = ChainModel(self.table)
        self.table.setModel(self.model)
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        for col, width in enumerate((64, 92, 0, 92, 195, 146)):
            if width:
                self.table.setColumnWidth(col, width)
            else:
                self.table.horizontalHeader().setSectionResizeMode(col, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.selectionModel().currentChanged.connect(self._detail)
        self.table.doubleClicked.connect(lambda idx: self._jump("assembly", idx.column() == 5))
        root.addWidget(self.table, 1)
        self.detail = QtWidgets.QLabel()
        self.detail.setTextFormat(Qt.TextFormat.PlainText)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.detail.setWordWrap(True)
        root.addWidget(self.detail)
        footer = QtWidgets.QHBoxLayout()
        self.oldest = QtWidgets.QPushButton("最早一轮")
        self.reader = QtWidgets.QPushButton("定位读取")
        self.writer = QtWidgets.QPushButton("定位入口写入")
        self.assembly = QtWidgets.QPushButton("定位结果")
        self.pseudo = QtWidgets.QPushButton("F5 伪代码")
        self.pseudo.setShortcut(Qt.Key.Key_F5)
        close = QtWidgets.QPushButton("返回")
        for button, slot in ((self.oldest, lambda: self.table.setCurrentIndex(self.model.index(len(self.model.rows)-1, 0))),
                             (self.reader, lambda: self._jump("assembly", read=True)),
                             (self.writer, lambda: self._jump("assembly", True)),
                             (self.assembly, lambda: self._jump("assembly")),
                             (self.pseudo, lambda: self._jump("pseudo")), (close, self.reject)):
            footer.addWidget(button)
            button.clicked.connect(slot)
            if button is self.oldest:
                footer.addStretch()
        root.addLayout(footer)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        self.register.currentIndexChanged.connect(self._restart)
        self._restart()

    def _restart(self):
        self.timer.stop()
        self.scan = None
        self.model.clear()
        self._detail()
        self.pause.setChecked(False)
        self.pause.setEnabled(bool(self.register.currentData()))
        if not self.register.currentData():
            self.status.setText(_REASONS["multiple_inputs"])
            return
        self.status.setText("正在核对入口写入…")
        self._load(self.number, self.offset)

    def _load(self, end_round, target_offset):
        self.target = target_offset
        self.window = chain_window(self.page.sequence, self.page.period, self.page.iterations, end_round)
        self.scan = self.recorder.search_batches(first_sequence=self.window.start, last_sequence=self.window.end)
        self.timer.start(0)

    def _pause(self, paused):
        self.pause.setText("继续" if paused else "暂停")
        if paused:
            self.timer.stop()
        elif self.scan is not None:
            self.timer.start(0)

    def _advance(self):
        try:
            batch = next(self.scan, None)
            if batch is not None:
                self.window.rows.extend(row for _, row in batch)
                self.timer.start(0)
                return
            source = self.register.currentData()
            selector = {"memory_offset": source} if isinstance(source, int) else {"register": source}
            report = describe_chain(self.window, self.recorder.initial_registers, self.recorder.case.arch,
                                    self.target, **selector)
        except (OSError, ValueError) as error:
            self.status.setText(f"追踪中断。{error}")
            self.pause.setEnabled(False)
            return
        self.model.append(report)
        if not self.table.currentIndex().isValid():
            self.table.setCurrentIndex(self.model.index(0, 0))
        last = self.model.rows[-1]
        text = f"第 {self.number} → {last['round']} 轮   ·   已查看 {len(self.model.rows):,} 轮"
        if report["continuation"]:
            self.status.setText(text)
            next_page = report["continuation"]
            self._load(next_page["end_round"], next_page["target_offset"])
        else:
            self.pause.setEnabled(False)
            if "blocked_round" in report:
                text += f"   ·   第 {report['blocked_round']} 轮"
                if "blocked_sequence" in report:
                    text += f" #{report['blocked_sequence']}"
            self.status.setText(text + "   ·   " + _REASONS.get(report["reason"], "无法继续核对"))

    def _detail(self):
        index = self.table.currentIndex()
        row = self.model.rows[index.row()] if index.isValid() and self.model.rows else None
        self.oldest.setEnabled(bool(row))
        self.reader.setVisible(bool(row and "read" in row))
        self.writer.setEnabled(bool(row and "writer" in row))
        self.assembly.setEnabled(bool(row))
        self.pseudo.setEnabled(bool(row))
        if not row:
            self.detail.clear()
            return
        text = row["formula"]["text"] if "formula" in row else _REASONS.get(row["reason"], "无法核对")
        details = [f"第 {row['round']} 轮   ·   {text}   →   {row['value'] or '未记录'}",
                   f"#{row['sequence']}   ·   {row['pc']}    {row['instruction']}"]
        if "read" in row:
            read = row["read"]
            if row.get("bindings"):
                details[0] += "     ·     " + "    ".join(
                    f"{b['name']} = {b['value']}" for b in row["bindings"])
            if "location" in read:
                details.append(f"读取 #{read['sequence']}   ·   {read['location']}   ·   "
                               f"{read['address']}   ·   {read['size']} B   =   {read['value']}")
            for part in read.get("fragments", []):
                writer = part["writer"]
                source = f"#{writer['sequence']}" if writer else "未见写入"
                details.append(f"+{part['offset']} / {part['size']} B   ·   {source}   ·   "
                               f"写 {part['written_hex'] or '—'}    读 {part['read_hex'] or '—'}")
        self.detail.setText("\n".join(details))

    def _jump(self, mode, writer=False, read=False):
        index = self.table.currentIndex()
        if index.isValid():
            row = self.model.rows[index.row()]
            if read and "read" in row:
                self.destination = row["round"], row["read"]["offset"], mode
                self.accept()
                return
            if writer:
                row = row.get("writer")
            if row:
                self.destination = row["round"], row["offset"], mode
                self.accept()

    def done(self, result):
        self.timer.stop()
        self.scan = None
        super().done(result)
