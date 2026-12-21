"""Browse observed values across repeated paths without running the guest again."""

from PySide6 import QtCore, QtWidgets

from .trace_loops import LoopPage, PAGE_ROUNDS
from .trace_source import parent_register
from .ida_trace_values import VALUE_STATUS_LABELS


def _accesses(item, kind):
    return "  ·  ".join(f"{a['location']} = {a.get('value', '?')}" for a in item["memory"]
                       if a["kind"] == kind) or "—"


class LoopDialog(QtWidgets.QDialog):
    def __init__(self, parent, recorder, group, *, last_graph=False):
        super().__init__(parent)
        self.recorder, self.group = recorder, group
        self.destination = self.report = self.pinned = None
        self.setWindowTitle(f"循环归纳  ·  {group['iterations']:,} 轮 × {group['period']} 条指令")
        self.resize(870, 510)
        root = QtWidgets.QVBoxLayout(self)
        bar = QtWidgets.QHBoxLayout()
        self.target = QtWidgets.QComboBox()
        self.target.setMinimumContentsLength(12)
        self.target.setSizeAdjustPolicy(QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.target.setToolTip("切换轮内指令，逐轮核对该指令的执行结果")
        self.target.currentIndexChanged.connect(self._describe)
        bar.addWidget(QtWidgets.QLabel("轮内指令"))
        bar.addWidget(self.target, 1)
        self.previous = QtWidgets.QPushButton("上一页")
        self.following = QtWidgets.QPushButton("下一页")
        self.last = QtWidgets.QPushButton("选中末轮")
        self.last.clicked.connect(self._last_round)
        self.first = QtWidgets.QSpinBox()
        self.first.setRange(1, group["iterations"])
        self.first.setPrefix("从第 ")
        self.first.setSuffix(f" / {group['iterations']} 轮")
        self.first.setKeyboardTracking(False)
        if last_graph:
            self.first.setValue(max(1, group["iterations"] - PAGE_ROUNDS + 1))
        self.first.valueChanged.connect(self._load)
        self.previous.clicked.connect(lambda: self.first.setValue(max(1, self.first.value() - PAGE_ROUNDS)))
        self.following.clicked.connect(lambda: self.first.setValue(self.report["next_round"]))
        for control in (self.previous, self.first, self.following, self.last):
            bar.addWidget(control)
        root.addLayout(bar)
        self.formula = QtWidgets.QPlainTextEdit()
        self.formula.setReadOnly(True)
        self.formula.setFixedHeight(self.formula.fontMetrics().lineSpacing() * 2 + 16)
        root.addWidget(self.formula)
        self.summary = QtWidgets.QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
        root.addWidget(self.summary)
        self.table = QtWidgets.QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["轮次", "序号", "入口 → 结束", "读取", "写入", "指令结果"])
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setMaximumSectionSize(270)
        for column in (3, 4):
            header.setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.currentCellChanged.connect(self._detail)
        self.table.cellDoubleClicked.connect(self._jump)
        root.addWidget(self.table, 1)
        self.details = QtWidgets.QLabel()
        self.details.setWordWrap(True)
        self.details.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
        root.addWidget(self.details)
        footer = QtWidgets.QHBoxLayout()
        self.register = QtWidgets.QComboBox()
        self.register.setToolTip("选择要对照的寄存器，显示每轮入口与结束值")
        self.register.currentIndexChanged.connect(self._register_column)
        footer.addWidget(QtWidgets.QLabel("对照寄存器"))
        footer.addWidget(self.register)
        footer.addStretch()
        self.chain_button = QtWidgets.QPushButton("跨轮追踪")
        self.chain_button.clicked.connect(self._chain)
        footer.addWidget(self.chain_button)
        self.graph_button = QtWidgets.QPushButton("数据流图")
        self.graph_button.clicked.connect(self._graph)
        footer.addWidget(self.graph_button)
        self.locate = QtWidgets.QPushButton("查看本轮指令")
        self.locate.clicked.connect(self._jump)
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.reject)
        footer.addWidget(self.locate)
        footer.addWidget(close)
        root.addLayout(footer)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        self._load()
        self.select_last = self.open_graph = last_graph

    def _last_round(self):
        last = self.group["iterations"]
        if self.report and self.page.last == last:
            self.table.setCurrentCell(last - self.page.first, 0)
            self.table.scrollToBottom()
        else:
            self.first.setValue(max(1, last - PAGE_ROUNDS + 1))
            self.select_last = True

    def _load(self):
        self.timer.stop()
        self.select_last = self.open_graph = False
        self.report = None
        self.target.setEnabled(False)
        self.previous.setEnabled(self.first.value() > 1)
        self.following.setEnabled(False)
        self.locate.setEnabled(False)
        self.chain_button.setEnabled(False)
        self.graph_button.setEnabled(False)
        self.table.setRowCount(0)
        self.formula.clear()
        self.summary.setText("正在核对各轮轨迹…")
        self.details.clear()
        self.page = LoopPage(self.group["sequence"], self.group["period"], self.group["iterations"], self.first.value())
        self.scan = self.recorder.search_batches(first_sequence=self.page.start, last_sequence=self.page.end)
        self.timer.start(0)

    def _advance(self):
        try:
            batch = next(self.scan, None)
        except (OSError, ValueError) as error:
            self.summary.setText(f"读取轨迹失败。{error}")
            return
        if batch is not None:
            self.page.rows.extend(row for _, row in batch)
            self.timer.start(0)
            return
        self._describe()
        if self.open_graph:
            self.open_graph = False
            if self.graph_button.isEnabled():
                self._graph()
            elif self.report:
                self.summary.setText("此轨迹缺少可追溯的整数运算，已定位末轮。")

    def _describe(self):
        selected = max(0, self.table.currentRow())
        try:
            self.report = self.page.describe(self.recorder.initial_registers, self.recorder.case.arch,
                                             self.target.currentData())
        except ValueError as error:
            self.summary.setText(str(error))
            return
        report = self.report
        if self.select_last:
            selected = len(report["rounds"]) - 1
            self.select_last = False
        with QtCore.QSignalBlocker(self.target):
            self.target.clear()
            for t in report["targets"]:
                self.target.addItem(f"{t['offset']}   {t['pc']}   {t['instruction']}", t["offset"])
            self.target.setCurrentIndex(self.target.findData(report["target_offset"]))
            self.target.setEnabled(bool(report["targets"]))
        self.following.setEnabled(report["next_round"] is not None)
        steps = report["register_steps"]
        names = list(report["rounds"][0]["registers"])
        feedback = report["next_entry_matches"]
        preferred = self.register.currentData()
        if preferred not in names:
            preferred = (parent_register(self.recorder.case.arch, feedback[0]) if feedback
                         else next(iter(steps), names[0] if names else None))
        with QtCore.QSignalBlocker(self.register):
            self.register.clear()
            for name in names:
                self.register.addItem(name.upper(), name)
            self.register.setCurrentIndex(self.register.findData(preferred))
            self.register.setEnabled(bool(names))
        entries = [f"{k.upper()} {v:+#x}" for k, v in steps.items()]
        if feedback:
            entries.insert(0, f"本轮结果等于下一轮 {feedback[0].upper()} 入口值")
        for stream in report["streams"]:
            if stream["stride"] is not None:
                kind = "读" if stream["kind"] == "read" else "写"
                entries.append(f"{kind} {stream['first']} 每轮 {stream['stride']:+d} B")
        text = f"第 {report['first_round']}–{report['last_round']} 轮  ·  公式吻合 {report['matched']}/{len(report['rounds'])}"
        if len(report["formulas"]) > 1:
            text += f"（{len(report['formulas'])} 种公式）"
        omitted = sum(row["memory_omitted"] for row in report["rounds"])
        if omitted:
            text += f"  ·  本页省略 {omitted} 次访存"
        if entries:
            text += "  ·  " + "，".join(entries[:4])
        self.summary.setText(text)
        self.summary.setToolTip("仅统计本页。寄存器步长为每轮结束值减入口值。\n" + "\n".join(entries))
        self.table.setRowCount(0)
        self.table.setRowCount(len(report["rounds"]))
        for i, item in enumerate(report["rounds"]):
            out = item["output"]
            values = [str(item["round"]), f"#{out['sequence']}", "", _accesses(item, "read"),
                      _accesses(item, "write"), out["value"] or "—"]
            for j, value in enumerate(values):
                cell = QtWidgets.QTableWidgetItem(value)
                cell.setToolTip(value)
                self.table.setItem(i, j, cell)
        self._register_column()
        self.table.setCurrentCell(selected, 0)
        if not selected:
            self.table.scrollToTop()
        elif selected == len(report["rounds"]) - 1:
            self.table.scrollToBottom()
        else:
            self.table.scrollToItem(self.table.item(selected, 0))

    def _register_column(self):
        name = self.register.currentData()
        self.table.setColumnHidden(2, not name)
        if name and self.report:
            self.table.horizontalHeaderItem(2).setText(f"{name.upper()}  入口 → 结束")
            for i, row in enumerate(self.report["rounds"]):
                self.table.item(i, 2).setText(" → ".join(row["registers"][name]))

    def _detail(self):
        i = self.table.currentRow()
        self.locate.setEnabled(self.report is not None and i >= 0)
        self.chain_button.setEnabled(False)
        self.graph_button.setEnabled(False)
        if not self.locate.isEnabled():
            return
        row = self.report["rounds"][i]
        out = row["output"]
        self.chain_button.setEnabled(bool(out.get("bindings")))
        self.chain_button.setToolTip("查找上一轮对寄存器或内存的写入" if self.chain_button.isEnabled()
                                     else "需要能核对寄存器或内存输入的结果")
        available = self.page.can_graph()
        self.graph_button.setEnabled(available)
        self.graph_button.setToolTip("查看本轮结果的输入和中间值" if available else "需要可追溯的 x86 或 x64 整数指令")
        if "formula" in out:
            formula = self.report["formulas"][out["formula"]]
            self.formula.setPlainText(f"第 {row['round']} 轮  ·  {formula['bits']} 位  ·  {formula['text']}")
        else:
            reason = VALUE_STATUS_LABELS.get(out["reason"], "缺少可用的计算记录")
            self.formula.setPlainText(f"第 {row['round']} 轮无法核对公式  ·  {reason}")
        labels = []
        for b in out.get("bindings", ()):
            position = b["source"] if "sequence" in b else "轮初"
            if b["offset"]:
                position += f" + {b['offset']:#x}"
            labels.append(f"{b['name']} = {b['value']}（{position}）")
        if row["memory_omitted"]:
            labels.append(f"省略 {row['memory_omitted']} 次访存")
        self.details.setText("    ".join(labels) or "双击一行查看该轮的原始指令。")

    def _chain(self):
        from .ida_trace_chain import ChainDialog

        number = self.report["rounds"][self.table.currentRow()]["round"]
        dialog = ChainDialog(self, self.recorder, self.page, self.report, number)
        dialog.exec()
        if dialog.destination:
            self.destination = dialog.destination
            self.accept()
        dialog.deleteLater()

    def _graph(self):
        from .ida_loop_graph import LoopGraphDialog

        number = self.report["rounds"][self.table.currentRow()]["round"]
        dialog = LoopGraphDialog(self, self.recorder, self.page, self.report, number)
        dialog.exec()
        self.table.setCurrentCell(dialog.number.value() - self.page.first, 0)
        if dialog.pinned:
            self.pinned = dialog.pinned
            self.accept()
        elif dialog.destination:
            self.destination = dialog.destination
            self.accept()
        dialog.deleteLater()

    def _jump(self):
        if self.locate.isEnabled():
            row = self.report["rounds"][self.table.currentRow()]
            self.destination = row["round"], self.report["target_offset"]
            self.accept()

    def done(self, result):
        self.timer.stop()
        self.scan = None
        super().done(result)
