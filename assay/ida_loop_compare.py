"""Inspect corresponding reads, writes and register results in two saved loops."""

from contextlib import ExitStack
from pathlib import Path

from PySide6 import QtCore, QtGui, QtWidgets

from .ida_flow_style import font, palette
from .ida_loop_graph import GraphView
from .trace_loop_compare import LoopComparison
from .trace_query import open_saved_trace
from .trace_source import parent_register

Qt = QtCore.Qt
KINDS = {"read": "读取", "write": "写入", "register": "寄存器"}
REASONS = {"no_matching_group": "未找到入口与每轮指令数一致的折叠循环。",
           "unverified_code": "两份轨迹的代码范围或内容无法核对，请选择相同代码的另一次记录。",
           "incompatible_target": "两份轨迹的架构或调用约定不同。"}


def _label(text=""):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


class LoopCompareDialog(QtWidgets.QDialog):
    def __init__(self, parent, left, group, source):
        super().__init__(parent)
        self.setWindowTitle("逐轮对比")
        self.resize(830, 100)
        self.left, self.group = left, group
        self.files = ExitStack()
        self.destination = self.job = self.pinned = None
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        self.colors = palette(self)
        root = QtWidgets.QVBoxLayout(self)
        root.setSpacing(9)
        bar = QtWidgets.QHBoxLayout()
        a = _label(f"A   {left.case.name}   ·   #{group['sequence']}   ·   {group['iterations']:,} 轮")
        a.setToolTip(source)
        a.setStyleSheet(f"color: {self.colors['op']}")
        bar.addWidget(a)
        bar.addSpacing(16)
        b = _label("B")
        b.setStyleSheet(f"color: {self.colors['memory']}")
        bar.addWidget(b)
        self.location = QtWidgets.QLineEdit()
        self.location.setPlaceholderText("另一份轨迹 ID 或 .trace 文件路径")
        self.location.returnPressed.connect(self._open)
        bar.addWidget(self.location, 1)
        for text, slot in (("选择文件…", self._browse), ("对比", self._open)):
            button = QtWidgets.QPushButton(text)
            button.clicked.connect(slot)
            bar.addWidget(button)
        root.addLayout(bar)
        self.summary = _label("选择另一份轨迹，按相对入口地址和每轮指令数查找对应循环。")
        self.summary.setFont(font(15, True))
        self.summary.setWordWrap(True)
        root.addWidget(self.summary)
        self.picker = QtWidgets.QComboBox()
        self.picker.activated.connect(self._picked)
        self.picker.hide()
        root.addWidget(self.picker)
        self.result = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(self.result)
        layout.setContentsMargins(0, 0, 0, 0)
        nav = QtWidgets.QHBoxLayout()
        self.number = QtWidgets.QSpinBox()
        self.number.setPrefix("第 ")
        self.number.setKeyboardTracking(False)
        self.number.valueChanged.connect(self._select_round)
        nav.addWidget(self.number)
        self.first = QtWidgets.QPushButton("首处差异")
        self.first.clicked.connect(self._first)
        nav.addWidget(self.first)
        self.changed = QtWidgets.QCheckBox("仅看差异")
        self.changed.toggled.connect(self._populate)
        nav.addWidget(self.changed)
        self.description = _label()
        nav.addWidget(self.description, 1)
        layout.addLayout(nav)
        self.view = GraphView(self)
        self.view.selected.connect(self._node)
        self.view.activated.connect(self._jump_node)
        layout.addWidget(self.view, 3)
        self.table = QtWidgets.QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["轮内", "类型", "位置", "A  实测值", "B  实测值", "序号 A / B", "指令"])
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setShowGrid(False)
        self.table.verticalHeader().hide()
        head = self.table.horizontalHeader()
        head.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        head.setStretchLastSection(True)
        head.setMinimumSectionSize(60)
        self.table.currentCellChanged.connect(self._row)
        self.table.cellDoubleClicked.connect(lambda *_: self._jump(False))
        layout.addWidget(self.table, 2)
        footer = QtWidgets.QHBoxLayout()
        self.site = _label()
        self.site.setWordWrap(True)
        footer.addWidget(self.site, 1)
        self.pin = QtWidgets.QPushButton("停靠到 IDA")
        self.pin.setToolTip("固定此轮的双轨迹图，按 A 的地址联动")
        self.pin.clicked.connect(self._pin)
        footer.addWidget(self.pin)
        self.assembly = QtWidgets.QPushButton("定位 A 汇编")
        self.pseudo = QtWidgets.QPushButton("A 伪代码")
        self.assembly.clicked.connect(lambda: self._jump(False))
        self.pseudo.clicked.connect(lambda: self._jump(True))
        footer.addWidget(self.assembly)
        footer.addWidget(self.pseudo)
        layout.addLayout(footer)
        root.addWidget(self.result, 1)
        self.result.hide()
        for button in self.findChildren(QtWidgets.QPushButton):
            button.setAutoDefault(False)
        self.location.setFocus()

    def _browse(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "选择轨迹 B", "", "Assay 轨迹 (*.trace)")
        if path:
            self.location.setText(path)
            self._open()

    def _open(self):
        self.timer.stop()
        self.job = None
        self.files.close()
        self.picker.hide()
        self.result.hide()
        source = self.location.text().strip().strip('"')
        try:
            self.right = self.files.enter_context(open_saved_trace(source))
        except (ValueError, OSError) as error:
            self.summary.setText(f"无法打开轨迹 B  ·  {error}")
            return
        self.setWindowTitle(f"逐轮对比  ·  B  {Path(source).name}")
        self.right_source = source
        self._start()

    def _picked(self, index):
        if index > 0:
            self._start(self.picker.itemData(index))

    def _start(self, sequence=None):
        self.result.hide()
        self.engine = LoopComparison(self.left, self.right)
        self.report = self.engine.report
        self.job = self.engine.scan(self.group["sequence"], sequence)
        self.timer.start(0)

    def _advance(self):
        try:
            next(self.job)
        except StopIteration:
            self.job = None
            if "detail" in self.report:
                self._render()
            else:
                self._finish_scan()
            return
        except (OSError, ValueError) as error:
            self.job = None
            self.result.hide()
            self.summary.setText(f"无法完成对比  ·  {error}")
            return
        if not self.result.isVisible():
            self.summary.setText({"left": "正在读取 A…", "right": "正在匹配 B 中的循环…"}.get(
                self.engine.phase, f"已对齐 {self.report['compared_rounds']:,} 轮…"))
        self.timer.start(0)

    def _finish_scan(self):
        r = self.report
        if r.get("reason") == "choose_group":
            self.summary.setText("B 中有多个相同入口的循环，请选择起始序号。")
            self.picker.clear()
            self.picker.addItem("选择轨迹 B 中的循环…")
            for g in r["candidates"]:
                self.picker.addItem(f"#{g['sequence']}   ·   {g['address']}   ·   {g['iterations']:,} 轮", g["sequence"])
            self.picker.show()
            return
        if "reason" in r:
            self.summary.setText(REASONS[r["reason"]])
            return
        count, first = r["compared_rounds"], r["first_difference"]
        text = f"对齐 {count:,} 轮    ·    {r['different_rounds']:,} 轮有差异"
        if first:
            text += f"    ·    首处差异在第 {first['round']:,} 轮，{KINDS[first['kind']]} {first['target']}"
        if "stop" in r:
            stop = r["stop"]
            text += f"    ·    第 {stop['round']} 轮第 {stop['offset']} 条路径分歧"
        if r["missing"]:
            text += "    ·    部分数据无法比较"
        self.summary.setText(text)
        self.summary.setToolTip("只比较可核对的读写和通用寄存器结果。未观察到差异不代表两次执行完全相同。")
        if count:
            if self.height() < 300:
                screen = self.screen().availableGeometry()
                self.resize(min(1020, screen.width() - 24), min(680, screen.height() - 64))
                self.move(screen.center() - self.rect().center())
            self.first.setEnabled(bool(first and first["round"] <= count))
            with QtCore.QSignalBlocker(self.number):
                self.number.setRange(1, count)
                self.number.setSuffix(f" / {count:,} 轮")
                self.number.setValue(first["round"] if first else 1)
            self.result.show()
            self._select_round()

    def _first(self):
        self.number.setValue(self.report["first_difference"]["round"])

    def _select_round(self):
        self.result.setEnabled(False)
        self.report.pop("detail", None)
        self.job = self.engine.detail(self.number.value(), graph=True)
        self.timer.start(0)

    def _render(self):
        self.result.setEnabled(True)
        detail = self.report["detail"]
        graph = detail["graph"]
        self.view.setVisible(bool(graph))
        self.pin.setEnabled(bool(graph))
        if graph:
            with QtCore.QSignalBlocker(self.view):
                self.view.draw_graph(graph, graph["root"])
            self.view.fit()
            QtCore.QTimer.singleShot(0, self.view.fit)
        self._populate()

    def _populate(self):
        detail = self.report["detail"]
        self.events = [e for e in detail["events"] if e["different"] or not self.changed.isChecked()]
        changes = sum(e["different"] for e in detail["events"])
        note = "无可对齐的运算图"
        if detail["graph"]:
            note = "蓝色 A  ·  橙色 B  ·  图中序号来自 A"
            if detail["graph"]["status"] == "partial":
                note += "  ·  部分来源未核实"
        self.description.setText(f"    本轮 {changes} 项差异    ·    {note}")
        with QtCore.QSignalBlocker(self.table):
            self.table.setRowCount(0)
            self.table.setRowCount(len(self.events))
            for i, event in enumerate(self.events):
                a, b = event["left"], event["right"]
                values = [str(event["offset"]), KINDS[event["kind"]], event["target"],
                          a["value"], b["value"], f"#{a['sequence']} / #{b['sequence']}", a["disassembly"]]
                for j, value in enumerate(values):
                    item = QtWidgets.QTableWidgetItem(value)
                    if j > 1:
                        item.setFont(font(14, j in (3, 4) and event["different"], True))
                    if event["different"] and j in (3, 4):
                        item.setForeground(QtGui.QColor(self.colors["op" if j == 3 else "memory"]))
                    self.table.setItem(i, j, item)
        if self.events:
            self.table.setCurrentCell(next((i for i, e in enumerate(self.events) if e["different"]), 0), 0)
        self._row()

    def _matches(self, node, event):
        if node.get("offset") != event["offset"]:
            return False
        if event["kind"] == "register":
            return parent_register(self.left.case.arch, node["target"]) == event["target"]
        return (node["status"] == "read") == (event["kind"] == "read") and node["target"] == event["target"]

    def _row(self):
        row = self.table.currentRow()
        self.assembly.setEnabled(row >= 0)
        self.pseudo.setEnabled(row >= 0)
        if row < 0:
            self.site.setText("当前筛选没有可显示的记录。")
            return
        event = self.events[row]
        a, b = event["left"], event["right"]
        self.site.setText(f"A  {a['address']}  #{a['sequence']}     B  {b['address']}  #{b['sequence']}")
        if self.view.isVisible():
            index = next((i for i, node in enumerate(self.view.graph["nodes"])
                          if self._matches(node, event)), None)
            self.view.focus = index
            self.view.update()
            if index is None:
                self.site.setText(self.site.text() + "    ·    此项在当前结果图之外")

    def _node(self, index):
        node = self.view.graph["nodes"][index]
        for i, event in enumerate(self.events):
            if self._matches(node, event):
                self.table.setCurrentCell(i, 0)
                return
        self.table.setCurrentCell(-1, -1)
        self.site.setText(f"{node['target']}    ·    当前列表没有对应记录")

    def _pin(self):
        graph = self.report["detail"]["graph"]
        focus = self.view.focus if self.view.focus is not None else graph["root"]
        self.pinned = dict(graph=graph, focus=focus, compact=False, group=self.group,
                           right_group=self.report["right"], right_source=self.right_source,
                           right_snapshot=self.right.snapshot, compared_rounds=self.report["compared_rounds"],
                           difference_round=(self.report.get("first_difference") or {}).get("round"))
        self.accept()

    def _jump_node(self):
        node = self.view.graph["nodes"][self.view.focus]
        if "pc" in node and "sequence" in node:
            self.destination = int(node["pc"], 16), False
            self.accept()

    def _jump(self, pseudo):
        row = self.table.currentRow()
        if row >= 0:
            self.destination = int(self.events[row]["left"]["address"], 16), pseudo
            self.accept()

    def done(self, result):
        self.timer.stop()
        self.job = None
        self.files.close()
        super().done(result)
