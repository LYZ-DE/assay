"""Interactive view of register and memory dependencies across loop iterations."""

from PySide6 import QtCore, QtGui, QtWidgets

from .ida_trace_values import VALUE_STATUS_LABELS
from .trace_loops import GraphRequest, PAGE_ROUNDS
from .ida_flow_style import CodeColors, apply_style, arrowhead, font, graph_legend, overview, paint_flow, palette

Qt = QtCore.Qt


def _positions(graph):
    """Place shared producers once, left of every consumer."""
    consumers = [[] for _ in graph["nodes"]]
    for edge in graph["edges"]:
        consumers[edge["from"]].append(edge["to"])
    depths = {}

    def depth(i):
        if i not in depths:
            depths[i] = 1 + max((depth(j) for j in consumers[i]), default=-1)
        return depths[i]

    layers = {}
    for i in range(len(consumers)):
        layers.setdefault(depth(i), []).append(i)
    for column, indices in layers.items():
        for j, i in enumerate(indices):
            yield i, -column, j - (len(indices) - 1) / 2


def _caption(node, root):
    status = node["status"]
    if status == "initial_register":
        return "本轮入口", "input"
    if status in ("constant", "read"):
        return VALUE_STATUS_LABELS[status], "input"
    if status in ("computed", "zero"):
        return ("结果  " if root else "") + node["operation"].split()[0].upper(), "output" if root else "op"
    return VALUE_STATUS_LABELS.get(status, "未核实"), "unknown"


class GraphView(QtWidgets.QWidget):
    wide = False
    selected = QtCore.Signal(int)
    activated = QtCore.Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self.hover = None
        self.setMinimumSize(340, 180)
        self.setAutoFillBackground(True)
        self.setBackgroundRole(QtGui.QPalette.ColorRole.Base)
        self.factor = 1.0
        self.pan = QtCore.QPointF()
        self.drag = None
        self.cards = {}
        self.links = []
        self.colors = palette(self)
        self.columns = []
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setToolTip("双击定位汇编，拖动平移，Ctrl + 滚轮缩放")

    def draw_graph(self, graph, focus, compact=False):
        self.hover = None
        self.graph = graph
        unit = max(16, self.fontMetrics().height())
        self.multi = "round" in graph and graph["first_round"] < graph["round"]
        self.columns = []
        self.result_index = graph["root"]
        if compact:
            overview(self, graph["pseudocode"]["stages"])
            self.choose(focus if focus in self.cards else self.result_index)
            return
        w, h = (9 if self.multi else 10) * unit, 5 * unit
        if "comparison" in graph["nodes"][graph["root"]]:
            w, h = max(176, w), max(108, h)
        if self.wide:
            w, h = max(192, w), 86 if "comparison" in graph["nodes"][graph["root"]] else 72
            unit = 14
        self.cards = {i: QtCore.QRectF(x * (w + 2.5 * unit), y * (h + 1.25 * unit), w, h)
                      for i, x, y in _positions(graph)}
        self.bounds = QtCore.QRectF()
        for rect in self.cards.values():
            self.bounds = self.bounds.united(rect)
        self.links = []
        carried = {}
        ports = [0] * len(self.cards)
        incoming = [0] * len(self.cards)
        for edge in graph["edges"]:
            incoming[edge["to"]] += 1
        for edge in graph["edges"]:
            a, b = edge["from"], edge["to"]
            ports[b] += 1
            start = self.cards[a].topRight() + QtCore.QPointF(0, h / 2)
            end = self.cards[b].topLeft() + QtCore.QPointF(0, h * ports[b] / (incoming[b] + 1))
            span = QtCore.QPointF((end.x() - start.x()) / 2, 0)
            path = QtGui.QPainterPath(start)
            if end.x() - start.x() > w:
                top = self.bounds.top() - unit
                path.lineTo(start.x() + unit, start.y())
                path.lineTo(start.x() + unit, top)
                path.lineTo(end.x() - unit, top)
                path.lineTo(end.x() - unit, end.y())
                path.lineTo(end)
            else:
                path.cubicTo(start + span, end - span, end)
            kind = edge.get("cross_round") or edge.get("cross_call")
            if kind:
                carried[a] = kind
                if kind == "memory":
                    carried[b] = kind
            self.links.append((a, b, path, kind, arrowhead(end)))
        self.bounds.adjust(-unit, -unit * 2, unit, unit * 2)
        self.labels = {}
        for i, node in enumerate(graph["nodes"]):
            caption, role = _caption(node, i == graph["root"])
            if "round" not in graph and node["status"] == "initial_register":
                caption = "初始寄存器"
            if i in carried and role in ("op", "input"):
                role = carried[i]
            if self.multi and "round" in node:
                caption = f"{node['round']}轮  " + caption.removeprefix("结果  ")
            elif "sequence" in node:
                caption += f"   #{node['sequence']}"
            target = node["target"] if node["status"] != "constant" else "立即数"
            if "frame_label" in node:
                target = f"{target}  ·  {node['frame_label']}"
            self.labels[i] = caption, target, role
        self.choose(focus)

    def choose(self, index):
        self.focus = index
        self.update()
        self.selected.emit(index)

    def mapping(self):
        center = QtCore.QPointF(self.rect().center()) + self.pan
        origin = self.bounds.center()
        transform = QtGui.QTransform()
        transform.translate(center.x(), center.y())
        transform.scale(self.factor, self.factor)
        transform.translate(-origin.x(), -origin.y())
        return transform

    def paintEvent(self, event):
        if self.cards:
            with QtGui.QPainter(self) as painter:
                paint_flow(self, painter)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down):
            self.hover = None
            indices = sorted(self.cards, key=lambda i: (self.cards[i].x(), self.cards[i].y()))
            step = 1 if event.key() in (Qt.Key.Key_Right, Qt.Key.Key_Down) else -1
            self.choose(indices[(indices.index(self.focus) + step) % len(indices)]
                        if self.focus in self.cards else indices[0])
            return
        super().keyPressEvent(event)

    def _index_at(self, event):
        point = self.mapping().inverted()[0].map(event.position())
        return next((i for i, rect in self.cards.items() if rect.contains(point)), None)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            index = self._index_at(event)
            if index is None:
                self.hover = None
                self.drag = event.position() - self.pan
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
            else:
                self.choose(index)

    def mouseMoveEvent(self, event):
        if self.drag is not None:
            self.pan = event.position() - self.drag
            self.update()
            return
        self._hover(self._index_at(event))

    def _hover(self, index):
        if index != self.hover:
            self.hover = index
            self.update()

    def leaveEvent(self, event):
        self._hover(None)
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event):
        self.drag = None
        self.unsetCursor()

    def mouseDoubleClickEvent(self, event):
        index = self._index_at(event)
        if index is not None and event.button() == Qt.MouseButton.LeftButton:
            self.choose(index)
            self.activated.emit()

    def zoom(self, factor, anchor=None):
        if self.factor * factor <= 4 and (factor > 1 or self.factor * factor >= 0.05):
            delta = anchor - QtCore.QPointF(self.rect().center()) if anchor is not None else QtCore.QPointF()
            self.pan = delta + (self.pan - delta) * factor
            self.hover = None
            self.factor *= factor
            self.update()

    def wheelEvent(self, event):
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.zoom(1.2 if event.angleDelta().y() > 0 else 1 / 1.2, event.position())
        else:
            self.hover = None
            self.pan += QtCore.QPointF(event.angleDelta()) / 2
            self.update()

    def fit(self):
        self.hover = None
        self.factor = min(1.0, self.width() / self.bounds.width(), self.height() / self.bounds.height())
        self.pan = QtCore.QPointF()
        self.update()


class LoopGraphDialog(QtWidgets.QDialog):
    def __init__(self, parent, recorder, page, report, number):
        super().__init__(parent)
        self.recorder = recorder
        self.setWindowTitle("循环数据流")
        self.resize(1020, 646)
        self.colors = palette(self)
        apply_style(self, self.colors)
        self.page, self.report = page, report
        self.destination = None
        self.pinned = None
        self.focus_index = 0
        self.anchors = []
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        self.scan = None
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)
        bar = QtWidgets.QHBoxLayout()
        self.tabs = QtWidgets.QButtonGroup(self)
        for i, title in enumerate(("运算图", "指令图", "类 C 代码")):
            button = QtWidgets.QPushButton(title)
            button.setObjectName("tab")
            button.setCheckable(True)
            button.setAutoDefault(False)
            self.tabs.addButton(button, i)
            bar.addWidget(button)
        self.tabs.button(0).setChecked(True)
        self.tabs.idClicked.connect(self._switch)
        bar.addSpacing(14)
        self.number = QtWidgets.QSpinBox()
        self.number.setRange(page.first, page.last)
        self.number.setValue(number)
        self.number.setPrefix("第 ")
        self.number.setSuffix(" 轮")
        self.number.setToolTip(f"本页第 {page.first}–{page.last} 轮，可用上下箭头切换")
        self.number.setKeyboardTracking(False)
        self.number.valueChanged.connect(self._draw)
        bar.addWidget(self.number)
        self.depth = QtWidgets.QSpinBox()
        self.depth.setRange(1, PAGE_ROUNDS)
        self.depth.setPrefix("联看 ")
        self.depth.setSuffix(" 轮")
        self.depth.setToolTip("向前展开几轮的所有计算来源，包含当前轮。可跨页，最早到折叠组首轮。")
        self.depth.setKeyboardTracking(False)
        self.depth.setValue(2 if number > 1 else 1)
        self.depth.valueChanged.connect(self._draw)
        bar.addWidget(self.depth)
        self.summary = QtWidgets.QLabel()
        self.summary.setObjectName("result")
        self.summary.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.summary.setSizePolicy(QtWidgets.QSizePolicy.Policy.Ignored, QtWidgets.QSizePolicy.Policy.Preferred)
        bar.addWidget(self.summary, 1)
        self.view = GraphView(self)
        self.view.selected.connect(self._select)
        self.view.activated.connect(lambda: self._jump("assembly"))
        self.zoom_buttons = []
        for text, slot in (("−", lambda: self.view.zoom(1 / 1.2)), ("+", lambda: self.view.zoom(1.2)),
                           ("适应窗口", self.view.fit)):
            button = QtWidgets.QPushButton(text)
            button.clicked.connect(slot)
            if len(text) == 1:
                button.setObjectName("zoom")
            bar.addWidget(button)
            self.zoom_buttons.append(button)
        self.copy = QtWidgets.QPushButton("复制代码")
        self.copy.clicked.connect(self._copy)
        bar.addWidget(self.copy)
        root.addLayout(bar)
        self.legend = QtWidgets.QLabel()
        self.legend.setWordWrap(True)
        root.addWidget(self.legend)
        root.addWidget(self.view, 1)
        self.code = QtWidgets.QPlainTextEdit()
        self.code.setReadOnly(True)
        self.code.setFont(font(17, mono=True))
        self.code.setLineWrapMode(QtWidgets.QPlainTextEdit.LineWrapMode.NoWrap)
        self.highlight = CodeColors(self.code.document(), self.colors)
        self.code.cursorPositionChanged.connect(self._code_selection)
        self.code_panel = QtWidgets.QWidget()
        panes = QtWidgets.QHBoxLayout(self.code_panel)
        panes.setContentsMargins(0, 0, 0, 0)
        panes.addWidget(self.code, 1)
        self.samples = QtWidgets.QTableWidget(0, 3)
        self.samples.setHorizontalHeaderLabels(["轮次", "轨迹序号", "实测值"])
        self.samples.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.samples.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.samples.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.samples.setShowGrid(False)
        self.samples.verticalHeader().hide()
        self.samples.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.samples.setFixedWidth(296)
        self.samples.currentCellChanged.connect(self._sample)
        self.samples.cellDoubleClicked.connect(lambda: self._jump("assembly"))
        panes.addWidget(self.samples)
        root.addWidget(self.code_panel, 1)
        self.details = QtWidgets.QLabel()
        self.details.setObjectName("details")
        self.details.setTextFormat(Qt.TextFormat.PlainText)
        self.details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.details.setWordWrap(True)
        root.addWidget(self.details)
        footer = QtWidgets.QHBoxLayout()
        self.help = QtWidgets.QLabel("双击定位汇编    拖动平移    Ctrl + 滚轮缩放")
        footer.addWidget(self.help)
        footer.addStretch()
        self.back = QtWidgets.QPushButton("返回上层")
        self.back.clicked.connect(self._back)
        self.expand = QtWidgets.QPushButton("以此为结果")
        self.expand.setToolTip("从选中的运算向前展开全部来源")
        self.expand.clicked.connect(self._expand)
        footer.addWidget(self.back)
        footer.addWidget(self.expand)
        self.chain_button = QtWidgets.QPushButton("跨轮追踪")
        self.chain_button.clicked.connect(self._chain)
        footer.addWidget(self.chain_button)
        self.pin = QtWidgets.QPushButton("停靠到 IDA")
        self.pin.setToolTip("在 IDA 中逐轮查看，联动汇编和伪代码")
        self.pin.clicked.connect(self._pin)
        footer.addWidget(self.pin)
        self.assembly = QtWidgets.QPushButton("定位汇编")
        self.pseudo = QtWidgets.QPushButton("F5 伪代码")
        self.pseudo.setShortcut(Qt.Key.Key_F5)
        close = QtWidgets.QPushButton("返回表格")
        for button, slot in ((self.assembly, lambda: self._jump("assembly")),
                             (self.pseudo, lambda: self._jump("pseudo")), (close, self.reject)):
            button.clicked.connect(slot)
            footer.addWidget(button)
        root.addLayout(footer)
        self._draw()
        QtCore.QTimer.singleShot(0, self._initial_zoom)

    def _initial_zoom(self):
        if not self.view.cards:
            return
        self.view.fit()
        if self.view.factor < (0.45 if self.view.multi else 0.7):
            self.view.factor = 1.0
            self.view.pan = self.view.bounds.center() - self.view.cards[self.view.result_index].center()

    def _draw(self):
        self.timer.stop()
        self.scan = None
        self.number.setVisible(not self.anchors)
        self.back.setVisible(bool(self.anchors))
        self.expand.setVisible(self.depth.value() > 1)
        self.chain_button.setVisible(not self.anchors and self.depth.value() == 1)
        self.legend.setVisible(self.depth.value() > 1 or bool(self.anchors))
        number, offset = self.anchors[-1] if self.anchors else (self.number.value(), self.report["target_offset"])
        self.request = GraphRequest(self.page, number, offset, self.depth.value())
        window = self.request.window
        if window is None:
            self._render()
            return
        self.summary.setText("正在读取前面的轮次…")
        self.legend.clear()
        self.details.clear()
        self.view.hide()
        self.code_panel.hide()
        self.copy.setEnabled(False)
        for button in self.tabs.buttons():
            button.setEnabled(False)
        for button in (self.assembly, self.pseudo, self.chain_button, self.expand, self.pin):
            button.setEnabled(False)
        self.scan = self.recorder.search_batches(first_sequence=window.start, last_sequence=window.end)
        self.timer.start(0)

    def _advance(self):
        try:
            batch = next(self.scan, None)
            if batch is not None:
                self.request.window.rows.extend(row for _, row in batch)
                self.timer.start(0)
                return
            self.scan = None
            self._render()
        except (OSError, ValueError) as error:
            self.summary.setText("无法核对所选轮次")
            self.details.setText(str(error))

    def _render(self):
        graph = self.request.build(self.recorder.initial_registers, self.recorder.case.arch)
        number = graph["round"]
        output = self.report["rounds"][self.number.value() - self.page.first]["output"]
        self.chain_button.setEnabled(bool(output.get("bindings")) and not self.anchors)
        self.chain_button.setToolTip("从本轮结果追踪，可先选中入口寄存器或内存读取" if self.chain_button.isEnabled()
                                    else "需要能核对寄存器或内存输入的结果")
        self.graph = graph
        self.pin.setEnabled(bool(graph["nodes"]))
        self.program = graph["pseudocode"]
        self.tabs.button(0).setEnabled(bool(self.program.get("stages")))
        self.tabs.button(1).setEnabled(True)
        self.tabs.button(2).setEnabled(self.program["status"] == "matched")
        self.tabs.button(0).setToolTip("多轮计算结构一致时，可合并搬运指令并对齐相同运算")
        self.tabs.button(2).setToolTip("查看当前结果的实测运算，不包含未记录的分支")
        if not self.tabs.checkedButton().isEnabled():
            self.tabs.button(1).setChecked(True)
        self.focus_index = graph["root"]
        self._switch()

    def _switch(self):
        mode = self.tabs.checkedId()
        graph, program = self.graph, self.program
        self.view.setVisible(mode != 2)
        self.code_panel.setVisible(mode == 2)
        self.copy.setVisible(mode == 2)
        self.copy.setEnabled(mode == 2)
        self.copy.setText("复制代码")
        for button in self.zoom_buttons:
            button.setVisible(mode != 2)
        self.legend.show()
        first, last = graph["first_round"], graph["round"]
        span = f"第 {first}–{last} 轮" if first != last else f"第 {last} 轮"
        if mode != 2:
            self.view.draw_graph(graph, self.focus_index, mode == 0)
        if graph["status"] == "partial":
            reason = VALUE_STATUS_LABELS.get(graph.get("reason"), "记录不足")
            self.legend.setText(f"{span}    部分可核对，{reason}。可减少轮数或从中间结果继续。")
        elif mode != 2:
            intro = "每列一轮，从上往下读" if mode == 0 else span
            self.legend.setText(f"{intro}&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;{graph_legend(self.view)}")
        else:
            form = "按重复运算合并" if program["form"] == "loop" else "按依赖顺序展开"
            self.legend.setText(f"{span}    {form}。返回值代表所选结果，u32 表示 32 位无符号整数。")
        result = graph["nodes"][graph["root"]]
        self.summary.setText(f"结果  {result['value'] or '?'}  ")
        self.summary.setToolTip(f"{span}   {result['target']}")
        self.help.setText("选中代码行查看各轮实测值，双击表格定位汇编" if mode == 2 else "双击定位汇编    拖动平移    Ctrl + 滚轮缩放")
        if mode == 2:
            self.highlight.set_graph(graph)
            with QtCore.QSignalBlocker(self.code):
                self.code.setPlainText(program["text"])
                line = next((item["line"] for item in program["lines"]
                             if self.focus_index in item["nodes"]), program["lines"][-1]["line"])
                block = self.code.document().findBlockByNumber(line - 1)
                self.code.setTextCursor(QtGui.QTextCursor(block))
            self._code_selection()
        else:
            self._initial_zoom()

    def _code_selection(self):
        number = self.code.textCursor().blockNumber() + 1
        ids = next((item["nodes"] for item in self.program["lines"] if item["line"] == number), [])
        focus = QtWidgets.QTextEdit.ExtraSelection()
        focus.format.setBackground(QtGui.QColor(self.colors["selection"]))
        focus.format.setProperty(QtGui.QTextFormat.Property.FullWidthSelection, True)
        focus.cursor = self.code.textCursor()
        focus.cursor.clearSelection()
        self.code.setExtraSelections([focus])
        self.sample_nodes = ids
        with QtCore.QSignalBlocker(self.samples):
            self.samples.setRowCount(0)
            self.samples.setRowCount(len(ids))
            for row, index in enumerate(ids):
                node = self.graph["nodes"][index]
                sequence = f"#{node['sequence']}" if "sequence" in node else "入口"
                for col, text in enumerate((str(node["round"]), sequence, node["value"])):
                    item = QtWidgets.QTableWidgetItem(text)
                    item.setToolTip(text)
                    item.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
                    self.samples.setItem(row, col, item)
            if ids:
                row = ids.index(self.focus_index) if self.focus_index in ids else len(ids) - 1
                self.samples.setCurrentCell(row, 0)
        if ids:
            self._sample(row)
        else:
            self.details.setText("选中赋值或返回语句可查看对应的实测值。")
            for button in (self.expand, self.assembly, self.pseudo):
                button.setEnabled(False)

    def _sample(self, row):
        if 0 <= row < len(self.sample_nodes):
            self._select(self.sample_nodes[row])

    def _copy(self):
        QtWidgets.QApplication.clipboard().setText(self.code.toPlainText())
        self.copy.setText("已复制")

    def _expand(self):
        node = self.graph["nodes"][self.focus_index]
        self.anchors.append((node["round"], node["offset"]))
        self._draw()

    def _back(self):
        self.anchors.pop()
        self._draw()

    def done(self, result):
        self.timer.stop()
        self.scan = None
        super().done(result)

    def _select(self, index):
        self.focus_index = index
        node = self.graph["nodes"][index]
        self.offset = node.get("offset")
        self.expand.setEnabled(index != self.graph["root"] and node["status"] in ("computed", "zero"))
        self.assembly.setEnabled(self.offset is not None)
        self.pseudo.setEnabled(self.offset is not None)
        caption, _ = _caption(node, index == self.graph["root"])
        text = f"{caption}   ·   {node['target']} = {node['value'] or '未记录'}"
        if (self.graph["round"] != self.graph["first_round"] or self.anchors) and "round" in node:
            if node["status"] == "initial_register":
                text = f"入口   ·   {node['target']} = {node['value']}"
            text = f"第 {node['round']} 轮   ·   " + text
        if "address" in node:
            text += f"   ·   {node['address']}"
        if node.get("no_write_seen"):
            count = sum(part["read_size"] for part in node["no_write_seen"])
            text += f"   ·   所示范围未见这 {count} 个字节的先前写入"
        for edge in self.graph["edges"]:
            if edge["to"] == index and "cross_round" in edge:
                source = self.graph["nodes"][edge["from"]]
                region = (f"（写入偏移 +{edge['writer_offset']} → 读取偏移 +{edge['read_offset']}，"
                          f"{edge['read_size']} B）" if "read_size" in edge else "")
                text += f"   ·   来自第 {source['round']} 轮 #{source['sequence']}{region}"
        if self.offset is not None:
            text += f"\n#{node['sequence']}   ·   {node['pc']}    {node['instruction']}"
        else:
            text += "\n所示范围内没有可定位的写入指令。"
        self.details.setText(text)

    def _chain(self):
        from .ida_trace_chain import ChainDialog

        node = self.graph["nodes"][self.focus_index]
        preferred = node["target"] if node["status"] == "initial_register" else None
        if node["status"] == "read" and node.get("round") == self.number.value():
            preferred = node["offset"]
        dialog = ChainDialog(self, self.recorder, self.page, self.report, self.number.value(), preferred)
        dialog.exec()
        if dialog.destination:
            self.destination = dialog.destination
            self.accept()
        dialog.deleteLater()

    def _pin(self):
        self.pinned = dict(graph=self.graph, focus=self.focus_index, compact=self.tabs.checkedId() == 0,
                           depth=self.depth.value())
        self.accept()

    def _jump(self, mode):
        if self.offset is not None:
            self.destination = self.graph["nodes"][self.focus_index]["round"], self.offset, mode
            self.accept()
