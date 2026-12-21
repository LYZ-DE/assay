"""Show the operands contributing to a selected trace result."""

from PySide6 import QtCore, QtWidgets

from .trace_source import reads
from .trace_values import DEFAULT_WINDOWS, ValueSearch, has_output, location


VALUE_STATUS_LABELS = {
    "computed": "计算吻合", "read": "读取", "constant": "常量", "initial_register": "初始寄存器",
    "no_write_seen": "未见更早写入", "partial_register": "寄存器局部覆盖", "unsupported": "指令信息不足",
    "gap": "轨迹缺失", "window_limit": "超出回查范围", "unrecorded": "未记录操作数",
    "mismatch": "值不一致", "incomplete": "计算未核实", "zero": "清零", "reference": "已展开",
    "value_unavailable": "未记录值",
    "node_limit": "节点超出回查上限", "missing_bytes": "读取字节不完整", "text_limit": "表达式过长",
}

_RULES = {
    "fold_constants": "计算常量", "combine_constants": "合并相邻常量", "identity": "消去无效运算",
    "double": "相同项相加改为乘二", "same_operand": "合并相同操作数", "double_unary": "消去两次取反或取负",
    "collapse_cast": "合并截断", "absorbing_constant": "结果由常量决定",
    "move_constant": "常量移到右侧", "cancel_xor": "消去两次相同的异或",
}


class ValueHistoryDialog(QtWidgets.QDialog):
    def __init__(self, parent, recorder, event, read_index=None):
        super().__init__(parent)
        self.recorder, self.trace_event = recorder, event
        self.destination = None
        self.pinned = None
        self.search = ValueSearch(recorder, event["sequence"])
        self.max_windows = DEFAULT_WINDOWS
        self.setWindowTitle(f"计算过程 · 第 {event['sequence']:,} 条指令")
        self.resize(760, 480)
        root = QtWidgets.QVBoxLayout(self)
        self.target = QtWidgets.QComboBox()
        if has_output(event):
            self.target.addItem("执行结果    " + (event.get("disassembly") or event["operation"]), 0)
        for index, access in enumerate(reads(event), 1):
            self.target.addItem(f"读取 {location(access)}    {access.get('value', '未记录值')}", index)
        if read_index:
            self.target.setCurrentIndex(self.target.findData(read_index))
        self.target.setVisible(self.target.count() > 1)
        root.addWidget(self.target)
        formula = QtWidgets.QHBoxLayout()
        self.expression = QtWidgets.QPlainTextEdit()
        self.expression.setReadOnly(True)
        self.expression.setFixedHeight(self.expression.fontMetrics().lineSpacing() + 16)
        self.expression.setAccessibleName("还原表达式")
        self.expression.setPlaceholderText("正在还原表达式…")
        self.copy_expression = QtWidgets.QPushButton("复制表达式")
        self.copy_expression.setEnabled(False)
        self.copy_expression.clicked.connect(self._copy_expression)
        self.original = QtWidgets.QPushButton("查看原式")
        self.original.setCheckable(True)
        self.original.toggled.connect(self._display_formula)
        self.original.hide()
        self.reductions = QtWidgets.QPushButton("化简记录")
        self.reductions.setMenu(QtWidgets.QMenu(self.reductions))
        self.reductions.hide()
        formula.addWidget(self.expression, 1)
        formula.addWidget(self.original)
        formula.addWidget(self.copy_expression)
        root.addLayout(formula)
        summary = QtWidgets.QHBoxLayout()
        self.bindings = QtWidgets.QComboBox()
        self.bindings.setSizeAdjustPolicy(QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.bindings.setMinimumContentsLength(12)
        self.bindings.setToolTip("选择一个变量，在下方定位它的来源")
        self.bindings.activated.connect(self._show_binding)
        self.bindings.hide()
        self.result = QtWidgets.QLabel()
        self.result.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
        summary.addWidget(self.bindings, 1)
        summary.addWidget(self.reductions)
        summary.addWidget(self.result)
        root.addLayout(summary)
        self.tree = QtWidgets.QTreeWidget()
        self.tree.setHeaderLabels(["位置", "值", "记录", "指令"])
        self.tree.setUniformRowHeights(True)
        self.tree.setRootIsDecorated(True)
        self.tree.itemDoubleClicked.connect(self._jump)
        root.addWidget(self.tree)
        self.note = QtWidgets.QLabel("正在读取轨迹…")
        self.note.setWordWrap(True)
        root.addWidget(self.note)
        buttons = QtWidgets.QDialogButtonBox()
        self.more = buttons.addButton("继续回查", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.more.clicked.connect(self._more)
        self.more.hide()
        self.pin = buttons.addButton("停靠数据流图", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.pin.setEnabled(False)
        self.pin.clicked.connect(self._pin)
        self.locate = buttons.addButton("查看指令", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.locate.setEnabled(False)
        self.locate.clicked.connect(self._jump)
        self.tree.currentItemChanged.connect(self._selected)
        buttons.addButton("关闭", QtWidgets.QDialogButtonBox.ButtonRole.RejectRole)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        self.target.currentIndexChanged.connect(self._start)
        self._start()

    def _more(self):
        self.max_windows = self.report["next_max_windows"]
        self._start()

    def _start(self):
        index = self.target.currentData()
        self.scan = self.search.scan("read" if index else "output", index or 1, self.max_windows)
        self.more.hide()
        self.pin.setEnabled(False)
        self.locate.setEnabled(False)
        self.tree.clear()
        self.expression.clear()
        self.copy_expression.setEnabled(False)
        self.original.hide()
        self.reductions.hide()
        self.bindings.hide()
        self.result.clear()
        self.note.setText("正在读取轨迹…")
        self.timer.start(0)

    def _advance(self):
        try:
            first = next(self.scan)
        except StopIteration as done:
            self.report = done.value
            self._display()
            return
        except (OSError, ValueError) as error:
            self.note.setText(f"读取轨迹失败。{error}")
            return
        self.note.setText(f"正在向前回查至第 {first:,} 条…")
        self.timer.start(0)

    def _display(self):
        with QtCore.QSignalBlocker(self.original):
            self.original.setChecked(False)
        self.reductions.menu().clear()
        self.expression.setToolTip("")
        self.binding_items = []
        self.expression.setPlaceholderText("无法还原表达式")
        self.bindings.clear()
        self.more.setVisible("next_max_windows" in self.report)
        instructions = {r["sequence"]: r.get("disassembly") for r in self.search.rows}
        items, depths = [], []
        for node in self.report["nodes"]:
            parent = node["parent"]
            depths.append(1 if parent is None else depths[parent] + 1)
            seq = node.get("sequence")
            instruction = instructions.get(seq) or node.get("operation", "")
            target = "立即数" if node["status"] == "constant" else node["target"]
            if node.get("region"):
                target += "  " + node["region"]
            label = VALUE_STATUS_LABELS[node["status"]]
            if node["status"] == "computed" and node["operation"].startswith("mov "):
                label = "传送吻合"
            scope = f"调用 #{node['call_sequence']}  ·  " if "call_sequence" in node else ""
            values = [target, node["value"] or "—", label,
                      f"{scope}#{seq}   {instruction}" if seq and node["status"] != "constant" else ""]
            item = QtWidgets.QTreeWidgetItem(self.tree if parent is None else items[parent], values)
            item.setData(0, QtCore.Qt.ItemDataRole.UserRole, seq)
            for col, value in enumerate(values):
                item.setToolTip(col, value)
            items.append(item)
        depth = max(depths, default=1)
        self.tree.setIndentation(max(6, min(14, 156 // depth)))
        self.tree.expandAll()
        self.items = items
        self.pin.setEnabled(bool(items))
        for col in range(3):
            self.tree.resizeColumnToContents(col)
            self.tree.setColumnWidth(col, min(self.tree.columnWidth(col) + 8, 250))
        if items:
            self.tree.setCurrentItem(items[0])
        note = "部分来源未核实。 " if self.report["status"] == "partial" else ""
        if note and len(items) == self.report["node_limit"]:
            note = f"已显示 {len(items)} 个节点。可跳到较早的指令继续查。 "
        self.note.setText(note + f"从结果向下查看操作数，双击跳转。回查从第 {self.report['first_sequence']} 条开始，"
                          "未见更早写入时只显示实际读值。")
        self._show_expression(items)
        if self.report.get("calls"):
            detail = f"{len(self.report['calls'])} 次调用，{len(self.report['transfers'])} 处跨调用传值。"
            self.note.setText(detail + self.note.text())
        if "next_max_windows" in self.report:
            self.note.setText(f"已查第 {self.report['first_sequence']:,}–{self.report['sequence']:,} 条。"
                              "部分来源可能更早，点「继续回查」读取前面的记录。")

    def _pin(self):
        from .graph_location import value_pin

        selected = self.tree.currentItem()
        focus = self.items.index(selected) if selected else 0
        self.pinned = value_pin(self.report, self.search.rows, self.target.currentData(), focus)
        self.accept()

    def _show_expression(self, items):
        expr = self.report["expression"]
        if expr["status"] != "matched":
            reason = VALUE_STATUS_LABELS.get(expr["reason"], "缺少证据")
            self.expression.setPlaceholderText(f"未还原完整表达式 · {reason}")
            return
        compact = expr.get("simplified")
        if compact:
            self.original.setVisible(not expr.get("original_omitted"))
            menu = self.reductions.menu()
            for step in compact["steps"]:
                self._add_step(menu, items, step["node"], _RULES[step["rule"]])
            for temp in compact["temporaries"]:
                for index in temp["nodes"]:
                    self._add_step(menu, items, index, f"{temp['name']} 复用 {temp['uses']} 次")
            self.reductions.setVisible(not menu.isEmpty())
            if expr.get("original_omitted"):
                self.note.setText("原式超过显示上限，已保留简式和指令记录。 " + self.note.text())
        elif expr.get("simplification_error"):
            self.note.setText("简式未通过核对，当前显示原式。 " + self.note.text())
        self._display_formula()
        self.expression.setToolTip("按指令位宽计算。uN 取低 N 位，sN 按有符号数解释，join_le 从低位到高位拼接。")
        self.copy_expression.setEnabled(True)
        self.result.setText(f"{expr['bits']} 位  ·  结果 {expr['value']}  ·  与记录一致")
        for binding in expr["bindings"]:
            source = binding["source"]
            if binding["offset"]:
                source += f" + {binding['offset']:#x}"
            label = f"{binding['name']} = {binding['value']}    {source}  ·  {binding['bits']} 位"
            self.bindings.addItem(label)
            self.binding_items.append(items[binding["node"]])
        self.bindings.setVisible(bool(self.binding_items))

    def _add_step(self, menu, items, index, label):
        seq = self.report["nodes"][index].get("sequence")
        action = menu.addAction(f"#{seq}    {label}" if seq else label)
        action.triggered.connect(lambda: self._focus_item(items[index]))

    def _display_formula(self):
        expr = self.report["expression"]
        use_original = self.original.isChecked()
        self.original.setText("查看简式" if use_original else "查看原式")
        text = (expr if use_original else expr.get("simplified", expr))["text"]
        self.expression.setPlainText(text)
        lines = min(4, max(text.count("\n") + 1, int(self.expression.document().size().height())))
        self.expression.setFixedHeight(self.expression.fontMetrics().lineSpacing() * lines + 16)

    def _show_binding(self, index):
        if 0 <= index < len(self.binding_items):
            self._focus_item(self.binding_items[index])

    def _focus_item(self, item):
        parent = item.parent()
        while parent:
            parent.setExpanded(True)
            parent = parent.parent()
        self.tree.setCurrentItem(item)
        self.tree.scrollToItem(item)

    def _copy_expression(self):
        QtWidgets.QApplication.clipboard().setText(self.expression.toPlainText())

    def _selected(self, item):
        self.locate.setEnabled(bool(item and item.data(0, QtCore.Qt.ItemDataRole.UserRole)))

    def _jump(self):
        if self.locate.isEnabled():
            self.destination = self.tree.currentItem().data(0, QtCore.Qt.ItemDataRole.UserRole)
            self.accept()

    def done(self, result):
        self.timer.stop()
        self.scan = None
        super().done(result)
