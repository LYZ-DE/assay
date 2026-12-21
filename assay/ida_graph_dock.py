"""A docked snapshot of the selected trace graph, independent of the recorder lifetime."""

import json
from weakref import ref

import ida_hexrays
import ida_kernwin as kw
from PySide6 import QtCore, QtWidgets

from . import PRODUCT_NAME
from .graph_location import load_round, location_request, matching_nodes, node_pc, reselect_node, round_limit
from .ida_loop_graph import GraphView
from .ida_pseudocode import pseudocode_addresses
from .ida_trace_history import _matches_idb

TITLE = "Assay · 数据流"
Qt = QtCore.Qt


def _pseudocode_cursor(widget):
    import ida_moves

    view = ida_hexrays.get_widget_vdui(widget)
    loc = ida_moves.lochist_entry_t()
    if not view or not view.cfunc or not kw.get_custom_viewer_location(loc, widget):
        return set(), None
    row = kw.place_t.as_simpleline_place_t(loc.place()).n
    _, addresses = next(pseudocode_addresses(view.cfunc, (row,)))
    preferred = None
    if view.get_current_item(ida_hexrays.USE_KEYBOARD) and view.item.is_citem() and view.item.it:
        preferred = view.item.it.ea
    return addresses, preferred


class _CursorHooks(kw.UI_Hooks):
    def __init__(self, dock):
        super().__init__()
        self.dock = dock

    def screen_ea_changed(self, ea, prev_ea):
        self.dock.queue_cursor()


class _PseudoHooks(ida_hexrays.Hexrays_Hooks):
    def __init__(self, dock):
        super().__init__()
        self.dock = dock

    def curpos(self, vu):
        # Moving within the pseudocode often leaves IDA's screen EA unchanged.
        self.dock.queue_cursor()
        return 0


class _SelectionLabel(QtWidgets.QLabel):
    """Drop instruction detail before shortening a value in a narrow dock."""
    variants = ()

    def describe(self, full, *short):
        self.variants = (full, *short)
        self.setToolTip(full)
        self._refresh()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._refresh()

    def _refresh(self):
        metrics, width = self.fontMetrics(), self.contentsRect().width()
        for text in self.variants:
            if metrics.horizontalAdvance(text) <= width:
                self.setText(text)
                return
        if self.variants:
            self.setText(metrics.elidedText(self.variants[-1], Qt.TextElideMode.ElideRight, width))


class _Canvas(GraphView):
    wide_changed = QtCore.Signal(bool)

    def reframe(self):
        self.fit()
        if self.factor < .52:
            self.factor = .68
            self.pan = (self.bounds.center() - self.cards[self.focus].center()) * self.factor

    def resizeEvent(self, event):
        super().resizeEvent(event)
        wide = self.width() >= 800
        if wide != self.wide:
            self.wide = wide
            self.wide_changed.emit(wide)
            if self.cards:
                with QtCore.QSignalBlocker(self):
                    self.draw_graph(self.graph, self.focus, bool(self.columns))
        if self.cards:
            self.reframe()


class GraphDock(kw.PluginForm):
    def __init__(self, panel):
        super().__init__()
        self.panel = panel
        self.widget = self.hooks = self.pseudo_hooks = None
        self.syncing = False
        self.job = None
        self.pseudo_title = "Pseudocode-A"

    def show_graph(self, pin):
        first = self.widget is None
        if not first:
            self._cancel_load()
        self.pin = pin
        self.live = ref(self.panel.recorder) if "source" not in pin and self.panel.recorder else None
        self.graph = pin["graph"]
        self.nodes = self.graph["nodes"]
        self.Show(TITLE)
        if self.widget is None:
            self.panel.show_error("未能打开数据流窗口。")
            return
        self.cursor_timer.stop()
        if first:
            if self.panel.widget.width() >= 660:
                kw.set_dock_pos(TITLE, PRODUCT_NAME, kw.DP_TAB)
            else:
                kw.set_dock_pos(TITLE, self.panel.disassembly_view or "IDA View-A", kw.DP_BOTTOM, 0, 0, 0, 320)
        self.number.setVisible("group" in pin)
        if "group" in pin:
            with QtCore.QSignalBlocker(self.number):
                self.number.setRange(1, round_limit(pin))
                self.number.setSuffix(f" / {round_limit(pin)}")
                self.number.setValue(self.graph["round"])
        self._call_menu()
        difference = pin.get("difference_round")
        self.first_difference.setVisible(bool(difference))
        if difference:
            self.first_difference.setToolTip(f"回到首次观察到差异的第 {difference} 轮")
        self._render(pin["focus"])
        kw.activate_widget(self.GetWidget(), True)

    def _render(self, focus):
        available = bool(self.graph.get("pseudocode", {}).get("stages"))
        self.mode.setVisible(available)
        self.mode.setCurrentIndex(0 if available and self.pin["compact"] else 1)
        self._draw(focus)
        if self.view.focus != focus:
            # A compact card can hide a MOV selected by following the IDA cursor.
            self.mode.setCurrentIndex(1)
            self._draw(focus)
        self._show_selection(self.view.focus)
        self._toggle(self.follow.isChecked())

    def OnCreate(self, form):
        self.widget = self.FormToPySideWidget(form)
        self.cursor_timer = QtCore.QTimer(self.widget)
        self.cursor_timer.setSingleShot(True)
        self.cursor_timer.timeout.connect(self._follow_cursor)
        self.load_timer = QtCore.QTimer(self.widget)
        self.load_timer.setSingleShot(True)
        self.load_timer.timeout.connect(self._load_batch)
        root = QtWidgets.QVBoxLayout(self.widget)
        root.setContentsMargins(6, 4, 6, 4)
        root.setSpacing(4)
        bar = QtWidgets.QHBoxLayout()
        self.follow = QtWidgets.QCheckBox("联动")
        self.follow.setChecked(True)
        self.follow.toggled.connect(self._toggle)
        self.follow.setToolTip("选中节点时同步汇编和已打开的 F5。移动代码光标时反查图中节点。")
        bar.addWidget(self.follow)
        self.mode = QtWidgets.QComboBox()
        self.mode.addItems(["运算图", "指令图"])
        self.mode.activated.connect(self._mode_changed)
        bar.addWidget(self.mode)
        self.choices = QtWidgets.QComboBox()
        self.choices.setSizeAdjustPolicy(QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.choices.setMinimumContentsLength(5)
        self.choices.setToolTip("选择同一指令或伪代码行在图中的轮次和读写结果")
        self.choices.activated.connect(self._choose)
        bar.addWidget(self.choices, 1)
        self.view = _Canvas(self.widget)
        self.view.setMinimumSize(240, 115)
        self.view.selected.connect(self._selected)
        self.view.activated.connect(lambda: self._navigate("assembly"))
        self.view.setToolTip("单击联动代码，双击定位汇编。拖动空白处平移，Ctrl + 滚轮缩放。")
        fit = QtWidgets.QPushButton("适应")
        fit.clicked.connect(self.view.fit)
        bar.addWidget(fit)
        self.copy = QtWidgets.QPushButton("复制位置")
        self.copy.clicked.connect(self._copy)
        bar.addWidget(self.copy)
        self.controls = QtWidgets.QVBoxLayout()
        self.controls.addLayout(bar)
        root.addLayout(self.controls)
        root.addWidget(self.view, 1)
        footer = QtWidgets.QHBoxLayout()
        self.calls = QtWidgets.QPushButton("跨调用")
        self.calls.setMenu(QtWidgets.QMenu(self.calls))
        self.calls.setToolTip("按实测传值定位来源与使用者。紫色为寄存器，橙色虚线为内存。")
        footer.addWidget(self.calls)
        self.number = QtWidgets.QSpinBox()
        self.number.setPrefix("结果轮 ")
        self.number.setKeyboardTracking(False)
        self.number.setToolTip("输入结果轮次后按回车，或用上下键逐轮查看。下拉框可单独选择来源节点。")
        self.number.valueChanged.connect(self._change_round)
        footer.addWidget(self.number)
        self.first_difference = QtWidgets.QPushButton("首差")
        self.first_difference.clicked.connect(lambda: self.number.setValue(self.pin["difference_round"]))
        footer.addWidget(self.first_difference)
        self.info = _SelectionLabel()
        self.info.setTextFormat(Qt.TextFormat.PlainText)
        self.info.setSizePolicy(QtWidgets.QSizePolicy.Policy.Ignored, QtWidgets.QSizePolicy.Policy.Preferred)
        footer.addWidget(self.info, 1)
        self.assembly = QtWidgets.QPushButton("汇编")
        self.assembly.clicked.connect(lambda: self._navigate("assembly"))
        self.pseudo = QtWidgets.QPushButton("F5")
        self.pseudo.clicked.connect(lambda: self._navigate("pseudo"))
        self.pseudo.setShortcut(Qt.Key.Key_F5)
        for button in (fit, self.copy, self.assembly, self.pseudo, self.first_difference, self.calls):
            button.setStyleSheet("QPushButton {min-width: 0px; padding: 2px 6px;}")
        footer.addWidget(self.assembly)
        footer.addWidget(self.pseudo)
        self.controls.addLayout(footer)
        self.view.wide_changed.connect(self._layout)
        self.hooks = _CursorHooks(self)
        self.hooks.hook()
        if ida_hexrays.init_hexrays_plugin() and ida_hexrays.is_decompiler_usable():
            self.pseudo_hooks = _PseudoHooks(self)
            self.pseudo_hooks.hook()

    def _call_menu(self):
        import ida_funcs

        menu = self.calls.menu()
        menu.clear()
        calls = self.graph.get("calls", [])
        self.calls.setVisible(bool(calls))
        self.frames = {None: "外层"}
        if not calls:
            return
        self.calls.setText(f"跨调用 · {len(calls)}")
        names = {}
        for call in calls:
            ea = int(call["entry_pc"], 16)
            if ea not in names:
                try:
                    names[ea] = ida_funcs.get_func_name(ea) if _matches_idb(self.pin["target"], ea) else None
                except (ValueError, RuntimeError, OverflowError):
                    names[ea] = None
            self.frames[call["sequence"]] = f"{names[ea] or call['entry_pc']} #{call['sequence']}"
        for node in self.nodes:
            if "call_sequence" in node:
                node["frame_label"] = self.frames[node["call_sequence"]]
        for edge in reversed(self.graph["transfers"]):
            a, b = edge["from"], edge["to"]
            left, right = self.nodes[a], self.nodes[b]
            source = self.frames[left.get("call_sequence")]
            destination = self.frames[right.get("call_sequence")]
            detail = (f"{edge['register']} = {edge['value']}" if edge["kind"] == "register"
                      else f"{right['target']} +{edge['read_offset']}  ·  {edge['read_size']} B")
            sub = menu.addMenu(f"{source} → {destination}    {detail}")
            self._node_action(sub, "来源", a)
            self._node_action(sub, "使用", b)
        if self.graph["transfers"]:
            menu.addSeparator()
        for call in calls:
            seq = call["sequence"]
            end = f"返回 #{call['return_sequence']}" if "return_sequence" in call else "窗口内未见配对返回"
            sub = menu.addMenu(f"{self.frames[seq]}    {end}")
            for field, label in (("pc", "调用点"), ("entry_pc", "入口"), ("return_pc", "返回指令")):
                if field in call:
                    action = sub.addAction(f"{label}    {call[field]}")
                    action.triggered.connect(lambda checked=False, ea=int(call[field], 16): self._navigate("assembly", ea))

    def _node_action(self, menu, label, index):
        node = self.nodes[index]
        seq = f"#{node['sequence']}" if "sequence" in node else "入口"
        action = menu.addAction(f"{label}    {seq}    {node['target']}")
        action.triggered.connect(lambda: self._jump_node(index))

    def _jump_node(self, index):
        self._reveal(index, None)
        if self.follow.isChecked():
            self._navigate("linked")

    def _layout(self, wide):
        direction = QtWidgets.QBoxLayout.Direction
        self.controls.setDirection(direction.LeftToRight if wide else direction.TopToBottom)
        self.controls.setStretch(0, int(wide))
        self.controls.setStretch(1, int(wide))

    def _busy(self, active):
        for control in (self.copy, self.view, self.mode, self.choices, self.assembly, self.pseudo):
            control.setEnabled(not active)

    def _cancel_load(self):
        self.load_timer.stop()
        if self.job is not None:
            self.job.close()
            self.job = None
            self._busy(False)

    def _change_round(self, number):
        self._cancel_load()
        self.cursor_timer.stop()
        if number == self.graph["round"]:
            self._show_selection(self.view.focus)
            return
        self._busy(True)
        self._message(f"正在读取第 {number} 轮…")
        self.job = load_round(self.pin, number, self.live() if self.live else None)
        self.load_timer.start(45)

    def _load_batch(self):
        try:
            if "source" not in self.pin:
                if self.panel.running:
                    raise ValueError("请等当前执行结束再换轮。")
                if not self.panel.recorder or not self.live or self.live() is not self.panel.recorder:
                    raise ValueError("原轨迹已重置，保留当前图。重置前可先保存并复制。")
            next(self.job)
        except StopIteration as done:
            graph = done.value
            focus = reselect_node(self.graph, self.view.focus, graph)
            self._cancel_load()
            self.pin["graph"] = self.graph = graph
            self.pin["focus"] = focus
            self.nodes = graph["nodes"]
            self._render(focus)
        except (ValueError, OSError) as error:
            self._cancel_load()
            with QtCore.QSignalBlocker(self.number):
                self.number.setValue(self.graph["round"])
            self._show_selection(self.view.focus)
            self._message(str(error))
        else:
            self.load_timer.start(0)

    def _draw(self, index):
        with QtCore.QSignalBlocker(self.view):
            self.view.draw_graph(self.graph, index, self.mode.currentIndex() == 0)
        self.view.reframe()

    def _mode_changed(self):
        self.pin["compact"] = self.mode.currentIndex() == 0
        self._draw(self.view.focus)
        self._show_selection(self.view.focus)

    def _message(self, text):
        self.info.describe(text)

    def _show_selection(self, index, candidates=None):
        node = self.nodes[index]
        address = node_pc(node)
        if candidates is None:
            candidates = ([i for i, item in enumerate(self.nodes) if node_pc(item) == address]
                          if address is not None else [index])
            candidates.sort(key=lambda i: self.nodes[i].get("sequence", 0))
        self.choices.clear()
        for i in candidates:
            item = self.nodes[i]
            seq = f"#{item['sequence']}" if "sequence" in item else "入口"
            kind = "读 " if item["status"] == "read" else ""
            if "value_query" in self.pin:
                scope = self.frames[item.get("call_sequence")] if self.graph["calls"] else "计算"
                if self.graph["status"] == "partial":
                    scope = "部分核实 · " + scope
            else:
                scope = f"第 {item.get('round', self.graph['first_round'])} 轮"
            self.choices.addItem(f"{scope}  {seq}  {kind}{item['target']}", i)
        self.choices.setCurrentIndex(self.choices.findData(index))
        self.choices.setToolTip(f"当前有 {len(candidates)} 个对应节点，可切换指令记录或操作数。")
        self.assembly.setEnabled(address is not None)
        self.pseudo.setEnabled(address is not None)
        ready = location_request(self.pin, index)["ready"]
        if self.live is not None and not ready:
            self.copy.setText("保存并复制")
            self.copy.setToolTip("将本次执行另存为本地共享轨迹，复制带轨迹 ID 的 MCP 查询和节点位置。")
        else:
            self.copy.setText("复制 MCP" if ready else "复制位置")
            self.copy.setToolTip("复制带有轨迹 ID 的工具参数与节点位置" if ready else
                                 "复制节点位置与查询参数。使用轨迹 ID 打开历史记录可附带 ID。")
        value = node.get("value") or "?"
        if "comparison" in node:
            value = f"A {value}   B {node['comparison']['value'] or '?'}"
        prefix = f"{address:#x}   {node.get('instruction', '')}" if address is not None else "无对应指令"
        result = f"{node['target']} = {value}"
        short = f"{address:#x}  ·  {result}" if address is not None else result
        self.info.describe(f"{prefix}    ·    {result}", short, result, value)

    def _reveal(self, index, candidates):
        if index not in self.view.cards:
            self.mode.setCurrentIndex(1)
            self._draw(index)
        else:
            with QtCore.QSignalBlocker(self.view):
                self.view.choose(index)
        box = self.view.mapping().mapRect(self.view.cards[index])
        if not QtCore.QRectF(self.view.rect()).contains(box):
            self.view.pan += QtCore.QRectF(self.view.rect()).center() - box.center()
            self.view.update()
        self._show_selection(index, candidates)

    def _choose(self, row):
        candidates = [self.choices.itemData(i) for i in range(self.choices.count())]
        self._reveal(candidates[row], candidates)
        if self.follow.isChecked():
            self._navigate("linked")

    def _selected(self, index):
        self._show_selection(index)
        if self.follow.isChecked():
            self._navigate("linked")

    def _toggle(self, enabled):
        self.cursor_timer.stop()
        address = node_pc(self.nodes[self.view.focus]) if enabled else None
        self.panel.scope_highlight.set_graph_pc(address if address is not None and self._matches(address) else None)

    def _matches(self, address):
        try:
            if _matches_idb(self.pin["target"], address):
                return True
        except (ValueError, RuntimeError, OverflowError):
            pass
        self._message(f"无法核对 {address:#x} 的代码，已暂停本次定位。")
        return False

    def _navigate(self, mode, address=None):
        if address is None:
            address = node_pc(self.nodes[self.view.focus])
        if address is None or not self._matches(address):
            self.panel.scope_highlight.set_graph_pc(None)
            return
        self.panel.scope_highlight.set_graph_pc(address)
        self.cursor_timer.stop()
        self.syncing = True
        try:
            if mode == "pseudo":
                self.panel._jump_pseudocode(address)
            else:
                if mode == "linked":
                    widget = kw.find_widget(self.pseudo_title)
                    if widget is not None and kw.get_widget_type(widget) == kw.BWN_PSEUDOCODE:
                        view = ida_hexrays.get_widget_vdui(widget)
                        if view and view.cfunc:
                            self.panel.scope_highlight.show_pseudocode(view, address=address)
                self.panel._jump_assembly(address)
        finally:
            self.syncing = False

    def queue_cursor(self):
        if self.syncing or self.widget is None or self.job is not None or not self.follow.isChecked():
            return
        self.cursor_timer.start(25)

    def _follow_cursor(self):
        widget = kw.get_current_widget()
        if not widget or not self.follow.isChecked():
            return
        kind = kw.get_widget_type(widget)
        if kind == kw.BWN_PSEUDOCODE:
            self.pseudo_title = kw.get_widget_title(widget)
            addresses, preferred = _pseudocode_cursor(widget)
        elif kind == kw.BWN_DISASM:
            self.panel.note_code_view(widget)
            preferred = kw.get_screen_ea()
            addresses = {preferred}
        else:
            return
        matches, index = matching_nodes(self.nodes, addresses, self.view.focus, preferred)
        if index is None:
            self.panel.scope_highlight.set_graph_pc(None)
            self._message("此行在当前图中没有对应节点，保留原选择。")
        elif self._matches(node_pc(self.nodes[index])):
            self.panel.scope_highlight.set_graph_pc(node_pc(self.nodes[index]))
            self._reveal(index, matches)

    def _copy(self):
        if self.live is not None and not self.pin.get("source"):
            if self.panel.running or not self.panel.recorder or self.live() is not self.panel.recorder:
                self._message("当前仿真正在运行或已切换，无法保存原轨迹。")
                return
            from .trace_query import create_trace_path, open_saved_trace
            try:
                tid, path = create_trace_path()
                self.panel._write_trace_snapshot(path)
                with open_saved_trace(tid) as saved:
                    self.pin["snapshot"] = saved.snapshot
            except (ValueError, OSError) as error:
                self._message(f"保存失败  ·  {error}")
                return
            self.pin["source"] = tid
            self._show_selection(self.view.focus)
        request = location_request(self.pin, self.view.focus)
        QtWidgets.QApplication.clipboard().setText(json.dumps(request, ensure_ascii=False, indent=2))
        self._message("已复制 MCP 查询和节点位置。" if request["ready"] else "已复制节点位置，查询时需补充轨迹 ID。")

    def _disconnect(self):
        if self.panel.scope_highlight is not None:
            self.panel.scope_highlight.set_graph_pc(None)
        if self.pseudo_hooks is not None:
            self.pseudo_hooks.unhook()
            self.pseudo_hooks = None
        if self.hooks is not None:
            self.hooks.unhook()
            self.hooks = None
        if self.widget is not None:
            self._cancel_load()
            self.cursor_timer.stop()

    def shutdown(self):
        self._disconnect()
        if self.widget is not None:
            self.Close(kw.WCLS_DELETE_LATER)

    def OnClose(self, form):
        self._disconnect()
        self.widget = None
        self.pin = self.graph = self.nodes = None
