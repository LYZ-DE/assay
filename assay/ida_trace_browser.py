"""Browse live and saved recordings without touching the guest."""

from PySide6 import QtCore, QtGui, QtWidgets

from .trace_folding import fold_batches
from .trace_source import reads
from .trace_stack import stack_location
from .trace_values import has_output

TRACE_ROWS = 64
TRACE_STATUS = {"partial": "本条执行中断，差值可能不完整", "unconfirmed": "本条是否执行完成未确认"}


def memory_lines(row):
    for access in row.get("memory", ()):
        operation = "读" if access["kind"] == "read" else "写"
        target = access["address"]
        if "argument" in access:
            target = f"arg{access['argument']}+{access['offset']:#x}  [{target}]"
        elif "stack_offset" in access:
            target = f"{stack_location(access['stack_offset'])}  [{target}]"
        value = f" = {access['value']}" if "value" in access else ""
        yield f"{operation} {target}  {access['size']} B{value}"
    if row.get("memory_omitted"):
        yield f"另有 {row['memory_omitted']} 次访存未记录"


class TraceBrowser(QtCore.QObject):
    pin_requested = QtCore.Signal(object)

    def __init__(self, page, table, mono, jump, compare_actions, jump_assembly):
        super().__init__(page)
        self.table, self.mono, self.jump = table, mono, jump
        self.jump_assembly = jump_assembly
        table.verticalHeader().show()
        table.verticalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Fixed)
        self.recorder = self.scan = None
        self.recent = []
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._scan_batch)
        toolbar = QtWidgets.QWidget()
        toolbar.setStyleSheet("QPushButton {min-width: 0px; padding: 2px 5px;}")
        tools = QtWidgets.QHBoxLayout(toolbar)
        tools.setContentsMargins(0, 0, 0, 0)
        tools.setSpacing(4)
        self.search = QtWidgets.QLineEdit()
        self.search.setObjectName("assayTraceSearch")
        self.search.setPlaceholderText("地址、指令、#序号")
        self.search.setToolTip("搜索指令、地址、寄存器、值或访存（arg1、read、write）。输入 #123 定位第 123 条，"
                               "用 pc=0x1000,0x1004 精确匹配指令地址。stack 查栈读写，stack-0x14/4 查起始 SP 减 0x14 处的 4 字节。")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda: self._filter(delay=120))
        self.register = QtWidgets.QComboBox()
        self.register.setObjectName("assayTraceRegister")
        self.register.setToolTip("只显示所选寄存器发生变化的指令")
        self.register.currentIndexChanged.connect(self._filter)
        self.pseudo = QtWidgets.QPushButton("F5")
        self.pseudo.setObjectName("assayTracePseudocode")
        self.pseudo.setToolTip("定位所选指令对应的伪代码行")
        self.pseudo.clicked.connect(self._show_source)
        self.source = QtWidgets.QPushButton("来源")
        self.source.setObjectName("assayReadSource")
        self.source.setToolTip("选中一次读写或寄存器计算，回查字节来源和计算过程")
        self.source.clicked.connect(self._read_source)
        self.table.currentCellChanged.connect(self._source_state)
        table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._stack_menu)
        shortcut = QtGui.QShortcut(QtGui.QKeySequence("F5"), page)
        shortcut.setContext(QtCore.Qt.ShortcutContext.WidgetWithChildrenShortcut)
        shortcut.activated.connect(self.pseudo.click)
        self.compare = QtWidgets.QPushButton("对比")
        self.compare.setObjectName("assayTraceCompare")
        menu = QtWidgets.QMenu(self.compare)
        for action in compare_actions:
            menu.addAction(action)
        self.compare.setMenu(menu)
        self.compare.setVisible(bool(compare_actions))
        tools.addWidget(self.search, 1)
        for item in (self.register, self.source, self.pseudo, self.compare):
            tools.addWidget(item)
        self.bar = QtWidgets.QVBoxLayout()
        self.bar.setSpacing(4)
        self.bar.addWidget(toolbar)
        page.layout().insertLayout(0, self.bar)
        self.pager = QtWidgets.QWidget()
        pager = QtWidgets.QHBoxLayout(self.pager)
        pager.setContentsMargins(0, 0, 0, 0)
        pager.setSpacing(4)
        self.info = QtWidgets.QLabel()
        self.info.setMinimumWidth(94)
        pager.addWidget(self.info, 1)
        self.round_number = QtWidgets.QSpinBox()
        self.round_number.setKeyboardTracking(False)
        self.round_number.setPrefix("第 ")
        self.round_number.setToolTip("输入轮次后按回车，或用上下箭头查看相邻轮次")
        self.round_number.valueChanged.connect(self._show_round)
        pager.addWidget(self.round_number)
        self.fold = QtWidgets.QPushButton("折叠循环")
        self.fold.setCheckable(True)
        self.fold.setToolTip("选中折叠行点「归纳」查看单轮公式、变量与读写步长。双击展开原始数据。")
        self.fold.toggled.connect(self._filter)
        self.previous = QtWidgets.QPushButton("上一页")
        self.following = QtWidgets.QPushButton("下一页")
        self.latest = QtWidgets.QPushButton("最新")
        self.previous.clicked.connect(self._previous)
        self.following.clicked.connect(self._next)
        self.latest.clicked.connect(self._latest)
        for button in (self.fold, self.previous, self.following, self.latest):
            button.setStyleSheet("QPushButton { min-width: 0px; padding: 2px 5px; }")
            button.setSizePolicy(QtWidgets.QSizePolicy.Policy.Fixed, QtWidgets.QSizePolicy.Policy.Fixed)
            pager.addWidget(button)
        self.bar.addWidget(self.pager)
        page.installEventFilter(self)
        self.clear()

    def eventFilter(self, obj, event):
        if event.type() == QtCore.QEvent.Type.Resize:
            inline = event.size().width() >= 660
            direction = QtWidgets.QBoxLayout.Direction
            self.bar.setDirection(direction.LeftToRight if inline else direction.TopToBottom)
            self.bar.setStretch(0, int(inline))
            self.bar.setStretch(1, 0)
        return False

    def clear(self):
        self.timer.stop()
        self.recorder = self.scan = None
        self.recent = []
        self.group_row = None
        self.return_sequence = None
        self.visible = []
        self.matches = []
        self.round_number.hide()
        self.fold.setChecked(False)
        self.search.clear()
        self.register.clear()
        self.register.addItem("全部", "")
        self.pager.hide()
        self.pseudo.setEnabled(False)
        self.source.setEnabled(False)
        self.search.setEnabled(False)
        self.register.setEnabled(False)
        self.table.setRowCount(0)

    def sync(self, recorder, recent, names, running):
        if recorder is not self.recorder:
            self.clear()
            with QtCore.QSignalBlocker(self.register):
                for name in sorted(names):
                    self.register.addItem(name.upper(), name)
            self.recorder = recorder
        # Archives have no live tail. Start at the first page, with loops folded.
        self.recent = None if recent is None else list(recent)
        if self.recent is None and recorder is not None:
            with QtCore.QSignalBlocker(self.fold):
                self.fold.setChecked(True)
        active = bool(recorder and recorder.retained) and not running
        self.search.setEnabled(active)
        self.register.setEnabled(active)
        self.timer.stop()
        self.scan = None
        self.group_row = None
        self.round_number.hide()
        if active:
            self._filter()
        else:
            self.pager.hide()
            self._display(self.recent or [], latest=True)
            self.pseudo.setEnabled(False)

    def _filter(self, *, delay=0):
        if not self.recorder or not self.search.isEnabled():
            return
        self.return_sequence = None
        self.timer.stop()
        self.scan = None
        self.group_row = None
        self.round_number.hide()
        self.filtered = bool(self.search.text().strip() or self.register.currentData())
        self.info.setToolTip("")
        self.fold.setVisible(not self.filtered)
        self.fold.setText("取消折叠" if self.fold.isChecked() else "折叠循环")
        if self.filtered or self.fold.isChecked() or self.recent is None:
            self.offsets = [0]
            self._start_page(delay=delay if self.filtered else 0)
        else:
            self.offsets = []
            self._display(self.recent, latest=True)
            more = self.recorder.retained > len(self.recent)
            self.pager.setVisible(self.recorder.retained > 1)
            self.info.setText(f"最近 {len(self.recent)} 条" if more else f"共 {len(self.recent)} 条")
            self.previous.setVisible(more)
            self.previous.setText("从头查看")
            self.previous.setEnabled(True)
            self.following.hide()
            self.latest.hide()

    def _start_page(self, delay=0):
        self.scan = self.recorder.search_batches(self.search.text(), self.register.currentData(),
                                                 offset=self.offsets[-1])
        self.folding = self.fold.isChecked() and not self.filtered
        if self.folding:
            self.scan = fold_batches(self._progress(self.scan))
        self.info.setToolTip("")
        self.matches = []
        self.next_offset = None
        self._display([])
        self.pager.show()
        self.previous.show()
        self.previous.setText("上一页")
        self.previous.setEnabled(len(self.offsets) > 1)
        self.following.show()
        self.following.setEnabled(False)
        self.latest.setVisible(not self.folding and (self.filtered or self.recent is not None))
        self.latest.setText("清除" if self.filtered else "最新")
        self.info.setText("正在折叠…" if self.folding else "正在检索…")
        self.timer.start(delay)

    def _progress(self, batches):
        for batch in batches:
            if batch:
                self.info.setText(f"已读至 #{batch[-1][1]['sequence']:,}")
            yield batch

    def _scan_batch(self):
        if self.scan is None:
            return
        try:
            batch = next(self.scan, None)
        except (OSError, ValueError) as error:
            self.scan = None
            self.info.setText("读取失败")
            self.info.setToolTip(str(error))
            return
        if self.group_row is not None:
            if batch is None:
                self.scan = None
                self._display(self.round_rows)
                if self.round_column < len(self.round_rows):
                    self.table.setCurrentCell(self.round_column, 0)
                    event = self.round_rows[self.round_column]
                    if self.round_navigation == "pseudo":
                        self.jump(event)
                    elif self.round_navigation == "assembly":
                        self.jump_assembly(int(event["address"], 16))
            else:
                self.round_rows.extend(row for _, row in batch)
                self.timer.start(0)
            return
        for offset, row in batch or ():
            if len(self.matches) == TRACE_ROWS:
                self.next_offset = offset
                break
            self.matches.append(row)
        if batch is not None and self.next_offset is None:
            self.timer.start(0)
            return
        self.scan = None
        self._show_page()

    def _show_page(self):
        self._display(self.matches)
        count = len(self.matches)
        paged = len(self.offsets) > 1 or self.next_offset is not None
        self.previous.setVisible(paged)
        self.following.setVisible(paged)
        prefix = f"第 {len(self.offsets)} 页 · " if paged else "匹配 "
        if self.folding:
            total = sum(row.get("last_sequence", row["sequence"]) - row["sequence"] + 1 for row in self.matches)
            self.info.setText(f"{total:,} 条 → {count} 行")
            self.info.setToolTip(f"第 {len(self.offsets)} 页，共显示 {total:,} 条原始指令")
        else:
            if not self.filtered and not paged:
                prefix = "共 "
            self.info.setText(f"{prefix}{count} 条" if count else "无匹配记录")
        self.previous.setEnabled(len(self.offsets) > 1)
        self.following.setEnabled(self.next_offset is not None)

    def expand(self, row, iteration=1, offset=1, navigation=None):
        if not 0 <= row < len(self.visible) or self.visible[row]["status"] != "repeated":
            return False
        self.group_row = row
        self.round_column = offset - 1
        count = self.matches[row]["iterations"]
        self.fold.hide()
        self.previous.hide()
        self.following.hide()
        self.latest.setText("返回概览")
        self.latest.show()
        with QtCore.QSignalBlocker(self.round_number):
            self.round_number.setRange(1, count)
            self.round_number.setSuffix(f" / {count} 轮")
            self.round_number.setValue(iteration)
        self.round_number.show()
        self._show_round(navigation=navigation)
        return True

    def _show_round(self, *, navigation=None):
        if self.group_row is None:
            return
        self.round_navigation = navigation
        group = self.matches[self.group_row]
        start = group["sequence"] + (self.round_number.value() - 1) * group["period"]
        end = start + group["period"] - 1
        self.scan = self.recorder.search_batches(first_sequence=start, last_sequence=end)
        self.round_rows = []
        self.info.setText(f"#{start} – {end}")
        self._display([])
        self.timer.start(0)

    def _previous(self):
        if not self.offsets:
            self.offsets = [0]
        elif len(self.offsets) > 1:
            self.offsets.pop()
        self._start_page()

    def _next(self):
        if self.next_offset is not None:
            self.offsets.append(self.next_offset)
            self._start_page()

    def _latest(self):
        if self.return_sequence is not None:
            self.show_filter(f"#{self.return_sequence}")
            return
        if self.group_row is not None:
            self.timer.stop()
            self.scan = None
            row, self.group_row = self.group_row, None
            self.round_number.hide()
            self.latest.hide()
            self.fold.show()
            self._show_page()
            self.table.setCurrentCell(row, 0)
            return
        with QtCore.QSignalBlocker(self.search), QtCore.QSignalBlocker(self.register):
            self.search.clear()
            self.register.setCurrentIndex(0)
        self._filter()

    def _show_source(self):
        index = self.table.currentRow()
        if 0 <= index < len(self.visible):
            self.jump(self.visible[index])

    def show_addresses(self, addresses):
        self.show_filter("pc=" + ",".join(hex(ea) for ea in sorted(addresses)))

    def _stack_menu(self, position):
        index = self.table.rowAt(position.y())
        if not self.search.isEnabled() or not 0 <= index < len(self.visible):
            return
        spans = dict.fromkeys((a["stack_offset"], a["size"]) for a in self.visible[index].get("memory", ())
                              if "stack_offset" in a)
        if not spans:
            return
        self.table.setCurrentCell(index, 0)
        menu = QtWidgets.QMenu(self.table)
        for offset, size in spans:
            location = stack_location(offset)
            action = menu.addAction(f"查看栈读写    {location}  ·  {size} B")
            action.setData(f"{location}/{size}")
        chosen = menu.exec(self.table.viewport().mapToGlobal(position))
        if chosen:
            self.show_filter(chosen.data())
        menu.deleteLater()

    def show_filter(self, text="", register=""):
        with QtCore.QSignalBlocker(self.search), QtCore.QSignalBlocker(self.register):
            self.register.setCurrentIndex(self.register.findData(register))
            self.search.setText(text)
            self.search.setCursorPosition(0)
        self._filter()

    def _source_state(self):
        i = self.table.currentRow()
        event = self.visible[i] if 0 <= i < len(self.visible) else None
        loop = bool(event and event["status"] == "repeated")
        self.source.setText("归纳" if loop else "来源")
        self.source.setToolTip("查看各轮公式、寄存器与读写步长" if loop else "查看字节来源和计算过程")
        self.source.setEnabled(bool(self.search.isEnabled() and event and
                                    (loop or (event["status"] == "completed" and (reads(event) or has_output(event))))))

    def _read_source(self):
        from .ida_read_source import ReadSourceDialog
        from .ida_trace_values import ValueHistoryDialog

        row = self.table.currentRow()
        event = self.visible[row]
        if event["status"] == "repeated":
            self.open_loop()
            return
        byte_view = reads(event) and not (self.register.currentData() and has_output(event))
        dialog_type = ReadSourceDialog if byte_view else ValueHistoryDialog
        dialog = dialog_type(self.table, self.recorder, event)
        dialog.exec()
        if dialog.pinned:
            self.pin_requested.emit(dialog.pinned)
        elif dialog.destination is not None:
            self.show_filter(f"#{dialog.destination}")
            self.return_sequence = event["sequence"]
            self.latest.setText("返回读取" if byte_view else "返回结果")
        dialog.deleteLater()

    def open_loop(self, *, last_graph=False):
        from .ida_trace_loop import LoopDialog

        row = self.table.currentRow()
        if not 0 <= row < len(self.visible) or self.visible[row]["status"] != "repeated":
            return
        dialog = LoopDialog(self.table, self.recorder, self.visible[row], last_graph=last_graph)
        dialog.exec()
        if dialog.pinned:
            self.pin_requested.emit(dict(dialog.pinned, group=self.visible[row]))
        elif dialog.destination is not None:
            self.expand(row, *dialog.destination)
        dialog.deleteLater()

    def _display(self, rows, *, latest=False):
        self.visible = rows
        table = self.table
        table.setRowCount(0)
        table.setRowCount(len(rows))
        self.pseudo.setEnabled(bool(rows))
        for row, event in enumerate(rows):
            if event["status"] == "repeated":
                instruction = f"▶ {event['iterations']:,} 轮 × {event['period']} 条"
                changes = [f"#{event['sequence']} – {event['last_sequence']}  ·  双击展开",
                           "点「归纳」核对各轮计算和读写。PC 为末轮结束位置。"]
            else:
                instruction = event["disassembly"]
                changes = [f"{name.upper()}  {values['before']} → {values['after']}"
                           for name, values in event["changes"].items()]
                changes.extend(memory_lines(event))
            status = TRACE_STATUS.get(event["status"], "")
            has_stack = any("stack_offset" in a for a in event.get("memory", ()))
            table.setVerticalHeaderItem(row, QtWidgets.QTableWidgetItem(str(event["sequence"])))
            for column, text in enumerate((event["address"], instruction, event["next_pc"],
                                           "   ".join(changes) or "—")):
                item = QtWidgets.QTableWidgetItem(text)
                item.setFont(self.mono)
                tip = "\n".join([*changes, status]).strip() if column == 3 else text
                if has_stack:
                    tip += "\n右键查看该栈位置的全部读写"
                item.setToolTip(tip)
                if status and column == 3:
                    item.setText(f"{text}  [{status}]")
                table.setItem(row, column, item)
        if rows:
            selected = len(rows) - 1 if latest else 0
            if self.recent is None and self.folding:
                selected = max(range(len(rows)), key=lambda i: rows[i].get("iterations", 0))
            table.setCurrentCell(selected, 0)
            if latest:
                table.scrollToBottom()
            elif selected:
                table.scrollToItem(table.item(selected, 0))
            else:
                table.scrollToTop()
