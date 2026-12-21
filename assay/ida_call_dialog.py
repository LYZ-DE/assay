"""Choose a direct caller and preview integer and buffer changes."""

from PySide6 import QtCore, QtGui, QtWidgets

from .call_stack import supply_stack_bytes
from .ida_call_inputs import list_sites
from .ida_flow_style import palette


def path_evidence(row):
    lines = []
    for item in row.get("path_values", ()):
        value = item.get("value", "未确认")
        source = " → ".join(item.get("sources", ())) or item.get("reason", "")
        lines.append(f"路径 {item['path']}    {value}    {source}")
    return "\n".join(lines)


def _preview(buffer):
    data = bytes.fromhex(buffer["data_hex"])
    text = data.rstrip(b"\0")
    if (buffer["kind"] in ("string", "stack_bytes") and len(text) >= 3
            and all(32 <= b < 127 for b in text)):
        content = '"' + text[:20].decode("ascii") + ("…" if len(text) > 20 else "") + '"'
    else:
        content = data[:8].hex(" ") + ("…" if len(data) > 8 else "")
    return f"{content}  ·  {len(data)} B"


def _stack_preview(parts):
    result = []
    for part in parts:
        data = part.get("data_hex") or part.get("supplied_hex")
        if data:
            result.extend(bytes.fromhex(data).hex(" ").split())
        else:
            result.extend(["??"] * part["size"])
    return " ".join(result[:8]) + ("…" if len(result) > 8 else "")


class CallInputsDialog(QtWidgets.QDialog):
    def __init__(self, parent, case, signature, entries, page, *, direct=False):
        super().__init__(parent)
        self.direct = direct
        self.case, self.signature, self.entries = case, signature, entries
        self.setWindowTitle(f"确认调用参数 · {case.name}" if direct else f"从调用点填入 · {case.name}")
        self.resize(820, 370)
        self.colors = c = palette(self)
        layout = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        top.addWidget(QtWidgets.QLabel("调用位置"))
        self.calls = QtWidgets.QComboBox()
        self.calls.setSizeAdjustPolicy(QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.calls.currentIndexChanged.connect(self._select_site)
        self.calls.setMinimumHeight(30)
        top.addWidget(self.calls, 1)
        if direct:
            site = page["sites"][0]
            self.calls.hide()
            top.addWidget(QtWidgets.QLabel(f"{site['caller']}   {site['call_site']}    →    {case.name}"), 1)
        self.more = QtWidgets.QPushButton("加载更多")
        self.more.clicked.connect(self._more)
        top.addWidget(self.more)
        layout.addLayout(top)
        self.table = QtWidgets.QTableWidget(0, 5)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(max(self.fontMetrics().height() + 12, 31))
        self.table.setShowGrid(False)
        self.table.setStyleSheet(f"""
            QTableWidget {{ border: none; background: {c['paper']}; color: {c['ink']};
                selection-background-color: {c['selection']}; selection-color: {c['ink']}; }}
            QTableWidget::item {{ padding: 0 9px; }}
            QHeaderView::section {{ padding: 6px 9px; background: {c['node']};
                color: {c['mute']}; border: none; }}
        """)
        self.table.setHorizontalHeaderLabels(["参数", "入口位置", "当前值", "调用点输入", "来源 / 未填原因"])
        self.table.setColumnHidden(2, direct)
        self.table.horizontalHeader().setDefaultAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter)
        self.table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table, 1)
        self.fragments = QtWidgets.QTableWidget(0, 4)
        self.fragments.setObjectName("assayCallerStackBytes")
        self.fragments.cellDoubleClicked.connect(self._fill_fragment)
        self.fragments.setStyleSheet(self.table.styleSheet())
        self.fragments.setHorizontalHeaderLabels(["参数", "调用前栈位置", "最终字节", "写入来源"])
        self.fragments.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.fragments.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.fragments.verticalHeader().hide()
        self.fragments.verticalHeader().setDefaultSectionSize(self.table.verticalHeader().defaultSectionSize())
        self.fragments.setShowGrid(False)
        header = self.fragments.horizontalHeader()
        header.setDefaultAlignment(self.table.horizontalHeader().defaultAlignment())
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)
        self.fragments.hide()
        layout.addWidget(self.fragments, 2)
        self.note = QtWidgets.QLabel()
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        actions = QtWidgets.QHBoxLayout()
        self.replace = QtWidgets.QCheckBox("替换已填的值和缓冲区")
        self.replace.setVisible(not direct)
        self.replace.setEnabled(any(any(entry) for entry in entries))
        self.replace.toggled.connect(self._refresh)
        actions.addWidget(self.replace)
        self.inferred = QtWidgets.QCheckBox("采用推测长度")
        self.inferred.setToolTip("将指针后一个整数视为字节数，仅适用于本次选择的调用点。")
        self.inferred.toggled.connect(self._refresh)
        actions.addWidget(self.inferred)
        actions.addStretch()
        self.fill = QtWidgets.QPushButton()
        self.fill.clicked.connect(self.accept)
        self.fill.setDefault(True)
        self.fill.setStyleSheet(f"QPushButton:enabled {{color: {c['paper']}; background: {c['input']};"
                                "border: none; padding: 6px 16px; border-radius: 3px; font-weight: bold;}")
        actions.addWidget(self.fill)
        cancel = QtWidgets.QPushButton("取消")
        cancel.clicked.connect(self.reject)
        actions.addWidget(cancel)
        layout.addLayout(actions)
        self._append(page)

    def _more(self):
        self._append(list_sites(self.case, self.signature, self.next_offset))

    def _append(self, page):
        start = self.calls.count()
        self.next_offset = page["next_offset"]
        self.more.setVisible(self.next_offset is not None)
        for site in page["sites"]:
            label = (f"{site['caller']}    {site['call_site']}     ·     "
                     f"已识别 {site['resolved']} / {len(site['arguments'])} 项")
            if site.get("candidates"):
                label += f"    ·    待确认 {site['candidates']} 项"
            self.calls.addItem(label, site)
        if self.calls.count() > start:
            self.calls.setCurrentIndex(start)

    def _select_site(self):
        self.site = self.calls.currentData()
        self.inferred.setChecked(False)
        self._refresh()

    def _fill_fragment(self, index, column):
        target = self.fragments.item(index, column).data(QtCore.Qt.ItemDataRole.UserRole)
        if not target:
            return
        arg, offset, size, previous = target
        row = self.site["arguments"][arg - 1]
        text, accepted = QtWidgets.QInputDialog.getText(
            self, "补齐未知字节", f"{row['name']} +{offset:#x}    请填写 {size} 个十六进制字节", text=previous)
        if not accepted:
            return
        try:
            supply_stack_bytes(row, offset, text)
        except ValueError as error:
            self.note.setText(str(error))
            return
        self._refresh()

    def _show_fragments(self, row):
        for part in row.get("stack_fragments", ()):
            pos = row["source_stack_offset"] + part["offset"]
            known = "data_hex" in part
            data = bytes.fromhex(part["data_hex"]).hex(" ") if known else "??  " * min(8, part["size"])
            source = " → ".join(part["sources"])
            if "supplied_hex" in part:
                data = bytes.fromhex(part["supplied_hex"]).hex(" ")
                source = "手动补入" + (f"  ·  原写入 {part['sources'][-1]}" if source else "")
            elif not known:
                source = f"{source}  ·  写入值未知" if source else "未见写入"
                if not row.get("shared_stack"):
                    source += "  ·  双击补齐"
            cells = (row["name"], f"RSP+{pos:#x}", data.strip(), source)
            index = self.fragments.rowCount()
            self.fragments.insertRow(index)
            for col, (text, role) in enumerate(zip(cells, ("ink", "memory", "input", "op"))):
                item = QtWidgets.QTableWidgetItem(text)
                if not known and not row.get("shared_stack"):
                    item.setData(QtCore.Qt.ItemDataRole.UserRole,
                                 (row["index"], part["offset"], part["size"], part.get("supplied_hex", "")))
                tone = "register" if "supplied_hex" in part else role if known else "unknown"
                item.setForeground(QtGui.QColor(self.colors[tone]))
                item.setToolTip(f"缓冲区 +{part['offset']:#x}  ·  {part['size']} B\n{source}")
                self.fragments.setItem(index, col, item)

    def _refresh(self):
        self.changes = {}
        self.table.setRowCount(0)
        self.fragments.setRowCount(0)
        has_buffer = False
        for index, (row, entry) in enumerate(zip(self.site["arguments"], self.entries)):
            current, data, size = entry
            value = row.get("value")
            location = row["register"].upper() if "register" in row else f"RSP+{row['stack_offset']:#x}"
            reason = row.get("reason") or " → ".join(row.get("sources", ()))
            if row.get("path_values"):
                if value is not None:
                    reason = f"{len(row['path_values'])} 条路径取值一致"
                else:
                    choices = dict.fromkeys(p.get("value", "?") for p in row["path_values"])
                    reason = "路径取值  " + " / ".join(choices)
            buffer = row.get("buffer") or row.get("candidate_buffer")
            eligible = value is not None
            on_stack = "source_stack_offset" in row
            if on_stack:
                self._show_fragments(row)
                if not buffer and row.get("stack_fragments"):
                    value = _stack_preview(row["stack_fragments"])
            if buffer:
                has_buffer = True
                value = _preview(buffer)
                eligible = "buffer" in row or self.inferred.isChecked()
                origin = f"调用前 RSP+{row['source_stack_offset']:#x}" if on_stack else row["source_address"]
                length = "栈数组" if on_stack else "IDA 数据项"
                if "candidate_buffer" in row:
                    length = f"按参数 {buffer['length_argument']} 推测"
                reason = f"{origin}  ·  {length}"
            if eligible and (not any(entry) or self.replace.isChecked()):
                self.changes[index] = row
            if data or size:
                current = f"{size} B" if size else "缓冲区"
            cells = (row["name"], location, current or "—", value or "—", reason)
            self.table.insertRow(index)
            for column, text in enumerate(cells):
                item = QtWidgets.QTableWidgetItem(text)
                tooltip = [text]
                if column in (3, 4) and row.get("path_values"):
                    tooltip.append(path_evidence(row))
                if column in (3, 4) and (on_stack or "source_address" in row):
                    address = f"调用前 RSP{row['source_stack_offset']:+#x}" if on_stack else row["source_address"]
                    tooltip.extend(["数据地址  " + address, "来源指令  " + " → ".join(row["sources"])])
                    if buffer:
                        tooltip.append(buffer["data_hex"][:128] + ("…" if buffer["size"] > 64 else ""))
                item.setToolTip("\n".join(tooltip))
                if column == 3 and index in self.changes:
                    item.setForeground(QtGui.QColor(self.colors["input"]))
                    font = QtGui.QFont(item.font())
                    font.setBold(True)
                    item.setFont(font)
                elif column == 1:
                    role = "register" if "register" in row else "memory"
                    item.setForeground(QtGui.QColor(self.colors[role]))
                elif column == 4:
                    role = "op" if "value" in row or buffer else "unknown"
                    item.setForeground(QtGui.QColor(self.colors[role]))
                self.table.setItem(index, column, item)
        self.fragments.setVisible(bool(self.fragments.rowCount()))
        if self.fragments.rowCount() and self.height() < 440:
            self.resize(self.width(), 440)
        candidates = any("candidate_buffer" in r for r in self.site["arguments"])
        self.inferred.setVisible(candidates)
        if self.direct and candidates and self.inferred.isChecked():
            self.note.setText("已采用推测长度。载入时将字节复制到独立的仿真缓冲区。")
        elif candidates:
            self.note.setText("请确认相邻参数表示字节数。勾选「采用推测长度」后，才会填入候选缓冲区。")
        elif any("stack_fragments" in r and "reason" in r for r in self.site["arguments"]):
            self.note.setText("双击下表的 ?? 可手动补入字节。未确认的栈缓冲区不会自动填入。")
        elif has_buffer:
            self.note.setText("高亮项将写入参数表。数据会复制到独立的仿真缓冲区，悬停查看来源指令。")
        else:
            self.note.setText("高亮项将写入参数表。未确认的参数保持原样。")
        self.fill.setEnabled(self.direct or bool(self.changes))
        if self.direct:
            self.fill.setText("载入仿真" if len(self.changes) == len(self.entries) else "补全参数…")
        else:
            self.fill.setText(f"填入 {len(self.changes)} 项")
