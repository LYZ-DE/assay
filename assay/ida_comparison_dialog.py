"""Select labeled saved runs from the project's local history."""

from PySide6 import QtCore, QtWidgets

from .ida_trace_browser import memory_lines
from .trace_compare import compare_traces
from .trace_query import list_comparisons, query_trace
from .trace_stack import stack_location


_STOP_NAMES = {
    "returned": "函数返回", "range_end": "到达范围末尾", "breakpoint": "命中断点",
    "memory_fault": "访存受阻", "outside_code": "跳出仿真范围",
    "timeout": "执行超时", "instruction_limit": "达到指令上限",
}


class ComparisonHistoryDialog(QtWidgets.QDialog):
    def __init__(self, parent, target, *, multiple=False, compare_count=None):
        super().__init__(parent)
        self.target = target
        self.multiple = multiple
        self.compare_count = compare_count
        self.items = []
        self.selected = {}
        self.cursors = [None]
        self.page = 0
        self.next_cursor = None
        self.setWindowTitle("历史对照")
        if compare_count:
            self.setWindowTitle("选择与本次比较的对照" if compare_count == 1 else "选择两份历史对照")
        self.resize(760, 440)
        layout = QtWidgets.QVBoxLayout(self)
        self.table = QtWidgets.QTableWidget(0, 4)
        self.table.setObjectName("assayComparisonHistoryTable")
        self.table.setHorizontalHeaderLabels(["运行标签", "停机结果", "Trace ID", "运行配置 ID"])
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(
            QtWidgets.QAbstractItemView.SelectionMode.ExtendedSelection if multiple
            else QtWidgets.QAbstractItemView.SelectionMode.SingleSelection
        )
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.table.itemDoubleClicked.connect(lambda _item: self.accept() if not multiple else None)
        layout.addWidget(self.table, 1)

        self.status = QtWidgets.QLabel()
        self.status.setObjectName("assayComparisonHistoryStatus")
        self.status.setWordWrap(True)
        self.status.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        actions = QtWidgets.QHBoxLayout()
        self.previous = QtWidgets.QPushButton("上一页")
        self.previous.clicked.connect(self._previous_page)
        self.following = QtWidgets.QPushButton("下一页")
        self.following.clicked.connect(self._next_page)
        self.selection_status = QtWidgets.QLabel()
        self.confirm = QtWidgets.QPushButton("加入所选轨迹" if multiple else "复跑所选对照")
        if compare_count:
            self.confirm.setText("比较轨迹")
        self.confirm.setObjectName("assayComparisonHistoryAccept")
        self.confirm.clicked.connect(self.accept)
        cancel = QtWidgets.QPushButton("取消")
        cancel.clicked.connect(self.reject)
        for control in (self.previous, self.following, self.selection_status):
            actions.addWidget(control)
        actions.addStretch(1)
        actions.addWidget(self.confirm)
        actions.addWidget(cancel)
        layout.addLayout(actions)
        self._load()

    def _load(self):
        self.items = []
        self.next_cursor = None
        try:
            result = list_comparisons(target=self.target, cursor=self.cursors[self.page], limit=32)
            self.items = result["items"]
            self.next_cursor = result["next_cursor"]
            text = f"第 {self.page + 1} 页 · {len(self.items)} 条对照"
            if not self.items:
                text += " · " + ("本页无匹配记录，可继续下一页" if self.next_cursor else "没有更多匹配记录")
                if self.compare_count and not self.next_cursor and not self.page:
                    text += "。请先在执行轨迹的「对比」菜单中保留一次运行。"
            elif self.compare_count == 2:
                text += " · 按住 Ctrl 选两条记录"
            self.status.setText(text)
        except (OSError, ValueError) as error:
            self.status.setText(f"读取历史对照失败。{error}")
        with QtCore.QSignalBlocker(self.table):
            self.table.clearSelection()
            self.table.setRowCount(len(self.items))
            for row, item in enumerate(self.items):
                stop = item["stop"]
                outcome = _STOP_NAMES.get(stop["reason"], stop["reason"])
                if stop.get("return_value") is not None:
                    outcome += f" · {stop['return_value']}"
                for column, value in enumerate((item["label"], outcome, item["trace_id"], item["config_id"])):
                    cell = QtWidgets.QTableWidgetItem(value[:10] + "…" if column >= 2 and self.compare_count else value)
                    cell.setToolTip(value)
                    self.table.setItem(row, column, cell)
                if item["trace_id"] in self.selected:
                    index = self.table.model().index(row, 0)
                    self.table.selectionModel().select(
                        index, QtCore.QItemSelectionModel.SelectionFlag.Select | QtCore.QItemSelectionModel.SelectionFlag.Rows
                    )
        self.previous.setEnabled(self.page > 0)
        self.following.setEnabled(self.next_cursor is not None)
        self._render_selection()

    def _previous_page(self):
        if self.page > 0:
            self.page -= 1
            self._load()

    def _next_page(self):
        if self.next_cursor is not None:
            del self.cursors[self.page + 1:]
            self.cursors.append(self.next_cursor)
            self.page += 1
            self._load()

    def _selection_changed(self):
        if not self.multiple:
            self.selected.clear()
        else:
            for item in self.items:
                self.selected.pop(item["trace_id"], None)
        for index in self.table.selectionModel().selectedRows():
            item = self.items[index.row()]
            self.selected[item["trace_id"]] = item
        self._render_selection()

    def _render_selection(self):
        self.selection_status.setText(f"已选择 {len(self.selected)} 条")
        self.confirm.setEnabled(len(self.selected) == self.compare_count if self.compare_count else bool(self.selected))


_REASONS = {
    "instruction_address": "指令地址不同", "instruction_size": "指令长度不同",
    "instruction_status": "执行状态不同", "next_pc": "下一条指令不同",
    "register_change": "寄存器变化不同", "stop_reason": "停止原因不同",
    "recorded_length": "记录长度不同", "missing_rows": "轨迹有缺失",
    "incomplete_instruction": "指令未执行完", "unconfirmed_instruction": "指令完成状态未知",
    "shorter_trace_incomplete": "较短的轨迹提前中止", "incompatible_target": "架构或调用约定不一致",
    "recorded_rows_match": "已记录的比较项一致",
}


def _plain(text=""):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    label.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def _observation_title(kind, observation):
    if kind == "initial_registers":
        return "初始寄存器不同    " + "、".join(name.upper() for name in observation)
    prefix = f"#{observation['sequence']:,}    "
    if kind == "register":
        return prefix + "寄存器变化不同    " + "、".join(name.upper() for name in observation["names"])
    a, b = (observation[side]["access"] for side in ("left", "right"))
    offset = observation["byte_offsets"][0]
    target = (f"参数 {a['argument']} + {a['offset'] + offset:#x}" if "argument" in a
              else stack_location(a["stack_offset"] + offset) if "stack_offset" in a
              else hex(int(a["address"], 16) + offset))
    values = [int(access["value"], 16) >> (8 * offset) & 255 for access in (a, b)]
    operation = "读取" if kind == "read" else "写入"
    more = len(observation["byte_offsets"]) - 1
    return (f"{prefix}{operation}不同    {target}    {values[0]:#04x} / {values[1]:#04x}"
            + (f"    另有 {more} 字节不同" if more else ""))


class TraceDifferenceDialog(QtWidgets.QDialog):
    """Compare one bounded page per UI tick. Never treat partial evidence as equality."""

    def __init__(self, parent, left, right):
        super().__init__(parent)
        self.setWindowTitle("轨迹对比")
        self.resize(700, 410)
        self.ids = (left["trace_id"], right["trace_id"])
        self.destination = None
        self.flow_summary = None
        self.flow_divergence = None
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._advance)
        root = QtWidgets.QVBoxLayout(self)
        self.mode = QtWidgets.QComboBox()
        self.mode.addItem("控制流", None)
        names = [set(query_trace(tid, limit=0)["summary"]["register_names"]) for tid in self.ids]
        for name in sorted(names[0] & names[1]):
            self.mode.addItem(f"控制流 + {name.upper()}", name)
        self.mode.currentIndexChanged.connect(self._restart)
        root.addWidget(self.mode)
        self.heading = _plain()
        font = self.heading.font()
        font.setBold(True)
        self.heading.setFont(font)
        root.addWidget(self.heading)
        self.evidence = _plain()
        root.addWidget(self.evidence)
        self.sites = QtWidgets.QListWidget()
        self.sites.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.sites.setToolTip("选择一项查看两侧指令。只列对齐记录中各类最早观察到的差异，先后顺序不能证明因果。")
        self.sites.currentRowChanged.connect(self._show_site)
        root.addWidget(self.sites)
        grid = QtWidgets.QGridLayout()
        root.addLayout(grid, 1)
        self.details, self.buttons = {}, {}
        for column, (key, item) in enumerate((("left", left), ("right", right))):
            grid.setColumnStretch(column, 1)
            grid.addWidget(_plain(item["label"]), 0, column)
            self.details[key] = QtWidgets.QPlainTextEdit()
            self.details[key].setReadOnly(True)
            grid.addWidget(self.details[key], 1, column)
            actions = QtWidgets.QHBoxLayout()
            grid.addLayout(actions, 2, column)
            for pseudo, text in ((False, "定位汇编"), (True, "定位 F5")):
                button = QtWidgets.QPushButton(text)
                button.clicked.connect(lambda checked=False, side=key, f5=pseudo: self._jump(side, f5))
                actions.addWidget(button)
                self.buttons[key, pseudo] = button
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.reject)
        root.addWidget(close, 0, QtCore.Qt.AlignmentFlag.AlignRight)
        self._restart()

    def _restart(self):
        self.continuation = self.report = None
        self.observations = {}
        self.sites.clear()
        self.sites.hide()
        self.heading.setText("正在比较…")
        self.evidence.clear()
        for text in self.details.values():
            text.clear()
        for button in self.buttons.values():
            button.setEnabled(False)
        self.timer.start(0)

    def _advance(self):
        try:
            report = compare_traces(*self.ids, register=self.mode.currentData(), continuation=self.continuation)
        except (OSError, ValueError) as error:
            self.heading.setText(f"比较中止。{error}")
            return
        for kind, observation in report.get("observations", {}).items():
            self.observations.setdefault(kind, observation)
        if report["status"] == "partial":
            self.continuation = report["continuation"]
            self.heading.setText(f"已核对 {self.continuation['first_sequence'] - 1:,} 条指令…")
            self.timer.start(0)
            return
        self.report = report
        diff = report.get("difference", {})
        reason = _REASONS.get(report["reason"], report["reason"])
        status = {"diverged": "发现差异", "inconclusive": "证据不足", "equal": "比较完成"}[report["status"]]
        if report["status"] == "equal" and self.observations.keys() - {"memory_omitted"}:
            reason = "控制流一致，另有数据差异" if report["evidence"]["control_flow"]["status"] == "equal" else "观察到数据差异"
        if diff:
            status += f" · 第 {diff['sequence']:,} 条"
        self.heading.setText(f"{status} · {reason}")
        words = {"unknown": "未知", "different": "不同", "equal": "相同"}
        evidence = report["evidence"]
        flow = words[evidence["control_flow"]["status"]]
        if report["reason"] == "next_pc" and evidence["code"]["status"] == "equal":
            self.flow_divergence = int(diff["right"]["address"], 16), diff["sequence"]
        if not report["register"]:
            if flow == "不同" and diff:
                flow += f"（第 {diff['sequence']:,} 条）"
            self.flow_summary = flow
        elif report["reason"] == "register_change" and self.flow_summary:
            flow = self.flow_summary
        note = ""
        recordings = [report[s]["summary"].get("recording", {}) for s in ("left", "right")]
        shared = {key for key in ("memory", "stack") if all(r.get(key) for r in recordings)}
        if self.observations.get("memory_omitted"):
            note = "    部分访存已省略"
        elif not shared:
            note = "    缺少双侧访存记录"
        elif shared == {"stack"} and any(r.get("memory") for r in recordings):
            note = "    仅栈访问有双侧记录"
        elif shared == {"memory"} and any(r.get("stack") for r in recordings):
            note = "    仅缓冲区访问有双侧记录"
        elif not any(k in self.observations for k in ("read", "write")):
            note = "    未观察到可比的读写值差异"
        self.evidence.setText(f"控制流 {flow}    代码 {words[evidence['code']['status']]}    "
                              f"返回值 {words[evidence['return_value']['status']]}{note}")
        self.site_keys = sorted((key for key in ("initial_registers", "read", "write", "register")
                                 if key in self.observations),
                                key=lambda k: self.observations[k].get("sequence", 0))
        self._populate_sites(report, diff, reason)

    def _populate_sites(self, report, diff, reason):
        if self.site_keys:
            same_register = (report["reason"] == "register_change"
                             and self.observations.get("register", {}).get("sequence") == diff["sequence"])
            if same_register:
                self.site_keys.remove("register")
            for kind in self.site_keys:
                self.sites.addItem(_observation_title(kind, self.observations[kind]))
            if diff:
                title = (_observation_title("register", self.observations["register"]) if same_register
                         else f"#{diff['sequence']:,}    {reason}")
                self.sites.addItem(title)
                self.site_keys.append("difference")
            self.sites.setFixedHeight(self.sites.sizeHintForRow(0) * len(self.site_keys) + 6)
            self.sites.show()
            self.sites.setCurrentRow(len(self.site_keys) - 1 if diff else 0)
        else:
            self._show_site(0)

    def _show_site(self, index):
        if self.report is None or index < 0:
            return
        kind = self.site_keys[index] if self.site_keys else "difference"
        report = self.report
        diff = report.get("difference", {}) if kind == "difference" else self.observations[kind]
        self.addresses = {}
        for side, text in self.details.items():
            stop = report[side]["summary"]["stop"]
            row = diff.get(side)
            lines = []
            if kind == "initial_registers":
                lines.extend(f"{name.upper()}  {values[side]}" for name, values in diff.items())
            elif row and row.get("sequence", diff["sequence"]) == diff["sequence"]:
                lines.append(f"{row['address']}  {row['disassembly']}")
                self.addresses[side] = int(row["address"], 16)
                if kind in ("read", "write"):
                    lines.extend(memory_lines({"memory": [row["access"]]}))
                elif row.get("status") == "completed":
                    lines.append(f"执行后 PC  {row['next_pc']}")
                    lines.extend(memory_lines(row))
                elif kind == "difference":
                    lines.append("指令未确认完成")
                changes = row.get("changes", {})
                register = self.observations.get("register")
                if kind in ("read", "write") and register and register["sequence"] == diff["sequence"]:
                    changes = register[side]["changes"]
                for name, change in changes.items():
                    value = f"{change['before']} → {change['after']}" if change else "无变化"
                    lines.append(f"{name.upper()}  {value}")
            elif diff:
                lines.append(f"缺少第 {diff['sequence']:,} 条记录")
            for pseudo in (False, True):
                self.buttons[side, pseudo].setEnabled(side in self.addresses)
            lines.append(_STOP_NAMES.get(stop["reason"], stop["reason"]))
            value = report["evidence"]["return_value"][side]
            if value is not None:
                lines.append(f"返回值  {value}")
            text.setPlainText("\n".join(lines))

    def _jump(self, side, pseudo):
        self.destination = self.addresses[side], pseudo
        self.accept()

    def done(self, result):
        self.timer.stop()
        super().done(result)
