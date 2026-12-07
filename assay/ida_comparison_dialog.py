"""Select labeled saved runs from the project's local history."""

from PySide6 import QtCore, QtWidgets

from .trace_query import list_comparisons


_STOP_NAMES = {
    "returned": "函数返回", "range_end": "到达范围末尾", "breakpoint": "命中断点",
    "memory_fault": "访存受阻", "outside_code": "跳出仿真范围",
    "timeout": "执行超时", "instruction_limit": "达到指令上限",
}


class ComparisonHistoryDialog(QtWidgets.QDialog):
    def __init__(self, parent, target, *, multiple=False):
        super().__init__(parent)
        self.target = target
        self.multiple = multiple
        self.items = []
        self.selected = {}
        self.cursors = [None]
        self.page = 0
        self.next_cursor = None
        self.setWindowTitle("历史对照")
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
                    self.table.setItem(row, column, QtWidgets.QTableWidgetItem(value))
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
        self.confirm.setEnabled(bool(self.selected))
