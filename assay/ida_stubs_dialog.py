"""Edit the external-call stubs applied to the current emulation target."""

import json

from PySide6 import QtWidgets

from .stubs import BEHAVIORS, parse_stubs, stubs_to_json


class StubsDialog(QtWidgets.QDialog):
    """Collect a stub list; unconfigured imports still stop the run and report their name."""

    def __init__(self, parent, stubs=()):
        super().__init__(parent)
        self.setWindowTitle("外部调用桩")
        self.resize(780, 440)
        self.stubs = tuple(stubs)
        layout = QtWidgets.QVBoxLayout(self)
        note = QtWidgets.QLabel(
            "按名称配置时会绑定到该导入的 PLT 入口与 GOT 槽位；按地址配置时直接指定转移目标。"
            "未配置的导入仍然停机，并在停止摘要里报出导入名。"
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        self.table = QtWidgets.QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["名称", "地址", "行为", "返回值", "参数 JSON"])
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)
        layout.addWidget(self.table)
        actions = QtWidgets.QHBoxLayout()
        add = QtWidgets.QPushButton("添加")
        remove = QtWidgets.QPushButton("删除选中")
        add.clicked.connect(self._add_row)
        remove.clicked.connect(lambda: self.table.removeRow(self.table.currentRow()))
        actions.addWidget(add)
        actions.addWidget(remove)
        actions.addStretch()
        layout.addLayout(actions)
        self.message = QtWidgets.QLabel()
        self.message.setWordWrap(True)
        layout.addWidget(self.message)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok
                                             | QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        for item in stubs_to_json(self.stubs):
            self._add_row(item)

    def _add_row(self, item=None):
        item = item or {"name": "", "behavior": "return"}
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QtWidgets.QTableWidgetItem(item.get("name", "")))
        self.table.setItem(row, 1, QtWidgets.QTableWidgetItem(item.get("address", "")))
        combo = QtWidgets.QComboBox()
        combo.addItems(sorted(BEHAVIORS))
        combo.setCurrentText(item.get("behavior", "return"))
        self.table.setCellWidget(row, 2, combo)
        self.table.setItem(row, 3, QtWidgets.QTableWidgetItem(item.get("return_value", "")))
        params = item.get("params")
        self.table.setItem(row, 4, QtWidgets.QTableWidgetItem(json.dumps(params) if params else ""))

    def _collect(self) -> list[dict]:
        items = []
        for row in range(self.table.rowCount()):
            entry = {"name": self.table.item(row, 0).text().strip(),
                     "behavior": self.table.cellWidget(row, 2).currentText()}
            for column, key in ((1, "address"), (3, "return_value")):
                value = self.table.item(row, column).text().strip()
                if value:
                    entry[key] = value
            params = self.table.item(row, 4).text().strip()
            if params:
                entry["params"] = json.loads(params)
            items.append(entry)
        return items

    def _accept(self):
        try:
            self.stubs = parse_stubs(self._collect())
        except (ValueError, json.JSONDecodeError) as error:
            self.message.setText(str(error))
            return
        self.accept()
