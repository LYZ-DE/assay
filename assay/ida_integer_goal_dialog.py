"""Solve a user-entered arithmetic goal in a native IDA window."""

from PySide6 import QtCore, QtGui, QtWidgets

from .angr_runner import command, integer_goal_request, response
from .case import MAX_ADDRESS
from .file_names import SUITE_SUFFIX, with_suffix
from .ida_regression_dialog import SUITE_FILTER, write_suite
from .integer_goal import INTEGER_RANGES, MAX_CONDITIONS, MAX_TERMS, normalize_conditions
from .regression import normalize_suite


RELATIONS = (("=", "eq"), ("≠", "ne"), ("≤", "le"), ("≥", "ge"), ("<", "lt"), (">", "gt"))
RELATION_SYMBOLS = {value: symbol for symbol, value in RELATIONS}
NAME, MINIMUM, MAXIMUM, COEFFICIENT, TYPE = range(5)
DEFAULT_TYPE = "u32"


def _label(text=""):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _edit(name, value):
    field = QtWidgets.QLineEdit(str(value))
    field.setObjectName(name)
    field.setMaxLength(24)
    return field


def _int(text, label):
    value = text.strip()
    try:
        if not 1 <= len(value) <= 24:
            raise ValueError
        return int(value, 16 if value.lower().lstrip("+-").startswith("0x") else 10)
    except ValueError:
        raise ValueError(f"{label}须填写十进制或 0x 十六进制整数。") from None


def _relation_selector(value="eq"):
    choice = QtWidgets.QComboBox()
    choice.setAccessibleName("比较关系")
    for symbol, code in RELATIONS:
        choice.addItem(symbol, code)
    choice.setCurrentIndex(choice.findData(value))
    return choice


class ConditionsDialog(QtWidgets.QDialog):
    def __init__(self, parent, arity, conditions):
        super().__init__(parent)
        self.arity = arity
        self.conditions = conditions
        self.setWindowTitle("附加条件")
        self.resize(610, 320)
        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(_label(f"所有条件需同时成立。按参数顺序填写 {arity} 个系数，用逗号分隔。用 ≠ 排除某个值。"))
        self.table = QtWidgets.QTableWidget(0, 4)
        self.table.setObjectName("assayGoalConditionsTable")
        self.table.setHorizontalHeaderLabels(["系数", "偏移量", "关系", "比较值"])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.table, 1)

        controls = QtWidgets.QHBoxLayout()
        self.add = QtWidgets.QPushButton("添加条件")
        self.add.setObjectName("assayGoalAddCondition")
        self.add.clicked.connect(lambda: self._append({"coefficients": [1] + [0] * (arity - 1),
                                                         "offset": 0, "relation": "eq", "target": ""}))
        self.remove = QtWidgets.QPushButton("移除条件")
        self.remove.clicked.connect(self._remove)
        controls.addWidget(self.add)
        controls.addWidget(self.remove)
        controls.addStretch(1)
        layout.addLayout(controls)
        self.error = _label()
        layout.addWidget(self.error)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok |
                                             QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Ok).setText("应用")
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Ok).setObjectName("assayGoalApplyConditions")
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Cancel).setText("取消")
        buttons.accepted.connect(self._apply)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.table.currentCellChanged.connect(self._update_controls)
        for condition in conditions:
            self._append(condition)
        self._update_controls()

    def _append(self, condition):
        row = self.table.rowCount()
        self.table.insertRow(row)
        for column, value in ((0, ", ".join(map(str, condition["coefficients"]))),
                              (1, condition["offset"]), (3, condition["target"])):
            self.table.setItem(row, column, QtWidgets.QTableWidgetItem(str(value)))
        self.table.setCellWidget(row, 2, _relation_selector(condition["relation"]))
        self.table.setCurrentCell(row, 0)
        self._update_controls()

    def _remove(self):
        row = self.table.currentRow()
        if row >= 0:
            self.table.removeRow(row)
        self._update_controls()

    def _update_controls(self):
        self.add.setEnabled(self.table.rowCount() < MAX_CONDITIONS)
        self.remove.setEnabled(self.table.currentRow() >= 0)

    def _apply(self):
        draft = []
        try:
            for row in range(self.table.rowCount()):
                label = f"条件 {row + 1}"
                values = self.table.item(row, 0).text().replace("，", ",").split(",")
                draft.append({"coefficients": [_int(value, f"{label}的系数") for value in values],
                              "offset": _int(self.table.item(row, 1).text(), f"{label}的偏移量"),
                              "relation": self.table.cellWidget(row, 2).currentData(),
                              "target": _int(self.table.item(row, 3).text(), f"{label}的比较值")})
            self.conditions = normalize_conditions(draft, self.arity)
        except ValueError as error:
            self.error.setText(str(error))
            return
        self.accept()


class IntegerGoalDialog(QtWidgets.QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.result_data = None
        self.solving = False
        self.timed_out = False
        self.closing = False
        self.conditions = []
        self.setWindowTitle("整数约束求解")
        self.resize(750, 380)
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 12)
        root.setSpacing(12)

        body = QtWidgets.QHBoxLayout()
        body.setSpacing(14)
        root.addLayout(body, 1)
        rule = QtWidgets.QGroupBox("参数与目标")
        self.form = rule
        rule_layout = QtWidgets.QVBoxLayout(rule)
        self.terms = QtWidgets.QTableWidget(0, 5)
        self.terms.setObjectName("assayGoalTerms")
        self.terms.setHorizontalHeaderLabels(["参数", "最小值", "最大值", "系数", "类型"])
        self.terms.verticalHeader().hide()
        self.terms.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.terms.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.terms.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        header = self.terms.horizontalHeader()
        header.moveSection(header.visualIndex(TYPE), 1)
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Stretch)
        for column in (MINIMUM, MAXIMUM):
            header.setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
            self.terms.setColumnHidden(column, True)
        self.terms.setMinimumHeight(108)
        rule_layout.addWidget(self.terms, 1)

        actions = QtWidgets.QHBoxLayout()
        self.add = QtWidgets.QPushButton("添加参数")
        self.add.clicked.connect(lambda: self._add_term())
        self.remove = QtWidgets.QPushButton("移除参数")
        self.remove.clicked.connect(self._remove_term)
        self.ranges = QtWidgets.QPushButton("展开范围")
        self.ranges.setObjectName("assayGoalRanges")
        self.ranges.setCheckable(True)
        self.ranges.setToolTip("显示或修改每个参数的最小值和最大值")
        self.ranges.toggled.connect(self._show_ranges)
        actions.addWidget(self.add)
        actions.addWidget(self.remove)
        actions.addStretch(1)
        actions.addWidget(self.ranges)
        rule_layout.addLayout(actions)

        fields = QtWidgets.QFormLayout()
        self.offset = _edit("assayGoalOffset", 0)
        self.target = _edit("assayGoalTarget", "")
        self.relation = _relation_selector()
        self.relation.setObjectName("assayGoalRelation")
        self.relation.setMinimumWidth(52)
        target_line = QtWidgets.QHBoxLayout()
        target_line.addWidget(self.relation)
        target_line.addWidget(self.target, 1)
        fields.addRow("偏移量", self.offset)
        target_label = QtWidgets.QLabel("目标值")
        target_label.setBuddy(self.target)
        fields.addRow(target_label, target_line)
        rule_layout.addLayout(fields)
        self.advanced = QtWidgets.QPushButton("附加条件…")
        self.advanced.setObjectName("assayGoalConditions")
        self.advanced.clicked.connect(self._edit_conditions)
        condition_row = QtWidgets.QHBoxLayout()
        condition_row.addWidget(self.advanced)
        condition_row.addStretch(1)
        rule_layout.addLayout(condition_row)
        body.addWidget(rule, 3)

        result = QtWidgets.QGroupBox("结果")
        result_layout = QtWidgets.QVBoxLayout(result)
        self.headline = _label()
        self.headline.setObjectName("assayGoalStatus")
        font = self.headline.font()
        font.setBold(True)
        font.setPointSizeF(max(11.0, font.pointSizeF() + 1))
        self.headline.setFont(font)
        self.headline.setStyleSheet("QLabel { border-left: 3px solid #368d97; padding: 5px 0 5px 8px; }")
        result_layout.addWidget(self.headline)
        self.answer = QtWidgets.QPlainTextEdit()
        self.answer.setReadOnly(True)
        self.answer.setTabChangesFocus(True)
        self.answer.setAccessibleName("参数和计算结果")
        self.answer.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        result_layout.addWidget(self.answer, 1)
        output_actions = QtWidgets.QHBoxLayout()
        self.copy = QtWidgets.QPushButton("复制参数")
        self.copy.setObjectName("assayGoalCopy")
        self.copy.clicked.connect(self._copy)
        self.save = QtWidgets.QPushButton("保存回归用例…")
        self.save.setObjectName("assayGoalSave")
        self.save.clicked.connect(self._save)
        output_actions.addWidget(self.copy)
        output_actions.addWidget(self.save)
        output_actions.addStretch(1)
        result_layout.addLayout(output_actions)
        body.addWidget(result, 2)

        footer = QtWidgets.QHBoxLayout()
        self.solve = QtWidgets.QPushButton("求解")
        self.solve.setObjectName("assayGoalSolve")
        self.solve.setDefault(True)
        self.solve.setStyleSheet(
            "QPushButton:enabled { color: white; background: #167282; border: 2px solid #167282;"
            " border-radius: 3px; padding: 4px 22px; font-weight: bold; }"
            " QPushButton:focus { border-color: palette(text); }"
        )
        self.solve.clicked.connect(self._solve)
        self.help_button = QtWidgets.QPushButton("帮助")
        self.help_button.setObjectName("assayGoalHelp")
        self.help_button.setToolTip("公式说明与示例（F1）")
        self.help_button.clicked.connect(self._show_help)
        shortcut = QtGui.QShortcut(QtGui.QKeySequence("F1"), self)
        shortcut.activated.connect(self._show_help)
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.reject)
        footer.addWidget(self.solve)
        footer.addStretch(1)
        footer.addWidget(self.help_button)
        footer.addWidget(close)
        root.addLayout(footer)

        self.process = QtCore.QProcess(self)
        self.process.started.connect(self._send)
        self.process.finished.connect(self._finished)
        self.process.errorOccurred.connect(self._process_error)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._timeout)

        self._add_term()
        for changed in (self.terms.itemChanged, self.offset.textChanged, self.target.textChanged,
                        self.relation.currentIndexChanged):
            changed.connect(self._clear)
        self.terms.itemSelectionChanged.connect(self._update_rows)

    def _show_help(self):
        if self.solving:
            return
        dialog = QtWidgets.QDialog(self)
        dialog.setWindowTitle("整数约束求解帮助")
        dialog.resize(490, 185)
        layout = QtWidgets.QVBoxLayout(dialog)
        layout.addWidget(_label("计算值 = 偏移量 + Σ(参数 × 系数)。可添加附加条件，所有比较需同时成立。"))
        layout.addWidget(_label("u 表示无符号，i 表示有符号。切换类型会填入完整取值范围。"
                                "点「展开范围」可缩小边界，支持十进制和 0x 十六进制。"))
        layout.addWidget(_label("示例  3 × 参数 1 + 参数 2 = 42\n"
                                "参数 1 取 10 至 20，参数 2 取 0 至 12。载入示例会替换当前表单。"))
        layout.addStretch(1)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        close = buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Close)
        close.setText("关闭")
        close.setDefault(True)
        load = buttons.addButton("载入示例", QtWidgets.QDialogButtonBox.ButtonRole.AcceptRole)
        load.setObjectName("assayGoalLoadExample")
        load.setAutoDefault(False)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
            self.conditions = []
            self.terms.setRowCount(0)
            self._add_term(data_type="u8", bounds=(10, 20), coefficient=3)
            self._add_term(data_type="u8", bounds=(0, 12))
            self.conditions = [{"coefficients": [1, 0], "offset": 0, "relation": "ne", "target": 10}]
            self._update_condition_label()
            self.ranges.setChecked(True)
            self.offset.setText("0")
            self.relation.setCurrentIndex(self.relation.findData("eq"))
            self.target.setText("42")
            self.terms.setCurrentCell(0, MINIMUM)

    def _add_term(self, *, data_type=DEFAULT_TYPE, bounds=None, coefficient=1):
        row = self.terms.rowCount()
        minimum, maximum = INTEGER_RANGES[data_type] if bounds is None else bounds
        with QtCore.QSignalBlocker(self.terms):
            self.terms.insertRow(row)
            for column, value in enumerate((f"参数 {row + 1}", minimum, maximum, coefficient)):
                item = QtWidgets.QTableWidgetItem(str(value))
                if column == NAME:
                    item.setFlags(item.flags() & ~QtCore.Qt.ItemFlag.ItemIsEditable)
                else:
                    item.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter)
                self.terms.setItem(row, column, item)
            selector = QtWidgets.QComboBox()
            selector.setAccessibleName("整数类型")
            for kind in INTEGER_RANGES:
                selector.addItem(kind, kind)
            selector.setCurrentIndex(selector.findData(data_type))
            self.terms.setCellWidget(row, TYPE, selector)
            self._update_type_hint(row)
            name_item = self.terms.item(row, NAME)
            selector.currentIndexChanged.connect(lambda _index: self._apply_type(self.terms.row(name_item)))
        self.terms.setCurrentCell(row, NAME)
        for condition in self.conditions:
            condition["coefficients"].append(0)
        self._update_rows()
        self._clear()

    def _type_bounds(self, row):
        return INTEGER_RANGES[self.terms.cellWidget(row, TYPE).currentData()]

    def _update_type_hint(self, row):
        minimum, maximum = self._type_bounds(row)
        self.terms.cellWidget(row, TYPE).setToolTip(f"默认范围 {minimum} 至 {maximum}，切换类型时恢复默认范围。")

    def _apply_type(self, row):
        if row < 0:
            return
        minimum, maximum = self._type_bounds(row)
        with QtCore.QSignalBlocker(self.terms):
            self.terms.item(row, MINIMUM).setText(str(minimum))
            self.terms.item(row, MAXIMUM).setText(str(maximum))
        self._update_type_hint(row)
        self._clear()

    def _show_ranges(self, visible):
        for column in (MINIMUM, MAXIMUM):
            self.terms.setColumnHidden(column, not visible)
        self._update_range_label()

    def _update_range_label(self):
        if self.ranges.isChecked():
            self.ranges.setText("收起范围")
            return
        customized = any(
            (self.terms.item(row, MINIMUM).text(), self.terms.item(row, MAXIMUM).text())
            != tuple(map(str, self._type_bounds(row)))
            for row in range(self.terms.rowCount())
        )
        self.ranges.setText("展开范围（已修改）" if customized else "展开范围")

    def _remove_term(self):
        row = self.terms.currentRow()
        if row < 0 or self.terms.rowCount() <= 1:
            return
        if any(condition["coefficients"][row] for condition in self.conditions):
            self.headline.setText("该参数用于附加条件。把对应系数设为零后即可移除。")
            return
        for condition in self.conditions:
            del condition["coefficients"][row]
        with QtCore.QSignalBlocker(self.terms):
            self.terms.removeRow(row)
            for index in range(row, self.terms.rowCount()):
                self.terms.item(index, NAME).setText(f"参数 {index + 1}")
        self._update_rows()
        self._clear()

    def _update_rows(self):
        count = self.terms.rowCount()
        self.add.setEnabled(count < MAX_TERMS)
        self.remove.setEnabled(count > 1 and self.terms.currentRow() >= 0)

    def _update_condition_label(self):
        count = len(self.conditions)
        self.advanced.setText(f"附加条件（{count}）…" if count else "附加条件…")

    def _edit_conditions(self):
        dialog = ConditionsDialog(self, self.terms.rowCount(), self.conditions)
        if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
            self.conditions = dialog.conditions
            self._update_condition_label()
            self._clear()

    def _clear(self, *_):
        self.result_data = None
        self.answer.clear()
        self.copy.setEnabled(False)
        self.save.setEnabled(False)
        self.copy.hide()
        self.save.hide()
        self.headline.setText("尚无结果")
        self._update_range_label()

    def _read_spec(self):
        terms = []
        for row in range(self.terms.rowCount()):
            label = self.terms.item(row, NAME).text()
            minimum = _int(self.terms.item(row, MINIMUM).text(), f"{label}的最小值")
            maximum = _int(self.terms.item(row, MAXIMUM).text(), f"{label}的最大值")
            coefficient = _int(self.terms.item(row, COEFFICIENT).text(), f"{label}的系数")
            type_minimum, type_maximum = self._type_bounds(row)
            if not type_minimum <= minimum <= maximum <= type_maximum:
                raise ValueError(f"{label}的范围须在 {type_minimum} 到 {type_maximum} 内，且最小值不大于最大值。")
            terms.append({"minimum": minimum, "maximum": maximum, "coefficient": coefficient})
        return {"terms": terms, "offset": _int(self.offset.text(), "偏移量"), "conditions": self.conditions,
                "relation": self.relation.currentData(), "target": _int(self.target.text(), "目标值")}

    def _set_running(self, running):
        self.solving = running
        self.form.setEnabled(not running)
        self.solve.setEnabled(not running)
        self.help_button.setEnabled(not running)
        self.solve.setText("求解中…" if running else "求解")

    def _solve(self):
        if self.solving:
            return
        self._clear()
        try:
            payload = integer_goal_request(self._read_spec())
            program, arguments, directory = command()
        except (OSError, ValueError) as error:
            self.headline.setText(str(error))
            return
        self.payload = payload
        self.timed_out = False
        self.headline.setText("正在求解")
        self._set_running(True)
        self.process.setWorkingDirectory(str(directory))
        self.timer.start(12_000)
        self.process.start(program, arguments)

    def _send(self):
        self.process.write(self.payload)
        self.process.closeWriteChannel()

    def _finished(self, _code, _status):
        self.timer.stop()
        if self.closing:
            return
        self._set_running(False)
        if self.timed_out:
            self.headline.setText("求解进程等待超时。")
            return
        try:
            result = response(bytes(self.process.readAllStandardOutput()), bytes(self.process.readAllStandardError()))
        except RuntimeError as error:
            self.headline.setText(str(error))
            return
        self.result_data = result
        if result["status"] == "no_solution":
            self.headline.setText("当前范围内无解")
            return
        if result["status"] == "indeterminate":
            self.headline.setText(result.get("detail", "求解未得到结论。"))
            return

        self.headline.setText("找到并验算了一组输入")
        value = result["value"]
        lines = [f"参数 {index}  {arg}" for index, arg in enumerate(result["args"], 1)]
        lines.extend(("", f"计算值  {value}"))
        for index, check in enumerate(result.get("checks", [])[1:], 1):
            relation = RELATION_SYMBOLS[check["relation"]]
            lines.append(f"条件 {index}  {check['value']} {relation} {check['target']}")
        can_save = 0 <= value <= MAX_ADDRESS and all(arg >= 0 for arg in result["args"])
        if not can_save:
            lines.extend(("", "回归用例支持无符号 64 位的参数和返回值。"))
        self.answer.setPlainText("\n".join(lines))
        self.copy.setEnabled(True)
        self.save.setEnabled(can_save)
        self.copy.show()
        self.save.show()

    def _copy(self):
        QtWidgets.QApplication.clipboard().setText(", ".join(map(str, self.result_data["args"])))
        self.headline.setText("已复制参数")

    def _save(self):
        filename, _ = QtWidgets.QFileDialog.getSaveFileName(self, "保存回归用例", f"integer-goal{SUITE_SUFFIX}", SUITE_FILTER)
        if not filename:
            return
        filename = with_suffix(filename, SUITE_SUFFIX)
        suite = {"version": 1, "tests": [{
            "name": "整数约束用例", "args": self.result_data["args"],
            "expect": {"reason": "returned", "return_value": self.result_data["value"]},
        }]}
        try:
            write_suite(filename, normalize_suite(suite))
        except (OSError, ValueError) as error:
            self.headline.setText(str(error))
            return
        self.headline.setText("已保存，可在回归测试中打开")

    def _process_error(self, error):
        if error == QtCore.QProcess.ProcessError.FailedToStart and not self.closing:
            self.timer.stop()
            self._set_running(False)
            self.headline.setText(self.process.errorString())

    def _timeout(self):
        self.timed_out = True
        self.process.kill()

    def done(self, result):
        self.closing = True
        self.timer.stop()
        if self.process.state() != QtCore.QProcess.ProcessState.NotRunning:
            self.process.kill()
            self.process.waitForFinished(1000)
        super().done(result)
