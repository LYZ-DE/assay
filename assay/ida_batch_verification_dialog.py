"""Edit and run named fixed-input cases in the IDA panel."""

import json

from PySide6 import QtCore, QtGui, QtWidgets
from unicorn import UcError

from .engine import MAX_STEPS
from .ida_present import annotate_verification_batch
from .ida_verification_dialog import OUTCOME_TEXT, STATUS_TEXT, _label, verification_details
from .verification import DEFAULT_BATCH_INSTRUCTIONS, MAX_BATCH_CASES, MAX_OUTPUT_SIZE, normalize_batch_cases, verify_batch


class _BatchRun(QtCore.QThread):
    def __init__(self, parent, config, cases, instructions):
        super().__init__(parent)
        self.config = config
        self.cases = cases
        self.instructions = instructions
        self.report = None
        self.error = None

    def run(self):
        try:
            self.report = verify_batch(self.config, self.cases, instructions=self.instructions)
        except (ValueError, UcError) as error:
            self.error = str(error)


class BatchVerificationDialog(QtWidgets.QDialog):
    def __init__(self, parent, config, *, buffer_details=None):
        super().__init__(parent)
        self.config = config
        self.cases = []
        self.report = None
        self.worker = None
        self.active = -1
        self.setWindowTitle("批量验证")
        self.resize(880, 510)
        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(_label(f"{config.case.name}   {config.case.start:#x}"))

        toolbar = QtWidgets.QHBoxLayout()
        self.add_button = self._button("添加", self._add)
        self.duplicate_button = self._button("复制选中", self._duplicate)
        self.remove_button = self._button("移除", self._remove)
        for button in (self.add_button, self.duplicate_button, self.remove_button):
            toolbar.addWidget(button)
        toolbar.addStretch()
        self.paste_button = self._button("粘贴用例", self._paste_cases)
        self.copy_cases_button = self._button("复制用例 JSON", self._copy_cases)
        toolbar.addWidget(self.paste_button)
        toolbar.addWidget(self.copy_cases_button)
        layout.addLayout(toolbar)

        split = QtWidgets.QSplitter()
        self.case_list = QtWidgets.QListWidget()
        self.case_list.setObjectName("assayBatchCaseList")
        self.case_list.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.case_list.setTextElideMode(QtCore.Qt.TextElideMode.ElideRight)
        split.addWidget(self.case_list)
        self.editor = QtWidgets.QWidget()
        fields = QtWidgets.QVBoxLayout(self.editor)
        fields.setContentsMargins(0, 0, 0, 0)
        form = QtWidgets.QFormLayout()
        self.name = QtWidgets.QLineEdit()
        self.name.setObjectName("assayBatchName")
        self.args = QtWidgets.QLineEdit()
        self.args.setObjectName("assayBatchArgs")
        self.args.setPlaceholderText("用逗号分隔，留空项沿用运行参数")
        self.expect = QtWidgets.QComboBox()
        self.expect.setObjectName("assayBatchExpect")
        for code, title in OUTCOME_TEXT.items():
            if code in {"returned", "range_end"} or code in config.checkpoints:
                address = config.checkpoints.get(code)
                self.expect.addItem(f"{title}  {address:#x}" if address is not None else title, code)
        self.expected_return = QtWidgets.QLineEdit()
        self.expected_return.setObjectName("assayBatchReturn")
        self.expected_return.setPlaceholderText("可留空")
        form.addRow("名称", self.name)
        if config.args:
            form.addRow("参数覆盖", self.args)
        form.addRow("预期停止", self.expect)
        form.addRow("预期返回值", self.expected_return)
        fields.addLayout(form)
        self.buffers = QtWidgets.QTableWidget(len(config.buffers), 4)
        self.buffers.setObjectName("assayBatchBuffers")
        self.buffers.setHorizontalHeaderLabels(["缓冲区", "输入字节", "读取长度", "预期输出字节"])
        self.buffers.verticalHeader().hide()
        header = self.buffers.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        for column in (1, 3):
            header.setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.Stretch)
        header.resizeSection(2, 90)
        labels = buffer_details or {}
        for row, span in enumerate(config.buffers):
            label, _ = labels.get(span.start, ("缓冲区", len(span.data)))
            title = QtWidgets.QTableWidgetItem(f"{label}  {span.start:#x}")
            title.setFlags(title.flags() & ~QtCore.Qt.ItemFlag.ItemIsEditable)
            self.buffers.setItem(row, 0, title)
            for column in (1, 3):
                self.buffers.setItem(row, column, QtWidgets.QTableWidgetItem())
            size = QtWidgets.QSpinBox()
            size.setRange(0, min(MAX_OUTPUT_SIZE, len(span.data)))
            size.setSpecialValueText("自动")
            size.valueChanged.connect(self._edited)
            self.buffers.setCellWidget(row, 2, size)
        if config.buffers:
            fields.addWidget(self.buffers)
            self.buffers.setToolTip("输入从缓冲区开头覆盖。填了预期输出时，读取长度可按它自动计算。")
        else:
            self.buffers.hide()
        split.addWidget(self.editor)
        split.setSizes([170, 650])
        split.setStretchFactor(1, 1)
        layout.addWidget(split, 2)

        self.summary = _label()
        self.summary.setObjectName("assayBatchSummary")
        self.details = QtWidgets.QPlainTextEdit()
        self.details.setObjectName("assayBatchDetails")
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("运行后，选择用例查看实际结果与差异。")
        layout.addWidget(self.summary)
        layout.addWidget(self.details, 1)

        buttons = QtWidgets.QHBoxLayout()
        self.instructions = QtWidgets.QSpinBox()
        self.instructions.setObjectName("assayBatchInstructions")
        self.instructions.setRange(1, MAX_STEPS)
        self.instructions.setValue(DEFAULT_BATCH_INSTRUCTIONS)
        buttons.addWidget(_label("每组指令预算"))
        buttons.addWidget(self.instructions)
        buttons.addStretch()
        self.copy_report_button = self._button("复制报告", lambda: self._copy(self.report))
        self.run_button = self._button("验证全部", self._run)
        self.run_button.setObjectName("assayBatchRun")
        self.close_button = self._button("关闭", self.reject)
        for button in (self.copy_report_button, self.run_button, self.close_button):
            buttons.addWidget(button)
        layout.addLayout(buttons)

        self.case_list.currentRowChanged.connect(self._select)
        for line in (self.name, self.args, self.expected_return):
            line.textChanged.connect(self._edited)
        self.expect.currentIndexChanged.connect(self._edited)
        self.buffers.itemChanged.connect(self._edited)
        self.instructions.valueChanged.connect(self._edited)
        self._replace_cases([self._new_case()])

    def _button(self, text, callback):
        button = QtWidgets.QPushButton(text)
        button.clicked.connect(callback)
        return button

    def _new_case(self):
        default = "success" if "success" in self.config.checkpoints else (
            "range_end" if self.config.case.is_selection else "returned")
        return {"name": f"用例 {self.case_list.count() + 1}", "expect": default}

    def _add(self):
        self._append(self._new_case())

    def _duplicate(self):
        self._save_current()
        case = self.cases[self.active]
        self._append(dict(case, name=f"{case['name'][:75]} 副本"))

    def _append(self, case):
        self.cases.append(case)
        self.case_list.addItem(case["name"])
        self.case_list.setCurrentRow(len(self.cases) - 1)
        self._edited()

    def _remove(self):
        row = self.active
        self.active = -1
        self.cases.pop(row)
        with QtCore.QSignalBlocker(self.case_list):
            self.case_list.takeItem(row)
            self.case_list.setCurrentRow(min(row, len(self.cases) - 1))
        self._select(self.case_list.currentRow())
        self._edited()

    def _replace_cases(self, cases):
        self.cases = cases
        self.active = -1
        with QtCore.QSignalBlocker(self.case_list):
            self.case_list.clear()
            self.case_list.addItems([case["name"] for case in cases])
        self.case_list.setCurrentRow(0)
        self._edited()

    def _select(self, row):
        self._save_current()
        self.active = -1
        if row >= 0:
            case = self.cases[row]
            self.name.setText(case["name"])
            self.expect.setCurrentIndex(self.expect.findData(case["expect"]))
            self.expected_return.setText(case.get("expected_return", ""))
            self.expected_return.setEnabled(case["expect"] == "returned")
            self.args.setText(", ".join(value or "" for value in case.get("args", [])))
            inputs = {item["address"]: item["data_hex"] for item in case.get("inputs", ())}
            outputs = {item["address"]: item for item in case.get("outputs", ())}
            for index, span in enumerate(self.config.buffers):
                address = hex(span.start)
                output = outputs.get(address, {})
                self.buffers.item(index, 1).setText(inputs.get(address, ""))
                self.buffers.cellWidget(index, 2).setValue(output.get("size", 0))
                self.buffers.item(index, 3).setText(output.get("expected_hex", ""))
        self.active = row
        self._show_details()
        self._controls()

    def _save_current(self):
        if self.active < 0:
            return
        case = {"name": self.name.text(), "expect": self.expect.currentData()}
        if self.args.text().strip():
            case["args"] = [part.strip() or None for part in self.args.text().split(",")]
        if case["expect"] == "returned" and (ret := self.expected_return.text().strip()):
            case["expected_return"] = ret
        inputs, outputs = [], []
        for row, span in enumerate(self.config.buffers):
            address = hex(span.start)
            if content := self.buffers.item(row, 1).text().strip():
                inputs.append({"address": address, "data_hex": content})
            output = {"address": address}
            if size := self.buffers.cellWidget(row, 2).value():
                output["size"] = size
            if expected := self.buffers.item(row, 3).text().strip():
                output["expected_hex"] = expected
            if len(output) > 1:
                outputs.append(output)
        if inputs:
            case["inputs"] = inputs
        if outputs:
            case["outputs"] = outputs
        self.cases[self.active] = case

    def _edited(self, *_):
        if self.active < 0 and self.cases:
            return
        self._save_current()
        self.expected_return.setEnabled(self.expect.currentData() == "returned")
        self.report = None
        for row, case in enumerate(self.cases):
            self.case_list.item(row).setText(case["name"] or "未命名")
        self.summary.setText("填写要覆盖的输入和预期结果。留空的输入沿用运行参数。")
        self._show_details()
        self._controls()

    def _controls(self):
        available = self.worker is None
        for widget in (self.case_list, self.instructions, self.paste_button, self.close_button):
            widget.setEnabled(available)
        self.editor.setEnabled(available and self.active >= 0)
        self.add_button.setEnabled(available and len(self.cases) < MAX_BATCH_CASES)
        self.duplicate_button.setEnabled(self.add_button.isEnabled() and self.active >= 0)
        self.remove_button.setEnabled(available and self.active >= 0)
        self.run_button.setEnabled(available and bool(self.cases))
        self.copy_cases_button.setEnabled(self.run_button.isEnabled())
        self.copy_report_button.setEnabled(available and self.report is not None)

    def _show_details(self):
        self.details.setPlainText(verification_details(self.report["cases"][self.active])
                                  if self.report is not None and self.active >= 0 else "")

    def _copy(self, value):
        QtGui.QGuiApplication.clipboard().setText(json.dumps(value, ensure_ascii=False, indent=2))

    def _copy_cases(self):
        try:
            self._save_current()
            cases = normalize_batch_cases(self.config, self.cases)
        except ValueError as error:
            self.summary.setText(str(error))
            return
        self._copy({"cases": cases, "instructions": self.instructions.value()})
        self.summary.setText(self._summary_text() + "   已复制用例" if self.report else
                             "已复制用例，可与运行配置 ID 一起交给模型。")

    def _paste_cases(self):
        try:
            document = json.loads(QtGui.QGuiApplication.clipboard().text())
            cases = document.get("cases") if isinstance(document, dict) else document
            cases = normalize_batch_cases(self.config, cases)
            limit = document.get("instructions", self.instructions.value()) if isinstance(document, dict) else self.instructions.value()
            if type(limit) is not int or not 1 <= limit <= MAX_STEPS:
                raise ValueError(f"每组指令预算须为 1 至 {MAX_STEPS}。")
        except ValueError as error:
            self.summary.setText(str(error))
            return
        self.instructions.setValue(limit)
        self._replace_cases(cases)

    def _run(self):
        self._edited()
        self.worker = _BatchRun(self, self.config, self.cases, self.instructions.value())
        self.worker.finished.connect(self._finished)
        self.summary.setText(f"正在验证 {len(self.cases)} 组用例…")
        self._controls()
        self.worker.start()

    def _finished(self):
        worker, self.worker = self.worker, None
        if worker.error is not None:
            self.summary.setText(worker.error)
        elif worker.report is not None:
            self.report = annotate_verification_batch(worker.report)
            self.summary.setText(self._summary_text())
            for row, report in enumerate(self.report["cases"]):
                self.case_list.item(row).setText(f"{STATUS_TEXT[report['status']]} · {report['name']}")
            self._show_details()
        self._controls()
        worker.deleteLater()

    def _summary_text(self):
        return "   ".join(f"{STATUS_TEXT[status]} {count}" for status, count in self.report["counts"].items())

    def done(self, result):
        if self.worker is None:
            super().done(result)
