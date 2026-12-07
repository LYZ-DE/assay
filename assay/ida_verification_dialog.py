"""IDA adapter for the fixed-input verification service."""

import json

from PySide6 import QtCore, QtGui, QtWidgets
from unicorn import UcError

from .ida_present import annotate_ida_stop, memory_evidence_text
from .verification import MAX_OUTPUT_SIZE, verify_fixed_input


OUTCOME_TEXT = {"returned": "函数返回", "range_end": "到达选区末尾", "success": "到达成功分支", "failure": "到达失败分支"}
STATUS_TEXT = {"passed": "通过", "failed": "未达到预期", "blocked": "执行受阻", "budget_exhausted": "执行预算已用完"}


def _label(text=""):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


class VerificationDialog(QtWidgets.QDialog):
    def __init__(self, parent, config, *, buffer_details=None):
        super().__init__(parent)
        self.config = config
        self.report = None
        self.setWindowTitle("验证固定输入")
        self.resize(610, 390)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(10)
        layout.addWidget(_label(f"{config.case.name}   {config.case.start:#x}   {config.case.abi}"))
        form = QtWidgets.QFormLayout()
        self.outcome = QtWidgets.QComboBox()
        self.outcome.setObjectName("assayVerifyOutcome")
        for kind, title in OUTCOME_TEXT.items():
            if kind in ("returned", "range_end") or kind in config.checkpoints:
                address = config.checkpoints.get(kind)
                self.outcome.addItem(f"{title}  {address:#x}" if address is not None else title, kind)
        default = "success" if "success" in config.checkpoints else (
            "range_end" if config.case.is_selection else "returned"
        )
        self.outcome.setCurrentIndex(self.outcome.findData(default))
        form.addRow("预期停止", self.outcome)

        self.return_value = QtWidgets.QLineEdit()
        self.return_value.setObjectName("assayVerifyReturn")
        self.return_value.setPlaceholderText("可留空，支持十进制或 0x 十六进制")
        form.addRow("预期返回值", self.return_value)

        self.buffer = QtWidgets.QComboBox()
        self.buffer.setObjectName("assayVerifyBuffer")
        if config.buffers:
            self.buffer.addItem("只验证执行结果", None)
            details = buffer_details or {}
            for span in config.buffers:
                label, size = details.get(span.start, ("缓冲区", len(span.data)))
                self.buffer.addItem(f"{label}  {span.start:#x}", (span.start, min(size, len(span.data))))
            form.addRow("读取输出", self.buffer)

        self.size = QtWidgets.QSpinBox()
        self.size.setObjectName("assayVerifySize")
        self.size.setRange(1, MAX_OUTPUT_SIZE)
        self.size.setSuffix(" 字节")
        self.expected_hex = QtWidgets.QLineEdit()
        self.expected_hex.setObjectName("assayVerifyExpectedBytes")
        self.expected_hex.setPlaceholderText("十六进制，可留空")
        if config.buffers:
            form.addRow("读取长度", self.size)
            form.addRow("预期字节", self.expected_hex)
        else:
            self.buffer.hide()
            self.size.hide()
            self.expected_hex.hide()
        layout.addLayout(form)

        self.status = _label("将从入口复跑这组固定输入。")
        self.status.setObjectName("assayVerifyStatus")
        self.status.setStyleSheet("QLabel { border-left: 3px solid #368d97; padding-left: 7px; }")
        layout.addWidget(self.status)
        self.details = QtWidgets.QPlainTextEdit()
        self.details.setObjectName("assayVerifyResult")
        self.details.setReadOnly(True)
        self.details.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(self.details, 1)

        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Close).setText("关闭")
        buttons.rejected.connect(self.reject)
        self.run_button = buttons.addButton("验证", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.run_button.setObjectName("assayVerifyRun")
        self.run_button.setDefault(True)
        self.run_button.clicked.connect(self._verify)
        self.copy_button = buttons.addButton("复制报告", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.copy_button.setEnabled(False)
        self.copy_button.clicked.connect(self._copy_report)
        layout.addWidget(buttons)

        self.outcome.currentIndexChanged.connect(self._refresh_fields)
        self.buffer.currentIndexChanged.connect(self._refresh_fields)
        self.return_value.textChanged.connect(self._clear)
        self.expected_hex.textChanged.connect(self._clear)
        self.size.valueChanged.connect(self._clear)
        self._refresh_fields()

    def _refresh_fields(self):
        self.return_value.setEnabled(self.outcome.currentData() == "returned")
        selected = self.buffer.currentData()
        self.size.setEnabled(selected is not None)
        self.expected_hex.setEnabled(selected is not None)
        if selected is not None and selected != getattr(self, "selected_buffer", None):
            self.size.setMaximum(min(MAX_OUTPUT_SIZE, selected[1]))
            self.size.setValue(min(MAX_OUTPUT_SIZE, selected[1]))
            self.expected_hex.clear()
        self.selected_buffer = selected
        self._clear()

    def _clear(self):
        self.report = None
        self.copy_button.setEnabled(False)
        self.status.setText("将从入口复跑这组固定输入。")
        self.details.clear()

    def _verify(self):
        self._clear()
        selected = self.buffer.currentData()
        outputs = []
        if selected is not None:
            request = {"address": selected[0], "size": self.size.value()}
            if text := self.expected_hex.text().strip():
                request["expected_hex"] = text
            outputs.append(request)
        expect = self.outcome.currentData()
        expected_return = (self.return_value.text().strip() or None) if expect == "returned" else None
        try:
            report = verify_fixed_input(self.config, expect=expect, expected_return=expected_return, outputs=outputs)
        except (ValueError, UcError) as error:
            self.status.setText(str(error))
            return
        self.report = annotate_ida_stop(report)
        self._show_report()

    def _show_report(self):
        self.status.setText(STATUS_TEXT[self.report["status"]])
        self.details.setPlainText(verification_details(self.report))
        self.copy_button.setEnabled(True)

    def _copy_report(self):
        QtGui.QGuiApplication.clipboard().setText(json.dumps(self.report, ensure_ascii=False, indent=2))


def verification_details(report):
    stop = report["stop"]
    observed = report["observed"]
    lines = [f"停止位置  {stop['instruction_pc'] or stop['pc']} · {OUTCOME_TEXT.get(observed, stop['reason'])}"]
    if stop["return_value"] is not None:
        lines.append(f"实际返回  {stop['return_value']}")
    if memory := stop.get("memory"):
        access = {"read": "读取", "write": "写入", "fetch": "取指"}.get(memory["access"], "访问")
        lines.append(f"{access}受阻  {memory['address']}  {memory_evidence_text(stop)}".rstrip())
    if target := stop.get("target_pc"):
        lines.append(f"范围外目标  {target}")
    if instruction := stop.get("ida_context", {}).get("instruction"):
        lines.append(instruction)
    if imported := stop.get("ida_context", {}).get("import"):
        lines.append("IDA 导入项  " + "!".join(part for part in (imported["module"], imported["name"]) if part))
    for output in report["outputs"]:
        lines.append(f"输出 {output['address']}  {bytes.fromhex(output['actual_hex']).hex(' ')}")
    for difference in report["differences"]:
        name = {"outcome": "停止方式", "return_value": "返回值", "output": "输出字节"}[difference["field"]]
        expected = OUTCOME_TEXT.get(difference["expected"], difference["expected"])
        actual = OUTCOME_TEXT.get(difference["actual"], difference["actual"])
        lines.append(f"{name}  预期 {expected}，实际 {actual}")
    return "\n".join(lines)
