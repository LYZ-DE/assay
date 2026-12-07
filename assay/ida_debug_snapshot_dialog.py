"""Configure a local replay from the current debugger stop."""

from PySide6 import QtCore, QtWidgets

from .case import number
from .ida_debug_snapshot import capture_debugger
from .run_config import snapshot_diagnostics, snapshot_warnings
from .snapshot_capture import DEFAULT_STACK_ABOVE, DEFAULT_STACK_BELOW, BlankStackError


class DebugSnapshotDialog(QtWidgets.QDialog):
    def __init__(self, parent, location):
        super().__init__(parent)
        self.location = location
        self.snapshot = None
        self.confirmed = False
        self.setWindowTitle("从调试停点创建配置")
        self.resize(545, 310)
        layout = QtWidgets.QVBoxLayout(self)
        thread, pc, sp = location
        layout.addWidget(QtWidgets.QLabel(f"线程 {thread}   RIP  {pc:#x}   RSP  {sp:#x}"))

        form = QtWidgets.QFormLayout()
        self.end = QtWidgets.QLineEdit()
        self.end.setObjectName("assaySnapshotEnd")
        self.end.setPlaceholderText("可留空，默认当前函数末尾")
        form.addRow("停止地址（执行前）", self.end)
        self.stack_below = QtWidgets.QSpinBox()
        self.stack_above = QtWidgets.QSpinBox()
        for spin, value in ((self.stack_below, DEFAULT_STACK_BELOW), (self.stack_above, DEFAULT_STACK_ABOVE)):
            spin.setRange(0, 3)
            spin.setValue(value)
            spin.setSuffix(" 页")
        form.addRow("栈指针页之前最多读取", self.stack_below)
        form.addRow("栈指针页之后最多读取", self.stack_above)
        self.memory = QtWidgets.QPlainTextEdit()
        self.memory.setObjectName("assaySnapshotMemory")
        self.memory.setPlaceholderText("可留空。每行填写起始地址, 字节数")
        self.memory.setMaximumHeight(90)
        form.addRow("额外内存", self.memory)
        layout.addLayout(form)

        self.detail = QtWidgets.QLabel("使用当前线程的通用寄存器、标志位和所选内存。仿真将从暂停指令开始。")
        self.detail.setObjectName("assaySnapshotDetail")
        self.detail.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.detail.setWordWrap(True)
        layout.addWidget(self.detail)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Cancel).setText("取消")
        buttons.rejected.connect(self.reject)
        capture = buttons.addButton("载入并复制配置 ID", QtWidgets.QDialogButtonBox.ButtonRole.AcceptRole)
        capture.setObjectName("assaySnapshotCapture")
        capture.clicked.connect(self._capture)
        layout.addWidget(buttons)

    def _capture(self):
        try:
            end = self.end.text().strip()
            memory = tuple(tuple(number(value.strip()) for value in line.split(","))
                           for line in self.memory.toPlainText().splitlines() if line.strip())
            if any(len(region) != 2 for region in memory):
                raise ValueError("额外内存每行须填写起始地址和字节数，用逗号分隔。")
            self.snapshot = capture_debugger(self.location, end=number(end) if end else None,
                                             stack_below=self.stack_below.value(),
                                             stack_above=self.stack_above.value(), memory=memory,
                                             allow_blank_stack=self.confirmed)
        except BlankStackError as error:
            if self.confirmed:
                self.detail.setText(str(error))
                return
            self.confirmed = True
            self.detail.setText(f"{error}\n再次点击按钮将仍然载入。")
            return
        except (RuntimeError, ValueError) as error:
            self.detail.setText(str(error))
            return
        case, registers, buffers = self.snapshot
        warnings = snapshot_warnings(snapshot_diagnostics(case, registers, buffers))
        if warnings and not self.confirmed:
            self.confirmed = True
            self.detail.setText("\n".join(warnings) + "\n再次点击按钮将仍然载入。")
            return
        self.accept()
