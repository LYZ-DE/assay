"""Path search controls sharing the existing angr worker lifecycle."""

from dataclasses import replace

import ida_kernwin
from PySide6 import QtWidgets

from .angr_runner import path_request, response
from .case import number
from .ida_angr_dialog import AngrDialog, _label


class PathDialog(AngrDialog):
    def __init__(self, parent, case, *, inputs=None):
        super().__init__(parent, case, inputs=inputs)
        self.setWindowTitle("路径求解")
        self.resize(720, 560)

    def _setup_concrete_page(self):
        summary, output = super()._setup_concrete_page()
        self.run_button.setText("求解并验证")
        summary.setText("选择待求解的缓冲区，设置目标和需要避开的指令地址。")
        layout = self.concrete_page.layout()
        form = QtWidgets.QFormLayout()
        checkpoints = self.inputs.checkpoints if self.inputs else {}
        self.goal = QtWidgets.QLineEdit(hex(checkpoints.get("success", self.case.end)))
        self.avoid = QtWidgets.QLineEdit(hex(checkpoints["failure"]) if "failure" in checkpoints else "")
        self.avoid.setPlaceholderText("可留空，多个地址用逗号分隔")
        form.addRow("目标地址", self.goal)
        form.addRow("避开地址", self.avoid)
        layout.insertLayout(3, form)
        self.fields = QtWidgets.QTableWidget(0, 7)
        self.fields.setHorizontalHeaderLabels(["地址", "类型", "长度", "最小值", "最大值", "字节序", "名称"])
        self.fields.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        self.fields.horizontalHeader().setStretchLastSection(True)
        self.fields.setMaximumHeight(145)
        layout.insertWidget(4, self.fields)
        actions = QtWidgets.QHBoxLayout()
        add = QtWidgets.QPushButton("添加输入")
        remove = QtWidgets.QPushButton("删除选中输入")
        add.clicked.connect(lambda: self._add_field())
        remove.clicked.connect(lambda: self.fields.removeRow(self.fields.currentRow()))
        actions.addWidget(add)
        actions.addWidget(remove)
        actions.addStretch()
        layout.insertLayout(5, actions)
        self._add_field()
        self.limit.setValue(10000)
        self.limit.setToolTip("所有候选路径合计的指令调度预算")
        return summary, output

    def _add_field(self):
        row = self.fields.rowCount()
        self.fields.insertRow(row)
        buffers = self.inputs.buffers if self.inputs else ()
        buffer = buffers[row] if row < len(buffers) else None
        values = [hex(buffer.start) if buffer else "", "bytes",
                  str(min(32, len(buffer.data))) if buffer else "32", "0", "255", "little", f"input_{row + 1}"]
        for column, value in enumerate(values):
            if column in (1, 5):
                combo = QtWidgets.QComboBox()
                combo.addItems(["bytes", "u8", "u16", "u32", "u64"] if column == 1 else ["little", "big"])
                self.fields.setCellWidget(row, column, combo)
                if column == 1:
                    combo.currentTextChanged.connect(lambda kind, widget=combo: self._type_changed(widget, kind))
            else:
                self.fields.setItem(row, column, QtWidgets.QTableWidgetItem(value))

    def _type_changed(self, widget, kind):
        row = next(index for index in range(self.fields.rowCount()) if self.fields.cellWidget(index, 1) is widget)
        size = 32 if kind == "bytes" else int(kind[1:]) // 8
        self.fields.item(row, 2).setText(str(size))
        self.fields.item(row, 4).setText(str(255 if kind == "bytes" else (1 << (8 * size)) - 1))

    def _run(self):
        try:
            fields = []
            for row in range(self.fields.rowCount()):
                fields.append(dict(address=self.fields.item(row, 0).text(),
                                   type=self.fields.cellWidget(row, 1).currentText(),
                                   size=number(self.fields.item(row, 2).text()),
                                   minimum=self.fields.item(row, 3).text(),
                                   maximum=self.fields.item(row, 4).text(),
                                   endian=self.fields.cellWidget(row, 5).currentText(),
                                   name=self.fields.item(row, 6).text()))
            spec = dict(find=self.goal.text(), avoid=[value.strip() for value in self.avoid.text().split(",") if value.strip()],
                        inputs=fields, instructions=self.limit.value())
            case = self.case
            registers = None
            if self.inputs:
                case = replace(case, spans=case.spans + self.inputs.buffers)
                registers = self.inputs.registers
            args = [number(value.strip()) for value in self.arguments.text().split(",") if value.strip()]
            payload = path_request(case, spec, args=args, registers=registers, stubs=self.stubs)
        except (ValueError, KeyError) as error:
            self.concrete_summary.setText(str(error))
            return
        self._start(payload, mode="concrete")
        self.summary.setText("正在搜索路径并验证候选输入…")
        self.timer.start(40000)

    def _finished(self, code, status):
        if self.mode != "concrete":
            return super()._finished(code, status)
        self.timer.stop()
        if self.closing:
            return
        self._set_ready(True)
        if self.timed_out:
            self.summary.setText("工作进程超时，搜索未完成。")
            return
        try:
            result = response(bytes(self.process.readAllStandardOutput()), bytes(self.process.readAllStandardError()))
        except RuntimeError as error:
            self.summary.setText(str(error))
            return
        labels = {"verified": "已找到输入，复跑到达目标", "candidate": "已找到候选，复跑尚未通过",
                  "no_solution": "捕获范围内没有满足条件的路径", "blocked": "搜索受阻",
                  "budget_exhausted": "搜索预算耗尽"}
        self.summary.setText(labels[result["status"]])
        self.result = result
        lines = [f"起点 {result['start']}   目标 {result['find']}",
                 f"避开 {', '.join(result['avoid']) or '无'}"]
        for field in result["inputs"]:
            lines.extend([f"{field['name']}  {field['address']}  {field['size']} 字节", field["hex"]])
        for item in result["search"]["blocked"]:
            lines.append(f"{item.get('pc', '')}  {item['reason']}  {item.get('detail', '')}")
        if result["replay"]:
            lines.append(f"复跑 {result['replay']['status']}  停点 {result['replay'].get('pc', '未到达目标')}")
        self.output.setPlainText("\n".join(lines))
        self.jump_button.setVisible(True)
        self.jump_button.setEnabled(True)

    def _jump(self):
        if self.result:
            ida_kernwin.jumpto(int(self.result["find"], 16))
