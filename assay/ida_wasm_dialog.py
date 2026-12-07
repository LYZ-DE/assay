"""Run an exported function from the current WebAssembly database."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PySide6 import QtCore, QtGui, QtWidgets

from . import PRODUCT_NAME
from .ida_wasm import current_source
from .wasm import WasmError, WasmModule


class WasmDialog(QtWidgets.QDialog):
    def __init__(self, source):
        super().__init__(QtWidgets.QApplication.activeWindow())
        self.setWindowTitle(f"{PRODUCT_NAME} · {source[0].name}")
        self.resize(540, 300)
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.module = None

        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(10)
        form = QtWidgets.QFormLayout()
        self.exports = QtWidgets.QComboBox()
        self.exports.setObjectName("assayWasmExport")
        self.exports.setSizeAdjustPolicy(QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.exports.currentIndexChanged.connect(self._select_export)
        form.addRow("导出函数", self.exports)
        self.arguments = QtWidgets.QLineEdit()
        self.arguments.setObjectName("assayWasmArguments")
        self.arguments.setPlaceholderText("十进制或 0x 十六进制，用逗号分隔")
        form.addRow("参数", self.arguments)
        layout.addLayout(form)

        self.output = QtWidgets.QPlainTextEdit("正在读取 WASM 模块…")
        self.output.setObjectName("assayWasmResult")
        self.output.setReadOnly(True)
        self.output.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(self.output, 1)

        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Close).setText("关闭")
        buttons.rejected.connect(self.reject)
        self.run_button = buttons.addButton("运行", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.run_button.setObjectName("assayWasmRun")
        self.run_button.setDefault(True)
        self.run_button.clicked.connect(self._run)
        self.copy_button = buttons.addButton("复制 MCP 参数", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.copy_button.clicked.connect(self._copy_request)
        self.arguments.textChanged.connect(self._clear_copy_status)
        self.timer = QtCore.QTimer(self)
        self.timer.setInterval(40)
        self.timer.timeout.connect(self._poll)
        layout.addWidget(buttons)
        self._submit(WasmModule, source, self._populate)

    def _submit(self, job, args, on_complete):
        self.future = self.executor.submit(job, *args)
        self.on_complete = on_complete
        self._enable_controls()
        self.timer.start()

    def _enable_controls(self):
        signature = self.exports.currentData()
        available = self.future is None and bool(signature and signature["runnable"])
        self.exports.setEnabled(self.future is None and self.exports.count() > 0)
        self.arguments.setEnabled(available and bool(signature["params"]))
        self.run_button.setEnabled(available)
        self.copy_button.setEnabled(available)

    def _poll(self):
        if not self.future.done():
            return
        self.timer.stop()
        pending, self.future = self.future, None
        try:
            self.on_complete(pending.result())
        except WasmError as error:
            if error.reason == "runtime_unavailable":
                python = str(Path(sys.base_prefix) / "python.exe").replace("'", "''")
                self.output.setPlainText(f"当前 IDA Python 缺少 Wasmtime。安装后重启 IDA。\n\n"
                                         f"& '{python}' -m pip install 'wasmtime>=51.0.0,<52'")
            else:
                self.output.setPlainText(str(error))
        except Exception as error:
            self.output.setPlainText(f"WASM 执行失败。\n{error}")
        self._enable_controls()

    def _populate(self, module):
        self.module = module
        info = module.inspect()
        for signature in info["exports"]:
            params = ", ".join(signature["params"])
            results = ", ".join(signature["results"]) or "void"
            self.exports.addItem(f"{signature['name']}({params}) → {results}", signature)
        if info["import_count"]:
            imports = [f"{item['module']}.{item['name']}" for item in info["imports"]]
            self.output.setPlainText(f"模块需要 {info['import_count']} 个外部导入。\n" + "\n".join(imports))
        elif not self.exports.count():
            self.output.setPlainText("模块没有导出函数。")
        else:
            self._select_export()

    def _select_export(self):
        signature = self.exports.currentData()
        if not signature:
            return
        self._clear_copy_status()
        self.arguments.setText(", ".join("0" for _ in signature["params"]))
        if not self.module.imports:
            note = "等待运行。" if signature["runnable"] else "当前支持 i32／i64 参数和返回值。"
            if len(self.module.exports) > self.exports.count():
                note += f"\n显示前 {self.exports.count()} 个导出，共 {len(self.module.exports)} 个。"
            self.output.setPlainText(note)
        self._enable_controls()

    def _request(self):
        raw = self.arguments.text().strip()
        return {"export": self.exports.currentData()["name"],
                "args": [value.strip() for value in raw.split(",")] if raw else []}

    def _run(self):
        request = self._request()
        self.output.setPlainText("正在运行…")
        self._submit(self.module.run, (request["export"], request["args"]), self._show_result)

    def _show_result(self, report):
        if report["status"] == "returned":
            values = [f"{value['type']}   {value['signed']}   {value['hex']}" for value in report["results"]]
            self.output.setPlainText("返回\n" + "\n".join(values or ["void"]))
        else:
            summary = {"trapped": "WASM trap", "fuel_exhausted": "执行预算已用完"}.get(report["status"], "执行失败")
            self.output.setPlainText(f"{summary}\n{report['message']}")

    def _copy_request(self):
        QtWidgets.QApplication.clipboard().setText(json.dumps(self._request(), ensure_ascii=False))
        self.copy_button.setText("已复制 MCP 参数")

    def _clear_copy_status(self):
        self.copy_button.setText("复制 MCP 参数")


def show_wasm_dialog():
    dialog = WasmDialog(current_source())
    try:
        dialog.exec()
    finally:
        dialog.timer.stop()
        dialog.executor.shutdown(wait=False, cancel_futures=True)
