"""Preview a static function request, then run or share it."""

from pathlib import Path

from PySide6 import QtCore, QtGui, QtWidgets

from .analysis_backends import BACKEND_CHOICES, create_backend
from .analysis_request import build_request, encode_request, render_prompt, share_request
from .file_names import ANALYSIS_FILTER, ANALYSIS_SUFFIX, with_suffix


class FunctionAnalysisDialog(QtWidgets.QDialog):
    def __init__(self, parent, case, context, *, preferences=None):
        super().__init__(parent)
        self.request = build_request(case, context)
        self.backend = None
        self.preferences = preferences if preferences is not None else {}
        self.setWindowTitle("分析")
        self.resize(780, 510)

        layout = QtWidgets.QVBoxLayout(self)
        target = QtWidgets.QLabel(f"{case.name}   [{case.start:#x}, {case.end:#x})   {case.abi}")
        target.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        target.setWordWrap(True)
        layout.addWidget(target)

        self.tabs = QtWidgets.QTabWidget()
        self.preview = QtWidgets.QPlainTextEdit(self.request["context"])
        self.preview.setObjectName("assayAnalysisPreview")
        self.preview.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        self.response_view = QtWidgets.QPlainTextEdit()
        self.response_view.setObjectName("assayAnalysisResult")
        for editor, title in ((self.preview, "预览"), (self.response_view, "分析结果")):
            editor.setReadOnly(True)
            editor.setTabChangesFocus(True)
            self.tabs.addTab(editor, title)
        self.tabs.setTabEnabled(1, False)
        layout.addWidget(self.tabs, 1)

        self.form = QtWidgets.QFormLayout()
        self.backend_choice = QtWidgets.QComboBox()
        self.backend_choice.setObjectName("assayAnalysisBackend")
        self.backend_choice.addItem("选择后端", "")
        for backend_id, label in BACKEND_CHOICES:
            self.backend_choice.addItem(label, backend_id)
        self.form.addRow("分析后端", self.backend_choice)

        self.endpoint = QtWidgets.QLineEdit()
        self.endpoint.setObjectName("assayAnalysisEndpoint")
        self.endpoint.setPlaceholderText("https://example.com/v1")
        self.form.addRow("接口地址", self.endpoint)
        self.model = QtWidgets.QLineEdit()
        self.model.setObjectName("assayAnalysisModel")
        self.model.setPlaceholderText("服务提供的模型名称")
        self.form.addRow("模型", self.model)
        self.api_key = QtWidgets.QLineEdit()
        self.api_key.setObjectName("assayAnalysisApiKey")
        self.api_key.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.api_key.setPlaceholderText("仅在接口要求时填写")
        self.form.addRow("API 密钥", self.api_key)
        self.endpoint.textChanged.connect(self.api_key.clear)
        layout.addLayout(self.form)

        self.status = QtWidgets.QLabel("选择后端分析，或将预览交给其他工具。")
        self.status.setObjectName("assayAnalysisStatus")
        self.status.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        buttons = QtWidgets.QHBoxLayout()
        self.send = QtWidgets.QPushButton("分析")
        self.send.setObjectName("assayAnalysisSend")
        self.send.setAutoDefault(False)
        self.send.clicked.connect(self._start)

        handoff = QtWidgets.QPushButton("交给其他工具")
        menu = QtWidgets.QMenu(handoff)
        for label, name, handler in (
            ("复制分析请求 ID", "assayAnalysisCopyRequest", self._copy_request),
            ("导出请求 JSON…", "assayAnalysisExportRequest", self._export_request),
            ("复制分析提示", "assayAnalysisCopyPrompt", self._copy_prompt),
        ):
            action = menu.addAction(label)
            action.setObjectName(name)
            action.triggered.connect(handler)
        handoff.setMenu(menu)
        self.cancel = QtWidgets.QPushButton("取消请求")
        self.cancel.clicked.connect(self._cancel)
        self.cancel.hide()
        self.copy = QtWidgets.QPushButton("复制结果")
        self.copy.clicked.connect(self._copy_result)
        self.copy.hide()
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.reject)
        buttons.addWidget(self.send)
        buttons.addWidget(handoff)
        buttons.addWidget(self.cancel)
        buttons.addWidget(self.copy)
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        close.setDefault(True)

        self.endpoint.setText(self.preferences.get("endpoint", ""))
        self.model.setText(self.preferences.get("model", ""))
        self.backend_choice.setCurrentIndex(max(0, self.backend_choice.findData(self.preferences.get("backend", ""))))
        self.backend_choice.currentIndexChanged.connect(self._update_backend_fields)
        self._update_backend_fields()

    def _update_backend_fields(self):
        backend_id = self.backend_choice.currentData()
        http = backend_id == "compatible_http"
        for field in (self.endpoint, self.model, self.api_key):
            self.form.setRowVisible(field, http)
        self.send.setEnabled(bool(backend_id) and self.backend is None)

    def _start(self):
        backend_id = self.backend_choice.currentData()
        if not backend_id or self.backend is not None:
            return
        try:
            prompt = render_prompt(self.request)
            endpoint = self.endpoint.text().strip()
            model = self.model.text().strip()
            backend = create_backend(
                backend_id, self, endpoint=endpoint, model=model, api_key=self.api_key.text(),
            )
            self.preferences["backend"] = backend_id
            if backend_id == "compatible_http":
                self.preferences.update(endpoint=endpoint, model=model)
            self.backend = backend
            backend.answer_ready.connect(self._show_answer)
            backend.failed.connect(self._show_error)
            self._set_running(True)
            self.copy.hide()
            self.response_view.clear()
            self.tabs.setTabEnabled(1, True)
            self.tabs.setCurrentIndex(1)
            self.status.setText("正在分析…")
            backend.start(prompt)
        except (OSError, RuntimeError, ValueError) as error:
            self._release_backend(cancel=True)
            self._show_error(str(error))

    def _show_answer(self, answer):
        self._release_backend()
        self._set_running(False)
        self.response_view.setPlainText(answer)
        self.status.setText("分析完成")
        self.copy.show()

    def _show_error(self, message):
        self._release_backend()
        self._set_running(False)
        self.status.setText(message)

    def _cancel(self):
        self._release_backend(cancel=True)
        self._set_running(False)
        self.status.setText("请求已取消。")

    def _set_running(self, running):
        for field in (self.backend_choice, self.endpoint, self.model, self.api_key):
            field.setEnabled(not running)
        self._update_backend_fields()
        self.cancel.setVisible(running)

    def _release_backend(self, *, cancel=False):
        backend, self.backend = self.backend, None
        if backend is not None:
            if cancel:
                backend.cancel()
            backend.deleteLater()

    def _copy_result(self):
        QtWidgets.QApplication.clipboard().setText(self.response_view.toPlainText())
        self.status.setText("已复制分析结果。")

    def _copy_prompt(self):
        QtWidgets.QApplication.clipboard().setText(render_prompt(self.request))
        self.status.setText("已复制分析提示。")

    def _copy_request(self):
        try:
            request_id = share_request(self.request)
        except (OSError, ValueError) as error:
            self.status.setText(str(error))
            return
        QtWidgets.QApplication.clipboard().setText(request_id)
        self.status.setText("已复制请求 ID。可交给连接了 IDA MCP 的工具读取。")

    def _export_request(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "导出分析请求", f"function{ANALYSIS_SUFFIX}", ANALYSIS_FILTER,
        )
        if not path:
            return
        path = with_suffix(path, ANALYSIS_SUFFIX)
        try:
            data = encode_request(self.request)
            export = QtCore.QSaveFile(path)
            if not export.open(QtCore.QIODevice.OpenModeFlag.WriteOnly):
                raise OSError(export.errorString())
            if export.write(data) != len(data):
                export.cancelWriting()
                raise OSError(export.errorString())
            if not export.commit():
                raise OSError(export.errorString())
        except (OSError, ValueError) as error:
            self.status.setText(str(error))
            return
        self.status.setText(f"已导出 {Path(path).name}。")

    def done(self, result):
        self._release_backend(cancel=True)
        super().done(result)
