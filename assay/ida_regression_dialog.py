"""Native IDA dialog for repeatable, fixed-input regression suites."""

import json
from pathlib import Path

from PySide6 import QtCore, QtWidgets

from .angr_backend import MAX_ARGS
from .angr_runner import command, environment_notes, regression_request, response
from .stubs import stubs_to_json
from .file_names import SUITE_FILTER, SUITE_SUFFIX, with_suffix
from .regression import MAX_TESTS, normalize_suite


NAME, ARGS, REASON, RETURN, REGISTERS, RESULT = range(6)
STOP_LABELS = {"returned": "函数返回", "range_end": "到达选区末尾"}
RESULT_LABELS = {"passed": "通过", "failed": "失败", "blocked": "受阻"}
MAX_SUITE_BYTES = 256 * 1024


def _plain_label(text=""):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _split(text):
    return [part.strip() for part in text.split(",")] if text.strip() else []


def _read_suite(filename):
    def object_without_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"JSON 键重复（{key}）")
            result[key] = value
        return result

    with Path(filename).open("rb") as stream:
        content = stream.read(MAX_SUITE_BYTES + 1)
    if len(content) > MAX_SUITE_BYTES:
        raise ValueError("回归用例文件超过 256 KiB")
    return normalize_suite(json.loads(content, object_pairs_hook=object_without_duplicates))


def write_suite(filename, suite):
    payload = (json.dumps(suite, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    output = QtCore.QSaveFile(filename)
    if not output.open(QtCore.QIODevice.OpenModeFlag.WriteOnly):
        raise OSError(output.errorString())
    if output.write(payload) != len(payload):
        error = output.errorString()
        output.cancelWriting()
        raise OSError(error)
    if not output.commit():
        raise OSError(output.errorString())


class RegressionDialog(QtWidgets.QDialog):
    def __init__(self, parent, case, *, inputs=None):
        super().__init__(parent)
        self.case = case
        self.initial_args = tuple(inputs.args) if inputs is not None else ()
        self.initial_buffers = tuple(inputs.buffers) if inputs is not None else ()
        self.initial_registers = dict(inputs.registers) if inputs is not None else {}
        self.stubs = stubs_to_json(getattr(inputs, "stubs", ()))
        self.result = None
        self.filename = None
        self.running = False
        self.timed_out = False
        self.closing = False
        self.untouched_starter = False
        self.setWindowTitle("函数回归测试")
        self.resize(930, 470)

        layout = QtWidgets.QVBoxLayout(self)
        layout.setSpacing(9)
        target = _plain_label(f"{case.name}   {case.start:#x} — {case.end:#x}   {case.abi}")
        layout.addWidget(target)
        layout.addWidget(_plain_label("每行是一组用例。用逗号分隔参数，寄存器预期写作 rax=0x2a, rbx=0。"))
        if self.initial_buffers or self.initial_registers or self.stubs:
            inherited = _plain_label(f"每组用例从运行参数带入 {len(self.initial_buffers)} 个缓冲区、"
                                     f"{len(self.initial_registers)} 个初始寄存器、{len(self.stubs)} 个外部调用桩。")
            inherited.setObjectName("assayRegressionInitialState")
            layout.addWidget(inherited)
        for message in environment_notes(inputs).get("environment_warnings", ()):
            layout.addWidget(_plain_label(message))

        toolbar = QtWidgets.QHBoxLayout()
        self.add_button = self._button("添加用例", self._add_test)
        self.remove_button = self._button("移除选中行", self._remove_test)
        self.load_button = self._button("打开用例…", self._load, "assayRegressionLoad")
        self.save_button = self._button("保存用例…", self._save, "assayRegressionSave")
        self.seed_import_button = self._button("导入种子…", self._import_seeds, "assayRegressionImportSeeds")
        self.seed_button = self._button("导出种子…", self._export_seeds, "assayRegressionSeeds")
        toolbar.addWidget(self.add_button)
        toolbar.addWidget(self.remove_button)
        toolbar.addStretch(1)
        toolbar.addWidget(self.load_button)
        toolbar.addWidget(self.save_button)
        toolbar.addWidget(self.seed_import_button)
        toolbar.addWidget(self.seed_button)
        layout.addLayout(toolbar)

        self.table = QtWidgets.QTableWidget(0, 6)
        self.table.setObjectName("assayRegressionTable")
        self.table.setHorizontalHeaderLabels(["用例名称", "参数", "预期停止", "预期返回值", "预期寄存器", "结果"])
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(ARGS, QtWidgets.QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(REGISTERS, QtWidgets.QHeaderView.ResizeMode.Stretch)
        header.resizeSection(NAME, 140)
        header.resizeSection(REASON, 128)
        header.resizeSection(RETURN, 105)
        header.resizeSection(RESULT, 70)
        self.table.itemChanged.connect(self._clear_results)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        layout.addWidget(self.table, 1)

        self.summary = _plain_label()
        layout.addWidget(self.summary)
        self.details = QtWidgets.QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumHeight(105)
        self.details.setPlaceholderText("运行后，选择一行查看预期和实际结果。")
        layout.addWidget(self.details)

        bottom = QtWidgets.QHBoxLayout()
        self.run_button = self._button("运行全部用例", self._run, "assayRegressionRun")
        self.run_button.setDefault(True)
        bottom.addWidget(self.run_button)
        bottom.addWidget(self._button("AFL++ 统计…", self._open_afl_stats, "assayRegressionAflStats"))
        bottom.addStretch(1)
        bottom.addWidget(self._button("关闭", self.reject))
        layout.addLayout(bottom)

        self.process = QtCore.QProcess(self)
        self.process.started.connect(self._send)
        self.process.finished.connect(self._finished)
        self.process.errorOccurred.connect(self._process_error)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._timeout)

        self._add_test()
        self.untouched_starter = not self.initial_args

    def _button(self, text, callback, name=None):
        button = QtWidgets.QPushButton(text)
        if name:
            button.setObjectName(name)
        button.clicked.connect(callback)
        return button

    def _insert_test(self, item):
        row = self.table.rowCount()
        self.table.insertRow(row)
        expectation = item["expect"]
        entries = {
            NAME: item["name"], ARGS: ", ".join(item["args"]),
            RETURN: expectation.get("return_value", ""),
            REGISTERS: ", ".join(f"{name}={value}" for name, value in expectation.get("registers", {}).items()),
        }
        for column, value in entries.items():
            self.table.setItem(row, column, QtWidgets.QTableWidgetItem(value))
        stop = QtWidgets.QComboBox()
        for code, label in STOP_LABELS.items():
            stop.addItem(label, code)
        stop.setCurrentIndex(stop.findData(expectation["reason"]))
        stop.currentIndexChanged.connect(self._clear_results)
        self.table.setCellWidget(row, REASON, stop)
        indicator = QtWidgets.QTableWidgetItem("—")
        indicator.setFlags(indicator.flags() & ~QtCore.Qt.ItemFlag.ItemIsEditable)
        self.table.setItem(row, RESULT, indicator)

    def _add_test(self):
        labels = {self.table.item(row, NAME).text().strip() for row in range(self.table.rowCount())}
        index = 1
        while f"用例 {index}" in labels:
            index += 1
        args = [hex(value) for value in self.initial_args] if not self.table.rowCount() else []
        with QtCore.QSignalBlocker(self.table):
            self._insert_test({"name": f"用例 {index}", "args": args, "expect": self._default_expectation()})
        self.table.selectRow(self.table.rowCount() - 1)
        self._clear_results()

    def _default_expectation(self):
        return {"reason": "range_end" if self.case.is_selection else "returned"}

    def _remove_test(self):
        row = self.table.currentRow()
        if row >= 0:
            with QtCore.QSignalBlocker(self.table):
                self.table.removeRow(row)
            self._clear_results()

    def _read_rows(self):
        tests = []
        for row in range(self.table.rowCount()):
            name = self.table.item(row, NAME).text().strip()
            args = _split(self.table.item(row, ARGS).text())
            reason = self.table.cellWidget(row, REASON).currentData()
            expect = {"reason": reason}
            return_value = self.table.item(row, RETURN).text().strip()
            if return_value:
                expect["return_value"] = return_value
            registers = {}
            for binding in _split(self.table.item(row, REGISTERS).text()):
                register, separator, value = binding.partition("=")
                register = register.strip().lower()
                value = value.strip()
                if not separator or not register or not value or register in registers:
                    raise ValueError(f"第 {row + 1} 行预期寄存器填写有误，请使用 rax=0x2a 格式且每个寄存器只写一次。")
                registers[register] = value
            if registers:
                expect["registers"] = registers
            tests.append({"name": name, "args": args, "expect": expect})
        return normalize_suite({"version": 1, "tests": tests})

    def _load(self):
        filename, _ = QtWidgets.QFileDialog.getOpenFileName(self, "打开回归用例", self.filename or "", SUITE_FILTER)
        if not filename:
            return
        try:
            suite = _read_suite(filename)
        except (OSError, ValueError) as error:
            self.summary.setText(str(error))
            return
        self.filename = filename
        with QtCore.QSignalBlocker(self.table):
            self.table.setRowCount(0)
            for item in suite["tests"]:
                self._insert_test(item)
        self.table.selectRow(0)
        self._clear_results()

    def _save(self):
        try:
            suite = self._read_rows()
        except ValueError as error:
            self.summary.setText(str(error))
            return
        suggested = self.filename or f"assay-{self.case.start:x}{SUITE_SUFFIX}"
        filename, _ = QtWidgets.QFileDialog.getSaveFileName(self, "保存回归用例", suggested, SUITE_FILTER)
        if not filename:
            return
        filename = with_suffix(filename, SUITE_SUFFIX)
        try:
            write_suite(filename, suite)
        except OSError as error:
            self.summary.setText(str(error))
            return
        self.filename = filename
        self.untouched_starter = False
        self.summary.setText(f"已保存 {len(suite['tests'])} 组用例到 {filename}")

    def _seed_width(self, title):
        formats = {"1 字节 (u8)": 1, "2 字节小端 (u16)": 2, "4 字节小端 (u32)": 4, "8 字节小端 (u64)": 8}
        layout, chosen = QtWidgets.QInputDialog.getItem(self, title, "每个整数参数的编码", list(formats), 3, False)
        return formats[layout] if chosen else None

    def _import_seeds(self):
        from .seed_export import import_seeds

        try:
            existing = [] if self.untouched_starter or not self.table.rowCount() else self._read_rows()["tests"]
        except ValueError as error:
            self.summary.setText(str(error))
            return
        width = self._seed_width("导入固定输入")
        if width is None:
            return
        default_count = next((len(test["args"]) for test in existing if test["args"]), 1)
        argument_count, chosen = QtWidgets.QInputDialog.getInt(self, "导入固定输入", "每个文件的参数个数",
                                                               default_count, 1, MAX_ARGS)
        if not chosen:
            return
        paths, _ = QtWidgets.QFileDialog.getOpenFileNames(self, "选择种子文件", "",
                                                        "二进制种子 (*.bin);;所有文件 (*)")
        if not paths:
            return
        try:
            vectors = import_seeds(paths, word_bytes=width, argument_count=argument_count)
            existing_args = {tuple(test["args"]) for test in existing}
            new = [vector for vector in vectors if vector not in existing_args]
            if len(existing) + len(new) > MAX_TESTS:
                raise ValueError(f"用例表最多容纳 {MAX_TESTS} 组，请减少本次导入的文件。")
        except (OSError, ValueError) as error:
            self.summary.setText(str(error))
            return

        duplicate_count = len(paths) - len(new)
        if not new:
            self.summary.setText(f"所选的 {duplicate_count} 组输入已在用例表中。")
            return
        names = {test["name"] for test in existing}
        with QtCore.QSignalBlocker(self.table):
            if self.untouched_starter:
                self.table.setRowCount(0)
            first = self.table.rowCount()
            index = 1
            for vector in new:
                while f"种子 {index}" in names:
                    index += 1
                self._insert_test({"name": f"种子 {index}", "args": vector, "expect": self._default_expectation()})
                index += 1
        self.table.selectRow(first)
        self._clear_results()
        self.summary.setText(f"已按 {argument_count} 个 u{width * 8} 参数导入 {len(new)} 组，跳过 {duplicate_count} 组重复输入。"
                             "新用例默认检查停止方式，可补充预期返回值或寄存器。")

    def _export_seeds(self):
        from .seed_export import export_seeds

        try:
            suite = self._read_rows()
        except ValueError as error:
            self.summary.setText(str(error))
            return
        width = self._seed_width("导出固定输入")
        if width is None:
            return
        directory = QtWidgets.QFileDialog.getExistingDirectory(self, "选择空的种子目录")
        if not directory:
            return
        try:
            count = export_seeds(directory, suite, word_bytes=width)
        except (OSError, ValueError) as error:
            self.summary.setText(str(error))
            return
        self.summary.setText(f"已导出 {count} 个不同的输入到 {directory}")

    def _open_afl_stats(self):
        from .ida_afl_dialog import AflStatsDialog

        AflStatsDialog(self).exec()

    def _clear_results(self, *_):
        self.untouched_starter = False
        self.result = None
        with QtCore.QSignalBlocker(self.table):
            for row in range(self.table.rowCount()):
                self.table.item(row, RESULT).setText("—")
        self.details.clear()
        self.summary.setText("填入预期结果后运行用例。每组用例从新的仿真状态开始。")
        self._update_controls()

    def _update_controls(self):
        available = not self.running
        count = self.table.rowCount()
        self.table.setEnabled(available)
        self.add_button.setEnabled(available and count < MAX_TESTS)
        self.load_button.setEnabled(available)
        self.save_button.setEnabled(available and count > 0)
        self.seed_import_button.setEnabled(available and count < MAX_TESTS)
        self.seed_button.setEnabled(available and count > 0)
        self.run_button.setEnabled(available and count > 0)
        self.remove_button.setEnabled(available and self.table.currentRow() >= 0)

    def _run(self):
        try:
            suite = self._read_rows()
            program, arguments, directory = command()
            self.payload = regression_request(self.case, suite, buffers=self.initial_buffers,
                                              registers=self.initial_registers, stubs=self.stubs)
        except (OSError, ValueError) as error:
            self.summary.setText(str(error))
            return
        self._clear_results()
        self.running = True
        self.timed_out = False
        self._update_controls()
        self.summary.setText(f"正在执行 {len(suite['tests'])} 组回归用例…")
        self.process.setWorkingDirectory(str(directory))
        self.timer.start(30_000)
        self.process.start(program, arguments)

    def _send(self):
        self.process.write(self.payload)
        self.process.closeWriteChannel()

    def _finished(self, _code, _status):
        self.timer.stop()
        if self.closing:
            return
        self.running = False
        self._update_controls()
        if self.timed_out:
            self.summary.setText("回归工作进程在 30 秒内没有返回，已停止。")
            return
        try:
            self.result = response(bytes(self.process.readAllStandardOutput()), bytes(self.process.readAllStandardError()))
        except RuntimeError as error:
            self.summary.setText(str(error))
            return
        counts = self.result["counts"]
        self.summary.setText("    ".join(f"{label} {counts[status]}" for status, label in RESULT_LABELS.items()))
        with QtCore.QSignalBlocker(self.table):
            for row, report in enumerate(self.result["tests"]):
                self.table.item(row, RESULT).setText(RESULT_LABELS[report["status"]])
        self._selection_changed()

    def _selection_changed(self):
        self._update_controls()
        row = self.table.currentRow()
        if self.result is None or not 0 <= row < len(self.result["tests"]):
            self.details.clear()
            return
        item = self.result["tests"][row]
        actual = item["actual"]
        reason = actual.get("reason")
        lines = [f"{item['name']}  {RESULT_LABELS[item['status']]}"]
        if reason:
            instruction = actual.get("stop", {}).get("instruction_pc") or actual.get("pc") or ""
            lines.append(f"实际停止  {STOP_LABELS.get(reason, reason)}  {instruction}".rstrip())
        if reason == "returned" and actual.get("return_value") is not None:
            lines.append(f"实际返回  {actual['return_value']}")
        for diff in item["differences"]:
            field = {"reason": "停止原因", "return_value": "返回值"}.get(diff["field"], diff["field"])
            expected, observed = diff["expected"], diff["actual"]
            if diff["field"] == "reason":
                expected = STOP_LABELS.get(expected, expected)
                observed = STOP_LABELS.get(observed, observed)
            lines.append(f"{field}  预期 {expected}    实际 {observed if observed is not None else '无'}")
        detail = actual.get("detail") or {}
        if detail:
            lines.append("  ".join(f"{key}={value}" for key, value in detail.items()))
        self.details.setPlainText("\n".join(lines))

    def _process_error(self, error):
        if error == QtCore.QProcess.ProcessError.FailedToStart and not self.closing:
            self.timer.stop()
            self.running = False
            self._update_controls()
            self.summary.setText(self.process.errorString())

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
