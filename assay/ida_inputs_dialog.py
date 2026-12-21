"""Prepare concrete arguments and guest memory before an IDA emulation run."""

from dataclasses import dataclass, field
from itertools import islice

import ida_bytes
import ida_funcs
import ida_gdl
import idc
from PySide6 import QtCore, QtGui, QtWidgets
from unicorn import UcError

from .case import MAX_IMAGE, MAX_SPANS, Span, call_buffer, normalize_checkpoints, number
from .engine import ARCHITECTURES, MAX_CALL_ARGS, PAGE, Session, argument_locations
from .ida_signature import (FunctionSignature, Parameter, bind_template_signature, decompile_signature, detect_signature,
                            encode_integer_argument, supported_stack_arguments, trial_signature)
from .parameters import MAX_BUFFERS, bind_argument_buffers, list_templates, load_template, make_template, save_template
from .trial_inputs import suggest_inputs


INTEGER_TYPES = {f"{prefix}{bits}": (bits, prefix == "i")
                 for bits in (8, 16, 32, 64) for prefix in ("u", "i")}


@dataclass(frozen=True)
class RunInputs:
    args: tuple[int, ...] = ()
    registers: dict[str, int] = field(default_factory=dict)
    buffers: tuple[Span, ...] = ()
    pointer_buffers: tuple[tuple[int, int], ...] = ()
    manual_parameters: tuple[Parameter, ...] | None = None
    pointer_buffer_sizes: tuple[tuple[int, int], ...] = ()
    checkpoints: dict[str, int] = field(default_factory=dict)


def bind_inputs(case, values, arg_buffers, *, memory=(), registers=None, manual_parameters=None, checkpoints=None):
    args, buffers, bindings = bind_argument_buffers(case, values, arg_buffers, memory)
    if len(case.spans) + len(buffers) > MAX_SPANS:
        raise ValueError("加入缓冲区后，映射区间超过上限。")
    linked = tuple((binding.index - 1, binding.address) for binding in bindings)
    sizes = tuple((binding.index - 1, binding.length) for binding in bindings)
    return RunInputs(args, registers or {}, buffers, linked, manual_parameters, sizes, checkpoints or {})


def example_inputs(case, signature, checkpoints):
    examples = suggest_inputs(signature.parameters)
    values = tuple(item.value for item in examples)
    buffers = {index: item.data for index, item in enumerate(examples, 1) if item.data}
    return bind_inputs(case, values, buffers, checkpoints=checkpoints)


def _number(text, label):
    try:
        return number(text)
    except ValueError as error:
        raise ValueError(f"{label}须是非负整数，可用十进制或 0x 十六进制。") from error


def _signed_argument(text, parameter, word_bits):
    try:
        value = int(text, 0)
    except ValueError as error:
        raise ValueError(f"参数 {parameter.name} 须填写整数。") from error
    return encode_integer_argument(value, parameter, word_bits)


def _value_text(value, parameter, word_bits):
    if parameter.signed and value >= (1 << word_bits) - (1 << (parameter.bits - 1)):
        return str(value - (1 << word_bits))
    return hex(value)


def _bytes(text, size, label):
    if len(text) > 3 * size:
        raise ValueError(f"{label}的初始字节超过 {size} 字节。")
    try:
        data = bytes.fromhex(text)
    except ValueError as error:
        raise ValueError(f"{label}须以十六进制字节填写，例如 41 42 00。") from error
    if len(data) > size:
        raise ValueError(f"{label}的初始字节超过 {size} 字节。")
    return data.ljust(size, b"\0")


def _hex_text(data):
    return data.rstrip(b"\0").hex(" ")


def _label(text):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _table(name, headers):
    table = QtWidgets.QTableWidget(0, len(headers))
    table.setObjectName(name)
    table.setHorizontalHeaderLabels(headers)
    table.horizontalHeader().setStretchLastSection(True)
    table.verticalHeader().hide()
    return table


def _set_row(table, values, *, locked=()):
    row = table.rowCount()
    table.insertRow(row)
    for column, value in enumerate(values):
        item = QtWidgets.QTableWidgetItem(value)
        if column in locked:
            item.setFlags(item.flags() & ~QtCore.Qt.ItemFlag.ItemIsEditable)
        table.setItem(row, column, item)
    return row


class InputsDialog(QtWidgets.QDialog):
    def __init__(self, parent, case, current: RunInputs, *, signature=None, call_site=None):
        super().__init__(parent)
        self.call_site = call_site
        self.case = case
        self.inputs = current
        self.arch = ARCHITECTURES[case.arch]
        self.manual_parameters = current.manual_parameters
        self.run_after_apply = False
        self.signature = (signature or detect_signature(case)) if self.manual_parameters is None else FunctionSignature(
            "manual", "使用当前仿真的手动参数类型。", self.manual_parameters, allow_positional=True,
        )
        self.guided = (self.signature.status != "manual" or self.manual_parameters is not None) and (
            not current.args or len(current.args) == len(self.signature.parameters)
        )
        self.setWindowTitle("运行参数" if call_site is None else f"补全调用参数 · {call_site:#x}")
        self.resize(850, 430)
        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(_label(f"{case.name}   {case.start:#x}   {case.abi}"))
        self.tabs = QtWidgets.QTabWidget()
        layout.addWidget(self.tabs, 1)
        linked = self._argument_page(current)
        self._memory_page(current, linked)
        self._checkpoint_page(current)

        self.error = _label("")
        self.error.setObjectName("assayInputError")
        layout.addWidget(self.error)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Ok
                                             | QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        ok = buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Ok)
        ok.setText("应用并重置" if call_site is None else "载入仿真")
        ok.setObjectName("assayInputApply")
        self.caller_button = buttons.addButton("从调用点填入…", QtWidgets.QDialogButtonBox.ButtonRole.HelpRole)
        self.caller_button.setObjectName("assayCallerInputs")
        self.caller_button.setVisible(call_site is None and case.arch == "x86_64"
                                      and not case.is_selection and case.debugger_stack is None)
        self.caller_button.clicked.connect(self._caller_inputs)
        self.path_button = buttons.addButton("按路径补空项", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.path_button.setObjectName("assayFillPath")
        self.path_button.hide()
        self.apply_run = buttons.addButton("应用并运行", QtWidgets.QDialogButtonBox.ButtonRole.ActionRole)
        self.apply_run.setObjectName("assayInputRun")
        self.apply_run.clicked.connect(lambda: self._apply(run=True))
        buttons.button(QtWidgets.QDialogButtonBox.StandardButton.Cancel).setText("取消")
        buttons.accepted.connect(self._apply)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _argument_page(self, current):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        self.tabs.addTab(page, "函数参数")
        self.signature_note = _label("")
        self.signature_note.setObjectName("assayInputSignature")
        header_actions = QtWidgets.QHBoxLayout()
        header_actions.addWidget(self.signature_note, 1)
        self.infer_button = QtWidgets.QPushButton("尝试反编译识别")
        self.infer_button.setObjectName("assayInferInputSignature")
        self.infer_button.clicked.connect(self._infer_signature)
        header_actions.addWidget(self.infer_button)
        self.suggest_button = QtWidgets.QPushButton("填入示例")
        self.suggest_button.setObjectName("assaySuggestInputs")
        self.suggest_button.setToolTip("仅填空行。保留已有数值、地址和缓冲区。")
        self.suggest_button.clicked.connect(self._suggest)
        header_actions.addWidget(self.suggest_button)
        self.types_button = QtWidgets.QPushButton("调整参数类型…")
        self.types_button.setObjectName("assayAdjustInputTypes")
        self.types_button.clicked.connect(self._adjust_types)
        header_actions.addWidget(self.types_button)
        self.template_button = QtWidgets.QPushButton("参数模板")
        self.template_button.setObjectName("assayParameterTemplates")
        self.template_button.setAutoDefault(False)
        menu = QtWidgets.QMenu(self.template_button)
        self.load_template_action = menu.addAction("套用模板…")
        self.load_template_action.setObjectName("assayLoadParameterTemplate")
        self.load_template_action.triggered.connect(self._load_parameter_template)
        self.save_template_action = menu.addAction("保存模板并复制 ID…")
        self.save_template_action.setObjectName("assaySaveParameterTemplate")
        self.save_template_action.triggered.connect(self._save_parameter_template)
        self.template_button.setMenu(menu)
        header_actions.addWidget(self.template_button)
        layout.addLayout(header_actions)

        self.argument_help = _label("")
        layout.addWidget(self.argument_help)
        self.manual_args = QtWidgets.QLineEdit(", ".join(hex(value) for value in current.args))
        self.manual_args.setObjectName("assayInputManualArgs")
        self.manual_args.setPlaceholderText("例如 7, 0x20")
        layout.addWidget(self.manual_args)
        self.parameters = _table("assayInputParameters", ["参数", "类型", "位置", "值", "缓冲区初始字节", "缓冲区大小"])
        header = self.parameters.horizontalHeader()
        header.setStretchLastSection(False)
        for column in (0, 1, 2, 3, 5):
            header.setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QtWidgets.QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.parameters)
        layout.addStretch(1)
        layout.setStretchFactor(self.parameters, 10)

        entries = []
        linked = set()
        buffers = {span.start: span for span in current.buffers}
        pointer_buffers = dict(current.pointer_buffers)
        pointer_sizes = dict(current.pointer_buffer_sizes)
        for index, parameter in enumerate(self.signature.parameters if self.guided else ()):
            value = current.args[index] if index < len(current.args) else None
            span = buffers.get(pointer_buffers.get(index))
            previous = span is not None and parameter.is_pointer and value == span.start
            if previous:
                linked.add(span.start)
            entries.append((
                _value_text(value, parameter, self.arch.bits) if value is not None and not previous else "",
                _hex_text(span.data) if previous else "",
                str(pointer_sizes.get(index, len(span.data))) if previous else "",
            ))
        self._render_arguments(entries)
        return linked

    def _render_arguments(self, entries):
        if hasattr(self, "path_button"):
            self.path_button.hide()
        self.signature_note.setText(self.signature.note)
        self.infer_button.setVisible(self.signature.allow_positional and self.signature.status != "stored")
        self.suggest_button.setVisible(self.guided and bool(self.signature.parameters))
        self.types_button.setVisible(self.signature.allow_positional)
        self.template_button.setEnabled(self.signature.allow_positional)
        self.save_template_action.setEnabled(self.guided and bool(self.signature.parameters))
        self.parameters.setVisible(self.guided)
        self.manual_args.setVisible(not self.guided and self.signature.allow_positional)
        self.parameters.setRowCount(0)
        if not self.guided:
            self.argument_help.setText(
                "按顺序填写整数，以逗号分隔。参数位置、返回地址和入口栈由当前 ABI 布置。"
                if self.signature.allow_positional
                else "请在「寄存器与缓冲区」提供初始状态。函数中段可能还需要调用者或前序指令准备的数据。"
            )
            return
        self.argument_help.setText(
            "指针可填写地址，或填写十六进制初始字节与大小。只填大小时分配零初始化缓冲区。"
            if self.signature.parameters else "此签名没有显式参数。"
        )
        locations = argument_locations(self.case.arch, self.case.abi, len(self.signature.parameters))
        for index, (parameter, location) in enumerate(zip(self.signature.parameters, locations)):
            where = location.upper() if isinstance(location, str) else f"[{self.arch.sp.upper()} + {location:#x}]"
            value, data, size = entries[index] if index < len(entries) else ("", "", "")
            locked = (0, 1, 2) if parameter.is_pointer or data or size else (0, 1, 2, 4, 5)
            _set_row(self.parameters, (parameter.name, parameter.type_name, where, value, data, size), locked=locked)

    def _caller_inputs(self):
        from .ida_call_dialog import CallInputsDialog
        from .ida_call_inputs import list_sites

        signature = self.signature
        if not self.guided or not signature.parameters:
            signature = trial_signature(self.case)
        if not signature.parameters:
            self.error.setText(signature.note if signature.status == "manual" else "签名没有参数，请先调整参数类型。")
            return
        entries = self._draft_arguments()
        count = len(signature.parameters)
        if any(any(entry) for entry in entries[count:]):
            self.error.setText("当前填写的参数多于识别的签名，请先调整参数类型。")
            return
        page = list_sites(self.case, signature)
        if not page["sites"]:
            self.error.setText("未找到直接调用该函数的 x64 CALL 指令。")
            return
        entries = entries[:count] + [("", "", "")] * max(0, count - len(entries))
        dialog = CallInputsDialog(self, self.case, signature, entries, page)
        if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
            return
        if not self.guided or signature is not self.signature:
            self._use_signature(signature)
        self.fill_caller(dialog.changes)
        site = dialog.site
        self.offer_paths(site)
        self.error.setText(f"已从 {site['caller']} 的 {site['call_site']} 填入 {len(dialog.changes)} 项。"
                           "其余参数保持原样，请核对后运行。")

    def fill_caller(self, changes):
        for index, row in changes.items():
            parameter = self.signature.parameters[index]
            if parameter.is_pointer:
                buffer = row.get("buffer") or row["candidate_buffer"]
                self.parameters.item(index, 3).setText("")
                self.parameters.item(index, 4).setText(bytes.fromhex(buffer["data_hex"]).hex(" "))
                self.parameters.item(index, 5).setText(str(buffer["size"]))
            else:
                value = _value_text(int(row["value"], 16), parameter, self.arch.bits)
                self.parameters.item(index, 3).setText(value)

    def offer_paths(self, site):
        from .ida_call_dialog import path_evidence

        self.path_button.hide()
        choices = {}
        hints = []
        for index, row in enumerate(site["arguments"]):
            cell = self.parameters.item(index, 3)
            cell.setToolTip(path_evidence(row))
            if "value" in row or not row.get("path_values"):
                continue
            values = dict.fromkeys(v.get("value", "未确认") for v in row["path_values"])
            hints.append(f"{row['name']}    " + " / ".join(values))
            for variant in row.get("path_values", ()):
                if "value" in variant:
                    choices.setdefault(variant["path"], {})[index] = variant
        if not choices:
            return
        summary = "      ".join(hints)
        self.argument_help.setText("分支取值    " + (summary if len(summary) <= 72 else summary[:69] + "…")
                                   + "    ·    悬停在值上查看来源指令")
        menu = QtWidgets.QMenu(self.path_button)
        for path in site["setup_paths"]:
            number = path["path"]
            changes = choices.get(number, {})
            assignments = [f"{self.signature.parameters[i].name}={entry['value']}" for i, entry in changes.items()]
            summary = "   ".join(assignments) or "无可填常量"
            via = " ← ".join(path["via"])
            action = menu.addAction(f"路径 {number}   经 {via}    {summary}".replace("&", "&&"))
            action.setEnabled(bool(changes))
            action.triggered.connect(lambda _, n=number, c=changes: self._fill_path(n, c))
        self.path_button.setMenu(menu)
        self.path_button.show()

    def _fill_path(self, number, changes):
        entries = self._draft_arguments()
        empty = {i: row for i, row in changes.items() if not any(entries[i])}
        self.fill_caller(empty)
        self.error.setText(f"按路径 {number} 补入 {len(empty)} 项，保留已有输入。请核对后运行。")

    def _suggest(self):
        entries = self._draft_arguments()
        limit = 4
        try:
            for _, data, size in entries:
                if data or size:
                    length = _number(size, "缓冲区大小") if size else None
                    limit = min(limit, len(call_buffer(data, length, PAGE)))
        except ValueError as error:
            self.error.setText(str(error))
            return
        examples = suggest_inputs(self.signature.parameters, max_count=limit)
        filled = 0
        for row, (entry, item) in enumerate(zip(entries, examples)):
            if any(entry):
                continue
            if item.data:
                self.parameters.item(row, 4).setText(_hex_text(item.data))
                self.parameters.item(row, 5).setText(str(len(item.data)))
            else:
                self.parameters.item(row, 3).setText(str(item.value))
            self.parameters.item(row, 0).setToolTip(item.reason)
            filled += 1
        self.error.setText(f"已填入 {filled} 个示例参数。请核对类型、数值和长度单位。")

    def _draft_arguments(self):
        if self.guided:
            return [tuple(self.parameters.item(row, col).text().strip() for col in (3, 4, 5))
                    for row in range(self.parameters.rowCount())]
        return [(value.strip(), "", "") for value in self.manual_args.text().split(",")]

    def _save_parameter_template(self):
        try:
            args, buffers = self._parameter_values()
            if not args:
                raise ValueError("请先填写要保存的参数。")
            preview = make_template(self.case.name or "函数参数", self.case.arch, self.case.abi, args, buffers)
            bind_template_signature(self.case, preview, self.signature)
            name, accepted = QtWidgets.QInputDialog.getText(self, "保存参数模板", "模板名称", text=preview.name)
            if not accepted:
                return
            template = make_template(name, preview.arch, preview.abi, preview.args, dict(preview.buffers))
            template_id = save_template(template)
        except (OSError, ValueError) as error:
            self.error.setText(str(error))
            return
        QtGui.QGuiApplication.clipboard().setText(template_id)
        self.error.setText(f"已保存「{template.name}」并复制模板 ID。")

    def _load_parameter_template(self):
        try:
            summaries = list_templates(arch=self.case.arch, abi=self.case.abi)
            if not summaries:
                raise ValueError("当前指令集与调用约定下没有已保存的参数模板。")
            labels = [f"{i}. {item['name']}  ·  {item['argument_count']} 个参数"
                      for i, item in enumerate(summaries, 1)]
            label, accepted = QtWidgets.QInputDialog.getItem(self, "套用参数模板", "选择模板", labels, 0, False)
            if not accepted:
                return
            template = load_template(summaries[labels.index(label)]["template_id"])
            signature, args = bind_template_signature(self.case, template, self.signature if self.guided else None)
        except (OSError, ValueError, RuntimeError) as error:
            self.error.setText(str(error))
            return
        entries = []
        buffers = dict(template.buffers)
        for index, (parameter, value) in enumerate(zip(signature.parameters, args), 1):
            if value is None:
                data = buffers[index]
                entries.append(("", _hex_text(data), str(len(data))))
            else:
                entries.append((_value_text(value, parameter, self.arch.bits), "", ""))
        self.signature, self.guided = signature, True
        self._render_arguments(entries)
        self.error.setText(f"已填写「{template.name}」的参数。核对后应用。")

    def _use_signature(self, signature, *, manual_parameters=None):
        entries = self._draft_arguments()
        if any(any(entry) for entry in entries[len(signature.parameters):]):
            self.error.setText("新签名的参数较少。请先清空将被移除的参数值或缓冲区。")
            return
        self.signature = signature
        self.manual_parameters = manual_parameters
        self.guided = True
        self._render_arguments(entries)
        self.error.clear()

    def _infer_signature(self):
        try:
            signature = decompile_signature(self.case, trial=not self.case.is_selection)
        except (ValueError, RuntimeError, ImportError) as error:
            self.error.setText(str(error))
            return
        if signature.status == "guessed":
            self._use_signature(signature)
        else:
            self.error.setText(signature.note)

    def _adjust_types(self):
        previous = self.signature.parameters
        if previous and self.guided:
            initial = ["ptr" if item.is_pointer else f"{'i' if item.signed else 'u'}{item.bits}"
                       for item in previous]
        else:
            initial = [f"u{self.arch.bits}" for value, _, _ in self._draft_arguments() if value]
        text, accepted = QtWidgets.QInputDialog.getText(
            self, "调整参数类型", "按参数顺序填写。指针用 ptr，整数用 i8、u8 至 i64、u64。例如 ptr, i32。",
            text=", ".join(initial),
        )
        if not accepted:
            return
        types = [value.strip().lower() for value in text.replace("，", ",").split(",")]
        if len(types) > MAX_CALL_ARGS:
            self.error.setText(f"最多可填写 {MAX_CALL_ARGS} 个参数类型。")
            return
        parameters = []
        for index, kind in enumerate(types, 1):
            pointer = kind == "ptr"
            bits, signed = (self.arch.bits, False) if pointer else INTEGER_TYPES.get(kind, (0, False))
            if not 0 < bits <= self.arch.bits:
                self.error.setText(f"第 {index} 个参数类型无效或超出机器字大小。")
                return
            name = previous[index - 1].name if index <= len(previous) else f"参数 {index}"
            parameters.append(Parameter(name, kind, bits, signed, pointer))
        if not supported_stack_arguments(self.case, parameters):
            self.error.setText("Apple ARM64 的窄整数栈参数需要手动设置内存。")
            return
        parameters = tuple(parameters)
        self._use_signature(FunctionSignature("manual", "使用当前仿真的手动参数类型。", parameters, True),
                            manual_parameters=parameters)

    def _memory_page(self, current, linked):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        self.tabs.addTab(page, "寄存器与缓冲区")
        layout.addWidget(_label("初始寄存器（例如 rbx=0x30000000, rsi=0x20）"))
        self.registers = QtWidgets.QLineEdit(", ".join(f"{name}={value:#x}" for name, value in current.registers.items()))
        self.registers.setObjectName("assayInputRegisters")
        layout.addWidget(self.registers)
        layout.addWidget(_label("可写缓冲区的地址和大小以 4096 字节对齐。未填入的内容补零。"))
        self.buffers = _table("assayInputBuffers", ["模拟地址", "大小（字节）", "初始字节（十六进制）"])
        self.buffers.horizontalHeader().resizeSection(0, 145)
        self.buffers.horizontalHeader().resizeSection(1, 130)
        self.buffers.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.buffers.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        for span in current.buffers:
            if span.start not in linked:
                _set_row(self.buffers, (hex(span.start), str(len(span.data)), _hex_text(span.data)))
        layout.addWidget(self.buffers, 1)
        actions = QtWidgets.QHBoxLayout()
        self.add_buffer = QtWidgets.QPushButton("添加缓冲区")
        self.add_buffer.setObjectName("assayInputAddBuffer")
        self.add_buffer.clicked.connect(self._add_buffer)
        self.add_buffer.setEnabled(self.buffers.rowCount() < MAX_BUFFERS)
        remove = QtWidgets.QPushButton("删除选中缓冲区")
        remove.clicked.connect(self._remove_buffer)
        actions.addWidget(self.add_buffer)
        actions.addWidget(remove)
        actions.addStretch(1)
        layout.addLayout(actions)

    def _add_buffer(self):
        row = _set_row(self.buffers, ("", str(PAGE), ""))
        self.add_buffer.setEnabled(self.buffers.rowCount() < MAX_BUFFERS)
        self.buffers.setCurrentCell(row, 0)
        self.buffers.editItem(self.buffers.item(row, 0))

    def _remove_buffer(self):
        row = self.buffers.currentRow()
        if row >= 0:
            self.buffers.removeRow(row)
            self.add_buffer.setEnabled(True)

    def _manual_buffers(self):
        buffers = []
        remaining = MAX_IMAGE - sum(len(span.data) for span in self.case.spans)
        for row in range(self.buffers.rowCount()):
            label = f"缓冲区 {row + 1}"
            address_text, size_text, data = (self.buffers.item(row, column).text().strip() for column in range(3))
            address = _number(address_text, f"{label}的地址")
            size = _number(size_text, f"{label}的大小")
            if self.case.debugger_stack is None and (size < PAGE or address % PAGE or size % PAGE):
                raise ValueError(f"{label}的地址和大小须按 {PAGE} 字节对齐。")
            if address + size > (1 << self.arch.bits) or size > remaining:
                raise ValueError(f"{label}超出模拟地址或内存容量。")
            if any(address < span.end and span.start < address + size for span in buffers):
                raise ValueError(f"{label}与另一个缓冲区重叠。")
            buffers.append(Span(address, _bytes(data, size, label), "buffer"))
            remaining -= size
        return buffers

    def _checkpoint_page(self, current):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        layout.addWidget(_label("固定输入执行到任一判断点时，会在该指令前暂停。请选择基本块入口，也可直接填写地址。"))
        form = QtWidgets.QFormLayout()
        function = ida_funcs.get_func(self.case.start)
        starts = (block.start_ea for block in ida_gdl.FlowChart(function)) if function else ()
        visible = (start for start in starts if start != self.case.end and any(
            span.kind == "code" and span.start <= start < span.end for span in self.case.spans
        ))
        candidates = [f"{start:#x} · {idc.print_insn_mnem(start)}" for start in islice(visible, 128)]
        self.checkpoint_fields = {}
        for kind, label, name in (("success", "成功分支", "assayCheckpointSuccess"),
                                  ("failure", "失败分支", "assayCheckpointFailure")):
            choice = QtWidgets.QComboBox()
            choice.setObjectName(name)
            choice.setEditable(True)
            choice.setInsertPolicy(QtWidgets.QComboBox.InsertPolicy.NoInsert)
            choice.addItems(["", *candidates])
            choice.lineEdit().setPlaceholderText("可留空")
            if kind in current.checkpoints:
                choice.setEditText(hex(current.checkpoints[kind]))
            self.checkpoint_fields[kind] = choice
            form.addRow(label, choice)
        layout.addLayout(form)
        layout.addStretch(1)
        self.tabs.addTab(page, "分支验证")

    def _checkpoint_values(self):
        values = {}
        for kind, choice in self.checkpoint_fields.items():
            text = choice.currentText().split(" · ", 1)[0].strip()
            if text:
                address = _number(text, "分支地址")
                if ida_bytes.get_item_head(address) != address or not ida_bytes.is_code(ida_bytes.get_full_flags(address)):
                    raise ValueError(f"分支地址 {address:#x} 须是 IDA 已识别的指令起点。")
                values[kind] = address
        return normalize_checkpoints(self.case, values)

    def _parameter_values(self):
        if not self.guided:
            if not self.signature.allow_positional:
                return (), {}
            raw = self.manual_args.text().strip()
            if not raw:
                return (), {}
            words = raw.split(",")
            if len(words) > MAX_CALL_ARGS:
                raise ValueError(f"最多可填写 {MAX_CALL_ARGS} 个整数参数。")
            return tuple(_number(word.strip(), f"参数 {i + 1} 的值") for i, word in enumerate(words)), {}

        entries = self._draft_arguments()
        if not any(any(entry) for entry in entries):
            return (), {}
        args, buffers = [], {}
        for index, (parameter, (value, data, size)) in enumerate(zip(self.signature.parameters, entries), 1):
            if value and not (data or size):
                args.append(_signed_argument(value, parameter, self.arch.bits))
                continue
            if not (data or size) or not parameter.is_pointer or value:
                raise ValueError(f"请为 {parameter.name} 填写一个值。指针可改填缓冲区内容或大小。")
            length = _number(size, "缓冲区大小") if size else None
            try:
                buffers[index] = call_buffer(data, length, PAGE)
            except ValueError as error:
                raise ValueError(f"参数 {parameter.name} 的缓冲区有误。{error}") from error
            args.append(None)
        return tuple(args), buffers

    def _register_values(self):
        raw = self.registers.text().strip()
        registers = {}
        for entry in raw.split(",") if raw else ():
            name, separator, value = entry.partition("=")
            name = name.strip().lower()
            if not separator or name not in self.arch.registers or name == self.arch.pc or name in registers:
                raise ValueError(f"寄存器格式有误或重复（{entry.strip()}）。请使用 寄存器=值。")
            registers[name] = _number(value.strip(), f"寄存器 {name.upper()} 的值")
        return registers

    def _apply(self, *, run=False):
        try:
            values, arg_buffers = self._parameter_values()
            if self.call_site is not None and self.guided and self.signature.parameters and not values:
                raise ValueError("请先补齐调用参数。")
            inputs = bind_inputs(self.case, values, arg_buffers, memory=self._manual_buffers(),
                                 registers=self._register_values(), manual_parameters=self.manual_parameters,
                                 checkpoints=self._checkpoint_values())
            Session(self.case, inputs.buffers, inputs.registers, args=inputs.args)
        except (ValueError, UcError) as error:
            self.error.setText(str(error))
            return
        self.inputs = inputs
        self.run_after_apply = run
        self.accept()
