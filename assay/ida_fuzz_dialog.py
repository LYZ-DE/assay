"""Fuzz a saved run configuration from the panel and hand its findings over."""

import json
from concurrent.futures import ThreadPoolExecutor

from PySide6 import QtCore, QtGui, QtWidgets

from .fuzzer import (DEFAULT_INSTRUCTIONS, DEFAULT_RUNS, DEFAULT_RUN_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, MAX_RUNS,
                     MAX_RUN_TIMEOUT_MS, MAX_TIMEOUT_MS)
from .model_solver import fuzz_config


OUTCOME_LABELS = {"returned": "正常返回", "range_end": "选区结束", "success": "成功分支", "failure": "失败分支",
                  "crash": "仿真异常", "hang": "挂起", "budget_exhausted": "单次预算耗尽", "blocked": "执行受阻",
                  "assertion_failed": "断言失败", "unmodeled": "未建模", "stopped": "停在断点", "other": "其他"}
OUTCOME_COLORS = {"returned": "#6f8f96", "success": "#3d9970", "failure": "#c98a00", "crash": "#c0392b",
                  "range_end": "#6f8f96", "budget_exhausted": "#d9730d", "blocked": "#8a8f94",
                  "assertion_failed": "#c98a00", "hang": "#d9730d", "unmodeled": "#8a8f94",
                  "stopped": "#8a8f94", "other": "#8a8f94"}
STATUS_LABELS = {"completed": "已完成", "budget_exhausted": "时间预算用尽", "stopped": "已停止"}
ERROR_COLOR = "#c0392b"
ACCENT = "#167282"
STYLE = """
QLabel#assayFuzzTitle { font-size: 15px; font-weight: bold; }
QLabel#assayFuzzHint, QLabel#assayFuzzCaption { color: palette(shadow); }
QLabel#assayFuzzCaption { font-size: 11px; }
QFrame#assayFuzzTile { border: 1px solid palette(mid); border-radius: 6px; background: palette(base); }
QLabel#assayFuzzTileValue { font-size: 17px; font-weight: bold; }
QLabel#assayFuzzTileCaption { color: palette(shadow); font-size: 11px; }
QLabel#assayFuzzChip { border: 1px solid palette(mid); border-radius: 9px; padding: 1px 8px; }
QPushButton#assayFuzzStart { background-color: #167282; color: #ffffff; border: 1px solid #167282;
    border-radius: 3px; font-weight: bold; padding: 4px 16px; }
QPushButton#assayFuzzStart:disabled { background-color: palette(mid); border-color: palette(mid); }
QProgressBar#assayFuzzBusy { max-height: 6px; border: none; background: palette(mid); border-radius: 3px; }
QProgressBar#assayFuzzBusy::chunk { background: #167282; border-radius: 3px; }
QToolButton#assayFuzzMore { border: none; color: palette(shadow); }
"""


def summary_tiles(report: dict) -> list[tuple[str, str]]:
    """The headline numbers of a fuzz report as (caption, value) pairs."""
    coverage = report.get("coverage") or {}
    speed = report.get("runs_per_second")
    return [("运行次数", f"{report.get('runs', 0):,}"),
            ("速度", f"{speed:,.0f} 次/秒" if speed else "—"),
            ("边覆盖", f"{coverage.get('edges', 0):,}"),
            ("语料", f"{report.get('corpus', 0):,}"),
            ("发现", f"{len(report.get('findings') or ()):,}")]


def outcome_chips(report: dict) -> list[tuple[str, str, int]]:
    """Outcome kinds as (kind, label, count), in a stable order."""
    outcomes = report.get("outcomes") or {}
    return [(kind, label, outcomes[kind]) for kind, label in OUTCOME_LABELS.items() if outcomes.get(kind)]


def return_chips(report: dict, limit: int = 6) -> list[tuple[str, int]]:
    """The most frequent return values as (value, count)."""
    values = report.get("return_values") or {}
    return sorted(values.items(), key=lambda item: -item[1])[:limit]


def _preview(item: dict) -> str:
    data = item.get("hex") or item.get("preview_hex") or ""
    text = " ".join(data[index:index + 2] for index in range(0, min(len(data), 32), 2))
    return text + (" …" if len(data) > 32 else "")


def finding_rows(report: dict) -> list[list[str]]:
    """One table row per finding: kind, reason, instruction, input preview and configuration."""
    rows = []
    for item in report.get("findings") or ():
        stop = item.get("stop") or {}
        rows.append([OUTCOME_LABELS.get(item["kind"], item["kind"]), item.get("reason", ""),
                     stop.get("instruction_pc") or stop.get("pc") or "", _preview(item.get("input") or {}),
                     (item.get("config_id") or "未保存")[:8]])
    return rows


def finding_detail(finding: dict) -> str:
    """The stop, registers and input of one finding as the text the details pane shows."""
    stop = finding.get("stop") or {}
    lines = [f"{OUTCOME_LABELS.get(finding['kind'], finding['kind'])}  {finding.get('reason')}  "
             f"指令 {stop.get('instruction_pc') or stop.get('pc')}"]
    if not finding.get("reproduced", True):
        lines.append("复跑结果与发现时不一致，请以重新运行的结果为准。")
    memory = stop.get("memory")
    if memory:
        lines.append(f"访存 {memory.get('access')} {memory.get('address')}  {memory.get('size')} 字节")
    if stop.get("target_pc"):
        lines.append(f"目标 {stop['target_pc']}")
    if stop.get("import"):
        lines.append(f"导入 {stop['import']}")
    if stop.get("stub"):
        lines.append(f"桩 {stop['stub']}")
    if stop.get("evidence"):
        lines.append(f"证据 {stop['evidence'].get('kind')}")
    lines.append(f"已执行指令 {finding.get('instructions_dispatched')}")
    register = stop.get("return_register_at_stop")
    if register:
        lines.append(f"停机寄存器 {register['name']}={register['value']}")
    changed = finding.get("changed_registers") or {}
    if changed:
        lines.append("寄存器 " + "  ".join(f"{name}={value}" for name, value in sorted(changed.items())))
    if finding.get("stubs"):
        lines.append("桩调用 " + "  ".join(f"{item['name']}→{item['return']}" for item in finding["stubs"]))
    if finding.get("stub_output"):
        lines.append("桩输出 " + " | ".join(finding["stub_output"]))
    data = (finding.get("input") or {}).get("hex")
    lines.append(f"输入 {(finding.get('input') or {}).get('size')} 字节" + (f"\n{data}" if data else "（过长，只显示前 64 字节）"))
    if finding.get("config_id"):
        lines.append(f"运行配置 {finding['config_id']}")
    return "\n".join(lines)


def unmodeled_lines(report: dict) -> list[str]:
    """Explain each transfer the emulation could not model."""
    lines = []
    for item in report.get("unmodeled") or ():
        stop = item.get("stop") or {}
        if item.get("reason") == "unmodeled_system_call":
            lines.append(f"系统调用未建模，停在 {stop.get('instruction_pc') or stop.get('pc')}。")
            continue
        if not stop.get("import"):
            lines.append(f"跳到未捕获的地址 {stop.get('target_pc') or stop.get('pc')}，请核对仿真范围。")
            continue
        lines.append(f"跳到未捕获的地址 {stop.get('target_pc') or stop.get('pc')}"
                     + f"（导入 {stop['import']}）"
                     + "，在「外部调用桩…」里为它配置桩后重试。")
    for item in report.get("interruptions") or ():
        stop = item["stop"]
        lines.append(f"{OUTCOME_LABELS[item['kind']]} {item['count']} 次，原因 {item['reason']}，"
                     f"首次停在 {stop.get('instruction_pc') or stop.get('pc')}。")
    return lines


def parse_regions(text: str):
    """Read the optional JSON list of input regions; an empty text means automatic regions."""
    if not text.strip():
        return None
    try:
        value = json.loads(text)
    except ValueError as error:
        raise ValueError(f"输入区域不是合法的 JSON：{error}") from error
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError("输入区域须为 JSON 数组，每项是一个对象。")
    return value


def _clear(layout) -> None:
    while layout.count():
        widget = layout.takeAt(0).widget()
        if widget is not None:
            widget.deleteLater()


def _table(headers: list[str]) -> QtWidgets.QTableWidget:
    table = QtWidgets.QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
    table.setShowGrid(False)
    table.verticalHeader().hide()
    table.verticalHeader().setDefaultSectionSize(max(22, table.fontMetrics().height() + 8))
    header = table.horizontalHeader()
    header.setDefaultAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter)
    for column in range(len(headers) - 1):
        header.setSectionResizeMode(column, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
    header.setStretchLastSection(True)
    return table


class FuzzDialog(QtWidgets.QDialog):
    """Fuzz a saved configuration in a worker thread and show what it found."""

    def __init__(self, parent, config_id, open_config=None):
        super().__init__(parent)
        self.config_id = config_id
        self.open_config = open_config
        self.future = None
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.stop_requested = False
        self.progress = None
        self.report = None
        self.mono = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont)
        self.setObjectName("assayFuzz")
        self.setWindowTitle("模糊测试")
        self.resize(920, 660)
        self.setStyleSheet(STYLE)
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 10)
        root.setSpacing(8)

        heading = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("模糊测试")
        title.setObjectName("assayFuzzTitle")
        target = QtWidgets.QLabel(f"运行配置 {config_id[:8]}")
        target.setObjectName("assayFuzzHint")
        heading.addWidget(title)
        heading.addStretch(1)
        heading.addWidget(target)
        root.addLayout(heading)
        hint = QtWidgets.QLabel("每次从初始配置运行。仿真异常和失败分支会独立复跑，执行受阻和预算耗尽单独统计。")
        hint.setObjectName("assayFuzzHint")
        hint.setWordWrap(True)
        root.addWidget(hint)

        settings = QtWidgets.QGridLayout()
        settings.setHorizontalSpacing(12)
        settings.setVerticalSpacing(4)
        self.max_runs = self._spin(1, MAX_RUNS, DEFAULT_RUNS)
        self.timeout = self._spin(1, MAX_TIMEOUT_MS // 1000, DEFAULT_TIMEOUT_MS // 1000)
        self.instructions = self._spin(1, 100000, DEFAULT_INSTRUCTIONS)
        self.run_timeout = self._spin(1, MAX_RUN_TIMEOUT_MS, DEFAULT_RUN_TIMEOUT_MS)
        self.seed = self._spin(0, 2 ** 31 - 1, 0)
        for column, (caption, widget) in enumerate((("运行次数", self.max_runs), ("时间上限（秒）", self.timeout),
                                                   ("单次指令上限", self.instructions),
                                                   ("单次时间（毫秒）", self.run_timeout),
                                                   ("随机种子", self.seed))):
            label = QtWidgets.QLabel(caption)
            label.setObjectName("assayFuzzCaption")
            settings.addWidget(label, 0, column)
            settings.addWidget(widget, 1, column)
        settings.setColumnStretch(5, 1)
        root.addLayout(settings)

        self.more_button = QtWidgets.QToolButton()
        self.more_button.setObjectName("assayFuzzMore")
        self.more_button.setText("更多选项")
        self.more_button.setCheckable(True)
        self.more_button.setArrowType(QtCore.Qt.ArrowType.RightArrow)
        self.more_button.setToolButtonStyle(QtCore.Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.more_button.toggled.connect(self._toggle_more)
        root.addWidget(self.more_button)
        self.more = QtWidgets.QWidget()
        more_layout = QtWidgets.QFormLayout(self.more)
        more_layout.setContentsMargins(0, 0, 0, 0)
        self.regions = QtWidgets.QLineEdit()
        self.regions.setPlaceholderText('留空自动；例如 [{"kind": "buffer", "address": "0x3000", "size": 64}]')
        self.seed_dir = QtWidgets.QLineEdit()
        self.seed_dir.setPlaceholderText("留空不导出。语料和仿真异常输入分别写入 queue/ 与 crashes/")
        self.seeds = QtWidgets.QLineEdit()
        self.seeds.setPlaceholderText("留空；起始种子文件或 AFL++ 输出目录，多个用空格分隔")
        self.save = QtWidgets.QCheckBox("把每条发现的输入保存成运行配置")
        self.save.setChecked(True)
        more_layout.addRow("输入区域", self.regions)
        more_layout.addRow("导出种子目录", self.seed_dir)
        more_layout.addRow("起始种子", self.seeds)
        more_layout.addRow("", self.save)
        self.more.hide()
        root.addWidget(self.more)

        actions = QtWidgets.QHBoxLayout()
        actions.setSpacing(6)
        self.start_button = QtWidgets.QPushButton("开始")
        self.start_button.setObjectName("assayFuzzStart")
        self.start_button.clicked.connect(self._start)
        self.stop_button = QtWidgets.QPushButton("停止")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self._stop)
        self.busy = QtWidgets.QProgressBar()
        self.busy.setObjectName("assayFuzzBusy")
        self.busy.setRange(0, 0)
        self.busy.setFixedWidth(140)
        self.busy.hide()
        self.status = QtWidgets.QLabel("尚未运行。")
        self.status.setObjectName("assayFuzzHint")
        actions.addWidget(self.start_button)
        actions.addWidget(self.stop_button)
        actions.addWidget(self.busy)
        actions.addStretch(1)
        actions.addWidget(self.status)
        root.addLayout(actions)

        self.tiles = QtWidgets.QHBoxLayout()
        self.tiles.setSpacing(8)
        self.tile_values = []
        for caption, value in summary_tiles({}):
            tile = QtWidgets.QFrame()
            tile.setObjectName("assayFuzzTile")
            tile_layout = QtWidgets.QVBoxLayout(tile)
            tile_layout.setContentsMargins(10, 6, 10, 6)
            tile_layout.setSpacing(0)
            number = QtWidgets.QLabel(value)
            number.setObjectName("assayFuzzTileValue")
            label = QtWidgets.QLabel(caption)
            label.setObjectName("assayFuzzTileCaption")
            tile_layout.addWidget(number)
            tile_layout.addWidget(label)
            self.tiles.addWidget(tile)
            self.tile_values.append(number)
        root.addLayout(self.tiles)

        self.chips = QtWidgets.QHBoxLayout()
        self.chips.setSpacing(6)
        root.addLayout(self.chips)

        self.table = _table(["类型", "原因", "指令", "输入", "配置"])
        self.table.itemSelectionChanged.connect(self._selected)
        root.addWidget(self.table, 1)
        self.details = QtWidgets.QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(self.mono)
        self.details.setMaximumHeight(132)
        root.addWidget(self.details)
        self.unmodeled = QtWidgets.QLabel()
        self.unmodeled.setObjectName("assayFuzzHint")
        self.unmodeled.setWordWrap(True)
        self.unmodeled.hide()
        row = QtWidgets.QHBoxLayout()
        self.copy_button = QtWidgets.QPushButton("复制配置 ID")
        self.copy_button.clicked.connect(self._copy)
        self.open_button = QtWidgets.QPushButton("在会话中打开")
        self.open_button.setToolTip("把这条发现的输入载入面板会话，运行或单步即可复现")
        self.open_button.clicked.connect(self._open)
        row.addWidget(self.copy_button)
        row.addWidget(self.open_button)
        row.addStretch(1)
        root.addLayout(row)
        root.addWidget(self.unmodeled)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self._poll)

    def _spin(self, low: int, high: int, value: int) -> QtWidgets.QSpinBox:
        spin = QtWidgets.QSpinBox()
        spin.setRange(low, high)
        spin.setValue(value)
        spin.setMinimumWidth(110)
        return spin

    def _toggle_more(self, checked: bool) -> None:
        self.more.setVisible(checked)
        self.more_button.setArrowType(QtCore.Qt.ArrowType.DownArrow if checked else QtCore.Qt.ArrowType.RightArrow)

    def _set_running(self, running: bool) -> None:
        self.start_button.setEnabled(not running)
        self.stop_button.setEnabled(running)
        self.busy.setVisible(running)

    def _say(self, text: str, error: bool = False) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"color: {ERROR_COLOR};" if error else "")

    def _start(self) -> None:
        if self.future is not None and not self.future.done():
            return
        try:
            regions = parse_regions(self.regions.text())
        except ValueError as error:
            self._say(str(error), error=True)
            return
        self.stop_requested = False
        self.progress = None
        self._set_running(True)
        self._say("正在模糊测试…")
        self.future = self.pool.submit(
            fuzz_config, self.config_id, regions=regions, max_runs=self.max_runs.value(),
            timeout_ms=self.timeout.value() * 1000, instructions=self.instructions.value(),
            run_timeout_ms=self.run_timeout.value(), seed=self.seed.value(),
            seed_dir=self.seed_dir.text().strip() or None, seeds=self.seeds.text().split(),
            save=self.save.isChecked(), progress=self._note_progress, stop=lambda: self.stop_requested)
        self.timer.start(200)

    def _note_progress(self, snapshot: dict) -> None:
        self.progress = snapshot

    def _stop(self) -> None:
        self.stop_requested = True
        self._say("正在停止…")

    def _poll(self) -> None:
        if self.future is not None and not self.future.done():
            if self.progress:
                self._say(f"已运行 {self.progress['runs']:,} 次 · 语料 {self.progress['corpus']} · "
                          f"发现 {self.progress['findings']}")
            return
        self.timer.stop()
        self._set_running(False)
        try:
            report = self.future.result()
        except Exception as error:  # the search or a finding replay could not run
            self._say(f"模糊测试失败：{error}", error=True)
            return
        self.show_report(report)

    def show_report(self, report: dict) -> None:
        """Fill the tiles, chips, table and details from one fuzz report."""
        self.report = report
        for label, (_, value) in zip(self.tile_values, summary_tiles(report)):
            label.setText(value)
        _clear(self.chips)
        for kind, label, count in outcome_chips(report):
            self.chips.addWidget(self._chip(f"{label} {count:,}", OUTCOME_COLORS[kind]))
        for value, count in return_chips(report):
            self.chips.addWidget(self._chip(f"返回 {value} ×{count:,}", OUTCOME_COLORS["returned"]))
        self.chips.addStretch(1)
        rows = finding_rows(report)
        self.table.setRowCount(len(rows))
        for index, row in enumerate(rows):
            for column, text in enumerate(row):
                item = QtWidgets.QTableWidgetItem(text)
                if column >= 2:
                    item.setFont(self.mono)
                self.table.setItem(index, column, item)
        notes = unmodeled_lines(report)
        self.unmodeled.setText("；".join(notes))
        self.unmodeled.setVisible(bool(notes))
        seconds = (report.get("elapsed_ms") or 0) / 1000
        text = f"{STATUS_LABELS.get(report.get('status'), report.get('status'))} · 用时 {seconds:.1f} 秒"
        if report.get("seeds"):
            text += f" · 种子已写入 {report['seeds'].get('directory')}"
        self._say(text)
        if rows:
            self.table.selectRow(0)
        else:
            self.details.setPlainText("部分运行未完成，请先检查停止原因。" if notes else "本次未记录仿真异常或失败分支。")

    def _chip(self, text: str, color: str) -> QtWidgets.QLabel:
        chip = QtWidgets.QLabel(f'<span style="color:{color};">●</span> {text}')
        chip.setObjectName("assayFuzzChip")
        chip.setTextFormat(QtCore.Qt.TextFormat.RichText)
        return chip

    def _current(self) -> dict | None:
        findings = (self.report or {}).get("findings") or []
        row = self.table.currentRow()
        return findings[row] if 0 <= row < len(findings) else None

    def _selected(self) -> None:
        finding = self._current()
        if finding is not None:
            self.details.setPlainText(finding_detail(finding))

    def _copy(self) -> None:
        finding = self._current()
        if finding and finding.get("config_id"):
            QtGui.QGuiApplication.clipboard().setText(finding["config_id"])
            self._say(f"已复制运行配置 ID {finding['config_id'][:8]}")

    def _open(self) -> None:
        finding = self._current()
        if not finding or not finding.get("config_id") or self.open_config is None:
            return
        try:
            self.open_config(finding["config_id"])
        except Exception as error:  # the IDB may no longer match the saved code
            self._say(f"无法在会话中打开：{error}", error=True)
            return
        self.accept()

    def closeEvent(self, event):
        self.timer.stop()
        self.stop_requested = True
        self.pool.shutdown(wait=False)
        super().closeEvent(event)
