"""Find which captured memory decides a goal address, without declaring where the input is."""

from concurrent.futures import ThreadPoolExecutor

from PySide6 import QtCore, QtWidgets

from .branches import observed_branches
from .case import number
from .model_solver import discover_fields
from .run_config import load_config


class DiscoverDialog(QtWidgets.QDialog):
    """Search the captured memory for the bytes that decide a goal, then verify a candidate."""

    def __init__(self, parent, config_id, rows=()):
        super().__init__(parent)
        self.config = load_config(config_id)
        self.future = None
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.setWindowTitle("发现输入字段")
        self.resize(860, 600)
        layout = QtWidgets.QVBoxLayout(self)
        note = QtWidgets.QLabel(
            "不声明输入位置：把捕获内存按块符号化，搜索一条到达目标地址的路径，再逐字节细化出"
            "决定目标的范围与能到达目标的字节，最后用固定输入复跑核对。"
            f"当前目标为运行配置 {config_id[:8]}。"
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        form = QtWidgets.QFormLayout()
        self.find = QtWidgets.QLineEdit()
        self.find.setPlaceholderText("要到达的指令地址")
        self.avoid = QtWidgets.QLineEdit()
        self.avoid.setPlaceholderText("留空；多个地址用空格分隔")
        self.scope = QtWidgets.QComboBox()
        self.scope.addItem("全部非代码内存", "all")
        self.scope.addItem("仅基线运行访问过的内存", "accessed")
        self.chunk_size = self._spin(1, 4096, 256)
        self.max_chunks = self._spin(1, 4096, 512)
        self.instructions = self._spin(1, 1000000, 10000)
        self.timeout_ms = self._spin(1000, 120000, 20000)
        form.addRow("目标地址", self.find)
        form.addRow("避开地址", self.avoid)
        form.addRow("搜索范围", self.scope)
        form.addRow("分块大小", self.chunk_size)
        form.addRow("最多块数", self.max_chunks)
        form.addRow("指令上限", self.instructions)
        form.addRow("时间上限（毫秒）", self.timeout_ms)
        layout.addLayout(form)
        self.candidates = QtWidgets.QListWidget()
        self.found = observed_branches(self.config.case, rows)
        for address, taken, other in self.found:
            self.candidates.addItem(f"{address:#x}    当前 {taken:#x}    另一侧 {other:#x}")
        self.candidates.setMaximumHeight(120)
        self.candidates.currentRowChanged.connect(self._picked)
        layout.addWidget(self.candidates)
        actions = QtWidgets.QHBoxLayout()
        discover = QtWidgets.QPushButton("发现并验证")
        discover.clicked.connect(self._discover)
        actions.addWidget(discover)
        actions.addStretch()
        layout.addLayout(actions)
        self.output = QtWidgets.QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output)
        buttons = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self._poll)

    def _spin(self, low, high, value):
        spin = QtWidgets.QSpinBox()
        spin.setRange(low, high)
        spin.setValue(value)
        return spin

    def closeEvent(self, event):
        self.timer.stop()
        self.pool.shutdown(wait=False)
        super().closeEvent(event)

    def _picked(self, row):
        if 0 <= row < len(self.found):
            # The useful goal is the side the baseline did not take.
            self.find.setText(hex(self.found[row][2]))

    def _discover(self):
        if self.future is not None and not self.future.done():
            return
        try:
            find = number(self.find.text())
            avoid = [number(item) for item in self.avoid.text().split() if item.strip()]
        except ValueError as error:
            self.output.setPlainText(f"无法解析地址：{error}")
            return
        self.output.setPlainText("正在搜索并复跑候选…")
        self.future = self.pool.submit(discover_fields, self.config, find, avoid=avoid,
                                       chunk_size=self.chunk_size.value(),
                                       max_chunks=self.max_chunks.value(),
                                       instructions=self.instructions.value(),
                                       timeout_ms=self.timeout_ms.value(),
                                       scope=self.scope.currentData())
        self.timer.start(200)

    def _poll(self):
        if self.future is None or not self.future.done():
            return
        self.timer.stop()
        try:
            report = self.future.result()
        except Exception as error:  # the search or the replay could not run
            self.output.setPlainText(f"发现失败：{error}")
            return
        self.output.setPlainText(render_discover_report(report))


def render_discover_report(report: dict) -> str:
    """Turn a discovery report into the text the dialog shows."""
    lines = [f"状态 {report.get('status')}"]
    if report.get("detail"):
        lines.append(report["detail"])
    if report.get("warning"):
        lines.append(f"提示 {report['warning']}")
    lines.append(f"目标 {report.get('find')}  范围 {report.get('scope')}")
    symbolized = report.get("symbolized") or {}
    if symbolized:
        skipped = len(symbolized.get("skipped") or [])
        lines.append(f"符号化 {symbolized.get('chunks')} 块 / {symbolized.get('bytes')} 字节"
                     + (f"，另有 {skipped} 块未纳入" if skipped else ""))
    for item in report.get("fields") or []:
        lines.append(f"字段 {item['address']}  {item['size']} 字节  {item['kind']}"
                     + ("" if item.get("writable") else "  只读，无法用输入改变"))
    for item in report.get("candidate") or []:
        lines.append(f"候选 {item['address']}  {item['size']} 字节  {item['hex']}")
    pins = report.get("pins") or {}
    if pins.get("count"):
        kinds = "、".join(f"{kind} {count}" for kind, count in sorted((pins.get("kinds") or {}).items()))
        lines.append(f"固定指针 {pins['count']} 次" + (f"（{kinds}）" if kinds else ""))
        for item in pins.get("events") or []:
            lines.append(f"  固定 {item['kind']} {item['value']}  指令 {item['pc']}  "
                         f"{'已映射' if item['mapped'] else '未映射'}")
    baseline = report.get("baseline")
    if baseline:
        lines.append(f"基线 {baseline.get('reason')}  {baseline.get('pc')}")
    replay = report.get("replay")
    if replay:
        stop = replay.get("stop") or {}
        checkpoint = stop.get("checkpoint") or {}
        lines.append(f"复跑 {replay.get('status')}  {stop.get('reason')}"
                     + (f"  检查点 {checkpoint.get('address')}" if checkpoint else ""))
    for item in report.get("differences") or []:
        lines.append(f"差异 {item}")
    return "\n".join(lines)
