"""Native viewer for statistics from an existing AFL++ run."""

from PySide6 import QtCore, QtWidgets

from .afl_stats import read_fuzzer_stats


METRICS = (
    ("afl_version", "AFL++ 版本"),
    ("target_mode", "运行模式"),
    ("run_time", "累计运行时间（秒）"),
    ("execs_done", "累计执行次数"),
    ("execs_per_sec", "每秒执行次数"),
    ("execs_ps_last_min", "最近一分钟每秒执行次数"),
    ("cycles_done", "完成轮数"),
    ("corpus_count", "语料数量"),
    ("pending_total", "待执行语料"),
    ("pending_favs", "待执行优先语料"),
    ("edges_found", "已覆盖边数"),
    ("total_edges", "边总数"),
    ("bitmap_cvg", "覆盖位图密度"),
    ("stability", "位图一致性"),
    ("saved_crashes", "已保存崩溃样本"),
    ("saved_hangs", "已保存挂起样本"),
    ("last_update", "最后更新时间戳（Unix 秒）"),
)


class AflStatsDialog(QtWidgets.QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.filename = None
        self.setWindowTitle("AFL++ 运行统计")
        self.resize(530, 450)
        layout = QtWidgets.QVBoxLayout(self)
        self.source = QtWidgets.QLabel("选择 AFL++ 实例输出目录中的 fuzzer_stats 文件。")
        self.source.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.source.setWordWrap(True)
        self.source.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.source)

        self.table = QtWidgets.QTableWidget(0, 2)
        self.table.setObjectName("assayAflMetrics")
        self.table.setHorizontalHeaderLabels(["指标", "值"])
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)
        layout.addWidget(self.table, 1)

        self.message = QtWidgets.QLabel()
        self.message.setObjectName("assayAflStatsMessage")
        self.message.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.message.setWordWrap(True)
        layout.addWidget(self.message)

        buttons = QtWidgets.QHBoxLayout()
        open_button = QtWidgets.QPushButton("打开 fuzzer_stats…")
        open_button.setObjectName("assayAflStatsOpen")
        open_button.clicked.connect(self._open)
        self.reload = QtWidgets.QPushButton("刷新")
        self.reload.setObjectName("assayAflStatsReload")
        self.reload.setEnabled(False)
        self.reload.clicked.connect(self._reload)
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.reject)
        buttons.addWidget(open_button)
        buttons.addWidget(self.reload)
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addLayout(buttons)

    def _open(self):
        filename, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "打开 AFL++ 统计文件", self.filename or "", "AFL++ 统计 (fuzzer_stats);;所有文件 (*)",
        )
        if filename:
            self._load(filename)

    def _reload(self):
        self._load(self.filename)

    def _load(self, filename):
        try:
            metrics = read_fuzzer_stats(filename)
        except (OSError, ValueError) as error:
            previous = "。下表保留上次成功读取的统计。" if self.filename else ""
            self.message.setText(f"读取失败（{error}）{previous}")
            return

        rows = [(label, metrics[key]) for key, label in METRICS if key in metrics]
        self.table.setRowCount(len(rows))
        for row, (label, value) in enumerate(rows):
            self.table.setItem(row, 0, QtWidgets.QTableWidgetItem(label))
            self.table.setItem(row, 1, QtWidgets.QTableWidgetItem(value))
        self.filename = filename
        self.source.setText(filename)
        self.message.setText(f"已读取 {len(rows)} 项指标。")
        self.reload.setEnabled(True)
