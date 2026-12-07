"""Display grouped execution traces alongside the original IDA control flow."""

import json
import re
from html import escape
from pathlib import Path
from threading import Event

import ida_kernwin
from PySide6 import QtCore, QtWidgets

from .file_names import PATHS_FILTER, PATHS_SUFFIX, with_suffix
from .trace_paths import analyze_paths


PREVIEW_ROWS = 256
ADDRESS_ROLE = QtCore.Qt.ItemDataRole.UserRole


class _PathWorker(QtCore.QThread):
    def __init__(self, parent, case, blocks, dispatchers, paths):
        super().__init__(parent)
        self.arguments = (case, blocks, dispatchers, paths)
        self.dispatchers = dispatchers
        self.cancelled = Event()
        self.result = None
        self.error = None

    def run(self):
        try:
            self.result = analyze_paths(*self.arguments, cancelled=self.cancelled.is_set)
        except Exception as error:
            self.error = str(error)


def _label(text=""):
    label = QtWidgets.QLabel(text)
    label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _table(name, columns):
    table = QtWidgets.QTableWidget(0, len(columns))
    table.setObjectName(name)
    table.setHorizontalHeaderLabels(columns)
    table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
    table.setWordWrap(False)
    table.verticalHeader().hide()
    header = table.horizontalHeader()
    header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
    header.setStretchLastSection(True)
    return table


def _fill(table, rows, *, addresses=False):
    table.clearSelection()
    table.setRowCount(len(rows))
    for row, values in enumerate(rows):
        for column, value in enumerate(values):
            text = hex(value) if addresses and column < 2 else str(value)
            item = QtWidgets.QTableWidgetItem(text)
            if addresses and column < 2:
                item.setData(ADDRESS_ROLE, text)
            if len(text) > 32:
                item.setToolTip(f"<qt>{escape(text)}</qt>")
            table.setItem(row, column, item)


def _jump(item):
    address = item.data(ADDRESS_ROLE)
    if address is not None:
        ida_kernwin.jumpto(int(address, 16))


def _edge_json(edge):
    return dict(edge, source=hex(edge["source"]), target=hex(edge["target"]))


def _route_json(route):
    return dict(route, via=[hex(block) for block in route["via"]])


def _edge_pairs_json(pairs):
    return [[hex(source), hex(target)] for source, target in pairs]


def _route_label(route):
    via = " → ".join(hex(block) for block in route["via"])
    if route["via_omitted"]:
        via += f" → …（另有 {route['via_omitted']} 块）"
    return via or "直达"


class _DetailsDialog(QtWidgets.QDialog):
    def __init__(self, parent, title, summary, columns, rows):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(720, 430)
        self.rows = rows
        self.offset = 0

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(_label(summary))
        self.table = _table("assayTracePathsDetails", columns)
        self.table.itemDoubleClicked.connect(_jump)
        layout.addWidget(self.table, 1)

        buttons = QtWidgets.QHBoxLayout()
        self.previous = QtWidgets.QPushButton("上一页")
        self.previous.clicked.connect(lambda: self._move(-PREVIEW_ROWS))
        self.following = QtWidgets.QPushButton("下一页")
        self.following.clicked.connect(lambda: self._move(PREVIEW_ROWS))
        self.position = _label()
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.accept)
        for widget in (self.previous, self.following, self.position):
            buttons.addWidget(widget)
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self._move(0)

    def _move(self, change):
        self.offset += change
        end = min(self.offset + PREVIEW_ROWS, len(self.rows))
        _fill(self.table, self.rows[self.offset:end], addresses=True)
        self.previous.setEnabled(self.offset > 0)
        self.following.setEnabled(end < len(self.rows))
        self.position.setText(f"{self.offset + 1 if end else 0}–{end} / {len(self.rows)}")


class TracePathsDialog(QtWidgets.QDialog):
    def __init__(self, parent, case, blocks, static_edges, *, comparisons=None, choose_comparisons=None):
        super().__init__(parent)
        self.case = case
        self.blocks = tuple(blocks)
        self.block_starts = {start for start, _ in self.blocks}
        self.static_edges = set(static_edges)
        self.comparisons = dict(comparisons or {})
        self.comparison_labels = {Path(path).name: label for path, label in self.comparisons.items()}
        self.choose_comparisons = choose_comparisons
        self.paths = ()
        self.worker = None
        self.exit_code = None
        self.result = None
        self.result_dispatchers = ()
        self.pages = [0, 0, 0]
        self.original_rows = []
        self.setWindowTitle("路径归并")
        self.resize(900, 525)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(_label(f"{case.name}   [{case.start:#x}, {case.end:#x})"))

        files = QtWidgets.QHBoxLayout()
        self.open_button = QtWidgets.QPushButton("打开 Trace…")
        self.open_button.setObjectName("assayTracePathsOpen")
        self.open_button.clicked.connect(self._open)
        self.add_comparisons = QtWidgets.QPushButton("加入对照轨迹")
        self.add_comparisons.setObjectName("assayTracePathsAddComparisons")
        self.add_comparisons.setVisible(self.choose_comparisons is not None or bool(self.comparisons))
        self.add_comparisons.clicked.connect(self._add_comparisons)
        self.file_count = _label("可选择同一函数的多份执行轨迹。")
        files.addWidget(self.open_button)
        files.addWidget(self.add_comparisons)
        files.addWidget(self.file_count, 1)
        layout.addLayout(files)

        self.dispatchers = QtWidgets.QLineEdit()
        self.dispatchers.setObjectName("assayTracePathsDispatchers")
        self.dispatchers.setPlaceholderText("可选，填写基本块起始地址，多个地址用空格或逗号分隔")
        self.dispatchers.setToolTip("只折叠完整经过所选分发块的路径。留空可查看原始基本块之间的路径。")
        self.dispatchers.textChanged.connect(self._invalidate_result)
        form = QtWidgets.QFormLayout()
        form.addRow("分发块", self.dispatchers)
        layout.addLayout(form)

        self.tabs = QtWidgets.QTabWidget()
        self.clusters = _table(
            "assayTracePathsClusters", ["轨迹数", "边数", "轨迹状态", "样例 Trace", "边示例", "组"],
        )
        self.clusters.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.clusters.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.ExtendedSelection)
        self.clusters.itemSelectionChanged.connect(self._update_details_buttons)
        self.group_details_button = QtWidgets.QPushButton("查看组内边")
        self.group_details_button.setObjectName("assayTracePathsGroupDetails")
        self.group_details_button.clicked.connect(self._group_details)
        self.group_details_button.setToolTip("按住 Ctrl 选择两组可比较组间差异。")
        groups_page = QtWidgets.QWidget()
        groups_layout = QtWidgets.QVBoxLayout(groups_page)
        groups_layout.addWidget(self.clusters, 1)
        groups_layout.addWidget(self.group_details_button, alignment=QtCore.Qt.AlignmentFlag.AlignLeft)

        self.edges = _table(
            "assayTracePathsEdges",
            ["起点", "终点", "总次数", "轨迹数", "代表路线", "证据", "直达次数", "代表路线次数"],
        )
        self.edges.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.edges.itemSelectionChanged.connect(self._update_details_buttons)
        self.edges.horizontalHeaderItem(4).setToolTip("显示命中最多的一条已统计路线。")
        self.route_details_button = QtWidgets.QPushButton("查看路线计数")
        self.route_details_button.setObjectName("assayTracePathsRouteDetails")
        self.route_details_button.clicked.connect(self._route_details)
        edges_page = QtWidgets.QWidget()
        edges_layout = QtWidgets.QVBoxLayout(edges_page)
        edges_layout.addWidget(self.edges, 1)
        edges_layout.addWidget(self.route_details_button, alignment=QtCore.Qt.AlignmentFlag.AlignLeft)

        self.original = _table("assayTracePathsOriginal", ["起点", "终点", "观察结果", "次数"])
        self.tabs.addTab(groups_page, "路径分组")
        self.tabs.addTab(edges_page, "折叠后的边")
        self.tabs.addTab(self.original, "原始控制流")
        self.edges.itemDoubleClicked.connect(_jump)
        self.original.itemDoubleClicked.connect(_jump)
        self.original.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.original.customContextMenuRequested.connect(self._block_menu)
        layout.addWidget(self.tabs, 1)

        pagination = QtWidgets.QHBoxLayout()
        self.previous_page = QtWidgets.QPushButton("上一页")
        self.previous_page.setObjectName("assayTracePathsPrevious")
        self.previous_page.clicked.connect(lambda: self._move_page(-1))
        self.next_page = QtWidgets.QPushButton("下一页")
        self.next_page.setObjectName("assayTracePathsNext")
        self.next_page.clicked.connect(lambda: self._move_page(1))
        self.page_label = _label()
        pagination.addStretch(1)
        for control in (self.previous_page, self.page_label, self.next_page):
            pagination.addWidget(control)
        layout.addLayout(pagination)
        self.tabs.currentChanged.connect(self._refresh_pager)

        self.status = _label("导入后，按经过的边分组。双击边的地址可在 IDA 定位。")
        self.status.setObjectName("assayTracePathsStatus")
        layout.addWidget(self.status)

        buttons = QtWidgets.QHBoxLayout()
        self.run_button = QtWidgets.QPushButton("归并")
        self.run_button.setObjectName("assayTracePathsRun")
        self.run_button.clicked.connect(self._run)
        self.cancel_button = QtWidgets.QPushButton("取消")
        self.cancel_button.clicked.connect(self._cancel)
        self.export_button = QtWidgets.QPushButton("导出归并 JSON…")
        self.export_button.setObjectName("assayTracePathsExport")
        self.export_button.clicked.connect(self._export)
        close = QtWidgets.QPushButton("关闭")
        close.clicked.connect(self.reject)
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.cancel_button)
        buttons.addWidget(self.export_button)
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self._set_controls(False)
        self._show_original(None)
        self._refresh_pager()
        self._update_details_buttons()

    def _open(self):
        start = str(Path(self.paths[0]).parent) if self.paths else ""
        paths, _ = QtWidgets.QFileDialog.getOpenFileNames(
            self, "打开执行轨迹", start, "Assay Trace (*.trace *.jsonl)",
        )
        if paths:
            self._set_paths(paths)

    def _add_comparisons(self):
        chosen = self.comparisons if self.choose_comparisons is None else self.choose_comparisons(self)
        if not chosen:
            return
        self.comparisons.update(chosen)
        self.comparison_labels.update((Path(path).name, label) for path, label in chosen.items())
        self._set_paths((*self.paths, *chosen))

    def _set_paths(self, paths):
        paths = tuple(dict.fromkeys(paths))
        if paths == self.paths:
            return
        self.paths = paths
        self.file_count.setText(f"已选择 {len(paths)} 份轨迹")
        self.file_count.setToolTip("\n".join(self.comparison_labels.get(Path(path).name, Path(path).name)
                                             for path in paths[:32]))
        self._clear_results()
        self._set_controls(False)
        self.status.setText("可以开始归并。")

    def _block_menu(self, position):
        if self.worker is not None:
            return
        item = self.original.itemAt(position)
        value = item.data(ADDRESS_ROLE) if item is not None else None
        if value is None:
            return
        address = int(value, 16)
        if address not in self.block_starts:
            return
        menu = QtWidgets.QMenu(self.original)
        action = menu.addAction(f"将 {address:#x} 加入分发块")
        action.triggered.connect(lambda: self._add_dispatcher(address))
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(self.original.viewport().mapToGlobal(position))

    def _add_dispatcher(self, address):
        try:
            addresses = self._selected_blocks()
        except ValueError as error:
            self.status.setText(str(error))
            return
        addresses.add(address)
        self.dispatchers.setText(", ".join(hex(block) for block in sorted(addresses)))

    def _selected_blocks(self):
        addresses = set()
        for word in re.split(r"[,，\s]+", self.dispatchers.text()):
            if not word:
                continue
            if not re.fullmatch(r"(?:0x)?[0-9a-f]{1,16}", word, re.IGNORECASE | re.ASCII):
                raise ValueError(f"无效的地址（{word}）")
            address = int(word, 16)
            if address not in self.block_starts:
                raise ValueError(f"{address:#x} 不是当前函数的基本块起始地址。")
            addresses.add(address)
        return addresses

    def _run(self):
        if self.worker is not None or not self.paths:
            return
        try:
            dispatchers = self._selected_blocks()
        except ValueError as error:
            self.status.setText(str(error))
            return
        self._clear_results()
        self._set_controls(True)
        self.status.setText("正在读取轨迹…")
        self.worker = _PathWorker(self, self.case, self.blocks, dispatchers, self.paths)
        self.worker.finished.connect(self._finished)
        self.worker.start()

    def _set_controls(self, busy):
        self.open_button.setEnabled(not busy)
        can_add = self.choose_comparisons is not None or bool(self.comparisons.keys() - self.paths)
        self.add_comparisons.setEnabled(not busy and can_add)
        self.dispatchers.setEnabled(not busy)
        self.run_button.setEnabled(not busy and bool(self.paths))
        self.export_button.setEnabled(not busy and self.result is not None)
        self.cancel_button.setVisible(busy)
        self.cancel_button.setEnabled(busy)

    def _cancel(self):
        if self.worker is not None:
            self.worker.cancelled.set()
            self.status.setText("正在取消…")
            self.cancel_button.setEnabled(False)

    def _finished(self):
        worker, self.worker = self.worker, None
        worker.deleteLater()
        if self.exit_code is not None:
            super().done(self.exit_code)
            return
        self._set_controls(False)
        if worker.cancelled.is_set():
            self.status.setText("已取消归并。")
        elif worker.result is None:
            self.status.setText(f"读取轨迹失败。{worker.error or ''}")
        else:
            self._show_result(worker.result, worker.dispatchers)

    def _invalidate_result(self):
        if self.result is not None:
            self._clear_results()
            self.status.setText("分发块已更改。可重新归并。")

    def _clear_results(self):
        if self.result is not None:
            self.result = None
            self.clusters.setRowCount(0)
            self.edges.setRowCount(0)
            self._show_original(None)
            self.pages[:2] = [0, 0]
            self._refresh_pager()
            self.export_button.setEnabled(False)
            self._update_details_buttons()

    def _show_result(self, result, dispatchers):
        self.result = result
        self.result_dispatchers = tuple(sorted(dispatchers))
        self.pages = [0, 0, 0]
        self._fill_group_page()
        self._fill_edge_page()
        self._show_original(result["observed_edges"])
        self._refresh_pager()
        self.export_button.setEnabled(True)
        self._update_details_buttons()

        clusters = len(result["clusters"])
        edges = len(result["edges"])
        summary = f"{result['trace_count']} 份轨迹 · {clusters} 个分组 · {edges} 条归并边"
        if result["partial_trace_count"]:
            summary += f" · {result['partial_trace_count']} 份有缺口或未结束 · {result['gap_count']} 处观察中断"
        self.status.setText(summary + "。")

    def _example_label(self, name):
        label = self.comparison_labels.get(name)
        return f"{label} · {name}" if label else name

    def _evidence_label(self, route):
        return f"{self._example_label(route['example'])} · 第 {route['example_sequence']} 条指令"

    def _fill_group_page(self):
        cluster_rows = []
        start = self.pages[0] * PREVIEW_ROWS
        for index, cluster in enumerate(self.result["clusters"][start:start + PREVIEW_ROWS], start + 1):
            samples = ", ".join(f"{a:#x} → {b:#x}" for a, b in cluster["example_edges"])
            if cluster["edge_count"] > len(cluster["example_edges"]):
                samples += ", …"
            state = "有缺口或未结束" if cluster["partial"] else "已结束"
            cluster_rows.append((cluster["trace_count"], cluster["edge_count"], state,
                                 self._example_label(cluster["example"]), samples or "—", index))
        _fill(self.clusters, cluster_rows)

    def _fill_edge_page(self):
        edge_rows = []
        start = self.pages[1] * PREVIEW_ROWS
        for edge in self.result["edges"][start:start + PREVIEW_ROWS]:
            edge_rows.append((edge["source"], edge["target"], edge["hits"], edge["trace_count"],
                              _route_label(edge), self._evidence_label(edge), edge["direct_hits"],
                              edge["example_route_hits"]))
        _fill(self.edges, edge_rows, addresses=True)

    def _refresh_pager(self):
        tab = self.tabs.currentIndex()
        if tab == 2:
            rows = len(self.original_rows)
        else:
            rows = len(self.result[("clusters", "edges")[tab]]) if self.result else 0
        first = self.pages[tab] * PREVIEW_ROWS
        end = min(first + PREVIEW_ROWS, rows)
        self.page_label.setText(f"{first + 1 if rows else 0}–{end} / {rows}")
        self.previous_page.setEnabled(first > 0)
        self.next_page.setEnabled(end < rows)

    def _move_page(self, delta):
        tab = self.tabs.currentIndex()
        self.pages[tab] += delta
        (self._fill_group_page, self._fill_edge_page, self._fill_original_page)[tab]()
        self._refresh_pager()
        self._update_details_buttons()

    def _update_details_buttons(self):
        groups = len(self.clusters.selectionModel().selectedRows())
        self.group_details_button.setEnabled(self.result is not None and groups in (1, 2))
        self.group_details_button.setText("比较所选两组" if groups == 2 else "查看组内边")
        self.route_details_button.setEnabled(self.result is not None
                                             and bool(self.edges.selectionModel().selectedRows()))

    def _group_details(self):
        indices = sorted(index.row() + self.pages[0] * PREVIEW_ROWS
                         for index in self.clusters.selectionModel().selectedRows())
        if self.result is None or len(indices) not in (1, 2):
            return
        groups = [self.result["clusters"][index] for index in indices]
        summary = " · ".join(f"第 {index + 1} 组保留 {len(group['edges'])}/{group['edge_count']} 条边"
                             for index, group in zip(indices, groups))
        columns = ["起点", "终点", "分组", "样例 Trace"]
        if len(groups) == 1:
            rows = [(source, target, f"第 {indices[0] + 1} 组", self._example_label(groups[0]["example"]))
                    for source, target in groups[0]["edges"]]
            _DetailsDialog(self, "组内观测边", summary, columns, rows).exec()
            return

        retained = [set(group["edges"]) for group in groups]
        rows = []
        for side, (index, group) in enumerate(zip(indices, groups)):
            other = 1 - side
            if groups[other]["edges_omitted"] or groups[other]["partial"]:
                label = f"第 {index + 1} 组已观察，第 {indices[other] + 1} 组未确认"
            else:
                label = f"仅第 {index + 1} 组已观察"
            rows.extend((source, target, label, self._example_label(group["example"]))
                        for source, target in sorted(retained[side] - retained[other]))
        shared = len(retained[0] & retained[1])
        summary += f" · 已确认共同边 {shared} 条"
        _DetailsDialog(self, "分组边比较", summary, columns, rows).exec()

    def _route_details(self):
        selected = self.edges.selectionModel().selectedRows()
        if self.result is None or not selected:
            return
        edge = self.result["edges"][selected[0].row() + self.pages[1] * PREVIEW_ROWS]
        rows = [(edge["source"], edge["target"], _route_label(route),
                 route["hits"], self._evidence_label(route)) for route in edge["routes"]]
        summary = f"总计 {edge['hits']} 次 · 直达 {edge['direct_hits']} 次"
        if edge["other_route_hits"]:
            summary += f" · 其余分发路线合计 {edge['other_route_hits']} 次"
        ranking = edge.get("route_ranking")
        if ranking is not None and ranking["status"] == "bounded":
            summary += f" · 排名未确认（每条未跟踪路线至多 {ranking['untracked_route_max_hits']} 次）"
        _DetailsDialog(self, "代表路线与计数", summary, ["起点", "终点", "路线", "次数", "证据"], rows).exec()

    def _show_original(self, observed):
        hits = {(edge["source"], edge["target"]): edge["hits"] for edge in (observed or [])}
        all_edges = self.static_edges | hits.keys()
        rows = []
        for source, target in sorted(all_edges, key=lambda edge: (edge not in hits, edge)):
            edge = (source, target)
            count = hits.get(edge)
            if count is not None:
                state = "已观察" if edge in self.static_edges else "已观察 · IDA 图外"
            else:
                state = "未观察" if observed is not None else "待导入"
            rows.append((source, target, state, count if count is not None else "—"))
        self.original_rows = rows
        self.pages[2] = 0
        self._fill_original_page()

    def _fill_original_page(self):
        start = self.pages[2] * PREVIEW_ROWS
        _fill(self.original, self.original_rows[start:start + PREVIEW_ROWS], addresses=True)

    def _export(self):
        if self.result is None:
            return
        filename, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "导出路径归并", f"{self.case.start:x}{PATHS_SUFFIX}", PATHS_FILTER,
        )
        if not filename:
            return
        filename = with_suffix(filename, PATHS_SUFFIX)
        case = self.case
        result = self.result
        document = dict(
            result, format="assay.trace-paths", version=1,
            target={"name": case.name, "arch": case.arch, "abi": case.abi,
                    "start": hex(case.start), "end": hex(case.end)},
            dispatcher_blocks=[hex(address) for address in self.result_dispatchers],
            static_edges=[{"source": hex(source), "target": hex(target)}
                          for source, target in sorted(self.static_edges)],
            observed_edges=[_edge_json(edge) for edge in result["observed_edges"]],
            edges=[dict(_route_json(_edge_json(edge)), routes=[_route_json(route) for route in edge["routes"]])
                   for edge in result["edges"]],
            clusters=[dict(cluster, example_edges=_edge_pairs_json(cluster["example_edges"]),
                           edges=_edge_pairs_json(cluster["edges"]))
                      for cluster in result["clusters"]],
        )
        data = (json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        output = QtCore.QSaveFile(filename)
        if not output.open(QtCore.QIODevice.OpenModeFlag.WriteOnly):
            self.status.setText(f"导出失败。{output.errorString()}")
            return
        if output.write(data) != len(data):
            error = output.errorString()
            output.cancelWriting()
            self.status.setText(f"导出失败。{error}")
            return
        if not output.commit():
            self.status.setText(f"导出失败。{output.errorString()}")
            return
        self.status.setText(f"已导出全部 {len(result['clusters'])} 个分组和 {len(result['edges'])} 条归并边。")

    def done(self, result):
        if self.worker is not None:
            self.exit_code = result
            self._cancel()
        else:
            super().done(result)
