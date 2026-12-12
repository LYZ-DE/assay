"""Adapt the dock tables to the actual available width, independent of IDA docking."""

from PySide6 import QtCore, QtWidgets


class PanelLayout(QtCore.QObject):
    def __init__(self, widget, scope, trace, mono, layout_header):
        super().__init__(widget)
        self.scope = scope
        self.trace = trace
        self.layout_header = layout_header
        self._compact = self._inline = None
        self.page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(self.page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addWidget(trace, 1)
        self.detail = QtWidgets.QPlainTextEdit()
        self.detail.setObjectName("assayTraceDetail")
        self.detail.setReadOnly(True)
        self.detail.setFont(mono)
        self.detail.setFixedHeight(6 * self.detail.fontMetrics().lineSpacing() + 14)
        layout.addWidget(self.detail)
        trace.currentCellChanged.connect(self._selection_changed)
        widget.installEventFilter(self)
        self._resize(widget.width())

    def eventFilter(self, obj, event):
        if event.type() == QtCore.QEvent.Type.Resize:
            self._resize(event.size().width())
        return False

    def _resize(self, width):
        inline = width >= 850
        if inline != self._inline:
            self._inline = inline
            self.layout_header(inline)
        compact = width < 650
        if self._compact == compact:
            return
        self._compact = compact
        self.scope.setColumnHidden(4, compact)
        self.scope.setColumnHidden(3, compact)
        for column in (2, 3):
            self.trace.setColumnHidden(column, compact)
        header = self.trace.horizontalHeader()
        mode = QtWidgets.QHeaderView.ResizeMode
        header.setStretchLastSection(not compact)
        header.setSectionResizeMode(1, mode.Stretch if compact else mode.Interactive)
        if not compact:
            header.resizeSection(1, 230)
        self._selection_changed()

    def _selection_changed(self):
        row = self.trace.currentRow()
        if not self._compact or row < 0:
            self.detail.hide()
            return
        cells = [self.trace.item(row, col) for col in range(4)]
        if any(cell is None for cell in cells):
            self.detail.hide()
            return
        address, instruction, pc, registers = cells
        changes = registers.toolTip() or "所选寄存器无变化"
        self.detail.setPlainText(f"{address.text()}  {instruction.text()}\n执行后 PC  {pc.text()}\n{changes}")
        self.detail.show()
