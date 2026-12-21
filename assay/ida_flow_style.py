"""IDA-native drawing conventions for the observed data-flow views."""

import re

from PySide6 import QtCore, QtGui, QtWidgets

Qt = QtCore.Qt
Point = QtCore.QPointF
Rect = QtCore.QRectF
Color = QtGui.QColor


def _blend(base, accent, weight):
    a, b = Color(base), Color(accent)
    return Color(*(round(x + (y - x) * weight)
                   for x, y in zip(a.getRgb()[:3], b.getRgb()[:3]))).name()


def palette(widget):
    native = widget.palette()
    bg = native.window().color().name()
    dark = native.window().color().lightness() < 128
    if dark:
        roles = dict(input="#62dfce", op="#8dbcff", register="#c7a5ff",
                     memory="#ffc174", output="#b4eb78", unknown="#ff998e")
        ink = "#f5f5f2"
    else:
        roles = dict(input="#00766b", op="#205da7", register="#7041a3",
                     memory="#99510a", output="#407115", unknown="#b3372b")
        ink = "#222428"
    paper = _blend(bg, "#000000" if dark else "#ffffff", .18 if dark else .62)
    return dict(bg=bg, paper=paper, ink=ink, node=_blend(bg, ink, .045),
                rule=_blend(bg, ink, .23), mute=_blend(bg, ink, .77),
                wire=_blend(paper, ink, .55), selection=_blend(paper, roles["op"], .14), **roles)


def font(size, bold=False, mono=False):
    f = QtGui.QFont("Consolas" if mono else "Microsoft YaHei UI")
    f.setPixelSize(size)
    f.setBold(bold)
    return f


def apply_style(dialog, c):
    dialog.setObjectName("loopFlow")
    dialog.setStyleSheet(f"""
    QDialog#loopFlow {{ background: {c['bg']}; color: {c['ink']}; }}
    #loopFlow QLabel {{ color: {c['mute']}; background: transparent; font: 13px 'Microsoft YaHei UI'; }}
    #loopFlow QLabel#details {{ color: {c['ink']}; font: 14px 'Microsoft YaHei UI'; }}
    #loopFlow QLabel#result {{ color: {c['output']}; font: bold 16px 'Consolas'; }}
    #loopFlow QPushButton, #loopFlow QSpinBox {{
        min-height: 28px; font: 13px 'Microsoft YaHei UI'; color: {c['ink']};
        background: {c['node']}; border: 1px solid {c['rule']}; border-radius: 3px; padding: 1px 9px;
    }}
    #loopFlow QSpinBox {{ padding-right: 15px; }}
    #loopFlow QPushButton:hover, #loopFlow QPushButton:focus, #loopFlow QSpinBox:focus {{
        border-color: {c['input']}; color: {c['input']};
    }}
    #loopFlow QPushButton#tab {{ background: transparent; color: {c['mute']}; border: none;
        border-radius: 0; border-bottom: 2px solid transparent; }}
    #loopFlow QPushButton#tab:hover, #loopFlow QPushButton#tab:focus {{ color: {c['ink']}; background: {c['node']}; }}
    #loopFlow QPushButton#tab:checked {{ color: {c['input']}; border-bottom-color: {c['input']}; font-weight: bold; }}
    #loopFlow QPushButton#tab:disabled {{ color: {c['wire']}; }}
    #loopFlow QPushButton:disabled {{ color: {c['wire']}; background: {c['bg']}; }}
    #loopFlow QPlainTextEdit {{ border: 0; color: {c['ink']}; background: {c['paper']}; padding: 16px; }}
    #loopFlow QTableWidget {{ border: 0; background: {c['paper']}; color: {c['ink']}; font: 14px 'Consolas';
        selection-background-color: {c['selection']}; selection-color: {c['ink']}; }}
    #loopFlow QHeaderView::section {{ background: {c['node']}; color: {c['mute']}; border: none;
        font: 13px 'Microsoft YaHei UI'; padding: 6px 0; }}
    #loopFlow QPushButton#zoom {{ min-width: 18px; max-width: 18px; padding: 1px 7px; }}
    """)


def stage_role(graph, stage):
    if "seed" in stage:
        return "memory" if graph["nodes"][stage["seed"]]["status"] == "read" else "register"
    return "op" if stage["operands"] else "input"


def graph_legend(view):
    roles = {role for _, _, role in view.labels.values()}
    roles.update(kind for _, _, _, kind, _ in view.links)
    keys = [("input", "输入" if view.columns else "入口与读取"), ("op", "运算"),
            ("register", "━━  跨轮寄存器"), ("memory", "┄┄  跨轮内存"),
            ("output", "结果"), ("unknown", "未核实")]
    return "&nbsp;&nbsp;&nbsp;&nbsp;".join(
        f'<span style="color:{view.colors[role]}">{text}</span>' for role, text in keys if role in roles)


class CodeColors(QtGui.QSyntaxHighlighter):
    def __init__(self, document, colors):
        super().__init__(document)
        self.colors = colors
        self.variables = {}

    def set_graph(self, graph):
        self.variables = {stage["name"]: stage_role(graph, stage)
                          for stage in graph["pseudocode"].get("stages", [])}

    def highlightBlock(self, text):
        for match in re.finditer(r"//.*|\b[a-zA-Z_]\w*\b", text):
            token = match.group()
            if token.startswith("//"):
                role = "mute"
            elif token == "return":
                role = "output"
            elif token in self.variables:
                role = self.variables[token]
            elif token in ("for", "int") or re.fullmatch(r"[us]\d+", token):
                role = "op"
            else:
                role = "input" if re.fullmatch(r"input\d*", token) else None
            if role:
                self.setFormat(match.start(), len(match.group()), Color(self.colors[role]))


def arrowhead(end, vertical=False):
    dx, dy = (4, 7) if vertical else (7, 4)
    return QtGui.QPolygonF([end - Point(dx, dy), end,
                            end + (Point(dx, -dy) if vertical else Point(-dx, dy))])


def overview(view, stages):
    """Arrange a stage per row, with the initial state to the left of the iterations."""
    graph = view.graph
    columns = graph["round"] - graph["first_round"] + 1
    width, height, dx, dy = (274, 52, 350, 78) if view.wide else (202, 82, 275, 127)
    view.columns = [(i * dx, "起始状态" if not i else f"第 {graph['first_round'] + i - 1} 轮")
                    for i in range(columns + 1)]
    view.cards, view.links, view.labels = {}, [], {}
    top, bottom = (38, 8) if view.wide else (66, 26)
    view.bounds = Rect(-24, -top, columns * dx + width + 48, (len(stages) - 1) * dy + height + top + bottom)
    slots = {s["name"]: s for s in stages}
    for i, stage in enumerate(stages):
        name = stage["name"]
        kind = stage_role(graph, stage)
        if "seed" in stage:
            seed = stage["seed"]
            origin = graph["nodes"][seed]
            view.cards[seed] = Rect(0, i * dy, width, height)
            view.labels[seed] = name, origin["target"], kind
        for j, index in enumerate(stage["nodes"], 1):
            n = graph["nodes"][index]
            view.cards[index] = Rect(j * dx, i * dy, width, height)
            final = stage.get("result") and j == columns
            title = name if stage["operands"] else f"{name}[{j-1}]"
            view.labels[index] = (("结果  " if final else "") + title,
                                  stage.get("expression", n["target"]).replace("[i]", f"[{j-1}]"),
                                  "output" if final else kind)
            if final:
                view.result_index = index
    for stage in stages:
        for j, index in enumerate(stage["nodes"]):
            for operand in stage["operands"]:
                relation = operand["kind"]
                if relation == "const":
                    continue
                src = slots[operand["name"].split("[")[0]]
                dest = view.cards[index]
                if relation == "carry":
                    a = src["nodes"][j-1] if j else src["seed"]
                    start, end = view.cards[a].center() + Point(width/2, 0), dest.center() - Point(width/2, 0)
                    path = QtGui.QPainterPath(start)
                    path.cubicTo(start + Point(40, 0), end - Point(40, 0), end)
                    role = view.labels[src["seed"]][2]
                else:
                    a = src["nodes"][j]
                    start = view.cards[a].center() + Point(0, height/2)
                    end = dest.center() - Point(0, height/2)
                    path = QtGui.QPainterPath(start)
                    if end.y() - start.y() > dy:
                        x = dest.right() + 15
                        path.lineTo(start + Point(0, 12))
                        path.lineTo(x, start.y() + 12)
                        path.lineTo(x, end.y() - 12)
                        end += Point(width/4, 0)
                        path.lineTo(end - Point(0, 12))
                    path.lineTo(end)
                    role = None
                view.links.append((a, index, path, role, arrowhead(end, relation != 'carry')))


def _text(p, rect, value, color, face, align=Qt.AlignmentFlag.AlignLeft):
    p.setFont(face)
    p.setPen(Color(color))
    metrics = p.fontMetrics()
    p.drawText(rect, align | Qt.AlignmentFlag.AlignVCenter,
               metrics.elidedText(value, Qt.TextElideMode.ElideRight, int(rect.width())))


def paint_flow(view, painter):
    c = view.colors
    painter.fillRect(view.rect(), Color(c["paper"]))
    painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
    painter.setTransform(view.mapping())
    for x, title in view.columns:
        if view.wide:
            _text(painter, Rect(x, -36, 274, 30), title, c["mute"], font(16, True))
            continue
        _text(painter, Rect(x, -52, 202, 32), title, c["mute"], font(15, True))
        painter.setPen(QtGui.QPen(Color(c["rule"]), 1))
        painter.drawLine(Point(x, -12), Point(x + 202, -12))
    focus = view.hover if view.hover is not None else view.focus
    for a, b, path, kind, tip in view.links:
        active = focus in (a, b)
        color = Color(c[kind or ("ink" if active else "wire")])
        pen = QtGui.QPen(color, 2.7 if active else 1.8)
        if kind == "memory":
            pen.setDashPattern([4, 2])
        painter.setPen(pen)
        painter.drawPath(path)
        pen.setStyle(Qt.PenStyle.SolidLine)
        painter.setPen(pen)
        painter.drawPolyline(tip)
    for i, rect in view.cards.items():
        node = view.graph["nodes"][i]
        label, caption, role = view.labels[i]
        color = c[role]
        selected = i == view.focus
        hovered = i == view.hover
        fill = _blend(c["paper"], color, .21 if selected else .16 if hovered else .09)
        border = color if selected or hovered else _blend(c["paper"], color, .81)
        painter.setPen(QtGui.QPen(Color(border), 2.6 if selected else 1.8 if hovered else 1.1))
        painter.setBrush(Color(fill))
        painter.drawRoundedRect(rect, 6, 6)
        x, y, w, h = rect.getRect()
        inner = w - 24
        if view.columns and view.wide:
            value = node["value"] or "?"
            size = min(21, int(146 / (.56 * len(value))))
            _text(painter, Rect(x+12, y+2, inner-146, 26), label, color, font(15, True, True))
            _text(painter, Rect(x+w-158, y+2, 146, 26), value, c["ink"], font(size, True, True),
                  Qt.AlignmentFlag.AlignRight)
            _text(painter, Rect(x+12, y+27, inner-70, 22), caption, c["mute"], font(14, False, True))
            if "sequence" in node:
                _text(painter, Rect(x+w-78, y+27, 66, 22), f"#{node['sequence']}", c["mute"],
                      font(13, False, True), Qt.AlignmentFlag.AlignRight)
            continue
        label_width = inner
        if "sequence" in node and view.columns:
            seq = f"#{node['sequence']}"
            face = font(12, False, True)
            seq_width = min(inner * .45, QtGui.QFontMetrics(face).horizontalAdvance(seq) + 3)
            label_width -= seq_width + 6
            _text(painter, Rect(rect.right()-12-seq_width, y+3, seq_width, h*.3),
                  seq, c["mute"], face, Qt.AlignmentFlag.AlignRight)
        _text(painter, Rect(x+12, y+3, label_width, h*.3), label, color, font(14, True, True))
        value = node["value"] or "?"
        if "comparison" in node:
            other = node["comparison"]["value"] or "?"
            if value != other:
                size = min(17, int(inner / (.56 * (2 + max(len(value), len(other))))))
                for line, (side, sample, tone) in enumerate((("A", value, "op"), ("B", other, "memory"))):
                    _text(painter, Rect(x+12, y+h*(.29+.20*line), inner, h*.21),
                          f"{side}  {sample}", c[tone], font(size, True, True))
                _text(painter, Rect(x+12, y+h*.70, inner, h*.27), caption, c["mute"], font(13, False, True))
                continue
        size = min(22, int(inner / (.56 * len(value))))
        _text(painter, Rect(x+12, y+h*.31, inner, h*.36), value, c["ink"], font(size, True, True))
        _text(painter, Rect(x+12, y+h*.65, inner, h*.31), caption, c["mute"], font(14, False, True))
