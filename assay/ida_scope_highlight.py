"""Show the loaded code ranges in IDA without changing database colors."""

from bisect import bisect_right
from collections.abc import Iterable

import ida_kernwin
import ida_lines
import idautils

from .case import Span


def pseudocode_addresses(function, rows):
    """Read machine addresses from the displayed ctree anchors."""
    import ida_hexrays

    lines = function.get_pseudocode()
    items = function.treeitems
    chunks = tuple(idautils.Chunks(function.entry_ea))
    anchor = ida_hexrays.ctree_anchor_t()
    tags = ida_kernwin.tagged_line_sections_t()
    for row in rows:
        addresses = set()
        if function.hdrlines <= row < len(lines):
            text = lines[row].line
            if ida_lines.tag_remove(text).strip() not in ("", "{", "}"):
                tags.clear()
                ida_kernwin.parse_tagged_line_sections(tags, text)
                for tag in tags:
                    if tag.tag != ida_lines.COLOR_ADDR:
                        continue
                    anchor.value = tag.get_addr(text)
                    if not anchor.is_valid_anchor() or not anchor.is_citem_anchor() or anchor.is_blkcmt_anchor():
                        continue
                    index = anchor.get_index()
                    if index < len(items):
                        address = items[index].ea
                        if any(start <= address < end for start, end in chunks):
                            addresses.add(address)
        yield row, addresses


class ScopeHighlight(ida_kernwin.UI_Hooks):
    def __init__(self):
        super().__init__()
        self._starts: tuple[int, ...] = ()
        self._ends: tuple[int, ...] = ()
        self._function_entry: int | None = None
        self._pseudocode_views: set[str] = set()
        self._active = False

    def set_spans(self, spans: Iterable[Span], *, function_entry: int | None = None) -> bool:
        """Highlight loaded instructions and their mapped pseudocode lines."""
        merged: list[tuple[int, int]] = []
        for span in sorted(spans, key=lambda item: item.start):
            if span.kind != "code" or span.start >= span.end:
                continue
            if merged and span.start <= merged[-1][1]:
                start, end = merged[-1]
                merged[-1] = (start, max(end, span.end))
            else:
                merged.append((span.start, span.end))

        if not merged:
            self.clear()
            return False

        starts = tuple(start for start, _ in merged)
        ends = tuple(end for _, end in merged)
        if self._active and (starts, ends, function_entry) == (self._starts, self._ends, self._function_entry):
            return True

        self._starts, self._ends = starts, ends
        self._function_entry = function_entry
        if not self._active:
            self._active = self.hook()
        if self._active:
            self._refresh_views()
        return self._active

    def clear(self) -> None:
        self._starts = self._ends = ()
        self._function_entry = None
        if self._active:
            self.unhook()
            self._active = False
            self._refresh_views()

    def close(self) -> None:
        self.clear()
        self._pseudocode_views.clear()

    def refresh_pseudocode(self, widget) -> None:
        self._pseudocode_views.add(ida_kernwin.get_widget_title(widget))
        ida_kernwin.refresh_custom_viewer(widget)

    def show_pseudocode(self, view) -> bool:
        import ida_moves

        widget = view.ct
        function = view.cfunc
        body = range(function.hdrlines, len(function.get_pseudocode()))
        header = 0 if function.entry_ea == self._function_entry else None
        row = next(self._pseudocode_rows(function, body), header)
        location = ida_moves.lochist_entry_t()
        if row is not None and ida_kernwin.get_custom_viewer_location(location, widget):
            place = ida_kernwin.place_t.as_simpleline_place_t(location.place())
            place.n = row
            ida_kernwin.jumpto(widget, place, 0, 0)
        self.refresh_pseudocode(widget)
        ida_kernwin.activate_widget(widget, True)
        return row is not None

    def _refresh_views(self) -> None:
        ida_kernwin.refresh_idaview_anyway()
        for title in tuple(self._pseudocode_views):
            widget = ida_kernwin.find_widget(title)
            if widget is not None and ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_PSEUDOCODE:
                ida_kernwin.refresh_custom_viewer(widget)
            else:
                self._pseudocode_views.discard(title)

    def _contains(self, address: int) -> bool:
        index = bisect_right(self._starts, address) - 1
        return index >= 0 and address < self._ends[index]

    @staticmethod
    def _highlight(out, line):
        entry = ida_kernwin.line_rendering_output_entry_t(line)
        entry.bg_color = ida_kernwin.CK_EXTRA6
        out.entries.push_back(entry)

    def get_lines_rendering_info(self, out, widget, info):
        if not self._starts:
            return
        widget_type = ida_kernwin.get_widget_type(widget)
        if widget_type == ida_kernwin.BWN_PSEUDOCODE:
            self._highlight_pseudocode(out, widget, info)
        elif widget_type == ida_kernwin.BWN_DISASM:
            for section in info.sections_lines:
                for line in section:
                    if line.at is not None and self._contains(line.at.toea()):
                        self._highlight(out, line)

    def _highlight_pseudocode(self, out, widget, info):
        import ida_hexrays

        view = ida_hexrays.get_widget_vdui(widget)
        if not view or view.cfunc is None:
            return
        self._pseudocode_views.add(ida_kernwin.get_widget_title(widget))
        visible = [(ida_kernwin.place_t.as_simpleline_place_t(line.at).n, line)
                   for section in info.sections_lines for line in section if line.at is not None]
        matched = set(self._pseudocode_rows(view.cfunc, (row for row, _ in visible)))
        for row, line in visible:
            if row in matched:
                self._highlight(out, line)

    def _pseudocode_rows(self, function, rows):
        for row, addresses in pseudocode_addresses(function, rows):
            if (row == 0 and function.entry_ea == self._function_entry) or any(self._contains(ea) for ea in addresses):
                yield row
