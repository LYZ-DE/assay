"""Show the loaded code ranges in IDA without changing database colors."""

from bisect import bisect_right
from collections.abc import Iterable

import ida_kernwin

from .case import Span
from .ida_pseudocode import pseudocode_addresses


class ScopeHighlight(ida_kernwin.UI_Hooks):
    def __init__(self):
        super().__init__()
        self._starts: tuple[int, ...] = ()
        self._ends: tuple[int, ...] = ()
        self._function_entry: int | None = None
        self._start: int | None = None
        self._end: int | None = None
        self._current: int | None = None
        self._graph_pc: int | None = None
        self._pseudocode_views: set[str] = set()
        self._active = False
        self._execution = None
        self._revision = None
        self._pending_views = set()

    def set_execution(self, coverage):
        """Refresh generated text only when the paused recording or selected event changes."""
        revision = (coverage, coverage.revision) if coverage and coverage.counts and self._active else None
        if self._revision == revision:
            return
        self._revision = revision
        if revision is None:
            if self._execution is not None:
                for title in tuple(self._pseudocode_views):
                    widget = ida_kernwin.find_widget(title)
                    if widget is not None and ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_PSEUDOCODE:
                        self._attach(widget)
                overlay, self._execution = self._execution, None
                overlay.close()
        else:
            import ida_hexrays
            if not ida_hexrays.init_hexrays_plugin() or not ida_hexrays.is_decompiler_usable():
                return
            if self._execution is None:
                from .ida_f5_trace import F5Trace
                self._execution = F5Trace()
            self._execution.update(coverage)
        self._refresh_views()

    def _attach(self, widget):
        if self._execution is not None:
            import ida_hexrays
            view = ida_hexrays.get_widget_vdui(widget)
            if view and view.valid():
                self._execution.attach(view)

    def _attach_later(self, widget, entry):
        # Opening F5 after the run can first expose a view during a paint callback.
        # Regenerate text only after IDA has finished using its line pointers.
        title = ida_kernwin.get_widget_title(widget)
        key = title, entry
        if key in self._pending_views:
            return
        self._pending_views.add(key)
        overlay = self._execution

        def attach():
            self._pending_views.discard(key)
            if self._execution is overlay:
                target = ida_kernwin.find_widget(title)
                if target is not None and ida_kernwin.get_widget_type(target) == ida_kernwin.BWN_PSEUDOCODE:
                    self._attach(target)
            return False

        ida_kernwin.execute_ui_requests((attach,))

    def set_spans(self, spans: Iterable[Span], *, function_entry: int | None = None,
                  start: int | None = None, end: int | None = None, current: int | None = None) -> bool:
        """Show a loaded range or just the endpoints being picked in the two code views."""
        merged: list[tuple[int, int]] = []
        for span in sorted(spans, key=lambda item: item.start):
            if span.kind != "code" or span.start >= span.end:
                continue
            if merged and span.start <= merged[-1][1]:
                lower, upper = merged[-1]
                merged[-1] = (lower, max(upper, span.end))
            else:
                merged.append((span.start, span.end))

        if not merged and start is None and end is None:
            self.clear()
            return False

        starts = tuple(start for start, _ in merged)
        ends = tuple(end for _, end in merged)
        if current is not None and not any(a <= current < b for a, b in merged):
            current = None
        markers = start, end, current
        if (self._active and (starts, ends, function_entry) == (self._starts, self._ends, self._function_entry)
                and markers == (self._start, self._end, self._current)):
            return True

        self._starts, self._ends = starts, ends
        self._function_entry = function_entry
        self._start, self._end, self._current = markers
        if not self._active:
            self._active = self.hook()
        if self._active:
            self._refresh_views()
        return self._active

    def set_current(self, address: int | None) -> None:
        """Move the paused instruction without rebuilding the capture or following the cursor."""
        if address is not None and not self._contains(address):
            address = None
        if self._current != address:
            self._current = address
            if self._active:
                self._refresh_views()

    def set_graph_pc(self, address: int | None) -> None:
        """The graph selection is independent of the running session's PC."""
        if self._graph_pc == address:
            return
        self._graph_pc = address
        if self._active:
            ida_kernwin.refresh_idaview_anyway()
            for title in self._pseudocode_views:
                widget = ida_kernwin.find_widget(title)
                if widget is not None:
                    ida_kernwin.refresh_custom_viewer(widget)

    def clear(self) -> None:
        self.set_execution(None)
        self._graph_pc = None
        self._starts = self._ends = ()
        self._function_entry = None
        self._start = self._end = self._current = None
        if self._active:
            self.unhook()
            self._active = False
            self._refresh_views()

    def close(self) -> None:
        self.clear()
        self._pseudocode_views.clear()

    def refresh_pseudocode(self, widget) -> None:
        self._pseudocode_views.add(ida_kernwin.get_widget_title(widget))
        self._attach(widget)
        ida_kernwin.refresh_custom_viewer(widget)

    def show_pseudocode(self, view, *, address: int | None = None) -> bool:
        import ida_moves

        widget = view.ct
        function = view.cfunc
        body = range(function.hdrlines, len(function.get_pseudocode()))
        header = 0 if address is None and function.entry_ea == self._function_entry else None
        row = header
        preferred = address if address is not None else self._current if self._current is not None else self._start
        for index, addresses in pseudocode_addresses(function, body):
            if preferred in addresses:
                row = index
                break
            if address is None and row == header and self._line_color(addresses) is not None:
                row = index
        location = ida_moves.lochist_entry_t()
        if row is None or not ida_kernwin.get_custom_viewer_location(location, widget):
            return False
        place = ida_kernwin.place_t.as_simpleline_place_t(location.place())
        place.n = row
        if not ida_kernwin.jumpto(widget, place, 0, 0):
            return False
        self.refresh_pseudocode(widget)
        ida_kernwin.activate_widget(widget, True)
        return True

    def _refresh_views(self) -> None:
        ida_kernwin.refresh_idaview_anyway()
        for title in tuple(self._pseudocode_views):
            widget = ida_kernwin.find_widget(title)
            if widget is not None and ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_PSEUDOCODE:
                self._attach(widget)
                ida_kernwin.refresh_custom_viewer(widget)
            else:
                self._pseudocode_views.discard(title)

    def _contains(self, address: int) -> bool:
        index = bisect_right(self._starts, address) - 1
        return index >= 0 and address < self._ends[index]

    def _line_color(self, addresses):
        # One pseudocode line can represent several non-contiguous instructions.
        if self._graph_pc in addresses:
            return ida_kernwin.CK_EXTRA4
        if self._current in addresses:
            return ida_kernwin.CK_EXTRA3
        if self._start in addresses:
            return ida_kernwin.CK_EXTRA1
        if self._end in addresses:
            return ida_kernwin.CK_EXTRA2
        if any(self._contains(ea) for ea in addresses):
            return ida_kernwin.CK_EXTRA6
        return None

    @staticmethod
    def _highlight(out, line, color):
        entry = ida_kernwin.line_rendering_output_entry_t(line)
        entry.bg_color = color
        out.entries.push_back(entry)

    def get_lines_rendering_info(self, out, widget, info):
        if not self._active:
            return
        widget_type = ida_kernwin.get_widget_type(widget)
        if widget_type == ida_kernwin.BWN_PSEUDOCODE:
            self._highlight_pseudocode(out, widget, info)
        elif widget_type == ida_kernwin.BWN_DISASM:
            for section in info.sections_lines:
                for line in section:
                    if line.at is not None:
                        color = self._line_color((line.at.toea(),))
                        if color is not None:
                            self._highlight(out, line, color)

    def _highlight_pseudocode(self, out, widget, info):
        import ida_hexrays

        view = ida_hexrays.get_widget_vdui(widget)
        if not view or view.cfunc is None:
            return
        self._pseudocode_views.add(ida_kernwin.get_widget_title(widget))
        visible = [(ida_kernwin.place_t.as_simpleline_place_t(line.at).n, line)
                   for section in info.sections_lines for line in section if line.at is not None]
        if self._execution is not None:
            overlay = self._execution
            coverage = overlay.coverage
            locations = overlay.locations.get(view.cfunc.entry_ea)
            if locations is None:
                if any(self._contains(ea) for _, addresses in pseudocode_addresses(
                        view.cfunc, (r for r, _ in visible)) for ea in addresses if ea in coverage.counts):
                    self._attach_later(widget, view.cfunc.entry_ea)
                return
            for row, line in visible:
                addresses = locations.get(row, set())
                if self._graph_pc in addresses:
                    color = ida_kernwin.CK_EXTRA4
                elif coverage.divergence and coverage.divergence[0] in addresses:
                    color = ida_kernwin.CK_EXTRA2
                elif coverage.selected and coverage.selected[0] in addresses:
                    color = ida_kernwin.CK_EXTRA3
                elif not coverage.selected and self._current in addresses:
                    color = ida_kernwin.CK_EXTRA3
                elif any(coverage.counts[ea] for ea in addresses):
                    color = ida_kernwin.CK_EXTRA6
                else:
                    continue
                self._highlight(out, line, color)
            return
        mapped = pseudocode_addresses(view.cfunc, (row for row, _ in visible))
        for (row, addresses), (_, line) in zip(mapped, visible):
            if row == 0 and view.cfunc.entry_ea == self._function_entry:
                addresses.add(self._function_entry)
            color = self._line_color(addresses)
            if color is not None:
                self._highlight(out, line, color)
