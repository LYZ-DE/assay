import json

import ida_kernwin

from . import PRODUCT_NAME


class AssayView:
    def __init__(self):
        self.panel = None

    def run(self, arg):
        try:
            from .ida_wasm import is_wasm

            if is_wasm():
                if ida_kernwin.is_idaq():
                    from .ida_wasm_dialog import show_wasm_dialog

                    show_wasm_dialog()
                else:
                    from .ida_wasm import wasm_request

                    ida_kernwin.msg(json.dumps(wasm_request(), indent=2) + "\n")
                return True
            if ida_kernwin.is_idaq():
                self._show_panel()
            else:
                self._run_console()
        except Exception as error:
            ida_kernwin.warning(f"{PRODUCT_NAME}: {error}")
        return True

    def open_call(self, address, kind, current):
        from .ida_call_action import prepare_call, selected_call

        try:
            if self.panel and self.panel.running:
                raise ValueError("请先暂停当前仿真。")
            pc = selected_call(current, address, kind)
            if pc is None:
                return
            prepared = prepare_call(self.panel.widget if self.panel else None, pc)
            if prepared is None:
                return
            case, signature, inputs, run = prepared
            self._show_panel(current=current, call=(pc, signature, inputs), case=case)
            if run:
                self.panel._run()
        except Exception as error:
            ida_kernwin.warning(f"{PRODUCT_NAME}: {error}")

    def _show_panel(self, *, current=None, call=None, case=None):
        from .ida_capture import capture_current
        from .ida_panel import AssayPanel

        if self.panel is None:
            self.panel = AssayPanel()
        if current is None:
            current = ida_kernwin.get_current_widget()
        title = ida_kernwin.get_widget_title(current) if current else None
        widget_type = ida_kernwin.get_widget_type(current) if current else None
        self.panel.note_code_view(current)
        source = title if widget_type in (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE) else None
        first_open = self.panel.widget is None
        message = None
        if call is not None:
            self.panel.load(case, call=call)
        elif title != PRODUCT_NAME:
            try:
                self.panel.load(capture_current(), from_pseudocode=widget_type == ida_kernwin.BWN_PSEUDOCODE)
            except Exception as error:
                message = error
        self.panel.Show(PRODUCT_NAME)
        if first_open and source and self.panel.widget is not None:
            ida_kernwin.set_dock_pos(PRODUCT_NAME, source, ida_kernwin.DP_BOTTOM)
        if message and self.panel.widget is not None:
            self.panel.capture_failed(message)
        elif widget_type == ida_kernwin.BWN_PSEUDOCODE and self.panel.scope_highlight is not None:
            self.panel.scope_highlight.refresh_pseudocode(current)

    def _run_console(self):
        from .engine import Session
        from .ida_capture import capture_current, export

        case = capture_current()
        session = Session(case)
        case_id = export(case)
        ida_kernwin.msg(f"\n{PRODUCT_NAME} | {case.name} | {case.arch}/{case.abi} | exported case {case_id}\n")
        session.configure([], [("code", span.start, span.end) for span in case.spans if span.kind == "code"][:32])
        result = session.run(timeout_ms=250, trace_limit=12)
        ida_kernwin.msg(json.dumps(result, indent=2) + "\n")


_native_views: dict[int, AssayView] = {}


def _view(key: int) -> AssayView:
    view = _native_views.get(key)
    if view is None:
        view = _native_views[key] = AssayView()
    return view


def run_view(key: int) -> bool:
    return _view(key).run(0)


def open_call(key: int, address: int, kind: int, title: str) -> None:
    _view(key).open_call(address, kind, ida_kernwin.find_widget(title))


def release_view(key: int) -> None:
    _native_views.pop(key, None)


