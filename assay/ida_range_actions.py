"""Mark exact range boundaries from the active IDA code view."""

import ida_bytes
import ida_idaapi
import ida_kernwin

from .ida_scope_highlight import pseudocode_addresses


CODE_VIEWS = (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE)
BOUNDARIES = (
    ("assay:range-start", "设为起点", "Alt+Shift+J", "start"),
    ("assay:range-end", "设为终点（执行前）", "Alt+Shift+K", "end"),
)


def _cursor_address(ctx) -> int:
    if ctx.widget_type == ida_kernwin.BWN_DISASM:
        return ctx.cur_ea

    import ida_hexrays
    import ida_moves

    view = ida_hexrays.get_widget_vdui(ctx.widget)
    if view and view.cfunc:
        location = ida_moves.lochist_entry_t()
        if ida_kernwin.get_custom_viewer_location(location, ctx.widget):
            row = ida_kernwin.place_t.as_simpleline_place_t(location.place()).n
            _, addresses = next(pseudocode_addresses(view.cfunc, (row,)))
            if view.get_current_item(ida_hexrays.USE_KEYBOARD) and view.item.is_citem() and view.item.it:
                address = view.item.it.ea
                if address in addresses and ida_bytes.is_code_ea(address):
                    return address
            return min((ea for ea in addresses if ida_bytes.is_code_ea(ea)), default=ida_idaapi.BADADDR)
    return ida_idaapi.BADADDR


class _RangeAction(ida_kernwin.action_handler_t):
    def __init__(self, panel, endpoint):
        super().__init__()
        self.panel = panel
        self.endpoint = endpoint

    def activate(self, ctx):
        if ctx.widget_type not in CODE_VIEWS or self.panel.running:
            return 0
        address = _cursor_address(ctx)
        if address == ida_idaapi.BADADDR or not ida_bytes.is_code_ea(address):
            self.panel.show_error("这行没有可用的指令地址。请把光标移到语句或对应的汇编指令。")
            return 0
        self.panel.note_code_view(ctx.widget)
        self.panel.mark_boundary(self.endpoint, address)
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_FOR_WIDGET if ctx.widget_type in CODE_VIEWS else ida_kernwin.AST_DISABLE_FOR_WIDGET


class RangeActions(ida_kernwin.UI_Hooks):
    def __init__(self, panel):
        super().__init__()
        self.handlers = {}
        for name, label, shortcut, endpoint in BOUNDARIES:
            handler = _RangeAction(panel, endpoint)
            if ida_kernwin.register_action(ida_kernwin.action_desc_t(name, label, handler, shortcut)):
                self.handlers[name] = handler
        self.hook()

    def finish_populating_widget_popup(self, widget, popup_handle, *args):
        if ida_kernwin.get_widget_type(widget) in CODE_VIEWS:
            for name in self.handlers:
                ida_kernwin.attach_action_to_popup(widget, popup_handle, name, "Assay/")

    def close(self):
        self.unhook()
        for name in self.handlers:
            ida_kernwin.unregister_action(name)
        self.handlers.clear()
