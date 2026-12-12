"""Mark exact range boundaries from the active IDA code view."""

import ida_bytes
import ida_idaapi
import ida_kernwin

from .ida_pseudocode import mapped_lines, pseudocode_addresses, stack_variable_span


CODE_VIEWS = (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE)
BOUNDARIES = (
    ("assay:range-start", "设为起点", "Alt+Shift+J", "start"),
    ("assay:range-end", "设为终点（执行前）", "Alt+Shift+K", "end"),
)


def _cursor_address(ctx) -> int | None:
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
            candidates = sorted(ea for ea in addresses if ida_bytes.is_code_ea(ea))
            if len(candidates) > 1:
                return _choose_instruction(candidates)
            if candidates:
                return candidates[0]
    return ida_idaapi.BADADDR


def _choose_instruction(addresses):
    """Let the user resolve a line with multiple anchors and no precise cursor item."""
    import ida_lines
    from PySide6 import QtGui, QtWidgets

    menu = QtWidgets.QMenu()
    menu.addSection("这行对应多条指令，请选择地址")
    for address in addresses:
        text = ida_lines.generate_disasm_line(address, ida_lines.GENDSM_REMOVE_TAGS) or ""
        action = menu.addAction(f"{address:#x}   {text.strip().replace('&', '&&')}")
        action.setData(hex(address))
    selected = menu.exec(QtGui.QCursor.pos())
    return int(selected.data(), 16) if selected else None


class _RangeAction(ida_kernwin.action_handler_t):
    def __init__(self, panel, endpoint):
        super().__init__()
        self.panel = panel
        self.endpoint = endpoint

    def activate(self, ctx):
        if ctx.widget_type not in CODE_VIEWS or self.panel.running:
            return 0
        address = _cursor_address(ctx)
        if address is None:
            return 0
        if address == ida_idaapi.BADADDR or not ida_bytes.is_code_ea(address):
            self.panel.show_error("这行没有可用的指令地址。请把光标移到语句或对应的汇编指令。")
            return 0
        self.panel.note_code_view(ctx.widget)
        self.panel.mark_boundary(self.endpoint, address)
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_FOR_WIDGET if ctx.widget_type in CODE_VIEWS else ida_kernwin.AST_DISABLE_FOR_WIDGET


class _LineTraceAction(ida_kernwin.action_handler_t):
    def __init__(self, panel):
        super().__init__()
        self.panel = panel

    def activate(self, ctx):
        if self.panel.running or not self.panel.recorder:
            return 0
        if ctx.widget_type == ida_kernwin.BWN_PSEUDOCODE:
            import ida_hexrays
            import ida_moves

            view = ida_hexrays.get_widget_vdui(ctx.widget)
            loc = ida_moves.lochist_entry_t()
            if not view or not view.cfunc or not ida_kernwin.get_custom_viewer_location(loc, ctx.widget):
                return 0
            index = ida_kernwin.place_t.as_simpleline_place_t(loc.place()).n
            addresses = mapped_lines(view.cfunc).get(index, set())
        elif ctx.widget_type == ida_kernwin.BWN_DISASM:
            addresses = {ctx.cur_ea}
        else:
            return 0
        self.panel.show_line_trace(addresses)
        return 1

    def update(self, ctx):
        if ctx.widget_type not in CODE_VIEWS:
            return ida_kernwin.AST_DISABLE_FOR_WIDGET
        return ida_kernwin.AST_ENABLE if self.panel.recorder and not self.panel.running else ida_kernwin.AST_DISABLE


class _VariableTraceAction(ida_kernwin.action_handler_t):
    def __init__(self, panel):
        super().__init__()
        self.panel = panel

    def activate(self, ctx):
        import ida_hexrays
        import ida_idp

        view = ida_hexrays.get_widget_vdui(ctx.widget)
        if not view or not view.cfunc or self.panel.running or not self.panel.recorder:
            return 0
        variable = view.item.get_lvar() if view.get_current_item(ida_hexrays.USE_KEYBOARD) else None
        if variable is None:
            self.panel.show_error("请将光标放在变量名上，或选择「查看本行执行轨迹」。")
            return 0
        session = self.panel.session
        if not any(start <= view.cfunc.entry_ea < end for start, end in session.code):
            import ida_funcs
            if ida_funcs.get_func_start(session.case.start) != view.cfunc.entry_ea:
                self.panel.show_error("此函数不在本次运行范围内。")
                return 0
        argument = None
        if variable.is_arg_var and view.cfunc.entry_ea == session.case.start and not session.case.is_selection:
            params = [i for i, item in enumerate(view.cfunc.arguments, 1) if item.name == variable.name]
            if len(params) == 1 and any(index == params[0] for _, _, index in session.argument_buffers):
                argument = params[0]
        if argument is None and variable.is_stk_var():
            try:
                offset, width = stack_variable_span(view.cfunc, variable, session)
            except ValueError as error:
                self.panel.show_error(f"{error}可查看本行执行轨迹。")
                return 0
            self.panel.show_stack_trace(variable.name, offset, width)
            return 1
        register = None
        if variable.is_reg1():
            index = ida_hexrays.mreg2reg(variable.get_reg1(), variable.width)
            if index >= 0:
                register = ida_idp.get_reg_name(index, variable.width)
        self.panel.show_variable_trace(variable.name, register, argument)
        return 1

    def update(self, ctx):
        if ctx.widget_type != ida_kernwin.BWN_PSEUDOCODE:
            return ida_kernwin.AST_DISABLE_FOR_WIDGET
        return ida_kernwin.AST_ENABLE if self.panel.recorder and not self.panel.running else ida_kernwin.AST_DISABLE


class RangeActions(ida_kernwin.UI_Hooks):
    def __init__(self, panel):
        super().__init__()
        self.handlers = {}
        for name, label, shortcut, endpoint in BOUNDARIES:
            handler = _RangeAction(panel, endpoint)
            if ida_kernwin.register_action(ida_kernwin.action_desc_t(name, label, handler, shortcut)):
                self.handlers[name] = handler
        name = "assay:line-trace"
        handler = _LineTraceAction(panel)
        if ida_kernwin.register_action(ida_kernwin.action_desc_t(name, "查看本行执行轨迹", handler)):
            self.handlers[name] = handler
        name = "assay:variable-trace"
        handler = _VariableTraceAction(panel)
        if ida_kernwin.register_action(ida_kernwin.action_desc_t(name, "查看变量记录", handler)):
            self.handlers[name] = handler
        self.hook()

    def finish_populating_widget_popup(self, widget, popup_handle, *args):
        if ida_kernwin.get_widget_type(widget) in CODE_VIEWS:
            for name in self.handlers:
                if name == "assay:variable-trace" and ida_kernwin.get_widget_type(widget) != ida_kernwin.BWN_PSEUDOCODE:
                    continue
                ida_kernwin.attach_action_to_popup(widget, popup_handle, name, "Assay/")

    def close(self):
        self.unhook()
        for name in self.handlers:
            ida_kernwin.unregister_action(name)
        self.handlers.clear()
