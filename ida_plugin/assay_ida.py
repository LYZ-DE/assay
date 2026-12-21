import ida_idaapi
import ida_kernwin as kw

from assay import PRODUCT_NAME
from assay.ida_entry import AssayView


CALL_ACTION = "assay:open-call"


def supports_call(kind, pc):
    import ida_bytes
    import ida_ida

    if not ida_ida.inf_is_64bit() or ida_ida.inf_get_procname().lower() != "metapc":
        return False
    return (kind == kw.BWN_PSEUDOCODE or
            (kind == kw.BWN_DISASM and ida_bytes.is_code(ida_bytes.get_flags(pc)) and ida_bytes.get_byte(pc) == 0xe8))


class CallHandler(kw.action_handler_t):
    def __init__(self, view):
        super().__init__()
        self.view = view

    def activate(self, ctx):
        self.view.open_call(ctx.cur_ea, ctx.widget_type, ctx.widget)
        return 1

    def update(self, ctx):
        return kw.AST_ENABLE if supports_call(ctx.widget_type, ctx.cur_ea) else kw.AST_DISABLE


class CallPopup(kw.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup, *args):
        if supports_call(kw.get_widget_type(widget), kw.get_screen_ea()):
            kw.attach_action_to_popup(widget, popup, CALL_ACTION, "Assay/")


class AssayPluginView(ida_idaapi.plugmod_t):
    def __init__(self):
        super().__init__()
        self.view = AssayView()
        self.popup = None
        if kw.is_idaq():
            self.handler = CallHandler(self.view)
            if kw.register_action(kw.action_desc_t(CALL_ACTION, "从当前调用点仿真", self.handler)):
                self.popup = CallPopup()
                self.popup.hook()

    def __del__(self):
        if self.popup:
            self.popup.unhook()
            kw.unregister_action(CALL_ACTION)

    def run(self, arg):
        return self.view.run(arg)


class AssayPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_FIX
    comment = "Open Assay for a selected range or function"
    help = "Select instructions in a disassembly view or place the cursor in a function."
    wanted_name = PRODUCT_NAME
    wanted_hotkey = "Alt-Shift-U"

    def init(self):
        return AssayPluginView()


def PLUGIN_ENTRY():
    return AssayPlugin()
