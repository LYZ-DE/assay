import ida_idaapi

from assay import PRODUCT_NAME
from assay.ida_entry import AssayView


class AssayPluginView(ida_idaapi.plugmod_t):
    def __init__(self):
        super().__init__()
        self.view = AssayView()

    def run(self, arg):
        return self.view.run(arg)


class AssayPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI
    comment = "Open Assay for a selected range or function"
    help = "Select instructions in a disassembly view or place the cursor in a function."
    wanted_name = PRODUCT_NAME
    wanted_hotkey = "Alt-Shift-U"

    def init(self):
        return AssayPluginView()


def PLUGIN_ENTRY():
    return AssayPlugin()
