"""Open one direct call without changing the active session during input review."""

import ida_kernwin as kw


def selected_call(widget, address, kind):
    if not widget or kw.get_widget_type(widget) != kind:
        raise ValueError("请在调用点所在的代码窗口重试。")
    if kind == kw.BWN_DISASM:
        return address

    import ida_hexrays
    import ida_moves
    from .ida_call_inputs import direct_target
    from .ida_pseudocode import pseudocode_addresses
    from .ida_range_actions import _choose_instruction

    view = ida_hexrays.get_widget_vdui(widget)
    loc = ida_moves.lochist_entry_t()
    if not view or not view.cfunc or not kw.get_custom_viewer_location(loc, widget):
        raise ValueError("无法定位当前伪代码行。")
    row = kw.place_t.as_simpleline_place_t(loc.place()).n
    _, addresses = next(pseudocode_addresses(view.cfunc, (row,)))
    calls = sorted(pc for pc in addresses if direct_target(pc) is not None)
    if not calls:
        raise ValueError("该行没有对应的 x64 直接调用。请在汇编视图中选择 CALL 指令。")
    if len(calls) == 1:
        return calls[0]
    if view.get_current_item(ida_hexrays.USE_KEYBOARD) and view.item.is_citem():
        item = view.item.it
        if item and item.op == ida_hexrays.cot_call and item.ea in calls:
            return item.ea
    return _choose_instruction(calls)


def prepare_call(parent, pc):
    from .call_inputs import call_options
    from .ida_call_inputs import capture_call, describe_site
    from .ida_inputs_dialog import InputsDialog, RunInputs, bind_inputs
    from .ida_signature import trial_signature
    from .parameters import parse_argument_buffers

    case = capture_call(pc)
    signature = trial_signature(case)
    changes = {}
    if signature.status != "manual":
        site = describe_site(case, signature, pc)
        rows = site["arguments"]
        if not site["complete"] and (site["candidates"] or any(r.get("stack_fragments") for r in rows)):
            from .ida_call_dialog import CallInputsDialog

            picker = CallInputsDialog(parent, case, signature, [("", "", "")] * len(rows),
                                      {"sites": [site], "next_offset": None}, direct=True)
            if not picker.exec():
                return None
            changes = picker.changes
        else:
            changes = {i: r for i, r in enumerate(rows) if "value" in r or "buffer" in r}
        if len(changes) == len(rows):
            options = call_options([changes[i] for i in range(len(rows))], include_candidates=True)
            inputs = bind_inputs(case, options["args"], parse_argument_buffers(options["arg_buffers"]))
            return case, signature, inputs, False

    dialog = InputsDialog(parent, case, RunInputs(), signature=signature, call_site=pc)
    dialog.fill_caller(changes)
    if dialog.guided:
        missing = [i for i in range(len(signature.parameters)) if i not in changes]
        dialog.parameters.setCurrentCell(missing[0], 3)
        dialog.parameters.setFocus()
        dialog.error.setText(f"调用点 {pc:#x}  ·  请补齐参数 " + "、".join(str(i + 1) for i in missing))
        dialog.offer_paths(site)
        if not dialog.path_button.isHidden():
            dialog.error.setText(dialog.error.text() + "，可手动输入或按路径补空项。")
    if dialog.exec():
        return case, dialog.signature, dialog.inputs, dialog.run_after_apply
    return None
