"""Turn emulation stop results into short labels for IDA dialogs."""

from .case import number

AUTO_TARGETS = 8


def internal_target(result):
    """Use the annotated entry, never infer a function from an arbitrary outside PC."""
    stop = (result or {}).get("stop", {})
    if stop.get("import") or stop.get("ida_context", {}).get("target_kind") != "internal_function":
        return None
    return outside_target(result)


def replay_notes(report: dict) -> list[str]:
    """Explain verification gaps consistently across the three candidate dialogs."""
    notes = list(report.get("environment_warnings", ()))
    budget = report.get("replay_budget")
    if budget and budget["requested"] != budget["effective"]:
        requested, effective = budget["requested"], budget["effective"]
        notes.append(f"请求预算 {requested['instructions']} 条 / {requested['timeout_ms']} ms。"
                     f"实际复跑上限 {effective['instructions']} 条 / {effective['timeout_ms']} ms。")
    if report.get("status") == "candidate_pending":
        reason = (report.get("replay") or {}).get("stop", {}).get("reason")
        if reason in {"instruction_limit", "timeout"}:
            notes.append("复跑预算耗尽，候选结果仍待确认。")
        elif reason:
            notes.append(f"复跑停止原因 {reason}，请核对停点。")
    search = (report.get("solver") or report.get("discovery") or {}).get("search") or {}
    unknown_size = next((item for item in search.get("blocked", ())
                         if isinstance(item.get("detail"), dict)
                         and item["detail"].get("evidence_kind") == "unresolved_memory_size"), None)
    if unknown_size:
        notes.append(f"指令 {unknown_size.get('pc', '?')} 的访存长度未确认，该路径停止。")
    for item in report.get("differences") or ():
        if item.get("field") == "avoid":
            notes.append(f"复跑先到达避开地址 {item['actual']}，候选未通过验证。")
        else:
            notes.append(f"差异 {item}")
    return notes


def annotate_ida_stop(result: dict) -> dict:
    """Add current IDB context to blocked stops without changing engine evidence."""
    stop = result.get("stop", {})
    reason = stop.get("reason")
    if reason not in {"memory_fault", "outside_code", "unmodeled_system_call"}:
        return result

    import ida_lines
    import ida_funcs
    import ida_idaapi
    import ida_name
    import ida_nalt
    import ida_segment
    import idc

    context = {}
    pc = stop.get("instruction_pc")
    if pc is not None and ida_segment.getseg(number(pc)):
        line = idc.generate_disasm_line(number(pc), 0)
        if line:
            context["instruction"] = ida_lines.tag_remove(line).strip()

    address = stop.get("memory", {}).get("address") if reason == "memory_fault" else stop.get("target_pc")
    if address is not None and (segment := ida_segment.getseg(number(address))):
        target = number(address)
        name = ida_name.get_ea_name(target)
        if name:
            context["symbol"] = {"address": address, "name": name}
        context["segment"] = ida_segment.get_segm_name(segment)
        candidates = {target}
        function = ida_funcs.get_func(target) if reason == "outside_code" else None
        if function is not None and function.start_ea == target:
            if function.flags & ida_funcs.FUNC_THUNK:
                destination, pointer = ida_funcs.calc_thunk_func_target(function)
                candidates.update(item for item in (destination, pointer) if item != ida_idaapi.BADADDR)
            elif segment.type != ida_segment.SEG_XTRN and segment.perm & ida_segment.SEGPERM_EXEC:
                context["target_kind"] = "internal_function"

        def match(ea, import_name, ordinal):
            if ea in candidates:
                context["import"] = {"address": hex(ea), "module": ida_nalt.get_import_module_name(module),
                                     "name": import_name or f"#{ordinal}"}
                if ea != target:
                    context["import"]["via_thunk"] = address
                context["target_kind"] = "external_import"
                return False
            return True

        for module in range(ida_nalt.get_import_module_qty()):
            ida_nalt.enum_import_names(module, match)
            if "import" in context:
                break
    if context:
        stop["ida_context"] = context
    return result


def annotate_verification_batch(report: dict) -> dict:
    for case in report["cases"]:
        annotate_ida_stop(case)
    return report


def _ida_context_text(stop):
    context = stop.get("ida_context", {})
    imported = context.get("import")
    instruction = context.get("instruction")
    if imported:
        name = "!".join(part for part in (imported["module"], imported["name"]) if part)
        return "\nIDA 导入项  " + name
    return "\nIDA 指令  " + instruction if instruction else ""


def memory_evidence_text(stop):
    return {"unmapped_memory": "访问超出已映射内存。",
            "read_only_memory": "目标在已映射的只读区。",
            "memory_access_denied": "引擎拒绝了该映射区的访问。"}.get(stop.get("evidence", {}).get("kind"), "")


def initial_setup_text(setup):
    frame = setup["call_frame"]
    register = frame["stack_register"].upper()
    source = {"configuration": "运行配置", "abi": "调用约定", "debugger": "调试停点"}[frame["stack_pointer_source"]]
    lines = [f"入口  {setup['entry']} · {frame['abi']}",
             f"入口栈指针  {register} = {frame['entry_stack_pointer']} · {source}"]
    if marker := frame.get("synthetic_return"):
        lines.append(f"仿真返回标记  {marker}")
    else:
        lines.append(f"调试栈区间  {frame['stack_start']} – {frame['stack_end']}")
    for argument in setup["arguments"]:
        location = argument["register"].upper() if "register" in argument else f"[{register} + {argument['stack_offset']:#x}]"
        value_source = "本组用例" if argument["value_source"] == "case_override" else "运行配置"
        lines.append(f"参数 {argument['index']}  {location} = {argument['value']} · 值来自{value_source}")
    if overrides := setup["register_overrides"]:
        label = "捕获寄存器" if source == "调试停点" else "配置寄存器"
        lines.append(f"{label}  " + "，".join(f"{name.upper()} = {value}" for name, value in overrides.items()))
    for buffer in setup["buffers"]:
        lines.append(f"配置缓冲区  {buffer['address']} · 映射 {buffer['mapped_size']:,} 字节")
    lines.append("执行使用捕获的代码和数据、配置的缓冲区与栈。外部函数和系统调用需要相应的运行环境。")
    return "\n".join(lines)


def _last_code_pc(result: dict) -> int | None:
    register_trace = result.get("register_trace")
    if register_trace:
        return number(register_trace[-1]["address"])
    for event in reversed(result.get("trace", [])):
        if event["kind"] == "code":
            return number(event["pc"])
    return None


def outside_target(result: dict) -> int | None:
    """Return a candidate code address to include. IDA must validate the target."""
    if result.get("reason") != "outside_code":
        return None
    address = result.get("stop", {}).get("target_pc", result.get("detail", {}).get("address"))
    return number(address) if address is not None else None


def stop_address(result: dict) -> int:
    """Choose the most relevant instruction address for a jump in IDA."""
    instruction_pc = result.get("stop", {}).get("instruction_pc")
    if instruction_pc is not None:
        return number(instruction_pc)
    reason = result.get("reason")
    if reason in {"outside_code", "returned"}:
        # The target may not be in the IDB, and the return PC is synthetic.
        last_pc = _last_code_pc(result)
        if last_pc is not None:
            return last_pc
    return number(result.get("detail", {}).get("pc", result["pc"]))


def describe(result: dict) -> tuple[str, str]:
    """Return a stop summary and the evidence helpful for the next action."""
    reason = result["reason"]
    detail = result.get("detail", {})
    stop = result.get("stop", {})
    address = stop_address(result)
    pc = hex(address)
    register = result.get("return_register")
    value = stop.get("return_value", result.get("return_value"))

    if reason == "returned":
        message = f"返回寄存器 {register.upper()} = {value}。" if register and value is not None else ""
        return "函数已返回", message
    if reason == "outside_code":
        target = outside_target(result)
        if target is None:
            return "超出仿真范围", f"执行停在 {pc}。可查看此处的反汇编。"
        if stop.get("ida_context", {}).get("target_kind") == "external_import":
            return "需要外部运行环境", f"指令 {pc} 转到外部函数入口 {target:#x}。" + _ida_context_text(stop)
        if address == target:
            return "超出仿真范围", f"下一条指令位于 {target:#x}，超出了当前仿真范围。"
        return "超出仿真范围", f"执行 {pc} 后转到 {target:#x}。目标地址尚未纳入仿真。" + _ida_context_text(stop)
    if reason == "memory_fault":
        memory = stop.get("memory", detail)
        access = {"read": "读取", "write": "写入", "fetch": "取指"}.get(memory.get("access"), "访问")
        address = memory.get("address") or "未知地址"
        return "内存访问受阻", f"指令 {pc} 尝试{access} {address}。" + memory_evidence_text(stop) + _ida_context_text(stop)
    if reason == "range_end":
        return "已到范围末尾", f"下一条指令位于 {pc}。寄存器显示本次执行结束时的值。"
    if reason == "breakpoint":
        checkpoint = stop.get("checkpoint")
        if checkpoint:
            name = "成功" if checkpoint["kind"] == "success" else "失败"
            return f"到达{name}分支", f"已暂停在 {checkpoint['address']} 的指令前。可查看执行轨迹，或继续运行。"
        return "命中断点", f"暂停在 {pc}。可以继续运行或单步。"
    if reason == "instruction_limit":
        if stop.get("can_resume") is False:
            return "已达指令上限", f"本次执行结束于 {pc}。"
        if result.get("instructions_dispatched") == 1:
            return "单步完成", f"下一条指令位于 {pc}。"
        return "已达指令上限", f"暂停在 {pc}。可继续运行。"
    if reason == "timeout":
        if stop.get("can_resume") is False:
            return "已达时间上限", f"本次执行结束于 {pc}。"
        return "已达时间上限", f"暂停在 {pc}。可继续运行或检查循环。"
    if reason == "invalid_instruction":
        return "无法执行指令", f"请检查 {pc} 的指令、代码边界与处理器模式。"
    if reason == "unmodeled_system_call":
        return "遇到系统调用", f"指令 {pc} 需要真实进程或系统环境。"
    if reason == "cpu_interrupt":
        if "description" in detail:
            return "遇到 CPU 中断", f"执行在 {pc} 停止。{detail['description']}。"
        return "遇到 CPU 中断", f"执行在 {pc} 停止。中断号为 {detail.get('number', '未知')}。"
    if reason == "symbolic_state":
        return "需要补充初始状态", f"执行在 {pc} 停止。angr 无法确定具体的下一步。"
    if reason == "engine_error":
        return "仿真执行出错", f"停止位置 {pc}。{detail.get('error', '')}".rstrip()
    if reason == "ready":
        return "已就绪", f"从 {pc} 开始运行或单步。"
    return "执行已停止", f"停止位置 {pc}。"
