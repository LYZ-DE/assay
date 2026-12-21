"""Search captured code and replay a candidate from the same initial state."""

from collections import deque
from time import monotonic

from .angr_backend import ARCHITECTURES, _StateStop, _pin_expression, pin_summary, prepare_state
from .case import number
from .models import MAX_AVOID, MAX_FIELDS, MAX_CONDITIONS


def normalize_request(case, request):
    if not isinstance(request, dict) or "find" not in request:
        raise ValueError("请求需要目标地址。")
    for key, limit in (("avoid", MAX_AVOID), ("inputs", MAX_FIELDS), ("constraints", MAX_CONDITIONS)):
        items = request.get(key, [])
        if not isinstance(items, list) or len(items) > limit:
            raise ValueError(f"{key} 必须为列表，最多 {limit} 项。")
    goal = number(request["find"])
    avoid = [number(value) for value in request.get("avoid", [])]
    code = [(span.start, span.end) for span in case.spans if span.kind == "code"]
    for address in [goal, *avoid]:
        if address != case.end and not any(start <= address < end for start, end in code):
            raise ValueError(f"地址 {address:#x} 不在已捕获代码中，请先纳入对应范围。")
    if goal in avoid:
        raise ValueError("目标地址同时出现在避开地址中。")
    fields = []
    occupied = set()
    for index, raw in enumerate(request.get("inputs", [])):
        kind = raw.get("type", "bytes")
        if kind not in {"bytes", "u8", "u16", "u32", "u64"}:
            raise ValueError("输入类型支持 bytes、u8、u16、u32、u64。")
        size = number(raw.get("size", 32)) if kind == "bytes" else int(kind[1:]) // 8
        if not 1 <= size <= 4096:
            raise ValueError("单项符号输入长度应为 1 到 4096 字节。")
        address = number(raw["address"])
        if not any(span.kind != "code" and span.start <= address and address + size <= span.end
                   for span in case.spans):
            raise ValueError(f"输入 {address:#x} 的完整范围必须位于已捕获数据或缓冲区中。")
        addresses = set(range(address, address + size))
        if occupied & addresses:
            raise ValueError("符号输入范围重叠。")
        occupied.update(addresses)
        endian = raw.get("endian", "little")
        if endian not in {"little", "big"}:
            raise ValueError("字节序应为 little 或 big。")
        maximum = 255 if kind == "bytes" else (1 << (size * 8)) - 1
        low, high = number(raw.get("minimum", 0)), number(raw.get("maximum", maximum))
        if not 0 <= low <= high <= maximum:
            raise ValueError("输入取值范围与类型不一致。")
        fields.append(dict(name=raw.get("name", f"input_{index + 1}"), address=address,
                           size=size, type=kind, endian=endian, minimum=low, maximum=high))
    if not fields:
        raise ValueError("请至少指定一段待求解输入。")
    constraints = []
    for raw in request.get("constraints", []):
        if not isinstance(raw, dict) or raw.keys() != {"field", "relation", "value"}:
            raise ValueError("条件需要字段序号、比较方式和数值。")
        index = raw["field"]
        if type(index) is not int or not 0 <= index < len(fields):
            raise ValueError("条件引用了不存在的字段。")
        if fields[index]["type"] == "bytes":
            raise ValueError(f"字段 {fields[index]['name']} 是字节串，不能作为整数条件。")
        if raw["relation"] not in {"eq", "ne", "le", "ge"}:
            raise ValueError("比较方式支持 eq、ne、le、ge。")
        constraints.append({"field": index, "relation": raw["relation"], "value": number(raw["value"])})
    steps = number(request.get("instructions", 10000))
    timeout = number(request.get("timeout_ms", 10000))
    if not 1 <= steps <= 1000000 or not 1 <= timeout <= 120000:
        raise ValueError("执行预算为 1–1000000 次指令调度，时间为 1–120000 毫秒。")
    return dict(find=goal, avoid=avoid, inputs=fields, constraints=constraints, instructions=steps, timeout_ms=timeout)


def variable_owner(variable: str, names) -> str | None:
    """Map a constraint variable back to the field it came from.

    angr renames a stored symbol, so a field declared as ``input_0`` appears in the
    constraints as ``input_0_1_32``. Trim the numeric suffixes until a declared name matches.
    """
    if variable in names:
        return variable
    parts = variable.split("_")
    for cut in range(len(parts) - 1, 0, -1):
        candidate = "_".join(parts[:cut])
        if candidate in names:
            return candidate
    return None


def pin_key(constraint):
    """Identify a constraint the search added itself.

    claripy can hand back an equal constraint as a new object, so the structure hash is used
    when the constraint provides one and the object identity otherwise.
    """
    structural = getattr(constraint, "hash", None)
    return ("hash", structural()) if callable(structural) else ("id", id(constraint))


def branch_fields(successors, before: set[int], field_names, pins=()) -> list[str]:
    """Fields named by the constraints a branching step added, in declaration order.

    before holds the identities of the constraints the state already carried. The solver groups
    constraints by variable, so a new one is not appended at the end of the flat list and the
    step's additions are the objects that were not there before. The constraints the search
    added to pin a pointer are skipped: they record its own choice, not a condition the
    program put on the input.
    """
    ignored = {pin_key(constraint) for record in pins for constraint in record.get("constraints", ())}
    mentioned = set()
    for successor in successors:
        for constraint in successor.solver.constraints:
            if id(constraint) in before or pin_key(constraint) in ignored:
                continue
            for variable in getattr(constraint, "variables", frozenset()):
                owner = variable_owner(variable, field_names)
                if owner is not None:
                    mentioned.add(owner)
    return [name for name in field_names if name in mentioned]


def _walk(project, initial, case, code, return_pc, spec, stubs=None, stub_state=None, imports=None,
          field_names=(), pins=None, symbolic=None):
    """Search for a path to the goal.

    Pass a list as pins to concretize symbolic jump targets instead of dropping those paths;
    every choice is recorded in that list.
    """
    import angr

    from .stubs import apply_stub_state

    pending = deque([initial])
    deadline = monotonic() + spec["timeout_ms"] / 1000
    dispatched = 0
    blocked = []
    avoided = 0
    applied = []
    branches = []
    influence = {name: [] for name in field_names}
    previous_pc = None

    def report(status, **extra):
        return dict(status=status, dispatched=dispatched, blocked=blocked, avoided=avoided, stubs=applied,
                    branches=branches, influence=influence, **extra)

    while pending:
        if monotonic() >= deadline or dispatched >= spec["instructions"]:
            return None, report("budget_exhausted", remaining=len(pending))
        state = pending.popleft()
        if state.regs.ip.symbolic:
            if pins is None:
                blocked.append(dict(reason="symbolic_pc"))
                continue
            state.regs.ip = _pin_expression(state, state.regs.ip, code, pins, "pc")
        pc = state.addr
        if stubs and pc in stubs:
            try:
                state, record = apply_stub_state(state, case, stubs[pc], stub_state, pc, symbolic)
            except _StateStop as error:
                blocked.append(dict(reason=error.reason, pc=hex(pc), detail=error.detail))
                continue
            except Exception as error:  # a stub that cannot model the call stops this path
                blocked.append(dict(reason="stub_error", pc=hex(pc), detail=str(error)))
                continue
            applied.append(record)
            dispatched += 1
            previous_pc = pc
            pending.append(state)
            continue
        if pc in spec["avoid"]:
            avoided += 1
            continue
        if pc == spec["find"]:
            return state, report("candidate", pc=hex(pc))
        if pc in (case.end, return_pc):
            continue
        if project.is_hooked(pc):
            # An angr procedure model stands in for the code here, so angr has to step it.
            dispatched += 1
            previous_pc = pc
            try:
                successors = project.factory.successors(state)
                pending.extend(successors.flat_successors)
                if successors.unconstrained_successors:
                    if pins is None:
                        blocked.append(dict(reason="unconstrained_successor", pc=hex(pc)))
                    else:
                        for item in successors.unconstrained_successors:
                            item.regs.ip = _pin_expression(item, item.regs.ip, code, pins, "pc")
                            pending.append(item)
            except _StateStop as error:
                blocked.append(dict(reason=error.reason, pc=hex(pc), detail=error.detail))
            except (angr.errors.AngrError, angr.errors.SimError) as error:
                blocked.append(dict(reason="engine_error", pc=hex(pc), detail=str(error)))
            continue
        end = next((end for start, end in code if start <= pc < end), None)
        if end is None:
            entry = dict(reason="outside_code", pc=hex(pc))
            name = imports.name_for(previous_pc) if imports is not None and previous_pc is not None else None
            if name is None and imports is not None and previous_pc is not None:
                name = imports.calls.get(previous_pc)
            if name:
                entry["import"] = name
            blocked.append(entry)
            continue
        try:
            count = min(end - pc, 4 if case.arch == "arm64" else 15)
            memory = state.memory.load(pc, count, inspect=False, disable_actions=True)
            if memory.symbolic:
                blocked.append(dict(reason="symbolic_code", pc=hex(pc)))
                continue
            block = project.factory.block(pc, insn_bytes=state.solver.eval(memory, cast_to=bytes), num_inst=1).vex
            if block.instructions != 1 or block.jumpkind not in {"Ijk_Boring", "Ijk_Call", "Ijk_Ret", "Ijk_InvalICache"}:
                blocked.append(dict(reason="unsupported_instruction", pc=hex(pc), jumpkind=block.jumpkind))
                continue
            dispatched += 1
            previous_pc = pc
            before = {id(item) for item in state.solver.constraints}
            successors = project.factory.successors(state, irsb=block)
            pending.extend(successors.flat_successors)
            if len(successors.flat_successors) > 1 and field_names:
                fields = branch_fields(successors.flat_successors, before, field_names, pins or ())
                if fields:
                    branches.append({"pc": hex(pc),
                                     "sides": [hex(item.addr) for item in successors.flat_successors],
                                     "fields": fields})
                    for name in fields:
                        influence[name].append(hex(pc))
            if successors.unconstrained_successors:
                if pins is None:
                    blocked.append(dict(reason="unconstrained_successor", pc=hex(pc)))
                else:
                    for item in successors.unconstrained_successors:
                        item.regs.ip = _pin_expression(item, item.regs.ip, code, pins, "pc")
                        pending.append(item)
        except _StateStop as error:
            blocked.append(dict(reason=error.reason, pc=hex(pc), detail=error.detail))
        except (angr.errors.AngrError, angr.errors.SimError) as error:
            blocked.append(dict(reason="engine_error", pc=hex(pc), detail=str(error)))
    return None, report("blocked" if blocked else "no_solution", remaining=0)


def solve(case, request, *, args=None, registers=None, stubs=()):
    from angr import claripy

    from .stubs import (bind_stubs, new_stub_state, parse_stubs, prepare_angr_stubs,
                        symbolic_search_stubs)

    spec = normalize_request(case, request)
    # A stub that reads guest memory must compare symbolic bytes, so the search and its replay
    # use angr's own model for it instead of a builtin one that pins them.
    configured = parse_stubs(symbolic_search_stubs(stubs))
    pins = []
    project, initial, code, _, return_pc, _ = prepare_state(case, args, registers, pins=pins)
    direct, hooked, missing = prepare_angr_stubs(project, case, configured)
    table, _, imports = bind_stubs(case, direct)
    variables = []
    for index, field in enumerate(spec["inputs"]):
        value = claripy.BVS(f"input_{index}", field["size"] * 8)
        initial.memory.store(field["address"], value, inspect=False, disable_actions=True)
        parts = [value.get_byte(i) for i in range(field["size"])] if field["type"] == "bytes" else [
            value.reversed if field["endian"] == "little" else value]
        for part in parts:
            initial.solver.add(claripy.UGE(part, field["minimum"]), claripy.ULE(part, field["maximum"]))
        variables.append(value)
    for constraint in spec["constraints"]:
        field = spec["inputs"][constraint["field"]]
        expression = variables[constraint["field"]]
        expression = expression.reversed if field["endian"] == "little" else expression
        target, relation = constraint["value"], constraint["relation"]
        if relation == "eq":
            initial.solver.add(expression == target)
        elif relation == "ne":
            initial.solver.add(expression != target)
        elif relation == "le":
            initial.solver.add(claripy.ULE(expression, target))
        else:
            initial.solver.add(claripy.UGE(expression, target))
    found, search = _walk(project, initial, case, code, return_pc, spec, table, new_stub_state(direct), imports,
                          [f"input_{index}" for index in range(len(spec["inputs"]))], pins=pins)
    search["angr_procedures"] = hooked
    if missing:
        search["missing_angr_procedures"] = missing
    influence = search.get("influence", {})
    diagnostics = {"fields": [{"name": f"input_{index}",
                               "branches": influence.get(f"input_{index}", [])}
                              for index in range(len(spec["inputs"]))],
                   "unused_fields": [f"input_{index}" for index in range(len(spec["inputs"]))
                                     if not influence.get(f"input_{index}")]}
    concretized = sum(1 for item in search.get("stubs", []) if "symbolic_args" in item)
    if concretized:
        diagnostics["concretized_stub_calls"] = concretized
    if search.get("blocked") or search["status"] in {"blocked", "budget_exhausted"}:
        # A field can only be called unused when every path was explored.
        diagnostics["partial"] = True
        diagnostics["partial_reason"] = "搜索没有走完（存在受阻路径或预算耗尽），字段影响诊断不完整。"
    result = dict(backend="angr", status=search["status"], start=hex(case.start),
                  find=hex(spec["find"]), avoid=[hex(pc) for pc in spec["avoid"]], search=search,
                  diagnostics=diagnostics, pins=pin_summary(pins), inputs=[], replay=None)
    if found is None:
        return result
    # Evaluate all fields under one model so inter-field constraints stay valid.
    combined = claripy.Concat(*variables) if len(variables) > 1 else variables[0]
    data = found.solver.eval(combined, cast_to=bytes)
    project, replay, code, _, return_pc, _ = prepare_state(case, args, registers)
    direct, hooked, missing = prepare_angr_stubs(project, case, configured)
    table, _, imports = bind_stubs(case, direct)
    offset = 0
    for field in spec["inputs"]:
        value = data[offset:offset + field["size"]]
        offset += field["size"]
        replay.memory.store(field["address"], value, inspect=False, disable_actions=True)
        result["inputs"].append({**field, "address": hex(field["address"]), "hex": value.hex()})
    replayed, report = _walk(project, replay, case, code, return_pc, spec, table, new_stub_state(direct),
                             imports, [f"input_{index}" for index in range(len(spec["inputs"]))])
    result["replay"] = report
    result["status"] = "verified" if replayed is not None else "candidate"
    if replayed is not None:
        register = ARCHITECTURES[case.arch][3]
        result["replay"]["register_at_target"] = {
            register: hex(replayed.solver.eval(getattr(replayed.regs, register)))}
    return result
