"""Explore Assay's built-in unsigned arithmetic fixtures."""

from .case import Case, Span


_ENTRY = 0x401000
_RETURN = 0x402000
_LIMIT = 255
_MAX_U32 = (1 << 32) - 1
# Win64 uint32_t clamp(uint32_t x) { return x <= 255 ? x : 255; }
# mov eax, ecx; cmp ecx, 255; jbe .done; mov eax, 255; .done: ret
_CODE = bytes.fromhex("89c8 81f9ff000000 7605 b8ff000000 c3")
_FIXTURE = Case("x86_64", "win64", _ENTRY, _ENTRY + len(_CODE),
                (Span(_ENTRY, _CODE, "code"),), "u32_clamp_to_u8")
_LABEL = "无符号整数限幅 min(x, 255)"

# A second encoding of min(x, 255) with distinct branch checkpoints.
# cmp ecx, 255; jbe .keep; .cap: mov eax, 255; jmp .done
# .keep: mov eax, ecx; .done: ret
_PATH_CODE = bytes.fromhex("81f9ff000000 7607 b8ff000000 eb02 89c8 c3")
_PATH_FIXTURE = Case("x86_64", "win64", _ENTRY, _ENTRY + len(_PATH_CODE),
                     (Span(_ENTRY, _PATH_CODE, "code"),), "u32_clamp_checkpoints")
_CHECKPOINTS = {"keep": _ENTRY + 15, "saturate": _ENTRY + 8}
PATH_GOALS = {"return": "函数返回", "keep": "保留原值", "saturate": "执行限幅"}
PATH_AVOIDS = {None: "无", "keep": PATH_GOALS["keep"], "saturate": PATH_GOALS["saturate"]}


def validate_path_choices(goal: str, avoid: str | None) -> None:
    if not isinstance(goal, str) or goal not in PATH_GOALS:
        raise ValueError("请选择内置算术样例中的目标位置。")
    if avoid is not None and (not isinstance(avoid, str) or avoid not in _CHECKPOINTS):
        raise ValueError("请选择内置算术样例中要避开的分支。")


def _clamp_state(code):
    import angr
    from angr import calling_conventions, claripy, sim_type

    project = angr.load_shellcode(code, "AMD64", load_address=_ENTRY, auto_load_libs=False)
    uint32 = sim_type.SimTypeNum(32, signed=False)
    prototype = sim_type.SimTypeFunction([uint32], uint32).with_arch(project.arch)
    value = claripy.BVS("x", 32)
    initial = project.factory.call_state(
        _ENTRY, value, prototype=prototype, cc=calling_conventions.SimCCMicrosoftAMD64(project.arch),
        ret_addr=_RETURN, stack_base=0x70000000FBF8,
    )
    return project.factory.simgr(initial), value


def run_demo() -> dict:
    """Explore the fixed clamp fixture and replay one model from each path."""
    from angr import claripy

    from .angr_backend import run

    manager, value = _clamp_state(_CODE)
    manager.explore(find=_RETURN, num_find=2, n=4)

    expected = claripy.If(claripy.ULE(value, _LIMIT), value, claripy.BVV(_LIMIT, 32))
    paths = []
    intervals = []
    path_conditions = []
    for state in manager.found:
        lower, upper = state.solver.min(value), state.solver.max(value)
        intervals.append((lower, upper))
        path_conditions.append(claripy.And(*state.solver.constraints))
        output = state.regs.eax
        contract_holds = not state.solver.satisfiable(extra_constraints=(output != expected,))
        sample = lower
        symbolic_return = state.solver.eval(output, extra_constraints=(value == sample,))
        replay = run(_FIXTURE, args=[sample], instructions=16)
        match = replay["reason"] == "returned" and replay["return_value"] == hex(symbolic_return)
        paths.append({
            "branch": "x <= 255" if upper <= _LIMIT else "x > 255" if lower > _LIMIT else "mixed",
            "input_range": {"min": hex(lower), "max": hex(upper)},
            "contract_holds": contract_holds,
            "model": {"arg": hex(sample), "return_value": hex(symbolic_return)},
            "replay": {"reason": replay["reason"], "return_value": replay["return_value"], "match": match},
        })

    paths.sort(key=lambda path: int(path["input_range"]["min"], 16))
    covered_full_domain = bool(path_conditions) and not claripy.Solver().satisfiable(
        extra_constraints=(claripy.Not(claripy.Or(*path_conditions)),),
    )
    errors = [str(record.error) for record in manager.errored]
    if sorted(intervals) != [(0, _LIMIT), (_LIMIT + 1, _MAX_U32)]:
        errors.append("The recovered input ranges do not match the two expected branches.")
    if manager.active or manager.unconstrained:
        errors.append("Symbolic exploration left unfinished states.")
    passed = covered_full_domain and not errors and all(
        path["contract_holds"] and path["replay"]["match"] for path in paths
    )
    return {
        "backend": "angr", "fixture": _FIXTURE.name, "fixture_label": _LABEL,
        "abi": _FIXTURE.abi, "status": "passed" if passed else "failed",
        "covered_full_domain": covered_full_domain, "paths": paths,
        "exploration_steps": max((state.history.block_count for state in manager.found), default=0),
        "errors": errors,
    }


def _observed_branch(addresses):
    visited = set(addresses)
    branches = [name for name, address in _CHECKPOINTS.items() if address in visited]
    return branches[0] if len(branches) == 1 else None


def solve_path(*, goal: str, avoid: str | None = None) -> dict:
    """Find and replay a witness for the built-in arithmetic example."""
    validate_path_choices(goal, avoid)

    from .angr_backend import run

    manager, value = _clamp_state(_PATH_CODE)
    goal_address = _CHECKPOINTS.get(goal)
    avoid_address = _CHECKPOINTS.get(avoid)

    def reached_goal(state):
        return state.addr == _RETURN and (goal_address is None or goal_address in state.history.bbl_addrs)

    def discard(state):
        return state.addr == avoid_address or (state.addr == _RETURN and not reached_goal(state))

    manager.explore(find=reached_goal, avoid=discard, avoid_priority=True, n=4)
    errors = [str(record.error) for record in manager.errored]
    if manager.unconstrained or (not manager.found and manager.active):
        errors.append("符号执行未能检查完内置样例的路径。")
    result = {
        "backend": "angr", "fixture": _PATH_FIXTURE.name, "fixture_label": _LABEL, "abi": _PATH_FIXTURE.abi,
        "goal": goal, "avoid": avoid, "status": "failed" if errors else "no_path", "model": None,
        "branch": None, "replay": None, "errors": errors,
    }
    if errors or not manager.found:
        return result

    state = manager.found[0]
    branch = _observed_branch(state.history.bbl_addrs)
    argument = state.solver.min(value)
    symbolic_return = state.solver.eval(state.regs.eax, extra_constraints=(value == argument,))
    replay = run(_PATH_FIXTURE, args=[argument], instructions=16, register_trace=["rax"], trace_limit=16)
    replay_branch = _observed_branch(int(row["address"], 16) for row in replay["register_trace"]
                                     if row["status"] == "completed")
    match = (
        replay["reason"] == "returned" and replay["return_value"] == hex(symbolic_return)
        and branch is not None and replay_branch == branch and branch != avoid
        and (goal == "return" or branch == goal)
    )
    if not match:
        errors.append("具体复跑的分支或返回值与求解结果不一致。")
    result.update(status="found" if match else "failed", model={"arg": hex(argument), "return_value": hex(symbolic_return)},
                  branch=branch, replay={"reason": replay["reason"], "return_value": replay["return_value"],
                                         "branch": replay_branch, "match": match})
    return result
