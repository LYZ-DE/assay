"""Solve a declared model from a saved configuration and verify the candidate by replay.

The solver runs in the angr interpreter and reports what it searched. A candidate only
becomes verified when the existing fixed-input verification service reaches the goal from
the same initial state with the candidate bytes written into the configured buffers.
"""

from dataclasses import replace

from .angr_runner import environment_notes
from .case import number
from .engine import ACCESS_CHUNK, MAX_STEPS, MAX_TIMEOUT_MS, Session
from .models import Model
from .run_config import RunConfig, load_config, with_stubs, with_syscalls
from .stubs import stubs_to_json
from .verification import replay_exclusions, verify_fixed_input


STATUSES = ("verified", "candidate_pending", "no_solution", "missing_state", "budget_exhausted", "blocked")


def solve_path_config(config_id: str, spec: dict, stubs=None) -> dict:
    """Search a saved configuration for a path; needs no open database."""
    from .angr_runner import invoke_path

    config = with_stubs(load_config(config_id), stubs)
    case = replace(config.case, spans=config.case.spans + config.buffers)
    return {**invoke_path(case, spec, args=list(config.args), registers=config.registers,
                          stubs=stubs_to_json(config.stubs)),
            "config_id": config_id, **environment_notes(config)}


def run_angr_config(config_id: str, **options) -> dict:
    """Run one concrete angr path for a saved configuration; needs no open database."""
    from .angr_runner import invoke

    config = with_stubs(load_config(config_id), options.pop("stubs", None))
    if options.get("args") is None:
        options["args"] = list(config.args)
    options["registers"] = {**config.registers, **(options.get("registers") or {})}
    options["stubs"] = stubs_to_json(config.stubs)
    case = replace(config.case, spans=config.case.spans + config.buffers)
    return {**invoke(case, **options), "config_id": config_id, **environment_notes(config)}


def run_angr_case(document: dict, **options) -> dict:
    """Run one concrete angr path for a captured case document."""
    from .angr_runner import invoke
    from .case import Case

    return invoke(Case.from_json(document), **options)


def run_regression_config(config_id: str, suite: dict, **limits) -> dict:
    """Run fixed regression vectors against a saved configuration; needs no open database."""
    from .angr_runner import invoke_regression

    config = load_config(config_id)
    result = invoke_regression(config.case, suite, buffers=config.buffers, registers=config.registers,
                               default_args=config.args, stubs=stubs_to_json(config.stubs), **limits)
    return {**result, "config_id": config_id, **environment_notes(config)}


def run_regression_case(document: dict, suite: dict, **limits) -> dict:
    """Run fixed regression vectors against a captured case document."""
    from .angr_runner import invoke_regression
    from .case import Case

    return invoke_regression(Case.from_json(document), suite, **limits)


def fuzz_config(config_id: str, *, stubs=None, syscalls=None, seeds=None, **options) -> dict:
    """Fuzz a saved configuration with the Unicorn engine; needs no open database.

    seeds lists input files or directories (an AFL++ output directory, for example) to start
    from; the rest of the options are the fuzzer's own.
    """
    from .fuzzer import fuzz, read_seed_files

    config = with_syscalls(with_stubs(load_config(config_id), stubs), syscalls)
    files = read_seed_files(seeds or ())
    return {**fuzz(config, seeds=[data for _, data in files], **options), "config_id": config_id,
            "seed_files": [name for name, _ in files]}


def replay_config(config_id: str, paths, *, stubs=None, syscalls=None, **options) -> dict:
    """Replay input files, such as an AFL++ output directory, against a saved configuration."""
    from .fuzzer import read_seed_files, replay_inputs

    config = with_syscalls(with_stubs(load_config(config_id), stubs), syscalls)
    return {**replay_inputs(config, read_seed_files(paths), **options), "config_id": config_id}


def _apply_inputs(config: RunConfig, inputs: list[dict]) -> RunConfig:
    """Write the candidate bytes into the captured data and the configured buffers."""
    writes = {int(item["address"], 16): bytes.fromhex(item["hex"]) for item in inputs}

    def patch(span):
        data = span.data
        for address, payload in writes.items():
            if span.start <= address and address + len(payload) <= span.end:
                offset = address - span.start
                data = data[:offset] + payload + data[offset + len(payload):]
        return span if data == span.data else replace(span, data=data)

    return replace(config, case=replace(config.case, spans=tuple(patch(span) for span in config.case.spans)),
                   buffers=tuple(patch(span) for span in config.buffers))


def _replay(config: RunConfig, model: Model) -> dict:
    """Replay the candidate with the fixed-input verification service.

    The replay has to reach the goal without passing an address the model avoids, so the avoided
    addresses are checked as well; a candidate that only reaches the goal through one of them
    stays pending.
    """
    instructions = min(model.instructions, MAX_STEPS)
    timeout_ms = min(model.timeout_ms, MAX_TIMEOUT_MS)
    if model.find == config.case.end:
        return verify_fixed_input(config, expect="range_end", instructions=instructions, timeout_ms=timeout_ms,
                                  avoid=model.avoid)
    prepared = replace(config, checkpoints={"success": model.find})
    return verify_fixed_input(prepared, expect="success", instructions=instructions, timeout_ms=timeout_ms,
                              avoid=model.avoid)


def _replay_budget(instructions, timeout_ms):
    return {"requested": {"instructions": instructions, "timeout_ms": timeout_ms},
            "effective": {"instructions": min(instructions, MAX_STEPS),
                          "timeout_ms": min(timeout_ms, MAX_TIMEOUT_MS)}}


def solve_model(config: RunConfig, model: Model, stubs=None, syscalls=None) -> dict:
    """Solve a model against a saved configuration and report the evidence for the answer.

    Pass stubs or syscalls to replace the ones saved in the configuration for this solve and replay.
    """
    from .angr_runner import AngrTimeout, invoke_path

    config = with_syscalls(with_stubs(config, stubs), syscalls)
    target = {"name": config.case.name, "entry": hex(config.case.start),
              "stop_address": hex(config.case.end)}
    report = {"version": 1, "model": model.describe(), "target": target, "status": "missing_state",
              "solver": None, "pins": None, "candidate": None, "replay": None, "differences": [],
              "replay_budget": _replay_budget(model.instructions, model.timeout_ms),
              **environment_notes(config)}
    if not model.fields:
        report["detail"] = "模型没有声明待求解字段。"
        return report
    merged = replace(config.case, spans=config.case.spans + config.buffers)
    try:
        solved = invoke_path(merged, model.request(), args=list(config.args), registers=config.registers,
                             stubs=stubs_to_json(config.stubs))
    except AngrTimeout as error:
        report["status"] = "budget_exhausted"
        report["detail"] = str(error)
        return report
    except (RuntimeError, ValueError) as error:
        text = str(error)
        if "缺少" in text or "快照" in text:
            report["detail"] = text
            return report
        raise
    report["solver"] = solved
    report["diagnostics"] = solved.get("diagnostics")
    report["pins"] = solved.get("pins", {"count": 0, "kinds": {}, "events": []})
    if solved["status"] in {"no_solution", "budget_exhausted", "blocked"}:
        report["status"] = solved["status"]
        return report
    inputs = solved.get("inputs") or []
    if not inputs:
        report["status"] = "missing_state"
        report["detail"] = "求解器没有返回可复跑的候选输入。"
        return report
    report["candidate"] = [{"name": item["name"], "address": item["address"], "hex": item["hex"]}
                           for item in inputs]
    replay = _replay(_apply_inputs(config, inputs), model)
    report["replay"] = replay
    report["differences"] = replay["differences"]
    report["status"] = "verified" if replay["status"] == "passed" else "candidate_pending"
    return report


def _accessed_regions(config: RunConfig, instructions: int, timeout_ms: int):
    """Run the configuration once and keep only the memory that run actually touched."""
    from .field_discovery import accessed_regions

    session = Session(config.case, config.buffers, config.registers, args=config.args,
                      stubs=config.stubs, syscalls=config.syscalls)
    result = session.run(min(instructions, MAX_STEPS), min(timeout_ms, MAX_TIMEOUT_MS), 0)
    spans = (*config.case.spans, *config.buffers)
    return accessed_regions(spans, session.accessed, ACCESS_CHUNK), result["stop"]


def _stubs_with_candidates(stubs, candidates):
    """Patch the bytes a candidate gives for stub-provided inputs into the configured stubs."""
    sources: dict[str, bytes] = {}
    for stub in stubs:
        for path, data in (stub.params.get("files") or {}).items():
            sources[str(path)] = bytes.fromhex(data) if isinstance(data, str) else bytes(data)
        if "stdin" in stub.params:
            value = stub.params["stdin"]
            sources["stdin"] = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    for item in candidates:
        source = item["source"]
        base = sources.get(source, b"")
        payload = bytes.fromhex(item["hex"])
        offset = int(item["offset"])
        sources[source] = base[:offset] + payload + base[offset + len(payload):]
    result = []
    for stub in stubs:
        params = dict(stub.params)
        if stub.behavior == "fopen":
            params["files"] = {path: data.hex() for path, data in sources.items() if path != "stdin"}
        if stub.behavior == "fgets" and "stdin" in sources:
            params["stdin"] = sources["stdin"].hex()
        result.append(replace(stub, params=params))
    return tuple(result)


def discover_fields(config: RunConfig, find, *, avoid=(), chunk_size: int = 256, max_chunks: int = 512,
                    instructions: int = 10_000, timeout_ms: int = 20_000, stubs=None, syscalls=None,
                    scope: str = "all", stub_inputs: bool = False) -> dict:
    """Report which captured memory decides a goal, and verify a candidate that reaches it.

    Every non-code span is symbolized in chunks, so the caller does not have to declare where
    the input lives. The report keeps the discovered ranges, the concrete bytes that reach the
    goal and the fixed-input replay that checks them.

    A pointer the program loads from symbolized memory is pinned to one mapped address instead
    of ending the search, and every such choice is listed in pins. Pass scope="accessed" to
    symbolize only the memory a baseline run touched, which is much cheaper on a large
    captured stack but cannot see memory the goal path would read for the first time.
    """
    from .angr_runner import AngrTimeout, invoke_discover

    if scope not in {"all", "accessed"}:
        raise ValueError("搜索范围支持 all 与 accessed。")
    config = with_syscalls(with_stubs(config, stubs), syscalls)
    goal = number(find)
    code = [(span.start, span.end) for span in config.case.spans if span.kind == "code"]
    if goal != config.case.end and not any(start <= goal < end for start, end in code):
        raise ValueError(f"目标地址 {goal:#x} 不在已捕获代码中。")
    avoided = replay_exclusions(config.case, avoid, goal)
    merged = replace(config.case, spans=config.case.spans + config.buffers)
    spec = {"find": hex(goal), "avoid": [hex(item) for item in avoided],
            "chunk_size": chunk_size, "max_chunks": max_chunks,
            "instructions": instructions, "timeout_ms": timeout_ms,
            "stub_inputs": bool(stub_inputs)}
    report = {"version": 1, "target": {"name": config.case.name, "entry": hex(config.case.start),
                                       "stop_address": hex(config.case.end)},
              "find": hex(goal), "avoid": spec["avoid"], "status": "missing_state", "scope": scope,
              "fields": [], "symbolized": None, "discovery": None, "pins": None, "baseline": None,
              "replay": None, "differences": [], "replay_budget": _replay_budget(instructions, timeout_ms),
              **environment_notes(config)}
    if scope == "accessed":
        regions, stop = _accessed_regions(config, instructions, timeout_ms)
        spec["regions"] = [list(item) for item in regions]
        report["baseline"] = stop
        if stop.get("reason") not in {"returned", "range_end"}:
            report["warning"] = (f"基线运行以 {stop.get('reason')} 提前停下，访问范围可能不完整；"
                                 "需要完整覆盖时改用 scope=\"all\"。")
    try:
        found = invoke_discover(merged, spec, args=list(config.args), registers=config.registers,
                                stubs=stubs_to_json(config.stubs))
    except AngrTimeout as error:
        report["status"] = "budget_exhausted"
        report["detail"] = str(error)
        return report
    except (RuntimeError, ValueError) as error:
        text = str(error)
        if "缺少" in text or "快照" in text:
            report["detail"] = text
            return report
        raise
    report["discovery"] = found
    report["fields"] = found["fields"]
    report["candidate"] = found["candidate"]
    report["symbolized"] = found["symbolized"]
    report["pins"] = found.get("pins", {"count": 0, "events": []})
    if found["status"] in {"no_solution", "budget_exhausted", "blocked"}:
        report["status"] = found["status"]
        if found.get("detail"):
            report["detail"] = found["detail"]
        elif found["status"] == "budget_exhausted":
            report["detail"] = ("搜索在预算内没有走完：可以增大 instructions 或 timeout_ms，"
                                "或用 scope=\"accessed\" 只符号化基线运行访问过的内存。")
        return report
    if not found["fields"]:
        # The goal is reachable, but nothing in the captured memory decides it.
        report["status"] = "no_dependency"
        report["detail"] = ("目标可达，但路径约束不依赖任何捕获内存——该分支由寄存器、参数或常量决定，"
                            "换输入不会改变它。")
        if report["pins"]["count"]:
            report["detail"] += f"（搜索固定了 {report['pins']['count']} 次指针解引用，这些固定不计入字段。）"
        concretized = sum(1 for item in found.get("search", {}).get("stubs", []) if "symbolic_args" in item)
        if concretized:
            report["warning"] = (f"搜索时有 {concretized} 次桩调用把符号内存具体化，路径约束可能漏掉这些字节。"
                                 "读内存的桩（memcmp、strlen 等）保留内置 behavior 即可，搜索会自动换成 angr 过程模型；"
                                 "显式设为 angr 会让固定输入复跑用不上这个桩。")
        return report
    spans = (*config.case.spans, *config.buffers)
    memory_candidates = [item for item in found["candidate"] if item.get("kind") != "stub_input"]
    stub_candidates = [item for item in found["candidate"] if item.get("kind") == "stub_input"]
    writable = [item for item in memory_candidates
                if any(span.kind in ("buffer", "writable_data")
                       and span.start <= int(item["address"], 16)
                       and int(item["address"], 16) + item["size"] <= span.end for span in spans)]
    report["status"] = "discovered"
    if not writable and not stub_candidates:
        report["detail"] = "决定目标的内存全部是只读数据，无法通过输入改变。"
        return report
    prepared = _apply_inputs(config, [{"address": item["address"], "hex": item["hex"]} for item in writable])
    if stub_candidates:
        prepared = with_stubs(prepared, stubs_to_json(_stubs_with_candidates(config.stubs, stub_candidates)))
    limits = {"instructions": min(instructions, MAX_STEPS), "timeout_ms": min(timeout_ms, MAX_TIMEOUT_MS),
              "avoid": avoided}
    if goal == config.case.end:
        replay = verify_fixed_input(prepared, expect="range_end", **limits)
    else:
        replay = verify_fixed_input(replace(prepared, checkpoints={"success": goal}), expect="success", **limits)
    report["replay"] = replay
    report["differences"] = replay["differences"]
    report["status"] = "verified" if replay["status"] == "passed" else "candidate_pending"
    return report


def _branch_run(config: RunConfig, address: int, expected: int | None, instructions: int, timeout_ms: int,
                avoid=()) -> dict:
    """Run the configuration once and report which side the branch at address took.

    avoid lists addresses the run must not reach; reaching one leaves the branch unobserved.
    """
    session = Session(config.case, config.buffers, config.registers, args=config.args, stubs=config.stubs,
                      syscalls=config.syscalls)
    if expected is None:
        session.set_watched_branches([address])
    else:
        session.set_branch_assertions({address: expected})
    if avoid:
        # The range boundary is already terminal and cannot be a code breakpoint.
        session.configure([pc for pc in avoid if pc != config.case.end], [])
    result = session.run(instructions, timeout_ms, 0)
    observed = next((item for item in result["branches"] if item["address"] == hex(address)), None)
    return {"stop": result["stop"], "branches": result["branches"], "observed": observed}


def solve_branch(config: RunConfig, model: Model, address, *, other=None, stubs=None, syscalls=None) -> dict:
    """Solve the declared fields so that the branch at address takes its other side.

    A baseline run decides which side the branch takes now. The solver then looks for inputs
    that reach the other side without passing through the side the baseline took; branches
    before this one are not forced to match the baseline. Pass other to state the wanted side
    explicitly when the branch cannot be decoded.
    """
    from .angr_runner import AngrTimeout, invoke_path
    from .branches import branch_sides, other_side

    config = with_syscalls(with_stubs(config, stubs), syscalls)
    address = number(address)
    instructions = min(model.instructions, MAX_STEPS)
    timeout_ms = min(model.timeout_ms, MAX_TIMEOUT_MS)
    report = {"version": 1, "model": model.describe(),
              "target": {"name": config.case.name, "entry": hex(config.case.start),
                         "stop_address": hex(config.case.end)},
              "status": "missing_state", "branch": {"address": hex(address)}, "baseline": None,
              "solver": None, "diagnostics": None, "pins": None, "candidate": None, "replay": None,
              "differences": [], "replay_budget": _replay_budget(model.instructions, model.timeout_ms),
              **environment_notes(config)}
    baseline = _branch_run(config, address, None, instructions, timeout_ms)
    report["baseline"] = baseline
    if baseline["observed"] is None:
        report["status"] = "blocked"
        report["detail"] = "基线运行没有到达该分支，无法判断当前走的是哪一侧。"
        return report
    taken = int(baseline["observed"]["actual"], 16)
    report["branch"]["taken"] = hex(taken)
    sides = branch_sides(config.case, address)
    report["branch"]["sides"] = sides
    if other is None:
        if sides is None:
            report["status"] = "blocked"
            report["detail"] = "无法解码该分支的两侧，请显式给出另一侧地址。"
            return report
        other = other_side(sides, taken)
    other = number(other)
    if other == taken:
        report["status"] = "blocked"
        report["detail"] = "另一侧地址与当前走向相同。"
        return report
    report["branch"]["other"] = hex(other)
    request = model.request()
    request["find"] = hex(other)
    if other in model.avoid:
        report["status"] = "blocked"
        report["detail"] = f"目标分支 {other:#x} 同时被列为避开地址。"
        return report
    if taken not in model.avoid:
        request["avoid"].append(hex(taken))
    merged = replace(config.case, spans=config.case.spans + config.buffers)
    try:
        solved = invoke_path(merged, request, args=list(config.args), registers=config.registers,
                             stubs=stubs_to_json(config.stubs))
    except AngrTimeout as error:
        report["status"] = "budget_exhausted"
        report["detail"] = str(error)
        return report
    except (RuntimeError, ValueError) as error:
        text = str(error)
        if "缺少" in text or "快照" in text:
            report["detail"] = text
            return report
        raise
    report["solver"] = solved
    report["diagnostics"] = solved.get("diagnostics")
    report["pins"] = solved.get("pins", {"count": 0, "kinds": {}, "events": []})
    if solved["status"] in {"no_solution", "budget_exhausted", "blocked"}:
        report["status"] = solved["status"]
        return report
    inputs = solved.get("inputs") or []
    if not inputs:
        report["detail"] = "求解器没有返回可复跑的候选输入。"
        return report
    report["candidate"] = [{"name": item["name"], "address": item["address"], "hex": item["hex"]}
                           for item in inputs]
    replay = _branch_run(_apply_inputs(config, inputs), address, other, instructions, timeout_ms,
                         avoid=[number(item) for item in request["avoid"]])
    report["replay"] = replay
    if replay["observed"] is not None and replay["observed"]["matched"]:
        report["status"] = "verified"
    elif replay["observed"] is None and replay["stop"]["reason"] == "breakpoint":
        report["status"] = "candidate_pending"
        report["differences"] = [{"field": "avoid", "expected": "not reached", "actual": replay["stop"]["pc"]}]
    else:
        report["status"] = "candidate_pending"
        report["differences"] = [{"field": "branch", "address": hex(address), "expected": hex(other),
                                  "actual": None if replay["observed"] is None else replay["observed"]["actual"]}]
    return report
