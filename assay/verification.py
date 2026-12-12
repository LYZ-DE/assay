"""Verify explicit fixed inputs against a captured function or instruction range."""

from dataclasses import replace

from .case import call_buffer, number
from .engine import ARCHITECTURES, MAX_STEPS, MAX_TIMEOUT_MS, Session
from .execution_context import describe_session_setup
from .run_config import RunConfig
from .stop_info import TERMINAL_STOPS


OUTCOMES = TERMINAL_STOPS | {"success", "failure"}
MAX_OUTPUTS = 8
MAX_AVOID = 64
MAX_OUTPUT_SIZE = 256
MAX_BATCH_CASES = 16
DEFAULT_BATCH_INSTRUCTIONS = 20_000
VERIFICATION_STATUSES = ("passed", "failed", "blocked", "budget_exhausted")


def snapshot_config(session: Session) -> RunConfig:
    """Capture original inputs without retaining the guest's current state."""
    registers = {name: number(value) for name, value in session.initial_regs.items()}
    return RunConfig(session.case, session.initial_args, registers, tuple(session.extra),
                     signature=None, checkpoints=session.checkpoints, stubs=session.stubs,
                     syscalls=session.syscalls)


def _output_requests(config: RunConfig, outputs: list[dict] | None) -> list[dict]:
    if outputs is None:
        return []
    if not isinstance(outputs, list) or len(outputs) > MAX_OUTPUTS:
        raise ValueError(f"可读取最多 {MAX_OUTPUTS} 个输出区间。")
    requests = []
    for item in outputs:
        if not isinstance(item, dict) or not {"address", "size"} <= item.keys() <= {"address", "size", "expected_hex"}:
            raise ValueError("输出区间需要地址和大小，可选填写预期字节。")
        address, size = number(item["address"]), item["size"]
        if type(size) is not int or not 1 <= size <= MAX_OUTPUT_SIZE:
            raise ValueError(f"每个输出区间可读取 1 至 {MAX_OUTPUT_SIZE} 字节。")
        if not any(span.kind == "buffer" and span.start <= address and address + size <= span.end
                   for span in config.buffers):
            raise ValueError(f"输出区间 {address:#x} 至 {address + size:#x} 须位于已配置的同一缓冲区。")
        expected = None
        if "expected_hex" in item:
            data = call_buffer(item["expected_hex"], None, MAX_OUTPUT_SIZE)
            if len(data) != size:
                raise ValueError("预期字节的长度须与读取大小一致。")
            expected = data.hex()
        requests.append({"address": address, "size": size, "expected_hex": expected})
    return requests


def _expected_return(config: RunConfig, expect: str, expected_return: int | str | None) -> str | None:
    if not isinstance(expect, str) or expect not in OUTCOMES:
        raise ValueError("请选择成功分支、失败分支、函数返回或选区末尾。")
    if expect in {"success", "failure"} and expect not in config.checkpoints:
        raise ValueError("请先在运行参数中设置相应的分支判断点。")
    if expected_return is not None and expect != "returned":
        raise ValueError("请在期望函数返回时填写预期返回值。")
    return hex(number(expected_return)) if expected_return is not None else None


def replay_exclusions(case, avoid, goal=None) -> list[int]:
    """Validate exclusions before starting a search or its independent replay."""
    addresses = list(dict.fromkeys(number(item) for item in avoid or ()))
    if len(addresses) > MAX_AVOID:
        raise ValueError(f"避开地址最多 {MAX_AVOID} 个。")
    if goal in addresses:
        raise ValueError("目标地址同时出现在避开地址中。")
    for address in addresses:
        if not any(span.kind == "code" and span.start <= address < span.end for span in case.spans):
            raise ValueError(f"避开地址 {address:#x} 不在已捕获代码中。")
    return addresses


def verify_fixed_input(config: RunConfig, *, expect: str, expected_return: int | str | None = None,
                       outputs: list[dict] | None = None, instructions: int = 10_000,
                       timeout_ms: int = 250, avoid=()) -> dict:
    """Replay fixed initial inputs and check one outcome and optional output bytes.

    avoid lists instruction addresses the run must not reach. Reaching one fails the replay even
    when the expected outcome would have followed, so a path condition that forbids an address
    is checked by the replay itself and not only by the solver that produced the inputs.
    """
    wanted_return = _expected_return(config, expect, expected_return)
    if (type(instructions) is not int or not 1 <= instructions <= MAX_STEPS
            or type(timeout_ms) is not int or not 1 <= timeout_ms <= MAX_TIMEOUT_MS):
        raise ValueError(f"执行预算须为 1 至 {MAX_STEPS} 条指令、1 至 {MAX_TIMEOUT_MS} 毫秒。")
    requests = _output_requests(config, outputs)
    goal = config.case.end if expect == "range_end" else config.checkpoints.get(expect)
    avoided = replay_exclusions(config.case, avoid, goal)

    replay = Session(config.case, config.buffers, config.registers, args=config.args, stubs=config.stubs,
                     syscalls=config.syscalls)
    if expect in {"success", "failure"}:
        replay.set_checkpoints(config.checkpoints)
    if avoided:
        replay.configure(avoided, [])
    raw = replay.run(instructions, timeout_ms, trace_limit=0)
    stop = raw["stop"]
    reason = stop["reason"]
    observed = reason if reason in TERMINAL_STOPS else stop.get("checkpoint", {}).get("kind")
    report = {"version": 1, "target": {"name": config.case.name, "entry": hex(config.case.start)},
              "expect": {"outcome": expect, "return_value": wanted_return}, "observed": observed,
              "initial_setup": describe_session_setup(replay),
              "stop": stop, "instructions_dispatched": raw["instructions_dispatched"], "outputs": [], "differences": []}
    if reason == "breakpoint" and replay.pc in avoided:
        report["observed"] = "avoided"
        report["differences"].append({"field": "avoid", "expected": "not reached", "actual": hex(replay.pc)})
        report["status"] = "failed"
        return report
    if observed is None:
        report["status"] = "budget_exhausted" if reason in {"timeout", "instruction_limit"} else "blocked"
        return report

    differences = report["differences"]
    if observed != expect:
        differences.append({"field": "outcome", "expected": expect, "actual": observed})
    elif wanted_return is not None and stop["return_value"] != wanted_return:
        differences.append({"field": "return_value", "expected": wanted_return, "actual": stop["return_value"]})
    for output in requests:
        address, size, expected = output["address"], output["size"], output["expected_hex"]
        actual = replay.read(address, size).hex()
        match = None if expected is None else expected == actual
        report["outputs"].append({"address": hex(address), "size": size, "actual_hex": actual,
                                  "expected_hex": expected, "match": match})
        if match is False:
            differences.append({"field": "output", "address": hex(address), "expected": expected, "actual": actual})
    report["status"] = "failed" if differences else "passed"
    return report


def _buffer_inputs(value, buffers):
    if not isinstance(value, list) or len(value) > len(buffers):
        raise ValueError("每个已配置缓冲区最多填写一组输入字节。")
    seen = set()
    result = []
    for item in value:
        if not isinstance(item, dict) or item.keys() != {"address", "data_hex"}:
            raise ValueError("输入缓冲区需要起始地址和初始字节。")
        address = number(item["address"])
        if address not in buffers or address in seen:
            raise ValueError(f"{address:#x} 须是已配置且未重复的缓冲区起始地址。")
        seen.add(address)
        data = call_buffer(item["data_hex"], None, len(buffers[address].data))
        result.append({"address": hex(address), "data_hex": data.hex()})
    return result


def _batch_outputs(config, value, buffers):
    if isinstance(value, list):
        value = [dict(item, size=len(call_buffer(item["expected_hex"], None, MAX_OUTPUT_SIZE)))
                 if isinstance(item, dict) and "size" not in item and "expected_hex" in item else item
                 for item in value]
    outputs = _output_requests(config, value)
    addresses = [output["address"] for output in outputs]
    if len(set(addresses)) != len(addresses) or any(address not in buffers for address in addresses):
        raise ValueError("每个已配置缓冲区最多填写一组从起始地址读取的输出。")
    return [{**{key: value for key, value in output.items() if value is not None},
             "address": hex(output["address"])} for output in outputs]


def normalize_batch_cases(config: RunConfig, cases: list[dict]) -> list[dict]:
    """Validate a batch against the captured parameters and produce portable JSON values."""
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_BATCH_CASES:
        raise ValueError(f"请填写 1 至 {MAX_BATCH_CASES} 组用例。")
    buffers = {span.start: span for span in config.buffers}
    word_limit = 1 << ARCHITECTURES[config.case.arch].bits
    normalized = []
    for index, raw in enumerate(cases, 1):
        try:
            if (not isinstance(raw, dict) or not {"name", "expect"} <= raw.keys()
                    or raw.keys() - {"name", "expect", "args", "inputs", "expected_return", "outputs"}):
                raise ValueError("用例需要名称和预期停止方式。")
            name = raw["name"]
            if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
                raise ValueError("名称须包含 1 至 80 个字符。")
            expect = raw["expect"]
            item = {"name": name.strip(), "expect": expect}
            ret = _expected_return(config, expect, raw.get("expected_return"))
            if ret is not None:
                item["expected_return"] = ret
            args = raw.get("args", [])
            if not isinstance(args, list) or len(args) > len(config.args):
                raise ValueError("参数值须按顺序填写，并对应运行配置已有的参数。")
            words = [None if value is None else number(value) for value in args]
            if any(value is not None and value >= word_limit for value in words):
                raise ValueError("参数值超出客体机器字宽度。")
            if words:
                item["args"] = [None if value is None else hex(value) for value in words]
            inputs = _buffer_inputs(raw.get("inputs", []), buffers)
            if inputs:
                item["inputs"] = inputs
            outputs = _batch_outputs(config, raw.get("outputs"), buffers)
            if outputs:
                item["outputs"] = outputs
        except (TypeError, ValueError) as error:
            raise ValueError(f"第 {index} 组用例。{error}") from error
        normalized.append(item)
    return normalized


def verify_batch(config: RunConfig, cases: list[dict], *, instructions: int = DEFAULT_BATCH_INSTRUCTIONS,
                 timeout_ms: int = 250) -> dict:
    """Replay each named case with its explicit parameter and byte overrides."""
    cases = normalize_batch_cases(config, cases)
    counts = dict.fromkeys(VERIFICATION_STATUSES, 0)
    reports = []
    for case in cases:
        args = list(config.args)
        for index, value in enumerate(case.get("args", ())):
            if value is not None:
                args[index] = number(value)
        inputs = {number(item["address"]): bytes.fromhex(item["data_hex"]) for item in case.get("inputs", ())}
        buffers = tuple(replace(span, data=inputs[span.start] + span.data[len(inputs[span.start]):])
                        if span.start in inputs else span for span in config.buffers)
        prepared = replace(config, args=tuple(args), buffers=buffers)
        report = verify_fixed_input(prepared, expect=case["expect"], expected_return=case.get("expected_return"),
                                    outputs=case.get("outputs"), instructions=instructions, timeout_ms=timeout_ms)
        for argument, override in zip(report["initial_setup"]["arguments"], case.get("args", ())):
            if override is not None:
                argument["value_source"] = "case_override"
        for buffer in report["initial_setup"]["buffers"]:
            if prefix := inputs.get(number(buffer["address"])):
                buffer["overridden_prefix_size"] = len(prefix)
        counts[report["status"]] += 1
        reports.append({"name": case["name"], **report})
    return {"version": 1, "target": reports[0]["target"], "counts": counts, "cases": reports}
