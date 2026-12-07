"""Describe why a concrete emulation run stopped, independently of its trace."""


RESUMABLE_STOPS = frozenset({"breakpoint", "instruction_limit", "timeout"})
TERMINAL_STOPS = frozenset({"returned", "range_end"})
ENGINE_FAILURES = frozenset({"engine_error", "engine_stop", "execution_error"})
STOP_EVIDENCE = {"outside_code": "outside_capture", "unmodeled_system_call": "system_call"}


def summarize_stop(result: dict, *, last_dispatched_pc: str | None = None, can_resume: bool = False) -> dict:
    """Give clients the stop location and the value of the ABI return register."""
    reason = result["reason"]
    pc = result.get("pc")
    detail = result.get("detail", {})
    if reason in TERMINAL_STOPS:
        status = reason
    elif can_resume:
        status = "paused"
    elif reason in ENGINE_FAILURES:
        status = "error"
    else:
        status = "blocked"

    instruction_pc = detail.get("pc", pc)
    if reason in {"returned", "outside_code"} and last_dispatched_pc is not None:
        instruction_pc = last_dispatched_pc
    register = result.get("return_register")
    register_value = result.get("return_value")
    stop = {
        "status": status,
        "reason": reason,
        "pc": pc,
        "instruction_pc": instruction_pc,
        "last_dispatched_pc": last_dispatched_pc,
        "can_resume": can_resume,
        "return_value": register_value if reason == "returned" else None,
        "return_register_at_stop": {"name": register, "value": register_value} if register else None,
    }
    if reason == "outside_code":
        stop["target_pc"] = detail.get("address", pc)
    if "import" in detail:
        stop["import"] = detail["import"]
    if reason in {"stub_error", "stub_limit"}:
        stop["stub"] = {key: detail.get(key) for key in ("address", "name", "error")}
    if reason == "memory_fault":
        stop["memory"] = {key: detail.get(key) for key in ("access", "address", "size")}
    evidence_kind = detail.get("evidence_kind") or STOP_EVIDENCE.get(reason)
    if evidence_kind:
        stop["evidence"] = {"kind": evidence_kind, "source": "execution"}
    if reason == "breakpoint" and "checkpoint" in detail:
        stop["checkpoint"] = detail["checkpoint"]
    if "error" in detail:
        stop["error"] = detail["error"]
    if detail.get("not_run"):
        stop["not_run"] = True
    return stop
