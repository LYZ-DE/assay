"""Run explicit regression test vectors against one captured function or range."""

import re
from collections.abc import Sequence
from time import monotonic

from .case import Case, number
from .stop_info import summarize_stop


MAX_TESTS = 16
MAX_NAME_LENGTH = 120
MAX_SUITE_TIME_MS = 12_000
TERMINAL_REASONS = ("returned", "range_end")


def _require_object(value, fields, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    unknown = value.keys() - fields
    if unknown:
        raise ValueError(f"Unknown field in {label}: {next(iter(unknown))!r}")


def _hex_value(value, label):
    try:
        return hex(number(value))
    except ValueError as error:
        raise ValueError(f"{label}: {error}") from error


def _normalize_expect(raw, label):
    _require_object(raw, {"reason", "return_value", "registers"}, label)
    reason = raw.get("reason")
    if reason not in TERMINAL_REASONS:
        raise ValueError(f"{label}.reason must be returned or range_end")
    expect = {"reason": reason}
    if "return_value" in raw:
        if reason != "returned":
            raise ValueError(f"{label}.return_value requires reason returned")
        expect["return_value"] = _hex_value(raw["return_value"], f"{label}.return_value")

    registers = raw.get("registers", {})
    if not isinstance(registers, dict) or len(registers) > 64:
        raise ValueError(f"{label}.registers must map at most 64 register names to expected values")
    if registers:
        expect["registers"] = {}
    for name, value in registers.items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,15}", name):
            raise ValueError(f"Invalid register name in {label}: {name!r}")
        key = name.lower()
        if key in expect["registers"]:
            raise ValueError(f"Duplicate register in {label}: {key}")
        expect["registers"][key] = _hex_value(value, f"{label}.registers.{key}")
    return expect


def normalize_suite(suite: dict, *, default_args: Sequence[int | str] = ()) -> dict:
    """Validate a versioned suite and return a canonical JSON-compatible copy."""
    from .angr_backend import MAX_ARGS

    _require_object(suite, {"version", "tests"}, "suite")
    if type(suite.get("version")) is not int or suite["version"] != 1:
        raise ValueError("Unsupported test suite version")
    tests = suite.get("tests")
    if not isinstance(tests, list) or not 1 <= len(tests) <= MAX_TESTS:
        raise ValueError(f"Use 1–{MAX_TESTS} tests per suite")

    normalized = []
    seen = set()
    for index, test in enumerate(tests, 1):
        label = f"Test {index}"
        _require_object(test, {"name", "args", "expect"}, label)
        name = test.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= MAX_NAME_LENGTH:
            raise ValueError(f"{label} needs a name of 1–{MAX_NAME_LENGTH} characters")
        name = name.strip()
        if name in seen:
            raise ValueError(f"Duplicate test name: {name}")
        seen.add(name)
        args = test.get("args", list(default_args))
        if not isinstance(args, list) or len(args) > MAX_ARGS:
            raise ValueError(f"{label}.args must be a list of at most {MAX_ARGS} integers")
        normalized.append({
            "name": name,
            "args": [_hex_value(value, f"{label}.args[{i}]") for i, value in enumerate(args)],
            "expect": _normalize_expect(test.get("expect"), f"{label}.expect"),
        })
    return {"version": 1, "tests": normalized}


def _evaluate(test, result):
    expected = test["expect"]
    wanted_registers = expected.get("registers", {})
    values = result.get("registers", {})
    reason = result["reason"]
    actual = {
        "reason": reason,
        "pc": result.get("pc"),
        "instructions_dispatched": result.get("instructions_dispatched", 0),
        "detail": result.get("detail", {}),
        "return_value": result.get("return_value") if reason == "returned" else None,
        "registers": {name: values.get(name) for name in wanted_registers},
        "stop": result["stop"] if "stop" in result else summarize_stop(result),
    }
    differences = []
    if reason != expected["reason"]:
        differences.append({"field": "reason", "expected": expected["reason"], "actual": reason})
    else:
        if "return_value" in expected and actual["return_value"] != expected["return_value"]:
            differences.append({"field": "return_value", "expected": expected["return_value"],
                                "actual": actual["return_value"]})
        for name, value in wanted_registers.items():
            if actual["registers"][name] != value:
                differences.append({"field": f"registers.{name}", "expected": value,
                                    "actual": actual["registers"][name]})
    status = "blocked" if reason not in TERMINAL_REASONS else ("failed" if differences else "passed")
    return {"name": test["name"], "status": status, "actual": actual, "expected": expected,
            "differences": differences}


def run_suite(case: Case, suite: dict, *, instructions: int = 1024, timeout_ms: int = 1500,
              registers: dict[str, int | str] | None = None, stubs=()) -> dict:
    """Run one fresh concrete state per vector and compare its observed terminal state."""
    from .angr_backend import ARCHITECTURES, CALL_CONVENTIONS, MAX_INSTRUCTIONS, MAX_TIMEOUT_MS, run

    normalized = normalize_suite(suite)
    if (case.arch, case.abi) not in CALL_CONVENTIONS:
        raise ValueError(f"Unsupported architecture or ABI: {case.arch}/{case.abi}")
    if type(instructions) is not int or not 1 <= instructions <= MAX_INSTRUCTIONS:
        raise ValueError(f"Use 1–{MAX_INSTRUCTIONS} instructions per test")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise ValueError(f"Use 1–{MAX_TIMEOUT_MS} ms per test")

    supported_registers = set(ARCHITECTURES[case.arch][-1].split())
    for test in normalized["tests"]:
        unsupported = test["expect"].get("registers", {}).keys() - supported_registers
        if unsupported:
            raise ValueError(f"Unknown register for {case.arch} in {test['name']!r}: {sorted(unsupported)[0]}")

    deadline = monotonic() + MAX_SUITE_TIME_MS / 1000
    counts = {"passed": 0, "failed": 0, "blocked": 0}
    results = []
    overrides = {name.lower() for name in registers or {}}
    for test in normalized["tests"]:
        remaining_ms = int((deadline - monotonic()) * 1000)
        if remaining_ms < 1:
            result = {"reason": "suite_timeout", "detail": {"not_run": True}}
        else:
            try:
                args = test["args"]
                if overrides and args:
                    from angr import calling_conventions

                    convention = CALL_CONVENTIONS[case.arch, case.abi]
                    used = getattr(calling_conventions, convention).ARG_REGS[:len(args)]
                    if conflicts := sorted(overrides.intersection(used)):
                        raise ValueError(f"Initial register overrides conflict with arguments: {', '.join(conflicts)}")
                result = run(case, args=args, registers=registers, instructions=instructions,
                             timeout_ms=min(timeout_ms, remaining_ms), stubs=stubs)
            except (ImportError, RuntimeError, ValueError) as error:
                result = {"reason": "execution_error", "detail": {"error": str(error)}}
        evaluated = _evaluate(test, result)
        counts[evaluated["status"]] += 1
        results.append(evaluated)

    return {"backend": "angr", "target": {"name": case.name, "arch": case.arch, "abi": case.abi,
                                           "start": hex(case.start), "end": hex(case.end)},
            "counts": counts, "tests": results}
