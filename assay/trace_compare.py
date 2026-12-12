"""Compare two explicitly shared register traces up to the first observed difference."""

from collections import deque
from typing import TypedDict

from .case import MAX_ADDRESS
from .trace_observations import PageObservations, register_delta
from .trace_query import MAX_LIMIT, query_trace


MAX_COMPARE_ROWS = 1024
MAX_PAGES_PER_TRACE = 8
# A row the engine could not confirm cannot prove that two runs took different paths.
INCONCLUSIVE_REASONS = frozenset({"incomplete_instruction", "unconfirmed_instruction"})


class TraceCompareContinuation(TypedDict):
    first_sequence: int
    left_cursor: int | None
    right_cursor: int | None
    left_trace_id: str
    right_trace_id: str
    address_mode: str
    register: str | None


class _PageBudgetReached(Exception):
    pass


class _TraceRows:
    def __init__(self, trace_id, cursor, page_limit):
        self.trace_id = trace_id
        self.summary = query_trace(trace_id, limit=0)["summary"]
        self.page_limit = page_limit
        self.pages = 0
        self.page_cursor = cursor
        self.next_cursor = cursor
        self.rows = deque()

    def peek(self, sequence):
        while not self.rows:
            if (self.pages and self.next_cursor is None) or sequence > self.summary["total"]:
                return None
            if self.pages == MAX_PAGES_PER_TRACE:
                raise _PageBudgetReached
            self.page_cursor = self.next_cursor
            page = query_trace(self.trace_id, cursor=self.page_cursor, limit=self.page_limit,
                               first_sequence=sequence)
            self.pages += 1
            self.next_cursor = page["next_cursor"]
            self.rows.extend(page["rows"])
        return self.rows[0]

    def checkpoint(self):
        # Retain the start of a partially consumed page. The next sequence skips its compared rows.
        return self.page_cursor if self.rows or self.next_cursor is None else self.next_cursor


def _continuation(value, scope):
    if value is None:
        return {"first_sequence": 1, "left_cursor": None, "right_cursor": None}
    keys = {"first_sequence", "left_cursor", "right_cursor", *scope}
    if not isinstance(value, dict) or value.keys() != keys or any(
        value[name] != expected for name, expected in scope.items()
    ):
        raise ValueError("Continuation does not match this trace comparison. Restart without a continuation.")
    sequence = value["first_sequence"]
    if type(sequence) is not int or not 1 <= sequence <= MAX_ADDRESS:
        raise ValueError("Continuation sequence must be a positive trace sequence")
    for side in ("left_cursor", "right_cursor"):
        cursor = value[side]
        if cursor is not None and (type(cursor) is not int or not 0 <= cursor <= MAX_ADDRESS):
            raise ValueError("Invalid trace comparison cursor")
    return value


def _next_address(row, summary, base):
    stop = summary["stop"]
    if (stop["reason"] == "returned" and row["sequence"] == summary["total"]
            and row["next_pc"] == stop["pc"]):
        return None  # The emulated return sentinel is not an instruction in the compared scope.
    return int(row["next_pc"], 16) - base


def _row_difference(left, right, left_summary, right_summary, left_base, right_base, register):
    if int(left["address"], 16) - left_base != int(right["address"], 16) - right_base:
        return "instruction_address"
    if left["size"] != right["size"]:
        return "instruction_size"
    if "unconfirmed" in (left["status"], right["status"]):
        # A budget, pause or engine stop can leave the last dispatched instruction unconfirmed.
        # The two runs may still agree; the shorter recording only shows less.
        return "unconfirmed_instruction"
    if left["status"] != right["status"]:
        return "instruction_status"
    if left["status"] != "completed":
        return "incomplete_instruction"
    if _next_address(left, left_summary, left_base) != _next_address(right, right_summary, right_base):
        return "next_pc"
    if register is not None and register_delta(left, register) != register_delta(right, register):
        return "register_change"
    return None


def _code_layout(case, address_mode):
    base = int(case["start"], 16) if address_mode == "relative" else 0
    ranges = {(int(item["start"], 16) - base, int(item["end"], 16) - base): item["sha256"]
              for item in case["code_ranges"]}
    if len(ranges) != len(case["code_ranges"]):
        return None
    coverage = []
    for start, end in sorted(ranges):
        if coverage and start < coverage[-1][1]:
            return None
        if coverage and start == coverage[-1][1]:
            coverage[-1] = coverage[-1][0], end
        else:
            coverage.append((start, end))
    return coverage, ranges


def _code_evidence(left, right, address_mode):
    if not left["code_ranges"] or not right["code_ranges"]:
        return {"status": "unknown", "reason": "missing_code_ranges"}
    layouts = [_code_layout(case, address_mode) for case in (left, right)]
    if any(layout is None for layout in layouts):
        return {"status": "unknown", "reason": "overlapping_code_ranges"}
    (left_coverage, left_hashes), (right_coverage, right_hashes) = layouts
    if left_coverage != right_coverage:
        return {"status": "different", "reason": "captured_code_coverage"}
    for span in left_hashes.keys() & right_hashes.keys():
        a, b = left_hashes[span], right_hashes[span]
        if a is not None and b is not None and a != b:
            return {"status": "different", "reason": "code_fingerprints"}
    if left_hashes.keys() != right_hashes.keys():
        return {"status": "unknown", "reason": "different_range_partition"}
    if None in left_hashes.values() or None in right_hashes.values():
        return {"status": "unknown", "reason": "missing_code_fingerprints"}
    return {"status": "equal", "reason": "code_fingerprints_match"}


def _observed_return(summary):
    stop = summary["stop"]
    value = stop.get("return_value")
    if stop["reason"] == stop.get("status") == "returned" and value is not None:
        return hex(int(value, 16))
    return None


def _finish(result, status, reason, **details):
    left, right = (result[side]["summary"] for side in ("left", "right"))
    returns = {"left": _observed_return(left), "right": _observed_return(right)}
    flow = {"status": "unknown", "reason": reason}
    if reason == "recorded_rows_match":
        if result["compared"]:
            flow = {"status": "equal", "reason": reason}
        else:
            flow["reason"] = "no_rows_compared"
    elif reason in ("instruction_address", "instruction_size", "next_pc", "recorded_length"):
        flow["status"] = "different"
    if reason == "incompatible_target":
        code = {"status": "unknown", "reason": reason}
        return_value = {"status": "unknown", "reason": reason}
    else:
        code = _code_evidence(left["case"], right["case"], result["address_mode"])
        if None in returns.values():
            return_value = {"status": "unknown", "reason": "missing_observed_return"}
        elif returns["left"] != returns["right"]:
            return_value = {"status": "different", "reason": "returned_values"}
        else:
            return_value = {"status": "equal", "reason": "returned_values_match"}
    return {**result, "status": status, "reason": reason, **details,
            "evidence": {"control_flow": flow, "code": code, "return_value": {**return_value, **returns}}}


def compare_traces(left_trace_id: str, right_trace_id: str, *, address_mode: str = "relative",
                   register: str | None = None, max_rows: int = 512,
                   continuation: TraceCompareContinuation | None = None) -> dict:
    """Compare corresponding records through the first difference or the current work bound."""
    if address_mode not in ("relative", "absolute"):
        raise ValueError("Address mode must be relative or absolute")
    if type(max_rows) is not int or not 1 <= max_rows <= MAX_COMPARE_ROWS:
        raise ValueError(f"Compare between 1 and {MAX_COMPARE_ROWS} rows per call")
    if register is not None:
        if not isinstance(register, str) or not register or len(register) > 16:
            raise ValueError("Invalid register name")
        register = register.lower()
    scope = {"left_trace_id": left_trace_id, "right_trace_id": right_trace_id,
             "address_mode": address_mode, "register": register}
    resume = _continuation(continuation, scope)
    first = resume["first_sequence"]
    page_limit = min(MAX_LIMIT, max_rows)
    left = _TraceRows(left_trace_id, resume["left_cursor"], page_limit)
    right = _TraceRows(right_trace_id, resume["right_cursor"], page_limit)
    left_case, right_case = left.summary["case"], right.summary["case"]
    result = {"address_mode": address_mode, "register": register, "first_sequence": first, "compared": 0,
              "left": {"trace_id": left_trace_id, "summary": left.summary},
              "right": {"trace_id": right_trace_id, "summary": right.summary}}
    if (left_case["arch"], left_case["abi"]) != (right_case["arch"], right_case["abi"]):
        return _finish(result, "inconclusive", "incompatible_target")
    if register is not None:
        for side, trace in (("left", left), ("right", right)):
            if register not in trace.summary["register_names"]:
                raise ValueError(f"Register {register} was not recorded in the {side} trace")
    left_base = int(left_case["start"], 16) if address_mode == "relative" else 0
    right_base = int(right_case["start"], 16) if address_mode == "relative" else 0
    observations = PageObservations(left.summary, right.summary, first)
    result["observations"] = observations.items

    while True:
        sequence = first + result["compared"]
        try:
            left_row = left.peek(sequence)
            right_row = right.peek(sequence)
        except _PageBudgetReached:
            break
        difference = {"sequence": sequence, "left": left_row, "right": right_row}
        if any(row["sequence"] != sequence if row is not None else sequence <= trace.summary["total"]
               for row, trace in ((left_row, left), (right_row, right))):
            return _finish(result, "inconclusive", "missing_rows", difference=difference)
        if left_row is None and right_row is None:
            if left.summary["stop"]["reason"] != right.summary["stop"]["reason"]:
                return _finish(result, "diverged", "stop_reason")
            return _finish(result, "equal", "recorded_rows_match")
        if left_row is None or right_row is None:
            shorter = left if left_row is None else right
            if shorter.summary["stop"]["reason"] not in ("returned", "range_end"):
                return _finish(result, "inconclusive", "shorter_trace_incomplete", difference=difference)
            return _finish(result, "diverged", "recorded_length", difference=difference)
        if result["compared"] == max_rows:
            break
        reason = _row_difference(left_row, right_row, left.summary, right.summary,
                                 left_base, right_base, register)
        if reason in (None, "next_pc", "register_change"):
            observations.observe(left_row, right_row)
        if reason is not None:
            status = "inconclusive" if reason in INCONCLUSIVE_REASONS else "diverged"
            return _finish(result, status, reason, difference=difference)
        left.rows.popleft()
        right.rows.popleft()
        result["compared"] += 1

    return _finish(result, "partial", "comparison_limit",
                   continuation={"first_sequence": sequence, "left_cursor": left.checkpoint(),
                                 "right_cursor": right.checkpoint(), **scope})
