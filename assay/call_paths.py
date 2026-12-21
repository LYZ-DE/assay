"""Bounded, path-sensitive recovery of x64 integer call arguments."""

from dataclasses import dataclass
from functools import lru_cache

from .call_inputs import argument_rows, decode_write, evaluate_writes
from .call_stack import recover_stack_buffers


MAX_PATHS = 8
MAX_SETUP = 32


@dataclass(frozen=True)
class _Path:
    writes: tuple
    via: tuple[int, ...]
    stop: str


def _branch(pc, raw, target):
    """Accept only a matching direct jump or a conditional fallthrough."""
    if not raw:
        return False
    end = pc + len(raw)
    short = len(raw) == 2 and (raw[0] == 0xeb or 0x70 <= raw[0] <= 0x7f)
    near = len(raw) == 5 and raw[0] == 0xe9
    conditional = len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f
    if not (short or near or conditional):
        return False
    displacement = int.from_bytes(raw[-1:] if short else raw[-4:], "little", signed=True)
    return target == end + displacement or (target == end and raw[0] not in (0xeb, 0xe9))


def _flags_only(raw):
    # IDA supplies whole instructions. CMP and TEST do not write registers or memory.
    data = raw[1:] if raw[:1] == b"\x66" else raw
    if data and 0x40 <= data[0] <= 0x4f:
        data = data[1:]
    if len(data) < 2:
        return False
    op, group = data[0], data[1] & 0x38
    return (0x38 <= op <= 0x3d or op in (0x84, 0x85, 0xa8, 0xa9)
            or (op in (0x80, 0x81, 0x83) and group == 0x38)
            or (op in (0xf6, 0xf7) and group == 0))


def _walk(call_site, incoming):
    """When a fork exceeds the budget, stop before the fork, never drop a sibling."""
    edges = lru_cache(maxsize=None)(incoming)
    remaining = MAX_PATHS - 1
    shared = None

    def visit(pc, seen, writes, via):
        nonlocal remaining, shared
        if len(seen) >= MAX_SETUP:
            yield _Path(writes, via, "instruction_limit")
            return
        preds = edges(pc)
        if not preds:
            yield _Path(writes, via, "boundary")
            return
        if len(preds) - 1 > remaining:
            yield _Path(writes, via, "path_limit")
            return
        if len(preds) > 1:
            remaining -= len(preds) - 1
            if shared is None:
                shared = writes
        for prev, raw in preds:
            route = via + (prev,) if len(preds) > 1 else via
            if prev == pc or prev in seen:
                yield _Path(writes, route, "cycle")
                continue
            if _branch(prev, raw, pc):
                yield from visit(prev, seen | {pc}, writes, route)
                continue
            if not raw or prev + len(raw) != pc:
                yield _Path(writes, route, "unknown_edge")
                continue
            updated = writes
            if raw != b"\x90" and not _flags_only(raw):
                write = decode_write(prev, raw)
                if write is None or write.destination == "rsp":
                    yield _Path(writes, route, "unsupported")
                    continue
                updated = writes + ((prev, write),)
            yield from visit(prev, seen | {pc}, updated, route)

    paths = list(visit(call_site, set(), (), ()))
    return paths, shared


def _merge_integer(row, variants):
    values = {v.get("value") for v in variants}
    if values == {None}:
        return
    if len(values) == 1:
        row.pop("reason", None)
        row["value"] = variants[0]["value"]
        if all(v["sources"] == variants[0]["sources"] for v in variants):
            row["sources"] = variants[0]["sources"]
            return
    else:
        row["reason"] = "部分路径未确认参数" if None in values else "不同路径的参数值不一致"
    row["path_values"] = [
        {"path": i, **{key: v[key] for key in ("value", "sources", "reason") if key in v}}
        for i, v in enumerate(variants, 1)
    ]


def recover_paths(abi, parameters, call_site, incoming, *, stack_array=None):
    """Merge integers after ABI narrowing. Copy pointer data only from the shared suffix."""
    paths, shared = _walk(call_site, incoming)
    known, stack = evaluate_writes(paths[0].writes if shared is None else shared)
    rows = argument_rows(abi, parameters, known)
    if shared is not None:
        alternatives = [argument_rows(abi, parameters, evaluate_writes(p.writes)[0]) for p in paths]
        for index, (param, row) in enumerate(zip(parameters, rows)):
            if not param.is_pointer and "value" not in row:
                _merge_integer(row, [items[index] for items in alternatives])
    recover_stack_buffers(rows, parameters, stack, stack_array)
    details = [{"path": i, "via": [hex(pc) for pc in path.via], "stop": path.stop}
               for i, path in enumerate(paths, 1)]
    return rows, details
