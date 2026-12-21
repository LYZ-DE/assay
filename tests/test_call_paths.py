"""Call setup across both arms of a Win64 branch, with the CALL at the join."""

from types import SimpleNamespace

import pytest

from assay.call_paths import MAX_PATHS, recover_paths


INTS = [SimpleNamespace(name=f"a{i}", bits=32, signed=False, is_pointer=False) for i in range(1, 7)]


def diamond(right):
    # test ecx,ecx / je right. The setup for r8d, r9d and [rsp+32] dominates the split.
    left = "b903000000 ba07000000 c744242813000000"
    start = 0x1000
    listing = ("41b90d000000 c744242011000000 41b80b000000 85c9 7414 "
               + left + " eb12 " + right + " ba07000000 c744242813000000")
    edges = {}
    pc = start
    for item in listing.split():
        raw = bytes.fromhex(item)
        end = pc + len(raw)
        if raw[0] in (0x74, 0xeb):
            edges.setdefault(end + raw[1], []).append((pc, raw))
        if raw[0] != 0xeb:
            edges.setdefault(end, []).append((pc, raw))
        pc = end
    return pc, edges


def recover(pc, edges, params=INTS):
    return recover_paths("win64", params, pc, lambda ea: edges.get(ea, []))


@pytest.mark.parametrize(("right", "expected"), [
    ("b903000000", ["0x3", "0x3"]),
    ("b909000000", ["0x3", "0x9"]),
    ("90 90 90 90 90", ["0x3", None]),
])
def test_diamond(right, expected):
    pc, edges = diamond(right)
    rows, paths = recover(pc, edges)
    assert len(paths) == 2 and all(p["stop"] == "boundary" for p in paths)
    assert [int(p["via"][0], 16) for p in paths] == [prev for prev, _ in edges[pc]]
    assert [item.get("value") for item in rows[0]["path_values"]] == expected
    assert rows[0].get("value") == ("0x3" if len(set(expected)) == 1 else None)
    assert [row["value"] for row in rows[1:]] == ["0x7", "0xb", "0xd", "0x11", "0x13"]
    assert [item["sources"] for item in rows[1]["path_values"]] == [["0x101d"], ["0x1031"]]
    assert rows[2]["sources"] == ["0x100e"]


def test_unknown_predecessor_keeps_shared_overwrite():
    pc, edges = diamond("b903000000")
    edges[pc].append((0x555, None))
    rows, paths = recover(pc, edges)
    assert all("value" not in r for r in rows)
    assert paths[-1]["stop"] == "unknown_edge"
    edges[pc + 5] = [(pc, bytes.fromhex("b90a000000"))]
    rows, _ = recover(pc + 5, edges)
    assert rows[0]["value"] == "0xa" and "path_values" not in rows[0]


def test_branch_budget_and_loop_do_not_drop_alternatives():
    pc, edges = diamond("b903000000")
    edges[pc].append((pc, bytes.fromhex("ebfe")))
    rows, paths = recover(pc, edges)
    assert paths[-1]["stop"] == "cycle" and "value" not in rows[0]
    edges[pc] = [edges[pc][0]] * MAX_PATHS + [edges[pc][-1]]
    rows, paths = recover(pc, edges)
    assert paths[0]["stop"] == "path_limit" and "value" not in rows[0]


def test_sysv_register_across_near_jump():
    edges = {0x2100: [(0x2005, bytes.fromhex("e9f6000000"))],
             0x2005: [(0x2000, bytes.fromhex("bf2a000000"))]}
    rows, _ = recover_paths("sysv64", INTS[:1], 0x2100, lambda ea: edges.get(ea, []))
    assert rows[0]["value"] == "0x2a" and rows[0]["register"] == "rdi"
