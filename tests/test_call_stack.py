"""Compare recovered bytes to Unicorn just before CALL in GCC-built Win64 functions."""

from types import SimpleNamespace

import pytest

from assay.call_inputs import call_options, recover_arguments
from assay.call_stack import supply_stack_bytes
from assay.case import Case, Span
from assay.engine import Session

POINTER = SimpleNamespace(name="src", is_pointer=True, bits=64)
COUNT = SimpleNamespace(name="n", is_pointer=False, signed=False, bits=32)
TEXT = ("ba0d000000 48b848656c6c6f205374 4889442423 488d4c2423 "
        "48b820537461636b2100 4889442428")
PACKED = "ba0b000000 48b81100334455667788 488d4c2425 4889442425 c744242c88009988"
PATCH = "b866550000 ba06000000 488d4c242a c744242a11223300 668944242e c644242b7a"
DYNAMIC = "ba04000000 c744242c11223300 884c242d 488d4c242c"


def recover(code, *, arg=0, typed=None):
    start = pc = 0x1000
    block = {}
    for op in ("4883ec38 " + code).split():
        block[pc] = bytes.fromhex(op)
        pc += len(block[pc])
    raw = b"".join(block.values()) + bytes.fromhex("e800000000 c3")
    case = Case("x86_64", "win64", start, start + len(raw), (Span(start, raw, "code"),), "caller")
    session = Session(case, args=(arg,))
    session.configure([pc], [])
    assert session.run()["reason"] == "breakpoint"
    regs = session.read_registers()
    address, rsp, length = (int(regs[r], 16) for r in ("rcx", "rsp", "rdx"))
    rows = recover_arguments("win64", (POINTER, COUNT), pc, reversed(block.items()), stack_array=lambda ea: typed)
    assert address - rsp == rows[0]["source_stack_offset"]
    assert length == int(rows[1]["value"], 16)
    return rows, session.read(address, length)


@pytest.mark.parametrize("code,expected,groups", [
    (TEXT, b"Hello Stack!\0", [5, 8]),
    (PACKED, bytes.fromhex("11 00 33 44 55 66 77 88 00 99 88"), [7, 4]),
    (PATCH, bytes.fromhex("11 7a 33 00 66 55"), [1, 1, 2, 2]),
    ("ba03000000 488d4c2420 66c74424204142 c644242200", b"AB\0", [2, 1]),
])
def test_stack_writes_match_live_call(code, expected, groups):
    rows, observed = recover(code)
    assert rows[0]["candidate_buffer"]["data_hex"] == observed.hex() == expected.hex()
    assert [f["size"] for f in rows[0]["stack_fragments"]] == groups
    with pytest.raises(ValueError):
        call_options(rows)
    assert call_options(rows, include_candidates=True)["arg_buffers"][0]["size"] == len(expected)


def test_typed_frame_does_not_need_length_guess():
    rows, observed = recover(TEXT, typed=13)
    assert rows[0]["buffer"]["size_source"] == "ida_frame"
    assert call_options(rows)["arg_buffers"][0]["data_hex"] == observed.hex()


@pytest.mark.parametrize("value", [0, 0x7a, 0xff])
def test_dynamic_overwrite_requires_exact_fill(value):
    rows, observed = recover(DYNAMIC, arg=value)
    pointer = rows[0]
    part = pointer["stack_fragments"][1]
    assert part["offset"] == 1 and part["reason"] == "unknown_write" and part["sources"]
    assert "candidate_buffer" not in pointer and "buffer" not in pointer
    with pytest.raises(ValueError):
        supply_stack_bytes(pointer, 0, "aa")
    with pytest.raises(ValueError):
        supply_stack_bytes(pointer, 1, "aabb")
    supply_stack_bytes(pointer, 1, f"{value:02x}")
    assert pointer["candidate_buffer"]["data_hex"] == observed.hex()
    assert "data_hex" not in part and part["supplied_hex"] == f"{value:02x}"


def test_unwritten_gap_is_distinct_from_an_unknown_store():
    rows, _ = recover("ba04000000 488d4c2420 c644242041 c644242300")
    assert rows[0]["stack_fragments"][1] == {
        "offset": 1, "size": 2, "sources": [], "reason": "no_write_seen"}


def test_shared_stack_inputs_are_not_copied_apart():
    ops = ["c744242001020304", "488d4c2420", "488d542421"]
    pc = 0x2000
    block = []
    for op in ops:
        raw = bytes.fromhex(op)
        block.append((pc, raw))
        pc += len(raw)
    rows = recover_arguments("win64", (POINTER, POINTER), pc, reversed(block), stack_array=lambda ea: 3)
    assert all(row["shared_stack"] and "buffer" not in row for row in rows)
    with pytest.raises(ValueError):
        call_options(rows, include_candidates=True)
