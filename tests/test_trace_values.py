"""Run integer operations in Unicorn, supplying the same typed operands as the IDA adapter."""

from assay.case import Case, Span
from assay.engine import Session
from assay.trace_values import explain_values


def run_code(instructions, args=(), buffers=()):
    code = bytes.fromhex(" ".join(pair[0] for pair in instructions) + " c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "compute")
    session = Session(case, buffers, args=args)
    initial = session.read_trace_registers([])
    result = session.run(100, register_trace=[], capture_stack=True, capture_arguments=True)
    assert result["reason"] == "returned"
    rows = result["register_trace"][:-1]
    assert len(rows) == len(instructions)
    for i, (row, (_, op)) in enumerate(zip(rows, instructions), 1):
        row.update(sequence=i, operation=op)
    return rows, initial


def test_nested_calls_transfer_arguments_and_results():
    # outer(x) -> middle(x ^ 0x33) -> inner(x ^ 0x33 ^ 15)
    code = bytes.fromhex("83 f1 33 e8 04 00 00 00 83 c0 05 c3 "
                         "83 f1 0f e8 04 00 00 00 83 c0 0b c3 89 c8 83 f0 12 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "nested")
    session = Session(case, args=(10,))
    initial = session.read_trace_registers([])
    run = session.run(100, register_trace=[], capture_stack=True)
    assert run["reason"] == "returned"
    rows = run["register_trace"][:-1]
    ops = ("xor ecx 0x33", "call", "xor ecx 0xf", "call", "mov eax ecx", "xor eax 0x12",
           "ret", "add eax 0xb", "ret", "add eax 0x5")
    for seq, (row, op) in enumerate(zip(rows, ops, strict=True), 1):
        row.update(sequence=seq, operation=op)
    report = explain_values(rows, initial, "x86_64", 10)
    assert report["expression"]["value"] == hex((10 ^ 0x33 ^ 15 ^ 18) + 16)
    assert [(c["sequence"], c["parent_call"], c["return_sequence"]) for c in report["calls"]] == [
        (2, None, 9), (4, 2, 7)]
    assert [(t["register"], t["value"]) for t in reversed(report["transfers"])] == [
        ("ecx", "0x39"), ("ecx", "0x36"), ("eax", "0x24"), ("eax", "0x2f")]
    from assay.graph_location import location_request, value_pin
    pin = value_pin(report, rows)
    inner = report["transfers"][1]["from"]
    query = location_request(pin, inner)
    assert query["tool"] == "assay_trace_values" and query["arguments"]["sequence"] == 10
    assert query["location"]["call_sequence"] == 4 and query["location"]["sequence"] == 6
    assert explain_values(rows[:6], initial, "x86_64", 6)["status"] == "observed"
    rows[6]["next_pc"] = "0x1234"
    assert explain_values(rows, initial, "x86_64", 10)["status"] == "partial"


def test_observe_both_directions_through_a_shared_buffer():
    # *arg = 41; bump(arg); return *arg;
    code = bytes.fromhex("c7 01 29 00 00 00 e8 03 00 00 00 8b 01 c3 83 01 09 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "buffer")
    session = Session(case, (Span(0x3000, bytes(4096), "buffer"),), args=(0x3000,))
    initial = session.read_trace_registers([])
    result = session.run(100, register_trace=[], capture_stack=True, capture_arguments=True)
    assert result["reason"] == "returned"
    rows = result["register_trace"][:-1]
    ops = ("mov m4 0x29", "call", "add m4 0x9", "ret", "mov eax m4")
    for seq, (row, op) in enumerate(zip(rows, ops, strict=True), 1):
        row.update(sequence=seq, operation=op)
    report = explain_values(rows, initial, "x86_64", 5, target="read")
    assert report["expression"]["value"] == "0x32"
    nodes = report["nodes"]
    assert [(nodes[e["from"]]["sequence"], nodes[e["to"]]["sequence"], e["read_size"])
            for e in report["transfers"]] == [(3, 5, 4), (1, 3, 4)]


def test_long_trace_reaches_earlier_buffer_write_and_replays_pinned_read(monkeypatch, tmp_path):
    from assay.graph_location import location_request, value_pin
    from assay.trace_file import save_trace
    from assay.trace_query import create_trace_path
    from assay.trace_values import trace_values

    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # Store the argument, spend 5,000 instructions counting down, reload and add 7.
    code = bytes.fromhex("89 11 ba c4 09 00 00 ff ca 75 fc 8b 01 83 c0 07 c3")
    case = Case("x86_64", "win64", 0x1000, 0x1011, (Span(0x1000, code, "code"),), "long")
    session = Session(case, (Span(0x3000, bytes(4096), "buffer"),), args=(0x3000, 41))
    initial = session.read_trace_registers([])
    rows = []
    # Build the same history on slow machines even if a recording spans multiple time slices.
    while len(rows) < 5005:
        run = session.run(1024, timeout_ms=1000, inline_timeout=True, capture_arguments=True,
                          register_trace_sink=rows.append)
        if run["reason"] == "returned":
            break
        assert run["stop"]["can_resume"] and run["instructions_dispatched"]
    assert run["reason"] == "returned" and len(rows) == 5005
    ops = {0: "mov m4 edx", 2: "mov edx 0x9c4", 7: "dec edx", 9: "pass",
           11: "mov eax m4", 13: "add eax 0x7", 16: "ret"}
    for seq, row in enumerate(rows, 1):
        row.update(sequence=seq, operation=ops[int(row["address"], 16) - 0x1000])
    tid, path = create_trace_path()
    save_trace(path, case, rows, register_names=list(initial), initial_registers=initial, omitted=0, status="returned")
    short = trace_values(tid, 5003, target="read", max_windows=1)
    assert short["next_max_windows"] == 2 and short["status"] == "partial"
    report = trace_values(tid, 5003, target="read", max_windows=short["next_max_windows"])
    assert report["first_sequence"] == 1 and report["nodes"][1]["sequence"] == 1
    pin = dict(value_pin(report, rows, 1), source=tid)
    assert trace_values(**location_request(pin, 1)["arguments"]) == report
    assert trace_values(tid, 5004)["expression"]["value"] == "0x30"


def test_overlapping_writes_are_connected_to_their_own_operands():
    rows, initial = run_code([
        ("48 83 ec 28", "sub rsp 0x28"),
        ("8b 01", "mov eax m4"),
        ("35 40 30 20 10", "xor eax 0x10203040"),
        ("89 44 24 10", "mov m4 eax"),
        ("c6 44 24 11 aa", "mov m1 0xaa"),
        ("8b 44 24 10", "mov eax m4"),
        ("83 c0 07", "add eax 0x7"),
        ("89 02", "mov m4 eax"),
        ("48 83 c4 28", "add rsp 0x28"),
    ], (0x3000, 0x4000), (Span(0x3000, bytes.fromhex("11223344") + bytes(4092), "buffer"),
                          Span(0x4000, bytes(4096), "buffer")))
    report = explain_values(rows[:8], initial, "x86_64", 8)
    assert report["status"] == "observed"
    nodes = report["nodes"]
    assert nodes[0]["target"] == "arg2+0x0" and nodes[0]["value"] == "0x5413aa58"
    assert [n["sequence"] for n in nodes if "region" in n] == [4, 5, 4]
    assert any(n["target"] == "arg1+0x0" and n["value"] == "0x44332211" for n in nodes)
    assert nodes[next(n["reference"] for n in nodes if "reference" in n)]["sequence"] == 4
    expr = report["expression"]
    assert expr["status"] == "matched" and expr["value"] == "0x5413aa58"
    assert expr["text"] == ("join_le(u8(input ^ 0x10203040), u8(0xaa), "
                            "u16(u32(input ^ 0x10203040) >> 16)) + 7")
    assert len(expr["bindings"]) == 1
    rows[4]["memory"][0]["value"] = "0xbb"
    changed = explain_values(rows[:6], initial, "x86_64", 6, target="read")
    assert changed["status"] == "partial" and any(n["status"] == "mismatch" for n in changed["nodes"])
    assert changed["expression"]["reason"] == "mismatch"


def test_same_value_assignment_and_two_register_inputs():
    rows, initial = run_code([
        ("89 c8", "mov eax ecx"), ("89 d0", "mov eax edx"), ("01 c8", "add eax ecx")
    ], (42, 42))
    assert "rax" not in rows[1]["changes"]
    report = explain_values(rows, initial, "x86_64", 3)
    assert report["status"] == "observed"
    assert [n["target"] for n in report["nodes"]] == ["eax", "eax", "edx", "ecx"]
    assert report["nodes"][1]["sequence"] == 2
    assert report["expression"]["text"] == "edx + ecx"
    assert report["expression"]["value"] == "0x54"
    for bad, reason in (([rows[0], rows[2]], "gap"), ([rows[0], dict(rows[1], operation=""), rows[2]], "unsupported")):
        report = explain_values(bad, initial, "x86_64", 3)
        assert report["status"] == "partial" and report["nodes"][1]["status"] == reason
        assert report["expression"] == {"status": "unavailable", "reason": reason, "node": 1}


def test_partial_register_is_not_a_full_definition():
    rows, initial = run_code([("89 c8", "mov eax ecx"), ("b4 77", "mov ah 0x77"), ("89 c2", "mov edx eax")],
                             (0x12345678,))
    report = explain_values(rows, initial, "x86_64", 3)
    assert report["status"] == "partial"
    assert report["nodes"][1]["status"] == "partial_register"
    assert report["expression"]["reason"] == "partial_register"


def test_integer_widths_and_subregister_projection():
    rows, initial = run_code([
        ("89 c8", "mov eax ecx"), ("83 c0 07", "add eax 0x7"),
        ("48 89 c2", "mov rdx rax"), ("0f be d4", "movsx edx ah"),
        ("c1 fa 21", "sar edx 0x21"),
    ], (0xff80,))
    expr = explain_values(rows, initial, "x86_64", 5)["expression"]
    assert expr["text"] == "s32(u32(s8(u8(u32(ecx + 7) >> 8)))) >> 1"
    assert expr["value"] == "0xffffffff"
    widened = explain_values(rows[:3], initial, "x86_64", 3)["expression"]
    assert widened["text"] == "u64(u32(ecx + 7))" and widened["bits"] == 64


def test_overflow_before_shift_and_read_without_a_prior_writer():
    rows, initial = run_code([
        ("8b 01", "mov eax m4"), ("83 c0 07", "add eax 0x7"), ("d1 e8", "shr eax 0x1"),
    ], (0x3000,), (Span(0x3000, bytes.fromhex("ffffffff") + bytes(4092), "buffer"),))
    expr = explain_values(rows, initial, "x86_64", 3)["expression"]
    assert expr["text"] == "u32(input + 7) >> 1" and expr["value"] == "0x3"
    assert expr["bindings"] == [{"name": "input", "source": "arg1+0x0", "bits": 32,
                                "value": "0xffffffff", "offset": 0, "node": 3}]
    read = explain_values(rows[:1], initial, "x86_64", 1, target="read")["expression"]
    assert read["text"] == "input" and read["bindings"][0]["node"] == 0


def test_extract_part_of_a_wider_store_and_distinguish_unknown_bytes():
    rows, initial = run_code([
        ("89 11", "mov m4 edx"), ("0f b6 41 01", "movzx eax m1"),
        ("8b 41 02", "mov eax m4"),
    ], (0x3000, 0x44332211), (Span(0x3000, bytes.fromhex("000000005566") + bytes(4090), "buffer"),))
    high = explain_values(rows[:2], initial, "x86_64", 2)["expression"]
    assert high["text"] == "u32(u8(edx >> 8))" and high["value"] == "0x22"
    mixed = explain_values(rows, initial, "x86_64", 3)["expression"]
    assert mixed["text"] == "join_le(u16(edx >> 16), u16(input))"
    assert mixed["bindings"][-1]["source"] == "arg1+0x2"
    assert mixed["bindings"][-1]["offset"] == 2 and mixed["bindings"][-1]["value"] == "0x6655"


def test_repeated_doubling_simplifies_before_expanded_text_limit():
    rows, initial = run_code([("89 c8", "mov eax ecx")] + [("01 c0", "add eax eax")] * 12, (3,))
    report = explain_values(rows, initial, "x86_64", len(rows))
    assert report["status"] == "observed" and report["nodes"][0]["value"] == "0x3000"
    expr = report["expression"]
    assert expr["original_omitted"] == "text_limit"
    assert expr["text"] == expr["simplified"]["text"] == "ecx * 0x1000"
    assert expr["simplified"]["value"] == "0x3000"


def test_cancel_xors_combine_adds_and_reuse_square_operand():
    code = [("89 c8", "mov eax ecx"), ("35 40 30 20 10", "xor eax 0x10203040"),
            ("35 40 30 20 10", "xor eax 0x10203040"), ("83 c0 07", "add eax 0x7"),
            ("83 c0 09", "add eax 0x9"), ("0f af c0", "imul eax eax"), ("83 f0 42", "xor eax 0x42")]
    for value in (0, 0x44332211, 0xfffffff0, 0xffffffff):
        rows, initial = run_code(code, (value,))
        report = explain_values(rows, initial, "x86_64", len(code))
        expr = report["expression"]
        reduced = expr["simplified"]
        assert "0x10203040" in expr["text"]
        assert reduced["text"] == "t1 = u32(ecx + 0x10)\n(t1 * t1) ^ 0x42"
        assert reduced["value"] == expr["value"] == hex(((value + 16)**2 ^ 0x42) & 0xffffffff)
        assert {report["nodes"][s["node"]]["sequence"] for s in reduced["steps"]} == {3, 5}
        temp, = reduced["temporaries"]
        assert temp["value"] == hex((value + 16) & 0xffffffff)
        assert temp["uses"] == 2 and report["nodes"][temp["nodes"][0]]["sequence"] == 5


def test_two_distinct_reads_are_not_merged_even_at_same_address_and_value():
    rows, initial = run_code([("8b 01", "mov eax m4"), ("33 01", "xor eax m4")], (0x3000,),
                             (Span(0x3000, bytes(4096), "buffer"),))
    expr = explain_values(rows, initial, "x86_64", 2)["expression"]
    assert expr["text"] == "input ^ input2" and "simplified" not in expr
    assert len(expr["bindings"]) == 2


def test_two_distinct_computations_of_same_term_retain_both_instruction_sites():
    rows, initial = run_code([("89 c8", "mov eax ecx"), ("83 c0 03", "add eax 0x3"),
                              ("89 ca", "mov edx ecx"), ("83 c2 03", "add edx 0x3"),
                              ("0f af c2", "imul eax edx")], (8,))
    report = explain_values(rows, initial, "x86_64", 5)
    compact = report["expression"]["simplified"]
    assert compact["text"] == "t1 = u32(ecx + 3)\nt1 * t1"
    assert {report["nodes"][i]["sequence"] for i in compact["temporaries"][0]["nodes"]} == {2, 4}


def test_preserve_byte_wrap_before_extension_and_fold_fixed_width_constants():
    rows, initial = run_code([("88 c8", "mov al cl"), ("04 07", "add al 0x7"),
                              ("04 09", "add al 0x9"), ("0f b6 c0", "movzx eax al"),
                              ("83 e8 10", "sub eax 0x10")], (0xff,))
    expr = explain_values(rows, initial, "x86_64", 5)["expression"]
    assert expr["simplified"]["text"] == "u32(u8(cl + 0x10)) - 0x10"
    assert expr["simplified"]["value"] == "0xffffffff"
    rows, initial = run_code([("b0 ff", "mov al 0xff"), ("04 03", "add al 0x3")])
    expr = explain_values(rows, initial, "x86_64", 2)["expression"]
    assert expr["text"] == "0xff + 3" and expr["simplified"]["text"] == "2"
    assert expr["simplified"]["steps"] == [{"rule": "fold_constants", "node": 0}]
