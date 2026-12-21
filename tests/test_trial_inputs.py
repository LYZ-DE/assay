"""Exercise trial arguments in small, concrete Win64 functions."""

from types import SimpleNamespace

from assay.case import Case, Span
from assay.parameters import parse_argument_buffers
from assay.sessions import Sessions
from assay.trial_inputs import open_arguments, suggest_inputs


def param(name, type_name="unsigned int"):
    return SimpleNamespace(name=name, type_name=type_name, is_pointer="*" in type_name)


def execute(code, parameters):
    raw = bytes.fromhex(code)
    case = Case("x86_64", "win64", 0x1000, 0x1000 + len(raw), (Span(0x1000, raw, "code"),), "sample")
    api = Sessions()
    options = open_arguments(suggest_inputs(parameters))
    opened = api.open(case, args=options["args"], arg_buffers=parse_argument_buffers(options["arg_buffers"]))
    return opened, api.run(opened["session_id"], record_values=True)["outputs"]


def test_trial_stack_arguments(tmp_path, monkeypatch):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # Return arg5 + arg6. Both are above the Win64 shadow space.
    opened, report = execute("8b 44 24 28 03 44 24 30 c3", (param("a"),) * 5 + (param("count"),))
    assert [arg["stack_offset"] for arg in opened["arguments"][4:]] == [40, 48]
    assert report["return"]["value"] == "0x5"


def test_trial_distinct_pointer_buffers(tmp_path, monkeypatch):
    monkeypatch.setenv("ASSAY_CASE_DIR", str(tmp_path))
    # Read the last byte in src[0:len], then copy it to dst[0].
    opened, report = execute("42 0f b6 44 01 ff 88 02 c3", (
        param("src", "const unsigned char *"), param("dst", "unsigned char *"), param("len")))
    src, dst = opened["arg_buffers"]
    assert src["address"] != dst["address"]
    assert src["buffer_size"] == dst["buffer_size"] == 64
    assert report["return"]["value"] == "0x4"
    change, = report["changes"]
    assert (change["argument"], change["before_hex"], change["after_hex"]) == (2, "00", "04")


def test_trial_type_precedes_name():
    items = suggest_inputs((param("src"), param("s", "const char *"), param("flags"), param("size")), max_count=2)
    assert [item.value for item in items] == [1, None, 0, 2]
    assert items[1].data.startswith(b"Assay\0")
    assert open_arguments(()) == {"args": [], "arg_buffers": []}
