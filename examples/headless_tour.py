"""A headless tour of the core workflow: run, trace, compare, stub and solve.

    python examples/headless_tour.py

It needs only the Python that has unicorn installed. The last section uses the angr
runtime and is skipped when that interpreter is missing.
"""

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from assay.case import Case, Span
from assay.engine import Session
from assay.model_solver import solve_branch
from assay.models import parse_model
from assay.run_config import RunConfig
from assay.sessions import Sessions
from assay.stubs import parse_stubs
from assay.trace_compare import compare_traces
from assay.verification import verify_fixed_input


ENTRY, KEY, OUT = 0x1000, 0x2000, 0x3000
# int check(const char *key, char *out)
#   if (key[0] == 'A') { out[0] = 0x2a; return 7; } else { out[0] = 0x11; return 9; }
CODE = bytes.fromhex("80 39 41 75 09 c6 02 2a b8 07 00 00 00 c3 c6 02 11 b8 09 00 00 00 c3")
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),), "check")
BRANCH, SUCCESS = ENTRY + 3, ENTRY + 5
# call 0x5000 ; add eax, 1 ; ret   -- 0x5000 is not in the captured image
CALLER = Case("x86_64", "win64", ENTRY, ENTRY + 9,
              (Span(ENTRY, bytes.fromhex("e8fb3f0000" "83c001" "c3"), "code"),), "caller")


def config(key: bytes) -> RunConfig:
    buffers = (Span(KEY, key.ljust(4096, b"\0"), "buffer"), Span(OUT, bytes(4096), "buffer"))
    return RunConfig(CASE, (KEY, OUT), {}, buffers, signature=None,
                     checkpoints={"success": SUCCESS, "failure": ENTRY + 14})


def tour_run_and_verify() -> None:
    print("1. 固定输入验证：同一份代码，两组输入，各自命中哪个分支")
    branch = verify_fixed_input(config(b"A"), expect="success")
    bad = verify_fixed_input(config(b"B"), expect="success")
    # 输出在判断点之后才写入，所以断言输出要等函数返回后再读。
    returned = verify_fixed_input(config(b"A"), expect="returned", expected_return="0x7",
                                  outputs=[{"address": OUT, "size": 1, "expected_hex": "2a"}])
    print(f"   key='A' 命中分支 -> {branch['status']}；返回后输出 {returned['outputs'][0]['actual_hex']}"
          f"，返回值 {returned['stop']['return_value']} -> {returned['status']}")
    print(f"   key='B' 期望命中成功分支 -> {bad['status']}，实际命中 {bad['observed']}")
    assert branch["status"] == "passed" and returned["status"] == "passed" and bad["status"] == "failed"


def tour_trace_compare(sessions: Sessions) -> None:
    print("2. 保存两份轨迹并对比第一处分歧")
    ids = []
    for key in (b"A", b"B"):
        cfg = config(key)
        info = sessions.open_prepared(cfg.case, cfg.registers, cfg.buffers, args=cfg.args)
        sid = info["session_id"]
        sessions.configure_trace(sid, probes=[{"kind": "read", "start": hex(KEY), "end": hex(KEY + 1)}])
        sessions.record(sid, "start", memory=True)
        sessions.run(sid, 100, 250, 4)
        ids.append(sessions.record(sid, "finish")["trace_id"])
        sessions.close(sid)
    report = compare_traces(ids[0], ids[1])
    read = report["observations"]["read"]
    a, b = (read[side]["access"] for side in ("left", "right"))
    print(f"   第 {read['sequence']} 条指令从参数 {a['argument']} + {a['offset']:#x} "
          f"分别读到 {a['value']} 和 {b['value']}")
    assert (a["value"], b["value"]) == ("0x41", "0x42")
    difference = report["difference"]
    print(f"   {report['status']}：第 {difference['sequence']} 条指令 {difference['left']['address']} 之后"
          f"分道扬镳（{difference['left']['next_pc']} 与 {difference['right']['next_pc']}）")
    print(f"   证据：控制流 {report['evidence']['control_flow']['status']}，"
          f"代码 {report['evidence']['code']['status']}，返回值 {report['evidence']['return_value']['status']}")
    assert report["status"] == "diverged"


def tour_stub() -> None:
    print("3. 外部调用桩：让执行跨过未捕获的地址")
    blocked = Session(CALLER).run(100, 250, 0)
    stubs = parse_stubs([{"name": "mystery", "address": "0x5000", "behavior": "return", "return_value": "0x2a"}])
    stubbed = Session(CALLER, stubs=stubs).run(100, 250, 0)
    print(f"   无桩：{blocked['reason']}（目标 {blocked['stop'].get('target_pc')}）")
    print(f"   有桩：{stubbed['reason']}，返回值 {stubbed['return_value']}，桩调用 {len(stubbed['stubs'])} 次")
    assert blocked["reason"] == "outside_code" and stubbed["return_value"] == "0x2b"


def tour_solve() -> None:
    print("4. 按分支求解：让分支走另一侧")
    cfg = config(b"B")
    model = parse_model({"name": "key", "fields": [{"name": "key", "address": hex(KEY), "type": "u8"}],
                         "find": hex(SUCCESS)}, case=CASE, buffers=cfg.buffers)
    try:
        report = solve_branch(cfg, model, BRANCH)
    except (RuntimeError, ValueError) as error:
        print(f"   跳过：{error}")
        return
    print(f"   基线走 {report['branch'].get('taken')}，求另一侧 {report['branch'].get('other')}"
          f" -> {report['status']}")
    if report["candidate"]:
        print(f"   候选输入 {report['candidate'][0]['hex']}，复跑走向 {report['replay']['observed']['actual']}")
    assert report["status"] in {"verified", "candidate_pending", "no_solution", "blocked",
                                "budget_exhausted", "missing_state"}


def main() -> int:
    with tempfile.TemporaryDirectory() as directory:
        os.environ["ASSAY_CASE_DIR"] = directory
        tour_run_and_verify()
        tour_trace_compare(Sessions())
        tour_stub()
        tour_solve()
    print("\n演示完成：以上每一步都可以在 IDA 面板或通过 MCP 用同一份配置复现。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
