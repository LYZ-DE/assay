import asyncio
import json
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel

from .angr_runner import invoke_integer_goal
from .case import MAX_IMAGE, Case, case_path
from .sessions import Sessions


server = FastMCP("Assay")
sessions = Sessions()


@server.tool()
async def solve_integers(spec: dict[str, Any]) -> dict[str, Any]:
    """Solve a declared integer rule with optional additional conditions, without opening a case."""
    return await asyncio.to_thread(invoke_integer_goal, spec)


class Buffer(BaseModel):
    address: str
    size: int
    data_hex: str = ""


class Probe(BaseModel):
    kind: str
    start: str
    end: str


class VerificationOutput(BaseModel):
    address: str
    size: int
    expected_hex: str | None = None


@server.tool()
async def open_case(case_id: str, registers: dict[str, str] | None = None,
                    buffers: list[Buffer] | None = None, stubs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Open an IDA-exported case. Set ABI arguments in named registers or map writable guest buffers.

    Pass stubs to model external calls: each item needs a name and a behavior, and may give an
    address, a return value and parameters. Unconfigured imports stop the run and report the name.
    """
    from .stubs import parse_stubs

    path = case_path(case_id)
    with path.open("rb") as stream:
        document = stream.read(4 * MAX_IMAGE + 1)
    if len(document) > 4 * MAX_IMAGE:
        raise ValueError("Case file exceeds the size limit")
    case = Case.from_json(json.loads(document))
    return sessions.open(case, registers, [item.model_dump() for item in buffers or []],
                         stubs=parse_stubs(stubs))


@server.tool()
async def configure_trace(session_id: str, breakpoints: list[str] | None = None,
                          probes: list[Probe] | None = None) -> dict[str, int]:
    """Replace breakpoints and probes. A probe records code dispatch or guest reads/writes in [start, end)."""
    return sessions.configure_trace(session_id, breakpoints, [probe.model_dump() for probe in probes or []])


@server.tool()
async def run(session_id: str, instructions: int = 10_000, timeout_ms: int = 250,
              trace_limit: int = 64, register_trace: list[str] | None = None) -> dict[str, Any]:
    """Continue or single-step. See stop for the outcome and relevant instruction.

    stop.return_value is populated on a normal function return. Pass register_trace=[] for
    general registers and flags, or list names to track.
    """
    return sessions.run(session_id, instructions, timeout_ms, trace_limit, register_trace=register_trace)


@server.tool()
async def configure_checkpoints(session_id: str, checkpoints: dict[str, str] | None = None) -> dict[str, str]:
    """Set or inspect success and failure instruction addresses for a fixed-input run. Pass {} to clear."""
    return sessions.configure_checkpoints(session_id, checkpoints)


@server.tool()
async def verify(session_id: str, expect: Literal["success", "failure", "returned", "range_end"],
                 expected_return: str | None = None, outputs: list[VerificationOutput] | None = None,
                 instructions: int = 10_000, timeout_ms: int = 250) -> dict[str, Any]:
    """Replay the session's original fixed inputs and check its outcome and optional output bytes."""
    reads = [item.model_dump(exclude_none=True) for item in outputs] if outputs is not None else None
    return await asyncio.to_thread(sessions.verify, session_id, expect=expect, expected_return=expected_return,
                                   outputs=reads, instructions=instructions, timeout_ms=timeout_ms)


@server.tool()
async def fuzz_config(config_id: str, regions: list[dict[str, Any]] | None = None,
                     max_runs: int = 5_000, timeout_ms: int = 30_000, instructions: int = 2_000,
                     run_timeout_ms: int = 50, seed: int = 0, seed_dir: str | None = None,
                     seeds: list[str] | None = None, save: bool = True) -> dict[str, Any]:
    """Fuzz a saved run configuration with the Unicorn emulator and report abnormal inputs.

    findings lists crashes, hangs and failure-checkpoint hits with a config_id to replay when save
    is true. seed_dir receives AFL++-style queue/ and crashes/ files; seeds names input files or
    an AFL++ output directory to start from.
    """
    from .model_solver import fuzz_config as run

    return await asyncio.to_thread(run, config_id, regions=regions, max_runs=max_runs, timeout_ms=timeout_ms,
                                   instructions=instructions, run_timeout_ms=run_timeout_ms, seed=seed,
                                   seed_dir=seed_dir, seeds=seeds, save=save)


@server.tool()
async def replay_config(config_id: str, paths: list[str], regions: list[dict[str, Any]] | None = None,
                       instructions: int = 2_000, run_timeout_ms: int = 50,
                       save: bool = True) -> dict[str, Any]:
    """Replay input files, such as an AFL++ output directory, against a saved run configuration."""
    from .model_solver import replay_config as run

    return await asyncio.to_thread(run, config_id, paths, regions=regions, instructions=instructions,
                                   run_timeout_ms=run_timeout_ms, save=save)


@server.tool()
async def registers(session_id: str, values: dict[str, str] | None = None) -> dict[str, str]:
    """Inspect guest registers or set the supplied registers before resuming. Pass values as hex strings."""
    return sessions.registers(session_id, values)


@server.tool()
async def memory(session_id: str, address: str, size: int = 16,
                 write_hex: str | None = None) -> dict[str, str]:
    """Read guest memory or replace bytes in the guest stack or a writable buffer. Maximum 4096 bytes."""
    return sessions.memory(session_id, address, size, write_hex)


@server.tool()
async def reset(session_id: str) -> dict[str, str]:
    """Restore initial guest registers and memory. Keeps configured breakpoints and probes."""
    return sessions.reset(session_id)


@server.tool()
async def close(session_id: str) -> dict[str, bool]:
    """Release an emulation session."""
    return sessions.close(session_id)

