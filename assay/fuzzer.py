"""Coverage-guided fuzzing of one captured function with the Unicorn engine.

Every run starts from a fresh guest. Inputs reaching new edges are kept for mutation.
Guest faults and failure checkpoints are replayed to check reproducibility. Budget
limits and incomplete emulation are reported separately.
"""

import random
import re
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
from time import monotonic

from .case import number
from .engine import ARCHITECTURES, MAX_STEPS, MAX_TIMEOUT_MS as MAX_RUN_TIMEOUT_MS, Session
from .run_config import RunConfig, export_config
from .stop_info import ENGINE_FAILURES, TERMINAL_STOPS
from .stubs import Stub, stubs_to_json


MAX_RUNS = 100_000
MAX_TIMEOUT_MS = 600_000
MAX_FINDINGS = 32
MAX_CORPUS = 2048
MAX_INPUT_SIZE = 64 * 1024
MAX_REGION_SIZE = 4096
MAX_DICTIONARY = 256
MAX_SWEEP_POSITIONS = 64
MAX_SEED_FILES = 256
MAX_INLINE_INPUT = 512
MAX_RETURN_VALUES = 32
DEFAULT_RUNS = 5_000
DEFAULT_TIMEOUT_MS = 30_000
DEFAULT_INSTRUCTIONS = 2_000
DEFAULT_RUN_TIMEOUT_MS = 50
EMPTY_SOURCE_SIZE = 64
MIN_BUFFER_REGION = 64
UNTOUCHED_BUFFER_REGION = 256
CRASH_REASONS = frozenset({"memory_fault", "invalid_instruction", "cpu_interrupt"})
FINDING_KINDS = ("crash", "failure")
SEED_FOLDERS = ("queue", "crashes", "hangs")

_INTERESTING_BYTES = (0x00, 0x01, 0x09, 0x0A, 0x0D, 0x20, 0x2B, 0x2D, 0x2E, 0x2F, 0x30, 0x39, 0x41, 0x42, 0x5A,
                       0x61, 0x7A, 0x7B, 0x7D, 0x7F, 0x80, 0xFF)
_BASE_WORDS = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 32767, 32768, 65535, 65536,
               0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
               0xFFFFFFFFFFFFFFFF)
_MAGIC_TOKENS = (b"\x7fELF", b"MZ", b"PK\x03\x04", b"\x89PNG", b"HTTP", b"<?xm", b"{\"", b"://", b"\r\n", b"\n",
                b"\0\0\0\0")


@dataclass(frozen=True)
class Region:
    """One mutable slice of the input blob and where the function reads it."""

    kind: str  # "buffer", "stdin", "file" or "arg"
    key: int | str  # buffer address, file path or zero-based argument index
    size: int
    offset: int
    fixed: bool = False
    inner: int = 0  # where the region starts inside its buffer

    def describe(self) -> dict:
        item = {"kind": self.kind, "size": self.size, "offset": self.offset, "fixed": self.fixed}
        item["address" if self.kind == "buffer" else "path" if self.kind == "file" else "index"] = (
            hex(self.key) if self.kind == "buffer" else self.key)
        if self.kind == "buffer":
            item["buffer_offset"] = self.inner
        return item


@dataclass(frozen=True)
class Layout:
    """The input blob: its regions, the seed bytes and the tokens mutations may insert."""

    regions: tuple[Region, ...]
    seed: bytes
    dictionary: tuple[bytes, ...]

    @property
    def size(self) -> int:
        return sum(region.size for region in self.regions)

    @property
    def mutable(self) -> tuple[Region, ...]:
        return tuple(region for region in self.regions if not region.fixed)


def _is_pointer(config: RunConfig, value: int) -> bool:
    """Whether an argument value addresses captured memory rather than being a plain number."""
    return any(span.start <= value < span.end for span in (*config.case.spans, *config.buffers))


def _stub_sources(config: RunConfig) -> dict:
    """The bytes the configured stubs hand to the program, in the layout new_stub_state builds."""
    files: dict[str, bytes] = {}
    stdin = b""
    for stub in config.stubs:
        for path, data in (stub.params.get("files") or {}).items():
            files[str(path)] = bytes.fromhex(data) if isinstance(data, str) else bytes(data)
        if "stdin" in stub.params:
            value = stub.params["stdin"]
            stdin = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    return {"stdin": stdin, "files": files}


def _size(value, low: int, high: int, label: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label}须为 {low} 至 {high} 的整数。")
    return value


def _parse_region(config: RunConfig, item, word: int, sources: dict) -> dict:
    if not isinstance(item, dict) or not isinstance(item.get("kind"), str):
        raise ValueError("每个输入区域需要 kind 字段。")
    kind = item["kind"]
    if kind == "buffer":
        if set(item) - {"kind", "address", "size"}:
            raise ValueError("缓冲区区域只接受 address 和 size。")
        address = number(item["address"])
        span = next((candidate for candidate in config.buffers if candidate.start == address), None)
        if span is None:
            raise ValueError(f"缓冲区 {address:#x} 不在运行配置里。")
        size = _size(item.get("size", min(len(span.data), MAX_REGION_SIZE)), 1,
                     min(len(span.data), MAX_REGION_SIZE), "缓冲区大小")
        return {"kind": kind, "key": address, "size": size, "fixed": False}
    if kind == "stdin":
        if set(item) - {"kind", "size"} or not any("stdin" in stub.params for stub in config.stubs):
            raise ValueError("stdin 区域需要配置了 stdin 参数的桩，且只接受 size。")
        size = _size(item.get("size", _source_size(sources["stdin"])), 1, MAX_REGION_SIZE, "stdin 大小")
        return {"kind": kind, "key": "stdin", "size": size, "fixed": False}
    if kind == "file":
        if set(item) - {"kind", "path", "size"} or not isinstance(item.get("path"), str):
            raise ValueError("文件区域需要 path 字段，可选 size。")
        path = item["path"]
        if path not in sources["files"]:
            raise ValueError(f"文件 {path!r} 不在已配置桩的 files 参数里。")
        size = _size(item.get("size", _source_size(sources["files"][path])), 1, MAX_REGION_SIZE, "文件大小")
        return {"kind": kind, "key": path, "size": size, "fixed": False}
    if kind == "arg":
        if set(item) - {"kind", "index", "size", "mutate"}:
            raise ValueError("参数区域只接受 index、size 和 mutate。")
        index = item.get("index")
        if type(index) is not int or not 0 <= index < len(config.args):
            raise ValueError(f"参数下标须为 0 至 {len(config.args) - 1} 的整数。")
        size = _size(item.get("size", word), 1, word, "参数宽度")
        if size not in (1, 2, 4, 8):
            raise ValueError("参数宽度须为 1、2、4 或 8 字节。")
        mutate = item.get("mutate", False)
        if type(mutate) is not bool:
            raise ValueError("mutate 须为布尔值。")
        return {"kind": kind, "key": index, "size": size, "fixed": not mutate and _is_pointer(config, config.args[index])}
    raise ValueError(f"未知输入区域类型 {kind!r}，可用：buffer、stdin、file、arg。")


def _source_size(data: bytes) -> int:
    return min(max(len(data), EMPTY_SOURCE_SIZE), MAX_REGION_SIZE)


def _default_regions(config: RunConfig, word: int, sources: dict, touched) -> list[dict]:
    requests = []
    for span in config.buffers:
        # Only the bytes the baseline run read or wrote are worth mutating; a page-sized buffer
        # would otherwise hide the few bytes a function looks at.
        hits = [(low, high) for low, high in touched if low < span.end and span.start < high]
        if hits:
            inner = max(min(low for low, _ in hits), span.start) - span.start
            last = min(max(high for _, high in hits), span.end) - span.start
            size = min(max(last, inner + MIN_BUFFER_REGION), len(span.data) - inner, MAX_REGION_SIZE)
        else:
            inner, size = 0, min(len(span.data), UNTOUCHED_BUFFER_REGION, MAX_REGION_SIZE)
        requests.append({"kind": "buffer", "key": span.start, "size": size, "fixed": False, "inner": inner})
    if any("stdin" in stub.params for stub in config.stubs):
        requests.append({"kind": "stdin", "key": "stdin", "size": _source_size(sources["stdin"]), "fixed": False})
    requests.extend({"kind": "file", "key": path, "size": _source_size(data), "fixed": False}
                    for path, data in sources["files"].items())
    requests.extend({"kind": "arg", "key": index, "size": word, "fixed": _is_pointer(config, value)}
                    for index, value in enumerate(config.args))
    return requests


def _dictionary(config: RunConfig) -> tuple[bytes, ...]:
    """Strings the captured read-only data holds, plus a few magic values, as mutation tokens."""
    tokens = set(_MAGIC_TOKENS)
    for span in config.case.spans:
        if span.kind == "data":
            tokens.update(re.findall(rb"[\x20-\x7e]{4,64}", span.data))
    return tuple(sorted(tokens))[:MAX_DICTIONARY]


def build_layout(config: RunConfig, spec=None, touched=()) -> Layout:
    """Decide which bytes the fuzzer mutates and how the input blob maps onto the configuration.

    Without a spec every configured buffer, every stub input and every argument that is not a
    pointer into captured memory becomes a region; a buffer contributes the bytes the baseline
    run touched, which touched lists as address intervals. A pointer argument stays fixed unless
    the spec asks for it, because a random pointer only produces unmapped accesses.
    """
    word = ARCHITECTURES[config.case.arch].bits // 8
    sources = _stub_sources(config)
    if spec is None:
        requests = _default_regions(config, word, sources, touched)
    else:
        if not isinstance(spec, (list, tuple)) or not spec:
            raise ValueError("regions 须为非空列表。")
        requests = [_parse_region(config, item, word, sources) for item in spec]
    if not requests:
        raise ValueError("运行配置里没有可模糊的输入：请配置缓冲区、带 stdin 或 files 参数的桩，或非指针参数。")
    if not any(not request["fixed"] for request in requests):
        raise ValueError("所有输入区域都是固定值（指针参数），没有可模糊的字节。")
    regions, offset = [], 0
    for request in requests:
        regions.append(Region(request["kind"], request["key"], request["size"], offset, request["fixed"],
                              request.get("inner", 0)))
        offset += request["size"]
    if offset > MAX_INPUT_SIZE:
        raise ValueError(f"输入总量 {offset} 字节超过上限 {MAX_INPUT_SIZE} 字节。")
    seed = bytearray()
    for region in regions:
        if region.kind == "buffer":
            span = next(item for item in config.buffers if item.start == region.key)
            seed += span.data[region.inner:region.inner + region.size].ljust(region.size, b"\0")
        elif region.kind == "arg":
            seed += config.args[region.key].to_bytes(word, "little")[:region.size]
        else:
            data = sources["stdin"] if region.kind == "stdin" else sources["files"][region.key]
            seed += data[:region.size].ljust(region.size, b"\0")
    return Layout(tuple(regions), bytes(seed), _dictionary(config))


def _inputs(config: RunConfig, layout: Layout, blob: bytes) -> tuple[tuple[int, ...], tuple, tuple[Stub, ...]]:
    """Turn one input blob into the arguments, buffers and stubs of a single run."""
    args = list(config.args)
    buffers = {span.start: span for span in config.buffers}
    files: dict[str, bytes] = {}
    stdin = None
    for region in layout.regions:
        part = bytes(blob[region.offset:region.offset + region.size])
        if region.kind == "buffer":
            span = buffers[region.key]
            buffers[region.key] = replace(span, data=span.data[:region.inner] + part
                                          + span.data[region.inner + len(part):])
        elif region.kind == "arg":
            if region.fixed:  # a pointer argument keeps the address the configuration gave it
                continue
            mask = (1 << (region.size * 8)) - 1
            args[region.key] = (args[region.key] & ~mask) | int.from_bytes(part, "little")
        elif region.kind == "stdin":
            stdin = part
        else:
            files[region.key] = part
    stubs = []
    for stub in config.stubs:
        params = dict(stub.params)
        if stdin is not None and "stdin" in params:
            params["stdin"] = stdin.hex()
        if files and "files" in params:
            params["files"] = {path: files[path].hex() if path in files else data
                               for path, data in params["files"].items()}
        stubs.append(replace(stub, params=params))
    return tuple(args), tuple(buffers[span.start] for span in config.buffers), tuple(stubs)


def _execute(config: RunConfig, args, buffers, stubs, *, instructions: int, run_timeout_ms: int,
             coverage: bool, snapshot: bool, touched: bool = False) -> tuple[dict, Session]:
    session = Session(config.case, buffers, config.registers, args=args, stubs=stubs, syscalls=config.syscalls)
    if config.checkpoints:
        session.set_checkpoints(config.checkpoints)
    if coverage:
        session.set_coverage(True)
    if touched:
        session.set_touched(True)
    return session.run(instructions, run_timeout_ms, 0, inline_timeout=True, snapshot_registers=snapshot), session


def _touched_ranges(session: Session) -> list[tuple[int, int]]:
    """Merge the reads and writes of one run into address intervals."""
    intervals: list[tuple[int, int]] = []
    for address, size in sorted(session.touched or ()):
        if intervals and address <= intervals[-1][1]:
            intervals[-1] = (intervals[-1][0], max(intervals[-1][1], address + size))
        else:
            intervals.append((address, address + size))
    return intervals


def _classify(result: dict) -> str:
    reason = result["reason"]
    if reason in TERMINAL_STOPS:
        return reason
    if reason == "breakpoint":
        kind = result["detail"].get("checkpoint", {}).get("kind")
        return kind if kind in ("success", "failure") else "stopped"
    if reason in {"outside_code", "unmodeled_system_call"}:
        return "unmodeled"
    if reason in CRASH_REASONS:
        return "crash"
    if reason in {"timeout", "instruction_limit", "stub_limit"}:
        return "budget_exhausted"
    if reason in ENGINE_FAILURES or reason in {"stub_error", "syscall_error"}:
        return "blocked"
    if reason == "branch_mismatch":
        return "assertion_failed"
    return "other"


def _signature(kind: str, result: dict) -> str:
    """Group findings that stop the same way at the same instruction."""
    stop, detail = result["stop"], result["detail"]
    parts = [kind, result["reason"], stop.get("instruction_pc") or stop.get("pc")]
    if kind == "crash":
        parts.append(detail.get("evidence_kind") or detail.get("access") or "")
    elif kind == "failure":
        parts.append(detail["checkpoint"]["address"])
    elif kind == "unmodeled":
        parts.append(detail.get("import") or detail.get("address"))
    return "|".join(str(part) for part in parts)


def _interesting_words(width: int) -> tuple[int, ...]:
    mask = (1 << (width * 8)) - 1
    return tuple(value & mask for value in _BASE_WORDS)


def _mutate_word(rng: random.Random, data: bytearray, start: int, width: int, corpus: list[bytes]) -> None:
    mask = (1 << (width * 8)) - 1
    current = int.from_bytes(data[start:start + width], "little")
    choice = rng.randrange(6)
    if choice == 0:
        value = rng.choice(_interesting_words(width))
    elif choice == 1:
        value = current + rng.choice((-16, -8, -4, -2, -1, 1, 2, 4, 8, 16))
    elif choice == 2:
        value = current ^ (1 << rng.randrange(width * 8))
    elif choice == 3:
        value = rng.getrandbits(width * 8)
    elif choice == 4:
        value = int.from_bytes(rng.choice(corpus)[start:start + width], "little")
    else:
        value = current * 2 if current < (mask >> 1) else current // 2
    data[start:start + width] = (value & mask).to_bytes(width, "little")


def _mutate_bytes(rng: random.Random, data: bytearray, start: int, end: int, tokens: tuple[bytes, ...],
                  corpus: list[bytes]) -> None:
    size = end - start
    choice = rng.randrange(8)
    if choice == 0:  # flip a few bits
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(start, end)] ^= 1 << rng.randrange(8)
    elif choice == 1:  # one interesting byte
        data[rng.randrange(start, end)] = rng.choice(_INTERESTING_BYTES)
    elif choice == 2:  # small arithmetic
        position = rng.randrange(start, end)
        data[position] = (data[position] + rng.choice((-35, -1, 1, 35))) & 0xFF
    elif choice == 3:  # a short random chunk
        length = min(rng.randint(1, 8), size)
        position = rng.randrange(start, end - length + 1)
        data[position:position + length] = bytes(rng.getrandbits(8) for _ in range(length))
    elif choice == 4:  # fill a chunk with one interesting byte
        length = min(rng.randint(1, 32), size)
        position = rng.randrange(start, end - length + 1)
        data[position:position + length] = bytes([rng.choice(_INTERESTING_BYTES)]) * length
    elif choice == 5 and tokens:  # a token the captured data or a common format uses
        token = rng.choice(tokens)[:size]
        position = rng.randrange(start, end - len(token) + 1)
        data[position:position + len(token)] = token
    elif choice == 6 and len(corpus) > 1:  # take the same bytes from another corpus entry
        length = min(rng.randint(1, 64), size)
        position = rng.randrange(start, end - length + 1)
        data[position:position + length] = rng.choice(corpus)[position:position + length]
    else:  # copy a chunk from elsewhere in the same input
        length = min(rng.randint(1, 32), size)
        source = rng.randrange(0, len(data) - length + 1)
        position = rng.randrange(start, end - length + 1)
        data[position:position + length] = data[source:source + length]


def _mutate(rng: random.Random, blob: bytes, layout: Layout, corpus: list[bytes]) -> bytes:
    data = bytearray(blob)
    regions = layout.mutable
    for _ in range(rng.randint(1, 4)):
        region = rng.choices(regions, weights=[item.size for item in regions])[0]
        if region.kind == "arg":
            _mutate_word(rng, data, region.offset, region.size, corpus)
        else:
            _mutate_bytes(rng, data, region.offset, region.offset + region.size, layout.dictionary, corpus)
    return bytes(data)


def _changed(blob: bytes, start: int, value: bytes, flip: bool) -> bytes:
    data = bytearray(blob)
    if flip:
        for index, byte in enumerate(value):
            data[start + index] ^= byte
    else:
        data[start:start + len(value)] = value
    return bytes(data)


def _sweep(layout: Layout):
    """Yield the inputs of a systematic sweep: one interesting value or bit flip at a time.

    A magic byte or a boundary length is found by trying every position with the interesting
    values, which random mutation reaches only by luck. Positions are spread evenly over a
    region larger than MAX_SWEEP_POSITIONS.
    """
    for region in layout.mutable:
        if region.kind == "arg":  # a word is the whole region
            changes = [(value.to_bytes(region.size, "little"), False) for value in _interesting_words(region.size)]
            changes += [((1 << bit).to_bytes(region.size, "little"), True) for bit in range(region.size * 8)]
            for value, flip in changes:
                yield _changed(layout.seed, region.offset, value, flip)
            continue
        for position in range(0, region.size, max(1, region.size // MAX_SWEEP_POSITIONS)):
            for value in _INTERESTING_BYTES:
                yield _changed(layout.seed, region.offset + position, bytes([value]), False)
            for bit in range(8):
                yield _changed(layout.seed, region.offset + position, bytes([1 << bit]), True)


def _fit(data: bytes, size: int) -> bytes:
    return bytes(data[:size]).ljust(size, b"\0")


def _save(config: RunConfig, args, buffers, stubs) -> tuple[str | None, str | None]:
    """Store the inputs of one run as a replayable run configuration."""
    try:
        return export_config(config.case, args=args, registers=config.registers, buffers=buffers,
                             signature=config.signature, checkpoints=config.checkpoints,
                             stubs=stubs_to_json(stubs), syscalls=config.syscalls), None
    except (ValueError, OSError) as error:
        return None, str(error)


def _target(config: RunConfig) -> dict:
    return {"name": config.case.name, "arch": config.case.arch, "abi": config.case.abi,
            "entry": hex(config.case.start), "stop_address": hex(config.case.end)}


def _describe_input(layout: Layout) -> dict:
    return {"size": layout.size, "regions": [region.describe() for region in layout.regions]}


def _finding(config: RunConfig, layout: Layout, kind: str, signature: str, blob: bytes, *,
             instructions: int, run_timeout_ms: int, save: bool) -> dict:
    """Replay one finding from a fresh guest and describe what a reviewer needs."""
    args, buffers, stubs = _inputs(config, layout, blob)
    replay, _ = _execute(config, args, buffers, stubs, instructions=instructions, run_timeout_ms=run_timeout_ms,
                         coverage=False, snapshot=True)
    reproduced = _signature(_classify(replay), replay) == signature
    finding = {
        "kind": kind, "reason": replay["reason"], "signature": signature, "reproduced": reproduced,
        "stop": replay["stop"], "instructions_dispatched": replay["instructions_dispatched"],
        "return_value": replay["stop"]["return_value"], "changed_registers": replay["changed_registers"],
        "stubs": replay["stubs"], "stub_output": replay["stub_output"],
        "input": {"size": len(blob), "hex": blob.hex() if len(blob) <= MAX_INLINE_INPUT else None,
                 "preview_hex": blob[:64].hex()},
    }
    if save:
        finding["config_id"], error = _save(config, args, buffers, stubs)
        if error:
            finding["save_error"] = error
    return finding


def fuzz(config: RunConfig, *, regions=None, max_runs: int = DEFAULT_RUNS, timeout_ms: int = DEFAULT_TIMEOUT_MS,
         instructions: int = DEFAULT_INSTRUCTIONS, run_timeout_ms: int = DEFAULT_RUN_TIMEOUT_MS, seed: int = 0,
         seeds=(), seed_dir=None, save: bool = True, progress=None, stop=None) -> dict:
    """Fuzz a saved configuration and report every input that ends a run abnormally.

    regions selects what to mutate; without it every buffer, stub input and non-pointer argument
    is used. seeds are extra input blobs (AFL++ files, for example) to start from, and seed_dir
    receives the corpus and the crashing inputs as AFL++-style files. save stores the inputs of
    each finding as a run configuration and reports its ID. progress receives a running count
    of runs, corpus entries, edges and findings, and stop is polled before each run so a caller
    can end the search early.
    """
    _size(max_runs, 1, MAX_RUNS, "max_runs ")
    _size(timeout_ms, 1, MAX_TIMEOUT_MS, "timeout_ms ")
    _size(instructions, 1, MAX_STEPS, "instructions ")
    _size(run_timeout_ms, 1, MAX_RUN_TIMEOUT_MS, "run_timeout_ms ")
    if type(seed) is not int or type(save) is not bool:
        raise ValueError("seed 须为整数，save 须为布尔值。")
    touched: list[tuple[int, int]] = []
    if regions is None:
        # One profiling run shows which buffer bytes the function actually reads and writes.
        _, probe = _execute(config, config.args, config.buffers, config.stubs, instructions=instructions,
                            run_timeout_ms=run_timeout_ms, coverage=False, snapshot=False, touched=True)
        touched = _touched_ranges(probe)
    layout = build_layout(config, regions, touched)
    rng = random.Random(seed)
    corpus = [layout.seed]
    seen = {layout.seed}
    for data in seeds:
        blob = _fit(data, layout.size)
        if blob not in seen and len(corpus) < MAX_CORPUS:
            seen.add(blob)
            corpus.append(blob)
    edges: set = set()
    findings: dict[str, tuple] = {}
    unmodeled: dict[str, dict] = {}
    interruptions: dict[str, dict] = {}
    outcomes: Counter = Counter()
    returns: Counter = Counter()
    baseline = None
    started = monotonic()
    deadline = started + timeout_ms / 1000
    sweep = _sweep(layout)
    sweep_limit = max_runs // 2
    swept = 0
    runs = 0
    stopped = False
    while runs < max_runs and (runs == 0 or monotonic() < deadline):
        if stop is not None and stop():
            stopped = True
            break
        candidate = None if runs == 0 or swept >= sweep_limit else next(sweep, None)
        if runs == 0:
            blob = corpus[0]
        elif candidate is not None:
            blob = candidate
            swept += 1
        else:
            blob = _mutate(rng, rng.choice(corpus), layout, corpus)
        args, buffers, stubs = _inputs(config, layout, blob)
        result, session = _execute(config, args, buffers, stubs, instructions=instructions,
                                   run_timeout_ms=run_timeout_ms, coverage=True, snapshot=False)
        runs += 1
        kind = _classify(result)
        outcomes[kind] += 1
        if kind == "returned" and (result["return_value"] in returns or len(returns) < MAX_RETURN_VALUES):
            returns[result["return_value"]] += 1
        if runs == 1:
            baseline = {"kind": kind, "reason": result["reason"], "stop": result["stop"],
                        "return_value": result["stop"]["return_value"],
                        "instructions_dispatched": result["instructions_dispatched"],
                        "edges": len(session.coverage), "stub_warnings": result["stub_warnings"]}
        if session.coverage - edges:
            edges |= session.coverage
            if blob not in seen and len(corpus) < MAX_CORPUS:
                seen.add(blob)
                corpus.append(blob)
        if kind in FINDING_KINDS:
            signature = _signature(kind, result)
            if signature not in findings and len(findings) < MAX_FINDINGS:
                findings[signature] = (kind, signature, bytes(blob))
        elif kind == "unmodeled":
            signature = _signature(kind, result)
            unmodeled.setdefault(signature, {"reason": result["reason"], "stop": result["stop"]})
        elif kind in {"blocked", "budget_exhausted", "assertion_failed"}:
            item = interruptions.setdefault(result["reason"], {"kind": kind, "reason": result["reason"],
                                                                "stop": result["stop"], "count": 0})
            item["count"] += 1
        if progress is not None and not runs & 0x3F:
            progress({"runs": runs, "corpus": len(corpus), "edges": len(edges), "findings": len(findings)})
    elapsed = monotonic() - started
    reported = [_finding(config, layout, kind, signature, blob, instructions=instructions,
                         run_timeout_ms=run_timeout_ms, save=save)
                for kind, signature, blob in findings.values()]
    report = {
        "version": 1, "target": _target(config), "input": _describe_input(layout),
        "budget": {"max_runs": max_runs, "timeout_ms": timeout_ms, "instructions": instructions,
                   "run_timeout_ms": run_timeout_ms, "seed": seed},
        "status": "stopped" if stopped else "completed" if runs >= max_runs else "budget_exhausted",
        "runs": runs, "elapsed_ms": int(elapsed * 1000), "runs_per_second": round(runs / elapsed, 1) if elapsed else None,
        "sweep_runs": swept,
        "outcomes": dict(outcomes), "return_values": dict(returns),
        "coverage": {"edges": len(edges), "instructions": len({address for edge in edges for address in edge if address is not None})},
        "corpus": len(corpus), "baseline": baseline, "findings": reported,
        "unmodeled": list(unmodeled.values()),
        "interruptions": list(interruptions.values()),
    }
    if seed_dir is not None:
        crashes = [blob for kind, _, blob in findings.values() if kind == "crash"]
        report["seeds"] = write_seeds(seed_dir, corpus, crashes)
    return report


def replay_inputs(config: RunConfig, files, *, regions=None, instructions: int = DEFAULT_INSTRUCTIONS,
                  run_timeout_ms: int = DEFAULT_RUN_TIMEOUT_MS, save: bool = True) -> dict:
    """Run each input file through the captured function and classify what it does.

    An AFL++ output directory works as is: its queue, crashes and hangs folders are read, or its
    files when it has none of those folders. Each input is padded or cut to the input size.
    """
    _size(instructions, 1, MAX_STEPS, "instructions ")
    _size(run_timeout_ms, 1, MAX_RUN_TIMEOUT_MS, "run_timeout_ms ")
    if type(save) is not bool:
        raise ValueError("save 须为布尔值。")
    layout = build_layout(config, regions)
    counts: Counter = Counter()
    results = []
    for name, data in files:
        args, buffers, stubs = _inputs(config, layout, _fit(data, layout.size))
        result, _ = _execute(config, args, buffers, stubs, instructions=instructions, run_timeout_ms=run_timeout_ms,
                             coverage=False, snapshot=True)
        kind = _classify(result)
        counts[kind] += 1
        item = {"name": name, "size": len(data), "kind": kind, "reason": result["reason"], "stop": result["stop"],
                "instructions_dispatched": result["instructions_dispatched"], "return_value": result["stop"]["return_value"]}
        if kind in FINDING_KINDS:
            item["signature"] = _signature(kind, result)
            if save:
                item["config_id"], error = _save(config, args, buffers, stubs)
                if error:
                    item["save_error"] = error
        results.append(item)
    return {"version": 1, "target": _target(config), "input": _describe_input(layout),
            "counts": dict(counts), "results": results}


def read_seed_files(paths, *, limit: int = MAX_SEED_FILES) -> list[tuple[str, bytes]]:
    """Read AFL++-style input files by name, bounded in count and size."""
    selected: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            folders = [path / name for name in SEED_FOLDERS if (path / name).is_dir()]
            for folder in folders or [path]:
                selected.extend(sorted(item for item in folder.iterdir() if item.is_file()))
        elif path.is_file():
            selected.append(path)
        else:
            raise ValueError(f"找不到输入文件或目录：{path}")
    if len(selected) > limit:
        raise ValueError(f"一次最多读取 {limit} 个输入文件。")
    result = []
    for path in selected:
        with path.open("rb") as stream:
            data = stream.read(MAX_INPUT_SIZE + 1)
        if len(data) > MAX_INPUT_SIZE:
            raise ValueError(f"输入文件 {path.name!r} 超过 {MAX_INPUT_SIZE} 字节。")
        result.append((path.name, data))
    return result


def write_seeds(directory, queue, crashes) -> dict:
    """Write the corpus and the crashing inputs into a new or empty directory."""
    target = Path(directory)
    try:
        target.mkdir()
    except FileExistsError:
        pass
    if not target.is_dir() or next(target.iterdir(), None) is not None:
        raise ValueError("请选择新的目录或空目录保存种子。")
    written = {}
    for folder, prefix, blobs in (("queue", "seed", queue), ("crashes", "crash", crashes)):
        if not blobs:
            continue
        (target / folder).mkdir()
        for index, blob in enumerate(blobs, 1):
            (target / folder / f"{prefix}-{index:04d}.bin").write_bytes(bytes(blob))
        written[folder] = len(blobs)
    return {"directory": str(target), **written}
