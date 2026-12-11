"""Find which captured memory decides a goal, without being told where the input is.

Every non-code span is symbolized in chunks. A chunk that appears in the path constraints of
the state that reaches the goal is part of the decision; the influencing chunks are then
symbolized byte by byte so the reported ranges are exact. Because the memory is symbolic, the
same run also yields concrete bytes that reach the goal.

Symbolizing memory also symbolizes the pointers it holds, and a pointer cannot be dereferenced
while it is symbolic. The search therefore pins such an address to one mapped value and keeps
going; the constraints it adds for that are not treated as decisions of the program, and the
report lists the choices.
"""

from .angr_backend import pin_summary, prepare_state
from .case import Case, number


DEFAULT_CHUNK_SIZE = 256
DEFAULT_MAX_CHUNKS = 512
MAX_CHUNK_SIZE = 4096
MAX_REFINE_BYTES = 2048
MAX_REFINE_RANGES = 8


def plan_chunks(case: Case, chunk_size: int = DEFAULT_CHUNK_SIZE,
                max_chunks: int = DEFAULT_MAX_CHUNKS,
                regions: list[tuple[int, int, str]] | None = None) -> tuple[list[tuple[int, int, str]], list[dict]]:
    """Split candidate memory into bounded symbolic chunks.

    Pass regions to restrict the search to memory the caller already knows matters, such as
    the chunks a baseline run actually accessed.
    """
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE or not 1 <= max_chunks <= 4096:
        raise ValueError(f"分块大小为 1 至 {MAX_CHUNK_SIZE} 字节，最多 4096 块。")
    chunks: list[tuple[int, int, str]] = []
    spans = regions if regions is not None else [
        (span.start, span.end - span.start, span.kind)
        for span in sorted((item for item in case.spans if item.kind != "code"), key=lambda item: item.start)]
    for start, length, kind in spans:
        for offset in range(0, length, chunk_size):
            chunks.append((start + offset, min(chunk_size, length - offset), kind))
    skipped = [{"address": hex(address), "size": size, "kind": kind}
               for address, size, kind in chunks[max_chunks:]]
    return chunks[:max_chunks], skipped


def accessed_regions(spans, accessed, chunk_size: int) -> list[tuple[int, int, str]]:
    """Clip the chunks a baseline run touched to the captured non-code spans.

    ``accessed`` holds chunk-aligned addresses, as the engine records them. Restricting the
    search to this memory keeps pointers the program never read concrete, which makes a large
    captured stack far cheaper to search.
    """
    regions: list[tuple[int, int, str]] = []
    for span in sorted((item for item in spans if item.kind != "code"), key=lambda item: item.start):
        for start in range(span.start // chunk_size * chunk_size, span.end, chunk_size):
            if start not in accessed:
                continue
            begin, end = max(start, span.start), min(start + chunk_size, span.end)
            if begin < end:
                regions.append((begin, end - begin, span.kind))
    return regions


def _search(case: Case, spec: dict, regions, args, registers, stubs, pins, symbolic=None,
            search_stubs=None):
    """Symbolize the given regions and search for a path that reaches the goal."""
    from angr import claripy

    from .path_solver import _walk
    from .stubs import bind_stubs, new_stub_state, parse_stubs, prepare_angr_stubs

    find = number(spec["find"])
    avoid = [number(item) for item in spec.get("avoid", [])]
    project, state, code, _, return_pc, _ = prepare_state(case, args, registers, pins=pins)
    configured = parse_stubs(list(stubs if search_stubs is None else search_stubs))
    direct, hooked, missing = prepare_angr_stubs(project, case, configured)
    table, _, imports = bind_stubs(case, direct)
    variables = {}
    for address, size, kind in regions:
        name = f"chunk_{address:x}"
        state.memory.store(address, claripy.BVS(name, size * 8), inspect=False, disable_actions=True)
        variables[name] = {"kind": kind, "address": address, "size": size}
    if symbolic is not None:
        for name, (source, offset, size) in symbolic.variables.items():
            variables[name] = {"kind": "stub_input", "source": source, "offset": offset, "size": size}
    walk_spec = {"find": find, "avoid": avoid, "inputs": [], "constraints": [],
                 "instructions": number(spec.get("instructions", 10000)),
                 "timeout_ms": number(spec.get("timeout_ms", 20000))}
    found, search = _walk(project, state, case, code, return_pc, walk_spec, table,
                          new_stub_state(direct), imports, list(variables), pins=pins, symbolic=symbolic)
    return found, search, variables, hooked, missing


def _stub_sources(stubs) -> dict[str, bytes]:
    """The bytes the configured stubs hand to the program: virtual files and standard input."""
    sources: dict[str, bytes] = {}
    for raw in stubs:
        params = raw.get("params") or {}
        for path, data in (params.get("files") or {}).items():
            sources[str(path)] = bytes.fromhex(data) if isinstance(data, str) else bytes(data)
        if "stdin" in params:
            value = params["stdin"]
            sources["stdin"] = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    return sources


def _symbolic_regions(sources: dict[str, bytes], chunk_size: int) -> list[tuple[str, int, int]]:
    regions = []
    for source, data in sorted(sources.items()):
        for offset in range(0, len(data), chunk_size):
            regions.append((source, offset, min(chunk_size, len(data) - offset)))
    return regions


def _deciding_ranges(found, variables, pins=()) -> list[dict]:
    """Merge the symbolic regions that appear in the path constraints of the goal state.

    The constraints the search added to pin a pointer dereference are skipped: they record the
    search's own choice, not a condition the program put on the input.
    """
    from .path_solver import pin_key, variable_owner

    ignored = {pin_key(constraint) for item in pins for constraint in item.get("constraints", ())}
    mentioned = set()
    for constraint in found.solver.constraints:
        if pin_key(constraint) in ignored:
            continue
        for variable in getattr(constraint, "variables", frozenset()):
            owner = variable_owner(variable, variables)
            if owner is not None:
                mentioned.add(owner)
    merged: list[dict] = []
    for entry in sorted((variables[name] for name in mentioned), key=_sort_key):
        if merged and _contiguous(merged[-1], entry):
            merged[-1]["size"] += entry["size"]
        else:
            merged.append(dict(entry))
    return merged


def _sort_key(entry: dict):
    if entry["kind"] == "stub_input":
        return (1, entry["source"], entry["offset"], entry["size"])
    return (0, entry["address"], entry["size"], entry["kind"])


def _contiguous(previous: dict, entry: dict) -> bool:
    if previous["kind"] != entry["kind"]:
        return False
    if entry["kind"] == "stub_input":
        return (previous["source"] == entry["source"]
                and previous["offset"] + previous["size"] == entry["offset"])
    return previous["address"] + previous["size"] == entry["address"]


def _candidate(found, ranges, symbolic=None) -> list[dict]:
    """Evaluate the deciding ranges as the bytes the replay must use, in address order.

    The chunks are stored big-endian, so a big-endian read plus the solver's byte cast yields
    the memory layout the fixed-input replay writes back; a little-endian read would reverse
    every multi-byte candidate. A stub input has no guest address, so its bytes come from the
    symbolic source instead.
    """
    result = []
    for item in ranges:
        if item["kind"] == "stub_input":
            data = found.solver.eval(symbolic.read(item["source"], item["offset"], item["size"]),
                                     cast_to=bytes)
            result.append({"source": item["source"], "offset": item["offset"], "size": item["size"],
                           "kind": "stub_input", "hex": data.hex()})
            continue
        data = found.solver.eval(found.memory.load(item["address"], item["size"], endness="Iend_BE",
                                                   inspect=False, disable_actions=True), cast_to=bytes)
        result.append({"address": hex(item["address"]), "size": item["size"], "kind": item["kind"],
                       "hex": data.hex()})
    return result


def discover(case: Case, spec: dict, *, args=None, registers=None, stubs=()) -> dict:
    """Symbolize captured memory and report the ranges that decide the goal.

    Stubs that read guest memory use angr's own procedure models during the search, so the
    bytes they compare stay symbolic. Set stub_inputs in the spec to also symbolize the bytes
    the configured stubs hand to the program. A target that reads a file or standard input has
    no other input to solve for.
    """
    from .stubs import SymbolicInputs, symbolic_search_stubs

    chunk_size = int(spec.get("chunk_size", DEFAULT_CHUNK_SIZE))
    max_chunks = int(spec.get("max_chunks", DEFAULT_MAX_CHUNKS))
    sources = _stub_sources(stubs) if spec.get("stub_inputs") else {}
    # A stub that reads guest memory has to compare symbolic bytes, so the search always uses
    # angr's own model for it; a builtin model would pin the bytes and hide the dependency.
    search_stubs = symbolic_search_stubs(stubs) if stubs else None
    symbolic = SymbolicInputs(sources, _symbolic_regions(sources, chunk_size)) if sources else None
    chunks, skipped = plan_chunks(case, chunk_size, max_chunks, spec.get("regions"))
    pins = []
    found, search, variables, hooked, missing = _search(case, spec, chunks, args, registers, stubs, pins,
                                                        symbolic, search_stubs)
    result = {"status": search["status"], "find": hex(number(spec["find"])),
              "avoid": [hex(number(item)) for item in spec.get("avoid", [])],
              "symbolized": {"chunks": len(chunks), "bytes": sum(size for _, size, _ in chunks),
                             "skipped": skipped},
              "stub_inputs": sorted(sources),
              "search": search, "angr_procedures": hooked, "missing_angr_procedures": missing,
              "pins": pin_summary(pins), "refined": False, "fields": [], "candidate": []}
    if found is None:
        return result
    ranges = _deciding_ranges(found, variables, pins)
    total = sum(item["size"] for item in ranges)
    if ranges and total <= MAX_REFINE_BYTES and len(ranges) <= MAX_REFINE_RANGES:
        # Read-only bytes stay at their captured value while the writable ones are refined:
        # they are not inputs, and a solver free to choose them would make the candidate
        # meaningless. They are still reported, because the comparison depends on them.
        read_only = [item for item in ranges if item["kind"] == "data"]
        bytes_regions = [(item["address"] + offset, 1, item["kind"]) for item in ranges
                         if item["kind"] not in ("stub_input", "data") for offset in range(item["size"])]
        stub_regions = [(item["source"], item["offset"] + offset, 1) for item in ranges
                        if item["kind"] == "stub_input" for offset in range(item["size"])]
        refined_symbolic = SymbolicInputs(sources, stub_regions) if stub_regions else None
        refined_pins = []
        refined, refined_search, refined_variables, _, _ = _search(
            case, spec, bytes_regions, args, registers, stubs, refined_pins,
            refined_symbolic, search_stubs)
        if refined is not None:
            ranges = sorted(_deciding_ranges(refined, refined_variables, refined_pins) + read_only,
                            key=_sort_key)
            found = refined
            symbolic = refined_symbolic
            result["refined"] = True
            result["search"] = refined_search
            result["pins"] = pin_summary(refined_pins)
        elif bytes_regions or stub_regions:
            if refined_search["status"] == "no_solution":
                # The refined search ran to completion and only the coarse search, which was
                # free to change read-only data as well, reached the goal.
                result["status"] = "no_solution"
                result["detail"] = "决定目标的只读数据保持捕获值时无法到达目标，只改变可写输入不够。"
            else:
                # The refined search stopped early, so the goal may still be reachable with the
                # read-only data as captured; keep the coarse evidence and say what is missing.
                result["warning"] = (f"细化搜索以 {refined_search['status']} 结束，没有确认只读数据保持捕获值时"
                                     "能否到达目标；字段与候选来自粗搜索。")
    for item in ranges:
        if item["kind"] == "stub_input":
            result["fields"].append({"source": item["source"], "offset": item["offset"],
                                     "size": item["size"], "kind": "stub_input", "writable": True})
        else:
            result["fields"].append({"address": hex(item["address"]), "size": item["size"],
                                     "kind": item["kind"], "writable": item["kind"] != "data"})
    result["candidate"] = _candidate(found, [item for item in ranges if item["kind"] != "data"], symbolic)
    return result
