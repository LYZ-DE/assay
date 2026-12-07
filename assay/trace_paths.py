"""Group saved concrete runs by observed basic-block transitions."""

from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from hashlib import sha256
from os import fstat
from pathlib import Path
from struct import Struct

from .case import Case
from .stop_info import TERMINAL_STOPS
from .trace_query import MAX_HEADER_BYTES, MAX_ROW_BYTES, _address, _json_line, _summary, _uint


MAX_TRACES = 4096
MAX_DISTINCT_EDGES = 65_536
MAX_EXAMPLE_DISPATCHERS = 8
MAX_EXAMPLE_EDGES = 8
MAX_DISPATCHER_ROUTES = 3
MAX_ROUTE_CANDIDATES = 6
MAX_CLUSTER_EDGE_DETAILS = 262_144
_PAIR = Struct(">QQ")
_WORD = Struct(">Q")


@dataclass(slots=True)
class _Route:
    example: str
    example_sequence: int
    via: tuple[int, ...]
    via_omitted: int
    hits: int = 0

    def report(self):
        return {
            "example": self.example, "example_sequence": self.example_sequence,
            "via": list(self.via), "via_omitted": self.via_omitted, "hits": self.hits,
        }


@dataclass(slots=True)
class _FoldedEdge:
    hits: int = 0
    trace_count: int = 0
    direct: _Route | None = None
    routes: dict[bytes, _Route] = field(default_factory=dict)
    cancellations: int = 0
    first_route: bytes | None = None

    def record(self, file, sequence, via, via_count, digest):
        self.hits += 1
        if digest is None:
            if self.direct is None:
                self.direct = _Route(file, sequence, (), 0)
            self.direct.hits += 1
            return

        route = self.routes.get(digest)
        if route is None:
            if self.first_route is None:
                self.first_route = digest
            if len(self.routes) == MAX_ROUTE_CANDIDATES:
                # Misra–Gries removes one observation from each retained
                # route and the new route. A discarded route has at most
                # one observation per cancellation.
                self.cancellations += 1
                for key, candidate in tuple(self.routes.items()):
                    candidate.hits -= 1
                    if not candidate.hits:
                        del self.routes[key]
                return
            route = self.routes[digest] = _Route(file, sequence, tuple(via), via_count - len(via))
        route.hits += 1

    def prepare_recount(self):
        if not self.routes and self.first_route is not None:
            # Keep one witness even if every candidate was cancelled.
            self.routes[self.first_route] = _Route("", 0, (), 0)
        for route in self.routes.values():
            route.hits = 0

    def recount(self, file, sequence, via, via_count, digest):
        route = self.routes.get(digest)
        if route is None:
            return
        if not route.hits:
            self.routes[digest] = route = _Route(file, sequence, tuple(via), via_count - len(via))
        route.hits += 1

    def report(self, edge):
        ranked = sorted(self.routes.values(), key=lambda route: (-route.hits, route.via, route.via_omitted,
                                                                route.example, route.example_sequence))
        dispatched = ranked[:MAX_DISPATCHER_ROUTES]
        direct_hits = self.direct.hits if self.direct else 0
        untracked = self.hits - direct_hits - sum(route.hits for route in ranked)
        upper_bound = min(self.cancellations, untracked)
        exact = upper_bound == 0 or (len(dispatched) == MAX_DISPATCHER_ROUTES
                                     and dispatched[-1].hits > upper_bound)
        representative = dispatched[0] if dispatched and dispatched[0].hits >= direct_hits else self.direct
        witness = representative.report()
        witness["example_route_hits"] = witness.pop("hits")
        routes = [self.direct.report()] if self.direct else []
        return dict(
            witness, source=edge[0], target=edge[1], hits=self.hits, trace_count=self.trace_count,
            direct_hits=direct_hits, other_route_hits=self.hits - direct_hits - sum(route.hits for route in dispatched),
            routes=routes + [route.report() for route in dispatched],
            route_ranking={"status": "exact" if exact else "bounded", "untracked_route_max_hits": upper_bound},
        )


def _index_blocks(blocks, dispatchers):
    ranges = sorted(blocks)
    if not ranges:
        raise ValueError("当前选区没有可用的基本块。")
    starts = []
    ends = []
    for start, end in ranges:
        _uint(start, "Block start")
        _uint(end, "Block end", minimum=start + 1)
        if ends and start < ends[-1]:
            raise ValueError("基本块地址范围重叠。")
        starts.append(start)
        ends.append(end)
    if dispatchers - set(starts):
        raise ValueError("分发器必须是当前选区内的基本块。")
    return starts, ends


def _code_spans(case):
    return {(hex(span.start), hex(span.end)): sha256(span.data).hexdigest()
            for span in case.spans if span.kind == "code"}


def _check_case(case, expected_ranges, header, summary):
    target = summary["case"]
    if (target["arch"], target["abi"], target["start"], target["end"]) != (
        case.arch, case.abi, hex(case.start), hex(case.end)
    ):
        raise ValueError("Trace 的架构、调用约定或函数范围与当前选区不符。")
    records = header["case"].get("ranges")
    if not isinstance(records, list) or any(not isinstance(record, dict) for record in records):
        raise ValueError("Trace 缺少有效的代码范围。")
    actual = {}
    for record in records:
        if record.get("kind") == "code":
            addresses = (_address(record.get("start"), "Code start"),
                         _address(record.get("end"), "Code end"))
            if addresses in actual:
                raise ValueError("Trace 有重复的代码范围。")
            actual[addresses] = record.get("sha256")
    if any(actual.get(addresses) != digest for addresses, digest in expected_ranges.items()):
        raise ValueError("Trace 的代码字节与当前选区不符。")


class _Projection:
    """Project one streamed trace and aggregate folded edges in the shared counts."""

    def __init__(self, dispatchers, fold_counts, file, *, recount_only=False):
        self.dispatchers = dispatchers
        self.fold_counts = fold_counts
        self.file = file
        self.recount_only = recount_only
        self.observed = Counter()
        self.folded = set()
        self.visited = set()
        self.gaps = 0
        self._broken = False
        self._previous = None
        self._source = None
        self._source_sequence = 0
        self._via = []
        self._via_count = 0
        self._via_hash = None

    def _clear_route(self):
        self._via.clear()
        self._via_count = 0
        self._via_hash = None

    def interrupt(self):
        if not self._broken:
            self.gaps += 1
        self._broken = True
        self._previous = None
        self._source = None
        self._clear_route()

    def visit(self, block, sequence):
        self._broken = False
        self.visited.add(block)
        if self._previous is not None:
            self.observed[self._previous, block] += 1
            if len(self.observed) > MAX_DISTINCT_EDGES:
                raise ValueError(f"单份 Trace 的不同转移超过 {MAX_DISTINCT_EDGES:,} 条。")
            if self._previous not in self.dispatchers:
                self._source_sequence = sequence - 1
        self._previous = block

        if block in self.dispatchers:
            if self._source is not None:
                if self._via_hash is None:
                    self._via_hash = sha256()
                self._via_hash.update(_WORD.pack(block))
                self._via_count += 1
                if len(self._via) < MAX_EXAMPLE_DISPATCHERS:
                    self._via.append(block)
            return

        if self._source is not None:
            edge = self._source, block
            counts = self.fold_counts.get(edge)
            digest = self._via_hash.digest() if self._via_hash is not None else None
            if self.recount_only:
                if counts is not None and digest is not None:
                    counts.recount(self.file, self._source_sequence, self._via, self._via_count, digest)
            else:
                if counts is None:
                    if len(self.fold_counts) >= MAX_DISTINCT_EDGES:
                        raise ValueError(f"不同的归并边超过 {MAX_DISTINCT_EDGES:,} 条，请缩小范围。")
                    counts = self.fold_counts[edge] = _FoldedEdge()
                if edge not in self.folded:
                    self.folded.add(edge)
                    counts.trace_count += 1
                counts.record(self.file, self._source_sequence, self._via, self._via_count, digest)
        self._source = block
        self._clear_route()


def _file_stamp(stream):
    info = fstat(stream.fileno())
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _project_trace(path, case, expected_ranges, starts, ends, projection, cancelled, *, expected_stamp=None):
    if not path.is_file():
        raise ValueError("请选择已有的 Trace 文件。")
    with path.open("rb") as stream:
        stamp = _file_stamp(stream)
        if expected_stamp is not None and stamp != expected_stamp:
            raise ValueError("Trace 在统计时发生变化，请重新归并。")
        header = _json_line(stream, MAX_HEADER_BYTES, "trace header")
        summary = _summary(header)
        _check_case(case, expected_ranges, header, summary)
        last_sequence = 0
        previous_end = previous_next = previous_block = None
        for _ in range(summary["retained"]):
            if cancelled and cancelled():
                raise InterruptedError
            row = _json_line(stream, MAX_ROW_BYTES, "trace row")
            sequence = _uint(row.get("sequence"), "Trace sequence",
                             minimum=last_sequence + 1, maximum=summary["total"])
            address = int(_address(row.get("address"), "Instruction address"), 16)
            size = _uint(row.get("size"), "Instruction size", minimum=1)
            next_pc = int(_address(row.get("next_pc"), "Next PC"), 16)
            status = row.get("status")
            if status not in ("completed", "partial", "unconfirmed"):
                raise ValueError("无效的 Trace 指令状态。")
            if sequence != last_sequence + 1 or (previous_next is not None and previous_next != address):
                projection.interrupt()
                previous_end = previous_next = previous_block = None
            last_sequence = sequence

            index = bisect_right(starts, address) - 1
            if status != "completed" or index < 0 or address + size > ends[index]:
                projection.interrupt()
                previous_end = previous_next = previous_block = None
                continue
            block = starts[index]
            if block != previous_block or address != previous_end:
                projection.visit(block, sequence)
            previous_end, previous_next, previous_block = address + size, next_pc, block

        if stream.read(1):
            raise ValueError("Trace 行数超过文件头所记录的数量。")
        if last_sequence < summary["total"]:
            projection.interrupt()
        if _file_stamp(stream) != stamp:
            raise ValueError("Trace 在统计时发生变化，请重新归并。")
        partial = not projection.visited or projection.gaps > 0 or summary["stop"]["reason"] not in TERMINAL_STOPS
        return partial, stamp


def _input_paths(paths, cancelled):
    inputs = set()
    for source in paths:
        if cancelled and cancelled():
            raise InterruptedError
        path = Path(source)
        try:
            inputs.add(path.resolve())
        except (OSError, ValueError, RuntimeError) as error:
            raise ValueError(f"{path.name}：{error}") from error
        if len(inputs) > MAX_TRACES:
            raise ValueError(f"一次最多分析 {MAX_TRACES:,} 份 Trace。")
    return sorted(inputs)


def _cluster_key(edges, visited, partial):
    # Hash sorted fixed-width values so clustering memory does not grow with
    # the size of each member's edge set.
    digest = sha256()
    if edges:
        for edge in edges:
            digest.update(_PAIR.pack(*edge))
    else:
        for block in sorted(visited):
            digest.update(_WORD.pack(block))
    return bool(edges), partial, digest.digest()


def analyze_paths(
    case: Case,
    blocks: Iterable[tuple[int, int]],
    dispatcher_blocks: Iterable[int],
    paths: Iterable[str | Path],
    *,
    cancelled: Callable[[], bool] | None = None,
) -> dict:
    """Summarize observed transitions and group runs with the same folded edges.

    A gap is a continuous interruption in observable in-function execution.
    A run is also partial when no selected blocks were observed or its
    emulation did not reach a terminal stop. A witness refers to the
    instruction that departed the source block. The group edge lists have a
    shared size budget in addition to the eight preview edges per group.
    Dispatcher routes are keyed on their full sequence, even if their display
    is truncated. If there are too many route candidates, a second pass counts
    the retained candidates exactly and reports any uncertainty in the ranking.
    """
    dispatchers = set(dispatcher_blocks)
    starts, ends = _index_blocks(blocks, dispatchers)
    expected_ranges = _code_spans(case)
    if not expected_ranges:
        raise ValueError("当前选区没有用于匹配 Trace 的代码。")

    inputs = _input_paths(paths, cancelled)
    stamps = {}
    clusters = {}
    folded_edges = {}
    observed_edges = Counter()
    gap_count = partial_trace_count = 0
    remaining_details = MAX_CLUSTER_EDGE_DETAILS
    for path in inputs:
        if cancelled and cancelled():
            raise InterruptedError
        try:
            projection = _Projection(dispatchers, folded_edges, path.name)
            partial, stamps[path] = _project_trace(path, case, expected_ranges, starts, ends, projection, cancelled)
        except InterruptedError:
            raise
        except (OSError, ValueError, RuntimeError) as error:
            raise ValueError(f"{path.name}：{error}") from error

        gap_count += projection.gaps
        partial_trace_count += partial
        observed_edges.update(projection.observed)
        if len(observed_edges) > MAX_DISTINCT_EDGES:
            raise ValueError(f"不同的基本块转移超过 {MAX_DISTINCT_EDGES:,} 条，请缩小范围。")

        ordered_edges = sorted(projection.folded)
        key = _cluster_key(ordered_edges, projection.visited, partial)
        cluster = clusters.get(key)
        if cluster is None:
            detail = ordered_edges[:MAX_EXAMPLE_EDGES + remaining_details]
            remaining_details -= max(0, len(detail) - MAX_EXAMPLE_EDGES)
            cluster = clusters[key] = {
                "trace_count": 0, "example": path.name, "edge_count": len(ordered_edges),
                "partial": partial, "example_edges": detail[:MAX_EXAMPLE_EDGES],
                "edges": detail, "edges_omitted": len(ordered_edges) - len(detail),
            }
        cluster["trace_count"] += 1

    recounts = {edge: counts for edge, counts in folded_edges.items() if counts.cancellations}
    if recounts:
        for counts in recounts.values():
            counts.prepare_recount()
        for path in inputs:
            if cancelled and cancelled():
                raise InterruptedError
            try:
                projection = _Projection(dispatchers, recounts, path.name, recount_only=True)
                _project_trace(path, case, expected_ranges, starts, ends, projection, cancelled,
                               expected_stamp=stamps[path])
            except InterruptedError:
                raise
            except (OSError, ValueError, RuntimeError) as error:
                raise ValueError(f"{path.name}：{error}") from error

    return {
        "trace_count": len(inputs),
        "gap_count": gap_count,
        "partial_trace_count": partial_trace_count,
        "clusters": sorted(clusters.values(), key=lambda item: -item["trace_count"]),
        "edges": [counts.report(edge) for edge, counts in sorted(
            folded_edges.items(), key=lambda item: (-item[1].hits, item[0]),
        )],
        "observed_edges": [{"source": edge[0], "target": edge[1], "hits": count}
                           for edge, count in sorted(observed_edges.items())],
    }
