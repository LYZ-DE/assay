"""Read selected metrics from an existing AFL or AFL++ statistics snapshot."""

import re
import stat
from pathlib import Path


MAX_STATS_BYTES = 256 * 1024
COUNTERS = frozenset({
    "last_update", "run_time", "cycles_done", "execs_done", "corpus_count", "pending_favs", "pending_total",
    "saved_crashes", "saved_hangs", "edges_found", "total_edges",
})
RATES = frozenset({"execs_per_sec", "execs_ps_last_min"})
PERCENTAGES = frozenset({"bitmap_cvg", "stability"})
METADATA = {"afl_version": r"[A-Za-z0-9.+_-]{1,80}", "target_mode": r"[A-Za-z0-9_.+ -]{1,128}"}
METRICS = COUNTERS | RATES | PERCENTAGES
ALIASES = {"paths_total": "corpus_count", "unique_crashes": "saved_crashes", "unique_hangs": "saved_hangs"}
DECIMAL = r"[0-9]{1,20}(?:\.[0-9]{1,12})?"


def _valid_value(key: str, value: str) -> bool:
    if key in COUNTERS:
        return re.fullmatch(r"[0-9]{1,20}", value) is not None and int(value) < 2**64
    if key in RATES:
        return re.fullmatch(DECIMAL, value) is not None
    if key in PERCENTAGES:
        return re.fullmatch(f"{DECIMAL}%", value) is not None and float(value[:-1]) <= 100
    return re.fullmatch(METADATA[key], value) is not None


def read_fuzzer_stats(path: str | Path) -> dict[str, str]:
    """Read recognized fields from one file, keeping AFL++'s display formatting."""
    filename = Path(path)
    if not stat.S_ISREG(filename.stat().st_mode):
        raise ValueError("请选择普通的 fuzzer_stats 文件。")
    with filename.open("rb") as stream:
        content = stream.read(MAX_STATS_BYTES + 1)
    if len(content) > MAX_STATS_BYTES:
        raise ValueError(f"fuzzer_stats 超过 {MAX_STATS_BYTES // 1024} KiB。")

    stats = {}
    for line in content.decode("utf-8-sig", errors="replace").split("\n"):
        key, separator, value = line.partition(":")
        key = key.strip()
        key = ALIASES.get(key, key)
        if key not in METRICS and key not in METADATA:
            continue
        value = value.strip()
        if key == "target_mode" and separator and not value:
            continue
        if not separator or not _valid_value(key, value):
            raise ValueError(f"fuzzer_stats 中 {key} 的值格式有误。")
        if key in stats:
            raise ValueError(f"fuzzer_stats 中 {key} 字段重复。")
        stats[key] = value
    if not METRICS.intersection(stats):
        raise ValueError("文件中没有可识别的 AFL++ 统计指标。")
    return stats
