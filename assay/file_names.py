"""File name conventions for the documents the panel saves.

The project was renamed to Assay, so new documents use `.assay-*.json`. Every
filter still lists the extension used before the rename, so existing files stay
selectable and names the user types are never rewritten.
"""

from pathlib import Path


ANALYSIS_SUFFIX = ".assay-analysis.json"
LEGACY_ANALYSIS_SUFFIX = ".lqanalysis.json"
SUITE_SUFFIX = ".assay-test.json"
LEGACY_SUITE_SUFFIX = ".lqtest.json"
PATHS_SUFFIX = ".assay-paths.json"
LEGACY_PATHS_SUFFIX = ".lqpaths.json"


def name_filter(label: str, suffix: str, legacy: str) -> str:
    """List the current extension first and keep the old one selectable."""
    return f"{label} (*{suffix} *{legacy});;JSON (*.json)"


def with_suffix(filename: str, suffix: str) -> str:
    """Give a name typed without any extension the current one."""
    return filename if Path(filename).suffix else filename + suffix


ANALYSIS_FILTER = name_filter("分析请求", ANALYSIS_SUFFIX, LEGACY_ANALYSIS_SUFFIX)
SUITE_FILTER = name_filter("Assay 回归用例", SUITE_SUFFIX, LEGACY_SUITE_SUFFIX)
PATHS_FILTER = name_filter("路径归并", PATHS_SUFFIX, LEGACY_PATHS_SUFFIX)
