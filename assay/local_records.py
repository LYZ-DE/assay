"""Bounded, atomic JSON records in the Assay data directory."""

import json
import os
import re
import stat
import tempfile
from pathlib import Path
from uuid import uuid4

from .case import case_dir


_ID = re.compile(r"[0-9a-f]{32}")


def _reparse(info):
    return getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _directory(category, *, create=False):
    directory = case_dir() / category
    if create:
        directory.mkdir(parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or _reparse(info):
        raise ValueError("Assay records must reside in a regular local directory")
    return directory


def _unique_pairs(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate field in Assay record")
        result[name] = value
    return result


def save_record(category: str, document: dict, *, limit: int, label: str) -> str:
    payload = json.dumps(document, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > limit:
        raise ValueError(f"{label} exceeds the file size limit")
    record_id = uuid4().hex
    directory = _directory(category, create=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".record-", suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(payload)
        temporary.replace(directory / f"{record_id}.json")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return record_id


def load_record(category: str, record_id: str, *, limit: int, label: str) -> object:
    if not isinstance(record_id, str) or not _ID.fullmatch(record_id):
        raise ValueError(f"Expected a 32-character {label.lower()} ID")
    try:
        path = _directory(category) / f"{record_id}.json"
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or _reparse(before):
            raise ValueError(f"{label} must be a regular local file")
        if before.st_size > limit:
            raise ValueError(f"{label} exceeds the file size limit")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened) or _reparse(path.lstat()):
                raise ValueError(f"{label} changed while opening it")
            payload = handle.read(limit + 1)
    except FileNotFoundError as error:
        raise ValueError(f"{label} {record_id} was not found") from error
    if len(payload) > limit:
        raise ValueError(f"{label} exceeds the file size limit")
    try:
        return json.loads(payload, object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError(f"{label} does not contain valid JSON") from error


def recent_record_ids(category: str, *, limit: int) -> list[str]:
    try:
        directory = _directory(category)
    except FileNotFoundError:
        return []
    latest = []
    for entry in directory.iterdir():
        if entry.suffix != ".json" or not _ID.fullmatch(entry.stem):
            continue
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and not _reparse(info):
            latest.append((info.st_mtime_ns, entry.stem))
    return [record_id for _, record_id in sorted(latest, reverse=True)[:limit]]
