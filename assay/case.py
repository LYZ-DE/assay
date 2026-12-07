import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


MAX_IMAGE = 1024 * 1024
MAX_SPANS = 512
MAX_IMPORTS = 512
MAX_IMPORT_NAME = 256
MAX_ADDRESS = (1 << 64) - 1
IMAGE_SPAN_KINDS = frozenset({"code", "data", "writable_data"})


def number(value: int | str) -> int:
    if type(value) is int:
        result = value
    elif isinstance(value, str):
        result = int(value, 0)
    else:
        raise ValueError("Expected an integer or a string such as 0x401000")
    if not 0 <= result <= MAX_ADDRESS:
        raise ValueError("Value must be an unsigned 64-bit integer")
    return result


def call_buffer(data_hex: str, size: int | None, maximum: int) -> bytes:
    """Build a fixed argument buffer from an optional prefix and byte count."""
    if not isinstance(data_hex, str) or len(data_hex) > 3 * maximum:
        raise ValueError(f"Expected up to {maximum} hexadecimal bytes")
    try:
        prefix = bytes.fromhex(data_hex)
    except ValueError:
        raise ValueError("Expected hexadecimal bytes, such as 41 42 00") from None
    length = len(prefix) if size is None else size
    if type(length) is not int or not 1 <= length <= maximum:
        raise ValueError(f"Buffer size must be from 1 to {maximum} bytes")
    if len(prefix) > length:
        raise ValueError("Initial bytes exceed the requested buffer size")
    return prefix.ljust(length, b"\0")


def normalize_checkpoints(case: "Case", value: dict) -> dict[str, int]:
    if not isinstance(value, dict) or set(value) - {"success", "failure"}:
        raise ValueError("Checkpoints accept success and failure instruction addresses")
    checkpoints = {name: number(address) for name, address in value.items()}
    if len(set(checkpoints.values())) != len(checkpoints):
        raise ValueError("Success and failure must use different instructions")
    for name, address in checkpoints.items():
        if address == case.end or not any(span.kind == "code" and span.start <= address < span.end for span in case.spans):
            raise ValueError(f"The {name} checkpoint at {address:#x} must be inside the captured code")
    return checkpoints


def default_data_dir() -> Path:
    if getattr(__loader__, "assay_dll", None) is None:
        project = Path(__file__).resolve().parents[1]
        if not (project / "Assay-Distribution.json").is_file():
            return project
    return portable_data_dir()


def _environment(name: str, legacy: str) -> str | None:
    """Read a setting, still accepting the name the project used before it was renamed."""
    return os.environ.get(name) or os.environ.get(legacy)


def portable_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        current, legacy = base / "Assay", base / "Lqemu"
        # Keep using the directory the project used before the rename until it is migrated.
        return current if current.is_dir() or not legacy.is_dir() else legacy
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Assay"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "assay"


def case_dir() -> Path:
    configured = _environment("ASSAY_CASE_DIR", "LQEMU_CASE_DIR")
    if configured:
        return Path(configured)
    if getattr(__loader__, "assay_dll", None) is None:
        installation = Path(__file__).resolve().with_name("_installation.json")
        if installation.is_file():
            return Path(json.loads(installation.read_text(encoding="utf-8"))["case_dir"])
    return default_data_dir() / "cases"


def case_path(case_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}", case_id):
        raise ValueError("Expected a case ID printed by the IDA plugin")
    path = case_dir() / f"{case_id}.json"
    if path.is_symlink():
        raise ValueError("Case files must reside directly in the case directory")
    return path


@dataclass(frozen=True)
class Span:
    start: int
    data: bytes
    kind: str

    @property
    def end(self) -> int:
        return self.start + len(self.data)

    @property
    def is_writable(self) -> bool:
        return self.kind in ("writable_data", "buffer")

    def to_json(self) -> dict:
        return {"start": hex(self.start), "bytes": self.data.hex(), "kind": self.kind}


@dataclass(frozen=True)
class Case:
    arch: str
    abi: str
    start: int
    end: int
    spans: tuple[Span, ...]
    name: str = ""
    selection: bool | None = None
    debugger_stack: int | None = None
    imports: dict[int, str] = field(default_factory=dict)

    @property
    def is_selection(self) -> bool:
        # Older exports encoded the capture mode in the generated name.
        return self.name.startswith("selection_") if self.selection is None else self.selection

    def to_json(self) -> dict:
        document = {"version": 1, "arch": self.arch, "abi": self.abi, "name": self.name,
                    "start": hex(self.start), "end": hex(self.end),
                    "spans": [span.to_json() for span in self.spans]}
        if self.selection is not None:
            document["selection"] = self.selection
        if self.debugger_stack is not None:
            document["debugger_stack"] = hex(self.debugger_stack)
        if self.imports:
            document["imports"] = {hex(address): name for address, name in sorted(self.imports.items())}
        return document

    @classmethod
    def from_json(cls, document: dict) -> "Case":
        if document.get("version") != 1:
            raise ValueError("Unsupported case version")
        spans = document["spans"]
        if len(spans) > MAX_SPANS or sum(len(item["bytes"]) for item in spans) > 2 * MAX_IMAGE:
            raise ValueError("Case exceeds the export size limit")
        selection = document.get("selection")
        stack = number(document["debugger_stack"]) if "debugger_stack" in document else None
        if selection is not None and type(selection) is not bool:
            raise ValueError("Case selection must be a boolean")
        raw_imports = document.get("imports", {})
        if not isinstance(raw_imports, dict) or len(raw_imports) > MAX_IMPORTS:
            raise ValueError("Case import names exceed the export limit")
        imports = {}
        for address, name in raw_imports.items():
            if not isinstance(name, str) or not 1 <= len(name) <= MAX_IMPORT_NAME:
                raise ValueError("Invalid import name in case")
            imports[number(address)] = name
        return cls(document["arch"], document["abi"], number(document["start"]),
                   number(document["end"]), tuple(
                       Span(number(item["start"]), bytes.fromhex(item["bytes"]), item["kind"])
                       for item in spans
                   ), document.get("name", ""), selection, stack, imports)
