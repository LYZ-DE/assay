"""Explicit computation models: declared input fields, a goal and conditions to avoid.

A model is stored on its own so the same declaration can be inspected and reused from the
IDA panel and from MCP. It is validated against a captured target when it is used, because
the fields must land inside the buffers and code of that target.
"""

from dataclasses import dataclass

from .case import Case, Span, number
from .local_records import load_record, recent_record_ids, save_record


MAX_FIELDS = 16
MAX_CONDITIONS = 16
MAX_AVOID = 16
MAX_MODEL_BYTES = 64 * 1024
MAX_INSTRUCTIONS = 1_000_000
MAX_TIMEOUT_MS = 120_000
_CATEGORY = "models"
_FIELD_TYPES = {"bytes", "u8", "u16", "u32", "u64"}
_RELATIONS = {"eq", "ne", "le", "ge"}
_MODEL_FIELDS = {"name", "fields", "find", "avoid", "conditions", "instructions", "timeout_ms"}
_FIELD_FIELDS = {"name", "address", "type", "size", "endian", "minimum", "maximum"}
_CONDITION_FIELDS = {"field", "relation", "value"}


@dataclass(frozen=True)
class Field:
    name: str
    address: int
    size: int
    type: str
    endian: str
    minimum: int
    maximum: int

    def describe(self) -> dict:
        return {"name": self.name, "address": hex(self.address), "size": self.size, "type": self.type,
                "endian": self.endian, "minimum": hex(self.minimum), "maximum": hex(self.maximum)}


@dataclass(frozen=True)
class Condition:
    field: str
    relation: str
    value: int

    def describe(self) -> dict:
        return {"field": self.field, "relation": self.relation, "value": hex(self.value)}


@dataclass(frozen=True)
class Model:
    name: str
    fields: tuple[Field, ...]
    find: int
    avoid: tuple[int, ...]
    conditions: tuple[Condition, ...]
    instructions: int
    timeout_ms: int

    def describe(self) -> dict:
        return {"name": self.name, "fields": [field.describe() for field in self.fields],
                "find": hex(self.find), "avoid": [hex(address) for address in self.avoid],
                "conditions": [condition.describe() for condition in self.conditions],
                "instructions": self.instructions, "timeout_ms": self.timeout_ms}

    def request(self) -> dict:
        """The path-solver request this model stands for."""
        order = {field.name: index for index, field in enumerate(self.fields)}
        return {"find": hex(self.find), "avoid": [hex(address) for address in self.avoid],
                "inputs": [field.describe() for field in self.fields],
                "constraints": [{"field": order[condition.field], "relation": condition.relation,
                                 "value": hex(condition.value)} for condition in self.conditions],
                "instructions": self.instructions, "timeout_ms": self.timeout_ms}


def _text(value, label: str, limit: int) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        raise ValueError(f"{label}须为 1 至 {limit} 个字符。")
    return value


def _field(raw, writable: list[tuple[int, int]] | None) -> Field:
    if not isinstance(raw, dict) or not {"name", "address", "type"} <= raw.keys() <= _FIELD_FIELDS:
        raise ValueError("字段需要名称、地址和类型，可选大小、字节序与取值范围。")
    kind = raw["type"]
    if kind not in _FIELD_TYPES:
        raise ValueError(f"字段类型支持 {', '.join(sorted(_FIELD_TYPES))}。")
    name = _text(raw["name"], "字段名称", 64)
    address = number(raw["address"])
    size = raw.get("size", 32 if kind == "bytes" else int(kind[1:]) // 8)
    if type(size) is not int or (kind == "bytes" and not 1 <= size <= 4096) or (kind != "bytes" and size != int(kind[1:]) // 8):
        raise ValueError(f"字段 {name} 的大小与类型 {kind} 不一致。")
    endian = raw.get("endian", "little")
    if endian not in {"little", "big"}:
        raise ValueError("字节序应为 little 或 big。")
    limit = 255 if kind == "bytes" else (1 << (size * 8)) - 1
    minimum = number(raw.get("minimum", 0))
    maximum = number(raw.get("maximum", limit))
    if not 0 <= minimum <= maximum <= limit:
        raise ValueError(f"字段 {name} 的取值范围与类型不一致。")
    if writable is not None and not any(start <= address and address + size <= end for start, end in writable):
        raise ValueError(f"字段 {name} 的完整范围必须位于已捕获数据或缓冲区中。")
    return Field(name, address, size, kind, endian, minimum, maximum)


def parse_model(value, *, case: Case | None = None, buffers: tuple[Span, ...] = ()) -> Model:
    """Validate a model document, and against a target when one is given."""
    if not isinstance(value, dict) or not {"name", "fields", "find"} <= value.keys() <= _MODEL_FIELDS:
        raise ValueError("模型需要名称、字段和目标地址，可选避开地址、条件、指令数与时间上限。")
    name = _text(value["name"], "模型名称", 64)
    if case is None:
        writable = code = None
    else:
        writable = [(span.start, span.end) for span in (*case.spans, *buffers) if span.kind != "code"]
        code = [(span.start, span.end) for span in case.spans if span.kind == "code"]
    raw_fields = value["fields"]
    if not isinstance(raw_fields, list) or not 1 <= len(raw_fields) <= MAX_FIELDS:
        raise ValueError(f"模型需要 1 至 {MAX_FIELDS} 个待求解字段。")
    fields = tuple(_field(raw, writable) for raw in raw_fields)
    if len({field.name for field in fields}) != len(fields):
        raise ValueError("字段名称不能重复。")
    occupied = set()
    for field in fields:
        addresses = set(range(field.address, field.address + field.size))
        if occupied & addresses:
            raise ValueError(f"字段 {field.name} 与其他字段重叠。")
        occupied |= addresses
    find = number(value["find"])
    if code is not None and find != case.end and not any(start <= find < end for start, end in code):
        raise ValueError(f"目标地址 {find:#x} 不在已捕获代码中，请先纳入对应范围。")
    avoid = tuple(number(item) for item in value.get("avoid", []))
    if len(avoid) > MAX_AVOID or find in avoid:
        raise ValueError("避开地址不能包含目标地址，且最多 16 个。")
    for address in avoid:
        if code is not None and not any(start <= address < end for start, end in code):
            raise ValueError(f"避开地址 {address:#x} 不在已捕获代码中。")
    names = {field.name: field for field in fields}
    raw_conditions = value.get("conditions", [])
    if not isinstance(raw_conditions, list) or len(raw_conditions) > MAX_CONDITIONS:
        raise ValueError(f"最多声明 {MAX_CONDITIONS} 个附加条件。")
    conditions = []
    for raw in raw_conditions:
        if not isinstance(raw, dict) or raw.keys() != _CONDITION_FIELDS:
            raise ValueError("条件需要字段名、比较方式和数值。")
        field = names.get(raw["field"])
        if field is None:
            raise ValueError(f"条件引用了未声明的字段 {raw['field']!r}。")
        if field.type == "bytes":
            raise ValueError(f"字段 {field.name} 是字节串，不能作为整数条件。")
        if raw["relation"] not in _RELATIONS:
            raise ValueError(f"比较方式支持 {', '.join(sorted(_RELATIONS))}。")
        conditions.append(Condition(field.name, raw["relation"], number(raw["value"])))
    instructions = value.get("instructions", 10_000)
    timeout_ms = value.get("timeout_ms", 10_000)
    if type(instructions) is not int or not 1 <= instructions <= MAX_INSTRUCTIONS:
        raise ValueError(f"指令上限为 1 至 {MAX_INSTRUCTIONS}。")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise ValueError(f"时间上限为 1 至 {MAX_TIMEOUT_MS} 毫秒。")
    return Model(name, fields, find, avoid, tuple(conditions), instructions, timeout_ms)


def save_model(model: Model) -> str:
    return save_record(_CATEGORY, model.describe(), limit=MAX_MODEL_BYTES, label="Model")


def load_model(model_id: str) -> Model:
    document = load_record(_CATEGORY, model_id, limit=MAX_MODEL_BYTES, label="Model")
    return Model(document["name"],
                 tuple(Field(item["name"], number(item["address"]), item["size"], item["type"], item["endian"],
                             number(item["minimum"]), number(item["maximum"])) for item in document["fields"]),
                 number(document["find"]), tuple(number(item) for item in document["avoid"]),
                 tuple(Condition(item["field"], item["relation"], number(item["value"]))
                       for item in document["conditions"]),
                 document["instructions"], document["timeout_ms"])


def list_models(limit: int = 32) -> list[dict]:
    models = []
    for model_id in recent_record_ids(_CATEGORY, limit=limit):
        try:
            models.append({"model_id": model_id, **load_model(model_id).describe()})
        except ValueError:
            continue
    return models
