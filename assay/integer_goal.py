"""Solve a bounded arithmetic rule that consists solely of integer data."""

import re
from operator import eq, ge, gt, le, lt, ne


MAX_TERMS = 8
MAX_CONDITIONS = 16
MAX_COEFFICIENT = 2**31 - 1
INTEGER_RANGES = {
    "u8": (0, 2**8 - 1),
    "i8": (-(2**7), 2**7 - 1),
    "u16": (0, 2**16 - 1),
    "i16": (-(2**15), 2**15 - 1),
    "u32": (0, 2**32 - 1),
    "i32": (-(2**31), 2**31 - 1),
    "u64": (0, 2**64 - 1),
    "i64": (-(2**63), 2**63 - 1),
}
MIN_INTEGER = INTEGER_RANGES["i64"][0]
MAX_INTEGER = INTEGER_RANGES["u64"][1]
RELATIONS = {"eq": eq, "ne": ne, "le": le, "ge": ge, "lt": lt, "gt": gt}
SOLVER_TIMEOUT_MS = 1500


def _integer(value: object, low: int, high: int, label: str) -> int:
    if isinstance(value, str) and re.fullmatch(r"[+-]?(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})", value):
        value = int(value, 16 if value.lstrip("+-").lower().startswith("0x") else 10)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label}必须是 {low} 到 {high} 之间的整数。")
    return value


def _comparison(spec: dict, label: str) -> dict:
    relation = spec["relation"]
    if type(relation) is not str or relation not in RELATIONS:
        raise ValueError(f"{label}的比较关系无效。")
    return {"offset": _integer(spec.get("offset", 0), MIN_INTEGER, MAX_INTEGER, f"{label}的偏移量"),
            "relation": relation,
            "target": _integer(spec["target"], MIN_INTEGER, MAX_INTEGER, f"{label}的比较值")}


def normalize_conditions(conditions: object, arity: int) -> list[dict]:
    if type(conditions) is not list or len(conditions) > MAX_CONDITIONS:
        raise ValueError(f"附加条件最多 {MAX_CONDITIONS} 条。")
    normalized = []
    for index, condition in enumerate(conditions, 1):
        label = f"条件 {index}"
        if type(condition) is not dict or not {"coefficients", "relation", "target"} <= condition.keys() <= {
            "coefficients", "offset", "relation", "target"
        }:
            raise ValueError(f"{label}需要填写系数、比较关系和比较值。")
        weights = condition["coefficients"]
        if type(weights) is not list or len(weights) != arity:
            raise ValueError(f"{label}应按参数顺序填写 {arity} 个系数。")
        normalized.append({**_comparison(condition, label), "coefficients": [
            _integer(value, -MAX_COEFFICIENT, MAX_COEFFICIENT, f"{label}第 {column} 个系数")
            for column, value in enumerate(weights, 1)
        ]})
    return normalized


def normalize_goal(spec: object) -> dict:
    """Validate a finite set of typed integer domains and affine comparisons."""
    if type(spec) is not dict or not {"terms", "relation", "target"} <= spec.keys() <= {
        "terms", "offset", "relation", "target", "conditions"
    }:
        raise ValueError("规则需要填写参数、比较关系和目标值。")
    terms = spec["terms"]
    if type(terms) is not list or not 1 <= len(terms) <= MAX_TERMS:
        raise ValueError(f"参数数量必须为 1 到 {MAX_TERMS}。")
    normalized = []
    for index, term in enumerate(terms, start=1):
        if type(term) is not dict or term.keys() - {"type", "coefficient", "minimum", "maximum"}:
            raise ValueError(f"第 {index} 个参数的字段无效。")
        label = f"第 {index} 个参数"
        if "type" not in term and {"minimum", "maximum"} <= term.keys():
            # Preserve older configurations that supplied their full explicit range.
            low, high = MIN_INTEGER, MAX_INTEGER
        else:
            kind = term.get("type", "u32")
            if type(kind) is not str or kind not in INTEGER_RANGES:
                raise ValueError(f"{label}的整数类型无效。")
            low, high = INTEGER_RANGES[kind]
        coefficient = _integer(term.get("coefficient", 1), -MAX_COEFFICIENT, MAX_COEFFICIENT, f"{label}的系数")
        minimum = _integer(term.get("minimum", low), low, high, f"{label}的最小值")
        maximum = _integer(term.get("maximum", high), low, high, f"{label}的最大值")
        if maximum < minimum:
            raise ValueError(f"{label}的最大值必须大于或等于最小值。")
        normalized.append({"coefficient": coefficient, "minimum": minimum, "maximum": maximum})

    clean = {**_comparison(spec, "主目标"), "terms": normalized}
    if "conditions" in spec:
        clean["conditions"] = normalize_conditions(spec["conditions"], len(terms))
    return clean


def solve_goal(spec: object) -> dict:
    """Find one model, then evaluate the rule directly on the returned arguments."""
    goal = normalize_goal(spec)
    try:
        import z3
    except ImportError as error:
        raise RuntimeError("整数约束求解需要 angr 环境中的 Z3。") from error

    terms = goal["terms"]
    parameters = [z3.Int(f"argument_{index}") for index in range(len(terms))]
    solver = z3.Solver()
    solver.set(timeout=SOLVER_TIMEOUT_MS)
    for parameter, term in zip(parameters, terms):
        solver.add(parameter >= term["minimum"], parameter <= term["maximum"])
    rules = [{**goal, "coefficients": [term["coefficient"] for term in terms]}, *goal.get("conditions", ())]
    for rule in rules:
        expression = rule["offset"] + z3.Sum([weight * parameter for weight, parameter in zip(rule["coefficients"], parameters)])
        solver.add(RELATIONS[rule["relation"]](expression, rule["target"]))

    outcome = solver.check()
    if outcome == z3.unsat:
        return {"status": "no_solution", "args": [], "value": None}
    if outcome != z3.sat:
        return {"status": "indeterminate", "args": [], "value": None, "detail": "在求解时限内未能确定结果。"}

    model = solver.model()
    args = [model.eval(parameter, model_completion=True).as_long() for parameter in parameters]
    in_range = all(term["minimum"] <= arg <= term["maximum"] for arg, term in zip(args, terms))
    values = [rule["offset"] + sum(weight * arg for weight, arg in zip(rule["coefficients"], args)) for rule in rules]
    if not in_range or any(not RELATIONS[rule["relation"]](value, rule["target"]) for rule, value in zip(rules, values)):
        return {"status": "indeterminate", "args": [], "value": None, "detail": "求解结果未通过代入校验。"}
    result = {"status": "found", "args": args, "value": values[0]}
    if len(rules) > 1:
        result["checks"] = [{"value": value, "relation": rule["relation"], "target": rule["target"]}
                            for rule, value in zip(rules, values)]
    return result
