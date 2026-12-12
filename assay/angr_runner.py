"""Run angr in a dedicated interpreter, separate from IDA and Unicorn."""

import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from .case import MAX_IMAGE, Case, Span, default_data_dir


class AngrTimeout(RuntimeError):
    """The angr interpreter did not answer within the time the caller allowed."""


def environment_notes(config) -> dict:
    """Report saved Unicorn options that cannot be applied by angr."""
    if getattr(config, "syscalls", None) is None:
        return {}
    return {"environment_warnings": ["angr 未使用运行配置中的 Unicorn 系统调用模型。"]}


def command() -> tuple[str, list[str], Path]:
    native_dll = getattr(__loader__, "assay_dll", None)
    package = None if native_dll else Path(__file__).resolve().parent
    python = os.environ.get("ASSAY_ANGR_PYTHON") or os.environ.get("LQEMU_ANGR_PYTHON")
    if python is None and package is not None:
        settings = package / "_installation.json"
        if settings.is_file():
            python = json.loads(settings.read_text(encoding="utf-8")).get("angr_python")
    if python is None:
        python = default_data_dir() / ".angr-runtime" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    interpreter = Path(python).resolve()
    if not interpreter.is_file():
        raise ValueError("未找到 Assay 的 angr Python 环境。安装方式见 README 的「angr 运行时」一节。")
    if native_dll:
        from . import _bootstrap

        boot = _bootstrap.__loader__.get_source(_bootstrap.__name__)
        run = f'{boot}\nimport runpy\nmount(sys.argv[1])\nrunpy.run_module("{__name__}", run_name="__main__")'
        return str(interpreter), ["-I", "-c", run, native_dll], Path(native_dll).parent
    return str(interpreter), ["-m", __name__], package.parent


def request(case: Case, **options) -> bytes:
    return json.dumps({"case": case.to_json(), "options": options}).encode("utf-8")


def symbolic_demo_request() -> bytes:
    return b'{"self_test":"symbolic"}'


def symbolic_path_request(*, goal: str, avoid: str | None = None) -> bytes:
    from .symbolic_demo import validate_path_choices

    validate_path_choices(goal, avoid)
    return json.dumps({"self_test": "symbolic_path", "goal": goal, "avoid": avoid}).encode("utf-8")


def integer_goal_request(spec: object) -> bytes:
    from .integer_goal import normalize_goal

    return json.dumps({"integer_goal": normalize_goal(spec)}).encode("utf-8")


def regression_request(case: Case, suite: dict, *, buffers: tuple[Span, ...] = (),
                       registers: dict[str, int | str] | None = None, default_args=(), **limits) -> bytes:
    from .regression import normalize_suite

    if buffers:
        case = replace(case, spans=case.spans + buffers)
    if registers:
        limits["registers"] = registers
    return json.dumps({"case": case.to_json(), "suite": normalize_suite(suite, default_args=default_args),
                       "options": limits}).encode("utf-8")


def response(stdout: bytes, stderr: bytes = b"") -> dict:
    try:
        document = json.loads(stdout)
    except ValueError as error:
        diagnostics = stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise RuntimeError(diagnostics[-1] if diagnostics else "angr 没有返回结果。") from error
    if "error" in document:
        kind = document.get("error_type")
        raise RuntimeError(f"{kind}: {document['error']}" if kind else document["error"])
    return document["result"]


def invoke(case: Case, **options) -> dict:
    return _invoke(request(case, **options), timeout=20)


def path_request(case: Case, spec: dict, **options) -> bytes:
    from .path_solver import normalize_request

    return json.dumps({"case": case.to_json(), "path": normalize_request(case, spec),
                       "options": options}).encode("utf-8")


def invoke_path(case: Case, spec: dict, **options) -> dict:
    return _invoke(path_request(case, spec, **options), timeout=2 * spec.get("timeout_ms", 10000) / 1000 + 20)


def discover_request(case: Case, spec: dict, **options) -> bytes:
    """Ask the angr interpreter which captured memory decides a goal."""
    return json.dumps({"case": case.to_json(), "discover": spec, "options": options}).encode("utf-8")


def invoke_discover(case: Case, spec: dict, **options) -> dict:
    """Ask for the fields that decide a goal; the search runs twice, so allow more headroom."""
    return _invoke(discover_request(case, spec, **options), timeout=2 * spec.get("timeout_ms", 20000) / 1000 + 60)


def invoke_regression(case: Case, suite: dict, **limits) -> dict:
    return _invoke(regression_request(case, suite, **limits), timeout=30)


def invoke_integer_goal(spec: object) -> dict:
    result = _invoke(integer_goal_request(spec), timeout=12)
    if result["status"] == "found":
        result["args_decimal"] = [str(value) for value in result["args"]]
        result["value_decimal"] = str(result["value"])
    return result


def _invoke(payload: bytes, *, timeout: int) -> dict:
    executable, arguments, directory = command()
    try:
        process = subprocess.run([executable, *arguments], cwd=directory, input=payload,
                                 capture_output=True, timeout=timeout,
                                 creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    except subprocess.TimeoutExpired as error:
        raise AngrTimeout(f"angr 在 {timeout:.0f} 秒内没有返回结果。") from error
    return response(process.stdout, process.stderr)


def _main():
    # A dependency that prints to stdout would corrupt the JSON answer, so the real stream is
    # kept aside and everything else goes to stderr until the result is ready.
    answer = sys.stdout
    sys.stdout = sys.stderr
    try:
        content = sys.stdin.buffer.read(4 * MAX_IMAGE + 1)
        if len(content) > 4 * MAX_IMAGE:
            raise ValueError("angr request exceeds the input size limit")
        document = json.loads(content)
        if document == {"self_test": "symbolic"}:
            from .symbolic_demo import run_demo

            value = run_demo()
        elif isinstance(document, dict) and document.get("self_test") == "symbolic_path":
            from .symbolic_demo import solve_path

            if document.keys() != {"self_test", "goal", "avoid"}:
                raise ValueError("内置路径求解仅接受目标位置和避开分支。")
            value = solve_path(goal=document["goal"], avoid=document["avoid"])
        elif isinstance(document, dict) and "integer_goal" in document:
            from .integer_goal import solve_goal

            if document.keys() != {"integer_goal"}:
                raise ValueError("整数约束请求只接受算术规则。")
            value = solve_goal(document["integer_goal"])
        else:
            case = Case.from_json(document["case"])
            if "path" in document:
                from .path_solver import solve

                value = solve(case, document["path"], **document["options"])
            elif "discover" in document:
                from .field_discovery import discover

                value = discover(case, document["discover"], **document["options"])
            elif "suite" in document:
                from .regression import run_suite

                value = run_suite(case, document["suite"], **document["options"])
            else:
                from .angr_backend import run

                value = run(case, **document["options"])
        result = {"result": value}
    except Exception as error:
        result = {"error": str(error), "error_type": type(error).__name__}
    sys.stdout = answer
    answer.write(json.dumps(result, ensure_ascii=True) + "\n")
    answer.flush()


if __name__ == "__main__":
    _main()
