"""Launch and read a text-only Codex explanation of user-selected IDA code."""

import json
import os
import platform
import shutil
from pathlib import Path

MAX_ANALYSIS_OUTPUT = 512 * 1024
_PASSIVE_ITEMS = {"agent_message", "reasoning", "plan", "todo_list", "error"}
_DISABLED_FEATURES = (
    "apps",
    "browser_use",
    "code_mode_host",
    "computer_use",
    "goals",
    "hooks",
    "image_generation",
    "in_app_browser",
    "in_app_local_automation",
    "memories",
    "multi_agent",
    "multi_agent_v2",
    "plugins",
    "remote_plugin",
    "shell_snapshot",
    "shell_tool",
    "skill_mcp_dependency_install",
    "skill_search",
    "view_image",
    "workspace_dependencies",
)
_WINDOWS_TARGETS = {
    "amd64": ("codex-win32-x64", "x86_64-pc-windows-msvc"),
    "x86_64": ("codex-win32-x64", "x86_64-pc-windows-msvc"),
    "arm64": ("codex-win32-arm64", "aarch64-pc-windows-msvc"),
    "aarch64": ("codex-win32-arm64", "aarch64-pc-windows-msvc"),
}


def _codex_executable() -> str:
    if os.name != "nt":
        executable = shutil.which("codex")
        if executable:
            return str(Path(executable).resolve())
    else:
        executable = shutil.which("codex.exe")
        if executable:
            return str(Path(executable).resolve())
        shim = shutil.which("codex.cmd")
        if shim:
            npm = Path(shim).resolve().parent
            packages = npm / "node_modules" / "@openai"
            codex = packages / "codex"
            target = _WINDOWS_TARGETS.get(platform.machine().lower())
            if target:
                package_name, triplet = target
                vendor_paths = (
                    codex / "node_modules" / "@openai" / package_name / "vendor",
                    packages / package_name / "vendor",
                    codex / "vendor",
                )
                for vendor in vendor_paths:
                    binary = vendor / triplet / "bin" / "codex.exe"
                    if binary.is_file():
                        return str(binary)
    raise RuntimeError("找不到 Codex CLI。请确认 Codex 已安装并加入 PATH。")


def analysis_command(directory: Path) -> tuple[str, list[str]]:
    """Build the executable and argument vector for an isolated analysis turn."""
    root = directory.resolve()
    if not root.is_dir() or any(root.iterdir()):
        raise RuntimeError("无法使用本次分析的空白工作目录。")

    program = _codex_executable()
    args = [
        "--no-daemon",
        "--ask-for-approval", "never",
        "exec",
        "--cd", str(root),
        "--sandbox", "read-only",
        "--skip-git-repo-check",
        "--ignore-user-config",
        "--ephemeral",
        "--color", "never",
        "--config", 'web_search="disabled"',
        "--config", "mcp_servers={}",
        "--config", "project_root_markers=[]",
        "--config", "project_doc_max_bytes=0",
        "--config", "hide_agent_reasoning=true",
        "--config", 'history.persistence="none"',
    ]
    for feature in _DISABLED_FEATURES:
        args.extend(("--disable", feature))
    args.extend(("--json", "-"))
    return program, args


def _error_text(event: dict) -> str:
    error = event.get("error")
    message = error.get("message") if isinstance(error, dict) else event.get("message", error)
    return message if isinstance(message, str) else ""


def _failure_message(hint: str) -> str:
    lowered = hint.lower()
    if any(value in lowered for value in ("not logged in", "unauthorized", "401", "login required", "authentication")):
        return "Codex 登录不可用。请运行 codex login 后重试。"
    if any(value in lowered for value in ("rate limit", "usage limit", "429", "quota")):
        return "Codex 暂时达到使用上限。"
    if any(value in lowered for value in ("unexpected argument", "unknown feature", "unknown variant", "unrecognized")):
        return "当前 Codex CLI 版本不支持此分析模式。请更新 Codex CLI 后重试。"
    if any(value in lowered for value in ("disconnect", "timed out", "error sending request", "network")):
        return "Codex 连接中断。请检查网络后重试。"
    return "Codex 未返回完整的分析结果。"


def analysis_response(stdout: bytes, stderr: bytes) -> str:
    """Read the last completed text item after a successful JSONL turn."""
    if len(stdout) + len(stderr) > MAX_ANALYSIS_OUTPUT:
        raise RuntimeError("Codex 的分析输出超过大小上限。")
    answer = ""
    error = ""
    completed = False
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (UnicodeError, ValueError, RecursionError):
            raise RuntimeError(_failure_message(stderr.decode("utf-8", errors="replace"))) from None
        if not isinstance(event, dict) or not isinstance(event.get("type"), str):
            raise RuntimeError("Codex 返回的分析格式无效。")
        kind = event["type"]
        if kind in ("turn.failed", "turn.cancelled"):
            raise RuntimeError(_failure_message(_error_text(event) or error))
        if kind == "error":
            error = _error_text(event)
        if kind.startswith("item."):
            item = event.get("item")
            item_kind = item.get("type") if isinstance(item, dict) else None
            if not isinstance(item_kind, str) or item_kind not in _PASSIVE_ITEMS:
                raise RuntimeError("Codex 报告了超出文本说明范围的操作。")
            if kind == "item.completed" and item_kind == "agent_message":
                message = item.get("text")
                if isinstance(message, str) and message.strip() and item.get("phase") != "commentary":
                    answer = message.strip()
        if kind == "turn.completed":
            completed = True
    if completed and answer:
        return answer
    raise RuntimeError(_failure_message(error or stderr.decode("utf-8", errors="replace")))
