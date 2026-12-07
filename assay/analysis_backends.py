"""Asynchronous text analysis through interchangeable Qt backends."""

from http.client import HTTPException
import ipaddress
import json
from pathlib import Path
from queue import Empty, Queue
import tempfile
from threading import Event, Thread
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from PySide6 import QtCore

from .codex_analysis import MAX_ANALYSIS_OUTPUT, analysis_command, analysis_response


BACKEND_CHOICES = (
    ("compatible_http", "兼容模型接口"),
    ("codex_cli", "Codex CLI"),
)
_TIMEOUT_MS = 90_000
_MAX_HTTP_RESPONSE = 512 * 1024


class _AnalysisReplyError(RuntimeError):
    pass


def _is_loopback(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _chat_completions_url(endpoint: str) -> str:
    endpoint = endpoint.strip()
    invalid = "请填写有效的模型接口地址，例如 https://example.com/v1。"
    if not endpoint or any(char.isspace() or not char.isprintable() for char in endpoint):
        raise ValueError(invalid)
    try:
        parts = urlsplit(endpoint)
        port = parts.port
    except ValueError:
        raise ValueError(invalid) from None
    if parts.scheme not in ("http", "https") or not parts.hostname or port == 0 or parts.netloc.endswith(":"):
        raise ValueError(invalid)
    if "@" in parts.netloc or "?" in endpoint or "#" in endpoint:
        raise ValueError("接口地址应省略用户名、密码、查询参数和片段。")
    if parts.scheme == "http" and not _is_loopback(parts.hostname):
        raise ValueError("远程模型接口需要使用 HTTPS。本机回环地址支持 HTTP。")

    path = parts.path.rstrip("/")
    if not path:
        path = "/v1/chat/completions"
    elif path.endswith("/v1"):
        path += "/chat/completions"
    elif not path.endswith("/chat/completions"):
        raise ValueError("接口地址应指向服务根地址、/v1 或 /chat/completions。")

    url = QtCore.QUrl(parts._replace(path=path).geturl(), QtCore.QUrl.ParsingMode.StrictMode)
    if not url.isValid() or not url.host():
        raise ValueError(invalid)
    return bytes(url.toEncoded()).decode("ascii")


def _http_answer(payload: bytes) -> str:
    try:
        response = json.loads(payload)
        choice = response["choices"][0]
        message = choice["message"]
        if not isinstance(message, dict):
            raise TypeError
        if (message.get("tool_calls") or message.get("function_call")
                or choice.get("finish_reason") in ("tool_calls", "function_call")):
            raise _AnalysisReplyError("模型返回了工具调用。分析需要一条文本回复。")
        content = message.get("content")
    except (ValueError, RecursionError, TypeError, KeyError, IndexError):
        raise _AnalysisReplyError("模型接口未返回有效的文本回复。") from None
    if not isinstance(content, str) or not content.strip():
        raise _AnalysisReplyError("模型接口返回的文本为空。")
    return content.strip()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_status_error(status: int) -> str:
    if status in (401, 403):
        return "模型接口拒绝访问，请检查 API 密钥和模型权限。"
    if status == 429:
        return "模型接口暂时达到使用上限。"
    if 300 <= status < 400:
        return "接口要求重定向。请填写最终的模型接口地址。"
    return f"模型接口返回 HTTP {status}。"


def _send_http_request(url: str, payload: bytes, api_key: str, cancelled: Event, results: Queue):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    handlers = [_NoRedirect()]
    if _is_loopback(urlsplit(url).hostname):
        handlers.append(ProxyHandler({}))
    opener = build_opener(*handlers)
    request = Request(url, data=payload, headers=headers, method="POST")
    timeout = _TIMEOUT_MS / 1000
    deadline = monotonic() + timeout
    if cancelled.is_set():
        return

    try:
        with opener.open(request, timeout=timeout) as response:
            body = bytearray()
            while not cancelled.is_set():
                if monotonic() >= deadline:
                    raise TimeoutError
                chunk = response.read1(min(64 * 1024, _MAX_HTTP_RESPONSE + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > _MAX_HTTP_RESPONSE:
                    raise _AnalysisReplyError("模型回复超过大小上限。")
        if not cancelled.is_set():
            results.put_nowait((True, _http_answer(body)))
    except HTTPError as error:
        error.close()
        results.put_nowait((False, _http_status_error(error.code)))
    except _AnalysisReplyError as error:
        results.put_nowait((False, str(error)))
    except (OSError, HTTPException, ValueError) as error:
        reason = error.reason if isinstance(error, URLError) else error
        message = "分析请求超时。" if isinstance(reason, TimeoutError) else "无法连接模型接口。请检查接口地址和网络。"
        results.put_nowait((False, message))


class _AnalysisBackend(QtCore.QObject):
    answer_ready = QtCore.Signal(str)
    failed = QtCore.Signal(str)

    def __init__(self, parent):
        super().__init__(parent)
        self._timer = QtCore.QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._timed_out)

    def _timed_out(self):
        self.cancel()
        self.failed.emit("分析请求超时。")


class _HttpBackend(_AnalysisBackend):
    def __init__(self, parent, endpoint, model, api_key):
        url = _chat_completions_url(endpoint)
        model = model.strip()
        if not model or len(model) > 256 or not model.isprintable():
            raise ValueError("请填写服务提供的模型名称。")
        if len(api_key) > 4096 or any(not 33 <= ord(char) <= 126 for char in api_key):
            raise ValueError("API 密钥中有无效字符。")
        super().__init__(parent)
        self._url = url
        self._model = model
        self._key = api_key
        self._results = None
        self._cancelled = None
        self._poll = QtCore.QTimer(self)
        self._poll.setInterval(40)
        self._poll.timeout.connect(self._collect)

    def start(self, prompt: str):
        payload = json.dumps({
            "model": self._model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
        }).encode("utf-8")

        self.cancel()
        self._results = Queue(maxsize=1)
        self._cancelled = Event()
        Thread(
            target=_send_http_request, daemon=True,
            args=(self._url, payload, self._key, self._cancelled, self._results),
        ).start()
        self._poll.start()
        self._timer.start(_TIMEOUT_MS)

    def _collect(self):
        if self._results is None:
            return
        try:
            succeeded, message = self._results.get_nowait()
        except Empty:
            return
        self.cancel()
        if succeeded:
            self.answer_ready.emit(message)
        else:
            self.failed.emit(message)

    def cancel(self):
        self._timer.stop()
        self._poll.stop()
        self._results = None
        if self._cancelled is not None:
            self._cancelled.set()
            self._cancelled = None


class _CodexBackend(_AnalysisBackend):
    def __init__(self, parent):
        super().__init__(parent)
        self._process = None
        self._directory = None
        self._stdout = bytearray()
        self._stderr = bytearray()

    def start(self, prompt: str):
        self.cancel()
        self._directory = tempfile.TemporaryDirectory(prefix="assay-analysis-")
        try:
            directory = Path(self._directory.name)
            program, args = analysis_command(directory)
        except (OSError, ValueError, RuntimeError):
            self.cancel()
            raise

        process = QtCore.QProcess(self)
        self._process = process
        process.setWorkingDirectory(str(directory))
        process.started.connect(lambda: self._write_prompt(process, prompt))
        process.readyReadStandardOutput.connect(self._collect)
        process.readyReadStandardError.connect(self._collect)
        process.finished.connect(self._finished)
        process.errorOccurred.connect(self._process_error)
        self._timer.start(_TIMEOUT_MS)
        process.start(program, args)

    def _write_prompt(self, process, prompt):
        if process is self._process:
            process.write(prompt.encode("utf-8"))
            process.closeWriteChannel()

    def _collect(self):
        process = self._process
        if process is None:
            return
        for channel, output in (
            (QtCore.QProcess.ProcessChannel.StandardOutput, self._stdout),
            (QtCore.QProcess.ProcessChannel.StandardError, self._stderr),
        ):
            remaining = MAX_ANALYSIS_OUTPUT - len(self._stdout) - len(self._stderr)
            process.setReadChannel(channel)
            chunk = bytes(process.read(remaining + 1))
            if len(chunk) > remaining:
                self.cancel()
                self.failed.emit("Codex 的分析输出超过大小上限。")
                return
            output.extend(chunk)

    def _finished(self, exit_code, exit_status):
        self._collect()
        if self._process is None:
            return
        stdout, stderr = bytes(self._stdout), bytes(self._stderr)
        self.cancel()
        try:
            answer = analysis_response(stdout, stderr)
        except RuntimeError as error:
            self.failed.emit(str(error))
            return
        if exit_code == 0 and exit_status == QtCore.QProcess.ExitStatus.NormalExit:
            self.answer_ready.emit(answer)
        else:
            self.failed.emit("Codex 进程异常退出。")

    def _process_error(self, error):
        if self._process is not None and error == QtCore.QProcess.ProcessError.FailedToStart:
            self.cancel()
            self.failed.emit("Codex CLI 启动失败。")

    def cancel(self):
        self._timer.stop()
        process, self._process = self._process, None
        directory, self._directory = self._directory, None
        self._stdout.clear()
        self._stderr.clear()
        if process is not None:
            if process.state() != QtCore.QProcess.ProcessState.NotRunning:
                process.kill()
                process.waitForFinished(1000)
            process.deleteLater()
        if directory is not None:
            try:
                directory.cleanup()
            except OSError:
                pass


def create_backend(
    backend_id: str, parent: QtCore.QObject, *, endpoint: str = "", model: str = "", api_key: str = "",
) -> _AnalysisBackend:
    """Create the selected analysis backend without starting an external request."""
    if backend_id == "compatible_http":
        return _HttpBackend(parent, endpoint, model, api_key)
    if backend_id == "codex_cli":
        return _CodexBackend(parent)
    raise ValueError("请选择可用的分析后端。")
