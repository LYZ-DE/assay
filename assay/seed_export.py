"""Read and write fixed regression inputs as little-endian seed files."""

from collections.abc import Iterable
from itertools import islice
from pathlib import Path

from .angr_backend import MAX_ARGS
from .regression import MAX_TESTS, normalize_suite


def _validate_word_bytes(word_bytes: int) -> None:
    if type(word_bytes) is not int or word_bytes not in (1, 2, 4, 8):
        raise ValueError("参数宽度必须是 1、2、4 或 8 字节。")


def import_seeds(paths: Iterable[str | Path], *, word_bytes: int, argument_count: int) -> list[tuple[str, ...]]:
    """Read explicit seed files as unique regression argument vectors."""
    _validate_word_bytes(word_bytes)
    if type(argument_count) is not int or not 1 <= argument_count <= MAX_ARGS:
        raise ValueError(f"每个种子的参数数量须为 1 至 {MAX_ARGS}。")
    selected = tuple(islice(paths, MAX_TESTS + 1))
    if not 1 <= len(selected) <= MAX_TESTS:
        raise ValueError(f"一次请选择 1 至 {MAX_TESTS} 个种子文件。")

    expected_size = word_bytes * argument_count
    vectors: dict[tuple[str, ...], None] = {}
    for filename in selected:
        path = Path(filename)
        try:
            if not path.is_file():
                raise ValueError(f"请选择普通的种子文件（{path.name}）。")
            with path.open("rb", buffering=0) as stream:
                data = stream.read(expected_size + 1)
        except OSError as error:
            raise OSError(f"无法读取种子文件 {path.name!r}：{error.strerror or error}") from error
        if len(data) != expected_size:
            actual = f"超过 {expected_size}" if len(data) > expected_size else str(len(data))
            raise ValueError(f"种子 {path.name!r} 的长度为 {actual} 字节，参数布局要求 {expected_size} 字节。")
        vector = tuple(hex(int.from_bytes(data[offset:offset + word_bytes], "little"))
                       for offset in range(0, expected_size, word_bytes))
        vectors[vector] = None
    return list(vectors)


def export_seeds(directory: str | Path, suite: dict, *, word_bytes: int = 8) -> int:
    """Write one file per unique argument vector and return the file count."""
    _validate_word_bytes(word_bytes)
    tests = normalize_suite(suite)["tests"]
    argument_count = len(tests[0]["args"])
    if not argument_count or any(len(test["args"]) != argument_count for test in tests):
        raise ValueError("每组用例至少需要一个参数，而且所有用例的参数数量必须相同。")

    limit = 1 << (word_bytes * 8)
    payloads = {}
    for test in tests:
        values = [int(value, 16) for value in test["args"]]
        for index, value in enumerate(values, 1):
            if value >= limit:
                raise ValueError(f"用例 {test['name']!r} 的第 {index} 个参数超出 {word_bytes} 字节的范围。")
        payloads[b"".join(value.to_bytes(word_bytes, "little") for value in values)] = None

    target = Path(directory).resolve()
    try:
        target.mkdir()
    except FileExistsError:
        made_directory = False
    else:
        made_directory = True

    files: list[Path] = []
    try:
        if not target.is_dir() or next(target.iterdir(), None) is not None:
            raise ValueError("请选择新的目录或空目录保存种子。")
        for index, data in enumerate(payloads, 1):
            path = target / f"seed-{index:04d}.bin"
            with path.open("xb") as stream:
                files.append(path)
                if stream.write(data) != len(data):
                    raise OSError(f"种子写入不完整（{path.name}）。")
    except BaseException as error:
        for path in reversed(files):
            try:
                path.unlink(missing_ok=True)
            except OSError as cleanup_error:
                error.add_note(f"临时种子清理失败：{cleanup_error}")
        if made_directory:
            try:
                target.rmdir()
            except OSError as cleanup_error:
                error.add_note(f"无法清理新建目录：{cleanup_error}")
        raise

    return len(files)
