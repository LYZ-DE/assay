# Assay

Assay 是 IDA Pro 9.5（Windows x64）的插件。在 IDA 里选定函数或指令范围，用 Unicorn 复跑，用 angr 求解能到达指定地址的输入，用内置模糊器找出让函数异常终止的输入。模型可以通过 Hex-Rays 官方 IDA MCP 的 `assay_*` 调用。

## 功能

- **函数仿真**：运行函数或选区，按调用约定布置整数和指针参数，单步执行，读取寄存器和内存。
- **固定输入验证**：标记成功或失败指令、预期返回值、输出字节，从保存的配置独立复跑并给出差异。
- **输入求解**：显式计算模型、按分支求解、路径求解，以及不声明输入位置的字段发现；候选都会用固定输入复跑核对。
- **模糊测试**：对保存的配置做覆盖率引导的仿真模糊测试，报告崩溃、挂起和失败分支的输入；每条发现都从全新会话复跑确认，并保存成可交接的运行配置，可与 AFL++ 的队列和崩溃目录互导。
- **外部调用桩**：按名称或地址为导入函数配置行为（`fopen`、`fgets`、`memcmp`、`ptrace` 等），让执行跨过外部调用。
- **调试停点快照**：从暂停的 x86-64 线程捕获寄存器与栈，生成可复跑的配置。
- **轨迹**：保存、查询和比较执行轨迹，归并同一函数的多份轨迹。
- **WASM**：调用无外部导入的整数导出函数。

客体指令集与调用约定：x86（cdecl）、x86-64（Windows x64、System V AMD64）、ARM64（Windows ARM64、AAPCS64）。

## 环境要求

- IDA Pro 9.5（Windows x64）。
- IDA 使用的 Python 3.11 及以上，并安装 `unicorn>=2.1.2,<3`。
- 可选：`wasmtime>=51.0.0,<52`，用于运行 WASM 导出。
- 可选：独立的 angr 运行时，用于求解与字段发现；用 `ASSAY_ANGR_PYTHON` 指定解释器。

### angr 运行时

默认位置是数据目录下的 `.angr-runtime`，用 `uv` 准备：

```powershell
$runtime = Join-Path $env:LOCALAPPDATA 'Assay\.angr-runtime'
uv venv --python 3.13 $runtime
uv pip install --python (Join-Path $runtime 'Scripts\python.exe') angr==10.0.7
```

已有 angr 环境时，把 `ASSAY_ANGR_PYTHON` 指向它的 `python.exe`。

## 安装

把 `assay.dll` 复制到 `%APPDATA%\Hex-Rays\IDA Pro\plugins`（设置过 `IDAUSR` 时用该目录下的 `plugins`），重启 IDA。发行包 `Assay-<版本>-windows-x64.zip` 解压后即含该 DLL 和 `SHA256SUMS.txt`。

`plugins` 里不要同时留着源码版 `assay_ida.py` 或旧版插件文件，否则会有两个插件同时注册 Alt+Shift+U。

案例、运行配置和共享轨迹默认保存在 `%LOCALAPPDATA%\Assay\cases`，可用 `ASSAY_CASE_DIR` 指定其他目录。

## 使用

在 IDA 里按 **Alt+Shift+U** 打开 Assay 面板。用 **Alt+Shift+J** 和 **Alt+Shift+K** 标记起点与终点，或在面板顶部点 **范围…** 直接填地址。

面板的 **工具** 菜单提供运行参数、从调试停点创建配置、外部调用桩、运行依据，以及 **分析与验证** 下的验证固定输入、批量验证、计算模型、按分支求解、发现输入字段、模糊测试和回归测试；**轨迹** 与 **配置与对照** 用于保存、归并和复跑记录。

要让模型复跑时，在面板里复制运行配置 ID 或轨迹 ID，交给连接同一项目的 IDA MCP。常用工具：

| 工具 | 用途 |
| --- | --- |
| `assay_open` / `assay_run` | 按名称、地址或配置 ID 创建会话并执行 |
| `assay_inspect` | 查看目标、初始参数、调用帧和映射范围 |
| `assay_verify` / `assay_verify_batch` | 用固定输入复跑，核对分支、返回值和输出字节 |
| `assay_solve_model` / `assay_solve_path` / `assay_solve_branch` | 按模型、地址目标或分支求解并复跑候选 |
| `assay_discover_fields` | 不声明输入位置，找出决定目标地址的输入字节 |
| `assay_fuzz` / `assay_fuzz_replay` | 模糊测试保存的配置；回放 AFL++ 输出目录里的输入 |
| `assay_fuzzer_stats` | 读取 AFL++ 的 `fuzzer_stats` |
| `assay_trace_query` / `assay_trace_compare` | 查询已保存的轨迹，比较两次执行 |

## 通过 IDA MCP 调用

`run_ida_mcp.py` 在 Hex-Rays 官方 IDA MCP 上增加上面的 `assay_*` 工具，需要 `ida-mcp` 包。工作目录设为仓库或发行包解压目录，`IDADIR` 指向 IDA 安装目录：

```powershell
uv run --no-project --with ida-mcp==20261028.0.3 --with unicorn==2.1.2 python run_ida_mcp.py
```

在支持本地 stdio MCP 的客户端里登记这条命令即可。GUI 使用自定义数据目录时，给这个进程设置同样的 `ASSAY_CASE_DIR`。

从源码目录运行桥接时，angr 运行时默认在仓库下的 `.angr-runtime`；也可以用 `ASSAY_ANGR_PYTHON` 指向别处。

发行包里的 `run_mcp.py` 是独立的 MCP 服务（`open_case`、`run`、`fuzz_config` 等 12 个工具），不连接 IDA，只对导出的 case 和保存的配置运行；新接入不需要它。

## 从源码构建

需要 Visual Studio 2022、CMake 3.25 以上和 [IDA 9.5 SDK](https://github.com/HexRaysSA/ida-sdk)：

```powershell
python Build-Assay.py --sdk <IDA-9.5-SDK-目录>
python Build-AssayPackage.py
```

第一条生成 `dist\Assay-<版本>-windows-x64\assay.dll` 和 `SHA256SUMS.txt`；第二条打成 `dist\Assay-<版本>-windows-x64.zip`，其中还有 README、LICENSE 和 MCP 桥接所需的源码。正式分发时可用 `--sign-thumbprint` 与 `--timestamp-url` 做 Authenticode 签名。

不需要 IDA 也能先自检：`python examples/headless_tour.py` 会用内置的最小函数演示验证、轨迹对比、导入桩和按分支求解。运行测试先装 `python -m pip install -r requirements-dev.txt`，再执行 `python -m pytest tests -q`。

## 许可

MIT，见 [LICENSE](LICENSE)。运行时依赖（Unicorn、angr、PySide6 等）各自遵循其许可。
