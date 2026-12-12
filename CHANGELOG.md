# 变更记录

本文件记录 0.5.2 之后的变化。

## 0.5.3

### 变更

- **统一改名为 Assay。** 插件文件 `function_workbench.dll` → `assay.dll`，面板与菜单名 Function Workbench → Assay（热键 Alt+Shift+U 不变），源码包 `lqemu/` → `assay/`，`ida_plugin/lqemu_ida.py` → `ida_plugin/assay_ida.py`，`native/function_workbench.cpp` → `native/assay.cpp`，构建与安装脚本改为 `Build-Assay.py`、`Build-AssayPackage.py`、`Install-AssayIda.ps1/.cmd`、`Start-AssayIda.ps1`，官方 IDA MCP 工具由 `lqemu_*` 改为 `assay_*`。`run_ida_mcp.py`、`run_mcp.py` 与独立 MCP 的工具名不变。
- **旧名保持兼容。** `ASSAY_CASE_DIR`、`ASSAY_ANGR_PYTHON` 优先，旧名 `LQEMU_CASE_DIR`、`LQEMU_ANGR_PYTHON` 仍可读取；`%LOCALAPPDATA%\Assay` 不存在而 `%LOCALAPPDATA%\Lqemu` 存在时继续使用旧数据目录。已保存的运行配置、案例和轨迹格式不变。升级时需把 `plugins` 里的 `function_workbench.dll` 与 `lqemu_ida.py` 移出。
- **保存文件扩展名改为 Assay。** 新文件使用 `.assay-analysis.json`、`.assay-test.json`、`.assay-paths.json`；筛选器仍列出旧的 `.lqanalysis.json`、`.lqtest.json`、`.lqpaths.json`，已有文件可以直接打开。
- **发行包改为打包 DLL。** `Build-AssayPackage.py` 现在打包 `dist\Assay-<版本>-windows-x64` 里的 `assay.dll`、`SHA256SUMS.txt`、README、LICENSE 以及 MCP 桥接所需的 `assay/` 源码，默认版本取自 `Build-Assay.py` 的 `VERSION`；不再打包源码版插件 `assay_ida.py` 与源码安装脚本。
- **README 补充安装与接入说明。** 增加 angr 运行时的创建命令、官方 IDA MCP 的启动方式，以及发行包里独立 `run_mcp.py` 的定位；测试依赖移到 `requirements-dev.txt`，缺少 PySide6 时相关测试整体跳过。

### 修复

- angr 子进程改用专用结果通道：计算期间把标准输出让给依赖的日志，答案最后单独写回，依赖打印一行日志不再让解析失败；错误回报带上异常类型。
- 指针固定产生的约束改按结构哈希识别（claripy 的 `hash()`，没有该接口时退回对象身份），claripy 交回等价的约束对象时不再被误当成程序自身的条件。
- angr 过程模型按目标的调用约定取参数。此前过程模型没有指定调用约定，在 Win64 目标上按 System V 读寄存器，`memcmp`、`strlen` 等桩会读错指针并让搜索受阻。
- 字段发现与路径求解在搜索时默认把读客体内存的桩（`memcmp`、`strlen`、`strstr`、`strcspn`、`strtol`）换成 angr 过程模型。内置模型会把符号内存具体化，路径约束里不留这些字节，于是「不依赖任何输入」的结论是错的；仍有桩调用具体化内存时，`no_dependency` 报告会给出警告，并建议保留内置 behavior——显式设为 `angr` 会让固定输入复跑用不上这个桩。
- 字段发现的细化搜索只符号化可写字节，只读数据保持捕获值。此前只读常量也被重新符号化，求解器可以随意给常量选值，与常量比较的输入候选因此没有意义；固定常量后到不了目标时，报告改为 `no_solution` 并说明只改变可写输入不够。
- 官方 IDA MCP 桥接增加结果检查：IDA 侧没有返回结果对象时抛错。这是防御性加固，工具失败本来就以 MCP 错误返回。
- 字段影响诊断不再假设新约束追加在列表末尾。这个 angr 按变量分组保存约束，指针固定记录的约束与分支影响改为按约束对象的身份差分；此前会把别的变量的约束算进当前分支。
- 字段发现的细化搜索只有在确实走完且无解时才报告「只读数据保持捕获值时无法到达目标」；细化搜索受阻或预算耗尽时保留粗搜索的字段与候选，并给出警告。
- 官方 IDA MCP 的 `assay_solve_path`、`assay_angr`、`assay_regression` 以及会话版的 `assay_verify`、`assay_verify_batch` 改在服务端线程里执行（抓取仍在 IDA 侧），不再阻塞 IDA 主线程。
- 轨迹对比不再把超时截断的运行报成分歧：最后一条指令未能确认时返回 `inconclusive` 与 `unconfirmed_instruction`，保留 `recorded_length` 对正常结束的判定。
- 源码安装脚本改为枚举 `assay` 目录，不再漏装模块（此前缺少 `path_solver.py`、`ida_path_dialog.py` 与 `mcp_server.py`）。
- `Start-AssayIda.ps1` 不再写死本机 IDA 路径，改为 `-IdaHome`、`IDADIR` 或自动探测。
- 构建产物带版本资源（`FileVersion`），可用 `assay_inspect` 之外的常规方式确认版本。
- 访存受阻时，如果受阻地址落在某个初始参数值的范围内，`stop` 会给出 `argument_index` 与提示，指出该参数可能被当作指针。
- angr 子进程超时不再抛出未捕获异常：求解、字段发现与按分支求解都会报告 `budget_exhausted` 并保留说明。
- 桩读取 C 字符串改为逐字节到终止符为止。此前按 64 字节整块读取，遇到碎片化的数据区间（字符串紧贴未映射空隙）会整次报错 `stub_error`。
- **纳入未定义成函数的目标。** `include_target`（面板与 `assay_include_target`）在停止地址不属于任何 IDA 函数时，改为纳入它所在的那段连续已定义代码（限定在只读可执行段内、按 IDA 的项边界），不再直接拒绝。
- **桩输入纳入字段发现。** `assay_discover_fields` 新增 `stub_inputs`：把桩提供的字节（虚拟文件内容与标准输入）也符号化，找出决定目标的输入字节并给出候选，再把候选写回桩参数用固定输入复跑核对。读内存的桩（`memcmp`、`strlen`、`strstr`、`strtol`）在发现时改用 angr 过程模型以保持符号；行结构沿用基线内容。字段以 `source` 与 `offset` 报告而非地址。
- 抓取时的导入名解析也覆盖 IDA 未定义成函数的 PLT 桩（首指令为 `jmp [mem]` 的调用目标），并去掉 `.`、`@plt` 等前后缀；自动生成的数据标签（如 `off_404058`）不再被当作导入名。桩因此可以按名字绑定，`assay_imports` 也能列出这类目标的建议桩。
- 搜索没有走完（存在受阻路径或预算耗尽）时，字段影响诊断标记 `partial` 与 `partial_reason`，避免把 `unused_fields` 误读成「字段不影响任何分支」。
- 字段发现的候选字节改回内存顺序。此前多字节字段的候选值是反的（`0x1234` 的小端内存字节应为 `34 12`，却报成 `1234`），单字节与回文候选不受影响；复跑会把这类候选判为 `candidate_pending`。
- 仓库忽略 `traces/`，避免把分析数据带进发布。
- 仿真运行不再为每次执行启动 Unicorn 的超时线程。Windows 上这个线程的等待粒度让每次运行固定多出约 15 毫秒；`run(inline_timeout=True)` 改为在指令与访存钩子里检查截止时间，每次全新会话的运行降到 1–3 毫秒。原有调用方式与结果不变。
- `fprintf` 不再别名成 `printf`。新增 `fprintf` 行为，格式串取第二个参数；此前 `fprintf(stderr, "ok")` 会把流指针当格式串去读。
- `strtol` 按 C 语义处理 `base=0`（`0x` 前缀与前导 `0` 的八进制）、前导空白与符号，结束指针的位置包含空白、符号与前缀，并按客体指针宽度写入（x86 上此前固定写 8 字节）；空字符串不再抛异常。
- x86-32 与 ARM64 的导入名解析按各自架构解码。32 位的 `jmp/call [disp32]` 按绝对地址取槽位；ARM64 解码 ADRP + LDR 得到 GOT 槽位、`BL` 走跳板，桩绑定落在 `BR`/`BLR` 上。未定义成函数的跳板若只有自动生成的标签，改用槽位名。
- angr 的具体运行会执行已 hook 的过程模型（`behavior: "angr"`），并把这次调用记入 `stubs`。此前这类桩一律报 `outside_code`，却仍列出 `angr_procedures`。
- 经导入槽位的调用（`call [mem]`、`blr xN`）改为在被调用地址上绑定桩。此前桩绑定在调用指令上，在指令执行前就应用，返回地址取的是调用者栈顶，函数会在第一次导入调用处直接返回、跳过后面的代码；跳板式的 `jmp [mem]`/`br xN` 仍在原指令处绑定。未配置的槽位调用仍会停机并报出导入名。

### 新增

- **外部调用桩与反调试建模。** 导入名由抓取时 IDA 记录的导入槽位与跳板提供，抓取镜像带有 ELF 动态段或 PE 导入目录时也会离线解析；按名称或地址为导入函数配置行为；未配置的导入停机并报出导入名。反调试默认把 `/proc/self/status` 的 `TracerPid` 读作 0、`ptrace` 返回未附加。行为 `angr` 可改用 angr 自带的过程模型。
- **显式计算模型与求解。** 可保存复用的模型（字段绑定缓冲区、目标地址、避开地址、整数字段条件）；求解后把候选字节交给固定输入验证复跑，报告区分 `verified`、`candidate_pending`、`no_solution`、`missing_state`、`budget_exhausted` 与 `blocked`。
- **分支能力。** 观察分支实际走向、断言必须到达的地址、强制跳到另一侧；按分支求解会先用基线确定当前走向，再求走另一侧的输入。
- **面板入口：发现输入字段。** **工具 → 分析与验证 → 发现输入字段…** 可从执行轨迹挑选分支作为目标、设置搜索范围与预算，并在对话框里显示字段、候选、指针固定与复跑结果。
- **字段影响诊断。** 求解报告说明每个声明字段影响了哪些分支，以及哪些字段完全没有影响。
- **显式模型也固定指针。** `assay_solve_model`、`assay_solve_branch` 与 `assay_solve_path` 在声明字段被当作指针使用时，把该地址固定成某个已映射的具体值继续搜索；`pins` 记录每次固定，且不计入字段影响。
- **自动发现输入字段。** `assay_discover_fields` 不需要声明输入位置：把所有非代码内存按块符号化，搜索到达目标地址的路径，再逐字节细化出决定目标的范围、到达目标的具体字节，并用固定输入复跑核对。指针被符号化后无法解引用，搜索会把该地址固定成某个已映射的具体值继续，`pins` 记录每一次固定；这类约束不计入「决定目标的字段」。`scope="accessed"` 只符号化基线运行访问过的内存。
- **调试快照保真度诊断。** `assay_inspect` 报告快照缺少的通用寄存器与栈指针页的非零字节数；抓取窗口在同样情况下先提醒再载入。
- **调试快照抓取更保真。** 栈改为按页探测读取：默认栈指针页之前 1 页、之后 3 页，读不到的页自动跳过，不再让整次捕获失败；栈指针所在页读回全零时直接拒绝捕获；捕获总量超过上限时提前报错。快照诊断新增 `stack_span_bytes` 与 `stack_span_nonzero_bytes`。
- **Linux 系统调用模型。** `read`、`write`、`open`、`openat`、`close`、`mmap`、`munmap`、`brk`、`clock_gettime` 与 `getrandom`，随机数带种子可复现。
- **结果写回 IDB。** `assay_annotate` 是唯一修改 IDB 的工具，只写注释且默认不覆盖已有注释。
- **无界面演示。** `examples/headless_tour.py`。
- **内置仿真模糊测试。** `assay_fuzz` 对保存的运行配置做覆盖率引导的模糊测试。每次运行从全新客体开始：先用一次基线运行确定输入区域（函数实际读写的缓冲区字节、桩提供的标准输入与文件、非指针参数），再逐位置尝试特征值与位翻转，之后随机变异并保留到达新指令边的输入。崩溃、超出单次预算的挂起和失败分支命中作为发现列出，每条都用全新会话复跑确认，并保存成可复跑的运行配置（`config_id`）。报告给出运行次数、结果与返回值分布、边覆盖和未建模的导入；指针参数默认不改。
- **面板入口：模糊测试。** **工具 → 分析与验证 → 模糊测试…** 把当前会话导出成运行配置后开始模糊测试：设置运行次数、时间、指令预算和随机种子，更多选项里可以指定输入区域、导出 AFL++ 风格的种子目录、读取起始种子。结果给出运行次数、速度、边覆盖、语料和发现的概览，以及结果与返回值的分布；发现列表里每条都能复制运行配置 ID，或点「在会话中打开」把这条输入载入面板会话复现。搜索在后台线程里跑，可以随时停止。
- **AFL++ 对接。** `assay_fuzz` 的 `seed_dir` 把语料和崩溃输入写成 AFL++ 风格的 `queue/`、`crashes/` 目录，`seeds` 可以从 AFL++ 的输出目录起步；`assay_fuzz_replay` 读取 AFL++ 输出目录（`queue`、`crashes`、`hangs`）或任意输入文件，逐个在仿真里复跑并分类，异常输入同样保存为运行配置；`assay_fuzzer_stats` 读取 `fuzzer_stats`。独立 MCP 服务对应新增 `fuzz_config` 与 `replay_config`。

### 已知限制

- 产物未签名；构建脚本支持 `--sign-thumbprint`、`--timestamp-url` 与 `--signtool`。
- 面板已在真实 IDA 9.5 窗口载入，并跑通一次「发现输入字段」完整流程；`assay_save_model`、`assay_models`、`assay_solve_model` 与 `assay_discover_fields` 在官方 IDA MCP 上实测通过。其余对话框未逐个在 IDA 窗口验收。
- angr 的过程模型比内置桩更贴近真实语义，但对环境要求更高、速度慢约一个数量级。
- 字段发现固定指针地址时只取一个满足约束且已映射的值，因此可能错过「必须换一个指针目标才能到达目标」的路径；报告的 `pins` 会显示这类固定发生在哪里。
