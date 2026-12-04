# zigdonut 测试

测试固定使用 **Zig 0.13.0**。运行前先确认：

```bash
zig version   # 必须是 0.13.0
```

## 快速开始

Linux：

```bash
zig build test          # unit + static + gen + elf
zig build test-unit
zig build test-static
zig build test-gen
zig build test-elf
```

Windows：

```powershell
zig build
zig build test-unit
zig build test-static
zig build test-win
```

`zig build test-win` 会构建 `runner32.exe` / `runner64.exe`，并用
`test/scripts/run_windows.ps1` 跑 PE/.NET 用例。缺少 .NET Framework 时
.NET 部分打印 `SKIP`，PE 部分仍会执行。

## 目录

```
test/
├── fixtures/
│   ├── dotnet/              # 测试用 C# 源码（构建时用 mcs/csc 生成 exe/dll）
│   └── pe/README.md         # testdata/rusthelloXX.exe 的用途说明
├── expected/
│   ├── elf_test_elf.txt     # ELF E2E 必须出现的稳定输出行
│   └── dotnet_hello.txt     # Windows .NET E2E 的期望片段
├── tools/
│   ├── inspect_sc.zig       # 解包信封、apultra 解压、校验 blob/loader
│   ├── check_shellcode.zig  # 切出 go..goEnd，比较 .sc，检查 reloc/绝对指针/chkstk
│   ├── runner.c             # Windows VirtualAlloc + CreateThread runner
│   ├── mutate_mixed.py      # 复制 .NET PE 并设置 Export 目录，构造 mixed-mode
│   ├── make_fake_elf.py     # 生成 ET_EXEC / EM_386 / ELFCLASS32 负向输入
│   └── winremote.py         # 可选 Windows 远程服务客户端（环境变量提供凭据）
├── scripts/
│   ├── make_fixtures.sh     # mcs/csc 生成 .NET fixtures
│   ├── run_linux.sh         # test-gen / test-elf 的 Linux E2E
│   ├── run_windows.ps1      # test-win 的 Windows E2E
│   └── run_win7.sh          # 可选 Win7 + .NET 2.0 nightly（winremote）
└── unit/                    # host 单元测试，由 build.zig 逐个 addTest
```

测试产物都在 `zig-cache/test/<step>/`，不写入仓库。失败时 CI 会上传
`zig-cache/test`。

## 覆盖内容

### 单元测试

- `struct_test.zig`：PE/ELF 结构体大小与字段偏移。
- `dotnetabi_test.zig` / `abi_check.zig`：x86/x64 `VARIANT`、`SAFEARRAY`、
  `GUID` 布局；x86/x64/ARM64 以交叉编译对象检查。
- `arm64reloc_test.zig`：ARM64 ADRP/ADR/ADD/LDR base relocation 指令修补。
- `args_test.zig`：生成器 CLI 默认值、选项、批量数量、dry-run、缺值、未知选项、位置参数。
- `dotnetblob_test.zig`：blob 写/解析往返、args 0/8100/8101、名称 255/256、
  截断、超长 assembly 长度、错误 magic/version/type、runtime 候选顺序。
- `envelope_test.zig`：PE x86/x64/ARM64、Linux x86/x64/ARM64/RISC-V 64 信封偏移、wipe、layout 记录、
  loader 尾部、可复用 payload 不被修改、损坏信封错误。
- `loader_mutate_test.zig`：合成 x64/ARM64/RISC-V CFG 的基本块重排、x86 短跳转与 RISC-V 压缩跳转扩展、垃圾插入和分支目标修复。
- `netpe_test.zig`：合成 PE32/PE32+、COM/BSJB、RVA 在 headers/越界、
  mixed-mode、坏头、runtime 截断。
- `depack_test.zig`：apultra 压缩→`aP_depack` 解压 round-trip（1 B–1 MiB）
  以及固定压缩向量。

### 静态检查

`check_shellcode` 对六个 DLL 的 `go..goEnd` 执行：

1. 与 `src/bin/*.sc` 中 trailer 之前的可执行 loader 字节逐字节比较；
2. 范围内不得有基址重定位；
3. 切出的代码里不得出现指向镜像外（`.rdata` 等）的绝对地址；
4. 不得引用 `chkstk`；
5. 超过 16 KiB 只警告。

Linux 上还会调用 `objdump -d`，检查 `[go, goEnd)` 内的 RIP-relative
引用是否指向范围外；没有 `objdump` 时该项自动跳过（Windows 不启用）。

### E2E

Linux（`run_linux.sh`）：

- PE64/PE32/`-w` → `peloader_x64.sc` / `peloader_x86.sc`，解包后与输入逐字节一致；
  同时校验多态 loader 已不同于原始 `.sc`；
- Zig 交叉编译 ARM64 PE/.NET → `peloader_arm64.sc` / `dotnetloader_arm64.sc`，生成并检查 ARM64 envelope；
- PE/ELF 生成阶段结构校验、不可压缩输入拒绝，以及 `-n` 批量产物的数量、命名和单次压缩；
- `test_elf` → `elfloader_x64.sc`，校验多态 loader 已变化，并覆盖 600 个参数执行；
- `test_elf-x86` / `test_elf-arm64` / `test_elf-riscv64` → 对应 loader；
  安装 QEMU user-mode 时用 `qemu-i386` / `qemu-aarch64` / `qemu-riscv64`
  执行并校验 auxv/参数；
- `--dry-run`：PE/.NET/ELF 支持性检测、不写输出、DLL 无需 `-c/-m`、mixed-mode 拒绝；
- CLI 错误路径：缺文件 2、随机文件/ET_EXEC/ mixed-mode 3、8101 参数 1；
- .NET EXE/DLL/blob 字段、`-a x86`、`-p`、`-r`、`-d`、名称边界；
- `elfscloader` 执行后断言 `argc`/`argv`/`cwd=/tmp`/`AT_PAGESZ`/`AT_NULL`，
  并检查没有 `Z` 状态僵尸进程。

Windows（`run_windows.ps1`）：

- 用 `test_pe.c` 分别交叉编译 x86/x64 静态 TLS fixture，正常退出并输出 `test pe tls=8`；
- .NET EXE x86/x64（带参、无参 Main、宿主命令行）；
- .NET DLL（默认域、命名域、x86/x64）；
- v4 runtime、错误 class/method（返回 7）、8000 字节参数成功、8101 生成失败；
- 同一 `.sc` 连续执行 10 次；
- 验证 `2.0.50727` 回退；v4/v2 共存的机器会自动建一个只含
  `v2.0.50727` 的临时 junction 并隐藏 v4，用完删除。

Windows 7（`run_win7.sh`，经 `winremote` 远程执行）：

- 覆盖 `test_pe.c` PE x86/x64 TLS、.NET EXE x86/x64、.NET DLL、无参 Main、宿主命令行、
  错误 class/method、8000 字节参数和 10 次重复执行；
- 默认 runtime 选择与 v2 回退（v2 用例默认必跑）；
- v4/v2 共存的机器会自动建一个只含 `v2.0.50727` 的临时 junction
  （`COMPLUS_InstallRoot`），用完删除；`ZIGDONUT_CLR_INSTALL_ROOT` 可显式
  覆盖，适合自备隔离 CLR 根；两种情况都不需要改注册表；
- `run_windows.ps1` 兼容 Windows 7 自带的 PowerShell 2.0。

Windows ARM64（`run_windows_arm64.ps1`，GitHub `windows-11-arm` runner）：

- 原生 ARM64 编译 `test_pe.c` 静态 TLS fixture；
- 用 `zigdonut-arm64.exe` 生成 ARM64 shellcode；
- 用 `runnerarm64.exe` 执行，并断言 TLS 初值和重定位后的运行结果。

## 环境缺失时的行为

- 没有 `mcs`/`csc`：`make_fixtures.sh` 打印 `SKIP` 并退出 0，需要 .NET
  fixture 的用例跳过。
- 没有 .NET Framework：`test-win` 跑完 PE 用例后打印 `SKIP`。
- 没有 `WINREMOTE_URL` 或服务不可达：`run_win7.sh` 打印 `SKIP` 并退出 0。
- Win7 远端没有 `v2.0.50727`：v2 用例 `FAIL`，不会误报 `PASS`。
- 非 Linux host：`test-gen`/`test-elf` 打印 `SKIP`；它们不在 `test` 的依赖里。
- 缺少 `qemu-i386`、`qemu-aarch64` 或 `qemu-riscv64`：对应跨架构执行用例打印 `SKIP`，
  但生成和信封检查仍会运行。
- 非 Windows host：`test-win` 打印 `SKIP`。

## 增加测试

- 纯逻辑优先抽到 `src/args.zig`、`src/dotnetblob.zig`、`src/envelope.zig`
  这类无 OS 依赖的模块，再在 `test/unit/` 加 `addTest`。
- 需要 fixture 时放进 `test/fixtures/`，由脚本在 `zig-cache/test/` 生成，
  不提交二进制。
- E2E 失败信息要包含用例名；`run_linux.sh` 的 `fail` 会自动打印对应日志。
- 不要依赖仓库外的绝对路径；需要外部环境时用显式环境变量，缺省时 `SKIP`。
- 不把凭据写进仓库；`winremote.py` 只读 `WINREMOTE_*`。

## 已知约束

- `aP_depack` 没有输出长度和错误码，损坏输入测试只保证宿主进程不越界；
  后续可增加带边界的包装。
- `.sc` 使用随机 XOR key，测试比较解包后的 payload，不直接 diff 整个 `.sc`。
- `--loader-file` 接受合并后的 `.sc` bundle，比较其中 loader 源摘要而不是
  最终多态字节；`--loader-source-out` 可导出 bundle 中的可执行源段，需要
  查看最终 loader 时使用 `inspect_sc --loader-out <path>`。
- shellcode 可能被 AV/EDR 拦截；Windows 测试机需给工作目录加排除项。
- ARM64 loader 由 Linux CI 交叉编译并做静态检查，同时由 GitHub Actions 的
  `windows-11-arm` runner 做原生执行回归。
