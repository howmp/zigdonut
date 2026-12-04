# zigdonut

用 Zig 实现并大幅增强的 [Donut](https://github.com/TheWover/donut) 风格 shellcode 生成器，可将 PE/.NET/ELF 转换为 shellcode。

项目最初参考 Donut，但功能已经比原版 Donut 更强大：除 PE/.NET 的 x86/x64/ARM64 路径外，还支持 Linux ELF 与 RISC-V 64，并为内置 loader 提供单文件元数据、基本块重排、垃圾指令插入和可复现的 seed 驱动静态多态。

## 特性

### PE (Windows)

1. 静态TLS支持（C/Rust 等生成的 exe/dll），目前只有 IoM/c3/MemoryModulePP 等支持部分操作系统
2. 没有重定位表时，会尝试根据ImageBase申请内存
3. 更彻底的擦除，除了擦除PE头之外，还擦除了导入表
4. x86/x64/ARM64 native PE loader，ARM64 由 Zig 交叉编译

### .NET (Windows)

1. 通过 CLR Hosting 在内存中加载 .NET Framework 程序集，不落盘
2. 支持 .NET EXE 入口点（含 `Main(string[] args)`）和 .NET DLL 静态方法
3. runtime 候选顺序 `v4.0.30319` → `v2.0.50727` → 程序集元数据版本
4. 默认使用 Default AppDomain，也可用 `-d` 创建新域；退出时调用 `UnloadDomain`
5. 命令行参数最长 8100 字节，UTF-8 失败时回退 ANSI 代码页
6. x86/x64/ARM64 三套位置无关 loader，无 .rdata 引用和基址重定位

### ELF (Linux x86 / x86_64 / ARM64 / RISC-V 64)

1. 支持 Linux 静态链接的 PIE/ET_DYN ELF，架构由 `e_machine` 自动识别
2. 完整的ELF loader：段映射、RELATIVE重定位、栈帧构建(auxv)
3. Double fork脱离控制终端，后台执行，不产生僵尸进程
4. 输出重定向到文件
5. 切换工作目录到/tmp
6. 使用运行时 `AT_PAGESZ` 映射段，兼容 4/16/64 KiB 页

### Loader 静态多态

1. 构建时为每个内置 loader 生成单个 `src/bin/{name}_{arch}.sc`，文件尾部内嵌 `SCM1` 元数据
2. x86/x64/ARM64/RISC-V 64 loader 在生成阶段按随机 seed 重排基本块并插入语义无害垃圾指令
3. x86 短跳转和 RISC-V 压缩跳转自动扩展，直接分支与 fallthrough 由生成器重新修补
4. 输出仍是可直接执行的 loader 机器码，不包含运行时解密/自修改阶段
5. envelope info 记录 layout seed、loader 源/输出摘要和垃圾指令数量，便于检查和复现
6. 单次运行可批量生成多个 `.sc`，压缩后的 payload 只计算一次，每个产物使用独立随机 key

## 编译

需要zig 0.13.0

构建会在生成 loader 后调用 `objdump`；也可设置
`ZIGDONUT_OBJDUMP` 指向兼容的 LLVM objdump，找不到 GNU objdump 时会尝试
`llvm-objdump`。如果某条 loader 使用了尚未支持的 PC-relative 地址序列，
元数据会将该 loader 标记为不可重排并保留原始字节。

```bash
zig build
```

产出文件在 `zig-out/bin/` 下：

| 文件 | 说明 |
|------|------|
| `zigdonut` | 生成器，将PE/.NET/ELF转为shellcode |
| `zigdonut-32` | Linux x86 原生生成器 |
| `zigdonut-arm64` | Linux ARM64 原生生成器 |
| `zigdonut-riscv64` | Linux RISC-V 64 原生生成器 |
| `zigdonut-arm64.exe` | Windows ARM64 原生生成器 |
| `elfdebug[-x86/-arm64/-riscv64]` | ELF loader调试(独立可执行) |
| `elfscloader[-x86/-arm64/-riscv64]` | ELF shellcode加载器(C语言) |
| `test_elf[-x86/-arm64/-riscv64]` | 各架构静态 PIE ELF 测试程序 |
| `pedebugXX.exe` | PE loader调试 |
| `dotnetdebugXX.exe` | .NET loader调试（直接加载程序集或执行 .sc） |

生成器内嵌的 loader shellcode 统一使用 `src/bin/{name}_{arch}.sc`，
例如 `peloader_x64.sc`、`dotnetloader_arm64.sc`、`elfloader_riscv64.sc`。
`.sc` 的布局为“可执行 loader 字节 + `SCM1` 指令/分支元数据 +
`SCB1` trailer”。生成器从同一个文件拆出 loader 和元数据后执行静态布局
重写，不再产生独立 `.meta` 文件。

## 使用

### ELF (Linux)

生成shellcode：

```bash
./zigdonut busybox busybox.sc
```

加载运行shellcode：

```bash
./elfscloader busybox.sc output ps
```

- `busybox.sc` - 生成的shellcode文件
- `output` - 重定向输出文件
- `ps` - 要执行的命令及参数

调试模式（直接加载ELF，不经过shellcode）：

```bash
./elfdebug ps
```

32 位 x86、ARM64 和 RISC-V 64 的 ELF 同样直接生成，无需 `-a`：

```bash
./zigdonut test_elf-x86 test_elf-x86.sc
./zigdonut test_elf-arm64 test_elf-arm64.sc
./zigdonut test_elf-riscv64 test_elf-riscv64.sc
```

对应的 shellcode 必须由相同架构的进程加载；测试时可使用
`qemu-i386` / `qemu-aarch64` / `qemu-riscv64`。

### 批量生成

使用 `-n`/`--count` 一次生成多个 `.sc` 产物：

```bash
./zigdonut -n 5 input.exe output.sc
```

数量大于 1 时，输出文件名为 `output_1.sc` 到 `output_5.sc`；数量为 1
（默认值）时仍使用原始 `output.sc`。同一次运行只压缩一次 payload，
每个产物重新生成 XOR key 和 loader 多态布局。配合 `-s <seed>` 时，
第 N 个产物使用 `seed + N - 1`，因此整批布局可复现。

### .NET (Windows)

生成 .NET EXE 的 shellcode（默认 x64，runtime 从元数据读取）：

```bash
zigdonut.exe hello.exe hello.sc
```

生成 .NET DLL 的 shellcode（必须指定类名和静态方法）：

```bash
zigdonut.exe -c Namespace.Class -m Run -p "arg1 arg2" -d mydomain \
  -a x64 input.dll output.sc
```

选项：

| 选项 | 说明 |
|------|------|
| `-a x86\|x64\|arm64` | 目标 shellcode 架构，默认 x64；ARM64 程序集会自动推断（AnyCPU 无法从 PE 头推断） |
| `-c <class>` | .NET DLL 类名，可带命名空间 |
| `-m <method>` | .NET DLL 静态方法名 |
| `-p <args>` | 传给 `Main`/方法的命令行，最长 8100 字节 |
| `-r <runtime>` | CLR 版本，默认读取程序集元数据 |
| `-d <domain>` | AppDomain 名称；默认空，使用 Default AppDomain |
| `-s <seed>` | loader 静态布局 seed，支持十进制或 `0x` 前缀；相同 seed 得到相同 loader 布局 |
| `-n <count>` | 一次生成的 `.sc` 数量，默认 1；大于 1 时输出名追加 `_1` 到 `_N` |
| `--dry-run` | 只检测输入文件是否受支持，不生成或写入 shellcode；可省略输出文件 |

检测输入格式：

```bash
zigdonut.exe --dry-run input.exe
zigdonut.exe --dry-run input.dll
zigdonut.exe --dry-run busybox
```

成功时返回 `0` 并打印识别到的 PE/.NET/ELF 类型；文件读取失败或格式不支持时
分别返回 `2`、`3`。`--dry-run` 不要求 `-c/-m`，因此 .NET DLL 只要格式受支持
就会通过检测。为兼容原命令形式，也可以保留输出参数，但 dry run 不会创建或
修改该文件。

`-p` 为空时，.NET EXE 的 `Main(string[] args)` 使用宿主进程命令行
（自动丢弃宿主 exe 路径）。DLL 没有 `-p` 时传 `null` 参数数组。

调试：

```bash
# 直接加载程序集（exe）
dotnetdebug64.exe hello.exe exe

# 直接加载 DLL 方法（dll class method args）
dotnetdebug64.exe lib.dll dll Namespace.Class Run "a b"

# 执行生成的 .sc
dotnetdebug64.exe hello.sc
```

### 生成限制

- PE 支持 x86/x64/ARM64，其他 Machine 类型会被拒绝。
- ARM64 native PE 会刷新指令缓存，并支持 `DIR64`、`PAGEBASE_REL21`、`REL21`、`PAGEOFFSET_12A/12L` 重定位。
- ARM64 TLS 通过 ntdll 中的 `LdrpHandleTlsData` 候选定位与 `.pdata` 函数边界校验完成静态 TLS 初始化。
- 输入必须能被 Apultra 压缩；压缩后没有变小时，生成器返回退出码 `5` 且不写输出文件。
- `-n` 必须为正整数；批量生成时压缩 payload 在内存中复用，仅重新生成 key、多态 loader 和 envelope。
- ELF 支持 x86、x86_64、ARM64、RISC-V 64 小端静态 PIE，并会在生成阶段校验程序头、动态表及对应架构的 RELATIVE 重定位。

### PE (Windows)

生成shellcode：

```bash
zigdonut.exe input.exe output.sc
```

擦除PE头：

```bash
zigdonut.exe -w input.exe output.sc
```

调试：

```bash
# 32位
zigdonut.exe in32.exe instance32
pedebug32.exe

# 64位
zigdonut.exe in64.exe instance64
pedebug64.exe
```


## 测试

测试固定使用 Zig 0.13.0。Linux 上一条命令可跑完单元、静态检查和 Linux E2E：

```bash
zig build test
```

也可以单独运行：

| step | 内容 |
|------|------|
| `zig build test-unit` | host 单元测试：结构体布局、`netpe`、`depack`、blob、信封、CLI |
| `zig build test-static` | 切出 `go..goEnd`、比对 `.sc`、检查重定位/绝对指针/`chkstk` |
| `zig build test-gen` | 生成器 CLI、PE/ELF/.NET 分支、信封字段 |
| `zig build test-elf` | 生成 x86/x86_64/ARM64/RISC-V 64 shellcode；本机有 QEMU 时执行并断言 argc/argv/cwd/auxv |
| `zig build test-win` | Windows PE / .NET E2E（需要 Windows host 和 .NET Framework） |
| `zig build test-win-arm64` | 原生 Windows ARM64 TLS、重定位和执行测试 |
| `zig build test-all` | `test` + `test-win` + `test-win-arm64` |
| `zig build runners` | 构建 Windows 测试用 `runner32/64/arm64.exe`（可在 Linux 交叉编译） |

缺少 `mcs`/`csc`、.NET Framework 或非 Windows 环境时，相关用例会打印
`SKIP` 并以 0 退出，不会伪装成通过。测试日志在 `zig-cache/test/` 下。
详细说明和新增测试的方法见 [`test/README.md`](test/README.md)。


## 实现说明

<https://guage.cool/zig-3-donut.html>
