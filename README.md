# zigdonut

用zig实现精简版的donut，可将PE/.NET/ELF转换为shellcode

## 特性

### PE (Windows)

1. 静态TLS的支持(比如rust的exe/dll)，目前只有IoM/c3/MemoryModulePP等支持部分操作系统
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

### ELF (Linux x86_64)

1. 支持静态链接的PIE/ET_DYN ELF
2. 完整的ELF loader：段映射、RELATIVE重定位、栈帧构建(auxv)
3. Double fork脱离控制终端，后台执行，不产生僵尸进程
4. 输出重定向到文件
5. 切换工作目录到/tmp

## 编译

需要zig 0.13.0

```bash
zig build
```

产出文件在 `zig-out/bin/` 下：

| 文件 | 说明 |
|------|------|
| `zigdonut` | 生成器，将PE/.NET/ELF转为shellcode |
| `zigdonut-arm64.exe` | Windows ARM64 原生生成器 |
| `elfdebug` | ELF loader调试(独立可执行) |
| `elfscloader` | ELF shellcode加载器(C语言) |
| `pedebugXX.exe` | PE loader调试 |
| `dotnetdebugXX.exe` | .NET loader调试（直接加载程序集或执行 .sc） |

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
- ELF 仅支持 x86_64 静态 PIE，并会在生成阶段校验程序头、动态表和 RELATIVE 重定位。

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
| `zig build test-elf` | 生成 `test_elf` shellcode，经 `elfscloader` 执行并断言 argc/argv/cwd/auxv |
| `zig build test-win` | Windows PE / .NET E2E（需要 Windows host 和 .NET Framework） |
| `zig build test-win-arm64` | 原生 Windows ARM64 TLS、重定位和执行测试 |
| `zig build test-all` | `test` + `test-win` + `test-win-arm64` |
| `zig build runners` | 构建 Windows 测试用 `runner32/64/arm64.exe`（可在 Linux 交叉编译） |

缺少 `mcs`/`csc`、.NET Framework 或非 Windows 环境时，相关用例会打印
`SKIP` 并以 0 退出，不会伪装成通过。测试日志在 `zig-cache/test/` 下。
详细说明和新增测试的方法见 [`test/README.md`](test/README.md)。


## 实现说明

<https://guage.cool/zig-3-donut.html>
