const std = @import("std");
const builtin = @import("builtin");
const depack = @import("depack.zig");
const elf = @import("elf.zig");
const wire = @import("wire");
const log = @import("log.zig");
const linux = std.os.linux;
// MAP_FAILED: mmap returns -1 on failure (as usize)
const MAP_FAILED_USIZE: usize = @bitCast(@as(isize, -1));

// ============================================================
// Raw syscall wrappers (inline, no libc dependency)
// ============================================================

/// Build a raw `mmap` flags word (MAP_PRIVATE | MAP_ANONYMOUS [| MAP_FIXED]).
inline fn mmapFlags(comptime fixed: bool) usize {
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = fixed };
    return @as(u32, @bitCast(flags));
}

inline fn sys_mmap(addr: usize, len: usize, prot: usize, flags: usize, fd: usize, offset: usize) usize {
    if (comptime builtin.cpu.arch == .x86) {
        // i386 mmap2 takes its page offset in ebp. The generic syscall6 helper
        // can obscure that sixth argument inside carved code, so keep this
        // six-argument path explicit. Every loader call uses offset zero.
        if (offset != 0) unreachable;
        return asm volatile (
            \\push %%ebp
            \\xor %%ebp, %%ebp
            \\int $0x80
            \\pop %%ebp
            : [ret] "={eax}" (-> usize),
            : [number] "{eax}" (@intFromEnum(linux.SYS.mmap2)),
              [addr] "{ebx}" (addr),
              [len] "{ecx}" (len),
              [prot] "{edx}" (prot),
              [flags] "{esi}" (flags),
              [fd] "{edi}" (fd),
            : "memory"
        );
    }
    if (comptime @hasField(linux.SYS, "mmap2")) {
        return linux.syscall6(.mmap2, addr, len, prot, flags, fd, offset / linux.MMAP2_UNIT);
    }
    return linux.syscall6(.mmap, addr, len, prot, flags, fd, offset);
}

inline fn sys_mprotect(addr: usize, len: usize, prot: usize) usize {
    return linux.syscall3(.mprotect, addr, len, prot);
}

inline fn sys_exit(code: usize) noreturn {
    _ = linux.syscall1(.exit, code);
    unreachable;
}

inline fn sys_fork() usize {
    // arm64 and riscv64 do not expose the legacy fork syscall.
    if (comptime @hasField(linux.SYS, "fork")) return linux.syscall0(.fork);
    return linux.syscall2(.clone, linux.SIG.CHLD, 0);
}

inline fn sys_wait4(pid: usize, wstatus: usize, options: usize, rusage: usize) usize {
    return linux.syscall4(.wait4, pid, wstatus, options, rusage);
}

inline fn sys_setsid() usize {
    return linux.syscall0(.setsid);
}

inline fn sys_open(path: [*:0]const u8, flags: usize, mode: usize) usize {
    if (comptime @hasField(linux.SYS, "open")) {
        return linux.syscall3(.open, @intFromPtr(path), flags, mode);
    }
    return linux.syscall4(.openat, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(path), flags, mode);
}

inline fn sys_dup2(oldfd: usize, newfd: usize) usize {
    if (comptime @hasField(linux.SYS, "dup2")) {
        return linux.syscall2(.dup2, oldfd, newfd);
    }
    return linux.syscall3(.dup3, oldfd, newfd, 0);
}

inline fn sys_close(fd: usize) usize {
    return linux.syscall1(.close, fd);
}

inline fn sys_chdir(path: [*:0]const u8) usize {
    return linux.syscall1(.chdir, @intFromPtr(path));
}

// ============================================================
// Helper functions
// ============================================================

inline fn elfRelType(info: u64) u32 {
    return if (comptime builtin.cpu.arch == .x86) @as(u32, @truncate(info)) & 0xFF else @truncate(info);
}

inline fn syscallFailed(rc: usize) bool {
    return rc > @as(usize, @bitCast(@as(isize, -4096)));
}

// ============================================================
// Build initial stack layout per x86_64 System V ABI
// Reuses the current stack (like alloca in C version).
// ============================================================

inline fn buildStack(
    argc: usize,
    argv: [*c][*c]const u8,
    envp: [*c][*c]u8,
    phdr_addr: usize,
    phdr_num: usize,
    phdr_ent_size: usize,
    e_entry: usize,
    pagesize: usize,
) usize {
    // Count environment variables
    var envc: usize = 0;
    if (envp != null) {
        while (envp[envc] != null) : ({
            envc += 1;
        }) {}
    }

    // Auxiliary vector: 6 data entries + AT_NULL terminator = 7 pairs.
    const auxv_pairs: usize = 7;
    // AT_RANDOM needs 16 bytes behind the frame.
    const random_data_size: usize = 16;

    // 2048 usize = 16384 bytes, minus the random block and alignment slack.
    const max_buf = 2048;
    const max_frame = max_buf * @sizeOf(usize) - random_data_size - 16;

    // argc + argv NULL + envp NULL + auxv pairs are fixed; envp is truncated.
    const fixed_overhead = 1 + 1 + 1 + auxv_pairs * 2;
    const max_slots = max_frame / @sizeOf(usize);
    if (argc > max_slots - fixed_overhead) {
        log.print("[x]too many argv entries: {}", .{argc});
        sys_exit(8);
    }
    const fixed_slots = argc + fixed_overhead;
    const env_capacity = max_slots - fixed_slots;
    const fit_envc = @min(envc, env_capacity);
    const frame_size = (fixed_slots + fit_envc) * @sizeOf(usize);

    var buf: [max_buf]usize = undefined;
    const alloc_ptr: usize = @intFromPtr(&buf);

    // Align the frame start to 16 bytes.
    const frame_start = (alloc_ptr + 15) & ~@as(usize, 15);
    // Volatile writes keep LLVM from materializing the constructed stack (or
    // its random seed) as rodata references outside the carved go..goEnd range.
    var random_data: [*]volatile u8 = @ptrFromInt(frame_start + frame_size);

    // Fill random data for AT_RANDOM
    for (0..random_data_size) |i| {
        random_data[i] = @truncate(i ^ 0x5a);
    }
    const random_addr = @intFromPtr(random_data);

    // Build the frame from bottom (low address) upward
    var sp: [*]volatile usize = @ptrFromInt(frame_start);

    // argc
    sp[0] = argc;
    sp += 1;

    // argv pointers
    for (0..argc) |i| {
        sp[0] = @intFromPtr(argv[i]);
        sp += 1;
    }
    sp[0] = 0;
    sp += 1;

    // envp pointers (truncated if too many)
    for (0..fit_envc) |i| {
        sp[0] = @intFromPtr(envp[i]);
        sp += 1;
    }
    sp[0] = 0;
    sp += 1;

    // Auxiliary vector
    sp[0] = elf.AT_PHDR;
    sp[1] = phdr_addr;
    sp += 2;
    sp[0] = elf.AT_PHNUM;
    sp[1] = phdr_num;
    sp += 2;
    sp[0] = elf.AT_PHENT;
    sp[1] = phdr_ent_size;
    sp += 2;
    sp[0] = elf.AT_PAGESZ;
    sp[1] = pagesize;
    sp += 2;
    sp[0] = elf.AT_ENTRY;
    sp[1] = e_entry;
    sp += 2;
    sp[0] = elf.AT_RANDOM;
    sp[1] = random_addr;
    sp += 2;
    sp[0] = elf.AT_NULL;
    sp[1] = 0;
    sp += 2;

    return frame_start;
}

// ============================================================
// Load and run ELF from memory
// ============================================================
/// The syscall mmap alignment is the runtime page size. x86 uses 4 KiB, but
/// arm64 and riscv64 kernels may use 16 or 64 KiB pages.
inline fn detectPageSize(envp: [*c][*c]u8) usize {
    var ep = envp;
    if (ep != null) {
        while (ep[0] != null) ep += 1;
        ep += 1;
    }
    if (ep == null) return 4096;

    const auxv: [*]usize = @ptrCast(ep);
    var i: usize = 0;
    while (auxv[i * 2] != elf.AT_NULL) : (i += 1) {
        if (auxv[i * 2] == elf.AT_PAGESZ) {
            const size = auxv[i * 2 + 1];
            if (size >= 4096 and (size & (size - 1)) == 0) return size;
            break;
        }
    }
    return 4096;
}

inline fn load_and_run(
    comptime Ehdr: type,
    comptime Phdr: type,
    elf_contents: [*c]u8,
    argc: usize,
    argv: [*c][*c]const u8,
    envp: [*c][*c]u8,
    pagesize: usize,
) void {
    const is_32 = Ehdr == elf.Elf32_Ehdr;
    const eh: *Ehdr = @ptrCast(@alignCast(elf_contents));
    const e_phoff: usize = @intCast(eh.e_phoff);
    const e_phnum = eh.e_phnum;

    var phdrs: [*c]Phdr = @ptrCast(@alignCast(elf_contents + e_phoff));

    const mask: usize = pagesize - 1;

    var min_vaddr: u64 = std.math.maxInt(u64);
    var max_vaddr: u64 = 0;

    // Find min/max vaddr across LOAD segments
    for (0..e_phnum) |i| {
        const ph = &phdrs[i];
        if (ph.p_type != elf.PT_LOAD)
            continue;
        const vaddr: u64 = ph.p_vaddr;
        const memsz: u64 = ph.p_memsz;
        if (vaddr < min_vaddr) min_vaddr = vaddr;
        if (vaddr + memsz > max_vaddr) max_vaddr = vaddr + memsz;
    }

    const page_mask: u64 = @intCast(mask);
    const aligned_min = min_vaddr & ~page_mask;
    const total_size: usize = @intCast((max_vaddr - aligned_min + page_mask) & ~page_mask);

    // Reserve address space via raw syscall
    const reserved_int = sys_mmap(0, total_size, 0, mmapFlags(false), @bitCast(@as(isize, -1)), 0);
    if (reserved_int == MAP_FAILED_USIZE) {
        log.print("[x]mmap reserve", .{});
        sys_exit(3);
    }

    const load_base = reserved_int - @as(usize, @intCast(aligned_min));

    log.print("[+]load_base: 0x{X} total_size: {}", .{ load_base, total_size });

    // Map each LOAD segment
    for (0..e_phnum) |i| {
        const ph = &phdrs[i];
        if (ph.p_type != elf.PT_LOAD)
            continue;

        const seg_vaddr: u64 = ph.p_vaddr;
        const seg_memsz: u64 = ph.p_memsz;
        const seg_page_vaddr: usize = @intCast(seg_vaddr & ~page_mask);
        const seg_page_offset: usize = @intCast(seg_vaddr - seg_page_vaddr);
        const map_size: usize = @intCast((seg_page_offset + seg_memsz + page_mask) & ~page_mask);

        const target_addr: usize = load_base + seg_page_vaddr;
        const seg_int = sys_mmap(target_addr, map_size, linux.PROT.READ | linux.PROT.WRITE, mmapFlags(true), @bitCast(@as(isize, -1)), 0);
        if (seg_int == MAP_FAILED_USIZE) {
            log.print("[x]mmap failed", .{});
            sys_exit(4);
        }

        // Copy file data into segment
        if (ph.p_filesz > 0) {
            var seg: [*c]u8 = @ptrFromInt(seg_int);
            var src: [*c]u8 = elf_contents + @as(usize, @intCast(ph.p_offset));
            const filesz: usize = @intCast(ph.p_filesz);
            std.mem.copyForwards(u8, seg[seg_page_offset .. seg_page_offset + filesz], src[0..filesz]);
        }

        // Set correct memory protections
        var mem_protect: usize = 0;
        // Keep the flag-to-protection mapping scalar; RISC-V otherwise emits
        // vector masks in .sdata, which is not part of the carved shellcode.
        const mem_protect_ptr: *volatile usize = &mem_protect;
        if (ph.p_flags & elf.PF_R != 0)
            mem_protect_ptr.* |= linux.PROT.READ;
        if (ph.p_flags & elf.PF_W != 0)
            mem_protect_ptr.* |= linux.PROT.WRITE;
        if (ph.p_flags & elf.PF_X != 0)
            mem_protect_ptr.* |= linux.PROT.EXEC;

        _ = sys_mprotect(seg_int, map_size, mem_protect_ptr.*);
    }

    // Relocation logic. i386 static PIE startup applies its own RELATIVE
    // relocations; doing it here as well would double the load bias.
    if (comptime !is_32) {
        var dyn: [*c]elf.Elf64_Dyn = null;
        for (0..e_phnum) |i| {
            if (phdrs[i].p_type == elf.PT_DYNAMIC) {
                dyn = @ptrFromInt(load_base + @as(usize, @intCast(phdrs[i].p_vaddr)));
                break;
            }
        }
        if (@intFromPtr(dyn) == 0) {
            log.print("[x]PIE without PT_DYNAMIC", .{});
            sys_exit(5);
        }

        var rela: [*c]elf.Elf64_Rela = null;
        var rela_sz: usize = 0;

        var d = dyn;
        while (d.*.d_tag != elf.DT_NULL) : ({
            d += 1;
        }) {
            if (d.*.d_tag == elf.DT_RELA)
                rela = @ptrFromInt(load_base + @as(usize, @intCast(d.*.d_un.d_ptr)))
            else if (d.*.d_tag == elf.DT_RELASZ)
                rela_sz = @intCast(d.*.d_un.d_val);
        }

        log.print("[+]reloc rela:{*} sz:{}", .{ rela, rela_sz });
        const rela_cnt = rela_sz / @sizeOf(elf.Elf64_Rela);
        for (0..rela_cnt) |i| {
            const r = &rela[i];
            const relative_type: u32 = switch (builtin.cpu.arch) {
                .x86_64 => elf.R_X86_64_RELATIVE,
                .aarch64 => elf.R_AARCH64_RELATIVE,
                .riscv64 => elf.R_RISCV_RELATIVE,
                else => @compileError("unsupported ELF loader architecture"),
            };
            if (elfRelType(r.r_info) == relative_type) {
                const ptr: *align(1) u64 = @ptrFromInt(load_base + @as(usize, @intCast(r.r_offset)));
                ptr.* = @intCast(load_base + @as(usize, @bitCast(r.r_addend)));
            } else {
                log.print("[x]unsupported relocation: {}", .{elfRelType(r.r_info)});
                sys_exit(6);
            }
        }
    }

    // Calculate AT_PHDR
    var phdr_addr: usize = 0;
    for (0..e_phnum) |i| {
        const ph = &phdrs[i];
        if (ph.p_type == elf.PT_LOAD and
            e_phoff >= ph.p_offset and
            e_phoff < @as(u64, ph.p_offset) + ph.p_filesz)
        {
            phdr_addr = load_base + @as(usize, @intCast(ph.p_vaddr - ph.p_offset)) + @as(usize, @intCast(e_phoff));
            break;
        }
    }
    if (phdr_addr == 0) {
        log.print("[x]cannot locate program headers", .{});
        sys_exit(7);
    }

    const entry_point = load_base + @as(usize, @intCast(eh.e_entry));
    log.print("[+]entry point: 0x{X}", .{entry_point});

    const stack_top = buildStack(argc, argv, envp, phdr_addr, e_phnum, @sizeOf(Phdr), entry_point, pagesize);

    // Transfer control to entry point via inline assembly
    switch (comptime builtin.cpu.arch) {
        .x86 => asm volatile (
            \\mov %[stack], %%esp
            \\xor %%ebp, %%ebp
            \\xor %%edx, %%edx
            \\jmp *%[entry]
            :
            : [stack] "r" (stack_top),
              [entry] "r" (entry_point),
            : "memory"
        ),
        .x86_64 => asm volatile (
            \\mov %[stack], %%rsp
            \\xor %%rbp, %%rbp
            \\xor %%rdx, %%rdx
            \\jmp *%[entry]
            :
            : [stack] "r" (stack_top),
              [entry] "r" (entry_point),
            : "memory", "cc", "rdx", "rsi", "rcx", "rbx", "rdi", "rax"
        ),
        .aarch64 => asm volatile (
            \\mov sp, %[stack]
            \\br %[entry]
            :
            : [stack] "r" (stack_top),
              [entry] "r" (entry_point),
            : "memory"
        ),
        .riscv64 => asm volatile (
            \\mv sp, %[stack]
            \\jr %[entry]
            :
            : [stack] "r" (stack_top),
              [entry] "r" (entry_point),
            : "memory"
        ),
        else => @compileError("unsupported ELF loader architecture"),
    }
    unreachable;
}

inline fn readX86DataArg() [*c]u8 {
    var data: [*c]u8 = undefined;
    asm volatile ("movl %%eax, %[data]"
        : [data] "=r" (data),
    );
    return data;
}

inline fn run(output_file: [*c]const u8, argc: usize, argv: [*c][*c]const u8, envp: [*c][*c]u8, data: [*c]u8) void {
    // data结构
    // 1. elf原始大小    4个字节
    // 2. elf压缩后大小  4个字节
    // 3. 解密key        128个字节
    // 4. 压缩加密的elf数据

    // Double fork: 让当前进程成为 1 号进程的子进程（脱离终端）
    {
        const pid1 = sys_fork();
        if (syscallFailed(pid1)) {
            // 失败返回
            return;
        }
        if (pid1 > 0) {
            // 父进程等待第一个子进程，避免僵尸进程
            _ = sys_wait4(pid1, 0, 0, 0);
            return;
        }
        // 第一个子进程: setsid 成为新会话组长
        _ = sys_setsid();

        const pid2 = sys_fork();
        if (syscallFailed(pid2)) {
            sys_exit(11);
        }
        if (pid2 > 0) {
            // 第一个子进程也退出
            sys_exit(0);
        }
        // 第二个子进程不再是会话组长，完全脱离控制终端
    }
    // 切换到tmp目录
    var tmp_path = "/tmp".*;
    _ = sys_chdir(@ptrCast(&tmp_path));

    // 重定向 stdout(1) 和 stderr(2) 到临时文件
    if (output_file != null and output_file[0] != 0) {
        log.print("[+]output to {s}", .{output_file});

        const O_WRONLY: usize = 1;
        const O_CREAT: usize = 64;
        const O_APPEND: usize = 1024;
        const mode_0644: usize = 0o644;

        const fd = sys_open(output_file, O_WRONLY | O_CREAT | O_APPEND, mode_0644);
        if (!syscallFailed(fd)) {
            _ = sys_dup2(fd, 1); // stdout
            _ = sys_dup2(fd, 2); // stderr
            if (fd > 2) {
                _ = sys_close(fd);
            }
        }
    }

    log.print("[+]argc:{}", .{argc});

    var i: usize = 0;
    while (i < argc) : (i += 1) {
        if (argv[i] != null) {
            log.print("[+]argv[{}]: {s}", .{ i, argv[i] });
        }
    }

    const info = data[0..wire.elf_info_len];
    const rlen: usize = wire.rd32(info, wire.rawlen_off);
    const packlen: usize = wire.rd32(info, wire.packlen_off);

    if (!wire.lengthsValid(rlen, packlen)) {
        log.print("[x]bad rlen/packlen: {}/{}", .{ rlen, packlen });
        sys_exit(1);
    }

    const keyBytes = info[wire.key_off..][0..wire.key_len];

    log.print("[+]rlen:{} packlen:{}", .{ rlen, packlen });
    log.print("[+]keyBytes: {s}", .{std.fmt.fmtSliceHexLower(keyBytes)});
    // 3. 解密数据
    var packdata = (data + wire.elf_info_len)[0..packlen];
    for (0..packdata.len) |j| {
        packdata[j] ^= keyBytes[j % keyBytes.len];
    }
    // 5. 解压数据
    const unpacked_addr = sys_mmap(0, rlen, linux.PROT.READ | linux.PROT.WRITE, mmapFlags(false), @bitCast(@as(isize, -1)), 0);
    if (unpacked_addr == MAP_FAILED_USIZE) {
        log.print("[x]mmap unpacked", .{});
        sys_exit(2);
    }
    log.print("[+]decompress src:0x{X} dst:0x{X}", .{ @intFromPtr(packdata.ptr), unpacked_addr });
    depack.depack(packdata, @as([*]u8, @ptrFromInt(unpacked_addr))[0..rlen]);
    // 6. 调用load_and_run
    const unpacked: [*c]u8 = @ptrFromInt(unpacked_addr);
    if (comptime builtin.cpu.arch == .x86) {
        load_and_run(elf.Elf32_Ehdr, elf.Elf32_Phdr, unpacked, argc, argv, envp, detectPageSize(envp));
    } else {
        load_and_run(elf.Elf64_Ehdr, elf.Elf64_Phdr, unpacked, argc, argv, envp, detectPageSize(envp));
    }
}

pub export fn go(output_file: [*c]const u8, argc: usize, argv: [*c][*c]const u8, envp: [*c][*c]u8, data: [*c]u8) void {
    const actual_data = if (comptime builtin.cpu.arch == .x86) readX86DataArg() else data;
    run(output_file, argc, argv, envp, actual_data);
}
pub export fn goEnd() void {}

/// Debug-harness entry that uses the standard C ABI on every architecture.
pub export fn goDebug(output_file: [*c]const u8, argc: usize, argv: [*c][*c]const u8, envp: [*c][*c]u8, data: [*c]u8) void {
    run(output_file, argc, argv, envp, data);
}
