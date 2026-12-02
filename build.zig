const std = @import("std");
const builtin = @import("builtin");
const string = []const u8;

comptime {
    if (builtin.zig_version.major != 0 or builtin.zig_version.minor != 13) {
        @compileError("zigdonut requires Zig 0.13.x (see README.md)");
    }
}

pub fn build(b: *std.Build) void {

    // PE loader debug harness

    {
        inline for (&.{ .{ "x86", "32" }, .{ "x86_64", "64" } }) |t| {
            const target = resolveTarget(b, t[0], .windows, .msvc);
            const exe = b.addExecutable(.{
                .name = "pedebug" ++ t[1],
                .root_source_file = b.path("src/debug/pedebug.zig"),
                .target = target,
                .optimize = .ReleaseSmall,
            });
            exe.root_module.addImport("peloader", b.createModule(.{ .root_source_file = b.path("src/peloader.zig") }));
            exe.root_module.unwind_tables = false;
            exe.root_module.single_threaded = true;
            b.installArtifact(exe);
        }
    }

    // dotnetloader debug harnesses
    {
        inline for (&.{ .{ "x86", "32" }, .{ "x86_64", "64" } }) |t| {
            const target = resolveTarget(b, t[0], .windows, .msvc);
            const exe = b.addExecutable(.{
                .name = "dotnetdebug" ++ t[1],
                .root_source_file = b.path("src/debug/dotnetdebug.zig"),
                .target = target,
                .optimize = .ReleaseSmall,
            });
            exe.root_module.addImport("dotnetloader", b.createModule(.{ .root_source_file = b.path("src/dotnetloader.zig") }));
            exe.root_module.unwind_tables = false;
            exe.root_module.single_threaded = true;
            b.installArtifact(exe);
        }
    }

    // elfloader for debug (x86_64-linux only)

    {
        const target = resolveTarget(b, "x86_64", .linux, .musl);
        const exe = b.addExecutable(.{
            .name = "elfdebug",
            .root_source_file = b.path("src/debug/elfdebug.zig"),
            .target = target,
            .optimize = .ReleaseSmall,
        });
        exe.root_module.addImport("elfloader", b.createModule(.{ .root_source_file = b.path("src/elfloader.zig") }));
        exe.root_module.unwind_tables = false;
        exe.root_module.single_threaded = true;
        b.installArtifact(exe);
    }

    // peloaders for gen shellcode
    const peloaders_step = b.step("peloaders", "Build and ReleaseSmall peloaders dll and shellcode");

    {
        inline for (&.{ "x86", "x86_64" }) |arch| {
            const target = resolveTarget(b, arch, .windows, .msvc);
            const dll = b.addSharedLibrary(.{
                .name = "peloader-" ++ arch,
                .root_source_file = b.path("src/peloader.zig"),
                .target = target,
                .optimize = .ReleaseSmall,
            });
            dll.root_module.single_threaded = true;
            const install = b.addInstallArtifact(dll, .{});
            const sc_path = if (std.mem.eql(u8, arch, "x86")) "src/bin/peloader32.sc" else "src/bin/peloader64.sc";
            const c = GenShellCode.create(b, install, sc_path);
            peloaders_step.dependOn(&c.step);
        }
    }

    // dotnetloaders for gen shellcode
    const dotnetloaders_step = b.step("dotnetloaders", "Build and ReleaseSmall dotnetloaders dll and shellcode");

    {
        inline for (&.{ "x86", "x86_64" }) |arch| {
            const target = resolveTarget(b, arch, .windows, .msvc);
            const dll = b.addSharedLibrary(.{
                .name = "dotnetloader-" ++ arch,
                .root_source_file = b.path("src/dotnetloader.zig"),
                .target = target,
                .optimize = .ReleaseSmall,
            });
            dll.root_module.single_threaded = true;
            const install = b.addInstallArtifact(dll, .{});
            const sc_path = if (std.mem.eql(u8, arch, "x86")) "src/bin/dotnetloader32.sc" else "src/bin/dotnetloader64.sc";
            const c = GenShellCode.create(b, install, sc_path);
            dotnetloaders_step.dependOn(&c.step);
        }
    }

    // elfloaders for gen shellcode (x86_64-linux only)
    const elfloaders_step = b.step("elfloaders", "Build and ReleaseSmall elfloaders so and shellcode");

    {
        const target = resolveTarget(b, "x86_64", .linux, .musl);
        const so = b.addSharedLibrary(.{
            .name = "elfloader-x86_64",
            .root_source_file = b.path("src/elfloader.zig"),
            .target = target,
            .optimize = .ReleaseSmall,
        });
        so.root_module.single_threaded = true;
        const install = b.addInstallArtifact(so, .{});
        const c = GenElfShellCode.create(b, install);
        elfloaders_step.dependOn(&c.step);
    }
    // elfscloader for debug (x86_64-linux only)
    {
        const target = resolveTarget(b, "x86_64", .linux, .musl);
        const exe = b.addExecutable(.{
            .name = "elfscloader",
            .target = target,
            .optimize = .ReleaseSmall,
        });
        exe.addCSourceFile(.{ .file = b.path("src/debug/elfscloader.c"), .flags = &.{} });
        exe.linkLibC();
        b.installArtifact(exe);
    }
    // test_elf for debug (x86_64-linux only)
    {
        const target = resolveTarget(b, "x86_64", .linux, .musl);
        const exe = b.addExecutable(.{
            .name = "test_elf",
            .target = target,
            .optimize = .ReleaseSmall,
        });
        exe.pie = true;
        exe.addCSourceFile(.{ .file = b.path("testdata/elf/test_elf.c"), .flags = &.{
            "-Wall",
            "-Wextra",
            "-O2",
            "-std=c99",
        } });
        exe.linkLibC();
        b.installArtifact(exe);
    }
    // zigdonut for x86-windows-gnu
    {
        const gen = b.addExecutable(.{
            .name = "zigdonut",
            .root_source_file = b.path("src/generator.zig"),
            .target = resolveTarget(b, "x86", .windows, .gnu),
            .optimize = .ReleaseSmall,
        });
        gen.root_module.unwind_tables = false;
        var d = AddDeps.create(b, gen, genCpackages);
        gen.step.dependOn(&d.step);
        gen.step.dependOn(peloaders_step);
        gen.step.dependOn(dotnetloaders_step);
        b.installArtifact(gen);
    }

    // zigdonut for x86_64-linux-musl
    {
        const gen = b.addExecutable(.{
            .name = "zigdonut",
            .root_source_file = b.path("src/generator.zig"),
            .target = resolveTarget(b, "x86_64", .linux, .musl),
            .optimize = .ReleaseSmall,
        });
        gen.root_module.unwind_tables = false;
        var d = AddDeps.create(b, gen, genCpackages);
        gen.step.dependOn(&d.step);
        gen.step.dependOn(peloaders_step);
        gen.step.dependOn(elfloaders_step);
        gen.step.dependOn(dotnetloaders_step);
        b.installArtifact(gen);
    }

    // ------------------------------------------------------------------
    // test steps
    // ------------------------------------------------------------------

    const host_os = b.host.result.os.tag;
    const is_linux = host_os == .linux;
    const is_windows = host_os == .windows;
    // Host tests must be runnable on the build machine. On Windows avoid a
    // dependency on a locally installed MSVC toolchain by using the GNU ABI.
    const unit_target: std.Build.ResolvedTarget = if (is_windows)
        resolveTarget(b, "x86_64", .windows, .gnu)
    else
        b.host;

    const test_unit_step = b.step("test-unit", "Run host unit tests");
    addUnitTest(b, test_unit_step, "test/unit/struct_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/dotnetabi_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/args_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/dotnetblob_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/envelope_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/netpe_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/depack_test.zig", unit_target, true);

    const test_static_step = b.step("test-static", "Check carved shellcode, relocations and imports");

    // Compile-only ABI checks for the 32-bit and 64-bit Windows layouts.
    inline for (&.{ "x86", "x86_64" }) |arch| {
        const abi_obj = b.addObject(.{
            .name = "abi-check-" ++ arch,
            .root_source_file = b.path("test/unit/abi_check.zig"),
            .target = resolveTarget(b, arch, .windows, .gnu),
            .optimize = .Debug,
        });
        addSrcImports(b, &abi_obj.root_module);
        test_static_step.dependOn(&abi_obj.step);
    }

    const check_shellcode = b.addExecutable(.{
        .name = "check_shellcode",
        .root_source_file = b.path("test/tools/check_shellcode.zig"),
        .target = unit_target,
        .optimize = .Debug,
    });
    const check_run = b.addRunArtifact(check_shellcode);
    check_run.step.dependOn(b.getInstallStep());
    inline for ([_][2][]const u8{
        .{ "dotnetloader-x86.dll", "src/bin/dotnetloader32.sc" },
        .{ "dotnetloader-x86_64.dll", "src/bin/dotnetloader64.sc" },
        .{ "peloader-x86.dll", "src/bin/peloader32.sc" },
        .{ "peloader-x86_64.dll", "src/bin/peloader64.sc" },
    }) |pair| {
        check_run.addArg(b.getInstallPath(.bin, pair[0]));
        check_run.addArg(b.pathFromRoot(pair[1]));
    }
    test_static_step.dependOn(&check_run.step);

    const inspect_sc = b.addExecutable(.{
        .name = "inspect_sc",
        .root_source_file = b.path("test/tools/inspect_sc.zig"),
        .target = unit_target,
        .optimize = .Debug,
    });
    addSrcImports(b, &inspect_sc.root_module);
    addApultra(inspect_sc);

    const test_gen_step = b.step("test-gen", "Test generator CLI, branches and envelopes");
    const test_elf_step = b.step("test-elf", "Generate and execute the ELF end-to-end test");

    if (is_linux) {
        const gen_run = b.addSystemCommand(&.{"bash"});
        gen_run.addArg(b.pathFromRoot("test/scripts/run_linux.sh"));
        gen_run.addArg("gen");
        gen_run.addArg(b.getInstallPath(.bin, "zigdonut"));
        gen_run.addArtifactArg(inspect_sc);
        gen_run.addArg(b.getInstallPath(.bin, "elfscloader"));
        gen_run.addArg(b.getInstallPath(.bin, "test_elf"));
        gen_run.addArg(b.pathFromRoot("."));
        gen_run.addArg(b.pathFromRoot("zig-cache/test/gen"));
        gen_run.step.dependOn(b.getInstallStep());
        test_gen_step.dependOn(&gen_run.step);

        const elf_run = b.addSystemCommand(&.{"bash"});
        elf_run.addArg(b.pathFromRoot("test/scripts/run_linux.sh"));
        elf_run.addArg("elf");
        elf_run.addArg(b.getInstallPath(.bin, "zigdonut"));
        elf_run.addArtifactArg(inspect_sc);
        elf_run.addArg(b.getInstallPath(.bin, "elfscloader"));
        elf_run.addArg(b.getInstallPath(.bin, "test_elf"));
        elf_run.addArg(b.pathFromRoot("."));
        elf_run.addArg(b.pathFromRoot("zig-cache/test/elf"));
        elf_run.step.dependOn(b.getInstallStep());
        test_elf_step.dependOn(&elf_run.step);
    } else {
        addSkip(b, test_gen_step, "SKIP: test-gen requires a Linux host", is_windows);
        addSkip(b, test_elf_step, "SKIP: test-elf requires a Linux host", is_windows);
    }

    const test_step = b.step("test", "Run unit, static and end-to-end tests");
    test_step.dependOn(test_unit_step);
    test_step.dependOn(test_static_step);
    if (is_linux) {
        test_step.dependOn(test_gen_step);
        test_step.dependOn(test_elf_step);
    }

    const runners_step = b.step("runners", "Build Windows shellcode test runners");
    inline for (&.{ .{ "x86", "32" }, .{ "x86_64", "64" } }) |t| {
        const runner = b.addExecutable(.{
            .name = "runner" ++ t[1],
            .target = resolveTarget(b, t[0], .windows, .gnu),
            .optimize = .ReleaseSmall,
        });
        runner.addCSourceFile(.{ .file = b.path("test/tools/runner.c"), .flags = &.{"-D_WIN32_WINNT=0x0601"} });
        runner.linkLibC();
        const runner_install = b.addInstallArtifact(runner, .{});
        runners_step.dependOn(&runner_install.step);
    }

    const test_win_step = b.step("test-win", "Run Windows PE/.NET end-to-end tests");
    if (is_windows) {
        const win_run = b.addSystemCommand(&.{ "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File" });
        win_run.addArg(b.pathFromRoot("test/scripts/run_windows.ps1"));
        win_run.addArg("-Generator");
        win_run.addArg(b.getInstallPath(.bin, "zigdonut.exe"));
        win_run.addArg("-Runner32");
        win_run.addArg(b.getInstallPath(.bin, "runner32.exe"));
        win_run.addArg("-Runner64");
        win_run.addArg(b.getInstallPath(.bin, "runner64.exe"));
        win_run.addArg("-Root");
        win_run.addArg(b.pathFromRoot("."));
        win_run.addArg("-OutDir");
        win_run.addArg(b.pathFromRoot("zig-cache/test/win"));
        win_run.step.dependOn(b.getInstallStep());
        win_run.step.dependOn(runners_step);
        test_win_step.dependOn(&win_run.step);
    } else {
        addSkip(b, test_win_step, "SKIP: test-win requires a Windows host", is_windows);
    }

    const test_all_step = b.step("test-all", "Run test and test-win");
    test_all_step.dependOn(test_step);
    test_all_step.dependOn(test_win_step);
}

/// Resolve a cross-compilation target from an arch name and OS/ABI pair.
fn resolveTarget(
    b: *std.Build,
    comptime arch: []const u8,
    comptime os_tag: std.Target.Os.Tag,
    comptime abi: std.Target.Abi,
) std.Build.ResolvedTarget {
    const cpu_arch: std.Target.Cpu.Arch = if (std.mem.eql(u8, arch, "x86")) .x86 else .x86_64;
    return b.resolveTargetQuery(.{
        .cpu_arch = cpu_arch,
        .os_tag = os_tag,
        .abi = abi,
    });
}

fn addApultra(obj: *std.Build.Step.Compile) void {
    const b = obj.step.owner;
    obj.addIncludePath(b.path("deps/apultra1.4.8/inc"));
    obj.addCSourceFiles(.{
        .files = &.{
            "deps/apultra1.4.8/src/divsufsort.c",
            "deps/apultra1.4.8/src/divsufsort_utils.c",
            "deps/apultra1.4.8/src/expand.c",
            "deps/apultra1.4.8/src/matchfinder.c",
            "deps/apultra1.4.8/src/shrink.c",
            "deps/apultra1.4.8/src/sssort.c",
            "deps/apultra1.4.8/src/trsort.c",
        },
        .flags = &.{"-std=gnu99"},
    });
    obj.linkLibC();
}

/// Map the project's `src/` files as anonymous modules so test roots can
/// `@import("struct")` etc. instead of escaping their module directory.
fn addSrcImports(b: *std.Build, module: *std.Build.Module) void {
    inline for (.{ "args", "depack", "dotnetabi", "dotnetblob", "envelope", "netpe", "struct" }) |name| {
        module.addAnonymousImport(name, .{
            .root_source_file = b.path("src/" ++ name ++ ".zig"),
        });
    }
}

fn addUnitTest(
    b: *std.Build,
    root_step: *std.Build.Step,
    path: []const u8,
    target: std.Build.ResolvedTarget,
    with_apultra: bool,
) void {
    const t = b.addTest(.{
        .name = std.fs.path.stem(path),
        .root_source_file = b.path(path),
        .target = target,
        .optimize = .Debug,
    });
    addSrcImports(b, &t.root_module);
    if (with_apultra) addApultra(t);
    const run = b.addRunArtifact(t);
    run.cwd = b.path(".");
    run.setEnvironmentVariable("ZIGDONUT_TESTDATA", b.pathFromRoot("testdata"));
    root_step.dependOn(&run.step);
}

fn addSkip(b: *std.Build, step: *std.Build.Step, message: []const u8, windows: bool) void {
    const cmd = b.fmt("echo {s}", .{message});
    const run = if (windows)
        b.addSystemCommand(&.{ "cmd", "/c", cmd })
    else
        b.addSystemCommand(&.{ "sh", "-c", cmd });
    step.dependOn(&run.step);
}

const st = @import("src/struct.zig");

fn getNt(base: *anyopaque) *anyopaque {
    const dos: *st.IMAGE_DOS_HEADER = @ptrCast(@alignCast(base));
    return @ptrFromInt(@intFromPtr(base) + @as(u32, @bitCast(dos.e_lfanew)));
}

fn rva2ofs(comptime T: type, base: *anyopaque, rva: usize, is64: bool) T {
    const nt = getNt(base);

    var sh: [*c]st.IMAGE_SECTION_HEADER = undefined;
    var shNum: usize = 0;
    if (is64) {
        var nt64: *st.IMAGE_NT_HEADERS64 = @alignCast(@ptrCast(nt));
        sh = @ptrFromInt(@intFromPtr(&nt64.OptionalHeader) + nt64.FileHeader.SizeOfOptionalHeader);
        shNum = nt64.FileHeader.NumberOfSections;
    } else {
        var nt32: *st.IMAGE_NT_HEADERS32 = @alignCast(@ptrCast(nt));
        sh = @ptrFromInt(@intFromPtr(&nt32.OptionalHeader) + nt32.FileHeader.SizeOfOptionalHeader);
        shNum = nt32.FileHeader.NumberOfSections;
    }

    var ofs: usize = 0;
    for (0..shNum) |i| {
        if (rva >= sh[i].VirtualAddress and rva < (sh[i].VirtualAddress + sh[i].SizeOfRawData)) {
            ofs = sh[i].PointerToRawData + (rva - sh[i].VirtualAddress);
            break;
        }
    }
    std.debug.assert(ofs != 0);
    const ptr = @intFromPtr(base) + ofs;
    return switch (@typeInfo(T)) {
        .Pointer => {
            return @as(T, @ptrFromInt(ptr));
        },
        .Int => {
            if (T != usize) {
                @compileError("expected usize, found '" ++ @typeName(T) ++ "'");
            }
            return @as(T, ptr);
        },
        else => {
            @compileError("expected pointer or int, found '" ++ @typeName(T) ++ "'");
        },
    };
}

fn genShellCode(step: *std.Build.Step, prog_node: std.Progress.Node) anyerror!void {
    _ = prog_node;
    const c: *GenShellCode = @fieldParentPtr("step", step);
    const allocator = step.owner.allocator;
    const is64 = c.install.artifact.root_module.resolved_target.?.result.cpu.arch == .x86_64;
    const shellcodePath = c.sc_path;

    {
        // Read the freshly built artifact directly instead of relying on where
        // the install step put it (0.13 installs Windows DLLs under bin/).
        const inst_path = c.install.artifact.getEmittedBin().getPath2(step.owner, step);
        const inst = std.fs.cwd().readFileAllocOptions(
            allocator,
            inst_path,
            1024 * 64,
            null,
            16,
            null,
        ) catch unreachable;
        // get shellcode by resolve go goEnd symbol
        const nt = getNt(inst.ptr);
        var rva: u32 = 0;
        if (is64) {
            const nt64: *st.IMAGE_NT_HEADERS64 = @alignCast(@ptrCast(nt));
            rva = nt64.OptionalHeader.DataDirectory[st.IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        } else {
            const nt32: *st.IMAGE_NT_HEADERS32 = @alignCast(@ptrCast(nt));
            rva = nt32.OptionalHeader.DataDirectory[st.IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        }

        std.debug.assert(rva != 0);
        const exp = rva2ofs(*align(1) st.IMAGE_EXPORT_DIRECTORY, inst.ptr, rva, is64);
        const cnt = exp.NumberOfNames;
        std.debug.assert(cnt != 0);
        const adr = rva2ofs([*c]align(1) u32, inst.ptr, exp.AddressOfFunctions, is64);
        const sym = rva2ofs([*c]align(1) u32, inst.ptr, exp.AddressOfNames, is64);
        const ord = rva2ofs([*c]align(1) u16, inst.ptr, exp.AddressOfNameOrdinals, is64);
        var goFn: [*c]u8 = undefined;
        var fnLen: usize = undefined;
        for (0..cnt) |i| {
            const sym_ = std.mem.sliceTo(rva2ofs([*c]u8, inst.ptr, sym[i], is64), 0);
            const adr_ = rva2ofs(usize, inst.ptr, adr[ord[i]], is64);
            if (std.mem.eql(u8, sym_, "go")) {
                goFn = @ptrFromInt(adr_);
            } else if (std.mem.eql(u8, sym_, "goEnd")) {
                fnLen = adr_ - @as(usize, @intFromPtr(goFn));
            }
        }
        const shellcode = goFn[0..fnLen];

        // write shellcode
        std.fs.cwd().writeFile(.{ .sub_path = shellcodePath, .data = shellcode }) catch unreachable;
    }
}

/// gen shellcode
const GenShellCode = struct {
    step: std.Build.Step,
    install: *std.Build.Step.InstallArtifact,
    sc_path: []const u8,
    fn create(owner: *std.Build, install: *std.Build.Step.InstallArtifact, sc_path: []const u8) *GenShellCode {
        const self = owner.allocator.create(GenShellCode) catch unreachable;

        self.* = .{
            .step = std.Build.Step.init(.{
                .id = .install_artifact,
                .name = owner.fmt("generate shellcode for {s}", .{install.artifact.name}),
                .owner = owner,
                .makeFn = genShellCode,
            }),
            .install = install,
            .sc_path = sc_path,
        };
        self.step.dependOn(&install.step);
        return self;
    }
};

fn genElfShellCode(step: *std.Build.Step, prog_node: std.Progress.Node) anyerror!void {
    _ = prog_node;
    const c: *GenElfShellCode = @fieldParentPtr("step", step);
    const allocator = step.owner.allocator;

    const shellcodePath = "src/bin/elfloader64.sc";

    {
        // Read the freshly built artifact directly (see genShellCode).
        const inst_path = c.install.artifact.getEmittedBin().getPath2(step.owner, step);
        const inst = std.fs.cwd().readFileAllocOptions(
            allocator,
            inst_path,
            1024 * 64,
            null,
            16,
            null,
        ) catch unreachable;

        // Parse ELF to find go and goEnd symbols via .dynsym
        const eh: *st.Elf64_Ehdr = @ptrCast(@alignCast(inst.ptr));
        const phdrs: [*c]st.Elf64_Phdr = @ptrCast(@alignCast(inst.ptr + @as(usize, @intCast(eh.e_phoff))));

        // Find PT_DYNAMIC
        var dyn_offset: u64 = 0;
        var dyn_size: u64 = 0;
        for (0..eh.e_phnum) |i| {
            if (phdrs[i].p_type == st.PT_DYNAMIC) {
                dyn_offset = phdrs[i].p_offset;
                dyn_size = phdrs[i].p_filesz;
                break;
            }
        }
        std.debug.assert(dyn_offset != 0);

        // Parse dynamic entries to find DT_SYMTAB, DT_STRTAB, DT_GNU_HASH
        const dyn: [*c]st.Elf64_Dyn = @ptrCast(@alignCast(inst.ptr + @as(usize, @intCast(dyn_offset))));
        const dyn_cnt: usize = @intCast(dyn_size / @sizeOf(st.Elf64_Dyn));

        var symtab_vaddr: u64 = 0;
        var strtab_vaddr: u64 = 0;
        var gnu_hash_vaddr: u64 = 0;
        var hash_vaddr: u64 = 0;

        for (0..dyn_cnt) |i| {
            if (dyn[i].d_tag == 6) { // DT_SYMTAB
                symtab_vaddr = dyn[i].d_un.d_ptr;
            } else if (dyn[i].d_tag == 5) { // DT_STRTAB
                strtab_vaddr = dyn[i].d_un.d_ptr;
            } else if (dyn[i].d_tag == 0x6ffffef5) { // DT_GNU_HASH
                gnu_hash_vaddr = dyn[i].d_un.d_ptr;
            } else if (dyn[i].d_tag == 4) { // DT_HASH
                hash_vaddr = dyn[i].d_un.d_ptr;
            }
        }
        std.debug.assert(symtab_vaddr != 0);
        std.debug.assert(strtab_vaddr != 0);

        const Dynsym64 = extern struct {
            st_name: u32,
            st_info: u8,
            st_other: u8,
            st_shndx: u16,
            st_value: u64,
            st_size: u64,
        };

        // Determine number of symbols
        var nsyms: u32 = 0;
        if (hash_vaddr != 0) {
            // DT_HASH: nchain field is at offset 4
            const hash_ptr: [*c]align(1) u32 = elfVaddr2FileOff([*c]align(1) u32, inst.ptr, hash_vaddr, phdrs, eh.e_phnum);
            nsyms = hash_ptr[1]; // nchain
        } else if (gnu_hash_vaddr != 0) {
            // DT_GNU_HASH for ELF64
            // Header: nbuckets(u32), symoffset(u32), bloom_size(u32), bloom_shift(u32)
            // Then: bloom[bloom_size] as u64, buckets[nbuckets] as u32, chains[] as u32
            const gnu_hash_ptr: [*c]align(1) u32 = elfVaddr2FileOff([*c]align(1) u32, inst.ptr, gnu_hash_vaddr, phdrs, eh.e_phnum);
            const nbuckets = gnu_hash_ptr[0];
            const symoffset = gnu_hash_ptr[1];
            const bloom_size = gnu_hash_ptr[2];
            // bloom filter entries are u64 for ELF64
            const bloom_end: usize = @intFromPtr(gnu_hash_ptr) + 16 + bloom_size * @sizeOf(u64);
            const buckets: [*c]align(1) u32 = @ptrFromInt(bloom_end);
            const chains: [*c]align(1) u32 = @ptrFromInt(bloom_end + nbuckets * @sizeOf(u32));

            // Find max bucket value
            var max_sym: u32 = 0;
            for (0..nbuckets) |i| {
                if (buckets[i] > max_sym) max_sym = buckets[i];
            }

            if (max_sym >= symoffset) {
                var chain_idx: usize = max_sym - symoffset;
                nsyms = max_sym + 1;
                while (chains[chain_idx] != 0) {
                    chain_idx += 1;
                    nsyms += 1;
                }
            } else {
                nsyms = symoffset;
            }
        }
        std.debug.assert(nsyms != 0);

        const symtab: [*c]align(1) Dynsym64 = elfVaddr2FileOff([*c]align(1) Dynsym64, inst.ptr, symtab_vaddr, phdrs, eh.e_phnum);
        const strtab: [*c]align(1) u8 = elfVaddr2FileOff([*c]align(1) u8, inst.ptr, strtab_vaddr, phdrs, eh.e_phnum);

        var goFn: [*c]u8 = undefined;
        var fnLen: usize = undefined;
        for (0..nsyms) |i| {
            const name: [*c]u8 = @ptrFromInt(@intFromPtr(strtab) + symtab[i].st_name);
            const nameSlice = std.mem.sliceTo(name, 0);
            if (std.mem.eql(u8, nameSlice, "go")) {
                goFn = elfVaddr2FileOff([*c]u8, inst.ptr, symtab[i].st_value, phdrs, eh.e_phnum);
            } else if (std.mem.eql(u8, nameSlice, "goEnd")) {
                fnLen = @intFromPtr(elfVaddr2FileOff([*c]u8, inst.ptr, symtab[i].st_value, phdrs, eh.e_phnum)) - @intFromPtr(goFn);
            }
        }
        const shellcode = goFn[0..fnLen];

        // write shellcode
        std.fs.cwd().writeFile(.{ .sub_path = shellcodePath, .data = shellcode }) catch unreachable;
    }
}

fn elfVaddr2FileOff(comptime T: type, base: [*c]u8, vaddr: u64, phdrs: [*c]st.Elf64_Phdr, phnum: u16) T {
    for (0..phnum) |i| {
        if (phdrs[i].p_type == st.PT_LOAD) {
            if (vaddr >= phdrs[i].p_vaddr and vaddr < phdrs[i].p_vaddr + phdrs[i].p_memsz) {
                const offset = vaddr - phdrs[i].p_vaddr + phdrs[i].p_offset;
                const ptr = @intFromPtr(base) + @as(usize, @intCast(offset));
                return switch (@typeInfo(T)) {
                    .Pointer => @as(T, @ptrFromInt(ptr)),
                    .Int => @as(T, @intCast(ptr)),
                    else => @compileError("expected pointer or int"),
                };
            }
        }
    }
    std.debug.panic("elfVaddr2FileOff: vaddr 0x{X} not found in any LOAD segment", .{vaddr});
}

/// gen elf shellcode
const GenElfShellCode = struct {
    step: std.Build.Step,
    install: *std.Build.Step.InstallArtifact,
    fn create(owner: *std.Build, install: *std.Build.Step.InstallArtifact) *GenElfShellCode {
        const self = owner.allocator.create(GenElfShellCode) catch unreachable;

        self.* = .{
            .step = std.Build.Step.init(.{
                .id = .install_artifact,
                .name = owner.fmt("generate elf shellcode for {s}", .{install.artifact.name}),
                .owner = owner,
                .makeFn = genElfShellCode,
            }),
            .install = install,
        };
        self.step.dependOn(&install.step);
        return self;
    }
};

const CPackage = struct {
    directory: string,
    c_source_dir: string,
    c_include_dirs: []const string,
    c_source_flags: []const string,
    windows_libs: []const string,
    os: ?std.Target.Os.Tag = null,
};

const genCpackages: []const CPackage = &.{
    CPackage{
        .directory = "deps/apultra1.4.8/",
        .c_include_dirs = &.{"inc"},
        .c_source_dir = "src",
        .c_source_flags = &.{
            "-std=gnu99",
        },
        .windows_libs = &.{},
    },
};

fn addDeps(step: *std.Build.Step, prog_node: std.Progress.Node) anyerror!void {
    _ = prog_node;
    const self: *AddDeps = @fieldParentPtr("step", step);
    const cpackages = self.packages;
    const exe = self.exe;
    const b = step.owner;
    for (cpackages) |cpkg| {
        if (cpkg.os) |os| {
            if (os != exe.root_module.resolved_target.?.result.os.tag) {
                continue;
            }
        }
        if (exe.root_module.resolved_target.?.result.os.tag == .windows) {
            // 链接windows库
            for (cpkg.windows_libs) |lib| {
                exe.linkSystemLibrary(lib);
            }
        }
        for (cpkg.c_include_dirs) |inc| {
            const path = b.pathJoin(&.{ cpkg.directory, inc });

            exe.addIncludePath(b.path(path));
        }
        const srcpath = b.pathJoin(&.{ cpkg.directory, cpkg.c_source_dir });
        var dir = std.fs.cwd().openDir(srcpath, .{ .iterate = true }) catch unreachable;
        defer dir.close();
        var walker = dir.walk(b.allocator) catch unreachable;
        defer walker.deinit();
        var fileList = std.ArrayList([]const u8).init(b.allocator);

        while (walker.next() catch unreachable) |entry| {
            if (entry.kind == .file and std.mem.endsWith(u8, entry.path, ".c")) {
                fileList.append(b.pathJoin(&.{ srcpath, entry.path })) catch unreachable;
            }
        }
        const files = fileList.toOwnedSlice() catch unreachable;
        exe.addCSourceFiles(.{ .files = files, .flags = cpkg.c_source_flags });
        defer fileList.deinit();
    }
    exe.linkLibC();
}

/// add c package delay
const AddDeps = struct {
    step: std.Build.Step,
    exe: *std.Build.Step.Compile,
    packages: []const CPackage,
    fn create(owner: *std.Build, exe: *std.Build.Step.Compile, packages: []const CPackage) *AddDeps {
        const self = owner.allocator.create(AddDeps) catch unreachable;

        self.* = .{
            .step = std.Build.Step.init(.{
                .id = .install_artifact,
                .name = owner.fmt("add c deps for {s}", .{exe.name}),
                .owner = owner,
                .makeFn = addDeps,
            }),
            .exe = exe,
            .packages = packages,
        };
        return self;
    }
};
