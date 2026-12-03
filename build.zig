const std = @import("std");
const builtin = @import("builtin");
const carve = @import("src/carve.zig");
const loader_meta = @import("src/loader_meta.zig");
const loader_meta_gen = @import("src/loader_meta_gen.zig");
comptime {
    if (builtin.zig_version.major != 0 or builtin.zig_version.minor != 13) {
        @compileError("zigdonut requires Zig 0.13.x (see README.md)");
    }
}

const ArchSpec = struct {
    cpu: std.Target.Cpu.Arch,
    /// Project-wide arch name: "x86" / "x86_64" / "aarch64" / "riscv64".
    name: []const u8,
    /// Artifact name suffix: "32" / "64" / "arm64" / "riscv64".
    bits: []const u8,
    /// Shellcode artifact architecture: "x86" / "x64" / "arm64" / "riscv64".
    sc_arch: []const u8,
};

const windows_arches = [_]ArchSpec{
    .{ .cpu = .x86, .name = "x86", .bits = "32", .sc_arch = "x86" },
    .{ .cpu = .x86_64, .name = "x86_64", .bits = "64", .sc_arch = "x64" },
};

const windows_loader_arches = windows_arches ++ [_]ArchSpec{
    .{ .cpu = .aarch64, .name = "aarch64", .bits = "arm64", .sc_arch = "arm64" },
};

const linux_elf_arches = [_]ArchSpec{
    .{ .cpu = .x86, .name = "x86", .bits = "32", .sc_arch = "x86" },
    .{ .cpu = .x86_64, .name = "x86_64", .bits = "64", .sc_arch = "x64" },
    .{ .cpu = .aarch64, .name = "aarch64", .bits = "arm64", .sc_arch = "arm64" },
    .{ .cpu = .riscv64, .name = "riscv64", .bits = "riscv64", .sc_arch = "riscv64" },
};

pub fn build(b: *std.Build) void {
    // Debug harnesses: link the loader source directly.
    for (windows_arches) |a| {
        const target = resolveTarget(b, a.cpu, .windows, .msvc);
        addDebugExe(b, b.fmt("pedebug{s}", .{a.bits}), "src/debug/pedebug.zig", "peloader", "src/peloader.zig", target);
        addDebugExe(b, b.fmt("dotnetdebug{s}", .{a.bits}), "src/debug/dotnetdebug.zig", "dotnetloader", "src/dotnetloader.zig", target);
    }
    addDebugExe(b, "pedebugarm64", "src/debug/pedebug.zig", "peloader", "src/peloader.zig", resolveTarget(b, .aarch64, .windows, .gnu));
    for (linux_elf_arches) |a| {
        addDebugExe(b, elfArtifactName(b, "elfdebug", a), "src/debug/elfdebug.zig", "elfloader", "src/elfloader.zig", resolveTarget(b, a.cpu, .linux, .musl));
    }

    // peloaders for gen shellcode
    const peloaders_step = b.step("peloaders", "Build and ReleaseSmall peloaders dll and shellcode");
    for (windows_loader_arches) |a| {
        addShellcodeLoader(b, peloaders_step, b.fmt("peloader-{s}", .{a.name}), "src/peloader.zig", b.fmt("src/bin/peloader_{s}.sc", .{a.sc_arch}), resolveWindowsTarget(b, a));
    }

    // dotnetloaders for gen shellcode
    const dotnetloaders_step = b.step("dotnetloaders", "Build and ReleaseSmall dotnetloaders dll and shellcode");
    for (windows_loader_arches) |a| {
        addShellcodeLoader(b, dotnetloaders_step, b.fmt("dotnetloader-{s}", .{a.name}), "src/dotnetloader.zig", b.fmt("src/bin/dotnetloader_{s}.sc", .{a.sc_arch}), resolveWindowsTarget(b, a));
    }

    // ELF loaders for generated shellcode.
    const elfloaders_step = b.step("elfloaders", "Build and ReleaseSmall elfloaders so and shellcode");
    for (linux_elf_arches) |a| {
        addElfShellcodeLoader(b, elfloaders_step, a);
    }
    // Standalone shellcode loaders and fixtures for each Linux architecture.
    for (linux_elf_arches) |a| {
        const target = resolveTarget(b, a.cpu, .linux, .musl);
        const exe = b.addExecutable(.{
            .name = elfArtifactName(b, "elfscloader", a),
            .target = target,
            .optimize = .ReleaseSmall,
        });
        exe.addCSourceFile(.{ .file = b.path("src/debug/elfscloader.c"), .flags = &.{} });
        exe.linkLibC();
        b.installArtifact(exe);

        const fixture = b.addExecutable(.{
            .name = elfArtifactName(b, "test_elf", a),
            .target = target,
            .optimize = .ReleaseSmall,
        });
        fixture.pie = true;
        fixture.addCSourceFile(.{ .file = b.path("testdata/elf/test_elf.c"), .flags = &.{
            "-Wall",
            "-Wextra",
            "-O2",
            "-std=c99",
        } });
        fixture.linkLibC();
        b.installArtifact(fixture);
    }
    // zigdonut for x86-windows-gnu
    {
        const gen = b.addExecutable(.{
            .name = "zigdonut",
            .root_source_file = b.path("src/generator.zig"),
            .target = resolveTarget(b, .x86, .windows, .gnu),
            .optimize = .ReleaseSmall,
        });
        gen.root_module.unwind_tables = false;
        addWire(b, &gen.root_module);
        addLoaderMeta(b, &gen.root_module);
        addApultra(gen);
        // Every generator embeds the PE/.NET loaders and all ELF loaders.
        gen.step.dependOn(peloaders_step);
        gen.step.dependOn(elfloaders_step);
        gen.step.dependOn(dotnetloaders_step);
        b.installArtifact(gen);
    }

    // zigdonut generators for Linux musl. The x86_64 binary keeps the
    // historical `zigdonut` name; other hosts get an architecture suffix.
    for (linux_elf_arches) |a| {
        const gen = b.addExecutable(.{
            .name = linuxGeneratorName(b, a),
            .root_source_file = b.path("src/generator.zig"),
            .target = resolveTarget(b, a.cpu, .linux, .musl),
            .optimize = .ReleaseSmall,
        });
        gen.root_module.unwind_tables = false;
        addWire(b, &gen.root_module);
        addLoaderMeta(b, &gen.root_module);
        addApultra(gen);
        gen.step.dependOn(peloaders_step);
        gen.step.dependOn(elfloaders_step);
        gen.step.dependOn(dotnetloaders_step);
        b.installArtifact(gen);
    }

    // zigdonut for aarch64-windows-gnu
    {
        const gen = b.addExecutable(.{
            .name = "zigdonut-arm64",
            .root_source_file = b.path("src/generator.zig"),
            .target = resolveTarget(b, .aarch64, .windows, .gnu),
            .optimize = .ReleaseSmall,
        });
        gen.root_module.unwind_tables = false;
        addWire(b, &gen.root_module);
        addLoaderMeta(b, &gen.root_module);
        addApultra(gen);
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
        resolveTarget(b, .x86_64, .windows, .gnu)
    else
        b.host;

    const test_unit_step = b.step("test-unit", "Run host unit tests");
    addUnitTest(b, test_unit_step, "test/unit/struct_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/dotnetabi_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/arm64reloc_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/args_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/dotnetblob_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/envelope_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/loader_mutate_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/netpe_test.zig", unit_target, false);
    addUnitTest(b, test_unit_step, "test/unit/depack_test.zig", unit_target, true);

    const test_static_step = b.step("test-static", "Check carved shellcode, relocations and imports");

    // Compile-only ABI checks for the x86, x64, and ARM64 Windows layouts.
    for (windows_loader_arches) |a| {
        const abi_obj = b.addObject(.{
            .name = b.fmt("abi-check-{s}", .{a.name}),
            .root_source_file = b.path("test/unit/abi_check.zig"),
            .target = resolveWindowsTarget(b, a),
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
    check_shellcode.root_module.addImport("loader_meta", b.createModule(.{
        .root_source_file = b.path("src/loader_meta.zig"),
    }));
    const check_run = b.addRunArtifact(check_shellcode);
    check_run.step.dependOn(b.getInstallStep());
    inline for ([_][2][]const u8{
        .{ "dotnetloader-x86.dll", "src/bin/dotnetloader_x86.sc" },
        .{ "dotnetloader-x86_64.dll", "src/bin/dotnetloader_x64.sc" },
        .{ "dotnetloader-aarch64.dll", "src/bin/dotnetloader_arm64.sc" },
        .{ "peloader-x86.dll", "src/bin/peloader_x86.sc" },
        .{ "peloader-x86_64.dll", "src/bin/peloader_x64.sc" },
        .{ "peloader-aarch64.dll", "src/bin/peloader_arm64.sc" },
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
        gen_run.addArg(b.getInstallPath(.bin, hostLinuxGeneratorName(b)));
        gen_run.addArtifactArg(inspect_sc);
        gen_run.addArg(b.getInstallPath(.bin, hostLinuxElfArtifactName(b, "elfscloader")));
        gen_run.addArg(b.getInstallPath(.bin, hostLinuxElfArtifactName(b, "test_elf")));
        gen_run.addArg(b.pathFromRoot("."));
        gen_run.addArg(b.pathFromRoot("zig-cache/test/gen"));
        gen_run.step.dependOn(b.getInstallStep());
        test_gen_step.dependOn(&gen_run.step);

        const elf_run = b.addSystemCommand(&.{"bash"});
        elf_run.addArg(b.pathFromRoot("test/scripts/run_linux.sh"));
        elf_run.addArg("elf");
        elf_run.addArg(b.getInstallPath(.bin, hostLinuxGeneratorName(b)));
        elf_run.addArtifactArg(inspect_sc);
        elf_run.addArg(b.getInstallPath(.bin, hostLinuxElfArtifactName(b, "elfscloader")));
        elf_run.addArg(b.getInstallPath(.bin, hostLinuxElfArtifactName(b, "test_elf")));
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
    for (windows_loader_arches) |a| {
        const runner = b.addExecutable(.{
            .name = b.fmt("runner{s}", .{a.bits}),
            .target = resolveTarget(b, a.cpu, .windows, .gnu),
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

    const test_win_arm64_step = b.step("test-win-arm64", "Run native Windows ARM64 TLS and relocation tests");
    if (is_windows and b.host.result.cpu.arch == .aarch64) {
        const arm_run = b.addSystemCommand(&.{ "pwsh", "-NoProfile", "-File" });
        arm_run.addArg(b.pathFromRoot("test/scripts/run_windows_arm64.ps1"));
        arm_run.addArg("-Generator");
        arm_run.addArg(b.getInstallPath(.bin, "zigdonut-arm64.exe"));
        arm_run.addArg("-Runner");
        arm_run.addArg(b.getInstallPath(.bin, "runnerarm64.exe"));
        arm_run.addArg("-DebugLoader");
        arm_run.addArg(b.getInstallPath(.bin, "pedebugarm64.exe"));
        arm_run.addArg("-Root");
        arm_run.addArg(b.pathFromRoot("."));
        arm_run.addArg("-OutDir");
        arm_run.addArg(b.pathFromRoot("zig-cache/test/win-arm64"));
        arm_run.step.dependOn(b.getInstallStep());
        arm_run.step.dependOn(runners_step);
        test_win_arm64_step.dependOn(&arm_run.step);
    } else {
        addSkip(b, test_win_arm64_step, "SKIP: test-win-arm64 requires a Windows ARM64 host", is_windows);
    }

    const test_all_step = b.step("test-all", "Run test and test-win");
    test_all_step.dependOn(test_step);
    test_all_step.dependOn(test_win_step);
    test_all_step.dependOn(test_win_arm64_step);
}

/// Resolve a cross-compilation target from a CPU arch and OS/ABI pair.
fn resolveTarget(
    b: *std.Build,
    arch: std.Target.Cpu.Arch,
    os_tag: std.Target.Os.Tag,
    abi: std.Target.Abi,
) std.Build.ResolvedTarget {
    return b.resolveTargetQuery(.{
        .cpu_arch = arch,
        .os_tag = os_tag,
        .abi = abi,
    });
}

fn resolveWindowsTarget(b: *std.Build, arch: ArchSpec) std.Build.ResolvedTarget {
    const abi: std.Target.Abi = if (arch.cpu == .aarch64) .gnu else .msvc;
    return resolveTarget(b, arch.cpu, .windows, abi);
}

fn elfArtifactName(b: *std.Build, prefix: []const u8, arch: ArchSpec) []const u8 {
    return if (arch.cpu == .x86_64) prefix else b.fmt("{s}-{s}", .{ prefix, arch.sc_arch });
}

fn linuxGeneratorName(b: *std.Build, arch: ArchSpec) []const u8 {
    return if (arch.cpu == .x86_64) "zigdonut" else b.fmt("zigdonut-{s}", .{arch.bits});
}

fn hostLinuxGeneratorName(b: *std.Build) []const u8 {
    return switch (b.host.result.cpu.arch) {
        .x86 => "zigdonut-32",
        .aarch64 => "zigdonut-arm64",
        .riscv64 => "zigdonut-riscv64",
        else => "zigdonut",
    };
}

fn hostLinuxElfArtifactName(b: *std.Build, prefix: []const u8) []const u8 {
    return switch (b.host.result.cpu.arch) {
        .x86 => b.fmt("{s}-x86", .{prefix}),
        .aarch64 => b.fmt("{s}-arm64", .{prefix}),
        .riscv64 => b.fmt("{s}-riscv64", .{prefix}),
        else => prefix,
    };
}

fn elfShellcodePath(arch: ArchSpec) []const u8 {
    return switch (arch.cpu) {
        .x86 => "src/bin/elfloader_x86.sc",
        .x86_64 => "src/bin/elfloader_x64.sc",
        .aarch64 => "src/bin/elfloader_arm64.sc",
        .riscv64 => "src/bin/elfloader_riscv64.sc",
        else => unreachable,
    };
}

/// Build an ELF loader shared object, then carve `go..goEnd` into its `.sc`.
fn addElfShellcodeLoader(b: *std.Build, step: *std.Build.Step, arch: ArchSpec) void {
    const target = resolveTarget(b, arch.cpu, .linux, .musl);
    const so = b.addSharedLibrary(.{
        .name = b.fmt("elfloader-{s}", .{arch.name}),
        .root_source_file = b.path("src/elfloader.zig"),
        .target = target,
        // ReleaseSmall enables LLVM's machine outliner, which can place shared
        // snippets outside the carved go..goEnd range. ReleaseFast keeps every
        // helper inside the shellcode at a modest size cost.
        .optimize = .ReleaseFast,
    });
    so.root_module.single_threaded = true;
    so.root_module.unwind_tables = false;
    so.root_module.strip = true;
    addWire(b, &so.root_module);
    const install = b.addInstallArtifact(so, .{});
    const sc_path = elfShellcodePath(arch);
    const carve_step = GenElfShellCode.create(b, install, sc_path);
    step.dependOn(&carve_step.step);
}

/// Windows debug harness: links a loader source module directly.
fn addDebugExe(
    b: *std.Build,
    name: []const u8,
    root: []const u8,
    loader_name: []const u8,
    loader_root: []const u8,
    target: std.Build.ResolvedTarget,
) void {
    const exe = b.addExecutable(.{
        .name = name,
        .root_source_file = b.path(root),
        .target = target,
        .optimize = .ReleaseSmall,
    });
    const loader = b.createModule(.{ .root_source_file = b.path(loader_root) });
    addWire(b, loader);
    exe.root_module.addImport(loader_name, loader);
    exe.root_module.unwind_tables = false;
    exe.root_module.single_threaded = true;
    b.installArtifact(exe);
}

/// Build a loader DLL and carve `go..goEnd` into `sc_path`.
fn addShellcodeLoader(
    b: *std.Build,
    step: *std.Build.Step,
    name: []const u8,
    root: []const u8,
    sc_path: []const u8,
    target: std.Build.ResolvedTarget,
) void {
    const dll = b.addSharedLibrary(.{
        .name = name,
        .root_source_file = b.path(root),
        .target = target,
        .optimize = .ReleaseSmall,
    });
    dll.root_module.single_threaded = true;
    addWire(b, &dll.root_module);
    const install = b.addInstallArtifact(dll, .{});
    const carve_step = GenShellCode.create(b, install, sc_path);
    step.dependOn(&carve_step.step);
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

/// Give `module` access to the shared shellcode wire-layout module.
fn addWire(b: *std.Build, module: *std.Build.Module) void {
    module.addImport("wire", b.createModule(.{ .root_source_file = b.path("src/wire.zig") }));
}

fn addLoaderMeta(b: *std.Build, module: *std.Build.Module) void {
    module.addImport("loader_meta", b.createModule(.{ .root_source_file = b.path("src/loader_meta.zig") }));
}

/// Map the project's `src/` files as modules so test roots can
/// `@import("pe")` etc. instead of escaping their module directory.
/// They all share one `wire` module instance to avoid Zig's
/// "file exists in multiple modules" error.
fn addSrcImports(b: *std.Build, module: *std.Build.Module) void {
    const wire = b.createModule(.{ .root_source_file = b.path("src/wire.zig") });
    const loader_meta_module = b.createModule(.{ .root_source_file = b.path("src/loader_meta.zig") });
    module.addImport("wire", wire);
    module.addImport("loader_meta", loader_meta_module);
    inline for (.{ "args", "arm64reloc", "depack", "dotnetabi", "dotnetblob", "elf", "envelope", "loader_mutate", "netpe", "pe" }) |name| {
        const m = b.createModule(.{ .root_source_file = b.path("src/" ++ name ++ ".zig") });
        m.addImport("wire", wire);
        m.addImport("loader_meta", loader_meta_module);
        module.addImport(name, m);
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

fn genShellCode(step: *std.Build.Step, prog_node: std.Progress.Node) anyerror!void {
    _ = prog_node;
    const c: *GenShellCode = @fieldParentPtr("step", step);
    const allocator = step.owner.allocator;
    const cpu_arch = c.install.artifact.root_module.resolved_target.?.result.cpu.arch;
    const is64 = cpu_arch == .x86_64 or cpu_arch == .aarch64;

    const inst_path = c.install.artifact.getEmittedBin().getPath2(step.owner, step);
    const inst = std.fs.cwd().readFileAllocOptions(allocator, inst_path, 1024 * 64, null, 16, null) catch |err| {
        return step.fail("read {s}: {s}", .{ inst_path, @errorName(err) });
    };
    const shellcode = carve.extractPe(inst, is64) catch |err| {
        return step.fail("carve {s}: {s}", .{ inst_path, @errorName(err) });
    };
    try writeLoaderBundle(step, inst_path, c.sc_path, shellcode, cpu_arch);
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

    const inst_path = c.install.artifact.getEmittedBin().getPath2(step.owner, step);
    const inst = std.fs.cwd().readFileAllocOptions(allocator, inst_path, 1024 * 64, null, 16, null) catch |err| {
        return step.fail("read {s}: {s}", .{ inst_path, @errorName(err) });
    };
    const shellcode = carve.extractElf(inst) catch |err| {
        return step.fail("carve {s}: {s}", .{ inst_path, @errorName(err) });
    };
    const cpu_arch = c.install.artifact.root_module.resolved_target.?.result.cpu.arch;
    try writeLoaderBundle(step, inst_path, c.sc_path, shellcode, cpu_arch);
}

/// gen elf shellcode
const GenElfShellCode = struct {
    step: std.Build.Step,
    install: *std.Build.Step.InstallArtifact,
    sc_path: []const u8,
    fn create(owner: *std.Build, install: *std.Build.Step.InstallArtifact, sc_path: []const u8) *GenElfShellCode {
        const self = owner.allocator.create(GenElfShellCode) catch unreachable;

        self.* = .{
            .step = std.Build.Step.init(.{
                .id = .install_artifact,
                .name = owner.fmt("generate elf shellcode for {s}", .{install.artifact.name}),
                .owner = owner,
                .makeFn = genElfShellCode,
            }),
            .install = install,
            .sc_path = sc_path,
        };
        self.step.dependOn(&install.step);
        return self;
    }
};

fn loaderMetaArch(cpu_arch: std.Target.Cpu.Arch) loader_meta.Arch {
    return switch (cpu_arch) {
        .x86 => .x86,
        .x86_64 => .x64,
        .aarch64 => .arm64,
        .riscv64 => .riscv64,
        else => .none,
    };
}

fn writeLoaderBundle(
    step: *std.Build.Step,
    inst_path: []const u8,
    sc_path: []const u8,
    shellcode: []const u8,
    cpu_arch: std.Target.Cpu.Arch,
) !void {
    const allocator = step.owner.allocator;
    const arch = loaderMetaArch(cpu_arch);
    const metadata = loader_meta_gen.generate(allocator, inst_path, shellcode, arch) catch |err| blk: {
        if (builtin.os.tag == .linux and arch != .none) {
            return step.fail("generate loader metadata for {s}: {s}", .{ inst_path, @errorName(err) });
        }
        std.debug.print("warning: loader metadata for {s} is unavailable ({s}), keeping raw loader\n", .{ inst_path, @errorName(err) });
        break :blk try loader_meta_gen.unsupported(allocator, arch, shellcode);
    };
    defer allocator.free(metadata);
    const bundle = loader_meta.packBundle(allocator, shellcode, metadata) catch |err| {
        return step.fail("bundle loader metadata for {s}: {s}", .{ inst_path, @errorName(err) });
    };
    defer allocator.free(bundle);
    std.fs.cwd().writeFile(.{ .sub_path = sc_path, .data = bundle }) catch |err| {
        return step.fail("write {s}: {s}", .{ sc_path, @errorName(err) });
    };
}
