const std = @import("std");
const cli = @import("args.zig");
const dotnetblob = @import("dotnetblob.zig");
const envelope = @import("envelope.zig");
const loader_meta_mod = @import("loader_meta");
const loader_mutate = @import("loader_mutate.zig");
const netpe = @import("netpe.zig");
const pe = @import("pe.zig");
const validate = @import("validate.zig");
const c = @cImport({
    @cInclude("shrink.h");
    @cInclude("expand.h");
    @cInclude("stdio.h");
});

const allocator = std.heap.c_allocator;
const max_input_len = 1 << 30;

fn usage() void {
    std.debug.print(
        \\usage:
        \\  zigdonut [options] infile outfile
        \\
        \\options:
        \\  -w                 wipe PE header (unmanaged PE)
        \\  -a x86|x64|arm64   target arch for .NET shellcode (default x64, ARM64 inferred)
        \\  -c <class>         .NET DLL class name
        \\  -m <method>        .NET DLL static method name
        \\  -p <args>          command line passed to Main/method (max 8100)
        \\  -r <runtime>       CLR runtime version (default from metadata)
        \\  -d <domain>        AppDomain name (default: use default domain)
        \\  -s <seed>          loader layout seed (decimal or 0x-prefixed)
        \\  -n, --count <count> number of .sc artifacts to generate (default 1)
        \\  --dry-run          check whether infile is a supported input (outfile optional)
        \\  -h                 help
        \\
    , .{});
}

const Format = union(enum) {
    dotnet: netpe.DotnetInfo,
    pe: validate.PeKind,
    elf: validate.ElfKind,
};

fn classify(data: []const u8) !Format {
    const maybe_dotnet: ?netpe.DotnetInfo = netpe.detect(data) catch |err| switch (err) {
        error.NotPE => null,
        else => return error.InvalidPE,
    };
    if (maybe_dotnet) |info| {
        try validate.managedPe(info.machine, info.is_pe32_plus);
        return .{ .dotnet = info };
    }

    const maybe_pe: ?validate.PeKind = validate.nativePeKind(data) catch |err| switch (err) {
        error.NotPE => null,
        else => return err,
    };
    if (maybe_pe) |kind| return .{ .pe = kind };

    return .{ .elf = try validate.validateElfInfo(data) };
}

fn dryRun(format: Format) c_int {
    switch (format) {
        .dotnet => |info| {
            std.debug.print(
                ".NET {s}, runtime {s}, mixed {}\n",
                .{ if (info.is_dll) "DLL" else "EXE", info.runtime[0..info.runtime_len], info.is_mixed },
            );
            if (info.is_mixed) {
                std.debug.print("mixed-mode (native + managed) assemblies are not supported\n", .{});
                return 3;
            }
            if (info.is_dll) {
                std.debug.print("dry-run: .NET DLL generation also requires -c <class> and -m <method>\n", .{});
            }
            std.debug.print("dry-run: supported .NET {s}\n", .{if (info.is_dll) "DLL" else "EXE"});
            return 0;
        },
        .pe => |kind| {
            std.debug.print("dry-run: supported PE {s}\n", .{@tagName(kind)});
            return 0;
        },
        .elf => |kind| {
            std.debug.print("dry-run: supported ELF {s}\n", .{@tagName(kind)});
            return 0;
        },
    }
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    if (argc <= 0) {
        usage();
        return 1;
    }

    const opts = cli.parse(argv[0..@intCast(argc)]) catch |err| {
        std.debug.print("invalid arguments: {s}\n", .{@errorName(err)});
        usage();
        return 1;
    };
    if (opts.help) {
        usage();
        return 0;
    }
    if (opts.args.len > dotnetblob.max_args) {
        std.debug.print("-p is limited to {} bytes\n", .{dotnetblob.max_args});
        return 1;
    }

    if (opts.dry_run) {
        std.debug.print("infile: {s} dry-run: true\n", .{opts.infile});
    } else {
        std.debug.print(
            "infile: {s} outfile: {s} count: {} wipeheader: {}\n",
            .{ opts.infile, opts.outfile, opts.count, opts.wipe_header },
        );
    }

    const data = readFile(opts.infile) catch |err| {
        std.debug.print("read file: {s}: {s}\n", .{ opts.infile, @errorName(err) });
        return 2;
    };
    defer allocator.free(data);

    const format = classify(data) catch |err| {
        std.debug.print("unsupported file format: {s} ({s})\n", .{ opts.infile, @errorName(err) });
        return 3;
    };

    if (opts.dry_run) return dryRun(format);

    const result: anyerror!void = switch (format) {
        .dotnet => |info| blk: {
            std.debug.print(
                ".NET {s}, runtime {s}, mixed {}\n",
                .{ if (info.is_dll) "DLL" else "EXE", info.runtime[0..info.runtime_len], info.is_mixed },
            );
            if (info.is_mixed) {
                std.debug.print("mixed-mode (native + managed) assemblies are not supported\n", .{});
                return 3;
            }
            if (info.is_dll and (opts.cls.len == 0 or opts.method.len == 0)) {
                std.debug.print(".NET DLL requires -c <class> and -m <method>\n", .{});
                return 1;
            }
            break :blk writeDotnetShellCode(data, info, &opts);
        },
        .pe => |kind| blk: {
            std.debug.print("pe arch: {s}\n", .{@tagName(kind)});
            break :blk writePeShellCode(data, kind, &opts);
        },
        .elf => |kind| blk: {
            std.debug.print("elf arch: {s}\n", .{@tagName(kind)});
            break :blk writeElfShellCode(data, kind, &opts);
        },
    };

    result catch |err| {
        if (err == error.NotCompressible) {
            std.debug.print("skip {s}: payload is not compressible\n", .{opts.infile});
            return 5;
        }
        std.debug.print("write file: {s} error: {s}\n", .{ opts.outfile, @errorName(err) });
        return 4;
    };
    std.debug.print("write file ok\n", .{});
    return 0;
}

const peloader32 = @embedFile("bin/peloader_x86.sc");
const peloader64 = @embedFile("bin/peloader_x64.sc");
const peloaderArm64 = @embedFile("bin/peloader_arm64.sc");
const elfloader32 = @embedFile("bin/elfloader_x86.sc");
const elfloader64 = @embedFile("bin/elfloader_x64.sc");
const elfloaderArm64 = @embedFile("bin/elfloader_arm64.sc");
const elfloaderRiscv64 = @embedFile("bin/elfloader_riscv64.sc");
const dotnetloader32 = @embedFile("bin/dotnetloader_x86.sc");
const dotnetloader64 = @embedFile("bin/dotnetloader_x64.sc");
const dotnetloaderArm64 = @embedFile("bin/dotnetloader_arm64.sc");

fn peArch(kind: validate.PeKind) envelope.Arch {
    return switch (kind) {
        .x86 => .x86,
        .x64 => .x64,
        .arm64 => .arm64,
    };
}

fn cliArch(arch: cli.Arch) envelope.Arch {
    return switch (arch) {
        .x86 => .x86,
        .x64 => .x64,
        .arm64 => .arm64,
    };
}

fn writePeShellCode(data: []const u8, kind: validate.PeKind, opts: *const cli.Options) !void {
    const loader_sc = switch (kind) {
        .x86 => peloader32,
        .x64 => peloader64,
        .arm64 => peloaderArm64,
    };
    try writePacked(.pe, data, opts.outfile, loader_sc, peArch(kind), opts.wipe_header, opts.count, if (opts.seed_set) opts.seed else null);
}

fn writeElfShellCode(data: []const u8, kind: validate.ElfKind, opts: *const cli.Options) !void {
    const loader_sc = switch (kind) {
        .x86 => elfloader32,
        .x64 => elfloader64,
        .arm64 => elfloaderArm64,
        .riscv64 => elfloaderRiscv64,
    };
    const arch: envelope.Arch = switch (kind) {
        .x86 => .x86,
        .x64 => .x64,
        .arm64 => .arm64,
        .riscv64 => .riscv64,
    };
    try writePacked(.elf, data, opts.outfile, loader_sc, arch, false, opts.count, if (opts.seed_set) opts.seed else null);
}

fn writeDotnetShellCode(data: []const u8, info: netpe.DotnetInfo, opts: *const cli.Options) !void {
    const runtime = if (opts.runtime.len != 0)
        opts.runtime
    else if (info.runtime_len != 0)
        info.runtime[0..info.runtime_len]
    else
        "v4.0.30319";

    const selected_arch: cli.Arch = if (!opts.arch_set and info.machine == pe.IMAGE_FILE_MACHINE_ARM64) .arm64 else opts.arch;
    if (info.is_pe32_plus and selected_arch == .x86) {
        std.debug.print("warning: PE32+ assembly with -a x86; the CLR may reject it\n", .{});
    }
    if (info.machine == pe.IMAGE_FILE_MACHINE_AMD64 and selected_arch == .arm64) {
        std.debug.print("warning: AMD64 assembly with ARM64 loader; the CLR may reject it\n", .{});
    }
    if (info.machine == pe.IMAGE_FILE_MACHINE_ARM64 and selected_arch != .arm64) {
        std.debug.print("warning: ARM64 assembly with non-ARM64 loader; the CLR may reject it\n", .{});
    }

    const typ: u32 = if (info.is_dll) dotnetblob.type_dll else dotnetblob.type_exe;
    const input = dotnetblob.Input{
        .typ = typ,
        .runtime = runtime,
        .domain = opts.domain,
        .cls = opts.cls,
        .method = opts.method,
        .args = opts.args,
        .assembly = data,
    };
    const raw_len = dotnetblob.encodedLen(input);

    const blob = try allocator.alloc(u8, raw_len);
    defer allocator.free(blob);
    _ = try dotnetblob.write(blob, input);

    std.debug.print(
        "dotnet blob: {} bytes, type {}, runtime {s}, domain {s}, args {}\n",
        .{ raw_len, typ, runtime, if (opts.domain.len == 0) "<default>" else opts.domain, opts.args.len },
    );
    if (opts.wipe_header) {
        std.debug.print("-w is ignored for .NET assemblies\n", .{});
    }

    const loader_sc = switch (selected_arch) {
        .x86 => dotnetloader32,
        .x64 => dotnetloader64,
        .arm64 => dotnetloaderArm64,
    };
    try writePacked(.pe, blob, opts.outfile, loader_sc, cliArch(selected_arch), false, opts.count, if (opts.seed_set) opts.seed else null);
}

/// Compress `data` once, then write `count` architecture-specific envelopes.
/// `loader_artifact` is the single-file `.sc` bundle containing executable
/// bytes followed by SCM1 metadata.
fn writePacked(
    kind: envelope.Kind,
    data: []const u8,
    outpath: []const u8,
    loader_artifact: []const u8,
    arch: envelope.Arch,
    wipe_header: bool,
    count: usize,
    layout_seed: ?u64,
) !void {
    std.debug.assert(count > 0);
    std.debug.print("compress...\n", .{});
    const zipdata = try ap_compress(data);
    defer allocator.free(zipdata);
    std.debug.print("compressed({}%) {} -> {}\n", .{ zipdata.len * 100 / data.len, data.len, zipdata.len });
    if (zipdata.len >= data.len) return error.NotCompressible;

    const loader_bundle = try loader_meta_mod.splitBundle(loader_artifact);

    for (0..count) |index| {
        const artifact_path = try artifactPath(outpath, index, count);
        defer allocator.free(artifact_path);

        const seed = if (layout_seed) |base| base +% @as(u64, @intCast(index)) else null;
        const mutated_loader = try loader_mutate.mutate(allocator, loader_bundle.source, loader_bundle.metadata, arch, seed);
        defer allocator.free(mutated_loader.bytes);

        var key: [envelope.key_len]u8 = undefined;
        std.posix.getrandom(&key) catch unreachable;
        std.debug.print("key: {s}\n", .{std.fmt.fmtSliceHexLower(&key)});
        std.debug.print(
            "loader layout: seed=0x{x} junk={} blocks={} {}->{} bytes\n",
            .{ mutated_loader.seed, mutated_loader.junk_count, mutated_loader.block_count, loader_bundle.source.len, mutated_loader.bytes.len },
        );

        const total = envelope.encodedLen(kind, zipdata.len, mutated_loader.bytes.len, arch);
        const out = try allocator.alloc(u8, total);
        defer allocator.free(out);

        const sc = try envelope.encodeWithLayout(out, kind, data.len, zipdata, &key, wipe_header, mutated_loader.bytes, arch, .{
            .seed = mutated_loader.seed,
            .source_hash = mutated_loader.source_hash,
            .output_hash = mutated_loader.output_hash,
            .junk_count = mutated_loader.junk_count,
            .flags = (if (mutated_loader.junk_count != 0) loader_meta_mod.layout_flag_junk else 0) |
                (if (mutated_loader.block_count > 1) loader_meta_mod.layout_flag_blocks else 0),
        });
        try writeFile(artifact_path, sc);
        std.debug.print("artifact {}/{}: {s}\n", .{ index + 1, count, artifact_path });
    }
}

fn artifactPath(outpath: []const u8, index: usize, count: usize) ![]u8 {
    if (count == 1) return allocator.dupe(u8, outpath);
    const ext = std.fs.path.extension(outpath);
    const stem = outpath[0 .. outpath.len - ext.len];
    return std.fmt.allocPrint(allocator, "{s}_{d}{s}", .{ stem, index + 1, ext });
}

fn readFile(path: []const u8) ![]u8 {
    const path_z = try allocator.dupeZ(u8, path);
    defer allocator.free(path_z);

    const f = c.fopen(path_z.ptr, "rb") orelse return error.OpenFailed;
    defer _ = c.fclose(f);

    if (c.fseek(f, 0, c.SEEK_END) != 0) return error.SeekFailed;
    const size = c.ftell(f);
    if (size < 0) return error.SeekFailed;
    if (size > max_input_len) return error.FileTooBig;
    if (c.fseek(f, 0, c.SEEK_SET) != 0) return error.SeekFailed;

    const buf = try allocator.alloc(u8, @intCast(size));
    errdefer allocator.free(buf);
    if (c.fread(buf.ptr, 1, buf.len, f) != buf.len) return error.ShortRead;
    return buf;
}

fn writeFile(path: []const u8, data: []const u8) !void {
    const path_z = try allocator.dupeZ(u8, path);
    defer allocator.free(path_z);

    const f = c.fopen(path_z.ptr, "wb") orelse return error.OpenFailed;
    defer _ = c.fclose(f);
    if (c.fwrite(data.ptr, 1, data.len, f) != data.len) return error.ShortWrite;
}

fn ap_compress(data: []const u8) ![]u8 {
    const max_len: usize = c.apultra_get_max_compressed_size(data.len);
    const buf = try allocator.alloc(u8, max_len);
    errdefer allocator.free(buf);

    const written = c.apultra_compress(data.ptr, buf.ptr, data.len, max_len, 0, 0, 0, null, null);
    if (written == @as(usize, @bitCast(@as(isize, -1)))) return error.Compress;
    // c_allocator ignores the slice length when freeing, so the shorter
    // view returned here is safe.
    return buf[0..written];
}
