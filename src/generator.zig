const std = @import("std");
const cli = @import("args.zig");
const dotnetblob = @import("dotnetblob.zig");
const envelope = @import("envelope.zig");
const pe = @import("pe.zig");
const elf = @import("elf.zig");
const netpe = @import("netpe.zig");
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
        \\  -a x86|x64         target arch for .NET shellcode (default x64)
        \\  -c <class>         .NET DLL class name
        \\  -m <method>        .NET DLL static method name
        \\  -p <args>          command line passed to Main/method (max 8100)
        \\  -r <runtime>       CLR runtime version (default from metadata)
        \\  -d <domain>        AppDomain name (default: use default domain)
        \\  -h                 help
        \\
    , .{});
}

const Format = union(enum) {
    dotnet: netpe.DotnetInfo,
    pe: bool,
    elf,
};

fn classify(data: []const u8) !Format {
    const maybe_dotnet: ?netpe.DotnetInfo = netpe.detect(data) catch |err| switch (err) {
        error.NotPE => null,
        else => return error.InvalidPE,
    };
    if (maybe_dotnet) |info| return .{ .dotnet = info };

    if (is64PE(data) catch null) |is64| return .{ .pe = is64 };

    try is64DynElf(data);
    return .elf;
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

    std.debug.print(
        "infile: {s} outfile: {s} wipeheader: {}\n",
        .{ opts.infile, opts.outfile, opts.wipe_header },
    );

    const data = readFile(opts.infile) catch |err| {
        std.debug.print("read file: {s}: {s}\n", .{ opts.infile, @errorName(err) });
        return 2;
    };
    defer allocator.free(data);

    const format = classify(data) catch |err| {
        std.debug.print("unsupported file format: {s} ({s})\n", .{ opts.infile, @errorName(err) });
        return 3;
    };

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
        .pe => |is64| blk: {
            std.debug.print("is64 {}\n", .{is64});
            break :blk writePeShellCode(data, is64, &opts);
        },
        .elf => blk: {
            std.debug.print("is 64 Dyn ELF\n", .{});
            break :blk writeElfShellCode(data, &opts);
        },
    };

    result catch |err| {
        std.debug.print("write file: {s} error: {s}\n", .{ opts.outfile, @errorName(err) });
        return 4;
    };
    std.debug.print("write file ok\n", .{});
    return 0;
}

fn is64PE(data: []const u8) !bool {
    if (data.len < @sizeOf(pe.IMAGE_DOS_HEADER)) return error.NotPE;
    const dos: *const pe.IMAGE_DOS_HEADER = @ptrCast(@alignCast(data.ptr));
    if (dos.e_magic != 0x5A4D) return error.NotPE;

    const nt_off: usize = @intCast(@as(u32, @bitCast(dos.e_lfanew)));
    if (nt_off + @sizeOf(pe.IMAGE_NT_HEADERS) > data.len) return error.NotPE;
    const nt: *const pe.IMAGE_NT_HEADERS = @ptrFromInt(@intFromPtr(data.ptr) + nt_off);
    if (nt.Signature != 0x00004550) return error.NotPE;

    return nt.FileHeader.Machine == 0x8664;
}

fn is64DynElf(data: []const u8) !void {
    if (data.len < @sizeOf(elf.Elf64_Ehdr)) return error.NotELF;
    const eh: *const elf.Elf64_Ehdr = @ptrCast(@alignCast(data.ptr));
    if (!std.mem.eql(u8, eh.e_ident[0..elf.SELFMAG], elf.ELFMAG)) return error.NotELF;
    if (eh.e_ident[elf.EI_CLASS] != elf.ELFCLASS64) return error.NotELFCLASS64;
    if (eh.e_ident[elf.EI_DATA] != elf.ELFDATA2LSB) return error.ELFDATA2LSB;
    if (eh.e_type != elf.ET_DYN) return error.NotDYN;
    if (eh.e_machine != elf.EM_X86_64) return error.NotX86_64;
}

const peloader32 = @embedFile("bin/peloader32.sc");
const peloader64 = @embedFile("bin/peloader64.sc");
const elfloader64 = @embedFile("bin/elfloader64.sc");
const dotnetloader32 = @embedFile("bin/dotnetloader32.sc");
const dotnetloader64 = @embedFile("bin/dotnetloader64.sc");

fn writePeShellCode(data: []const u8, is64: bool, opts: *const cli.Options) !void {
    const loader_sc = if (is64) peloader64 else peloader32;
    try writePacked(.pe, data, opts.outfile, loader_sc, is64, opts.wipe_header);
}

fn writeElfShellCode(data: []const u8, opts: *const cli.Options) !void {
    try writePacked(.elf, data, opts.outfile, elfloader64, true, false);
}

fn writeDotnetShellCode(data: []const u8, info: netpe.DotnetInfo, opts: *const cli.Options) !void {
    const runtime = if (opts.runtime.len != 0)
        opts.runtime
    else if (info.runtime_len != 0)
        info.runtime[0..info.runtime_len]
    else
        "v4.0.30319";

    if (info.is_pe32_plus and opts.arch == .x86) {
        std.debug.print("warning: PE32+ assembly with -a x86; the CLR may reject it\n", .{});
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

    const is64 = opts.arch == .x64;
    const loader_sc = if (is64) dotnetloader64 else dotnetloader32;
    try writePacked(.pe, blob, opts.outfile, loader_sc, is64, false);
}

/// Compress `data` and write the shared "call + payload + pop + loader"
/// envelope. The payload is XORed in place by `envelope.encode`.
fn writePacked(
    kind: envelope.Kind,
    data: []const u8,
    outpath: []const u8,
    loader_sc: []const u8,
    is64: bool,
    wipe_header: bool,
) !void {
    std.debug.print("compress...\n", .{});
    const zipdata = try ap_compress(data);
    defer allocator.free(zipdata);
    std.debug.print("compressed({}%) {} -> {}\n", .{ zipdata.len * 100 / data.len, data.len, zipdata.len });

    var key: [envelope.key_len]u8 = undefined;
    std.posix.getrandom(&key) catch unreachable;
    std.debug.print("key: {s}\n", .{std.fmt.fmtSliceHexLower(&key)});

    const total = envelope.encodedLen(kind, zipdata.len, loader_sc.len, is64);
    const out = try allocator.alloc(u8, total);
    defer allocator.free(out);

    const sc = try envelope.encode(out, kind, data.len, zipdata, &key, wipe_header, loader_sc, is64);
    try writeFile(outpath, sc);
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
