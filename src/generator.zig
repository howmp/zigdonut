const std = @import("std");
const cli = @import("args.zig");
const dotnetblob = @import("dotnetblob.zig");
const envelope = @import("envelope.zig");
const rva2va = @import("peloader.zig").rva2va;
const st = @import("struct.zig");
const netpe = @import("netpe.zig");
const c = @cImport({
    @cInclude("shrink.h");
    @cInclude("expand.h");
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
});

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

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    if (argc <= 0) {
        usage();
        return 1;
    }

    const allocator = std.heap.page_allocator;
    const argv_slices = allocator.alloc([*:0]const u8, @intCast(argc)) catch {
        std.debug.print("out of memory\n", .{});
        return 1;
    };
    defer allocator.free(argv_slices);
    for (argv_slices, 0..) |*slot, i| slot.* = argv[i];

    const opts = cli.parse(argv_slices) catch |err| {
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

    const data = readFile(opts.infile) orelse {
        std.debug.print("read file: {s} error\n", .{opts.infile});
        return 2;
    };
    defer c.free(data.ptr);

    // .NET assembly? (must be checked before the unmanaged PE path)
    const maybe_dotnet: ?netpe.DotnetInfo = netpe.detect(data) catch |err| switch (err) {
        error.NotPE => null,
        else => {
            std.debug.print("invalid PE: {s}\n", .{@errorName(err)});
            return 3;
        },
    };
    if (maybe_dotnet) |info| {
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
        writeDotnetShellCode(data, info, &opts) catch |err| {
            std.debug.print("write file: {s} error: {s}\n", .{ opts.outfile, @errorName(err) });
            return 4;
        };
        std.debug.print("write file ok\n", .{});
        return 0;
    }

    // 尝试PE格式
    if (is64PE(data)) |is64| {
        std.debug.print("is64 {}\n", .{is64});
        writeShellCode(data, is64, opts.outfile, opts.wipe_header) catch {
            std.debug.print("write file: {s} error\n", .{opts.outfile});
            return 4;
        };
        std.debug.print("write file ok\n", .{});
        return 0;
    } else |_| {
        std.debug.print("not PE, trying ELF...\n", .{});
    }

    // 尝试ELF格式
    if (is64DynElf(data)) |_| {
        std.debug.print("is 64 Dyn ELF\n", .{});
        elfWriteShellCode(data, opts.outfile) catch {
            std.debug.print("write file: {s} error\n", .{opts.outfile});
            return 4;
        };
        std.debug.print("write file ok\n", .{});
        return 0;
    } else |err| {
        std.debug.print("{s}\n", .{@errorName(err)});
    }

    std.debug.print("unsupported file format: {s}\n", .{opts.infile});
    return 3;
}
fn is64DynElf(data: []u8) !void {
    if (data.len < @sizeOf(st.Elf64_Ehdr)) {
        return error.NotELF;
    }
    var eh: *st.Elf64_Ehdr = @ptrCast(@alignCast(data.ptr));
    if (!std.mem.eql(u8, eh.e_ident[0..st.SELFMAG], st.ELFMAG)) {
        return error.NotELF;
    }
    if (eh.e_ident[st.EI_CLASS] != st.ELFCLASS64) {
        return error.NotELFCLASS64;
    }
    if (eh.e_ident[st.EI_DATA] != st.ELFDATA2LSB) {
        return error.ELFDATA2LSB;
    }
    if (eh.e_type != st.ET_DYN) {
        return error.NotDYN;
    }
    if (eh.e_machine != st.EM_X86_64) {
        return error.NotX86_64;
    }
}
fn is64PE(data: []u8) !bool {
    const dos: *st.IMAGE_DOS_HEADER = @ptrCast(@alignCast(data.ptr));
    if (dos.e_magic != 0x5A4D) {
        return error.NotPE;
    }
    const nt = rva2va(*st.IMAGE_NT_HEADERS, data.ptr, @as(u32, @bitCast(dos.e_lfanew)));
    if (nt.Signature != 0x00004550) {
        return error.NotPE;
    }
    return nt.FileHeader.Machine == 0x8664;
}

const peloader32 = @embedFile("bin/peloader32.sc");
const peloader64 = @embedFile("bin/peloader64.sc");
const elfloader64 = @embedFile("bin/elfloader64.sc");
const dotnetloader32 = @embedFile("bin/dotnetloader32.sc");
const dotnetloader64 = @embedFile("bin/dotnetloader64.sc");

fn writeShellCode(data: []u8, is64: bool, outpath: [*:0]const u8, wipeHeader: bool) !void {
    // compress
    std.debug.print("compress...\n", .{});

    const zipdata = try ap_compress(data);
    defer c.free(zipdata.ptr);
    std.debug.print("compressed({}%) {} -> {}\n", .{ zipdata.len * 100 / data.len, data.len, zipdata.len });

    const loader_sc = if (is64) @as([]const u8, peloader64) else @as([]const u8, peloader32);
    try writeEncryptedShellCode(.pe, data.len, zipdata, outpath, loader_sc, is64, wipeHeader);
}

/// Write the shared "call + payload + pop + loader" envelope.
/// `zipdata` is XORed in place by `envelope.encode`.
fn writeEncryptedShellCode(
    kind: envelope.Kind,
    rawlen: usize,
    zipdata: []u8,
    outpath: [*:0]const u8,
    loader_sc: []const u8,
    is64: bool,
    wipeHeader: bool,
) !void {
    var key: [envelope.key_len]u8 = undefined;
    std.posix.getrandom(&key) catch unreachable;
    std.debug.print("key: {s}\n", .{std.fmt.fmtSliceHexLower(&key)});

    const total = envelope.encodedLen(kind, zipdata.len, loader_sc.len, is64);
    const out = c.malloc(total) orelse return error.OutOfMemory;
    defer c.free(out);

    const sc = try envelope.encode(
        @as([*]u8, @ptrCast(out))[0..total],
        kind,
        rawlen,
        zipdata,
        &key,
        wipeHeader,
        loader_sc,
        is64,
    );

    const f = c.fopen(outpath, "wb") orelse return error.FileOpenFailed;
    defer _ = c.fclose(f);
    _ = c.fwrite(sc.ptr, 1, sc.len, f);
}

fn writeDotnetShellCode(data: []u8, info: netpe.DotnetInfo, opts: *const cli.Options) !void {
    var runtime_buf: [64]u8 = undefined;
    var runtime: []const u8 = opts.runtime;
    if (runtime.len == 0 and info.runtime_len > 0) {
        runtime = info.runtime[0..info.runtime_len];
    }
    if (runtime.len == 0) {
        const default_runtime = "v4.0.30319";
        @memcpy(runtime_buf[0..default_runtime.len], default_runtime);
        runtime = runtime_buf[0..default_runtime.len];
    }

    if (runtime.len >= dotnetblob.max_name or opts.domain.len >= dotnetblob.max_name or
        opts.cls.len >= dotnetblob.max_name or opts.method.len >= dotnetblob.max_name)
    {
        return error.NameTooLong;
    }
    if (opts.args.len > dotnetblob.max_args) return error.ArgsTooLong;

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

    const blob = c.malloc(raw_len) orelse return error.OutOfMemory;
    defer c.free(blob);
    const b = try dotnetblob.write(@as([*]u8, @ptrCast(blob))[0..raw_len], input);

    std.debug.print(
        "dotnet blob: {} bytes, type {}, runtime {s}, domain {s}, args {}\n",
        .{ raw_len, typ, runtime, if (opts.domain.len == 0) "<default>" else opts.domain, opts.args.len },
    );
    if (opts.wipe_header) {
        std.debug.print("-w is ignored for .NET assemblies\n", .{});
    }

    const zipdata = try ap_compress(b);
    defer c.free(zipdata.ptr);
    std.debug.print("compressed({}%) {} -> {}\n", .{ zipdata.len * 100 / raw_len, raw_len, zipdata.len });

    const is64 = opts.arch == .x64;
    const loader_sc = if (is64) @as([]const u8, dotnetloader64) else @as([]const u8, dotnetloader32);
    try writeEncryptedShellCode(.pe, raw_len, zipdata, opts.outfile, loader_sc, is64, false);
}

fn elfWriteShellCode(data: []u8, outpath: [*:0]const u8) !void {
    // compress
    std.debug.print("compress (elf)...\n", .{});

    const zipdata = try ap_compress(data);
    defer c.free(zipdata.ptr);
    std.debug.print("compressed({}%) {} -> {}\n", .{ zipdata.len * 100 / data.len, data.len, zipdata.len });

    try writeEncryptedShellCode(.elf, data.len, zipdata, outpath, elfloader64, true, false);
}

pub fn readFile(filename: [*:0]const u8) ?[]u8 {
    const f = c.fopen(filename, "rb");
    if (f == null) return null;
    defer _ = c.fclose(f);

    _ = c.fseek(f, 0, c.SEEK_END);
    const size: usize = @intCast(c.ftell(f));
    _ = c.fseek(f, 0, c.SEEK_SET);

    const buf = c.malloc(size) orelse return null;
    const nread = c.fread(buf, 1, size, f);
    if (nread != size) {
        c.free(buf);
        return null;
    }
    return @as([*]u8, @ptrCast(buf))[0..size];
}

fn ap_compress(data: []const u8) ![]u8 {
    const outlen: usize = c.apultra_get_max_compressed_size(data.len);
    const buf = c.malloc(outlen) orelse return error.OutOfMemory;
    const buf_ptr: [*c]u8 = @ptrCast(buf);
    const rlen = c.apultra_compress(data.ptr, buf_ptr, data.len, outlen, 0, 0, 0, null, null);
    if (rlen == @as(usize, @bitCast(@as(isize, -1)))) {
        c.free(buf);
        return error.Compress;
    }
    return @as([*]u8, @ptrCast(buf))[0..rlen];
}
