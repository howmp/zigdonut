//! Windows debug harness for dotnetloader.zig.
//!
//! Builds the loader blob from a .NET PE file and calls the loader directly,
//! bypassing the shellcode envelope. Only used for development/testing.
//!
//! usage:
//!   dotnetdebug.exe <assembly> [exe|dll] [class] [method] [args] [runtime] [domain]

const std = @import("std");
const loader = @import("dotnetloader");

fn buildBlob(
    allocator: std.mem.Allocator,
    assembly: []const u8,
    typ: u32,
    runtime: []const u8,
    domain: []const u8,
    cls: []const u8,
    method: []const u8,
    args: []const u8,
) ![]u8 {
    const input = loader.blob_format.Input{
        .typ = typ,
        .runtime = runtime,
        .domain = domain,
        .cls = cls,
        .method = method,
        .args = args,
        .assembly = assembly,
    };
    const buf = try allocator.alloc(u8, loader.blob_format.encodedLen(input));
    errdefer allocator.free(buf);
    _ = try loader.blob_format.write(buf, input);
    return buf;
}

fn usage() void {
    std.debug.print(
        \\usage: dotnetdebug.exe <assembly> [exe|dll] [class] [method] [args] [runtime] [domain]
        \\
    , .{});
}

pub fn main() void {
    const allocator = std.heap.page_allocator;
    const argv = std.process.argsAlloc(allocator) catch {
        std.debug.print("args alloc failed\n", .{});
        return;
    };
    defer std.process.argsFree(allocator, argv);

    if (argv.len < 2) {
        usage();
        return;
    }

    const path: []const u8 = argv[1];
    const assembly = std.fs.cwd().readFileAlloc(allocator, path, 1 << 30) catch {
        std.debug.print("read {s} failed\n", .{path});
        return;
    };
    defer allocator.free(assembly);

    if (std.mem.endsWith(u8, path, ".sc")) {
        if (assembly.len < loader.wire.pe_header_len) {
            std.debug.print("shellcode too short\n", .{});
            return;
        }
        const rc = loader.go(@ptrCast(assembly.ptr + loader.wire.info_off));
        std.debug.print("dotnetloader go result: {d}\n", .{rc});
        std.process.exit(@truncate(rc));
    }

    var typ: u32 = loader.blob_format.type_exe;
    if (argv.len >= 3 and std.mem.eql(u8, argv[2], "dll")) typ = loader.blob_format.type_dll;

    const cls: []const u8 = if (argv.len >= 4) argv[3] else "";
    const method: []const u8 = if (argv.len >= 5) argv[4] else "";
    const args: []const u8 = if (argv.len >= 6) argv[5] else "";
    const runtime: []const u8 = if (argv.len >= 7) argv[6] else "";
    const domain: []const u8 = if (argv.len >= 8) argv[7] else "";

    const blob = buildBlob(allocator, assembly, typ, runtime, domain, cls, method, args) catch |err| {
        std.debug.print("build blob failed: {s}\n", .{@errorName(err)});
        return;
    };
    defer allocator.free(blob);

    const rc = loader.loadBlob(blob);
    std.debug.print("dotnetloader result: {d}\n", .{rc});
    std.process.exit(@truncate(rc));
}
