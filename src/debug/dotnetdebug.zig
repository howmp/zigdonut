//! Windows debug harness for dotnetloader.zig.
//!
//! Builds the loader blob from a .NET PE file and calls the loader directly,
//! bypassing the shellcode envelope. Only used for development/testing.
//!
//! usage:
//!   dotnetdebug.exe <assembly> [exe|dll] [class] [method] [args] [runtime] [domain]

const std = @import("std");
const loader = @import("dotnetloader");

fn put16(p: []u8, off: usize, v: u16) void {
    p[off] = @truncate(v);
    p[off + 1] = @truncate(v >> 8);
}

fn put32(p: []u8, off: usize, v: u32) void {
    p[off] = @truncate(v);
    p[off + 1] = @truncate(v >> 8);
    p[off + 2] = @truncate(v >> 16);
    p[off + 3] = @truncate(v >> 24);
}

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
    if (runtime.len >= loader.max_name or domain.len >= loader.max_name or
        cls.len >= loader.max_name or method.len >= loader.max_name) return error.NameTooLong;
    if (args.len > loader.max_args) return error.ArgsTooLong;

    const total = loader.blob_header_len + runtime.len + domain.len + cls.len + method.len + args.len + assembly.len;
    const blob = try allocator.alloc(u8, total);
    @memset(blob[0..loader.blob_header_len], 0);
    put32(blob, 0, loader.blob_magic);
    put32(blob, 4, loader.blob_version);
    put32(blob, 8, typ);
    put32(blob, 12, @intCast(assembly.len));
    put16(blob, 16, @intCast(runtime.len));
    put16(blob, 18, @intCast(domain.len));
    put16(blob, 20, @intCast(cls.len));
    put16(blob, 22, @intCast(method.len));
    put16(blob, 24, @intCast(args.len));

    var off: usize = loader.blob_header_len;
    @memcpy(blob[off .. off + runtime.len], runtime);
    off += runtime.len;
    @memcpy(blob[off .. off + domain.len], domain);
    off += domain.len;
    @memcpy(blob[off .. off + cls.len], cls);
    off += cls.len;
    @memcpy(blob[off .. off + method.len], method);
    off += method.len;
    @memcpy(blob[off .. off + args.len], args);
    off += args.len;
    @memcpy(blob[off .. off + assembly.len], assembly);
    return blob;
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
        if (assembly.len < 142) {
            std.debug.print("shellcode too short\n", .{});
            return;
        }
        const rc = loader.go(@ptrCast(assembly.ptr + 5));
        std.debug.print("dotnetloader go result: {d}\n", .{rc});
        std.process.exit(@truncate(rc));
    }

    var typ: u32 = loader.blob_type_net_exe;
    if (argv.len >= 3 and std.mem.eql(u8, argv[2], "dll")) typ = loader.blob_type_net_dll;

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
