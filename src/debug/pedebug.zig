//! Windows PE loader debug harness.
//!
//! Reads a generated `.sc` or `instance32/64/arm64` file and calls the loader
//! entry directly. Only used for development/testing.

const std = @import("std");
const builtin = @import("builtin");
const loader = @import("peloader");

pub fn main() void {
    const allocator = std.heap.page_allocator;
    const argv = std.process.argsAlloc(allocator) catch return;
    defer std.process.argsFree(allocator, argv);
    const path = if (argv.len > 1) argv[1] else "instance" ++ switch (builtin.cpu.arch) {
        .x86 => "32",
        .aarch64 => "arm64",
        else => "64",
    };

    var data = std.fs.cwd().readFileAlloc(allocator, path, 1 << 30) catch |err| {
        std.log.err("Failed to read {s}: {s}", .{ path, @errorName(err) });
        return;
    };
    defer allocator.free(data);

    const skip: usize = if (builtin.cpu.arch == .aarch64) 8 else 5;
    if (data.len < skip) {
        std.log.err("File too short: {s}", .{path});
        return;
    }
    loader.go(@ptrCast(data[skip..]));
}
