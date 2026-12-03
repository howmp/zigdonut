//! Linux ELF loader debug harness.
//!
//! Reads `busybox.sc` and calls the elfloader entry directly. Only used for
//! development/testing.

const std = @import("std");
const builtin = @import("builtin");
const loader = @import("elfloader");

pub fn main() void {
    const allocator = std.heap.page_allocator;
    var data = std.fs.cwd().readFileAlloc(allocator, "busybox.sc", 1 << 30) catch {
        std.log.err("Failed to read file", .{});
        return;
    };
    const header_skip: usize = switch (builtin.cpu.arch) {
        .aarch64 => 8,
        .riscv64 => 16,
        else => 5,
    };
    data = data[header_skip..];

    // Build envp from std.os.environ
    const envp: [*c][*c]u8 = @ptrCast(std.os.environ.ptr);
    const argv: [*c][*c]const u8 = @ptrCast(&std.os.argv[1]);
    loader.goDebug("output", std.os.argv.len - 1, argv, envp, data.ptr);
}
