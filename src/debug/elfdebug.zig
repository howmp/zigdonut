//! Linux ELF loader debug harness.
//!
//! Reads `busybox.sc` and calls the elfloader entry directly. Only used for
//! development/testing.

const std = @import("std");
const loader = @import("elfloader");

pub fn main() void {
    const allocator = std.heap.page_allocator;
    var data = std.fs.cwd().readFileAlloc(allocator, "busybox.sc", 1 << 30) catch {
        std.log.err("Failed to read file", .{});
        return;
    };
    data = data[5..];

    // Build envp from std.os.environ
    const envp: [*c][*c]u8 = @ptrCast(std.os.environ.ptr);
    const argv: [*c][*c]const u8 = @ptrCast(&std.os.argv[1]);
    loader.go("output", std.os.argv.len - 1, argv, envp, data.ptr);
}
