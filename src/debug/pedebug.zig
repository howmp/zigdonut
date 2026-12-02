//! Windows PE loader debug harness.
//!
//! Reads `instance32` / `instance64` produced by `zigdonut` and calls the
//! peloader entry directly. Only used for development/testing.

const std = @import("std");
const loader = @import("peloader");

pub fn main() void {
    const allocator = std.heap.page_allocator;
    var data = std.fs.cwd().readFileAlloc(
        allocator,
        "instance" ++ if (@sizeOf(usize) == 4) "32" else "64",
        1 << 30,
    ) catch {
        std.log.err("Failed to read file", .{});
        return;
    };
    defer allocator.free(data);

    // data skips the asm `call $+instlen`
    loader.go(@ptrCast(data[5..]));
}
