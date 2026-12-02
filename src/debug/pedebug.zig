//! Windows PE loader debug harness.
//!
//! Reads `instance32` / `instance64` produced by `zigdonut` and calls the
//! peloader entry directly. Only used for development/testing.

const std = @import("std");
const loader = @import("peloader");

fn readFile(filename: []const u8, allocator: std.mem.Allocator) ![]u8 {
    var f = try std.fs.cwd().openFile(filename, .{});
    defer f.close();
    const size = try f.getEndPos();
    const data = try allocator.alloc(u8, @truncate(size));
    _ = try f.readAll(data);
    return data;
}

pub fn main() void {
    const allocator = std.heap.page_allocator;
    var data = readFile(
        "instance" ++ if (@sizeOf(usize) == 4) "32" else "64",
        allocator,
    ) catch {
        std.log.err("Failed to read file", .{});
        return;
    };
    defer allocator.free(data);

    // data skips the asm `call $+instlen`
    loader.go(@ptrCast(data[5..]));
}
