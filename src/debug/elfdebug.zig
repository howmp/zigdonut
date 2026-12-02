//! Linux ELF loader debug harness.
//!
//! Reads `busybox.sc` and calls the elfloader entry directly. Only used for
//! development/testing.

const std = @import("std");
const loader = @import("elfloader");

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
    var data = readFile("busybox.sc", allocator) catch {
        std.log.err("Failed to read file", .{});
        return;
    };
    data = data[5..];

    // Build envp from std.os.environ
    const envp: [*c][*c]u8 = @ptrCast(std.os.environ.ptr);
    const argv: [*c][*c]const u8 = @ptrCast(&std.os.argv[1]);
    loader.go("output", std.os.argv.len - 1, argv, envp, data.ptr);
}
