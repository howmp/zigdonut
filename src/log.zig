//! Loader logging.
//!
//! The same loader source is built as a debug harness (`output_mode == .Exe`)
//! and as a carved DLL/shellcode. Only the harness prints; in the carved
//! build `enabled` is false, so every print call disappears at comptime.

const std = @import("std");
const builtin = @import("builtin");

pub const enabled = builtin.output_mode == .Exe;

pub inline fn print(comptime fmt: []const u8, args: anytype) void {
    if (enabled) std.debug.print(fmt ++ "\n", args);
}

pub inline fn tagged(comptime tag: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (enabled) std.debug.print("[" ++ tag ++ "] " ++ fmt ++ "\n", args);
}
