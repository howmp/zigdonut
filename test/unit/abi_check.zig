//! Compile-time ABI checks for targets that cannot run on the host (i386).
const std = @import("std");
const abi = @import("dotnetabi");

comptime {
    if (@sizeOf(usize) == 4) {
        if (@sizeOf(abi.VARIANT) != 16) @compileError("x86 VARIANT must be 16 bytes");
        if (@alignOf(abi.VARIANT) != 4) @compileError("x86 VARIANT must be 4-byte aligned");
        if (@sizeOf(abi.SAFEARRAY) != 24) @compileError("x86 SAFEARRAY must be 24 bytes");
    } else {
        if (@sizeOf(abi.VARIANT) != 24) @compileError("x64 VARIANT must be 24 bytes");
        if (@alignOf(abi.VARIANT) != 8) @compileError("x64 VARIANT must be 8-byte aligned");
        if (@sizeOf(abi.SAFEARRAY) != 32) @compileError("x64 SAFEARRAY must be 32 bytes");
    }
    if (@sizeOf(abi.GUID) != 16) @compileError("GUID must be 16 bytes");
}

pub export fn abiCheck() void {
    _ = std;
}
