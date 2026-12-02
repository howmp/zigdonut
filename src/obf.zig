//! Runtime string materialization for the loaders.
//!
//! Volatile stores keep LLVM from folding literals into `.rdata`: a pointer
//! into `.rdata` from inside the carved `go..goEnd` range would be stale in
//! the shellcode. All helpers are `inline` for the same reason.

/// Non-NUL-terminated bytes on the stack. Use immediately; the slice points
/// into the caller's (inlined) frame.
pub inline fn str(comptime s: []const u8) []u8 {
    var buf: [s.len]u8 = undefined;
    const vp: [*]volatile u8 = @ptrCast(&buf);
    comptime var i = 0;
    inline while (i < s.len) : (i += 1) {
        vp[i] = s[i];
    }
    return &buf;
}

/// NUL-terminated bytes for Win32 `...A` APIs.
pub inline fn z(comptime s: []const u8) [*:0]u8 {
    var buf: [s.len + 1]u8 = undefined;
    const vp: [*]volatile u8 = @ptrCast(&buf);
    comptime var i = 0;
    inline while (i < s.len) : (i += 1) {
        vp[i] = s[i];
    }
    vp[s.len] = 0;
    return @ptrCast(&buf);
}

/// Fill a caller-owned buffer with a NUL-terminated UTF-16 version string.
pub inline fn wideInto(comptime s: []const u8, buf: *[s.len + 1]u16) [*:0]const u16 {
    const vp: [*]volatile u16 = @ptrCast(buf);
    comptime var i = 0;
    inline while (i < s.len) : (i += 1) {
        vp[i] = s[i];
    }
    vp[s.len] = 0;
    return @ptrCast(buf);
}
