//! Shellcode envelope shared by every generator output.
//!
//! PE / .NET (the loader is entered through `pop rcx`):
//!
//!   E8 <instlen> | rlen | packlen | key[128] | wipe | payload | 59 [5A 51 52] | loader
//!
//! ELF (the loader is entered through `pop r8`):
//!
//!   E8 <instlen> | rlen | packlen | key[128] | payload | 41 58 | loader
//!
//! `instlen` is the number of bytes between the return address of `call` and
//! the pop instruction, i.e. 137 + packlen for PE and 136 + packlen for ELF.

const std = @import("std");

pub const Kind = enum { pe, elf };

pub const pe_info_len: usize = 137;
pub const elf_info_len: usize = 136;
pub const pe_header_len: usize = 142; // E8 + instlen + pe_info_len
pub const elf_header_len: usize = 141; // E8 + instlen + elf_info_len
pub const key_len: usize = 128;

pub const EncodeError = error{
    BufferTooSmall,
    TooLarge,
};

pub fn encodedLen(kind: Kind, packlen: usize, loader_len: usize, is64: bool) usize {
    return switch (kind) {
        .pe => pe_header_len + packlen + 1 + (if (is64) @as(usize, 0) else 3) + loader_len,
        .elf => elf_header_len + packlen + 2 + loader_len,
    };
}

fn rd32(p: []const u8, off: usize) u32 {
    return @as(u32, p[off]) |
        (@as(u32, p[off + 1]) << 8) |
        (@as(u32, p[off + 2]) << 16) |
        (@as(u32, p[off + 3]) << 24);
}

fn wr32(p: []u8, off: usize, v: u32) void {
    p[off] = @truncate(v);
    p[off + 1] = @truncate(v >> 8);
    p[off + 2] = @truncate(v >> 16);
    p[off + 3] = @truncate(v >> 24);
}

/// Write one envelope into `buf`. `payload` is XORed in place, matching the
/// generator's ownership model. Returns the exact encoded slice.
pub fn encode(
    buf: []u8,
    kind: Kind,
    rawlen: usize,
    payload: []u8,
    key: *const [key_len]u8,
    wipe: bool,
    loader: []const u8,
    is64: bool,
) EncodeError![]u8 {
    if (rawlen > std.math.maxInt(u32) or payload.len > std.math.maxInt(u32)) return error.TooLarge;
    const total = encodedLen(kind, payload.len, loader.len, is64);
    if (buf.len < total) return error.BufferTooSmall;

    for (payload, 0..) |*byte, i| byte.* ^= key[i & (key_len - 1)];

    const info_len: usize = switch (kind) {
        .pe => pe_info_len,
        .elf => elf_info_len,
    };
    const instlen = info_len + payload.len;
    if (instlen > std.math.maxInt(u32)) return error.TooLarge;

    buf[0] = 0xE8;
    wr32(buf, 1, @intCast(instlen));
    wr32(buf, 5, @intCast(rawlen));
    wr32(buf, 9, @intCast(payload.len));
    @memcpy(buf[13 .. 13 + key_len], key);

    var off: usize = 13 + key_len;
    if (kind == .pe) {
        buf[off] = if (wipe) 1 else 0;
        off += 1;
    }
    @memcpy(buf[off .. off + payload.len], payload);
    off += payload.len;

    switch (kind) {
        .pe => {
            buf[off] = 0x59;
            off += 1;
            if (!is64) {
                buf[off] = 0x5A;
                buf[off + 1] = 0x51;
                buf[off + 2] = 0x52;
                off += 3;
            }
        },
        .elf => {
            buf[off] = 0x41;
            buf[off + 1] = 0x58;
            off += 2;
        },
    }

    @memcpy(buf[off .. off + loader.len], loader);
    off += loader.len;
    std.debug.assert(off == total);
    return buf[0..total];
}

pub const Parsed = struct {
    kind: Kind,
    is64: bool,
    rawlen: usize,
    packlen: usize,
    key: *const [key_len]u8,
    /// PE only: header wipe flag. ELF envelopes do not carry this field.
    wipe: ?u8,
    payload: []const u8,
    loader: []const u8,
    header_len: usize,
    trailer_len: usize,
};

pub const ParseError = error{
    TooSmall,
    BadCall,
    BadInstLen,
    BadPackLen,
    BadTrailer,
    Truncated,
};

/// Validate and split a generated shellcode envelope. The payload is left
/// encrypted; use `key` to XOR it before decompression.
pub fn parse(sc: []const u8) ParseError!Parsed {
    if (sc.len < 13 + key_len) return error.TooSmall;
    if (sc[0] != 0xE8) return error.BadCall;

    const instlen: usize = rd32(sc, 1);
    const rawlen: usize = rd32(sc, 5);
    const packlen: usize = rd32(sc, 9);
    if (rawlen == 0 or packlen == 0) return error.BadPackLen;

    const key: *const [key_len]u8 = @ptrCast(&sc[13]);

    if (instlen == pe_info_len + packlen) {
        if (sc.len < pe_header_len + packlen + 1) return error.Truncated;
        const trailer_off = pe_header_len + packlen;
        if (sc[trailer_off] != 0x59) return error.BadTrailer;

        const x86_trailer = trailer_off + 1;
        var loader_off = trailer_off + 1;
        var is64 = true;
        if (sc.len >= x86_trailer + 3 and
            sc[x86_trailer] == 0x5A and sc[x86_trailer + 1] == 0x51 and sc[x86_trailer + 2] == 0x52)
        {
            is64 = false;
            loader_off = x86_trailer + 3;
        }
        if (loader_off >= sc.len) return error.Truncated;

        return .{
            .kind = .pe,
            .is64 = is64,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = sc[pe_header_len - 1],
            .payload = sc[pe_header_len .. pe_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = pe_header_len,
            .trailer_len = loader_off - (pe_header_len + packlen),
        };
    }

    if (instlen == elf_info_len + packlen) {
        const trailer_off = elf_header_len + packlen;
        if (sc.len < trailer_off + 2) return error.Truncated;
        if (sc[trailer_off] != 0x41 or sc[trailer_off + 1] != 0x58) return error.BadTrailer;
        const loader_off = trailer_off + 2;
        if (loader_off >= sc.len) return error.Truncated;

        return .{
            .kind = .elf,
            .is64 = true,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = null,
            .payload = sc[elf_header_len .. elf_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = elf_header_len,
            .trailer_len = 2,
        };
    }

    return error.BadInstLen;
}
