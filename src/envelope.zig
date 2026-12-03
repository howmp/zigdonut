//! Shellcode envelope shared by every generator output.
//!
//! PE / .NET x86/x64 (the loader is entered through `pop rcx`):
//!
//!   E8 <instlen> | rlen | packlen | key[128] | wipe | payload | 59 [5A 51 52] | loader
//!
//! ELF (the loader is entered through `pop r8`):
//!
//!   E8 <instlen> | rlen | packlen | key[128] | payload | 41 58 | loader
//!
//! `instlen` is the number of bytes between the return address of `call` and
//! the pop instruction, i.e. 137 + packlen for PE and 136 + packlen for ELF.
//!
//! ARM64 PE / .NET uses an 8-byte entry stub instead:
//!
//!   ADR x0, info | B loader | info | payload | padding | loader

const std = @import("std");
const wire = @import("wire");

pub const Kind = enum { pe, elf };
pub const Arch = wire.Arch;

pub const key_len = wire.key_len;
pub const pe_info_len = wire.pe_info_len;
pub const elf_info_len = wire.elf_info_len;
pub const pe_header_len = wire.pe_header_len;
pub const elf_header_len = wire.elf_header_len;

pub const EncodeError = error{
    BufferTooSmall,
    TooLarge,
    UnsupportedArch,
};

pub fn encodedLen(kind: Kind, packlen: usize, loader_len: usize, arch: Arch) usize {
    return switch (kind) {
        .pe => wire.pe_loader_offset(arch, packlen) + loader_len,
        .elf => elf_header_len + packlen + wire.elf_trailer_len + loader_len,
    };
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
    arch: Arch,
) EncodeError![]u8 {
    if (rawlen > std.math.maxInt(u32) or payload.len > std.math.maxInt(u32)) return error.TooLarge;
    if (kind == .elf and arch != .x64) return error.UnsupportedArch;
    const total = encodedLen(kind, payload.len, loader.len, arch);
    if (buf.len < total) return error.BufferTooSmall;

    if (kind == .pe and arch == .arm64) {
        const loader_off = wire.pe_loader_offset(.arm64, payload.len);
        const branch_delta = loader_off - wire.arm64_stub_len + 4;
        if (branch_delta > 0x07FF_FFFC) return error.TooLarge;

        for (payload, 0..) |*byte, i| byte.* ^= key[i & (key_len - 1)];
        wire.wr32(buf, 0, wire.arm64_adr_x0_info);
        wire.wr32(buf, 4, wire.arm64_branch_opcode | @as(u32, @intCast(branch_delta >> 2)));
        wire.wr32(buf, wire.arm64_info_off + wire.rawlen_off, @intCast(rawlen));
        wire.wr32(buf, wire.arm64_info_off + wire.packlen_off, @intCast(payload.len));
        @memcpy(buf[wire.arm64_info_off + wire.key_off ..][0..key_len], key);
        buf[wire.arm64_info_off + wire.wipe_off] = if (wipe) 1 else 0;

        var off: usize = wire.arm64_pe_header_len;
        @memcpy(buf[off .. off + payload.len], payload);
        off += payload.len;
        @memset(buf[off..loader_off], 0);
        @memcpy(buf[loader_off .. loader_off + loader.len], loader);
        std.debug.assert(loader_off + loader.len == total);
        return buf[0..total];
    }

    for (payload, 0..) |*byte, i| byte.* ^= key[i & (key_len - 1)];

    const info_len: usize = switch (kind) {
        .pe => pe_info_len,
        .elf => elf_info_len,
    };
    const instlen = info_len + payload.len;
    if (instlen > std.math.maxInt(u32)) return error.TooLarge;

    buf[0] = wire.call_opcode;
    wire.wr32(buf, wire.instlen_off, @intCast(instlen));
    wire.wr32(buf, wire.info_off + wire.rawlen_off, @intCast(rawlen));
    wire.wr32(buf, wire.info_off + wire.packlen_off, @intCast(payload.len));
    @memcpy(buf[wire.info_off + wire.key_off ..][0..key_len], key);

    var off: usize = wire.info_off + wire.key_off + key_len;
    if (kind == .pe) {
        buf[off] = if (wipe) 1 else 0;
        off += 1;
    }
    @memcpy(buf[off .. off + payload.len], payload);
    off += payload.len;

    switch (kind) {
        .pe => {
            buf[off] = wire.pop_pe;
            off += 1;
            if (arch == .x86) {
                @memcpy(buf[off..][0..wire.pop_pe_x86.len], &wire.pop_pe_x86);
                off += wire.pop_pe_x86.len;
            }
        },
        .elf => {
            @memcpy(buf[off..][0..wire.pop_elf.len], &wire.pop_elf);
            off += wire.pop_elf.len;
        },
    }

    @memcpy(buf[off .. off + loader.len], loader);
    off += loader.len;
    std.debug.assert(off == total);
    return buf[0..total];
}

pub const Parsed = struct {
    kind: Kind,
    arch: Arch,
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
    if (sc.len < wire.info_off + wire.key_off + key_len) return error.TooSmall;

    if (wire.rd32(sc, 0) == wire.arm64_adr_x0_info) {
        if (sc.len < wire.arm64_pe_header_len) return error.TooSmall;
        const rawlen: usize = wire.rd32(sc, wire.arm64_info_off + wire.rawlen_off);
        const packlen: usize = wire.rd32(sc, wire.arm64_info_off + wire.packlen_off);
        if (rawlen == 0 or packlen == 0) return error.BadPackLen;
        if (sc.len < wire.arm64_pe_header_len + packlen) return error.Truncated;

        const loader_off = wire.pe_loader_offset(.arm64, packlen);
        if (loader_off >= sc.len) return error.Truncated;
        const branch = wire.rd32(sc, 4);
        const expected_delta = (loader_off - wire.arm64_stub_len + 4) >> 2;
        if ((branch & 0xFC00_0000) != wire.arm64_branch_opcode or
            (branch & 0x03FF_FFFF) != expected_delta)
        {
            return error.BadTrailer;
        }

        const key: *const [key_len]u8 = @ptrCast(&sc[wire.arm64_info_off + wire.key_off]);
        return .{
            .kind = .pe,
            .arch = .arm64,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = sc[wire.arm64_info_off + wire.wipe_off],
            .payload = sc[wire.arm64_pe_header_len .. wire.arm64_pe_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = wire.arm64_pe_header_len,
            .trailer_len = loader_off - (wire.arm64_pe_header_len + packlen),
        };
    }

    if (sc[0] != wire.call_opcode) return error.BadCall;

    const instlen: usize = wire.rd32(sc, wire.instlen_off);
    const rawlen: usize = wire.rd32(sc, wire.info_off + wire.rawlen_off);
    const packlen: usize = wire.rd32(sc, wire.info_off + wire.packlen_off);
    if (rawlen == 0 or packlen == 0) return error.BadPackLen;

    const key: *const [key_len]u8 = @ptrCast(&sc[wire.info_off + wire.key_off]);

    if (instlen == pe_info_len + packlen) {
        if (sc.len < pe_header_len + packlen + wire.pe_trailer_len(.x64)) return error.Truncated;
        const trailer_off = pe_header_len + packlen;
        if (sc[trailer_off] != wire.pop_pe) return error.BadTrailer;

        const x86_trailer = trailer_off + 1;
        var loader_off = trailer_off + 1;
        var arch: Arch = .x64;
        if (sc.len >= x86_trailer + wire.pop_pe_x86.len and
            std.mem.eql(u8, sc[x86_trailer..][0..wire.pop_pe_x86.len], &wire.pop_pe_x86))
        {
            arch = .x86;
            loader_off = x86_trailer + wire.pop_pe_x86.len;
        }
        if (loader_off >= sc.len) return error.Truncated;

        return .{
            .kind = .pe,
            .arch = arch,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = sc[wire.info_off + wire.wipe_off],
            .payload = sc[pe_header_len .. pe_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = pe_header_len,
            .trailer_len = loader_off - (pe_header_len + packlen),
        };
    }

    if (instlen == elf_info_len + packlen) {
        const trailer_off = elf_header_len + packlen;
        if (sc.len < trailer_off + wire.elf_trailer_len) return error.Truncated;
        if (!std.mem.eql(u8, sc[trailer_off..][0..wire.elf_trailer_len], &wire.pop_elf)) return error.BadTrailer;
        const loader_off = trailer_off + wire.elf_trailer_len;
        if (loader_off >= sc.len) return error.Truncated;

        return .{
            .kind = .elf,
            .arch = .x64,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = null,
            .payload = sc[elf_header_len .. elf_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = elf_header_len,
            .trailer_len = wire.elf_trailer_len,
        };
    }

    return error.BadInstLen;
}
