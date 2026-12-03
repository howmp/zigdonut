//! Shellcode envelope shared by every generator output.
//!
//! PE / .NET x86/x64 (the loader is entered through `pop rcx`):
//!
//!   E8 <instlen> | rlen | packlen | key[128] | wipe | payload | 59 [5A 51 52] | loader
//!
//! ELF x86_64 (the loader is entered through `pop r8`):
//!
//!   E8 <instlen> | rlen | packlen | key[128] | payload | 41 58 | loader
//!
//! `instlen` is the number of bytes between the return address of `call` and
//! the pop instruction, i.e. 137 + packlen for PE and 136 + packlen for ELF.
//!
//! ARM64 uses an 8-byte entry stub instead. PE / .NET places the info pointer
//! in x0; Linux ELF places it in x4, the fifth SysV integer argument:
//!
//!   ADR x0/x4, info | B loader | info | payload | padding | loader
//!
//! RISC-V Linux uses a 16-byte stub that preserves a0-a3 and puts the info
//! pointer in a4 before jumping to the loader:
//!
//!   AUIPC a4, 0 | ADDI a4, a4, 16 | AUIPC t0, hi | JALR x0, lo(t0)
//!   | info | payload | padding | loader

const std = @import("std");
const wire = @import("wire");
const loader_meta = @import("loader_meta");

pub const Kind = enum { pe, elf };
pub const Arch = wire.Arch;

pub const key_len = wire.key_len;
pub const pe_info_len = wire.pe_info_len;
pub const elf_info_len = wire.elf_info_len;
pub const pe_header_len = wire.pe_header_len;
pub const elf_header_len = wire.elf_header_len;

pub const Layout = struct {
    seed: u64 = 0,
    source_hash: u32,
    output_hash: u32,
    junk_count: u16 = 0,
    flags: u16 = 0,
};

pub const EncodeError = error{
    BufferTooSmall,
    TooLarge,
    UnsupportedArch,
};

pub fn supports(kind: Kind, arch: Arch) bool {
    return switch (kind) {
        .pe => arch == .x86 or arch == .x64 or arch == .arm64,
        .elf => arch == .x86 or arch == .x64 or arch == .arm64 or arch == .riscv64,
    };
}

pub fn encodedLen(kind: Kind, packlen: usize, loader_len: usize, arch: Arch) usize {
    if (!supports(kind, arch)) return 0;
    return switch (kind) {
        .pe => wire.pe_loader_offset(arch, packlen) + loader_len,
        .elf => wire.elf_loader_offset(arch, packlen) + loader_len,
    };
}

inline fn writeInfo(
    buf: []u8,
    info_off: usize,
    kind: Kind,
    rawlen: usize,
    packlen: usize,
    key: *const [key_len]u8,
    wipe: bool,
    layout: Layout,
) void {
    wire.wr32(buf, info_off + wire.rawlen_off, @intCast(rawlen));
    wire.wr32(buf, info_off + wire.packlen_off, @intCast(packlen));
    @memcpy(buf[info_off + wire.key_off ..][0..key_len], key);
    if (kind == .pe) buf[info_off + wire.wipe_off] = if (wipe) 1 else 0;
    const layout_off = info_off + layoutOffset(kind);
    @memcpy(buf[layout_off..][0..4], "LMP1");
    std.mem.writeInt(u64, buf[layout_off + wire.layout_seed_off ..][0..8], layout.seed, .little);
    std.mem.writeInt(u32, buf[layout_off + wire.layout_source_hash_off ..][0..4], layout.source_hash, .little);
    std.mem.writeInt(u32, buf[layout_off + wire.layout_output_hash_off ..][0..4], layout.output_hash, .little);
    std.mem.writeInt(u16, buf[layout_off + wire.layout_junk_count_off ..][0..2], layout.junk_count, .little);
    std.mem.writeInt(u16, buf[layout_off + wire.layout_flags_off ..][0..2], layout.flags, .little);
}

inline fn layoutOffset(kind: Kind) usize {
    return switch (kind) {
        .pe => wire.layout_meta_off_pe,
        .elf => wire.layout_meta_off_elf,
    };
}

/// Write one envelope into `buf`. The shared payload is XORed while it is
/// copied, so callers can reuse a compressed payload for multiple artifacts.
/// The default layout record describes a raw, unmodified loader and is
/// primarily useful for tests and synthetic callers.
pub fn encode(
    buf: []u8,
    kind: Kind,
    rawlen: usize,
    payload: []const u8,
    key: *const [key_len]u8,
    wipe: bool,
    loader: []const u8,
    arch: Arch,
) EncodeError![]u8 {
    const hash = loader_meta.fnv1a(loader);
    return encodeWithLayout(buf, kind, rawlen, payload, key, wipe, loader, arch, .{
        .source_hash = hash,
        .output_hash = hash,
    });
}

/// Write one envelope and its compact loader-layout provenance record.
pub fn encodeWithLayout(
    buf: []u8,
    kind: Kind,
    rawlen: usize,
    payload: []const u8,
    key: *const [key_len]u8,
    wipe: bool,
    loader: []const u8,
    arch: Arch,
    layout: Layout,
) EncodeError![]u8 {
    if (rawlen > std.math.maxInt(u32) or payload.len > std.math.maxInt(u32)) return error.TooLarge;
    if (!supports(kind, arch)) return error.UnsupportedArch;
    const total = encodedLen(kind, payload.len, loader.len, arch);
    if (buf.len < total) return error.BufferTooSmall;

    if (kind == .pe and arch == .arm64) {
        const loader_off = wire.pe_loader_offset(.arm64, payload.len);
        const branch_delta = loader_off - wire.arm64_stub_len + 4;
        if (branch_delta > 0x07FF_FFFC) return error.TooLarge;

        wire.wr32(buf, 0, wire.arm64_adr_x0_info);
        wire.wr32(buf, 4, wire.arm64_branch_opcode | @as(u32, @intCast(branch_delta >> 2)));
        writeInfo(buf, wire.arm64_info_off, kind, rawlen, payload.len, key, wipe, layout);

        var off: usize = wire.arm64_pe_header_len;
        copyEncrypted(buf[off .. off + payload.len], payload, key);
        off += payload.len;
        @memset(buf[off..loader_off], 0);
        @memcpy(buf[loader_off .. loader_off + loader.len], loader);
        std.debug.assert(loader_off + loader.len == total);
        return buf[0..total];
    }

    if (kind == .elf and arch == .arm64) {
        const info_off = wire.elf_info_offset(.arm64);
        const header_len = wire.elf_header_len_for(.arm64);
        const loader_off = wire.elf_loader_offset(.arm64, payload.len);
        const branch_delta = loader_off - wire.arm64_stub_len + 4;
        if (branch_delta > 0x07FF_FFFC) return error.TooLarge;

        wire.wr32(buf, 0, wire.arm64_adr_x4_info);
        wire.wr32(buf, 4, wire.arm64_branch_opcode | @as(u32, @intCast(branch_delta >> 2)));
        writeInfo(buf, info_off, kind, rawlen, payload.len, key, wipe, layout);

        copyEncrypted(buf[header_len .. header_len + payload.len], payload, key);
        @memset(buf[header_len + payload.len .. loader_off], 0);
        @memcpy(buf[loader_off .. loader_off + loader.len], loader);
        std.debug.assert(loader_off + loader.len == total);
        return buf[0..total];
    }

    if (kind == .elf and arch == .riscv64) {
        const info_off = wire.riscv_info_off;
        const header_len = wire.elf_header_len_for(.riscv64);
        const loader_off = wire.elf_loader_offset(.riscv64, payload.len);
        if (loader_off > std.math.maxInt(i32)) return error.TooLarge;
        const jump_delta = loader_off - 8;
        const hi20: u32 = @intCast((jump_delta + 0x800) >> 12);
        const lo12 = @as(i32, @intCast(jump_delta)) - @as(i32, @intCast(hi20)) * 4096;
        const lo_bits: u32 = @as(u32, @bitCast(lo12)) & 0x0FFF;

        wire.wr32(buf, 0, wire.riscv_auipc_a4_0);
        wire.wr32(buf, 4, wire.riscv_addi_a4_a4_16);
        wire.wr32(buf, 8, wire.riscv_auipc_opcode | (hi20 << 12) | (5 << 7));
        wire.wr32(buf, 12, wire.riscv_jalr_opcode | (lo_bits << 20) | (5 << 15));
        writeInfo(buf, info_off, kind, rawlen, payload.len, key, wipe, layout);

        copyEncrypted(buf[header_len .. header_len + payload.len], payload, key);
        @memset(buf[header_len + payload.len .. loader_off], 0);
        @memcpy(buf[loader_off .. loader_off + loader.len], loader);
        std.debug.assert(loader_off + loader.len == total);
        return buf[0..total];
    }

    const info_len: usize = switch (kind) {
        .pe => pe_info_len,
        .elf => elf_info_len,
    };
    const instlen = info_len + payload.len;
    if (instlen > std.math.maxInt(u32)) return error.TooLarge;

    buf[0] = wire.call_opcode;
    wire.wr32(buf, wire.instlen_off, @intCast(instlen));
    writeInfo(buf, wire.info_off, kind, rawlen, payload.len, key, wipe, layout);

    var off: usize = wire.info_off + info_len;
    copyEncrypted(buf[off .. off + payload.len], payload, key);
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
            if (arch == .x86) {
                buf[off] = wire.pop_elf_x86;
                off += 1;
            } else {
                @memcpy(buf[off..][0..wire.pop_elf.len], &wire.pop_elf);
                off += wire.pop_elf.len;
            }
        },
    }

    @memcpy(buf[off .. off + loader.len], loader);
    off += loader.len;
    std.debug.assert(off == total);
    return buf[0..total];
}

fn copyEncrypted(dst: []u8, payload: []const u8, key: *const [key_len]u8) void {
    std.debug.assert(dst.len == payload.len);
    for (payload, 0..) |byte, i| dst[i] = byte ^ key[i & (key_len - 1)];
}

pub const Parsed = struct {
    kind: Kind,
    arch: Arch,
    rawlen: usize,
    packlen: usize,
    key: *const [key_len]u8,
    /// PE only: header wipe flag. ELF envelopes do not carry this field.
    wipe: ?u8,
    layout: Layout,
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
    BadLayout,
    Truncated,
};

fn readLayout(sc: []const u8, info_off: usize, kind: Kind) ParseError!Layout {
    const off = info_off + layoutOffset(kind);
    if (off + wire.layout_meta_len > sc.len) return error.TooSmall;
    if (!std.mem.eql(u8, sc[off..][0..4], "LMP1")) return error.BadLayout;
    return .{
        .seed = std.mem.readInt(u64, sc[off + wire.layout_seed_off ..][0..8], .little),
        .source_hash = std.mem.readInt(u32, sc[off + wire.layout_source_hash_off ..][0..4], .little),
        .output_hash = std.mem.readInt(u32, sc[off + wire.layout_output_hash_off ..][0..4], .little),
        .junk_count = std.mem.readInt(u16, sc[off + wire.layout_junk_count_off ..][0..2], .little),
        .flags = std.mem.readInt(u16, sc[off + wire.layout_flags_off ..][0..2], .little),
    };
}

/// Validate and split a generated shellcode envelope. The payload is left
/// encrypted; use `key` to XOR it before decompression.
pub fn parse(sc: []const u8) ParseError!Parsed {
    if (sc.len < wire.info_off + wire.key_off + key_len) return error.TooSmall;

    const first = wire.rd32(sc, 0);
    if (first == wire.arm64_adr_x0_info or first == wire.arm64_adr_x4_info) {
        const kind: Kind = if (first == wire.arm64_adr_x0_info) .pe else .elf;
        const info_off = wire.arm64_info_off;
        const header_len = if (kind == .pe) wire.arm64_pe_header_len else wire.elf_header_len_for(.arm64);
        if (sc.len < header_len) return error.TooSmall;

        const rawlen: usize = wire.rd32(sc, info_off + wire.rawlen_off);
        const packlen: usize = wire.rd32(sc, info_off + wire.packlen_off);
        if (rawlen == 0 or packlen == 0) return error.BadPackLen;
        if (sc.len < header_len + packlen) return error.Truncated;

        const loader_off = switch (kind) {
            .pe => wire.pe_loader_offset(.arm64, packlen),
            .elf => wire.elf_loader_offset(.arm64, packlen),
        };
        if (loader_off >= sc.len) return error.Truncated;
        const branch = wire.rd32(sc, 4);
        const expected_delta = (loader_off - wire.arm64_stub_len + 4) >> 2;
        if ((branch & 0xFC00_0000) != wire.arm64_branch_opcode or
            (branch & 0x03FF_FFFF) != expected_delta)
        {
            return error.BadTrailer;
        }

        const key: *const [key_len]u8 = @ptrCast(&sc[info_off + wire.key_off]);
        return .{
            .kind = kind,
            .arch = .arm64,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = if (kind == .pe) sc[info_off + wire.wipe_off] else null,
            .layout = try readLayout(sc, info_off, kind),
            .payload = sc[header_len .. header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = header_len,
            .trailer_len = loader_off - (header_len + packlen),
        };
    }

    if (first == wire.riscv_auipc_a4_0) {
        const info_off = wire.riscv_info_off;
        const header_len = wire.elf_header_len_for(.riscv64);
        if (sc.len < header_len) return error.TooSmall;
        if (wire.rd32(sc, 4) != wire.riscv_addi_a4_a4_16) return error.BadTrailer;

        const rawlen: usize = wire.rd32(sc, info_off + wire.rawlen_off);
        const packlen: usize = wire.rd32(sc, info_off + wire.packlen_off);
        if (rawlen == 0 or packlen == 0) return error.BadPackLen;
        if (sc.len < header_len + packlen) return error.Truncated;

        const loader_off = wire.elf_loader_offset(.riscv64, packlen);
        if (loader_off >= sc.len) return error.Truncated;
        const auipc = wire.rd32(sc, 8);
        const jalr = wire.rd32(sc, 12);
        if ((auipc & 0x7F) != wire.riscv_auipc_opcode or ((auipc >> 7) & 0x1F) != 5 or
            (jalr & 0x7F) != wire.riscv_jalr_opcode or (jalr & 0x7000) != 0 or
            ((jalr >> 15) & 0x1F) != 5)
        {
            return error.BadTrailer;
        }
        const hi = @as(i32, @bitCast(auipc & 0xFFFFF000));
        const lo = @as(i32, @bitCast(jalr & 0xFFFFF000)) >> 20;
        const target = @as(i64, 8) + @as(i64, hi) + @as(i64, lo);
        if (target != loader_off) return error.BadTrailer;

        const key: *const [key_len]u8 = @ptrCast(&sc[info_off + wire.key_off]);
        return .{
            .kind = .elf,
            .arch = .riscv64,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = null,
            .layout = try readLayout(sc, info_off, .elf),
            .payload = sc[header_len .. header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = header_len,
            .trailer_len = loader_off - (header_len + packlen),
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
            .layout = try readLayout(sc, wire.info_off, .pe),
            .payload = sc[pe_header_len .. pe_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = pe_header_len,
            .trailer_len = loader_off - (pe_header_len + packlen),
        };
    }

    if (instlen == elf_info_len + packlen) {
        const trailer_off = elf_header_len + packlen;
        if (sc.len < trailer_off + 1) return error.Truncated;

        var arch: Arch = undefined;
        var trailer_len: usize = undefined;
        if (sc.len >= trailer_off + wire.elf_trailer_len and
            std.mem.eql(u8, sc[trailer_off..][0..wire.elf_trailer_len], &wire.pop_elf))
        {
            arch = .x64;
            trailer_len = wire.elf_trailer_len;
        } else if (sc[trailer_off] == wire.pop_elf_x86) {
            arch = .x86;
            trailer_len = 1;
        } else {
            return error.BadTrailer;
        }
        const loader_off = trailer_off + trailer_len;
        if (loader_off >= sc.len) return error.Truncated;

        return .{
            .kind = .elf,
            .arch = arch,
            .rawlen = rawlen,
            .packlen = packlen,
            .key = key,
            .wipe = null,
            .layout = try readLayout(sc, wire.info_off, .elf),
            .payload = sc[elf_header_len .. elf_header_len + packlen],
            .loader = sc[loader_off..],
            .header_len = elf_header_len,
            .trailer_len = trailer_len,
        };
    }

    return error.BadInstLen;
}
