//! Shellcode envelope layout shared by the generator and every loader.
//!
//!   E8 <instlen> | rawlen | packlen | key[128] | [wipe] | payload | pop | loader
//!
//! PE payloads carry a header-wipe flag, ELF payloads do not.  All offsets are
//! relative to the info block, i.e. the address the loader receives after the
//! `call`/`pop` sequence consumed the envelope header.
//!
//! The loaders run as carved shellcode, so helpers here must stay `inline`:
//! an out-of-line function could be emitted outside the `go..goEnd` range and
//! would be missing from the payload.  Note that `rd16/rd32` using
//! `std.mem.readInt` can enable SLP vectorization of adjacent fields; keep the
//! byte-by-byte form in modules that are parsed inside carved code
//! (see dotnetblob.zig).

const std = @import("std");

pub const key_len: usize = 128;

pub const call_opcode: u8 = 0xE8;
pub const instlen_off: usize = 1;

pub const rawlen_off: usize = 0;
pub const packlen_off: usize = 4;
pub const key_off: usize = 8;
pub const wipe_off: usize = key_off + key_len; // PE only
pub const payload_off_pe: usize = wipe_off + 1;
pub const payload_off_elf: usize = key_off + key_len;

pub const pe_info_len: usize = payload_off_pe; // 137
pub const elf_info_len: usize = payload_off_elf; // 136

/// `E8` plus the u32 instruction length.
pub const call_len: usize = 5;
/// Start of the info block relative to the whole envelope.
pub const info_off: usize = call_len;
pub const pe_header_len: usize = info_off + pe_info_len; // 142
pub const elf_header_len: usize = info_off + elf_info_len; // 141

/// x86_64: `pop rcx`.
pub const pop_pe: u8 = 0x59;
/// x86: `pop edx; pop ecx; push edx`.
pub const pop_pe_x86 = [3]u8{ 0x5A, 0x51, 0x52 };
/// x86_64: `pop r8`.
pub const pop_elf = [2]u8{ 0x41, 0x58 };

pub const elf_trailer_len = pop_elf.len;
pub inline fn pe_trailer_len(is64: bool) usize {
    return 1 + (if (is64) 0 else pop_pe_x86.len);
}

/// Compressed payloads of incompressible input can be as large as the raw
/// payload, so `rlen == packlen` is valid. Both loaders share this check.
pub inline fn lengthsValid(rlen: usize, packlen: usize) bool {
    return packlen != 0 and rlen >= packlen;
}

pub inline fn rd16(p: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, p[off..][0..2], .little);
}

pub inline fn rd32(p: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, p[off..][0..4], .little);
}

pub inline fn wr16(p: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, p[off..][0..2], v, .little);
}

pub inline fn wr32(p: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, p[off..][0..4], v, .little);
}
