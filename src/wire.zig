//! Shellcode envelope layout shared by the generator and every loader.
//!
//!   x86/x64: E8 <instlen> | rawlen | packlen | key[128] | [wipe] | layout_meta | payload | pop | loader
//!   ARM64:   ADR x0/x4, info | B loader | info | payload | padding | loader
//!   RISC-V:  AUIPC a4, 0 | ADDI a4, a4, 16 | AUIPC t0, hi | JALR x0, lo(t0)
//!            | info | payload | padding | loader
//!
//! PE payloads carry a header-wipe flag, ELF payloads do not. Both carry a
//! compact loader-layout record used by inspection and reproducibility. All
//! offsets are relative to the info block, i.e. the address the loader receives
//! after the `call`/`pop` sequence consumed the envelope header.
//!
//! The loaders run as carved shellcode, so helpers here must stay `inline`:
//! an out-of-line function could be emitted outside the `go..goEnd` range and
//! would be missing from the payload.  Note that `rd16/rd32` using
//! `std.mem.readInt` can enable SLP vectorization of adjacent fields; keep the
//! byte-by-byte form in modules that are parsed inside carved code
//! (see dotnetblob.zig).

const std = @import("std");

pub const key_len: usize = 128;

pub const Arch = enum { x86, x64, arm64, riscv64 };

pub const call_opcode: u8 = 0xE8;
pub const instlen_off: usize = 1;

pub const rawlen_off: usize = 0;
pub const packlen_off: usize = 4;
pub const key_off: usize = 8;
pub const wipe_off: usize = key_off + key_len; // PE only
pub const layout_meta_len: usize = 24;
pub const layout_seed_off: usize = 4;
pub const layout_source_hash_off: usize = 12;
pub const layout_output_hash_off: usize = 16;
pub const layout_junk_count_off: usize = 20;
pub const layout_flags_off: usize = 22;
pub const layout_meta_off_pe: usize = wipe_off + 1;
pub const layout_meta_off_elf: usize = key_off + key_len;
pub const payload_off_pe: usize = layout_meta_off_pe + layout_meta_len;
pub const payload_off_elf: usize = layout_meta_off_elf + layout_meta_len;

pub const pe_info_len: usize = payload_off_pe; // 161
pub const elf_info_len: usize = payload_off_elf; // 160

/// `E8` plus the u32 instruction length.
pub const call_len: usize = 5;
/// Start of the info block relative to the whole envelope.
pub const info_off: usize = call_len;
pub const pe_header_len: usize = info_off + pe_info_len; // 166
pub const elf_header_len: usize = info_off + elf_info_len; // 165

/// ARM64 entry stub: `adr x0, info; b loader`.
pub const arm64_stub_len: usize = 8;
pub const arm64_info_off: usize = arm64_stub_len;
pub const arm64_pe_header_len: usize = arm64_info_off + pe_info_len; // 169
pub const arm64_adr_x0_info: u32 = 0x10000040;
/// Linux entry stub: `ADR x4, info`; the SysV data argument is fifth.
pub const arm64_adr_x4_info: u32 = 0x10000044;
pub const arm64_branch_opcode: u32 = 0x14000000;

/// RISC-V Linux entry stub. The first two instructions point a4 (the fifth
/// integer argument) at the info block, then jump to the loader.
pub const riscv_stub_len: usize = 16;
pub const riscv_info_off: usize = riscv_stub_len;
pub const riscv_auipc_a4_0: u32 = 0x00000717;
pub const riscv_addi_a4_a4_16: u32 = 0x01070713;
pub const riscv_auipc_opcode: u32 = 0x17;
pub const riscv_jalr_opcode: u32 = 0x67;

pub inline fn align4(value: usize) usize {
    return (value + 3) & ~@as(usize, 3);
}

/// x86_64: `pop rcx`.
pub const pop_pe: u8 = 0x59;
/// x86: `pop edx; pop ecx; push edx`.
pub const pop_pe_x86 = [3]u8{ 0x5A, 0x51, 0x52 };
/// x86_64: `pop r8`.
pub const pop_elf = [2]u8{ 0x41, 0x58 };
/// i386: `pop eax`; the loader reads its data argument from this caller-saved
/// register so the cdecl caller's ebx/esi/edi remain untouched.
pub const pop_elf_x86: u8 = 0x58;

pub const elf_trailer_len = pop_elf.len;

pub inline fn elf_info_offset(arch: Arch) usize {
    return switch (arch) {
        .x86 => info_off,
        .x64 => info_off,
        .arm64 => arm64_info_off,
        .riscv64 => riscv_info_off,
    };
}

pub inline fn elf_header_len_for(arch: Arch) usize {
    return switch (arch) {
        .x86 => elf_header_len,
        .x64 => elf_header_len,
        .arm64 => arm64_info_off + elf_info_len,
        .riscv64 => riscv_info_off + elf_info_len,
    };
}

pub inline fn elf_trailer_len_for(arch: Arch) usize {
    return switch (arch) {
        .x64 => pop_elf.len,
        .x86 => 1,
        .arm64, .riscv64 => 0,
    };
}

pub inline fn elf_loader_offset(arch: Arch, packlen: usize) usize {
    return switch (arch) {
        .x86 => elf_header_len + packlen + 1,
        .x64 => elf_header_len + packlen + pop_elf.len,
        .arm64, .riscv64 => align4(elf_header_len_for(arch) + packlen),
    };
}

pub inline fn pe_trailer_len(arch: Arch) usize {
    return switch (arch) {
        .x86 => 1 + pop_pe_x86.len,
        .x64 => 1,
        .arm64 => 0,
        .riscv64 => unreachable,
    };
}

pub inline fn pe_payload_offset(arch: Arch) usize {
    return switch (arch) {
        .x86, .x64 => pe_header_len,
        .arm64 => arm64_pe_header_len,
        .riscv64 => unreachable,
    };
}

pub inline fn pe_loader_offset(arch: Arch, packlen: usize) usize {
    return switch (arch) {
        .x86, .x64 => pe_header_len + packlen + pe_trailer_len(arch),
        .arm64 => align4(arm64_pe_header_len + packlen),
        .riscv64 => unreachable,
    };
}

/// The generator rejects payloads that do not shrink, so both loaders can use
/// the same compact length check.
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
