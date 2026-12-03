//! ARM64 PE base-relocation instruction patching.
//!
//! The loader receives freshly mapped instructions, so these helpers operate on
//! raw instruction words and stay inline for shellcode carving.

const std = @import("std");

pub const pagebase_rel21: u4 = 4;
pub const rel21: u4 = 5;
pub const pageoffset_12a: u4 = 6;
pub const pageoffset_12l: u4 = 7;

inline fn signExtend21(value: u32) i32 {
    return @as(i32, @bitCast(value << 11)) >> 11;
}

inline fn decodeImm21(insn: u32) i32 {
    return signExtend21(((insn >> 5) & 0x7FFFF) << 2 | ((insn >> 29) & 3));
}

inline fn encodeImm21(insn: u32, value: i32) u32 {
    if (value < -(1 << 20) or value > (1 << 20) - 1) return 0;
    const bits: u32 = @bitCast(value);
    const immediate = ((bits & 3) << 29) | (((bits >> 2) & 0x7FFFF) << 5);
    return (insn & ~@as(u32, 0x60FF_FFE0)) | immediate;
}

inline fn addSigned(base: usize, delta: i64) usize {
    if (delta >= 0) {
        const add: usize = @truncate(@as(u64, @bitCast(delta)));
        if (add > ~base) return 0;
        return base + add;
    }
    if (delta == std.math.minInt(i64)) return 0;
    const sub: usize = @truncate(@as(u64, @bitCast(-delta)));
    if (sub > base) return 0;
    return base - sub;
}

inline fn low12(delta: i64) u32 {
    return @truncate(@as(u64, @bitCast(delta)));
}

/// Patch one ARM64 base-relocation instruction. Returns the patched
/// instruction, or zero when the relocation cannot be encoded.
pub inline fn apply(insn: u32, typ: u4, delta: i64) u32 {
    var type_bits = typ;
    const actual_type = @as(*volatile u4, @ptrCast(&type_bits)).*;
    const pages_i64 = @divTrunc(delta, 4096);
    const page_valid = pages_i64 >= -(1 << 20) and pages_i64 <= (1 << 20) - 1;
    const pages: i32 = if (page_valid) @truncate(pages_i64) else 0;
    const page_encoded = encodeImm21(insn, decodeImm21(insn) + pages);

    const rel_valid = delta >= -(1 << 20) and delta <= (1 << 20) - 1;
    const rel_delta: i32 = if (rel_valid) @truncate(delta) else 0;
    const rel_encoded = encodeImm21(insn, decodeImm21(insn) + rel_delta);

    const add_valid = (insn & (1 << 22)) == 0;
    const add_old = (insn >> 10) & 0xFFF;
    const add_encoded = (insn & ~@as(u32, 0x003F_FC00)) | (((add_old + low12(delta)) & 0xFFF) << 10);

    const scale_shift: u5 = @truncate((insn >> 30) & 3);
    const scale: u32 = @as(u32, 1) << scale_shift;
    const low = low12(delta);
    const load_valid = (low & (scale - 1)) == 0;
    const load_old = (insn >> 10) & 0xFFF;
    const load_encoded = (insn & ~@as(u32, 0x003F_FC00)) | (((load_old + (low >> scale_shift)) & 0xFFF) << 10);

    const valid = (actual_type == pagebase_rel21 and page_valid and page_encoded != 0) or
        (actual_type == rel21 and rel_valid and rel_encoded != 0) or
        (actual_type == pageoffset_12a and add_valid) or
        (actual_type == pageoffset_12l and load_valid);
    if (!valid) return 0;
    var result = load_encoded;
    const mask_add = 0 -% @as(u32, @intFromBool(actual_type == pageoffset_12a));
    const mask_rel = 0 -% @as(u32, @intFromBool(actual_type == rel21));
    const mask_page = 0 -% @as(u32, @intFromBool(actual_type == pagebase_rel21));
    result = (result & ~mask_add) | (add_encoded & mask_add);
    result = (result & ~mask_rel) | (rel_encoded & mask_rel);
    result = (result & ~mask_page) | (page_encoded & mask_page);
    return result;
}

pub inline fn adrTarget(insn: u32, pc: usize) usize {
    if ((insn & 0x9F00_0000) != 0x1000_0000) return 0;
    return addSigned(pc, decodeImm21(insn));
}

pub inline fn adrpPage(insn: u32, pc: usize) usize {
    if ((insn & 0x9F00_0000) != 0x9000_0000) return 0;
    const page = pc & ~@as(usize, 0xFFF);
    const offset = @as(i64, decodeImm21(insn)) << 12;
    return addSigned(page, offset);
}

pub inline fn addLo12Target(insn: u32, page: usize) usize {
    if ((insn & 0x7F80_0000) != 0x1100_0000) return 0;
    const immediate: usize = (insn >> 10) & 0xFFF;
    const offset = if ((insn & (1 << 22)) != 0) immediate << 12 else immediate;
    if (offset > ~page) return 0;
    return page + offset;
}
