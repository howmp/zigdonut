//! Minimal .NET PE parser for the generator.
//!
//! Only reads what is needed to decide whether an input is a managed assembly
//! and which runtime version it was built for.

const std = @import("std");
const wire = @import("wire");

pub const DotnetInfo = struct {
    is_dll: bool,
    is_pe32_plus: bool,
    is_mixed: bool,
    machine: u16,
    runtime: [64]u8 = [_]u8{0} ** 64,
    runtime_len: usize = 0,
};

pub const DetectError = error{
    NotPE,
    InvalidPE,
};

inline fn fits(total: usize, off: usize, len: usize) bool {
    return off <= total and len <= total - off;
}

fn rvaToOffset(
    data: []const u8,
    num_sections: u16,
    size_headers: u32,
    sh_off: usize,
    rva: u32,
) ?usize {
    if (rva < size_headers) {
        if (rva < data.len) return rva;
        return null;
    }

    const want: u64 = rva;
    var i: usize = 0;
    while (i < num_sections) : (i += 1) {
        if (sh_off > data.len) return null;
        const rel = i * 40;
        if (!fits(data.len - sh_off, rel, 40)) return null;
        const off = sh_off + rel;
        const vsize = wire.rd32(data, off + 8);
        const vaddr = wire.rd32(data, off + 12);
        const rawsize = wire.rd32(data, off + 16);
        const rawptr = wire.rd32(data, off + 20);
        const span: u64 = if (vsize > rawsize) vsize else rawsize;
        const start: u64 = vaddr;
        if (want >= start and want < start + span) {
            const delta: u64 = want - start;
            if (delta >= rawsize) return null;
            const file_off: u64 = @as(u64, rawptr) + delta;
            if (file_off >= data.len) return null;
            return @intCast(file_off);
        }
    }
    return null;
}

/// Returns null when the file is a valid PE but not a .NET assembly.
pub fn detect(data: []const u8) DetectError!?DotnetInfo {
    if (data.len < 0x40) return error.NotPE;
    if (wire.rd16(data, 0) != 0x5A4D) return error.NotPE;

    const e_lfanew = wire.rd32(data, 0x3C);
    const nt_off: usize = @intCast(e_lfanew);
    if (!fits(data.len, nt_off, 24)) return error.InvalidPE;
    if (wire.rd32(data, nt_off) != 0x00004550) return error.InvalidPE;

    const file_off = nt_off + 4;
    const machine = wire.rd16(data, file_off);
    const num_sections = wire.rd16(data, file_off + 2);
    const size_optional = wire.rd16(data, file_off + 16);
    const characteristics = wire.rd16(data, file_off + 18);

    const opt_off = nt_off + 24;
    if (!fits(data.len, opt_off, size_optional)) return error.InvalidPE;
    const magic = wire.rd16(data, opt_off);
    const is64 = magic == 0x20B;
    if (!is64 and magic != 0x10B) return error.InvalidPE;
    if (size_optional < if (is64) @as(usize, 240) else @as(usize, 224)) return error.InvalidPE;

    const ndirs_off = opt_off + if (is64) @as(usize, 108) else @as(usize, 92);
    if (!fits(data.len, ndirs_off, 4)) return error.InvalidPE;
    const ndirs = wire.rd32(data, ndirs_off);

    const dd_off = opt_off + if (is64) @as(usize, 112) else @as(usize, 96);
    if (ndirs <= 14) return null;
    if (!fits(data.len, dd_off, 15 * 8)) return error.InvalidPE;

    const export_rva = wire.rd32(data, dd_off);
    const com_rva = wire.rd32(data, dd_off + 14 * 8);
    if (com_rva == 0) return null;

    const size_headers = wire.rd32(data, opt_off + 60);
    const sh_off = std.math.add(usize, opt_off, size_optional) catch return error.InvalidPE;

    var info = DotnetInfo{
        .is_dll = (characteristics & 0x2000) != 0,
        .is_pe32_plus = is64,
        .is_mixed = export_rva != 0,
        .machine = machine,
    };

    const cor_off = rvaToOffset(data, num_sections, size_headers, sh_off, com_rva) orelse return info;
    if (!fits(data.len, cor_off, 16)) return info;

    // IMAGE_COR20_HEADER.MetaData is at offset 8.
    const meta_rva = wire.rd32(data, cor_off + 8);
    if (meta_rva == 0) return info;

    const meta_off = rvaToOffset(data, num_sections, size_headers, sh_off, meta_rva) orelse return info;
    if (!fits(data.len, meta_off, 16)) return info;
    if (wire.rd32(data, meta_off) != 0x424A5342) return info; // "BSJB"

    const vlen = wire.rd32(data, meta_off + 12);
    const vstart = meta_off + 16;
    const limit: usize = if (vlen < info.runtime.len - 1) vlen else info.runtime.len - 1;
    var i: usize = 0;
    while (i < limit and vstart < data.len and i < data.len - vstart and data[vstart + i] != 0) : (i += 1) {
        info.runtime[i] = data[vstart + i];
    }
    info.runtime_len = i;
    return info;
}
