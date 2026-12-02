//! Minimal .NET PE parser for the generator.
//!
//! Only reads what is needed to decide whether an input is a managed assembly
//! and which runtime version it was built for.

const std = @import("std");

pub const DotnetInfo = struct {
    is_dll: bool,
    is_pe32_plus: bool,
    is_mixed: bool,
    runtime: [64]u8 = [_]u8{0} ** 64,
    runtime_len: usize = 0,
};

pub const DetectError = error{
    NotPE,
    InvalidPE,
};

fn rd16(data: []const u8, off: usize) u16 {
    return @as(u16, data[off]) | (@as(u16, data[off + 1]) << 8);
}

fn rd32(data: []const u8, off: usize) u32 {
    return @as(u32, data[off]) |
        (@as(u32, data[off + 1]) << 8) |
        (@as(u32, data[off + 2]) << 16) |
        (@as(u32, data[off + 3]) << 24);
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
        const off = sh_off + i * 40;
        if (off + 40 > data.len) return null;
        const vsize = rd32(data, off + 8);
        const vaddr = rd32(data, off + 12);
        const rawsize = rd32(data, off + 16);
        const rawptr = rd32(data, off + 20);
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
    if (rd16(data, 0) != 0x5A4D) return error.NotPE;

    const e_lfanew = rd32(data, 0x3C);
    const nt_off: usize = @intCast(e_lfanew);
    if (nt_off + 24 > data.len) return error.InvalidPE;
    if (rd32(data, nt_off) != 0x00004550) return error.InvalidPE;

    const file_off = nt_off + 4;
    const num_sections = rd16(data, file_off + 2);
    const size_optional = rd16(data, file_off + 16);
    const characteristics = rd16(data, file_off + 18);

    const opt_off = nt_off + 24;
    if (opt_off + 2 > data.len) return error.InvalidPE;
    const magic = rd16(data, opt_off);
    const is64 = magic == 0x20B;
    if (!is64 and magic != 0x10B) return error.InvalidPE;

    const ndirs_off = opt_off + if (is64) @as(usize, 108) else @as(usize, 92);
    if (ndirs_off + 4 > data.len) return error.InvalidPE;
    const ndirs = rd32(data, ndirs_off);

    const dd_off = opt_off + if (is64) @as(usize, 112) else @as(usize, 96);
    if (ndirs <= 14) return null;
    if (dd_off + 15 * 8 > data.len) return error.InvalidPE;

    const export_rva = rd32(data, dd_off);
    const com_rva = rd32(data, dd_off + 14 * 8);
    if (com_rva == 0) return null;

    const size_headers = rd32(data, opt_off + 60);
    const sh_off = opt_off + size_optional;

    var info = DotnetInfo{
        .is_dll = (characteristics & 0x2000) != 0,
        .is_pe32_plus = is64,
        .is_mixed = export_rva != 0,
    };

    const cor_off = rvaToOffset(data, num_sections, size_headers, sh_off, com_rva) orelse return info;
    if (cor_off + 16 > data.len) return info;

    // IMAGE_COR20_HEADER.MetaData is at offset 8.
    const meta_rva = rd32(data, cor_off + 8);
    if (meta_rva == 0) return info;

    const meta_off = rvaToOffset(data, num_sections, size_headers, sh_off, meta_rva) orelse return info;
    if (meta_off + 16 > data.len) return info;
    if (rd32(data, meta_off) != 0x424A5342) return info; // "BSJB"

    const vlen = rd32(data, meta_off + 12);
    const vstart = meta_off + 16;
    const limit: usize = if (vlen < info.runtime.len - 1) vlen else info.runtime.len - 1;
    var i: usize = 0;
    while (i < limit and vstart + i < data.len and data[vstart + i] != 0) : (i += 1) {
        info.runtime[i] = data[vstart + i];
    }
    info.runtime_len = i;
    return info;
}
