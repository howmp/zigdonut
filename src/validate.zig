//! Generation-time structural validation.
//!
//! The loaders intentionally stay small and assume their input was validated
//! by the generator. Keep all image-layout checks here so malformed PE/ELF
//! files are rejected before shellcode is produced.

const std = @import("std");
const pe = @import("pe.zig");
const elf = @import("elf.zig");

pub const Error = error{
    NotPE,
    InvalidPE,
    UnsupportedMachine,
    UnsupportedPeEntryPoint,
    UnsupportedPeImportLayout,
    UnsupportedPeRelocation,
    UnsupportedPeDelayImport,
    NotELF,
    NotELFCLASS64,
    ELFDATA2LSB,
    NotDYN,
    NotX86_64,
    InvalidELF,
    UnsupportedELF,
};

pub const PeKind = enum { x86, x64, arm64 };
pub const ElfKind = enum { x86, x64, arm64, riscv64 };

const pe32_magic = 0x10B;
const pe32_plus_magic = 0x20B;
const pe_signature = 0x00004550;
const section_header_len = 40;
const import_descriptor_len = 20;
const reloc_block_header_len = 8;

const dt_needed: i64 = 1;
const dt_rela: i64 = 7;
const dt_relasz: i64 = 8;
const dt_relaent: i64 = 9;
const dt_rel: i64 = 17;
const dt_relsz: i64 = 18;
const dt_relent: i64 = 19;
const dt_relrsz: i64 = 35;
const dt_relr: i64 = 36;
const pt_interp: u32 = 3;
const pt_tls: u32 = 7;

const PeInfo = struct {
    kind: PeKind,
    dd_off: usize,
    section_off: usize,
    num_sections: u16,
    size_headers: u32,
    size_image: u32,
    image_base: u64,
    entry_rva: u32,
    characteristics: u16,
    num_dirs: usize,
};

inline fn fits(total: usize, off: usize, len: usize) bool {
    return off <= total and len <= total - off;
}

inline fn rd16(data: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, data[off..][0..2], .little);
}

inline fn rd32(data: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, data[off..][0..4], .little);
}

inline fn rd64(data: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, data[off..][0..8], .little);
}

inline fn u64RangeFits(total: usize, off: u64, len: u64) bool {
    if (off > std.math.maxInt(usize) or len > std.math.maxInt(usize)) return false;
    return fits(total, @intCast(off), @intCast(len));
}

fn parsePe(data: []const u8) Error!PeInfo {
    if (data.len < 0x40 or rd16(data, 0) != 0x5A4D) return error.NotPE;

    const nt_off: usize = rd32(data, 0x3C);
    if (!fits(data.len, nt_off, 24)) return error.InvalidPE;
    if (rd32(data, nt_off) != pe_signature) return error.InvalidPE;

    const file_off = nt_off + 4;
    const machine = rd16(data, file_off);
    const num_sections = rd16(data, file_off + 2);
    const size_optional = rd16(data, file_off + 16);
    const characteristics = rd16(data, file_off + 18);
    const optional_off = nt_off + 24;
    if (!fits(data.len, optional_off, size_optional) or size_optional < 2) return error.InvalidPE;

    const magic = rd16(data, optional_off);
    const kind: PeKind = switch (machine) {
        pe.IMAGE_FILE_MACHINE_I386 => if (magic == pe32_magic) .x86 else return error.InvalidPE,
        pe.IMAGE_FILE_MACHINE_AMD64 => if (magic == pe32_plus_magic) .x64 else return error.InvalidPE,
        pe.IMAGE_FILE_MACHINE_ARM64 => if (magic == pe32_plus_magic) .arm64 else return error.InvalidPE,
        else => return error.UnsupportedMachine,
    };

    const optional_min: u16 = if (kind == .x86) 224 else 240;
    if (size_optional < optional_min or num_sections == 0) return error.InvalidPE;

    const section_off = optional_off + size_optional;
    const section_bytes = @as(usize, num_sections) * section_header_len;
    if (!fits(data.len, section_off, section_bytes)) return error.InvalidPE;

    const image_base = if (kind == .x86) rd32(data, optional_off + 28) else rd64(data, optional_off + 24);
    const entry_rva = rd32(data, optional_off + 16);
    const size_image = rd32(data, optional_off + 56);
    const size_headers = rd32(data, optional_off + 60);
    if (size_image == 0 or size_headers == 0 or size_headers > size_image) return error.InvalidPE;
    if (size_headers > data.len) return error.InvalidPE;
    if (entry_rva == 0 or entry_rva >= size_image) return error.UnsupportedPeEntryPoint;
    if (section_off + section_bytes > size_headers) return error.InvalidPE;

    const ndirs_off: usize = if (kind == .x86) 92 else 108;
    const dd_rel: usize = if (kind == .x86) 96 else 112;
    const num_dirs_raw: usize = rd32(data, optional_off + ndirs_off);
    const num_dirs = @min(num_dirs_raw, 16);
    if (dd_rel > size_optional or num_dirs > (size_optional - dd_rel) / 8) return error.InvalidPE;

    return .{
        .kind = kind,
        .dd_off = optional_off + dd_rel,
        .section_off = section_off,
        .num_sections = num_sections,
        .size_headers = size_headers,
        .size_image = size_image,
        .image_base = image_base,
        .entry_rva = entry_rva,
        .characteristics = characteristics,
        .num_dirs = num_dirs,
    };
}

fn dataDirectory(data: []const u8, info: *const PeInfo, index: usize) ?pe.IMAGE_DATA_DIRECTORY {
    if (index >= info.num_dirs) return null;
    const off = info.dd_off + index * 8;
    if (!fits(data.len, off, 8)) return null;
    return .{ .VirtualAddress = rd32(data, off), .Size = rd32(data, off + 4) };
}

fn rvaRangeInImage(info: *const PeInfo, rva: u64, len: u64) bool {
    const size: u64 = info.size_image;
    return rva <= size and len <= size - rva;
}

fn rvaToFile(data: []const u8, info: *const PeInfo, rva: u32, len: usize) ?usize {
    const want: u64 = rva;
    const want_len: u64 = @intCast(len);
    const headers: u64 = info.size_headers;
    if (want < headers) {
        if (want_len > headers - want) return null;
        const off: usize = @intCast(want);
        return if (fits(data.len, off, len)) off else null;
    }

    var i: usize = 0;
    while (i < info.num_sections) : (i += 1) {
        const sh = info.section_off + i * section_header_len;
        const vaddr: u64 = rd32(data, sh + 12);
        const rawsize: u64 = rd32(data, sh + 16);
        const rawptr: u64 = rd32(data, sh + 20);
        if (want < vaddr) continue;

        const delta = want - vaddr;
        if (delta > rawsize or want_len > rawsize - delta) continue;
        const file_off = rawptr + delta;
        if (file_off > std.math.maxInt(usize)) return null;
        const off: usize = @intCast(file_off);
        if (!fits(data.len, off, len)) return null;
        return off;
    }
    return null;
}

fn cStringAt(data: []const u8, off: usize) bool {
    if (off >= data.len) return false;
    var i = off;
    while (i < data.len) : (i += 1) {
        if (data[i] == 0) return true;
    }
    return false;
}

fn checkThunkRva(base: u32, index: usize, width: usize, size_image: u32) ?u32 {
    const delta: u64 = @as(u64, index) * width;
    const start: u64 = base;
    const size: u64 = size_image;
    if (start >= size or delta > size - start or width > size - start - delta) return null;
    return @intCast(start + delta);
}

fn validateImports(data: []const u8, info: *const PeInfo) Error!void {
    const dir = dataDirectory(data, info, pe.IMAGE_DIRECTORY_ENTRY_IMPORT) orelse return;
    if (dir.VirtualAddress == 0) return;
    if (dir.Size < import_descriptor_len or !rvaRangeInImage(info, dir.VirtualAddress, dir.Size)) {
        return error.InvalidPE;
    }

    const width: usize = if (info.kind == .x86) 4 else 8;
    var desc_index: usize = 0;
    while (desc_index < dir.Size / import_descriptor_len) : (desc_index += 1) {
        const desc_rva: u64 = @as(u64, dir.VirtualAddress) + desc_index * import_descriptor_len;
        if (!rvaRangeInImage(info, desc_rva, import_descriptor_len)) return error.InvalidPE;
        const desc_off = rvaToFile(data, info, @intCast(desc_rva), import_descriptor_len) orelse return error.InvalidPE;

        const original_first_thunk = rd32(data, desc_off);
        const name_rva = rd32(data, desc_off + 12);
        const first_thunk = rd32(data, desc_off + 16);
        if (original_first_thunk == 0 and name_rva == 0 and first_thunk == 0) return;
        if (original_first_thunk == 0 or first_thunk == 0 or name_rva == 0) return error.UnsupportedPeImportLayout;

        const name_off = rvaToFile(data, info, name_rva, 1) orelse return error.InvalidPE;
        if (!cStringAt(data, name_off)) return error.InvalidPE;

        var thunk_index: usize = 0;
        while (true) : (thunk_index += 1) {
            const thunk_rva = checkThunkRva(original_first_thunk, thunk_index, width, info.size_image) orelse return error.InvalidPE;
            const iat_rva = checkThunkRva(first_thunk, thunk_index, width, info.size_image) orelse return error.InvalidPE;
            const thunk_off = rvaToFile(data, info, thunk_rva, width) orelse return error.InvalidPE;
            _ = rvaToFile(data, info, iat_rva, width) orelse return error.InvalidPE;

            const value = if (info.kind == .x86) rd32(data, thunk_off) else rd64(data, thunk_off);
            if (value == 0) break;
            const ordinal_mask: u64 = if (info.kind == .x86) 0x80000000 else 0x8000000000000000;
            if ((value & ordinal_mask) != 0) continue;
            if (value > std.math.maxInt(u32)) return error.InvalidPE;

            const import_name_off = rvaToFile(data, info, @intCast(value), 3) orelse return error.InvalidPE;
            if (!cStringAt(data, import_name_off + 2)) return error.InvalidPE;
        }
    }
    return error.InvalidPE;
}

fn validateRelocations(data: []const u8, info: *const PeInfo) Error!void {
    const dir = dataDirectory(data, info, pe.IMAGE_DIRECTORY_ENTRY_BASERELOC) orelse return;
    const stripped = (info.characteristics & pe.IMAGE_FILE_RELOCS_STRIPPED) != 0;
    if (stripped) {
        if (dir.VirtualAddress != 0 or dir.Size != 0) return error.InvalidPE;
        return;
    }
    if (dir.VirtualAddress == 0) return;
    if (dir.Size < reloc_block_header_len or !rvaRangeInImage(info, dir.VirtualAddress, dir.Size)) {
        return error.InvalidPE;
    }

    var rel_off: u32 = 0;
    while (dir.Size - rel_off >= reloc_block_header_len) {
        const block_rva = dir.VirtualAddress + rel_off;
        const block_off = rvaToFile(data, info, block_rva, reloc_block_header_len) orelse return error.InvalidPE;
        const page_rva = rd32(data, block_off);
        const block_size = rd32(data, block_off + 4);
        if (page_rva == 0) return;
        if (block_size < reloc_block_header_len or (block_size & 1) != 0 or
            block_size > dir.Size - rel_off)
        {
            return error.InvalidPE;
        }
        _ = rvaToFile(data, info, block_rva, block_size) orelse return error.InvalidPE;

        var entry_off: u32 = reloc_block_header_len;
        while (entry_off < block_size) : (entry_off += 2) {
            const entry_off_file = rvaToFile(data, info, block_rva + entry_off, 2) orelse return error.InvalidPE;
            const reloc = rd16(data, entry_off_file);
            const reloc_type = reloc >> 12;
            const target = @as(u64, page_rva) + (reloc & 0x0FFF);
            if (info.kind == .arm64) {
                switch (reloc_type) {
                    0,
                    pe.IMAGE_REL_BASED_ARM64_PAGEBASE_REL21,
                    pe.IMAGE_REL_BASED_ARM64_REL21,
                    pe.IMAGE_REL_BASED_ARM64_PAGEOFFSET_12A,
                    pe.IMAGE_REL_BASED_ARM64_PAGEOFFSET_12L,
                    pe.IMAGE_REL_BASED_DIR64,
                    => {},
                    else => return error.UnsupportedPeRelocation,
                }
                if (reloc_type >= pe.IMAGE_REL_BASED_ARM64_PAGEBASE_REL21 and reloc_type <= pe.IMAGE_REL_BASED_ARM64_PAGEOFFSET_12L) {
                    if (!rvaRangeInImage(info, target, 4)) return error.InvalidPE;
                }
            }
            if (target >= info.size_image) return error.InvalidPE;
        }
        rel_off += block_size;
    }

    // Some linkers omit the terminating empty block from the directory size.
    // The loader reads it from the section's zero-aligned padding, so validate
    // that the next block is present and empty as well.
    if (!rvaRangeInImage(info, @as(u64, dir.VirtualAddress) + rel_off, reloc_block_header_len)) {
        return error.InvalidPE;
    }
    const term_rva = dir.VirtualAddress + rel_off;
    const term_off = rvaToFile(data, info, term_rva, reloc_block_header_len) orelse return error.InvalidPE;
    if (rd32(data, term_off) != 0) return error.InvalidPE;
}

fn vaToRva(info: *const PeInfo, va: u64, len: u64) ?u32 {
    if (va < info.image_base) return null;
    const rva = va - info.image_base;
    if (!rvaRangeInImage(info, rva, len)) return null;
    if (rva > std.math.maxInt(u32)) return null;
    return @intCast(rva);
}

fn validateTls(data: []const u8, info: *const PeInfo) Error!void {
    const dir = dataDirectory(data, info, pe.IMAGE_DIRECTORY_ENTRY_TLS) orelse return;
    if (dir.VirtualAddress == 0) return;

    const width: usize = if (info.kind == .x86) 4 else 8;
    const tls_len: usize = if (info.kind == .x86) 24 else 40;
    if (dir.Size < tls_len or !rvaRangeInImage(info, dir.VirtualAddress, tls_len)) return error.InvalidPE;
    const tls_off = rvaToFile(data, info, dir.VirtualAddress, tls_len) orelse return error.InvalidPE;

    const start_va = if (info.kind == .x86) rd32(data, tls_off) else rd64(data, tls_off);
    const end_va = if (info.kind == .x86) rd32(data, tls_off + 4) else rd64(data, tls_off + width);
    if (end_va < start_va) return error.InvalidPE;
    if (start_va != 0 or end_va != 0) {
        const start_rva = vaToRva(info, start_va, 0) orelse return error.InvalidPE;
        const end_rva = vaToRva(info, end_va, 0) orelse return error.InvalidPE;
        if (end_rva < start_rva) return error.InvalidPE;
    }

    const index_off = tls_off + width * 2;
    const callbacks_off = tls_off + width * 3;
    const index_va = if (info.kind == .x86) rd32(data, index_off) else rd64(data, index_off);
    if (index_va != 0) _ = vaToRva(info, index_va, 4) orelse return error.InvalidPE;

    const callbacks_va = if (info.kind == .x86) rd32(data, callbacks_off) else rd64(data, callbacks_off);
    if (callbacks_va == 0) return;
    const callbacks_rva = vaToRva(info, callbacks_va, width) orelse return error.InvalidPE;

    var i: usize = 0;
    while (true) : (i += 1) {
        const entry_rva = checkThunkRva(callbacks_rva, i, width, info.size_image) orelse return error.InvalidPE;
        const entry_off = rvaToFile(data, info, entry_rva, width) orelse return error.InvalidPE;
        const callback = if (info.kind == .x86) rd32(data, entry_off) else rd64(data, entry_off);
        if (callback == 0) return;
        _ = vaToRva(info, callback, 1) orelse return error.InvalidPE;
    }
}

fn validateSections(data: []const u8, info: *const PeInfo) Error!void {
    if (!rvaRangeInImage(info, info.entry_rva, 1)) return error.InvalidPE;
    for (0..info.num_sections) |i| {
        const sh = info.section_off + i * section_header_len;
        const virtual_size: u64 = rd32(data, sh + 8);
        const virtual_address: u64 = rd32(data, sh + 12);
        const raw_size: u64 = rd32(data, sh + 16);
        const raw_ptr: u64 = rd32(data, sh + 20);

        const extent = @max(virtual_size, raw_size);
        if (!rvaRangeInImage(info, virtual_address, extent)) return error.InvalidPE;
        if (raw_size != 0) {
            if (raw_ptr > std.math.maxInt(usize) or raw_size > std.math.maxInt(usize)) return error.InvalidPE;
            if (!fits(data.len, @intCast(raw_ptr), @intCast(raw_size))) return error.InvalidPE;
        }
    }
}

pub fn nativePeKind(data: []const u8) Error!PeKind {
    const info = try parsePe(data);
    try validateSections(data, &info);
    try validateImports(data, &info);
    try validateRelocations(data, &info);
    try validateTls(data, &info);
    if (dataDirectory(data, &info, 13)) |delay_import| {
        if (delay_import.VirtualAddress != 0 or delay_import.Size != 0) return error.UnsupportedPeDelayImport;
    }
    return info.kind;
}

pub fn managedPe(machine: u16, is64: bool) Error!void {
    switch (machine) {
        pe.IMAGE_FILE_MACHINE_I386 => if (is64) return error.InvalidPE,
        pe.IMAGE_FILE_MACHINE_AMD64 => if (!is64) return error.InvalidPE,
        pe.IMAGE_FILE_MACHINE_ARM64 => if (!is64) return error.InvalidPE,
        else => return error.UnsupportedMachine,
    }
}

fn vaddrToFile(data: []const u8, phoff: usize, phnum: usize, vaddr: u64, len: u64) ?usize {
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = phoff + i * @sizeOf(elf.Elf64_Phdr);
        if (rd32(data, ph) != elf.PT_LOAD) continue;
        const offset = rd64(data, ph + 8);
        const base = rd64(data, ph + 16);
        const filesz = rd64(data, ph + 32);
        if (vaddr < base) continue;
        const delta = vaddr - base;
        if (delta > filesz or len > filesz - delta) continue;
        if (offset > std.math.maxInt(u64) - delta) return null;
        const file_off = offset + delta;
        if (!u64RangeFits(data.len, file_off, len)) return null;
        return @intCast(file_off);
    }
    return null;
}

fn loadContains(data: []const u8, phoff: usize, phnum: usize, vaddr: u64, len: u64) bool {
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = phoff + i * @sizeOf(elf.Elf64_Phdr);
        if (rd32(data, ph) != elf.PT_LOAD) continue;
        const base = rd64(data, ph + 16);
        const memsz = rd64(data, ph + 40);
        if (vaddr < base) continue;
        const delta = vaddr - base;
        if (delta <= memsz and len <= memsz - delta) return true;
    }
    return false;
}

inline fn elfRelType(info: u64) u32 {
    return @truncate(info);
}

fn checkElfMachine(data: []const u8) Error!ElfKind {
    return switch (rd16(data, 18)) {
        elf.EM_386 => .x86,
        elf.EM_X86_64 => .x64,
        elf.EM_AARCH64 => .arm64,
        elf.EM_RISCV => .riscv64,
        else => error.NotX86_64,
    };
}

pub fn validateElf(data: []const u8) Error!void {
    _ = try validateElfInfo(data);
}

/// Validate a static PIE ELF and return the architecture used by its loader.
pub fn validateElfInfo(data: []const u8) Error!ElfKind {
    if (data.len < @sizeOf(elf.Elf32_Ehdr)) return error.NotELF;
    if (!std.mem.eql(u8, data[0..elf.SELFMAG], elf.ELFMAG)) return error.NotELF;
    if (data[elf.EI_DATA] != elf.ELFDATA2LSB) return error.ELFDATA2LSB;
    if (rd16(data, 16) != elf.ET_DYN) return error.NotDYN;

    const kind = try checkElfMachine(data);
    return switch (kind) {
        .x86 => if (data[elf.EI_CLASS] == elf.ELFCLASS32)
            validateElf32(data)
        else
            error.InvalidELF,
        else => if (data[elf.EI_CLASS] == elf.ELFCLASS64)
            validateElf64(data, kind)
        else
            error.NotELFCLASS64,
    };
}

fn vaddrToFile32(data: []const u8, phoff: usize, phnum: usize, vaddr: u32, len: u32) ?usize {
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = phoff + i * @sizeOf(elf.Elf32_Phdr);
        if (rd32(data, ph) != elf.PT_LOAD) continue;
        const offset = rd32(data, ph + 4);
        const base = rd32(data, ph + 8);
        const filesz = rd32(data, ph + 16);
        if (vaddr < base) continue;
        const delta: u64 = vaddr - base;
        if (delta > filesz or len > filesz - delta) continue;
        const file_off: u64 = @as(u64, offset) + delta;
        if (!u64RangeFits(data.len, file_off, len)) return null;
        return @intCast(file_off);
    }
    return null;
}

fn loadContains32(data: []const u8, phoff: usize, phnum: usize, vaddr: u32, len: u32) bool {
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = phoff + i * @sizeOf(elf.Elf32_Phdr);
        if (rd32(data, ph) != elf.PT_LOAD) continue;
        const base = rd32(data, ph + 8);
        const memsz = rd32(data, ph + 20);
        if (vaddr < base) continue;
        const delta: u64 = vaddr - base;
        if (delta <= memsz and len <= memsz - delta) return true;
    }
    return false;
}

fn validateElf32(data: []const u8) Error!ElfKind {
    if (data.len < @sizeOf(elf.Elf32_Ehdr)) return error.NotELF;
    if (rd32(data, 20) != 1 or rd16(data, 40) != @sizeOf(elf.Elf32_Ehdr)) return error.InvalidELF;
    if (rd16(data, 42) != @sizeOf(elf.Elf32_Phdr)) return error.InvalidELF;

    const phnum = rd16(data, 44);
    const phoff_u32 = rd32(data, 28);
    if (phnum == 0 or phnum == 0xFFFF or
        !u64RangeFits(data.len, phoff_u32, @as(u64, phnum) * @sizeOf(elf.Elf32_Phdr)))
    {
        return error.InvalidELF;
    }
    const phoff: usize = phoff_u32;
    const entry = rd32(data, 24);

    var has_load = false;
    var entry_executable = false;
    var min_vaddr: u64 = std.math.maxInt(u64);
    var max_vaddr: u64 = 0;
    var dynamic_ph: ?usize = null;
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = phoff + i * @sizeOf(elf.Elf32_Phdr);
        const typ = rd32(data, ph);
        const flags = rd32(data, ph + 24);
        const offset = rd32(data, ph + 4);
        const vaddr = rd32(data, ph + 8);
        const filesz = rd32(data, ph + 16);
        const memsz = rd32(data, ph + 20);
        const alignment = rd32(data, ph + 28);

        if (typ == pt_interp or typ == pt_tls) return error.UnsupportedELF;
        if (typ == elf.PT_DYNAMIC) {
            if (dynamic_ph != null) return error.InvalidELF;
            dynamic_ph = ph;
        }
        if (typ != elf.PT_LOAD) continue;

        has_load = true;
        if (filesz > memsz or !u64RangeFits(data.len, offset, filesz)) return error.InvalidELF;
        if (alignment != 0 and (alignment & (alignment - 1)) != 0) return error.InvalidELF;

        const end: u64 = @as(u64, vaddr) + memsz;
        if (vaddr < min_vaddr) min_vaddr = vaddr;
        if (end > max_vaddr) max_vaddr = end;
        if ((flags & elf.PF_X) != 0 and entry >= vaddr and @as(u64, entry) < end) entry_executable = true;
    }
    if (!has_load or dynamic_ph == null or !entry_executable or max_vaddr <= min_vaddr) return error.InvalidELF;

    const dynamic = dynamic_ph.?;
    const dyn_offset = rd32(data, dynamic + 4);
    const dyn_vaddr = rd32(data, dynamic + 8);
    const dyn_size = rd32(data, dynamic + 16);
    if (dyn_size < @sizeOf(elf.Elf32_Dyn) or dyn_size % @sizeOf(elf.Elf32_Dyn) != 0 or
        !u64RangeFits(data.len, dyn_offset, dyn_size) or !loadContains32(data, phoff, phnum, dyn_vaddr, dyn_size))
    {
        return error.InvalidELF;
    }

    const dyn_off: usize = dyn_offset;
    var saw_null = false;
    var rela_ptr: u32 = 0;
    var rela_size: u32 = 0;
    var rel_ptr: u32 = 0;
    var rel_size: u32 = 0;
    var rel_ent: u32 = 0;
    var relr_ptr: u32 = 0;
    var relr_size: u32 = 0;
    const dyn_count: usize = dyn_size / @sizeOf(elf.Elf32_Dyn);
    for (0..dyn_count) |dyn_i| {
        const off = dyn_off + dyn_i * @sizeOf(elf.Elf32_Dyn);
        const tag: i64 = @as(i32, @bitCast(rd32(data, off)));
        const value = rd32(data, off + 4);
        switch (tag) {
            elf.DT_NULL => {
                saw_null = true;
                break;
            },
            dt_needed => return error.UnsupportedELF,
            dt_rela => rela_ptr = value,
            dt_relasz => rela_size = value,
            dt_rel => rel_ptr = value,
            dt_relsz => rel_size = value,
            dt_relent => rel_ent = value,
            dt_relr => relr_ptr = value,
            dt_relrsz => relr_size = value,
            else => {},
        }
    }
    if (!saw_null) return error.InvalidELF;
    if (rela_ptr != 0 or rela_size != 0 or relr_ptr != 0 or relr_size != 0 or
        (rel_ptr == 0) != (rel_size == 0) or
        (rel_ent != 0 and rel_ent != @sizeOf(elf.Elf32_Rel)) or
        rel_size % @sizeOf(elf.Elf32_Rel) != 0)
    {
        return error.UnsupportedELF;
    }

    const rel_off = vaddrToFile32(data, phoff, phnum, rel_ptr, rel_size);
    if (rel_ptr != 0 and rel_off == null) return error.InvalidELF;
    const rel_count: usize = rel_size / @sizeOf(elf.Elf32_Rel);
    const image_size = max_vaddr - min_vaddr;
    for (0..rel_count) |rel_i| {
        const off = rel_off.? + rel_i * @sizeOf(elf.Elf32_Rel);
        const relocation_offset = rd32(data, off);
        const info = rd32(data, off + 4);
        if ((info & 0xFF) != elf.R_386_RELATIVE) return error.UnsupportedELF;
        if (relocation_offset < min_vaddr) return error.InvalidELF;
        const delta = relocation_offset - min_vaddr;
        if (delta > image_size or @sizeOf(u32) > image_size - delta) return error.InvalidELF;
    }
    return .x86;
}

fn validateElf64(data: []const u8, kind: ElfKind) Error!ElfKind {
    if (data.len < @sizeOf(elf.Elf64_Ehdr)) return error.NotELF;
    if (!std.mem.eql(u8, data[0..elf.SELFMAG], elf.ELFMAG)) return error.NotELF;
    if (data[elf.EI_CLASS] != elf.ELFCLASS64) return error.NotELFCLASS64;
    if (data[elf.EI_DATA] != elf.ELFDATA2LSB) return error.ELFDATA2LSB;
    if (rd16(data, 16) != elf.ET_DYN) return error.NotDYN;
    if (rd32(data, 20) != 1 or rd16(data, 52) != @sizeOf(elf.Elf64_Ehdr)) return error.InvalidELF;
    if (rd16(data, 54) != @sizeOf(elf.Elf64_Phdr)) return error.InvalidELF;

    const phnum = rd16(data, 56);
    const phoff_u64 = rd64(data, 32);
    if (phnum == 0 or phnum == 0xFFFF or !u64RangeFits(data.len, phoff_u64, @as(u64, phnum) * @sizeOf(elf.Elf64_Phdr))) {
        return error.InvalidELF;
    }
    const phoff: usize = @intCast(phoff_u64);
    const entry = rd64(data, 24);

    var has_load = false;
    var entry_executable = false;
    var min_vaddr: u64 = std.math.maxInt(u64);
    var max_vaddr: u64 = 0;
    var dynamic_ph: ?usize = null;
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = phoff + i * @sizeOf(elf.Elf64_Phdr);
        const typ = rd32(data, ph);
        const flags = rd32(data, ph + 4);
        const offset = rd64(data, ph + 8);
        const vaddr = rd64(data, ph + 16);
        const filesz = rd64(data, ph + 32);
        const memsz = rd64(data, ph + 40);
        const alignment = rd64(data, ph + 48);

        if (typ == pt_interp or typ == pt_tls) return error.UnsupportedELF;
        if (typ == elf.PT_DYNAMIC) {
            if (dynamic_ph != null) return error.InvalidELF;
            dynamic_ph = ph;
        }
        if (typ != elf.PT_LOAD) continue;

        has_load = true;
        if (filesz > memsz or !u64RangeFits(data.len, offset, filesz)) return error.InvalidELF;
        if (memsz > std.math.maxInt(u64) - vaddr) return error.InvalidELF;
        if (alignment != 0 and (alignment & (alignment - 1)) != 0) return error.InvalidELF;

        const end = vaddr + memsz;
        if (vaddr < min_vaddr) min_vaddr = vaddr;
        if (end > max_vaddr) max_vaddr = end;
        if ((flags & elf.PF_X) != 0 and entry >= vaddr and entry < end) entry_executable = true;
    }
    if (!has_load or dynamic_ph == null or !entry_executable or max_vaddr <= min_vaddr) return error.InvalidELF;

    const dynamic = dynamic_ph.?;
    const dyn_offset = rd64(data, dynamic + 8);
    const dyn_vaddr = rd64(data, dynamic + 16);
    const dyn_size = rd64(data, dynamic + 32);
    if (dyn_size < @sizeOf(elf.Elf64_Dyn) or dyn_size % @sizeOf(elf.Elf64_Dyn) != 0 or
        !u64RangeFits(data.len, dyn_offset, dyn_size) or !loadContains(data, phoff, phnum, dyn_vaddr, dyn_size))
    {
        return error.InvalidELF;
    }

    const dyn_off: usize = @intCast(dyn_offset);
    var saw_null = false;
    var rela_ptr: u64 = 0;
    var rela_size: u64 = 0;
    var rela_ent: u64 = 0;
    var rel_ptr: u64 = 0;
    var rel_size: u64 = 0;
    var relr_ptr: u64 = 0;
    var relr_size: u64 = 0;
    const dyn_count: usize = @intCast(dyn_size / @sizeOf(elf.Elf64_Dyn));
    for (0..dyn_count) |dyn_i| {
        const off = dyn_off + dyn_i * @sizeOf(elf.Elf64_Dyn);
        const tag = @as(i64, @bitCast(rd64(data, off)));
        const value = rd64(data, off + 8);
        switch (tag) {
            elf.DT_NULL => {
                saw_null = true;
                break;
            },
            dt_needed => return error.UnsupportedELF,
            dt_rela => rela_ptr = value,
            dt_relasz => rela_size = value,
            dt_relaent => rela_ent = value,
            dt_rel => rel_ptr = value,
            dt_relsz => rel_size = value,
            dt_relr => relr_ptr = value,
            dt_relrsz => relr_size = value,
            else => {},
        }
    }
    if (!saw_null) return error.InvalidELF;
    if ((rela_ptr == 0) != (rela_size == 0) or rel_ptr != 0 or rel_size != 0 or relr_ptr != 0 or relr_size != 0) {
        return error.UnsupportedELF;
    }
    if (rela_ent != 0 and rela_ent != @sizeOf(elf.Elf64_Rela)) return error.InvalidELF;
    if (rela_size % @sizeOf(elf.Elf64_Rela) != 0) return error.InvalidELF;

    const rela_off = vaddrToFile(data, phoff, phnum, rela_ptr, rela_size);
    if (rela_ptr != 0 and rela_off == null) return error.InvalidELF;
    const rela_count: usize = @intCast(rela_size / @sizeOf(elf.Elf64_Rela));
    const image_size = max_vaddr - min_vaddr;
    for (0..rela_count) |rela_i| {
        const off = rela_off.? + rela_i * @sizeOf(elf.Elf64_Rela);
        const relocation_offset = rd64(data, off);
        const info = rd64(data, off + 8);
        const rel_type = elfRelType(info);
        const relative_type: u32 = switch (kind) {
            .x86 => elf.R_386_RELATIVE,
            .x64 => elf.R_X86_64_RELATIVE,
            .arm64 => elf.R_AARCH64_RELATIVE,
            .riscv64 => elf.R_RISCV_RELATIVE,
        };
        if (rel_type != relative_type) return error.UnsupportedELF;
        if (relocation_offset < min_vaddr) return error.InvalidELF;
        const delta = relocation_offset - min_vaddr;
        if (delta > image_size or @sizeOf(u64) > image_size - delta) return error.InvalidELF;
    }
    return kind;
}
