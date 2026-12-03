//! Carve the exported `go..goEnd` range out of a freshly built loader.
//!
//! This is build-time code: it runs on the host and is not part of the
//! generator or the shellcode. Keeping it out of build.zig makes the PE/ELF
//! parsing testable and lets the build step fail with a real error message.

const std = @import("std");
const pe = @import("pe.zig");
const elf = @import("elf.zig");

pub const CarveError = error{
    Truncated,
    NotPE,
    NotELF,
    NoExports,
    BadRva,
    MissingSymbol,
    BadRange,
    BadDynamic,
    UnsupportedRelocation,
};

/// Return the file bytes of [go, goEnd) in a PE image.
pub fn extractPe(inst: []const u8, is64: bool) CarveError![]const u8 {
    return if (is64) peCarve(pe.IMAGE_NT_HEADERS64, inst) else peCarve(pe.IMAGE_NT_HEADERS32, inst);
}

fn peCarve(comptime Nt: type, inst: []const u8) CarveError![]const u8 {
    if (inst.len < @sizeOf(pe.IMAGE_DOS_HEADER)) return error.Truncated;
    const dos: *align(1) const pe.IMAGE_DOS_HEADER = @ptrCast(inst.ptr);
    if (dos.e_magic != 0x5A4D) return error.NotPE;

    const nt_off: usize = @intCast(@as(u32, @bitCast(dos.e_lfanew)));
    if (nt_off + @sizeOf(Nt) > inst.len) return error.Truncated;
    const nt: *align(1) const Nt = @ptrFromInt(@intFromPtr(inst.ptr) + nt_off);
    if (nt.Signature != 0x00004550) return error.NotPE;

    const exp_rva = nt.OptionalHeader.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exp_rva == 0) return error.NoExports;
    const exp_off = rvaToOffset(Nt, nt, exp_rva) orelse return error.BadRva;
    const exp: *align(1) const pe.IMAGE_EXPORT_DIRECTORY = @ptrFromInt(@intFromPtr(inst.ptr) + exp_off);

    const count = exp.NumberOfNames;
    if (count == 0) return error.NoExports;
    const funcs_off = rvaToOffset(Nt, nt, exp.AddressOfFunctions) orelse return error.BadRva;
    const names_off = rvaToOffset(Nt, nt, exp.AddressOfNames) orelse return error.BadRva;
    const ords_off = rvaToOffset(Nt, nt, exp.AddressOfNameOrdinals) orelse return error.BadRva;

    const funcs: [*]align(1) const u32 = @ptrFromInt(@intFromPtr(inst.ptr) + funcs_off);
    const names: [*]align(1) const u32 = @ptrFromInt(@intFromPtr(inst.ptr) + names_off);
    const ords: [*]align(1) const u16 = @ptrFromInt(@intFromPtr(inst.ptr) + ords_off);

    var go_off: ?usize = null;
    var end_off: ?usize = null;
    for (0..count) |i| {
        const name_off = rvaToOffset(Nt, nt, names[i]) orelse return error.BadRva;
        const name: [*:0]const u8 = @ptrFromInt(@intFromPtr(inst.ptr) + name_off);
        const fn_off = rvaToOffset(Nt, nt, funcs[ords[i]]) orelse return error.BadRva;

        if (std.mem.eql(u8, std.mem.sliceTo(name, 0), "go")) {
            go_off = fn_off;
        } else if (std.mem.eql(u8, std.mem.sliceTo(name, 0), "goEnd")) {
            end_off = fn_off;
        }
    }

    const start = go_off orelse return error.MissingSymbol;
    const end = end_off orelse return error.MissingSymbol;
    if (end <= start or end > inst.len) return error.BadRange;
    return inst[start..end];
}

fn rvaToOffset(comptime Nt: type, nt: *align(1) const Nt, rva: u32) ?usize {
    const sh: [*]align(1) const pe.IMAGE_SECTION_HEADER = @ptrFromInt(
        @intFromPtr(nt) + @offsetOf(Nt, "OptionalHeader") + nt.FileHeader.SizeOfOptionalHeader,
    );
    for (0..nt.FileHeader.NumberOfSections) |i| {
        const section = sh[i];
        if (rva >= section.VirtualAddress and rva < section.VirtualAddress + section.SizeOfRawData) {
            return section.PointerToRawData + (rva - section.VirtualAddress);
        }
    }
    return null;
}

/// Return the file bytes of [go, goEnd) in an ELF shared object.
pub fn extractElf(inst: []const u8) CarveError![]const u8 {
    if (inst.len < @sizeOf(elf.Elf32_Ehdr)) return error.Truncated;
    const eh: *align(1) const elf.Elf32_Ehdr = @ptrCast(inst.ptr);
    if (!std.mem.eql(u8, eh.e_ident[0..elf.SELFMAG], elf.ELFMAG)) return error.NotELF;
    return switch (eh.e_ident[elf.EI_CLASS]) {
        elf.ELFCLASS32 => extractElf32(inst),
        elf.ELFCLASS64 => extractElf64(inst),
        else => error.NotELF,
    };
}

fn extractElf32(inst: []const u8) CarveError![]const u8 {
    if (inst.len < @sizeOf(elf.Elf32_Ehdr)) return error.Truncated;
    const eh: *align(1) const elf.Elf32_Ehdr = @ptrCast(inst.ptr);
    if (!std.mem.eql(u8, eh.e_ident[0..elf.SELFMAG], elf.ELFMAG)) return error.NotELF;
    if (eh.e_ident[elf.EI_CLASS] != elf.ELFCLASS32) return error.NotELF;

    const phdrs: [*]align(1) const elf.Elf32_Phdr = @ptrFromInt(@intFromPtr(inst.ptr) + eh.e_phoff);

    var dyn_offset: u32 = 0;
    var dyn_size: u32 = 0;
    for (0..eh.e_phnum) |i| {
        if (phdrs[i].p_type == elf.PT_DYNAMIC) {
            dyn_offset = phdrs[i].p_offset;
            dyn_size = phdrs[i].p_filesz;
            break;
        }
    }
    if (dyn_offset == 0) return error.BadDynamic;

    const dyn: [*]align(1) const elf.Elf32_Dyn = @ptrFromInt(@intFromPtr(inst.ptr) + dyn_offset);
    const dyn_count: usize = dyn_size / @sizeOf(elf.Elf32_Dyn);

    var symtab_vaddr: u32 = 0;
    var strtab_vaddr: u32 = 0;
    var gnu_hash_vaddr: u32 = 0;
    var hash_vaddr: u32 = 0;
    for (0..dyn_count) |i| {
        switch (dyn[i].d_tag) {
            elf.DT_SYMTAB => symtab_vaddr = dyn[i].d_un.d_ptr,
            elf.DT_STRTAB => strtab_vaddr = dyn[i].d_un.d_ptr,
            elf.DT_GNU_HASH => gnu_hash_vaddr = dyn[i].d_un.d_ptr,
            elf.DT_HASH => hash_vaddr = dyn[i].d_un.d_ptr,
            else => {},
        }
    }
    if (symtab_vaddr == 0 or strtab_vaddr == 0) return error.BadDynamic;

    var nsyms: u32 = 0;
    if (hash_vaddr != 0) {
        const hash_off = elfVaddrToOffset32(inst, hash_vaddr) orelse return error.BadDynamic;
        const hash_ptr: [*]align(1) const u32 = @ptrFromInt(@intFromPtr(inst.ptr) + hash_off);
        nsyms = hash_ptr[1];
    } else if (gnu_hash_vaddr != 0) {
        const gnu_off = elfVaddrToOffset32(inst, gnu_hash_vaddr) orelse return error.BadDynamic;
        const gnu: [*]align(1) const u32 = @ptrFromInt(@intFromPtr(inst.ptr) + gnu_off);
        const nbuckets = gnu[0];
        const symoffset = gnu[1];
        const bloom_size = gnu[2];
        const bloom_end = @intFromPtr(gnu) + 16 + @as(usize, bloom_size) * @sizeOf(u32);
        const buckets: [*]align(1) const u32 = @ptrFromInt(bloom_end);
        const chains: [*]align(1) const u32 = @ptrFromInt(bloom_end + @as(usize, nbuckets) * @sizeOf(u32));

        var max_sym: u32 = 0;
        for (0..nbuckets) |i| {
            if (buckets[i] > max_sym) max_sym = buckets[i];
        }
        if (max_sym >= symoffset) {
            var chain_idx: usize = max_sym - symoffset;
            nsyms = max_sym + 1;
            while (chains[chain_idx] != 0) {
                chain_idx += 1;
                nsyms += 1;
            }
        } else {
            nsyms = symoffset;
        }
    }
    if (nsyms == 0) return error.BadDynamic;

    const symtab_off = elfVaddrToOffset32(inst, symtab_vaddr) orelse return error.BadDynamic;
    const strtab_off = elfVaddrToOffset32(inst, strtab_vaddr) orelse return error.BadDynamic;
    const symtab: [*]align(1) const elf.Elf32_Sym = @ptrFromInt(@intFromPtr(inst.ptr) + symtab_off);
    const strtab: [*]const u8 = @ptrFromInt(@intFromPtr(inst.ptr) + strtab_off);

    var go_off: ?usize = null;
    var end_off: ?usize = null;
    for (0..nsyms) |i| {
        const name: [*:0]const u8 = @ptrFromInt(@intFromPtr(strtab) + symtab[i].st_name);
        const name_slice = std.mem.sliceTo(name, 0);
        if (std.mem.eql(u8, name_slice, "go")) {
            go_off = elfVaddrToOffset32(inst, symtab[i].st_value) orelse return error.BadRva;
        } else if (std.mem.eql(u8, name_slice, "goEnd")) {
            end_off = elfVaddrToOffset32(inst, symtab[i].st_value) orelse return error.BadRva;
        }
    }

    const start = go_off orelse return error.MissingSymbol;
    const end = end_off orelse return error.MissingSymbol;
    if (end <= start or end > inst.len) return error.BadRange;
    return inst[start..end];
}

fn extractElf64(inst: []const u8) CarveError![]const u8 {
    if (inst.len < @sizeOf(elf.Elf64_Ehdr)) return error.Truncated;
    const eh: *align(1) const elf.Elf64_Ehdr = @ptrCast(inst.ptr);
    if (!std.mem.eql(u8, eh.e_ident[0..elf.SELFMAG], elf.ELFMAG)) return error.NotELF;
    if (eh.e_ident[elf.EI_CLASS] != elf.ELFCLASS64) return error.NotELF;

    const phdrs: [*]align(1) const elf.Elf64_Phdr = @ptrFromInt(@intFromPtr(inst.ptr) + @as(usize, @intCast(eh.e_phoff)));

    var dyn_offset: u64 = 0;
    var dyn_size: u64 = 0;
    for (0..eh.e_phnum) |i| {
        if (phdrs[i].p_type == elf.PT_DYNAMIC) {
            dyn_offset = phdrs[i].p_offset;
            dyn_size = phdrs[i].p_filesz;
            break;
        }
    }
    if (dyn_offset == 0) return error.BadDynamic;

    const dyn: [*]align(1) const elf.Elf64_Dyn = @ptrFromInt(@intFromPtr(inst.ptr) + @as(usize, @intCast(dyn_offset)));
    const dyn_count: usize = @intCast(dyn_size / @sizeOf(elf.Elf64_Dyn));

    var symtab_vaddr: u64 = 0;
    var strtab_vaddr: u64 = 0;
    var gnu_hash_vaddr: u64 = 0;
    var hash_vaddr: u64 = 0;
    for (0..dyn_count) |i| {
        switch (dyn[i].d_tag) {
            elf.DT_SYMTAB => symtab_vaddr = dyn[i].d_un.d_ptr,
            elf.DT_STRTAB => strtab_vaddr = dyn[i].d_un.d_ptr,
            elf.DT_GNU_HASH => gnu_hash_vaddr = dyn[i].d_un.d_ptr,
            elf.DT_HASH => hash_vaddr = dyn[i].d_un.d_ptr,
            else => {},
        }
    }
    if (symtab_vaddr == 0 or strtab_vaddr == 0) return error.BadDynamic;

    var nsyms: u32 = 0;
    if (hash_vaddr != 0) {
        const hash_off = elfVaddrToOffset(inst, hash_vaddr) orelse return error.BadDynamic;
        const hash_ptr: [*]align(1) const u32 = @ptrFromInt(@intFromPtr(inst.ptr) + hash_off);
        nsyms = hash_ptr[1]; // nchain
    } else if (gnu_hash_vaddr != 0) {
        const gnu_off = elfVaddrToOffset(inst, gnu_hash_vaddr) orelse return error.BadDynamic;
        const gnu: [*]align(1) const u32 = @ptrFromInt(@intFromPtr(inst.ptr) + gnu_off);
        const nbuckets = gnu[0];
        const symoffset = gnu[1];
        const bloom_size = gnu[2];
        const bloom_end = @intFromPtr(gnu) + 16 + @as(usize, bloom_size) * @sizeOf(u64);
        const buckets: [*]align(1) const u32 = @ptrFromInt(bloom_end);
        const chains: [*]align(1) const u32 = @ptrFromInt(bloom_end + @as(usize, nbuckets) * @sizeOf(u32));

        var max_sym: u32 = 0;
        for (0..nbuckets) |i| {
            if (buckets[i] > max_sym) max_sym = buckets[i];
        }
        if (max_sym >= symoffset) {
            var chain_idx: usize = max_sym - symoffset;
            nsyms = max_sym + 1;
            while (chains[chain_idx] != 0) {
                chain_idx += 1;
                nsyms += 1;
            }
        } else {
            nsyms = symoffset;
        }
    }
    if (nsyms == 0) return error.BadDynamic;

    const symtab_off = elfVaddrToOffset(inst, symtab_vaddr) orelse return error.BadDynamic;
    const strtab_off = elfVaddrToOffset(inst, strtab_vaddr) orelse return error.BadDynamic;
    const symtab: [*]align(1) const elf.Elf64_Sym = @ptrFromInt(@intFromPtr(inst.ptr) + symtab_off);
    const strtab: [*]const u8 = @ptrFromInt(@intFromPtr(inst.ptr) + strtab_off);

    var go_off: ?usize = null;
    var end_off: ?usize = null;
    for (0..nsyms) |i| {
        const name: [*:0]const u8 = @ptrFromInt(@intFromPtr(strtab) + symtab[i].st_name);
        const name_slice = std.mem.sliceTo(name, 0);
        if (std.mem.eql(u8, name_slice, "go")) {
            go_off = elfVaddrToOffset(inst, symtab[i].st_value) orelse return error.BadRva;
        } else if (std.mem.eql(u8, name_slice, "goEnd")) {
            end_off = elfVaddrToOffset(inst, symtab[i].st_value) orelse return error.BadRva;
        }
    }

    const start = go_off orelse return error.MissingSymbol;
    const end = end_off orelse return error.MissingSymbol;
    if (end <= start or end > inst.len) return error.BadRange;
    return inst[start..end];
}

fn elfVaddrToOffset(inst: []const u8, vaddr: u64) ?usize {
    const eh: *align(1) const elf.Elf64_Ehdr = @ptrCast(inst.ptr);
    const phdrs: [*]align(1) const elf.Elf64_Phdr = @ptrFromInt(@intFromPtr(inst.ptr) + @as(usize, @intCast(eh.e_phoff)));
    for (0..eh.e_phnum) |i| {
        const ph = phdrs[i];
        if (ph.p_type == elf.PT_LOAD and vaddr >= ph.p_vaddr and vaddr < ph.p_vaddr + ph.p_memsz) {
            return @intCast(vaddr - ph.p_vaddr + ph.p_offset);
        }
    }
    return null;
}

fn elfVaddrToOffset32(inst: []const u8, vaddr: u32) ?usize {
    const eh: *align(1) const elf.Elf32_Ehdr = @ptrCast(inst.ptr);
    const phdrs: [*]align(1) const elf.Elf32_Phdr = @ptrFromInt(@intFromPtr(inst.ptr) + eh.e_phoff);
    for (0..eh.e_phnum) |i| {
        const ph = phdrs[i];
        if (ph.p_type == elf.PT_LOAD and vaddr >= ph.p_vaddr and vaddr < ph.p_vaddr + ph.p_memsz) {
            return @intCast(vaddr - ph.p_vaddr + ph.p_offset);
        }
    }
    return null;
}
