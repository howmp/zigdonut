//! Locate `ntdll!LdrpHandleTlsData` in memory.
//!
//! Windows expects the image loader to have called LdrpHandleTlsData before
//! running TLS callbacks. The function is not exported, so the loaders scan
//! ntdll's code for the "LdrpHandleTlsData" string reference and the
//! surrounding SEH/unwind metadata. See docs/ldrp-scan.md for the annotated
//! disassembly this relies on.
//!
//! All helpers stay `inline`: the code is linked into the carved shellcode.

const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;
const st = @import("pe.zig");
const obf = @import("obf.zig");
const arm64reloc = @import("arm64reloc.zig");
const log = @import("log.zig");

pub const LoadLibraryA = *const fn (lpLibFileName: windows.LPCSTR) callconv(windows.WINAPI) windows.PVOID;

pub const not_found = std.math.maxInt(usize);

// `std.mem.indexOfPos` outlines `std.mem.eql` and LLVM places that copy after
// `goEnd`, so keep the search self-contained.
inline fn eqlBytes(a: []const u8, b: []const u8) bool {
    for (a, b) |ca, cb| {
        if (ca != cb) return false;
    }
    return true;
}

inline fn indexOfInt(comptime T: type, haystack: []const u8, start: usize, value: T) usize {
    const n = @sizeOf(T);
    if (haystack.len < n) return not_found;
    var i = start;
    const end = haystack.len - n;
    while (i <= end) : (i += 1) {
        const p: *align(1) const T = @ptrCast(&haystack[i]);
        if (p.* == value) return i;
    }
    return not_found;
}

inline fn indexOfEh4(memory: []const u8, filter_fn: u32) usize {
    if (memory.len < 12) return not_found;
    var i: usize = 0;
    const end = memory.len - 12;
    while (i <= end) : (i += 1) {
        const p: *align(1) const [3]u32 = @ptrCast(&memory[i]);
        if (p[0] == 0 and p[1] == 0xFFFFFFFE and p[2] == filter_fn) return i;
    }
    return not_found;
}

inline fn indexOfTwo(haystack: []const u8, start: usize, a: u8, b: u8) usize {
    if (haystack.len < 2) return not_found;
    var i = start;
    const end = haystack.len - 1;
    while (i < end) : (i += 1) {
        if (haystack[i] == a and haystack[i + 1] == b) return i;
    }
    return not_found;
}

inline fn lastIndexOfTwo(haystack: []const u8, a: u8, b: u8) usize {
    if (haystack.len < 2) return not_found;
    var i = haystack.len - 1;
    while (i > 0) : (i -= 1) {
        if (haystack[i - 1] == a and haystack[i] == b) return i - 1;
    }
    return not_found;
}

inline fn indexOfBytes(haystack: []const u8, start: usize, needle: []const u8) usize {
    if (needle.len > haystack.len) return not_found;
    var i = start;
    const end = haystack.len - needle.len;
    while (i <= end) : (i += 1) {
        if (eqlBytes(haystack[i..][0..needle.len], needle)) return i;
    }
    return not_found;
}

// x86: `mov eax,[ebp+ms_exc.exc_ptr]` starts two bytes before the EC 8B key.
const x86_filter_fn_prefix = 2;
// x86: the EH4 record fields start 12 bytes before the filter pointer.
const x86_eh4_record_prefix = 12;
// x86: the `push offset ...` prologue sits three bytes before the pointer.
const x86_push_offset_prefix = 3;
// x64: C_SCOPE_TABLE.Count is 12 bytes before the first entry.
const x64_scope_count_offset = 12;
// x64: the table starts 8 bytes before the filter reference.
const x64_scope_table_prefix = 8;
// x64: RUNTIME_FUNCTION.BeginAddress is 8 bytes before UnwindData.
const x64_runtime_begin_offset = 8;
// x64: start scanning for UNWIND_INFO at least this far before the table.
const x64_unwind_scan_prefix = 16;
// x64: the u16 at this offset distinguishes one vs two unwind codes.
const x64_unwind_code_count_offset = 10;
// x64: UNW_FLAG_EHANDLER in UNWIND_INFO.Flags.
const unw_flag_ehandler = 1;

pub inline fn find(loadLibraryA: LoadLibraryA) usize {
    const ntdll = loadLibraryA(obf.z("ntdll.dll"));
    if (@intFromPtr(ntdll) == 0) return not_found;
    const dos: *const st.IMAGE_DOS_HEADER = @ptrCast(@alignCast(ntdll));
    const nt: *const st.IMAGE_NT_HEADERS = @ptrFromInt(@intFromPtr(ntdll) + @as(usize, @as(u32, @bitCast(dos.e_lfanew))));

    const base: [*]const u8 = @ptrCast(ntdll);
    const memory = base[nt.OptionalHeader.BaseOfCode..nt.OptionalHeader.SizeOfImage];

    const strpos = indexOfBytes(memory, 0, obf.str("LdrpHandleTlsData"));
    if (strpos == not_found) return not_found;
    const strptr = @intFromPtr(memory.ptr) + strpos;
    log.print("[+]LdrpHandleTlsData string: 0x{X}", .{strptr});

    return switch (comptime builtin.cpu.arch) {
        .x86 => findX86(memory, strptr),
        .x86_64 => findX64(memory, nt, strptr),
        .aarch64 => findArm64(memory, nt, strptr),
        else => not_found,
    };
}

inline fn readU32(memory: []const u8, pos: usize) u32 {
    return @as(*align(1) const u32, @ptrCast(&memory[pos])).*;
}

inline fn arm64FunctionStart(nt: *const st.IMAGE_NT_HEADERS, code_addr: usize) usize {
    if (nt.OptionalHeader.NumberOfRvaAndSizes <= 3) return not_found;
    const dir = nt.OptionalHeader.DataDirectory[3];
    if (dir.VirtualAddress == 0 or dir.Size < 8) return not_found;

    const image_base = nt.OptionalHeader.ImageBase;
    if (code_addr < image_base) return not_found;
    const code_rva: u32 = @truncate(code_addr - image_base);
    const entries: [*]const u8 = @ptrFromInt(image_base + dir.VirtualAddress);
    const count = dir.Size / 8;
    var best: u32 = 0;
    var end: u32 = nt.OptionalHeader.SizeOfImage;
    var found = false;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const begin = @as(*align(1) const u32, @ptrCast(entries + i * 8)).*;
        if (begin > code_rva) {
            end = begin;
            break;
        }
        best = begin;
        found = true;
    }
    if (!found or best >= nt.OptionalHeader.SizeOfImage or code_rva >= end) return not_found;
    return @truncate(image_base + best);
}

inline fn arm64XdataOwner(memory: []const u8, nt: *const st.IMAGE_NT_HEADERS, filter_rva: u32) usize {
    if (nt.OptionalHeader.NumberOfRvaAndSizes <= 3) return not_found;
    const dir = nt.OptionalHeader.DataDirectory[3];
    if (dir.VirtualAddress == 0 or dir.Size < 8) return not_found;

    var ref_pos = indexOfInt(u32, memory, 0, filter_rva);
    while (ref_pos != not_found) {
        const ref_rva = nt.OptionalHeader.BaseOfCode + ref_pos;
        if (!(ref_rva >= dir.VirtualAddress and ref_rva - dir.VirtualAddress < dir.Size)) break;
        ref_pos = indexOfInt(u32, memory, ref_pos + 1, filter_rva);
    }
    if (ref_pos == not_found) return not_found;
    const ref_rva = nt.OptionalHeader.BaseOfCode + ref_pos;

    const image_base = nt.OptionalHeader.ImageBase;
    const entries: [*]const u8 = @ptrFromInt(image_base + dir.VirtualAddress);
    const count = dir.Size / 8;
    var best_begin: u32 = 0;
    var best_xdata: u32 = 0;
    var found = false;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const begin = @as(*align(1) const u32, @ptrCast(entries + i * 8)).*;
        const unwind = @as(*align(1) const u32, @ptrCast(entries + i * 8 + 4)).*;
        if ((unwind & 3) != 0) continue;
        const xdata_rva = unwind & ~@as(u32, 3);
        if (xdata_rva > ref_rva or xdata_rva <= best_xdata) continue;
        if (ref_rva - xdata_rva > 0x1000) continue;

        const xdata: [*]const u8 = @ptrFromInt(image_base + xdata_rva);
        const header = @as(*align(1) const u32, @ptrCast(xdata)).*;
        if ((header & (1 << 20)) == 0) continue;

        const extended = (header >> 22) != 0;
        const header_size: u32 = if (extended) 4 else 8;
        const epilog_count: u32 = if (extended) (header >> 22) & 0x1F else @as(*align(1) const u16, @ptrCast(xdata + 4)).*;
        const code_words: u32 = if (extended) (header >> 27) & 0x1F else (@as(*align(1) const u16, @ptrCast(xdata + 6)).*) >> 8;
        const has_single_epilog = (header & (1 << 21)) != 0;
        const handler_offset = header_size + (if (has_single_epilog) @as(u32, 0) else epilog_count * 4) + code_words * 4;
        if (handler_offset > ref_rva - xdata_rva) continue;
        if (xdata_rva + handler_offset + 4 > ref_rva) continue;

        best_begin = begin;
        best_xdata = xdata_rva;
        found = true;
    }
    if (!found or best_begin >= nt.OptionalHeader.SizeOfImage) return not_found;
    return @truncate(image_base + best_begin);
}

inline fn findArm64(memory: []const u8, nt: *const st.IMAGE_NT_HEADERS, strptr: usize) usize {
    var pos: usize = 0;
    while (pos + 8 <= memory.len) : (pos += 4) {
        const pc = @intFromPtr(memory.ptr) + pos;
        const insn = readU32(memory, pos);
        const adr = arm64reloc.adrTarget(insn, pc);
        if (adr != 0 and adr == strptr) {
            const filter = arm64FunctionStart(nt, pc);
            if (filter != not_found) {
                const filter_rva: u32 = @truncate(filter - nt.OptionalHeader.ImageBase);
                const owner = arm64XdataOwner(memory, nt, filter_rva);
                if (owner != not_found) {
                    log.print("[+]arm64 TLS fn via ADR: 0x{X}", .{owner});
                    return owner;
                }
            }
        }

        const page = arm64reloc.adrpPage(insn, pc);
        if (page == 0) continue;
        const add = readU32(memory, pos + 4);
        const reg = insn & 0x1F;
        if (reg != ((add >> 5) & 0x1F)) continue;
        const target = arm64reloc.addLo12Target(add, page);
        if (target == 0 or target != strptr) continue;

        const filter = arm64FunctionStart(nt, pc);
        if (filter == not_found) continue;
        const filter_rva: u32 = @truncate(filter - nt.OptionalHeader.ImageBase);
        const owner = arm64XdataOwner(memory, nt, filter_rva);
        if (owner != not_found) {
            log.print("[+]arm64 TLS fn via ADRP/xdata: 0x{X}", .{owner});
            return owner;
        }
    }
    return not_found;
}

inline fn findX86(memory: []const u8, strptr: usize) usize {
    const str_ref = indexOfInt(u32, memory, 0, @intCast(strptr));
    if (str_ref == not_found) return not_found;

    const filter_pos = lastIndexOfTwo(memory[0..str_ref], 0xEC, 0x8B);
    if (filter_pos == not_found) return not_found;
    const filter_fn = @intFromPtr(memory.ptr) + filter_pos - x86_filter_fn_prefix;

    const record_pos = indexOfEh4(memory, @intCast(filter_fn));
    if (record_pos == not_found) return not_found;
    const scope_table = @intFromPtr(memory.ptr) + record_pos - x86_eh4_record_prefix;

    const push_ref = indexOfInt(u32, memory, 0, @intCast(scope_table));
    if (push_ref == not_found) return not_found;
    return @intFromPtr(memory.ptr) + push_ref - x86_push_offset_prefix;
}

inline fn findX64(memory: []const u8, nt: *const st.IMAGE_NT_HEADERS, strptr: usize) usize {
    // 1. `lea rdx, [rip+disp]` pointing at the string.
    var pos: usize = 0;
    while (true) {
        pos = indexOfTwo(memory, pos, 0x48, 0x8D);
        if (pos == not_found) return not_found;
        const displacement = @as(*align(1) const i32, @ptrCast(&memory[pos + 3])).*;
        const expected: i32 = @truncate(@as(isize, @bitCast(strptr -% (@intFromPtr(memory.ptr) + pos + 7))));
        if (displacement == expected) break;
        pos += 7;
    }

    // 2. Walk back to `push rbp` to get the filter's RVA.
    const filter_pos = lastIndexOfTwo(memory[0..pos], 0x40, 0x55);
    if (filter_pos == not_found) return not_found;
    const filter_rva: u32 = @truncate(@intFromPtr(memory.ptr) + filter_pos - nt.OptionalHeader.ImageBase);

    // 3. C_SCOPE_TABLE: count == 1 followed by a reference to the filter.
    var scope_table: usize = undefined;
    pos = 0;
    while (true) {
        pos = indexOfInt(u32, memory, pos, filter_rva);
        if (pos == not_found) return not_found;
        if (@as(*align(1) const u32, @ptrCast(&memory[pos - x64_scope_count_offset])).* == 1) {
            scope_table = @intFromPtr(memory.ptr) + pos - x64_scope_table_prefix;
            break;
        }
        pos += 4;
    }

    // 4. Find the UNWIND_INFO that owns the scope table.
    var hdr: [*]const u32 = @ptrFromInt(scope_table - x64_unwind_scan_prefix);
    var want_count: u8 = 2;
    const count_tail: *align(1) const u16 = @ptrFromInt(scope_table - x64_unwind_code_count_offset);
    if (count_tail.* == 0) want_count = 1;
    while (true) {
        const info: st.UNWIND_INFO_HDR = @bitCast(hdr[0]);
        if (info.Version == 1 and (info.Flags & unw_flag_ehandler) == unw_flag_ehandler and
            info.CntUnwindCodes == want_count) break;
        if (@intFromPtr(hdr) <= @intFromPtr(memory.ptr)) return not_found;
        hdr -= 1;
        want_count += 2;
    }

    // 5. RUNTIME_FUNCTION.BeginAddress is the function RVA.
    const hdr_rva: u32 = @truncate(@intFromPtr(hdr) - nt.OptionalHeader.ImageBase);
    pos = indexOfInt(u32, memory, 0, hdr_rva);
    if (pos == not_found) return not_found;
    const fn_rva = @as(*align(1) const u32, @ptrCast(&memory[pos - x64_runtime_begin_offset])).*;
    return fn_rva + nt.OptionalHeader.ImageBase;
}
