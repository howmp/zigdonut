//! Static checks for shellcode carved out of a PE DLL via the `go`/`goEnd`
//! exports:
//!
//!   * the carved range must equal the executable source segment in `.sc`;
//!   * no base relocation may target the carved range;
//!   * no direct call/jump inside the carved range may target code outside it;
//!   * no absolute pointer into the source image may sit inside the carved
//!     range and point outside of it (a stale `.rdata` reference);
//!   * no `chkstk` helper may be imported.
//!
//! Usage:
//!   check_shellcode [--no-abs-scan] <dll> <sc> [<dll> <sc> ...]

const std = @import("std");
const builtin = @import("builtin");
const loader_meta = @import("loader_meta");

const allocator = std.heap.page_allocator;

fn rd16(p: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, p[off..][0..2], .little);
}

fn rd32(p: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, p[off..][0..4], .little);
}

fn rd64(p: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, p[off..][0..8], .little);
}

const Section = struct {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
};

const Pe = struct {
    data: []const u8,
    is64: bool,
    is_arm64: bool,
    image_base: u64,
    size_image: u32,
    size_headers: u32,
    dd_off: usize,
    sh_off: usize,
    num_sections: u16,
    ndirs: u32,
};

const PeError = error{
    NotPe,
    InvalidPe,
    MissingExport,
    TruncatedRelocations,
};

fn parsePe(data: []const u8) PeError!Pe {
    if (data.len < 0x40) return error.NotPe;
    if (rd16(data, 0) != 0x5A4D) return error.NotPe;

    const nt: usize = rd32(data, 0x3C);
    if (nt + 24 > data.len) return error.InvalidPe;
    if (rd32(data, nt) != 0x00004550) return error.InvalidPe;

    const num_sections = rd16(data, nt + 6);
    const machine = rd16(data, nt + 4);
    const size_optional = rd16(data, nt + 20);
    const opt = nt + 24;
    if (opt + 2 > data.len) return error.InvalidPe;

    const magic = rd16(data, opt);
    const is64 = magic == 0x20B;
    if (!is64 and magic != 0x10B) return error.InvalidPe;

    const dd_off = opt + if (is64) @as(usize, 112) else 96;
    const ndirs_off = opt + if (is64) @as(usize, 108) else 92;
    if (ndirs_off + 4 > data.len) return error.InvalidPe;
    const ndirs = rd32(data, ndirs_off);
    if (ndirs > 0 and dd_off + @as(usize, ndirs) * 8 > data.len) return error.InvalidPe;

    return .{
        .data = data,
        .is64 = is64,
        .is_arm64 = machine == 0xAA64,
        .image_base = if (is64) rd64(data, opt + 24) else rd32(data, opt + 28),
        .size_image = rd32(data, opt + 56),
        .size_headers = rd32(data, opt + 60),
        .dd_off = dd_off,
        .sh_off = opt + size_optional,
        .num_sections = num_sections,
        .ndirs = ndirs,
    };
}

fn dataDirectory(pe: Pe, index: usize) ?struct { rva: u32, size: u32 } {
    if (index >= pe.ndirs) return null;
    const off = pe.dd_off + index * 8;
    if (off + 8 > pe.data.len) return null;
    return .{ .rva = rd32(pe.data, off), .size = rd32(pe.data, off + 4) };
}

fn sectionAt(pe: Pe, index: usize) PeError!Section {
    const off = pe.sh_off + index * 40;
    if (off + 40 > pe.data.len) return error.InvalidPe;
    return .{
        .virtual_size = rd32(pe.data, off + 8),
        .virtual_address = rd32(pe.data, off + 12),
        .raw_size = rd32(pe.data, off + 16),
        .raw_ptr = rd32(pe.data, off + 20),
    };
}

fn rvaToOffset(pe: Pe, rva: u32) ?usize {
    if (rva < pe.size_headers) {
        if (rva < pe.data.len) return rva;
        return null;
    }

    var i: usize = 0;
    while (i < pe.num_sections) : (i += 1) {
        const sh = sectionAt(pe, i) catch return null;
        const span: u64 = if (sh.virtual_size > sh.raw_size) sh.virtual_size else sh.raw_size;
        if (rva >= sh.virtual_address) {
            const delta: u64 = @as(u64, rva) - sh.virtual_address;
            if (delta >= span) continue;
            if (delta >= sh.raw_size) return null;
            const off: u64 = @as(u64, sh.raw_ptr) + delta;
            if (off >= pe.data.len) return null;
            return @intCast(off);
        }
    }
    return null;
}

fn exportRva(pe: Pe, name: []const u8) PeError!u32 {
    const dir = dataDirectory(pe, 0) orelse return error.MissingExport;
    if (dir.rva == 0) return error.MissingExport;
    const exp_off = rvaToOffset(pe, dir.rva) orelse return error.MissingExport;
    if (exp_off + 40 > pe.data.len) return error.MissingExport;

    const num_funcs = rd32(pe.data, exp_off + 20);
    const num_names: usize = rd32(pe.data, exp_off + 24);
    const funcs_rva = rd32(pe.data, exp_off + 28);
    const names_rva = rd32(pe.data, exp_off + 32);
    const ords_rva = rd32(pe.data, exp_off + 36);

    const funcs_off = rvaToOffset(pe, funcs_rva) orelse return error.MissingExport;
    const names_off = rvaToOffset(pe, names_rva) orelse return error.MissingExport;
    const ords_off = rvaToOffset(pe, ords_rva) orelse return error.MissingExport;

    var i: usize = 0;
    while (i < num_names) : (i += 1) {
        if (names_off + i * 4 + 4 > pe.data.len) return error.MissingExport;
        const name_rva = rd32(pe.data, names_off + i * 4);
        const name_off = rvaToOffset(pe, name_rva) orelse continue;
        if (name_off >= pe.data.len) continue;
        const found = std.mem.sliceTo(pe.data[name_off..], 0);
        if (!std.mem.eql(u8, found, name)) continue;

        if (ords_off + i * 2 + 2 > pe.data.len) return error.MissingExport;
        const ordinal = rd16(pe.data, ords_off + i * 2);
        if (@as(u32, ordinal) >= num_funcs) return error.MissingExport;
        if (funcs_off + @as(usize, ordinal) * 4 + 4 > pe.data.len) return error.MissingExport;
        return rd32(pe.data, funcs_off + @as(usize, ordinal) * 4);
    }
    return error.MissingExport;
}

fn checkRelocations(pe: Pe, go_rva: u32, end_rva: u32, dll_path: []const u8) !void {
    const dir = dataDirectory(pe, 5) orelse return;
    if (dir.rva == 0 or dir.size == 0) return;

    const start = rvaToOffset(pe, dir.rva) orelse return error.TruncatedRelocations;
    const end = @min(pe.data.len, start + @as(usize, dir.size));

    var pos = start;
    while (pos + 8 <= end) {
        const block_rva = rd32(pe.data, pos);
        const block_size: usize = rd32(pe.data, pos + 4);
        if (block_size < 8) break;
        const block_end = @min(end, pos + block_size);
        if (block_end < pos + 8) break;

        const entries = (block_end - pos - 8) / 2;
        var i: usize = 0;
        while (i < entries) : (i += 1) {
            const entry = rd16(pe.data, pos + 8 + i * 2);
            const typ = entry >> 12;
            if (typ == 0) continue;
            const target = block_rva + (entry & 0x0FFF);
            if (target >= go_rva and target < end_rva) {
                std.debug.print(
                    "FAIL: {s}: relocation target 0x{X} is inside carved range 0x{X}..0x{X}\n",
                    .{ dll_path, target, go_rva, end_rva },
                );
                return error.RelocationInShellcode;
            }
        }
        pos = block_end;
    }
}

fn checkAbsolutePointers(pe: Pe, go_rva: u32, end_rva: u32, sc: []const u8, dll_path: []const u8) !void {
    var off: usize = 0;
    const step: usize = if (pe.is_arm64) 4 else 1;
    while (off + 4 <= sc.len) : (off += step) {
        var value: u64 = rd32(sc, off);
        if (pe.is64) {
            if (off + 8 > sc.len) break;
            value = rd64(sc, off);
        }

        if (value < pe.image_base) continue;
        const rva64 = value - pe.image_base;
        if (rva64 >= pe.size_image) continue;
        const rva: u32 = @intCast(rva64);
        if (rva >= go_rva and rva < end_rva) continue;

        std.debug.print(
            "FAIL: {s}: absolute pointer 0x{X} at shellcode offset 0x{X} points outside carved range (rva 0x{X})\n",
            .{ dll_path, value, off, rva },
        );
        return error.AbsolutePointerOutside;
    }
}

/// Optional disassembly check for RIP-relative references that point outside
/// the carved range. Absolute references are covered by checkAbsolutePointers;
/// this catches `lea rcx, [rip+disp]` style `.rdata` references.
fn checkRipRelative(pe: Pe, go_rva: u32, end_rva: u32, dll_path: []const u8) !void {
    if (pe.is_arm64) return;
    if (builtin.os.tag != .linux) return;

    var child = std.process.Child.init(&.{ "objdump", "-d", dll_path }, allocator);
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Ignore;
    child.spawn() catch return; // objdump unavailable: optional check

    const output = child.stdout.?.readToEndAlloc(allocator, 64 * 1024 * 1024) catch {
        _ = child.kill() catch {};
        return;
    };
    defer allocator.free(output);

    const term = child.wait() catch return;
    if (term != .Exited or term.Exited != 0) return;

    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const addr_text = std.mem.trim(u8, line[0..colon], " \t\r");
        const instr_addr = std.fmt.parseInt(u64, addr_text, 16) catch continue;

        if (instr_addr < pe.image_base) continue;
        const instr_rva64 = instr_addr - pe.image_base;
        if (instr_rva64 >= pe.size_image) continue;
        const instr_rva: u32 = @intCast(instr_rva64);
        if (instr_rva < go_rva or instr_rva >= end_rva) continue;

        const hash = std.mem.indexOf(u8, line, "# 0x") orelse continue;
        const rest = line[hash + 4 ..];
        const end = std.mem.indexOfAny(u8, rest, " \t\r") orelse rest.len;
        const target = std.fmt.parseInt(u64, rest[0..end], 16) catch continue;
        if (target < pe.image_base) continue;
        const target_rva64 = target - pe.image_base;
        if (target_rva64 >= pe.size_image) continue;
        const target_rva: u32 = @intCast(target_rva64);
        if (target_rva >= go_rva and target_rva < end_rva) continue;

        std.debug.print(
            "FAIL: {s}: RIP-relative reference at rva 0x{X} points outside carved range (rva 0x{X})\n",
            .{ dll_path, instr_rva, target_rva },
        );
        return error.RipRelativeOutside;
    }
}

/// Direct relative `call` (E8) / `jmp` (E9) / short `jmp` (EB) targets inside
/// the carved range must stay inside it. An out-of-line helper emitted after
/// goEnd (for example a non-inlined rd32) would be silently dropped from the
/// shellcode and crash at runtime.
fn checkDirectBranches(pe: Pe, go_rva: u32, end_rva: u32, sc: []const u8, dll_path: []const u8) !void {
    if (pe.is_arm64) return checkArm64Branches(pe, go_rva, end_rva, sc, dll_path);

    var off: usize = 0;
    while (off < sc.len) : (off += 1) {
        const insn_rva = go_rva + @as(u32, @intCast(off));
        const op = sc[off];
        if (op != 0xE8 and op != 0xE9 and op != 0xEB) continue;
        // Code bytes are dense enough that a data byte can look like an
        // opcode. Only follow targets that land inside the image.
        var target_rva: i64 = 0;
        if (op == 0xEB) {
            if (off + 2 > sc.len) continue;
            const rel: i8 = @bitCast(sc[off + 1]);
            target_rva = @as(i64, insn_rva) + 2 + rel;
        } else {
            if (off + 5 > sc.len) continue;
            const rel = rd32(sc, off + 1);
            target_rva = @as(i64, insn_rva) + 5 + @as(i32, @bitCast(rel));
        }
        if (target_rva <= 0) continue;
        const target: u32 = @intCast(target_rva);
        if (target < go_rva or target >= end_rva) {
            if (target >= pe.size_image) continue;
            std.debug.print(
                "FAIL: {s}: direct branch at rva 0x{X} targets 0x{X}, outside carved range 0x{X}..0x{X}\n",
                .{ dll_path, insn_rva, target, go_rva, end_rva },
            );
            return error.BranchOutside;
        }
    }
}

inline fn signExtend(value: u32, bits: u5) i64 {
    const shift: u5 = @intCast(32 - @as(u6, bits));
    return @as(i64, @as(i32, @bitCast(value << shift))) >> shift;
}

fn checkArm64Branches(pe: Pe, go_rva: u32, end_rva: u32, sc: []const u8, dll_path: []const u8) !void {
    var off: usize = 0;
    while (off + 4 <= sc.len) : (off += 4) {
        const insn = rd32(sc, off);
        const insn_rva = @as(i64, go_rva) + @as(i64, @intCast(off));
        if ((insn & 0x9F00_0000) == 0x9000_0000 and off + 8 <= sc.len) {
            const add = rd32(sc, off + 4);
            const reg = insn & 0x1F;
            if (reg == ((add >> 5) & 0x1F) and (add & 0x7F80_0000) == 0x1100_0000) {
                const imm21 = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3);
                const page = (insn_rva & ~@as(i64, 0xFFF)) + (signExtend(imm21, 21) << 12);
                const add_imm: i64 = (add >> 10) & 0xFFF;
                const target = page + (if ((add & (1 << 22)) != 0) add_imm << 12 else add_imm);
                if (target >= 0 and target < pe.size_image) {
                    const target_rva: u32 = @intCast(target);
                    if (target_rva < go_rva or target_rva >= end_rva) {
                        std.debug.print(
                            "FAIL: {s}: ARM64 ADRP+ADD at rva 0x{X} targets 0x{X}, outside carved range 0x{X}..0x{X}\n",
                            .{ dll_path, @as(u32, @intCast(insn_rva)), target_rva, go_rva, end_rva },
                        );
                        return error.BranchOutside;
                    }
                }
                off += 4;
                continue;
            }
        }
        var delta: i64 = 0;
        if ((insn & 0x7C00_0000) == 0x1400_0000) {
            delta = signExtend(insn & 0x03FF_FFFF, 26) << 2;
        } else if ((insn & 0xFF00_0010) == 0x5400_0000) {
            delta = signExtend((insn >> 5) & 0x7FFFF, 19) << 2;
        } else if ((insn & 0x7E00_0000) == 0x3400_0000 or
            (insn & 0x7E00_0000) == 0x3600_0000)
        {
            const bits: u5 = if ((insn & 0x7E00_0000) == 0x3400_0000) 19 else 14;
            delta = signExtend((insn >> 5) & ((@as(u32, 1) << bits) - 1), bits) << 2;
        } else if ((insn & 0x9F00_0000) == 0x1000_0000) {
            const imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3);
            delta = signExtend(imm, 21);
        } else {
            continue;
        }

        const target = insn_rva + delta;
        if (target < 0 or target >= pe.size_image) continue;
        const target_rva: u32 = @intCast(target);
        if (target_rva >= go_rva and target_rva < end_rva) continue;

        std.debug.print(
            "FAIL: {s}: ARM64 PC-relative branch/reference at rva 0x{X} targets 0x{X}, outside carved range 0x{X}..0x{X}\n",
            .{ dll_path, @as(u32, @intCast(insn_rva)), target_rva, go_rva, end_rva },
        );
        return error.BranchOutside;
    }
}

fn checkChkstk(pe: Pe, dll_path: []const u8) !void {
    if (std.mem.indexOf(u8, pe.data, "chkstk") != null) {
        std.debug.print("FAIL: {s}: imports or references __chkstk\n", .{dll_path});
        return error.Chkstk;
    }
}

fn checkOne(dll_path: []const u8, sc_path: []const u8, abs_scan: bool) !void {
    const dll = try std.fs.cwd().readFileAlloc(allocator, dll_path, 1 << 30);
    defer allocator.free(dll);
    const artifact = try std.fs.cwd().readFileAlloc(allocator, sc_path, 1 << 30);
    defer allocator.free(artifact);
    const bundle = loader_meta.splitBundle(artifact) catch |err| {
        std.debug.print("FAIL: {s}: invalid loader bundle: {s}\n", .{ sc_path, @errorName(err) });
        return err;
    };
    const sc = bundle.source;

    const pe = try parsePe(dll);
    const go_rva = try exportRva(pe, "go");
    const end_rva = try exportRva(pe, "goEnd");
    if (end_rva <= go_rva) {
        std.debug.print("FAIL: {s}: goEnd (0x{X}) <= go (0x{X})\n", .{ dll_path, end_rva, go_rva });
        return error.BadExports;
    }

    const go_off = rvaToOffset(pe, go_rva) orelse return error.BadExports;
    const end_off = rvaToOffset(pe, end_rva) orelse return error.BadExports;
    if (end_off > dll.len or go_off >= end_off) return error.BadExports;
    const carved = dll[go_off..end_off];
    if (!std.mem.eql(u8, carved, sc)) {
        std.debug.print(
            "FAIL: {s}: carved 0x{X} bytes do not match {s} (carved {d}, file {d})\n",
            .{ dll_path, carved.len, sc_path, carved.len, sc.len },
        );
        return error.CarveMismatch;
    }

    try checkRelocations(pe, go_rva, end_rva, dll_path);
    try checkDirectBranches(pe, go_rva, end_rva, carved, dll_path);
    if (abs_scan) try checkAbsolutePointers(pe, go_rva, end_rva, carved, dll_path);
    try checkRipRelative(pe, go_rva, end_rva, dll_path);
    try checkChkstk(pe, dll_path);

    std.debug.print(
        "ok {s} -> {s} go=0x{X} goEnd=0x{X} size={d}\n",
        .{ std.fs.path.basename(dll_path), std.fs.path.basename(sc_path), go_rva, end_rva, carved.len },
    );
    if (carved.len > 16 * 1024) {
        std.debug.print("warn: {s}: shellcode is larger than 16 KiB ({d} bytes)\n", .{ dll_path, carved.len });
    }
}

pub fn main() !void {
    const argv = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, argv);

    var abs_scan = true;
    var i: usize = 1;
    while (i < argv.len) {
        if (std.mem.eql(u8, argv[i], "--no-abs-scan")) {
            abs_scan = false;
            i += 1;
            continue;
        }
        if (i + 1 >= argv.len) {
            std.debug.print("usage: check_shellcode [--no-abs-scan] <dll> <sc> [...]\n", .{});
            std.process.exit(2);
        }
        checkOne(argv[i], argv[i + 1], abs_scan) catch |err| {
            std.debug.print("check_shellcode: {s}: {s}\n", .{ argv[i], @errorName(err) });
            std.process.exit(1);
        };
        i += 2;
    }
}
