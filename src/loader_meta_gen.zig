//! Build-time loader metadata extraction.
//!
//! objdump is intentionally used only while building zigdonut. The generated
//! metadata is bundled into each `.sc` loader artifact, so the generator has
//! no external disassembler dependency.

const std = @import("std");
const meta = @import("loader_meta.zig");

const ParsedInstruction = struct {
    addr: u64,
    bytes: []u8,
    text: []u8,
};

const BranchEncoding = struct {
    field_offset: u8,
    width: u8,
    kind: u8,
};

pub const Error = error{
    ObjdumpFailed,
    ObjdumpMissing,
    ParseFailed,
    ShellcodeNotFound,
    ShellcodeAmbiguous,
    ShellcodeNotInstructionAligned,
    UnsupportedInstruction,
    UnsupportedRelativeMemoryReference,
    BranchTargetMissing,
    TooLarge,
};

pub fn unsupported(allocator: std.mem.Allocator, arch: meta.Arch, source: []const u8) ![]u8 {
    return writeMetadata(allocator, arch, 0, source, &.{}, &.{});
}

pub fn generate(
    allocator: std.mem.Allocator,
    object_path: []const u8,
    source: []const u8,
    arch: meta.Arch,
) ![]u8 {
    if (arch == .none) return unsupported(allocator, arch, source);

    const output = try runObjdump(allocator, object_path);
    defer allocator.free(output);

    var instructions = try parseObjdump(allocator, output);
    defer {
        for (instructions.items) |insn| {
            allocator.free(insn.bytes);
            allocator.free(insn.text);
        }
        instructions.deinit();
    }

    var match_start: usize = 0;
    var found = false;
    for (0..instructions.items.len) |i| {
        if (matchesAt(instructions.items, i, source)) {
            match_start = i;
            found = true;
            break;
        }
    }
    if (!found) return error.ShellcodeNotFound;

    const parsed = instructions.items;
    var consumed: usize = 0;
    var i = match_start;
    while (consumed < source.len) : (i += 1) {
        if (i >= parsed.len) return error.ShellcodeNotInstructionAligned;
        consumed += parsed[i].bytes.len;
    }
    if (consumed != source.len) return error.ShellcodeNotInstructionAligned;

    var insns = std.ArrayList(meta.Instruction).init(allocator);
    defer insns.deinit();
    var branches = std.ArrayList(meta.Branch).init(allocator);
    defer branches.deinit();

    var offset: u32 = 0;
    var has_rel8 = false;
    var flags_pc_relative = false;
    i = match_start;
    while (offset < source.len) : (i += 1) {
        const insn = parsed[i];
        if ((arch == .x86 or arch == .x64) and (std.mem.indexOf(u8, insn.text, "[rip") != null or
            std.mem.indexOf(u8, insn.text, "[eip") != null))
        {
            return error.UnsupportedRelativeMemoryReference;
        }
        if (std.mem.indexOf(u8, insn.text, "(bad)") != null or
            std.mem.indexOf(u8, insn.text, "???") != null or
            std.mem.indexOf(u8, insn.text, ".word") != null or
            std.mem.indexOf(u8, insn.text, ".byte") != null)
        {
            return error.UnsupportedInstruction;
        }
        if (insn.bytes.len > std.math.maxInt(u16)) return error.TooLarge;
        if (!validInstructionLength(arch, insn.bytes.len)) return error.UnsupportedInstruction;

        const branch = branchEncoding(insn.bytes, arch);
        const insn_index: u32 = @intCast(insns.items.len);
        try insns.append(.{
            .offset = offset,
            .len = @intCast(insn.bytes.len),
            .flags = instructionFlags(insn.text, insn.bytes, branch, arch),
        });

        if (branch) |encoding| {
            const target = branchTarget(insn.addr, insn.bytes, encoding, arch);
            if (encoding.width == 1) has_rel8 = true;
            if (!meta.isControlBranch(encoding.kind)) flags_pc_relative = true;

            const source_start: i64 = @intCast(parsed[match_start].addr);
            const source_end = source_start + @as(i64, @intCast(source.len));
            if (target < source_start or target > source_end) {
                if (meta.isControlBranch(encoding.kind)) return error.BranchTargetMissing;
            } else {
                const target_offset: u32 = @intCast(target - source_start);
                try branches.append(.{
                    .instruction_index = insn_index,
                    .target_offset = target_offset,
                    .field_offset = encoding.field_offset,
                    .width = encoding.width,
                    .kind = encoding.kind,
                });
            }
        }

        offset += @intCast(insn.bytes.len);
    }

    if (!allControlBranchTargetsAreInstructions(insns.items, branches.items, source.len)) {
        return error.BranchTargetMissing;
    }

    var flags: u8 = meta.flags_supported;
    if (has_rel8) flags |= meta.flags_has_rel8;
    if (flags_pc_relative) flags |= meta.flags_has_pc_relative;
    return writeMetadata(allocator, arch, flags, source, insns.items, branches.items);
}

fn runObjdump(allocator: std.mem.Allocator, object_path: []const u8) ![]u8 {
    if (std.process.getEnvVarOwned(allocator, "ZIGDONUT_OBJDUMP")) |program| {
        defer allocator.free(program);
        return runDisassembler(allocator, program, object_path);
    } else |_| {}

    return runDisassembler(allocator, "objdump", object_path) catch |err| switch (err) {
        error.ObjdumpMissing, error.ObjdumpFailed => runDisassembler(allocator, "llvm-objdump", object_path),
        else => err,
    };
}

fn runDisassembler(allocator: std.mem.Allocator, program: []const u8, object_path: []const u8) ![]u8 {
    var child = std.process.Child.init(&.{ program, "-d", "-Mintel", object_path }, allocator);
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Ignore;
    child.spawn() catch |err| switch (err) {
        error.FileNotFound => return error.ObjdumpMissing,
        else => return err,
    };

    const stdout = child.stdout.?.readToEndAlloc(allocator, 64 * 1024 * 1024) catch |err| {
        _ = child.kill() catch {};
        return err;
    };
    const term = child.wait() catch |err| {
        allocator.free(stdout);
        return err;
    };
    if (term != .Exited or term.Exited != 0) {
        allocator.free(stdout);
        return error.ObjdumpFailed;
    }
    return stdout;
}

fn parseObjdump(allocator: std.mem.Allocator, output: []const u8) !std.ArrayList(ParsedInstruction) {
    var instructions = std.ArrayList(ParsedInstruction).init(allocator);
    errdefer {
        for (instructions.items) |insn| {
            allocator.free(insn.bytes);
            allocator.free(insn.text);
        }
        instructions.deinit();
    }

    var pending_bytes = std.ArrayList(u8).init(allocator);
    defer pending_bytes.deinit();
    var pending_text = std.ArrayList(u8).init(allocator);
    defer pending_text.deinit();
    var pending_addr: ?u64 = null;

    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const addr_text = std.mem.trim(u8, line[0..colon], " \t");
        const addr = std.fmt.parseInt(u64, addr_text, 16) catch continue;
        const rest = line[colon + 1 ..];

        var bytes = std.ArrayList(u8).init(allocator);
        defer bytes.deinit();
        var text = std.ArrayList(u8).init(allocator);
        defer text.deinit();
        var saw_text = false;
        var tokens = std.mem.tokenizeAny(u8, rest, " \t\r");
        while (tokens.next()) |tok| {
            if (!saw_text) {
                if (try appendHexBytes(&bytes, tok)) {
                    continue;
                }
                saw_text = true;
            }
            if (text.items.len != 0) try text.append(' ');
            try text.appendSlice(tok);
        }
        if (bytes.items.len == 0) continue;

        if (saw_text) {
            try flushPending(allocator, &instructions, &pending_bytes, &pending_text, &pending_addr);
            pending_addr = addr;
            try pending_bytes.appendSlice(bytes.items);
            try pending_text.appendSlice(text.items);
        } else {
            if (pending_addr == null) continue;
            try pending_bytes.appendSlice(bytes.items);
        }
    }
    try flushPending(allocator, &instructions, &pending_bytes, &pending_text, &pending_addr);
    return instructions;
}

fn flushPending(
    allocator: std.mem.Allocator,
    instructions: *std.ArrayList(ParsedInstruction),
    pending_bytes: *std.ArrayList(u8),
    pending_text: *std.ArrayList(u8),
    pending_addr: *?u64,
) !void {
    const addr = pending_addr.* orelse return;
    if (pending_bytes.items.len == 0) return;
    try instructions.append(.{
        .addr = addr,
        .bytes = try allocator.dupe(u8, pending_bytes.items),
        .text = try allocator.dupe(u8, pending_text.items),
    });
    pending_bytes.clearRetainingCapacity();
    pending_text.clearRetainingCapacity();
    pending_addr.* = null;
}

fn appendHexBytes(bytes: *std.ArrayList(u8), tok: []const u8) !bool {
    if (tok.len < 2 or tok.len % 2 != 0) return false;
    for (tok) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    // Fixed-width ARM/RISC-V objdump output prints the encoded word in
    // big-endian text order even for little-endian targets.
    var i = tok.len;
    while (i > 0) {
        i -= 2;
        try bytes.append(try std.fmt.parseInt(u8, tok[i..][0..2], 16));
    }
    return true;
}

fn matchesAt(instructions: []const ParsedInstruction, start: usize, source: []const u8) bool {
    var source_off: usize = 0;
    var i = start;
    var expected_addr = instructions[start].addr;
    while (source_off < source.len) : (i += 1) {
        if (i >= instructions.len) return false;
        const insn = instructions[i];
        if (insn.addr != expected_addr) return false;
        if (source_off + insn.bytes.len > source.len) return false;
        if (!std.mem.eql(u8, source[source_off .. source_off + insn.bytes.len], insn.bytes)) return false;
        source_off += insn.bytes.len;
        expected_addr +%= insn.bytes.len;
    }
    return true;
}

fn validInstructionLength(arch: meta.Arch, len: usize) bool {
    return switch (arch) {
        .x86, .x64 => len != 0,
        .arm64 => len == 4,
        .riscv64 => len == 2 or len == 4,
        .none => false,
    };
}

fn branchEncoding(bytes: []const u8, arch: meta.Arch) ?BranchEncoding {
    return switch (arch) {
        .x86 => branchEncodingX86(bytes, false),
        .x64 => branchEncodingX86(bytes, true),
        .arm64 => branchEncodingArm64(bytes),
        .riscv64 => branchEncodingRiscv64(bytes),
        .none => null,
    };
}

fn branchEncodingX86(bytes: []const u8, is64: bool) ?BranchEncoding {
    var op_off: usize = 0;
    while (op_off < bytes.len) : (op_off += 1) {
        const b = bytes[op_off];
        if (b == 0x66 or b == 0x67 or b == 0xF0 or b == 0xF2 or b == 0xF3 or
            b == 0x2E or b == 0x36 or b == 0x3E or b == 0x26 or b == 0x64 or b == 0x65)
        {
            continue;
        }
        if (is64 and b >= 0x40 and b <= 0x4F) continue;
        break;
    }
    if (op_off >= bytes.len) return null;

    const op = bytes[op_off];
    if (op == 0xE8 or op == 0xE9) {
        if (op_off + 5 > bytes.len) return null;
        return .{ .field_offset = @intCast(op_off + 1), .width = 4, .kind = if (op == 0xE8) 3 else 2 };
    }
    if (op == 0xEB or (op >= 0x70 and op <= 0x7F) or (op >= 0xE0 and op <= 0xE3)) {
        if (op_off + 2 > bytes.len) return null;
        return .{ .field_offset = @intCast(op_off + 1), .width = 1, .kind = if (op == 0xEB) 2 else 1 };
    }
    if (op == 0x0F and op_off + 2 < bytes.len) {
        const op2 = bytes[op_off + 1];
        if (op2 >= 0x80 and op2 <= 0x8F) {
            if (op_off + 6 > bytes.len) return null;
            return .{ .field_offset = @intCast(op_off + 2), .width = 4, .kind = 1 };
        }
    }
    return null;
}

fn branchEncodingArm64(bytes: []const u8) ?BranchEncoding {
    if (bytes.len != 4) return null;
    const word = std.mem.readInt(u32, bytes[0..4], .little);
    if ((word & 0xFC00_0000) == 0x1400_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_unconditional };
    }
    if ((word & 0xFC00_0000) == 0x9400_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_call };
    }
    if ((word & 0xFF00_0000) == 0x5400_0000 and (word & 0x10) == 0) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_conditional };
    }
    if ((word & 0x7E00_0000) == 0x3400_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_conditional };
    }
    if ((word & 0x7E00_0000) == 0x3600_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_conditional };
    }
    if ((word & 0x9F00_0000) == 0x1000_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_adr };
    }
    if ((word & 0x9F00_0000) == 0x9000_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_adrp };
    }
    if ((word & 0x3B00_0000) == 0x1800_0000) {
        return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_literal };
    }
    return null;
}

fn branchEncodingRiscv64(bytes: []const u8) ?BranchEncoding {
    if (bytes.len == 2) {
        const half = std.mem.readInt(u16, bytes[0..2], .little);
        if ((half & 0xE003) == 0xA001) {
            return .{ .field_offset = 0, .width = 2, .kind = meta.branch_kind_unconditional };
        }
        if ((half & 0xE003) == 0xC001 or (half & 0xE003) == 0xE001) {
            return .{ .field_offset = 0, .width = 2, .kind = meta.branch_kind_conditional };
        }
        return null;
    }
    if (bytes.len != 4) return null;
    const word = std.mem.readInt(u32, bytes[0..4], .little);
    switch (word & 0x7F) {
        0x6F => return .{
            .field_offset = 0,
            .width = 4,
            .kind = if (((word >> 7) & 0x1F) == 0)
                meta.branch_kind_unconditional
            else
                meta.branch_kind_call,
        },
        0x63 => {
            const funct3 = (word >> 12) & 0x7;
            if (funct3 != 2 and funct3 != 3) {
                return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_conditional };
            }
        },
        0x17 => return .{ .field_offset = 0, .width = 4, .kind = meta.branch_kind_auipc },
        else => {},
    }
    return null;
}

fn instructionFlags(text: []const u8, bytes: []const u8, branch: ?BranchEncoding, arch: meta.Arch) u16 {
    var tokens = std.mem.tokenizeAny(u8, text, " \t");
    const mnemonic = tokens.next() orelse return 0;
    var flags: u16 = if (branch) |b|
        if (!meta.isControlBranch(b.kind)) meta.insn_reorder_barrier else 0
    else
        0;

    switch (arch) {
        .x86, .x64 => {
            if (std.mem.eql(u8, mnemonic, "ret") or std.mem.eql(u8, mnemonic, "retq") or
                std.mem.eql(u8, mnemonic, "iret") or std.mem.eql(u8, mnemonic, "iretd") or
                std.mem.eql(u8, mnemonic, "iretq") or std.mem.eql(u8, mnemonic, "hlt") or
                std.mem.eql(u8, mnemonic, "ud2") or std.mem.eql(u8, mnemonic, "int3"))
            {
                flags |= meta.insn_terminal;
            }
            if (branch == null and (std.mem.eql(u8, mnemonic, "jmp") or std.mem.eql(u8, mnemonic, "ljmp"))) {
                flags |= meta.insn_terminal | meta.insn_indirect_jump;
            }
        },
        .arm64 => {
            if (std.mem.eql(u8, mnemonic, "ret") or std.mem.eql(u8, mnemonic, "eret") or
                std.mem.eql(u8, mnemonic, "br") or std.mem.eql(u8, mnemonic, "braa") or
                std.mem.eql(u8, mnemonic, "brab") or std.mem.eql(u8, mnemonic, "braaz") or
                std.mem.eql(u8, mnemonic, "brabz"))
            {
                flags |= meta.insn_terminal;
            }
            if (std.mem.eql(u8, mnemonic, "br") or std.mem.eql(u8, mnemonic, "braa") or
                std.mem.eql(u8, mnemonic, "brab") or std.mem.eql(u8, mnemonic, "braaz") or
                std.mem.eql(u8, mnemonic, "brabz"))
            {
                flags |= meta.insn_indirect_jump;
            }
        },
        .riscv64 => {
            if (std.mem.eql(u8, mnemonic, "ret") or std.mem.eql(u8, mnemonic, "jr") or
                std.mem.eql(u8, mnemonic, "tail"))
            {
                flags |= meta.insn_terminal | meta.insn_indirect_jump;
            } else if (bytes.len == 4) {
                const word = std.mem.readInt(u32, bytes[0..4], .little);
                if ((word & 0x7F) == 0x67 and ((word >> 7) & 0x1F) == 0) {
                    flags |= meta.insn_terminal | meta.insn_indirect_jump;
                }
            }
        },
        .none => {},
    }
    return flags;
}

fn branchTarget(addr: u64, bytes: []const u8, branch: BranchEncoding, arch: meta.Arch) i64 {
    return switch (arch) {
        .x86, .x64 => branchTargetX86(addr, bytes, branch),
        .arm64 => branchTargetArm64(addr, bytes, branch),
        .riscv64 => branchTargetRiscv64(addr, bytes, branch),
        .none => 0,
    };
}

fn branchTargetX86(addr: u64, bytes: []const u8, branch: BranchEncoding) i64 {
    const next: i64 = @intCast(addr + bytes.len);
    if (branch.width == 1) {
        const disp: i8 = @bitCast(bytes[branch.field_offset]);
        return next + disp;
    }
    const raw = std.mem.readInt(u32, bytes[branch.field_offset..][0..4], .little);
    const disp: i32 = @bitCast(raw);
    return next + disp;
}

fn branchTargetArm64(addr: u64, bytes: []const u8, branch: BranchEncoding) i64 {
    const pc: i64 = @intCast(addr);
    const word = std.mem.readInt(u32, bytes[0..4], .little);
    return switch (branch.kind) {
        meta.branch_kind_unconditional, meta.branch_kind_call => pc + (signExtend((word >> 0) & 0x03FF_FFFF, 26) << 2),
        meta.branch_kind_conditional => if ((word & 0x7E00_0000) == 0x3600_0000)
            pc + (signExtend((word >> 5) & 0x3FFF, 14) << 2)
        else
            pc + (signExtend((word >> 5) & 0x7FFFF, 19) << 2),
        meta.branch_kind_adr => pc + arm64AdrImmediate(word),
        meta.branch_kind_adrp => @as(i64, @intCast(addr & ~@as(u64, 0xFFF))) + (arm64AdrImmediate(word) << 12),
        meta.branch_kind_literal => pc + (signExtend((word >> 5) & 0x7FFFF, 19) << 2),
        else => 0,
    };
}

fn branchTargetRiscv64(addr: u64, bytes: []const u8, branch: BranchEncoding) i64 {
    const pc: i64 = @intCast(addr);
    if (bytes.len == 2) {
        const half = std.mem.readInt(u16, bytes[0..2], .little);
        if (branch.kind == meta.branch_kind_unconditional) {
            const imm = ((half >> 12) & 1) << 11 |
                ((half >> 11) & 1) << 4 |
                ((half >> 9) & 3) << 8 |
                ((half >> 8) & 1) << 10 |
                ((half >> 7) & 1) << 6 |
                ((half >> 6) & 1) << 7 |
                ((half >> 3) & 7) << 1 |
                ((half >> 2) & 1) << 5;
            return pc + signExtend(imm, 12);
        }
        const imm = ((half >> 12) & 1) << 8 |
            ((half >> 10) & 3) << 3 |
            ((half >> 5) & 3) << 6 |
            ((half >> 3) & 3) << 1 |
            ((half >> 2) & 1) << 5;
        return pc + signExtend(imm, 9);
    }

    const word = std.mem.readInt(u32, bytes[0..4], .little);
    return switch (branch.kind) {
        meta.branch_kind_unconditional, meta.branch_kind_call => blk: {
            const imm = ((word >> 31) & 1) << 20 |
                ((word >> 21) & 0x3FF) << 1 |
                ((word >> 20) & 1) << 11 |
                ((word >> 12) & 0xFF) << 12;
            break :blk pc + signExtend(imm, 21);
        },
        meta.branch_kind_conditional => blk: {
            const imm = ((word >> 31) & 1) << 12 |
                ((word >> 25) & 0x3F) << 5 |
                ((word >> 8) & 0xF) << 1 |
                ((word >> 7) & 1) << 11;
            break :blk pc + signExtend(imm, 13);
        },
        meta.branch_kind_auipc => pc + (signExtend((word >> 12) & 0xFFFFF, 20) << 12),
        else => pc,
    };
}

fn arm64AdrImmediate(word: u32) i64 {
    const raw = ((word >> 29) & 0x3) | (((word >> 5) & 0x7FFFF) << 2);
    return signExtend(raw, 21);
}

fn signExtend(value: u32, bits: u6) i64 {
    const sign = @as(u32, 1) << @intCast(bits - 1);
    if ((value & sign) != 0) {
        return @as(i64, @intCast(value)) - (@as(i64, 1) << bits);
    }
    return @intCast(value);
}

fn allControlBranchTargetsAreInstructions(
    instructions: []const meta.Instruction,
    branches: []const meta.Branch,
    source_len: usize,
) bool {
    for (branches) |branch| {
        if (!meta.isControlBranch(branch.kind)) continue;
        if (branch.target_offset == source_len) continue;
        var found = false;
        for (instructions) |insn| {
            if (insn.offset == branch.target_offset) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn writeMetadata(
    allocator: std.mem.Allocator,
    arch: meta.Arch,
    flags: u8,
    source: []const u8,
    instructions: []const meta.Instruction,
    branches: []const meta.Branch,
) ![]u8 {
    if (source.len > std.math.maxInt(u32) or
        instructions.len > std.math.maxInt(u32) or
        branches.len > std.math.maxInt(u32))
    {
        return error.TooLarge;
    }
    const total = meta.header_len + instructions.len * meta.instruction_len + branches.len * meta.branch_len;
    const out = try allocator.alloc(u8, total);
    @memset(out, 0);
    @memcpy(out[0..4], meta.magic);
    out[4] = meta.version;
    out[5] = @intFromEnum(arch);
    out[6] = flags;
    std.mem.writeInt(u32, out[8..12], @intCast(source.len), .little);
    std.mem.writeInt(u32, out[12..16], meta.fnv1a(source), .little);
    std.mem.writeInt(u32, out[16..20], @intCast(instructions.len), .little);
    std.mem.writeInt(u32, out[20..24], @intCast(branches.len), .little);

    var off: usize = meta.header_len;
    for (instructions) |insn| {
        std.mem.writeInt(u32, out[off..][0..4], insn.offset, .little);
        std.mem.writeInt(u16, out[off + 4 ..][0..2], insn.len, .little);
        std.mem.writeInt(u16, out[off + 6 ..][0..2], insn.flags, .little);
        off += meta.instruction_len;
    }
    for (branches) |branch| {
        std.mem.writeInt(u32, out[off..][0..4], branch.instruction_index, .little);
        std.mem.writeInt(u32, out[off + 4 ..][0..4], branch.target_offset, .little);
        out[off + 8] = branch.field_offset;
        out[off + 9] = branch.width;
        out[off + 10] = branch.kind;
        out[off + 11] = branch.reserved;
        off += meta.branch_len;
    }
    return out;
}
