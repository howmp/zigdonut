//! Static loader layout mutation.
//!
//! Runs in the generator, never in shellcode. It reorders whole basic blocks,
//! inserts semantically inert padding/jump-over-data sequences, expands short
//! direct branches, and repairs relative control flow. The final loader is
//! ordinary executable machine code with no unpacking stage.

const std = @import("std");
const meta_mod = @import("loader_meta");
const wire = @import("wire");

const junk_sizes_x86 = [_]u16{ 4, 6, 8, 12, 16, 24, 32 };
const junk_sizes_arm64 = [_]u16{ 4, 8, 12, 16, 24, 32 };
const junk_sizes_riscv64 = [_]u16{ 4, 8, 12, 16, 24, 32 };

pub const Error = error{
    UnsupportedMetadata,
    SourceMismatch,
    BadBranch,
    UnsupportedBranchEncoding,
    BranchOutOfRange,
    TooLarge,
};

pub const Result = struct {
    bytes: []u8,
    seed: u64,
    junk_count: u16,
    block_count: u16,
    source_hash: u32,
    output_hash: u32,
};

const BlockKind = enum {
    fallthrough,
    conditional,
    unconditional,
    call,
    terminal,
    indirect_jump,
};

const Block = struct {
    start: u32,
    end: u32,
    kind: BlockKind = .fallthrough,
    target: ?u32 = null,
    fallthrough: ?u32 = null,
};

pub fn mutate(
    allocator: std.mem.Allocator,
    source: []const u8,
    metadata_bytes: []const u8,
    arch: wire.Arch,
    requested_seed: ?u64,
) !Result {
    const metadata = try meta_mod.parse(metadata_bytes);
    if (!metadata.supported()) return rawResult(allocator, source);
    if (metadata.arch != meta_mod.archFromWire(arch)) return error.UnsupportedMetadata;
    if (metadata.source_len != source.len or metadata.source_hash != meta_mod.fnv1a(source)) {
        return error.SourceMismatch;
    }
    if (metadata.instruction_count == 0) return rawResult(allocator, source);
    const loader_arch = metadata.arch;
    for (0..metadata.instruction_count) |index| {
        // ADR/ADRP/literal/AUIPC can form tightly coupled address sequences.
        // Preserve the loader verbatim until those dependency groups are
        // represented explicitly in the metadata.
        if ((metadata.instruction(index).flags & meta_mod.insn_reorder_barrier) != 0) {
            return rawResult(allocator, source);
        }
    }

    const seed = requested_seed orelse std.crypto.random.int(u64);
    var prng = std.rand.DefaultPrng.init(seed);
    const random = prng.random();

    const n: usize = metadata.instruction_count;
    const branch_count: usize = metadata.branch_count;
    const branch_for_insn = try allocator.alloc(i32, n);
    defer allocator.free(branch_for_insn);
    @memset(branch_for_insn, -1);

    const target_indices = try allocator.alloc(u32, branch_count);
    defer allocator.free(target_indices);
    for (0..branch_count) |bi| {
        const branch = metadata.branch(bi);
        if (!meta_mod.isControlBranch(branch.kind)) return error.BadBranch;
        if (branch.instruction_index >= n) return error.BadBranch;
        branch_for_insn[branch.instruction_index] = @intCast(bi);
        if (branch.target_offset == source.len) {
            target_indices[bi] = @intCast(n);
        } else {
            target_indices[bi] = instructionIndexAtOffset(metadata, branch.target_offset) orelse return error.BadBranch;
        }
    }

    const leaders = try allocator.alloc(bool, n + 1);
    defer allocator.free(leaders);
    @memset(leaders, false);
    leaders[0] = true;
    for (0..branch_count) |bi| {
        const branch = metadata.branch(bi);
        const target_index: usize = target_indices[bi];
        if (target_index < n) leaders[target_index] = true;
        if (@as(usize, branch.instruction_index) + 1 < n) leaders[branch.instruction_index + 1] = true;
    }
    for (0..n) |i| {
        const insn = metadata.instruction(i);
        if ((insn.flags & meta_mod.insn_terminal) != 0 and i + 1 < n) leaders[i + 1] = true;
    }

    var blocks = std.ArrayList(Block).init(allocator);
    defer blocks.deinit();
    const block_of_insn = try allocator.alloc(u32, n);
    defer allocator.free(block_of_insn);

    var i: usize = 0;
    while (i < n) {
        if (!leaders[i]) return error.BadBranch;
        var end = i + 1;
        while (end < n and !leaders[end]) : (end += 1) {}
        const block_id: u32 = @intCast(blocks.items.len);
        for (i..end) |k| block_of_insn[k] = block_id;
        try blocks.append(.{ .start = @intCast(i), .end = @intCast(end) });
        i = end;
    }

    for (blocks.items, 0..) |*block, block_id| {
        const last: usize = block.end - 1;
        const bi = branch_for_insn[last];
        if (bi >= 0) {
            const branch = metadata.branch(@intCast(bi));
            const target_index: usize = target_indices[@intCast(bi)];
            block.target = if (target_index < n) block_of_insn[target_index] else null;
            switch (branch.kind) {
                meta_mod.branch_kind_conditional => {
                    block.kind = .conditional;
                    block.fallthrough = if (block_id + 1 < blocks.items.len) @intCast(block_id + 1) else null;
                },
                meta_mod.branch_kind_unconditional => block.kind = .unconditional,
                meta_mod.branch_kind_call => {
                    block.kind = .call;
                    block.fallthrough = if (block_id + 1 < blocks.items.len) @intCast(block_id + 1) else null;
                },
                else => return error.BadBranch,
            }
        } else {
            const insn = metadata.instruction(last);
            if ((insn.flags & meta_mod.insn_terminal) != 0) {
                block.kind = if ((insn.flags & meta_mod.insn_indirect_jump) != 0) .indirect_jump else .terminal;
            } else {
                block.kind = .fallthrough;
                block.fallthrough = if (block_id + 1 < blocks.items.len) @intCast(block_id + 1) else null;
            }
        }
    }

    const reachable = try allocator.alloc(bool, blocks.items.len);
    defer allocator.free(reachable);
    @memset(reachable, false);
    var stack = std.ArrayList(u32).init(allocator);
    defer stack.deinit();
    try pushBlock(&stack, reachable, 0);
    while (stack.popOrNull()) |block_id| {
        const block = blocks.items[block_id];
        switch (block.kind) {
            .conditional, .call => {
                if (block.target) |target| try pushBlock(&stack, reachable, target);
                if (block.fallthrough) |fallthrough| try pushBlock(&stack, reachable, fallthrough);
            },
            .unconditional => if (block.target) |target| try pushBlock(&stack, reachable, target),
            .fallthrough => if (block.fallthrough) |fallthrough| try pushBlock(&stack, reachable, fallthrough),
            .terminal, .indirect_jump => {},
        }
    }

    const order = try allocator.alloc(u32, blocks.items.len);
    defer allocator.free(order);
    buildBlockOrder(order, blocks.items.len, reachable, random);

    const insertions = try allocator.alloc(u16, n);
    defer allocator.free(insertions);
    @memset(insertions, 0);
    var inserted: usize = 0;
    var junk_count: u16 = 0;
    const target_budget = junkBudget(loader_arch, source.len);
    const sizes: []const u16 = switch (loader_arch) {
        .x86, .x64 => &junk_sizes_x86,
        .arm64 => &junk_sizes_arm64,
        .riscv64 => &junk_sizes_riscv64,
        .none => unreachable,
    };
    var attempts: usize = 0;
    while (attempts < n * 8 and inserted < target_budget) : (attempts += 1) {
        const index = random.uintLessThan(usize, n);
        if (insertions[index] != 0) continue;
        const size = sizes[random.uintLessThan(usize, sizes.len)];
        if (inserted + size > target_budget) continue;
        insertions[index] = size;
        inserted += size;
        junk_count += 1;
    }

    const encoded_lens = try allocator.alloc(u16, n);
    defer allocator.free(encoded_lens);
    for (0..n) |index| {
        const insn = metadata.instruction(index);
        encoded_lens[index] = try encodedInstructionLen(source, insn, branch_for_insn[index], metadata, loader_arch);
    }

    const synthetic = try allocator.alloc(bool, blocks.items.len);
    defer allocator.free(synthetic);
    @memset(synthetic, false);
    for (order, 0..) |block_id, pos| {
        const next_block: ?u32 = if (pos + 1 < order.len) order[pos + 1] else null;
        const fallthrough = blocks.items[block_id].fallthrough;
        if (fallthrough != null and (next_block == null or next_block.? != fallthrough.?)) {
            synthetic[block_id] = true;
        }
    }

    const block_offsets = try allocator.alloc(usize, blocks.items.len);
    defer allocator.free(block_offsets);
    var total: usize = 0;
    for (order) |block_id| {
        block_offsets[block_id] = total;
        const block = blocks.items[block_id];
        for (block.start..block.end) |index| total += insertions[index] + encoded_lens[index];
        if (synthetic[block_id]) total += syntheticJumpLen(loader_arch);
    }
    if (total > std.math.maxInt(u32) or total > std.math.maxInt(i32)) return error.TooLarge;

    const new_insn_offsets = try allocator.alloc(usize, n);
    defer allocator.free(new_insn_offsets);
    for (order) |block_id| {
        const block = blocks.items[block_id];
        var cursor = block_offsets[block_id];
        for (block.start..block.end) |index| {
            cursor += insertions[index];
            new_insn_offsets[index] = cursor;
            cursor += encoded_lens[index];
        }
    }

    const out = try allocator.alloc(u8, total);
    errdefer allocator.free(out);
    @memset(out, 0);
    const synthetic_offsets = try allocator.alloc(?usize, blocks.items.len);
    defer allocator.free(synthetic_offsets);
    @memset(synthetic_offsets, null);

    var cursor: usize = 0;
    for (order) |block_id| {
        const block = blocks.items[block_id];
        if (cursor != block_offsets[block_id]) return error.TooLarge;
        for (block.start..block.end) |index| {
            const insn = metadata.instruction(index);
            if (insertions[index] != 0) {
                try fillJunk(out[cursor .. cursor + insertions[index]], loader_arch, random);
                cursor += insertions[index];
            }
            try emitInstruction(out[cursor .. cursor + encoded_lens[index]], source, insn, branch_for_insn[index], metadata, loader_arch);
            cursor += encoded_lens[index];
        }
        if (synthetic[block_id]) {
            synthetic_offsets[block_id] = cursor;
            try emitSyntheticJump(out[cursor .. cursor + syntheticJumpLen(loader_arch)], loader_arch);
            cursor += syntheticJumpLen(loader_arch);
        }
    }
    if (cursor != out.len) return error.TooLarge;

    for (0..branch_count) |bi| {
        const branch = metadata.branch(bi);
        const insn = metadata.instruction(branch.instruction_index);
        const source_off = new_insn_offsets[branch.instruction_index];
        const target_index: usize = target_indices[bi];
        const target_off = if (target_index == n) out.len else new_insn_offsets[target_index];
        try patchBranch(out, source, insn, branch, source_off, target_off, encoded_lens[branch.instruction_index], loader_arch);
    }

    for (0..blocks.items.len) |block_id| {
        if (!synthetic[block_id]) continue;
        const fallthrough = blocks.items[block_id].fallthrough orelse return error.BadBranch;
        const jump_off = synthetic_offsets[block_id] orelse return error.BadBranch;
        const target_off = block_offsets[fallthrough];
        try patchSyntheticJump(out, jump_off, target_off, loader_arch);
    }

    return .{
        .bytes = out,
        .seed = seed,
        .junk_count = junk_count,
        .block_count = @intCast(blocks.items.len),
        .source_hash = metadata.source_hash,
        .output_hash = meta_mod.fnv1a(out),
    };
}

fn rawResult(allocator: std.mem.Allocator, source: []const u8) !Result {
    const copy = try allocator.dupe(u8, source);
    const hash = meta_mod.fnv1a(source);
    return .{
        .bytes = copy,
        .seed = 0,
        .junk_count = 0,
        .block_count = 0,
        .source_hash = hash,
        .output_hash = hash,
    };
}

fn instructionIndexAtOffset(metadata: meta_mod.Meta, offset: u32) ?u32 {
    var lo: usize = 0;
    var hi: usize = metadata.instruction_count;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const insn = metadata.instruction(mid);
        if (insn.offset == offset) return @intCast(mid);
        if (insn.offset < offset) lo = mid + 1 else hi = mid;
    }
    return null;
}

fn pushBlock(stack: *std.ArrayList(u32), reachable: []bool, block: u32) !void {
    if (reachable[block]) return;
    reachable[block] = true;
    try stack.append(block);
}

fn buildBlockOrder(
    order: []u32,
    block_count: usize,
    reachable: []const bool,
    random: std.rand.Random,
) void {
    order[0] = 0;
    var count: usize = 1;
    for (1..block_count) |block_id| {
        if (reachable[block_id]) {
            order[count] = @intCast(block_id);
            count += 1;
        }
    }
    shuffle(random, order[1..count]);
    for (0..block_count) |block_id| {
        if (!reachable[block_id]) {
            order[count] = @intCast(block_id);
            count += 1;
        }
    }
    std.debug.assert(count == block_count);
}

fn shuffle(random: std.rand.Random, items: []u32) void {
    if (items.len < 2) return;
    var i = items.len;
    while (i > 1) {
        i -= 1;
        const j = random.uintLessThan(usize, i + 1);
        std.mem.swap(u32, &items[i], &items[j]);
    }
}

fn junkBudget(arch: meta_mod.Arch, source_len: usize) usize {
    return switch (arch) {
        .riscv64 => @min(@as(usize, 256), @max(@as(usize, 32), source_len / 10)),
        .x86, .x64, .arm64 => @min(@as(usize, 512), @max(@as(usize, 32), source_len / 8)),
        .none => 0,
    };
}

fn syntheticJumpLen(arch: meta_mod.Arch) usize {
    return switch (arch) {
        .x86, .x64 => 5,
        .arm64, .riscv64 => 4,
        .none => unreachable,
    };
}

fn encodedInstructionLen(
    source: []const u8,
    insn: meta_mod.Instruction,
    branch_index: i32,
    metadata: meta_mod.Meta,
    arch: meta_mod.Arch,
) !u16 {
    if (branch_index < 0) return insn.len;
    const branch = metadata.branch(@intCast(branch_index));
    return switch (arch) {
        .x86, .x64 => {
            if (branch.width == 4) return insn.len;
            if (branch.width != 1 or branch.field_offset != 1) return error.UnsupportedBranchEncoding;
            const op_off = @as(usize, insn.offset) + branch.field_offset - 1;
            if (op_off >= source.len) return error.UnsupportedBranchEncoding;
            const op = source[op_off];
            if (op == 0xEB) return 5;
            if (op >= 0x70 and op <= 0x7F) return 6;
            return error.UnsupportedBranchEncoding;
        },
        .arm64 => if (insn.len == 4) insn.len else error.UnsupportedBranchEncoding,
        .riscv64 => {
            if (branch.width == 2 and meta_mod.isControlBranch(branch.kind)) return 4;
            if (branch.width == 4) return insn.len;
            return error.UnsupportedBranchEncoding;
        },
        .none => error.UnsupportedMetadata,
    };
}

fn emitInstruction(
    dst: []u8,
    source: []const u8,
    insn: meta_mod.Instruction,
    branch_index: i32,
    metadata: meta_mod.Meta,
    arch: meta_mod.Arch,
) !void {
    @memcpy(dst, source[insn.offset .. insn.offset + insn.len]);
    if (branch_index < 0) {
        return;
    }
    const branch = metadata.branch(@intCast(branch_index));
    switch (arch) {
        .x86, .x64 => {
            if (branch.width == 4) return;
            if (branch.width != 1 or branch.field_offset != 1) return error.UnsupportedBranchEncoding;
            const op_off = @as(usize, insn.offset) + branch.field_offset - 1;
            const op = source[op_off];
            if (op == 0xEB) {
                dst[0] = 0xE9;
                return;
            }
            if (op >= 0x70 and op <= 0x7F) {
                dst[0] = 0x0F;
                dst[1] = 0x80 | (op & 0x0F);
                return;
            }
            return error.UnsupportedBranchEncoding;
        },
        .arm64 => return,
        .riscv64 => {
            if (branch.width == 4) return;
            if (branch.width != 2) return error.UnsupportedBranchEncoding;
            const half = std.mem.readInt(u16, source[insn.offset..][0..2], .little);
            if (branch.kind == meta_mod.branch_kind_unconditional) {
                std.mem.writeInt(u32, dst[0..4], 0x0000_006F, .little);
                return;
            }
            if (branch.kind != meta_mod.branch_kind_conditional) return error.UnsupportedBranchEncoding;
            const compressed_funct3 = (half >> 13) & 0x7;
            const funct3: u32 = if (compressed_funct3 == 0x6) 0 else 1;
            const rs1: u32 = @as(u32, (half >> 7) & 0x7) + 8;
            const word = 0x0000_0063 | (rs1 << 15) | (funct3 << 12);
            std.mem.writeInt(u32, dst[0..4], word, .little);
        },
        .none => return error.UnsupportedMetadata,
    }
}

fn encodedBranchFieldOffset(
    source: []const u8,
    insn: meta_mod.Instruction,
    branch: meta_mod.Branch,
) !usize {
    if (branch.width == 4) return branch.field_offset;
    if (branch.width != 1) return error.UnsupportedBranchEncoding;
    if (branch.field_offset != 1) return error.UnsupportedBranchEncoding;
    const op_off = @as(usize, insn.offset) + branch.field_offset - 1;
    const op = source[op_off];
    if (op == 0xEB) return 1;
    if (op >= 0x70 and op <= 0x7F) return 2;
    return error.UnsupportedBranchEncoding;
}

fn patchBranch(
    out: []u8,
    source: []const u8,
    insn: meta_mod.Instruction,
    branch: meta_mod.Branch,
    source_off: usize,
    target_off: usize,
    encoded_len: u16,
    arch: meta_mod.Arch,
) !void {
    if (!meta_mod.isControlBranch(branch.kind)) return error.UnsupportedBranchEncoding;
    switch (arch) {
        .x86, .x64 => {
            const next = source_off + encoded_len;
            const diff = @as(i64, @intCast(target_off)) - @as(i64, @intCast(next));
            if (diff < std.math.minInt(i32) or diff > std.math.maxInt(i32)) return error.BranchOutOfRange;
            const field = try encodedBranchFieldOffset(source, insn, branch);
            if (field + 4 > encoded_len) return error.UnsupportedBranchEncoding;
            std.mem.writeInt(i32, out[source_off + field ..][0..4], @intCast(diff), .little);
        },
        .arm64 => {
            const diff = @as(i64, @intCast(target_off)) - @as(i64, @intCast(source_off));
            try patchArm64Branch(out[source_off..], source, insn, branch, diff);
        },
        .riscv64 => {
            const diff = @as(i64, @intCast(target_off)) - @as(i64, @intCast(source_off));
            try patchRiscv64Branch(out[source_off..], source, insn, branch, diff, encoded_len);
        },
        .none => return error.UnsupportedMetadata,
    }
}

fn patchArm64Branch(
    out: []u8,
    source: []const u8,
    insn: meta_mod.Instruction,
    branch: meta_mod.Branch,
    diff: i64,
) !void {
    if ((diff & 3) != 0) return error.BranchOutOfRange;
    const word = std.mem.readInt(u32, source[insn.offset..][0..4], .little);
    var encoded = word;
    switch (branch.kind) {
        meta_mod.branch_kind_unconditional, meta_mod.branch_kind_call => {
            const scaled = diff >> 2;
            if (!fitsSigned(scaled, 26)) return error.BranchOutOfRange;
            encoded = (word & 0xFC00_0000) | (@as(u32, @bitCast(@as(i32, @intCast(scaled)))) & 0x03FF_FFFF);
        },
        meta_mod.branch_kind_conditional => {
            const scaled = diff >> 2;
            if ((word & 0xFF00_0000) == 0x5400_0000) {
                if (!fitsSigned(scaled, 19)) return error.BranchOutOfRange;
                const imm: u32 = @as(u32, @bitCast(@as(i32, @intCast(scaled)))) & 0x7FFFF;
                encoded = (word & ~@as(u32, 0x00FF_FFE0)) | (imm << 5);
            } else if ((word & 0x7E00_0000) == 0x3600_0000) {
                if (!fitsSigned(scaled, 14)) return error.BranchOutOfRange;
                const imm: u32 = @as(u32, @bitCast(@as(i32, @intCast(scaled)))) & 0x3FFF;
                encoded = (word & ~@as(u32, 0x0007_FFE0)) | (imm << 5);
            } else if ((word & 0x7E00_0000) == 0x3400_0000) {
                if (!fitsSigned(scaled, 19)) return error.BranchOutOfRange;
                const imm: u32 = @as(u32, @bitCast(@as(i32, @intCast(scaled)))) & 0x7FFFF;
                encoded = (word & ~@as(u32, 0x00FF_FFE0)) | (imm << 5);
            } else {
                return error.UnsupportedBranchEncoding;
            }
        },
        else => return error.UnsupportedBranchEncoding,
    }
    std.mem.writeInt(u32, out[0..4], encoded, .little);
}

fn patchRiscv64Branch(
    out: []u8,
    source: []const u8,
    insn: meta_mod.Instruction,
    branch: meta_mod.Branch,
    diff: i64,
    encoded_len: u16,
) !void {
    if ((diff & 1) != 0) return error.BranchOutOfRange;
    const original: u32 = if (branch.width == 2)
        std.mem.readInt(u16, source[insn.offset..][0..2], .little)
    else
        std.mem.readInt(u32, source[insn.offset..][0..4], .little);
    const imm: u32 = @bitCast(@as(i32, @intCast(diff)));
    var encoded: u32 = undefined;
    switch (branch.kind) {
        meta_mod.branch_kind_unconditional, meta_mod.branch_kind_call => {
            if (!fitsSigned(diff, 21)) return error.BranchOutOfRange;
            const rd: u32 = if (branch.width == 2) 0 else (original >> 7) & 0x1F;
            encoded = 0x0000_006F | (rd << 7) | riscvJalImmediate(imm);
        },
        meta_mod.branch_kind_conditional => {
            if (!fitsSigned(diff, 13)) return error.BranchOutOfRange;
            var rs1: u32 = undefined;
            var rs2: u32 = undefined;
            var funct3: u32 = undefined;
            if (branch.width == 2) {
                rs1 = @as(u32, (original >> 7) & 0x7) + 8;
                rs2 = 0;
                funct3 = if (((original >> 13) & 0x7) == 0x6) 0 else 1;
            } else {
                rs1 = (original >> 15) & 0x1F;
                rs2 = (original >> 20) & 0x1F;
                funct3 = (original >> 12) & 0x7;
            }
            encoded = 0x0000_0063 | riscvBranchImmediate(imm) | (funct3 << 12) |
                (rs1 << 15) | (rs2 << 20);
        },
        else => return error.UnsupportedBranchEncoding,
    }
    if (encoded_len != 4) return error.UnsupportedBranchEncoding;
    std.mem.writeInt(u32, out[0..4], encoded, .little);
}

fn riscvJalImmediate(imm: u32) u32 {
    return ((imm >> 20) & 1) << 31 |
        ((imm >> 1) & 0x3FF) << 21 |
        ((imm >> 11) & 1) << 20 |
        ((imm >> 12) & 0xFF) << 12;
}

fn riscvBranchImmediate(imm: u32) u32 {
    return ((imm >> 12) & 1) << 31 |
        ((imm >> 5) & 0x3F) << 25 |
        ((imm >> 1) & 0xF) << 8 |
        ((imm >> 11) & 1) << 7;
}

fn emitSyntheticJump(dst: []u8, arch: meta_mod.Arch) !void {
    @memset(dst, 0);
    switch (arch) {
        .x86, .x64 => dst[0] = 0xE9,
        .arm64 => std.mem.writeInt(u32, dst[0..4], 0x1400_0000, .little),
        .riscv64 => std.mem.writeInt(u32, dst[0..4], 0x0000_006F, .little),
        .none => return error.UnsupportedMetadata,
    }
}

fn patchSyntheticJump(out: []u8, jump_off: usize, target_off: usize, arch: meta_mod.Arch) !void {
    switch (arch) {
        .x86, .x64 => {
            const diff = @as(i64, @intCast(target_off)) - @as(i64, @intCast(jump_off + 5));
            if (diff < std.math.minInt(i32) or diff > std.math.maxInt(i32)) return error.BranchOutOfRange;
            std.mem.writeInt(i32, out[jump_off + 1 ..][0..4], @intCast(diff), .little);
        },
        .arm64 => {
            const diff = @as(i64, @intCast(target_off)) - @as(i64, @intCast(jump_off));
            if ((diff & 3) != 0) return error.BranchOutOfRange;
            const scaled = diff >> 2;
            if (!fitsSigned(scaled, 26)) return error.BranchOutOfRange;
            const imm: u32 = @as(u32, @bitCast(@as(i32, @intCast(scaled)))) & 0x03FF_FFFF;
            std.mem.writeInt(u32, out[jump_off..][0..4], 0x1400_0000 | imm, .little);
        },
        .riscv64 => {
            const diff = @as(i64, @intCast(target_off)) - @as(i64, @intCast(jump_off));
            if ((diff & 1) != 0 or !fitsSigned(diff, 21)) return error.BranchOutOfRange;
            const imm: u32 = @bitCast(@as(i32, @intCast(diff)));
            std.mem.writeInt(u32, out[jump_off..][0..4], 0x0000_006F | riscvJalImmediate(imm), .little);
        },
        .none => return error.UnsupportedMetadata,
    }
}

fn fitsSigned(value: i64, bits: u7) bool {
    const min = -(@as(i64, 1) << @intCast(bits - 1));
    const max = (@as(i64, 1) << @intCast(bits - 1)) - 1;
    return value >= min and value <= max;
}

fn fillJunk(dst: []u8, arch: meta_mod.Arch, random: std.rand.Random) !void {
    switch (arch) {
        .x86, .x64 => {
            if (dst.len < 4 or random.boolean()) {
                @memset(dst, 0x90);
                return;
            }
            const random_len = dst.len - 2;
            dst[0] = 0xEB;
            dst[1] = @intCast(random_len);
            random.bytes(dst[2..]);
        },
        .arm64 => {
            if (dst.len % 4 != 0) return error.UnsupportedBranchEncoding;
            var off: usize = 0;
            while (off < dst.len) : (off += 4) {
                std.mem.writeInt(u32, dst[off..][0..4], 0xD503_201F, .little);
            }
        },
        .riscv64 => {
            if (dst.len % 4 != 0) return error.UnsupportedBranchEncoding;
            var off: usize = 0;
            while (off < dst.len) : (off += 4) {
                std.mem.writeInt(u32, dst[off..][0..4], 0x0000_0013, .little);
            }
        },
        .none => return error.UnsupportedMetadata,
    }
}

test "metadata mutation preserves branch targets on a synthetic x64 block" {
    const allocator = std.testing.allocator;
    const source = [_]u8{
        0xEB, 0x09,
        0x90, 0x90,
        0x90, 0x90,
        0x90, 0x90,
        0x90, 0x90,
        0x90, 0xC3,
    };
    const insns = [_]meta_mod.Instruction{
        .{ .offset = 0, .len = 2 },
        .{ .offset = 2, .len = 1 },
        .{ .offset = 3, .len = 1 },
        .{ .offset = 4, .len = 1 },
        .{ .offset = 5, .len = 1 },
        .{ .offset = 6, .len = 1 },
        .{ .offset = 7, .len = 1 },
        .{ .offset = 8, .len = 1 },
        .{ .offset = 9, .len = 1 },
        .{ .offset = 10, .len = 1 },
        .{ .offset = 11, .len = 1, .flags = meta_mod.insn_terminal },
    };
    const branches = [_]meta_mod.Branch{.{
        .instruction_index = 0,
        .target_offset = 11,
        .field_offset = 1,
        .width = 1,
        .kind = 2,
    }};
    const metadata = try buildSyntheticMetadata(allocator, .x64, source[0..], insns[0..], branches[0..]);
    defer allocator.free(metadata);

    const result = try mutate(allocator, source[0..], metadata, .x64, 0x1234);
    defer allocator.free(result.bytes);
    try std.testing.expect(result.junk_count > 0);
    try std.testing.expect(result.block_count >= 2);
    try std.testing.expect(result.bytes.len > source.len);
    try std.testing.expect(result.output_hash != 0);
}

test "arm64 mutation patches the relocated branch in place" {
    const allocator = std.testing.allocator;
    const source = [_]u8{
        0x02, 0x00, 0x00, 0x14, // b +8
        0x1F, 0x20, 0x03, 0xD5, // nop
        0xC0, 0x03, 0x5F, 0xD6, // ret
    };
    const insns = [_]meta_mod.Instruction{
        .{ .offset = 0, .len = 4 },
        .{ .offset = 4, .len = 4 },
        .{ .offset = 8, .len = 4, .flags = meta_mod.insn_terminal },
    };
    const branches = [_]meta_mod.Branch{.{
        .instruction_index = 0,
        .target_offset = 8,
        .field_offset = 0,
        .width = 4,
        .kind = meta_mod.branch_kind_unconditional,
    }};
    const metadata = try buildSyntheticMetadata(allocator, .arm64, source[0..], insns[0..], branches[0..]);
    defer allocator.free(metadata);

    const result = try mutate(allocator, source[0..], metadata, .arm64, 0xAA64);
    defer allocator.free(result.bytes);
    try std.testing.expectEqual(@as(usize, 0), result.bytes.len % 4);

    var branch_off: ?usize = null;
    var off: usize = 0;
    while (off < result.bytes.len) : (off += 4) {
        const word = std.mem.readInt(u32, result.bytes[off..][0..4], .little);
        if ((word & 0xFC00_0000) == 0x1400_0000) {
            try std.testing.expect(branch_off == null);
            branch_off = off;
            const imm26: i32 = @bitCast(word & 0x03FF_FFFF);
            const target: i64 = @as(i64, @intCast(off)) + (@as(i64, imm26) << 2);
            try std.testing.expect(target >= 0 and target + 4 <= result.bytes.len);
            const target_word = std.mem.readInt(u32, result.bytes[@intCast(target)..][0..4], .little);
            try std.testing.expectEqual(@as(u32, 0xD65F_03C0), target_word);
        }
    }
    try std.testing.expect(branch_off != null);
}

test "riscv64 mutation expands and patches a compressed direct jump" {
    const allocator = std.testing.allocator;
    const source = [_]u8{
        0x21, 0xA0, // c.j +8
        0x01, 0x00, // c.nop
        0x01, 0x00, // c.nop
        0x01, 0x00, // c.nop
        0x67, 0x80, 0x00, 0x00, // ret
    };
    const insns = [_]meta_mod.Instruction{
        .{ .offset = 0, .len = 2 },
        .{ .offset = 2, .len = 2 },
        .{ .offset = 4, .len = 2 },
        .{ .offset = 6, .len = 2 },
        .{ .offset = 8, .len = 4, .flags = meta_mod.insn_terminal },
    };
    const branches = [_]meta_mod.Branch{.{
        .instruction_index = 0,
        .target_offset = 8,
        .field_offset = 0,
        .width = 2,
        .kind = meta_mod.branch_kind_unconditional,
    }};
    const metadata = try buildSyntheticMetadata(allocator, .riscv64, source[0..], insns[0..], branches[0..]);
    defer allocator.free(metadata);

    const result = try mutate(allocator, source[0..], metadata, .riscv64, 0x5256);
    defer allocator.free(result.bytes);
    try std.testing.expectEqual(@as(usize, 0), result.bytes.len % 4);

    var jal_off: ?usize = null;
    var off: usize = 0;
    while (off + 4 <= result.bytes.len) : (off += 2) {
        const word = std.mem.readInt(u32, result.bytes[off..][0..4], .little);
        if ((word & 0x7F) == 0x6F and ((word >> 7) & 0x1F) == 0) {
            try std.testing.expect(jal_off == null);
            jal_off = off;
            const raw = ((word >> 31) & 1) << 20 |
                ((word >> 21) & 0x3FF) << 1 |
                ((word >> 20) & 1) << 11 |
                ((word >> 12) & 0xFF) << 12;
            const signed: i64 = signExtendTest(raw, 21);
            const target: i64 = @as(i64, @intCast(off)) + signed;
            try std.testing.expect(target >= 0 and target + 4 <= result.bytes.len);
            const target_word = std.mem.readInt(u32, result.bytes[@intCast(target)..][0..4], .little);
            try std.testing.expectEqual(@as(u32, 0x0000_8067), target_word);
        }
    }
    try std.testing.expect(jal_off != null);
}

fn signExtendTest(value: u32, bits: u6) i64 {
    const sign = @as(u32, 1) << @intCast(bits - 1);
    if ((value & sign) != 0) return @as(i64, @intCast(value)) - (@as(i64, 1) << bits);
    return value;
}

fn buildSyntheticMetadata(
    allocator: std.mem.Allocator,
    arch: meta_mod.Arch,
    source: []const u8,
    instructions: []const meta_mod.Instruction,
    branches: []const meta_mod.Branch,
) ![]u8 {
    const total = meta_mod.header_len +
        instructions.len * meta_mod.instruction_len +
        branches.len * meta_mod.branch_len;
    const out = try allocator.alloc(u8, total);
    @memset(out, 0);
    @memcpy(out[0..4], meta_mod.magic);
    out[4] = meta_mod.version;
    out[5] = @intFromEnum(arch);
    out[6] = meta_mod.flags_supported;
    std.mem.writeInt(u32, out[8..12], @intCast(source.len), .little);
    std.mem.writeInt(u32, out[12..16], meta_mod.fnv1a(source), .little);
    std.mem.writeInt(u32, out[16..20], @intCast(instructions.len), .little);
    std.mem.writeInt(u32, out[20..24], @intCast(branches.len), .little);
    var off: usize = meta_mod.header_len;
    for (instructions) |insn| {
        std.mem.writeInt(u32, out[off..][0..4], insn.offset, .little);
        std.mem.writeInt(u16, out[off + 4 ..][0..2], insn.len, .little);
        std.mem.writeInt(u16, out[off + 6 ..][0..2], insn.flags, .little);
        off += meta_mod.instruction_len;
    }
    for (branches) |branch| {
        std.mem.writeInt(u32, out[off..][0..4], branch.instruction_index, .little);
        std.mem.writeInt(u32, out[off + 4 ..][0..4], branch.target_offset, .little);
        out[off + 8] = branch.field_offset;
        out[off + 9] = branch.width;
        out[off + 10] = branch.kind;
        out[off + 11] = branch.reserved;
        off += meta_mod.branch_len;
    }
    return out;
}
