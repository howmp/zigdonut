//! Compact loader instruction metadata generated at build time.
//!
//! The metadata is intentionally host-only. It is bundled after the executable
//! loader bytes in each `.sc` artifact and is never needed at loader runtime.

const std = @import("std");

pub const magic = "SCM1";
pub const bundle_magic = "SCB1";
pub const version: u8 = 1;
pub const header_len: usize = 24;
pub const instruction_len: usize = 8;
pub const branch_len: usize = 12;
pub const bundle_trailer_len: usize = 8;

pub const Arch = enum(u8) {
    none = 0,
    x86 = 1,
    x64 = 2,
    arm64 = 3,
    riscv64 = 4,
};

pub const flags_supported: u8 = 1 << 0;
pub const flags_has_rel8: u8 = 1 << 1;
pub const flags_has_pc_relative: u8 = 1 << 2;

pub const insn_terminal: u16 = 1 << 0;
pub const insn_indirect_jump: u16 = 1 << 1;
pub const insn_reorder_barrier: u16 = 1 << 2;

pub const branch_kind_conditional: u8 = 1;
pub const branch_kind_unconditional: u8 = 2;
pub const branch_kind_call: u8 = 3;
pub const branch_kind_adr: u8 = 4;
pub const branch_kind_adrp: u8 = 5;
pub const branch_kind_literal: u8 = 6;
pub const branch_kind_auipc: u8 = 7;

pub fn isControlBranch(kind: u8) bool {
    return kind >= branch_kind_conditional and kind <= branch_kind_call;
}

pub const layout_flag_junk: u16 = 1 << 0;
pub const layout_flag_blocks: u16 = 1 << 1;

pub const Instruction = struct {
    offset: u32,
    len: u16,
    flags: u16 = 0,
};

pub const Branch = struct {
    instruction_index: u32,
    target_offset: u32,
    field_offset: u8,
    width: u8,
    kind: u8,
    reserved: u8 = 0,
};

pub const Meta = struct {
    bytes: []const u8,
    arch: Arch,
    flags: u8,
    source_len: u32,
    source_hash: u32,
    instruction_count: u32,
    branch_count: u32,

    pub fn supported(self: Meta) bool {
        return (self.flags & flags_supported) != 0;
    }

    pub fn instruction(self: Meta, index: usize) Instruction {
        const off = header_len + index * instruction_len;
        return .{
            .offset = std.mem.readInt(u32, self.bytes[off..][0..4], .little),
            .len = std.mem.readInt(u16, self.bytes[off + 4 ..][0..2], .little),
            .flags = std.mem.readInt(u16, self.bytes[off + 6 ..][0..2], .little),
        };
    }

    pub fn branch(self: Meta, index: usize) Branch {
        const off = header_len + self.instruction_count * instruction_len + index * branch_len;
        return .{
            .instruction_index = std.mem.readInt(u32, self.bytes[off..][0..4], .little),
            .target_offset = std.mem.readInt(u32, self.bytes[off + 4 ..][0..4], .little),
            .field_offset = self.bytes[off + 8],
            .width = self.bytes[off + 9],
            .kind = self.bytes[off + 10],
            .reserved = self.bytes[off + 11],
        };
    }
};

pub const Bundle = struct {
    source: []const u8,
    metadata: []const u8,
};

pub const ParseError = error{
    TooSmall,
    BadMagic,
    BadVersion,
    BadArch,
    BadLength,
};

pub fn parse(bytes: []const u8) ParseError!Meta {
    if (bytes.len < header_len) return error.TooSmall;
    if (!std.mem.eql(u8, bytes[0..4], magic)) return error.BadMagic;
    if (bytes[4] != version) return error.BadVersion;
    const arch: Arch = std.meta.intToEnum(Arch, bytes[5]) catch return error.BadArch;
    if (arch == .none and (bytes[6] & flags_supported) != 0) return error.BadArch;

    const source_len = std.mem.readInt(u32, bytes[8..12], .little);
    const source_hash = std.mem.readInt(u32, bytes[12..16], .little);
    const instruction_count = std.mem.readInt(u32, bytes[16..20], .little);
    const branch_count = std.mem.readInt(u32, bytes[20..24], .little);
    const expected = header_len +
        @as(usize, instruction_count) * instruction_len +
        @as(usize, branch_count) * branch_len;
    if (bytes.len != expected) return error.BadLength;

    return .{
        .bytes = bytes,
        .arch = arch,
        .flags = bytes[6],
        .source_len = source_len,
        .source_hash = source_hash,
        .instruction_count = instruction_count,
        .branch_count = branch_count,
    };
}

pub fn fnv1a(data: []const u8) u32 {
    var h: u32 = 0x811c9dc5;
    for (data) |b| {
        h ^= b;
        h *%= 0x01000193;
    }
    return h;
}

pub fn packBundle(allocator: std.mem.Allocator, source: []const u8, metadata: []const u8) ![]u8 {
    const parsed = try parse(metadata);
    if (parsed.source_len != source.len or parsed.source_hash != fnv1a(source)) {
        return error.SourceMismatch;
    }
    if (metadata.len > std.math.maxInt(u32)) return error.TooLarge;
    const metadata_total = std.math.add(usize, metadata.len, bundle_trailer_len) catch return error.TooLarge;
    const total = std.math.add(usize, source.len, metadata_total) catch return error.TooLarge;
    const out = try allocator.alloc(u8, total);
    errdefer allocator.free(out);
    @memcpy(out[0..source.len], source);
    @memcpy(out[source.len .. source.len + metadata.len], metadata);
    std.mem.writeInt(u32, out[total - bundle_trailer_len ..][0..4], @intCast(metadata.len), .little);
    @memcpy(out[total - 4 ..][0..4], bundle_magic);
    return out;
}

pub fn splitBundle(bytes: []const u8) !Bundle {
    if (bytes.len < header_len + bundle_trailer_len) return error.TooSmall;
    const trailer = bytes.len - bundle_trailer_len;
    if (!std.mem.eql(u8, bytes[bytes.len - 4 ..], bundle_magic)) return error.BadBundleMagic;
    const metadata_len: usize = std.mem.readInt(u32, bytes[trailer..][0..4], .little);
    if (metadata_len > trailer) return error.BadBundleLength;
    const metadata_start = trailer - metadata_len;
    const metadata_bytes = bytes[metadata_start..trailer];
    const metadata = try parse(metadata_bytes);
    const source = bytes[0..metadata_start];
    if (metadata.source_len != source.len or metadata.source_hash != fnv1a(source)) {
        return error.SourceMismatch;
    }
    return .{ .source = source, .metadata = metadata_bytes };
}

pub fn archFromWire(arch: anytype) Arch {
    return switch (arch) {
        .x86 => .x86,
        .x64 => .x64,
        .arm64 => .arm64,
        .riscv64 => .riscv64,
    };
}

test "metadata rejects malformed headers" {
    try std.testing.expectError(error.TooSmall, parse(&.{}));
    var buf = [_]u8{0} ** header_len;
    @memcpy(buf[0..4], magic);
    buf[4] = version;
    buf[5] = 0xFF;
    try std.testing.expectError(error.BadArch, parse(&buf));
}

test "loader bundle round-trips source and metadata" {
    const allocator = std.testing.allocator;
    const source = "loader bytes";
    var metadata = [_]u8{0} ** header_len;
    @memcpy(metadata[0..4], magic);
    metadata[4] = version;
    metadata[5] = @intFromEnum(Arch.x64);
    metadata[6] = flags_supported;
    std.mem.writeInt(u32, metadata[8..12], source.len, .little);
    std.mem.writeInt(u32, metadata[12..16], fnv1a(source), .little);

    const bundled = try packBundle(allocator, source, &metadata);
    defer allocator.free(bundled);
    const split = try splitBundle(bundled);
    try std.testing.expectEqualSlices(u8, source, split.source);
    try std.testing.expectEqualSlices(u8, &metadata, split.metadata);
}
