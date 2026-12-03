const std = @import("std");
const env = @import("envelope");
const wire = @import("wire");

const allocator = std.testing.allocator;

fn rd32(p: []const u8, off: usize) u32 {
    return @as(u32, p[off]) |
        (@as(u32, p[off + 1]) << 8) |
        (@as(u32, p[off + 2]) << 16) |
        (@as(u32, p[off + 3]) << 24);
}

fn makeKey(byte: u8) [env.key_len]u8 {
    var key: [env.key_len]u8 = undefined;
    @memset(&key, byte);
    return key;
}

fn encodeCase(kind: env.Kind, arch: env.Arch, wipe: bool, rawlen: usize, payload: []const u8, loader: []const u8) ![]u8 {
    var key = makeKey(0x11);
    const payload_copy = try allocator.dupe(u8, payload);
    defer allocator.free(payload_copy);

    const total = env.encodedLen(kind, payload.len, loader.len, arch);
    const buf = try allocator.alloc(u8, total);
    errdefer allocator.free(buf);
    _ = try env.encode(buf, kind, rawlen, payload_copy, &key, wipe, loader, arch);
    return buf;
}

test "PE x64 envelope layout and round-trip" {
    const payload = [_]u8{ 1, 2, 3 };
    const loader = [_]u8{ 0xAA, 0xBB };
    const sc = try encodeCase(.pe, .x64, false, 0x1000, &payload, &loader);
    defer allocator.free(sc);

    try std.testing.expectEqual(wire.pe_header_len + payload.len + 1 + loader.len, sc.len);
    try std.testing.expectEqual(@as(u8, 0xE8), sc[0]);
    try std.testing.expectEqual(@as(u32, wire.pe_info_len + payload.len), rd32(sc, wire.instlen_off));
    try std.testing.expectEqual(@as(u32, 0x1000), rd32(sc, wire.info_off + wire.rawlen_off));
    try std.testing.expectEqual(@as(u32, payload.len), rd32(sc, wire.info_off + wire.packlen_off));
    for (sc[wire.info_off + wire.key_off .. wire.info_off + wire.key_off + wire.key_len]) |byte| {
        try std.testing.expectEqual(@as(u8, 0x11), byte);
    }
    try std.testing.expectEqual(@as(u8, 0), sc[wire.info_off + wire.wipe_off]);
    try std.testing.expectEqual(@as(u8, payload[0] ^ 0x11), sc[wire.pe_header_len]);
    try std.testing.expectEqual(@as(u8, 0x59), sc[wire.pe_header_len + payload.len]);
    try std.testing.expectEqualSlices(u8, &loader, sc[wire.pe_header_len + payload.len + 1 ..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Kind.pe, parsed.kind);
    try std.testing.expectEqual(env.Arch.x64, parsed.arch);
    try std.testing.expectEqual(@as(usize, 0x1000), parsed.rawlen);
    try std.testing.expectEqual(payload.len, parsed.packlen);
    try std.testing.expectEqual(@as(u8, 0), parsed.wipe.?);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);

    var decoded: [payload.len]u8 = undefined;
    for (parsed.payload, 0..) |byte, i| decoded[i] = byte ^ parsed.key[i & 127];
    try std.testing.expectEqualSlices(u8, &payload, &decoded);
}

test "PE x86 envelope has pop edx / push ecx / push edx trailer" {
    const payload = [_]u8{ 9, 8, 7, 6 };
    const loader = [_]u8{0xCC};
    const sc = try encodeCase(.pe, .x86, true, 0x2000, &payload, &loader);
    defer allocator.free(sc);

    const trailer = wire.pe_header_len + payload.len;
    try std.testing.expectEqual(@as(u8, 0x59), sc[trailer]);
    try std.testing.expectEqual(@as(u8, 0x5A), sc[trailer + 1]);
    try std.testing.expectEqual(@as(u8, 0x51), sc[trailer + 2]);
    try std.testing.expectEqual(@as(u8, 0x52), sc[trailer + 3]);
    try std.testing.expectEqualSlices(u8, &loader, sc[trailer + 4 ..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Kind.pe, parsed.kind);
    try std.testing.expectEqual(env.Arch.x86, parsed.arch);
    try std.testing.expectEqual(@as(u8, 1), parsed.wipe.?);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);
}

test "ELF envelope layout and round-trip" {
    const payload = [_]u8{ 4, 5, 6 };
    const loader = [_]u8{ 0x41, 0x42, 0x43 };
    const sc = try encodeCase(.elf, .x64, false, 0x3000, &payload, &loader);
    defer allocator.free(sc);

    try std.testing.expectEqual(wire.elf_header_len + payload.len + 2 + loader.len, sc.len);
    try std.testing.expectEqual(@as(u8, 0xE8), sc[0]);
    try std.testing.expectEqual(@as(u32, wire.elf_info_len + payload.len), rd32(sc, wire.instlen_off));
    try std.testing.expectEqual(@as(u32, 0x3000), rd32(sc, wire.info_off + wire.rawlen_off));
    try std.testing.expectEqual(@as(u32, payload.len), rd32(sc, wire.info_off + wire.packlen_off));
    try std.testing.expectEqual(@as(u8, 0x41), sc[wire.elf_header_len + payload.len]);
    try std.testing.expectEqual(@as(u8, 0x58), sc[wire.elf_header_len + payload.len + 1]);
    try std.testing.expectEqualSlices(u8, &loader, sc[wire.elf_header_len + payload.len + 2 ..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Kind.elf, parsed.kind);
    try std.testing.expectEqual(env.Arch.x64, parsed.arch);
    try std.testing.expectEqual(@as(?u8, null), parsed.wipe);
    try std.testing.expectEqual(@as(usize, 0x3000), parsed.rawlen);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);
}

test "encodedLen matches encode for common sizes" {
    const loader = [_]u8{ 1, 2, 3, 4 };
    const sizes = [_]usize{ 1, 2, 16, 255, 4096 };
    for (sizes) |n| {
        const payload = try allocator.alloc(u8, n);
        defer allocator.free(payload);
        @memset(payload, 0x5A);

        inline for (.{ env.Arch.x64, env.Arch.x86 }) |arch| {
            var key = makeKey(0);
            const total = env.encodedLen(.pe, n, loader.len, arch);
            const buf = try allocator.alloc(u8, total);
            defer allocator.free(buf);
            const payload_copy = try allocator.dupe(u8, payload);
            defer allocator.free(payload_copy);
            const sc = try env.encode(buf, .pe, n, payload_copy, &key, false, &loader, arch);
            try std.testing.expectEqual(total, sc.len);
        }

        var key = makeKey(0);
        const elf_total = env.encodedLen(.elf, n, loader.len, .x64);
        const elf_buf = try allocator.alloc(u8, elf_total);
        defer allocator.free(elf_buf);
        const payload_copy = try allocator.dupe(u8, payload);
        defer allocator.free(payload_copy);
        const elf_sc = try env.encode(elf_buf, .elf, n, payload_copy, &key, false, &loader, .x64);
        try std.testing.expectEqual(elf_total, elf_sc.len);

        inline for (.{ env.Arch.x86, env.Arch.arm64, env.Arch.riscv64 }) |arch| {
            const total = env.encodedLen(.elf, n, loader.len, arch);
            const buf = try allocator.alloc(u8, total);
            defer allocator.free(buf);
            const copy = try allocator.dupe(u8, payload);
            defer allocator.free(copy);
            const sc = try env.encode(buf, .elf, n, copy, &key, false, &loader, arch);
            try std.testing.expectEqual(total, sc.len);
        }
    }
}

test "encode does not mutate a reusable payload" {
    const payload = [_]u8{ 1, 2, 3, 4, 5 };
    const loader = [_]u8{0xAA};
    var key = makeKey(0x5A);
    const total = env.encodedLen(.pe, payload.len, loader.len, .x64);
    const buf = try allocator.alloc(u8, total);
    defer allocator.free(buf);

    _ = try env.encode(buf, .pe, 0x1000, &payload, &key, false, &loader, .x64);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5 }, &payload);
}

test "parse rejects malformed envelopes" {
    const payload = [_]u8{ 1, 2, 3 };
    const loader = [_]u8{0xAA};
    const sc = try encodeCase(.pe, .x64, false, 10, &payload, &loader);
    defer allocator.free(sc);

    try std.testing.expectError(error.TooSmall, env.parse(sc[0..10]));

    const bad_call = try allocator.dupe(u8, sc);
    defer allocator.free(bad_call);
    bad_call[0] = 0x90;
    try std.testing.expectError(error.BadCall, env.parse(bad_call));

    const bad_inst = try allocator.dupe(u8, sc);
    defer allocator.free(bad_inst);
    bad_inst[1] +%= 1;
    try std.testing.expectError(error.BadInstLen, env.parse(bad_inst));

    const bad_trailer = try allocator.dupe(u8, sc);
    defer allocator.free(bad_trailer);
    bad_trailer[wire.pe_header_len + payload.len] = 0x90;
    try std.testing.expectError(error.BadTrailer, env.parse(bad_trailer));

    const zero_pack = try allocator.dupe(u8, sc);
    defer allocator.free(zero_pack);
    zero_pack[wire.info_off + wire.packlen_off] = 0;
    try std.testing.expectError(error.BadPackLen, env.parse(zero_pack));

    const truncated = try allocator.dupe(u8, sc[0 .. sc.len - 1]);
    defer allocator.free(truncated);
    try std.testing.expectError(error.Truncated, env.parse(truncated));
}

test "encode rejects a too-small output buffer" {
    var key = makeKey(0);
    var payload = [_]u8{1};
    var loader = [_]u8{2};
    var buf: [10]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, env.encode(&buf, .pe, 1, &payload, &key, false, &loader, .x64));
}

test "ARM64 PE envelope uses adr/branch stub and aligned loader" {
    const payload = [_]u8{ 1, 2, 3, 4, 5 };
    const loader = [_]u8{ 0xAA, 0xBB, 0xCC };
    const sc = try encodeCase(.pe, .arm64, true, 0x4000, &payload, &loader);
    defer allocator.free(sc);

    try std.testing.expectEqual(@as(u32, wire.arm64_adr_x0_info), rd32(sc, 0));
    const loader_off = wire.pe_loader_offset(.arm64, payload.len);
    const branch = rd32(sc, 4);
    try std.testing.expectEqual(@as(u32, wire.arm64_branch_opcode), branch & 0xFC00_0000);
    const branch_target = 4 + @as(usize, branch & 0x03FF_FFFF) * 4;
    try std.testing.expectEqual(loader_off, branch_target);
    try std.testing.expectEqual(@as(u32, 0x4000), rd32(sc, wire.arm64_info_off));
    try std.testing.expectEqual(@as(u32, payload.len), rd32(sc, wire.arm64_info_off + 4));
    try std.testing.expectEqual(@as(u8, 1), sc[wire.arm64_info_off + wire.wipe_off]);
    try std.testing.expectEqualSlices(u8, &loader, sc[loader_off..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Arch.arm64, parsed.arch);
    try std.testing.expectEqual(payload.len, parsed.packlen);
    try std.testing.expectEqual(@as(?u8, 1), parsed.wipe);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);
}

test "i386 ELF envelope uses pop eax and cdecl stack layout" {
    const payload = [_]u8{ 7, 8, 9 };
    const loader = [_]u8{ 0x55, 0x89, 0xE5 };
    const sc = try encodeCase(.elf, .x86, false, 0x7000, &payload, &loader);
    defer allocator.free(sc);

    try std.testing.expectEqual(wire.elf_header_len + payload.len + 1 + loader.len, sc.len);
    try std.testing.expectEqual(@as(u8, 0xE8), sc[0]);
    try std.testing.expectEqual(@as(u32, wire.elf_info_len + payload.len), rd32(sc, wire.instlen_off));
    try std.testing.expectEqual(@as(u8, wire.pop_elf_x86), sc[wire.elf_header_len + payload.len]);
    try std.testing.expectEqualSlices(u8, &loader, sc[wire.elf_header_len + payload.len + 1 ..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Kind.elf, parsed.kind);
    try std.testing.expectEqual(env.Arch.x86, parsed.arch);
    try std.testing.expectEqual(@as(?u8, null), parsed.wipe);
    try std.testing.expectEqual(@as(usize, 1), parsed.trailer_len);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);
}

test "ARM64 ELF envelope passes info in x4" {
    const payload = [_]u8{ 1, 2, 3, 4, 5 };
    const loader = [_]u8{ 0x41, 0x42, 0x43 };
    const sc = try encodeCase(.elf, .arm64, false, 0x5000, &payload, &loader);
    defer allocator.free(sc);

    const header_len = wire.elf_header_len_for(.arm64);
    const loader_off = wire.elf_loader_offset(.arm64, payload.len);
    try std.testing.expectEqual(wire.align4(header_len + payload.len), loader_off);
    try std.testing.expectEqual(@as(u32, wire.arm64_adr_x4_info), rd32(sc, 0));
    const branch = rd32(sc, 4);
    try std.testing.expectEqual(@as(u32, wire.arm64_branch_opcode), branch & 0xFC00_0000);
    try std.testing.expectEqual(loader_off, 4 + @as(usize, branch & 0x03FF_FFFF) * 4);
    try std.testing.expectEqual(@as(u32, payload.len), rd32(sc, wire.arm64_info_off + wire.packlen_off));
    try std.testing.expectEqualSlices(u8, &loader, sc[loader_off..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Kind.elf, parsed.kind);
    try std.testing.expectEqual(env.Arch.arm64, parsed.arch);
    try std.testing.expectEqual(@as(?u8, null), parsed.wipe);
    try std.testing.expectEqual(header_len, parsed.header_len);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);
}

test "RISC-V ELF envelope preserves arguments and jumps to loader" {
    const payload = [_]u8{ 1, 2, 3, 4, 5 };
    const loader = [_]u8{ 0x13, 0x37, 0x57 };
    const sc = try encodeCase(.elf, .riscv64, false, 0x6000, &payload, &loader);
    defer allocator.free(sc);

    const header_len = wire.elf_header_len_for(.riscv64);
    const loader_off = wire.elf_loader_offset(.riscv64, payload.len);
    try std.testing.expectEqual(wire.align4(header_len + payload.len), loader_off);
    try std.testing.expectEqual(@as(u32, wire.riscv_auipc_a4_0), rd32(sc, 0));
    try std.testing.expectEqual(@as(u32, wire.riscv_addi_a4_a4_16), rd32(sc, 4));
    const auipc = rd32(sc, 8);
    const jalr = rd32(sc, 12);
    const hi = @as(i32, @bitCast(auipc & 0xFFFFF000));
    const lo = @as(i32, @bitCast(jalr & 0xFFFFF000)) >> 20;
    try std.testing.expectEqual(@as(i64, @intCast(loader_off)), @as(i64, 8) + hi + lo);
    try std.testing.expectEqualSlices(u8, &loader, sc[loader_off..]);

    const parsed = try env.parse(sc);
    try std.testing.expectEqual(env.Kind.elf, parsed.kind);
    try std.testing.expectEqual(env.Arch.riscv64, parsed.arch);
    try std.testing.expectEqual(@as(?u8, null), parsed.wipe);
    try std.testing.expectEqual(header_len, parsed.header_len);
    try std.testing.expectEqualSlices(u8, &loader, parsed.loader);
}

test "unsupported kind and architecture combinations are rejected" {
    var key = makeKey(0);
    var payload = [_]u8{1};
    var loader = [_]u8{2};
    var buf: [1024]u8 = undefined;
    try std.testing.expectError(error.UnsupportedArch, env.encode(&buf, .pe, 1, &payload, &key, false, &loader, .riscv64));
    try std.testing.expect(env.supports(.elf, .x86));
}
