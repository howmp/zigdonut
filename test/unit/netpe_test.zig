const std = @import("std");
const netpe = @import("netpe");

const allocator = std.testing.allocator;

fn put16(buf: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, buf[off..][0..2], v, .little);
}

fn put32(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .little);
}

fn put64(buf: []u8, off: usize, v: u64) void {
    std.mem.writeInt(u64, buf[off..][0..8], v, .little);
}

const Metadata = enum { valid, bad_signature, no_nul_tail };

const PeOptions = struct {
    pe32_plus: bool = false,
    machine: ?u16 = null,
    dll: bool = false,
    com_rva: u32 = 0x1100,
    export_rva: u32 = 0,
    metadata: Metadata = .valid,
    runtime: []const u8 = "v4.0.30319",
    version_len: ?u32 = null,
    metadata_in_headers: bool = false,
    meta_rva: ?u32 = null,
    fill_tail: u8 = 0,
    ndirs: u32 = 16,
    bad_nt_signature: bool = false,
    bad_optional_magic: bool = false,
};

fn rvaToFile(rva: u32) ?usize {
    if (rva < 0x200) return rva;
    if (rva >= 0x1000 and rva < 0x1000 + 0x400) return 0x200 + (rva - 0x1000);
    return null;
}

fn buildPe(opts: PeOptions) ![]u8 {
    const size: usize = 0x600;
    const buf = try allocator.alloc(u8, size);
    errdefer allocator.free(buf);
    @memset(buf, 0);

    // DOS header
    put16(buf, 0, 0x5A4D);
    put32(buf, 0x3C, 0x80);

    // NT headers
    const nt = 0x80;
    put32(buf, nt, if (opts.bad_nt_signature) 0xDEADBEEF else 0x00004550);
    const fh = nt + 4;
    put16(buf, fh, opts.machine orelse if (opts.pe32_plus) 0x8664 else 0x14C);
    put16(buf, fh + 2, 1);
    const size_opt: u16 = if (opts.pe32_plus) 240 else 224;
    put16(buf, fh + 16, size_opt);
    put16(buf, fh + 18, 0x0102 | (if (opts.dll) @as(u16, 0x2000) else 0));

    const opt = nt + 24;
    put16(buf, opt, if (opts.bad_optional_magic) 0x999 else if (opts.pe32_plus) 0x20B else 0x10B);
    if (opts.pe32_plus) {
        put64(buf, opt + 24, 0x140000000);
    } else {
        put32(buf, opt + 28, 0x400000);
    }
    put32(buf, opt + 32, 0x1000); // SectionAlignment
    put32(buf, opt + 36, 0x200); // FileAlignment
    put32(buf, opt + 56, 0x3000); // SizeOfImage
    put32(buf, opt + 60, 0x200); // SizeOfHeaders

    const ndirs_off = opt + (if (opts.pe32_plus) @as(usize, 108) else 92);
    const dd_off = opt + (if (opts.pe32_plus) @as(usize, 112) else 96);
    put32(buf, ndirs_off, opts.ndirs);
    if (opts.ndirs > 14) {
        put32(buf, dd_off, opts.export_rva); // export directory
        put32(buf, dd_off + 14 * 8, opts.com_rva); // COM descriptor
        put32(buf, dd_off + 14 * 8 + 4, 72);
    }

    const sh = opt + size_opt;
    @memcpy(buf[sh .. sh + 5], ".text");
    put32(buf, sh + 8, 0x1000);
    put32(buf, sh + 12, 0x1000);
    put32(buf, sh + 16, 0x400);
    put32(buf, sh + 20, 0x200);
    put32(buf, sh + 36, 0x60000020);

    const meta_rva = opts.meta_rva orelse if (opts.metadata_in_headers) @as(u32, 0x1B0) else @as(u32, 0x1200);
    const com_off = if (opts.com_rva == 0) null else rvaToFile(opts.com_rva);
    const meta_off = rvaToFile(meta_rva);

    if (com_off) |off| {
        put32(buf, off, 72);
        put16(buf, off + 4, 2);
        put16(buf, off + 6, 5);
        put32(buf, off + 8, meta_rva);
        put32(buf, off + 12, 0x100);
        put32(buf, off + 20, 0x06000001);
    }

    if (meta_off) |off| {
        if (opts.metadata == .bad_signature) {
            put32(buf, off, 0);
        } else {
            put32(buf, off, 0x424A5342);
        }
        put16(buf, off + 4, 1);
        put16(buf, off + 6, 1);
        const default_vlen: u32 = @intCast((opts.runtime.len + 1 + 3) & ~@as(usize, 3));
        put32(buf, off + 12, opts.version_len orelse default_vlen);
        @memcpy(buf[off + 16 .. off + 16 + opts.runtime.len], opts.runtime);
        if (opts.fill_tail != 0) {
            const start = off + 16 + opts.runtime.len;
            @memset(buf[start..], opts.fill_tail);
        }
    }

    return buf;
}

test "non-PE data is rejected" {
    try std.testing.expectError(error.NotPE, netpe.detect("not a PE file"));
    try std.testing.expectError(error.NotPE, netpe.detect("\x7fELF\x02\x01\x01"));
    try std.testing.expectError(error.NotPE, netpe.detect(""));
}

test "MZ with an out-of-range e_lfanew is invalid" {
    var buf: [0x40]u8 = [_]u8{0} ** 0x40;
    put16(&buf, 0, 0x5A4D);
    put32(&buf, 0x3C, 0x1000);
    try std.testing.expectError(error.InvalidPE, netpe.detect(&buf));
}

test "valid PE without a COM descriptor is not .NET" {
    const buf = try buildPe(.{ .com_rva = 0 });
    defer allocator.free(buf);
    try std.testing.expect((try netpe.detect(buf)) == null);
}

test ".NET EXE PE32 metadata" {
    const buf = try buildPe(.{});
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expect(!info.is_dll);
    try std.testing.expect(!info.is_pe32_plus);
    try std.testing.expect(!info.is_mixed);
    try std.testing.expectEqual(@as(u16, 0x014C), info.machine);
    try std.testing.expectEqualStrings("v4.0.30319", info.runtime[0..info.runtime_len]);
}

test ".NET DLL flag" {
    const buf = try buildPe(.{ .dll = true });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expect(info.is_dll);
}

test ".NET PE32+ flag" {
    const buf = try buildPe(.{ .pe32_plus = true });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expect(info.is_pe32_plus);
    try std.testing.expectEqual(@as(u16, 0x8664), info.machine);
    try std.testing.expectEqualStrings("v4.0.30319", info.runtime[0..info.runtime_len]);
}

test ".NET ARM64 machine is reported" {
    const buf = try buildPe(.{ .pe32_plus = true, .machine = 0xAA64 });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expect(info.is_pe32_plus);
    try std.testing.expectEqual(@as(u16, 0xAA64), info.machine);
}

test "mixed-mode is detected through the export directory" {
    const buf = try buildPe(.{ .export_rva = 0x1000 });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expect(info.is_mixed);
}

test "bad BSJB signature still reports .NET but no runtime" {
    const buf = try buildPe(.{ .metadata = .bad_signature });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expectEqual(@as(usize, 0), info.runtime_len);
}

test "huge version length without NUL does not read out of bounds" {
    const buf = try buildPe(.{
        .metadata = .no_nul_tail,
        .runtime = "",
        .version_len = 0x1000,
        .fill_tail = 0x41,
    });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expect(info.runtime_len > 0);
    try std.testing.expect(info.runtime_len <= 63);
}

test "COM and metadata RVAs inside headers are mapped" {
    const buf = try buildPe(.{
        .com_rva = 0x100,
        .metadata_in_headers = true,
    });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expectEqualStrings("v4.0.30319", info.runtime[0..info.runtime_len]);
}

test "COM RVA outside all sections is tolerated" {
    const buf = try buildPe(.{ .com_rva = 0x9000 });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expectEqual(@as(usize, 0), info.runtime_len);
}

test "fewer than 15 data directories means not .NET" {
    const buf = try buildPe(.{ .ndirs = 14 });
    defer allocator.free(buf);
    try std.testing.expect((try netpe.detect(buf)) == null);
}

test "invalid NT signature and optional magic are rejected" {
    const bad_nt = try buildPe(.{ .bad_nt_signature = true });
    defer allocator.free(bad_nt);
    try std.testing.expectError(error.InvalidPE, netpe.detect(bad_nt));

    const bad_magic = try buildPe(.{ .bad_optional_magic = true });
    defer allocator.free(bad_magic);
    try std.testing.expectError(error.InvalidPE, netpe.detect(bad_magic));
}

test "custom runtime version is copied and truncated safely" {
    const buf = try buildPe(.{ .runtime = "v2.0.50727" });
    defer allocator.free(buf);
    const info = (try netpe.detect(buf)).?;
    try std.testing.expectEqualStrings("v2.0.50727", info.runtime[0..info.runtime_len]);

    const long = try buildPe(.{ .runtime = "v9.9.99999-abcdefghijklmnopqrstuvwxyz-0123456789-abcdefghijklmnopqrstuvwxyz" });
    defer allocator.free(long);
    const long_info = (try netpe.detect(long)).?;
    try std.testing.expect(long_info.runtime_len <= 63);
}

test "real non-.NET PE fixture is accepted as a PE" {
    const testdata = std.process.getEnvVarOwned(allocator, "ZIGDONUT_TESTDATA") catch return error.SkipZigTest;
    defer allocator.free(testdata);
    const path = try std.fs.path.join(allocator, &.{ testdata, "rusthello64.exe" });
    defer allocator.free(path);
    const data = std.fs.cwd().readFileAlloc(allocator, path, 1 << 24) catch return error.SkipZigTest;
    defer allocator.free(data);
    try std.testing.expect((try netpe.detect(data)) == null);
}
