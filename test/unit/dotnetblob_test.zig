const std = @import("std");
const blob = @import("dotnetblob");

const allocator = std.testing.allocator;

fn rd16(p: []const u8, off: usize) u16 {
    return @as(u16, p[off]) | (@as(u16, p[off + 1]) << 8);
}

fn rd32(p: []const u8, off: usize) u32 {
    return @as(u32, p[off]) |
        (@as(u32, p[off + 1]) << 8) |
        (@as(u32, p[off + 2]) << 16) |
        (@as(u32, p[off + 3]) << 24);
}

fn sampleInput() blob.Input {
    return .{
        .typ = blob.type_exe,
        .runtime = "v4.0.30319",
        .domain = "demo",
        .cls = "Demo.Lib",
        .method = "Run",
        .args = "a b",
        .assembly = "MZ fake assembly",
    };
}

fn writeSample() ![]u8 {
    const in = sampleInput();
    const buf = try allocator.alloc(u8, blob.encodedLen(in));
    errdefer allocator.free(buf);
    _ = try blob.write(buf, in);
    return buf;
}

test "header layout" {
    try std.testing.expectEqual(@as(usize, 28), @sizeOf(blob.Header));
    try std.testing.expectEqual(@as(usize, 0), @offsetOf(blob.Header, "magic"));
    try std.testing.expectEqual(@as(usize, 4), @offsetOf(blob.Header, "version"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(blob.Header, "typ"));
    try std.testing.expectEqual(@as(usize, 12), @offsetOf(blob.Header, "asm_len"));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(blob.Header, "runtime_len"));
    try std.testing.expectEqual(@as(usize, 18), @offsetOf(blob.Header, "domain_len"));
    try std.testing.expectEqual(@as(usize, 20), @offsetOf(blob.Header, "class_len"));
    try std.testing.expectEqual(@as(usize, 22), @offsetOf(blob.Header, "method_len"));
    try std.testing.expectEqual(@as(usize, 24), @offsetOf(blob.Header, "args_len"));
    try std.testing.expectEqual(@as(usize, 26), @offsetOf(blob.Header, "reserved"));
}

test "write then parse preserves every field" {
    const in = sampleInput();
    const buf = try allocator.alloc(u8, blob.encodedLen(in));
    defer allocator.free(buf);
    const encoded = try blob.write(buf, in);
    try std.testing.expectEqual(blob.encodedLen(in), encoded.len);

    try std.testing.expectEqual(blob.magic, rd32(encoded, 0));
    try std.testing.expectEqual(blob.version, rd32(encoded, 4));
    try std.testing.expectEqual(blob.type_exe, rd32(encoded, 8));
    try std.testing.expectEqual(@as(u32, @intCast(in.assembly.len)), rd32(encoded, 12));
    try std.testing.expectEqual(@as(u16, @intCast(in.runtime.len)), rd16(encoded, 16));

    const parsed = try blob.parse(encoded);
    try std.testing.expectEqual(in.typ, parsed.typ);
    try std.testing.expectEqualStrings(in.runtime, parsed.runtime);
    try std.testing.expectEqualStrings(in.domain, parsed.domain);
    try std.testing.expectEqualStrings(in.cls, parsed.cls);
    try std.testing.expectEqualStrings(in.method, parsed.method);
    try std.testing.expectEqualStrings(in.args, parsed.args);
    try std.testing.expectEqualStrings(in.assembly, parsed.assembly);
}

test "DLL type and empty optional strings" {
    const in = blob.Input{
        .typ = blob.type_dll,
        .runtime = "",
        .domain = "",
        .cls = "Demo.Lib",
        .method = "Run",
        .args = "",
        .assembly = "MZ",
    };
    const buf = try allocator.alloc(u8, blob.encodedLen(in));
    defer allocator.free(buf);
    const parsed = try blob.parse(try blob.write(buf, in));
    try std.testing.expectEqual(blob.type_dll, parsed.typ);
    try std.testing.expectEqualStrings("", parsed.runtime);
    try std.testing.expectEqualStrings("", parsed.domain);
    try std.testing.expectEqualStrings("", parsed.args);
}

test "args boundary: 0 and 8100 accepted, 8101 rejected" {
    const zero = blob.Input{ .typ = blob.type_exe, .args = "", .assembly = "MZ" };
    const zero_buf = try allocator.alloc(u8, blob.encodedLen(zero));
    defer allocator.free(zero_buf);
    const zero_parsed = try blob.parse(try blob.write(zero_buf, zero));
    try std.testing.expectEqual(@as(usize, 0), zero_parsed.args.len);

    const args = try allocator.alloc(u8, blob.max_args);
    defer allocator.free(args);
    @memset(args, 'a');
    const max = blob.Input{ .typ = blob.type_exe, .args = args, .assembly = "MZ" };
    const max_buf = try allocator.alloc(u8, blob.encodedLen(max));
    defer allocator.free(max_buf);
    const max_parsed = try blob.parse(try blob.write(max_buf, max));
    try std.testing.expectEqual(blob.max_args, max_parsed.args.len);

    const too_long = try allocator.alloc(u8, blob.max_args + 1);
    defer allocator.free(too_long);
    @memset(too_long, 'a');
    const bad = blob.Input{ .typ = blob.type_exe, .args = too_long, .assembly = "MZ" };
    const bad_buf = try allocator.alloc(u8, blob.encodedLen(bad));
    defer allocator.free(bad_buf);
    try std.testing.expectError(error.ArgsTooLong, blob.write(bad_buf, bad));
}

test "name boundary: 255 bytes accepted, 256 rejected" {
    const name255 = try allocator.alloc(u8, 255);
    defer allocator.free(name255);
    @memset(name255, 'n');
    const ok = blob.Input{ .typ = blob.type_exe, .runtime = name255, .assembly = "MZ" };
    const ok_buf = try allocator.alloc(u8, blob.encodedLen(ok));
    defer allocator.free(ok_buf);
    const parsed = try blob.parse(try blob.write(ok_buf, ok));
    try std.testing.expectEqual(@as(usize, 255), parsed.runtime.len);

    const name256 = try allocator.alloc(u8, 256);
    defer allocator.free(name256);
    @memset(name256, 'n');
    const bad = blob.Input{ .typ = blob.type_exe, .runtime = name256, .assembly = "MZ" };
    const bad_buf = try allocator.alloc(u8, blob.encodedLen(bad));
    defer allocator.free(bad_buf);
    try std.testing.expectError(error.NameTooLong, blob.write(bad_buf, bad));
}

test "parse rejects truncated blobs without reading out of bounds" {
    const encoded = try writeSample();
    defer allocator.free(encoded);

    try std.testing.expectError(error.TooSmall, blob.parse(encoded[0..27]));

    var cut: usize = blob.header_len;
    while (cut < encoded.len) : (cut += 1) {
        const err = blob.parse(encoded[0..cut]);
        try std.testing.expect(err == error.Truncated or err == error.LengthMismatch);
    }
}

test "parse rejects bad magic, version, type, and trailing data" {
    const encoded = try writeSample();
    defer allocator.free(encoded);

    const bad_magic = try allocator.dupe(u8, encoded);
    defer allocator.free(bad_magic);
    bad_magic[0] ^= 0xFF;
    try std.testing.expectError(error.BadMagic, blob.parse(bad_magic));

    const bad_version = try allocator.dupe(u8, encoded);
    defer allocator.free(bad_version);
    bad_version[4] = 2;
    try std.testing.expectError(error.BadVersion, blob.parse(bad_version));

    const bad_type = try allocator.dupe(u8, encoded);
    defer allocator.free(bad_type);
    bad_type[8] = 3;
    try std.testing.expectError(error.InvalidType, blob.parse(bad_type));

    const trailing = try allocator.alloc(u8, encoded.len + 1);
    defer allocator.free(trailing);
    @memcpy(trailing[0..encoded.len], encoded);
    trailing[encoded.len] = 0;
    try std.testing.expectError(error.LengthMismatch, blob.parse(trailing));
}

test "parse rejects an assembly length that would overflow a 32-bit offset" {
    const encoded = try writeSample();
    defer allocator.free(encoded);

    const huge_len = try allocator.dupe(u8, encoded);
    defer allocator.free(huge_len);
    huge_len[12] = 0xFF;
    huge_len[13] = 0xFF;
    huge_len[14] = 0xFF;
    huge_len[15] = 0xFF;
    try std.testing.expectError(error.Truncated, blob.parse(huge_len));
}

test "write rejects invalid type" {
    const in = blob.Input{ .typ = 3, .assembly = "MZ" };
    var buf: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidType, blob.write(&buf, in));
}

test "write rejects a too-small output buffer" {
    const in = blob.Input{ .typ = blob.type_exe, .assembly = "MZ" };
    var buf: [blob.header_len]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, blob.write(&buf, in));
}

test "runtime candidates follow v4, v2, metadata order" {
    const a = blob.runtimeCandidates("v3.5.21022");
    try std.testing.expectEqualStrings("v4.0.30319", a[0].?);
    try std.testing.expectEqualStrings("v2.0.50727", a[1].?);
    try std.testing.expectEqualStrings("v3.5.21022", a[2].?);

    const b = blob.runtimeCandidates("");
    try std.testing.expectEqualStrings("v4.0.30319", b[0].?);
    try std.testing.expectEqualStrings("v2.0.50727", b[1].?);
    try std.testing.expect(b[2] == null);
}
