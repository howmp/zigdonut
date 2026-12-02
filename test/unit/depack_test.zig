const std = @import("std");
const depack = @import("depack");
const c = @cImport({
    @cInclude("shrink.h");
    @cInclude("expand.h");
});

const allocator = std.testing.allocator;

fn roundTrip(data: []const u8) !void {
    const max = c.apultra_get_max_compressed_size(data.len);
    const compressed = try allocator.alloc(u8, max);
    defer allocator.free(compressed);

    const n = c.apultra_compress(data.ptr, compressed.ptr, data.len, max, 0, 0, 0, null, null);
    if (n == @as(usize, @bitCast(@as(isize, -1)))) return error.CompressFailed;
    try std.testing.expect(n > 0 and n <= max);

    const output = try allocator.alloc(u8, data.len);
    defer allocator.free(output);
    @memset(output, 0xCC);

    depack.aP_depack(@ptrCast(compressed.ptr), @ptrCast(output.ptr));
    try std.testing.expectEqualSlices(u8, data, output);
}

test "round-trip sizes with zero and repeated data" {
    const sizes = [_]usize{ 1, 2, 16, 255, 4096, 65536, 1024 * 1024 };
    for (sizes) |size| {
        const zeros = try allocator.alloc(u8, size);
        defer allocator.free(zeros);
        @memset(zeros, 0);
        try roundTrip(zeros);

        const repeated = try allocator.alloc(u8, size);
        defer allocator.free(repeated);
        for (repeated, 0..) |*byte, i| byte.* = @truncate(i * 31 + 7);
        try roundTrip(repeated);
    }
}

test "round-trip random data" {
    var prng = std.rand.DefaultPrng.init(0x5EED_1234);
    const random = prng.random();

    const sizes = [_]usize{ 1, 2, 16, 255, 4096, 65536 };
    for (sizes) |size| {
        const data = try allocator.alloc(u8, size);
        defer allocator.free(data);
        random.bytes(data);
        try roundTrip(data);
    }
}

test "fixed apultra vector" {
    // apultra_compress output for the 120-byte repeated text below.
    const compressed = [_]u8{
        0x7a, 0x00, 0x69, 0x67, 0x64, 0x6f, 0x6e, 0x75, 0x74, 0x2f,
        0x3a, 0x61, 0x70, 0xbb, 0x6c, 0x3b, 0x72, 0x01, 0x20, 0x66,
        0x69, 0x78, 0x65, 0x64, 0xd9, 0x76, 0xd1, 0x63, 0xf5, 0x6f,
        0xf9, 0x0a, 0x4f, 0x1e, 0xa9, 0x80, 0x00,
    };
    const expected = "zigdonut/apultra fixed vector\n" ** 4;
    var output: [expected.len]u8 = undefined;
    depack.aP_depack(@ptrCast(&compressed), @ptrCast(&output));
    try std.testing.expectEqualSlices(u8, expected, &output);
}
