const std = @import("std");
const cli = @import("args");

fn expectString(expected: []const u8, actual: []const u8) !void {
    try std.testing.expectEqualStrings(expected, actual);
}

test "defaults: infile outfile uses x64 and no wipe" {
    const opts = try cli.parse(&.{ "zigdonut", "in.bin", "out.sc" });
    try std.testing.expect(!opts.wipe_header);
    try std.testing.expectEqual(cli.Arch.x64, opts.arch);
    try std.testing.expect(!opts.arch_set);
    try expectString("in.bin", opts.infile);
    try expectString("out.sc", opts.outfile);
    try std.testing.expectEqual(@as(usize, 1), opts.count);
    try std.testing.expectEqualStrings("", opts.cls);
    try std.testing.expectEqualStrings("", opts.method);
    try std.testing.expectEqualStrings("", opts.args);
    try std.testing.expectEqualStrings("", opts.runtime);
    try std.testing.expectEqualStrings("", opts.domain);
    try std.testing.expect(!opts.seed_set);
    try std.testing.expect(!opts.dry_run);
}

test "-w sets wipe flag" {
    const opts = try cli.parse(&.{ "zigdonut", "-w", "in.bin", "out.sc" });
    try std.testing.expect(opts.wipe_header);
}

test "-a selects architecture" {
    const x86 = try cli.parse(&.{ "zigdonut", "-a", "x86", "in.bin", "out.sc" });
    try std.testing.expectEqual(cli.Arch.x86, x86.arch);
    const x64 = try cli.parse(&.{ "zigdonut", "-a", "x64", "in.bin", "out.sc" });
    try std.testing.expectEqual(cli.Arch.x64, x64.arch);
    const arm64 = try cli.parse(&.{ "zigdonut", "-a", "arm64", "in.bin", "out.sc" });
    try std.testing.expectEqual(cli.Arch.arm64, arm64.arch);
    try std.testing.expect(arm64.arch_set);
}

test "-c -m -p -r -d keep their values" {
    const opts = try cli.parse(&.{
        "zigdonut",
        "-c",
        "Demo.Lib",
        "-m",
        "Run",
        "-p",
        "a b",
        "-r",
        "v2.0.50727",
        "-d",
        "demo",
        "in.dll",
        "out.sc",
    });
    try std.testing.expectEqualStrings("Demo.Lib", opts.cls);
    try std.testing.expectEqualStrings("Run", opts.method);
    try std.testing.expectEqualStrings("a b", opts.args);
    try std.testing.expectEqualStrings("v2.0.50727", opts.runtime);
    try std.testing.expectEqualStrings("demo", opts.domain);
}

test "-s accepts decimal and hexadecimal seeds" {
    const decimal = try cli.parse(&.{ "zigdonut", "-s", "1234", "in.bin", "out.sc" });
    try std.testing.expect(decimal.seed_set);
    try std.testing.expectEqual(@as(u64, 1234), decimal.seed);

    const hex = try cli.parse(&.{ "zigdonut", "--seed", "0x1234", "in.bin", "out.sc" });
    try std.testing.expect(hex.seed_set);
    try std.testing.expectEqual(@as(u64, 0x1234), hex.seed);
}

test "-n and --count set the artifact count" {
    const short = try cli.parse(&.{ "zigdonut", "-n", "3", "in.bin", "out.sc" });
    try std.testing.expectEqual(@as(usize, 3), short.count);

    const long = try cli.parse(&.{ "zigdonut", "--count", "7", "in.bin", "out.sc" });
    try std.testing.expectEqual(@as(usize, 7), long.count);
}

test "--dry-run accepts one or two positional arguments" {
    const one = try cli.parse(&.{ "zigdonut", "--dry-run", "in.exe" });
    try std.testing.expect(one.dry_run);
    try expectString("in.exe", one.infile);
    try expectString("", one.outfile);

    const alias = try cli.parse(&.{ "zigdonut", "--dryrun", "in.exe", "ignored.sc" });
    try std.testing.expect(alias.dry_run);
    try expectString("in.exe", alias.infile);
    try expectString("ignored.sc", alias.outfile);
}

test "dry-run still requires an input file" {
    try std.testing.expectError(error.PositionalCount, cli.parse(&.{ "zigdonut", "--dry-run" }));
}

test "-h and --help stop parsing" {
    const short = try cli.parse(&.{ "zigdonut", "-h", "ignored" });
    try std.testing.expect(short.help);
    const long = try cli.parse(&.{ "zigdonut", "--help" });
    try std.testing.expect(long.help);
}

test "option without value is rejected" {
    try std.testing.expectError(error.MissingValue, cli.parse(&.{ "zigdonut", "-w", "-c" }));
    try std.testing.expectError(error.MissingValue, cli.parse(&.{ "zigdonut", "-p" }));
}

test "unknown option is rejected" {
    try std.testing.expectError(error.UnknownOption, cli.parse(&.{ "zigdonut", "--nope", "in", "out" }));
}

test "wrong positional count is rejected" {
    try std.testing.expectError(error.PositionalCount, cli.parse(&.{"zigdonut"}));
    try std.testing.expectError(error.PositionalCount, cli.parse(&.{ "zigdonut", "in.bin" }));
    try std.testing.expectError(error.TooManyPositionals, cli.parse(&.{ "zigdonut", "a", "b", "c" }));
}

test "bad -a value is rejected" {
    try std.testing.expectError(error.BadArch, cli.parse(&.{ "zigdonut", "-a", "arm", "in", "out" }));
}

test "bad seed is rejected" {
    try std.testing.expectError(error.BadSeed, cli.parse(&.{ "zigdonut", "-s", "nope", "in", "out" }));
}

test "bad count is rejected" {
    try std.testing.expectError(error.BadCount, cli.parse(&.{ "zigdonut", "-n", "0", "in", "out" }));
    try std.testing.expectError(error.BadCount, cli.parse(&.{ "zigdonut", "--count", "nope", "in", "out" }));
}

test "empty argv is rejected" {
    try std.testing.expectError(error.NoProgramName, cli.parse(&.{}));
}
