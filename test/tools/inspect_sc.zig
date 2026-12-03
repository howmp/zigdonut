//! Inspect and validate a zigdonut `.sc` envelope.
//!
//! Usage:
//!   inspect_sc <file.sc> [options]
//!
//! Options:
//!   --raw-out <path>          write the decompressed payload
//!   --loader-file <path>      require the embedded loader provenance hash to match this bundled loader
//!   --loader-source-out <p>   write the executable source bytes from --loader-file
//!   --loader-out <path>       write the transformed loader bytes
//!   --expect-kind pe|elf
//!   --expect-arch x86|x64|arm64|riscv64
//!   --expect-wipe 0|1
//!   --expect-type 1|2
//!   --expect-runtime <s>
//!   --expect-domain <s>
//!   --expect-class <s>
//!   --expect-method <s>
//!   --expect-args-len <n>
//!   --expect-asm-len <n>

const std = @import("std");
const env = @import("envelope");
const blob = @import("dotnetblob");
const depack = @import("depack");
const loader_meta = @import("loader_meta");

const allocator = std.heap.page_allocator;

const Options = struct {
    file: []const u8 = "",
    raw_out: ?[]const u8 = null,
    loader_file: ?[]const u8 = null,
    loader_source_out: ?[]const u8 = null,
    loader_out: ?[]const u8 = null,
    expect_kind: ?env.Kind = null,
    expect_arch: ?env.Arch = null,
    expect_wipe: ?u8 = null,
    expect_type: ?u32 = null,
    expect_runtime: ?[]const u8 = null,
    expect_domain: ?[]const u8 = null,
    expect_class: ?[]const u8 = null,
    expect_method: ?[]const u8 = null,
    expect_args_len: ?usize = null,
    expect_asm_len: ?usize = null,
};

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("FAIL: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn usage() noreturn {
    std.debug.print(
        \\usage: inspect_sc <file.sc> [--raw-out <path>] [--loader-file <path>] [--loader-source-out <path>] [--loader-out <path>]
        \\       [--expect-kind pe|elf] [--expect-arch x86|x64|arm64|riscv64] [--expect-wipe 0|1] [--expect-type 1|2]
        \\       [--expect-runtime <s>] [--expect-domain <s>] [--expect-class <s>]
        \\       [--expect-method <s>] [--expect-args-len <n>] [--expect-asm-len <n>]
        \\
    , .{});
    std.process.exit(2);
}

fn needValue(args: []const []const u8, i: *usize) []const u8 {
    if (i.* + 1 >= args.len) usage();
    i.* += 1;
    return args[i.*];
}

fn parseArgs() Options {
    const args = std.process.argsAlloc(allocator) catch usage();
    var opts = Options{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--raw-out")) {
            opts.raw_out = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--loader-file")) {
            opts.loader_file = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--loader-source-out")) {
            opts.loader_source_out = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--loader-out")) {
            opts.loader_out = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--expect-kind")) {
            const v = needValue(args, &i);
            if (std.mem.eql(u8, v, "pe")) {
                opts.expect_kind = .pe;
            } else if (std.mem.eql(u8, v, "elf")) {
                opts.expect_kind = .elf;
            } else usage();
        } else if (std.mem.eql(u8, a, "--expect-arch")) {
            const v = needValue(args, &i);
            if (std.mem.eql(u8, v, "x86")) {
                opts.expect_arch = .x86;
            } else if (std.mem.eql(u8, v, "x64")) {
                opts.expect_arch = .x64;
            } else if (std.mem.eql(u8, v, "arm64")) {
                opts.expect_arch = .arm64;
            } else if (std.mem.eql(u8, v, "riscv64")) {
                opts.expect_arch = .riscv64;
            } else usage();
        } else if (std.mem.eql(u8, a, "--expect-wipe")) {
            const v = needValue(args, &i);
            if (std.mem.eql(u8, v, "0")) {
                opts.expect_wipe = 0;
            } else if (std.mem.eql(u8, v, "1")) {
                opts.expect_wipe = 1;
            } else usage();
        } else if (std.mem.eql(u8, a, "--expect-type")) {
            const v = needValue(args, &i);
            opts.expect_type = std.fmt.parseInt(u32, v, 10) catch usage();
        } else if (std.mem.eql(u8, a, "--expect-runtime")) {
            opts.expect_runtime = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--expect-domain")) {
            opts.expect_domain = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--expect-class")) {
            opts.expect_class = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--expect-method")) {
            opts.expect_method = needValue(args, &i);
        } else if (std.mem.eql(u8, a, "--expect-args-len")) {
            opts.expect_args_len = std.fmt.parseInt(usize, needValue(args, &i), 10) catch usage();
        } else if (std.mem.eql(u8, a, "--expect-asm-len")) {
            opts.expect_asm_len = std.fmt.parseInt(usize, needValue(args, &i), 10) catch usage();
        } else if (std.mem.startsWith(u8, a, "-")) {
            usage();
        } else {
            if (opts.file.len != 0) usage();
            opts.file = a;
        }
    }
    if (opts.file.len == 0 or (opts.loader_source_out != null and opts.loader_file == null)) usage();
    return opts;
}

fn readFile(path: []const u8) []u8 {
    return std.fs.cwd().readFileAlloc(allocator, path, 1 << 30) catch |err| {
        fail("read {s}: {s}", .{ path, @errorName(err) });
    };
}

fn expectField(name: []const u8, expected: []const u8, actual: []const u8) void {
    if (!std.mem.eql(u8, expected, actual)) {
        fail("{s}: expected '{s}', got '{s}'", .{ name, expected, actual });
    }
}

pub fn main() !void {
    const opts = parseArgs();
    const sc = readFile(opts.file);
    defer allocator.free(sc);

    const parsed = env.parse(sc) catch |err| {
        fail("{s}: bad envelope: {s}", .{ opts.file, @errorName(err) });
    };

    if (opts.expect_kind) |kind| {
        if (kind != parsed.kind) fail("kind: expected {s}, got {s}", .{ @tagName(kind), @tagName(parsed.kind) });
    }
    if (opts.expect_arch) |arch| {
        if (arch != parsed.arch) fail("arch: expected {s}, got {s}", .{ @tagName(arch), @tagName(parsed.arch) });
    }
    if (opts.expect_wipe) |wipe| {
        const actual = parsed.wipe orelse fail("wipe: ELF envelopes have no wipe flag", .{});
        if (wipe != actual) fail("wipe: expected {d}, got {d}", .{ wipe, actual });
    }
    if (opts.loader_file) |loader_path| {
        const artifact = readFile(loader_path);
        defer allocator.free(artifact);
        const bundle = loader_meta.splitBundle(artifact) catch |err| {
            fail("loader bundle {s}: {s}", .{ loader_path, @errorName(err) });
        };
        if (opts.loader_source_out) |source_path| {
            std.fs.cwd().writeFile(.{ .sub_path = source_path, .data = bundle.source }) catch |err| {
                fail("write {s}: {s}", .{ source_path, @errorName(err) });
            };
        }
        const expected_hash = fnv1a(bundle.source);
        if (expected_hash != parsed.layout.source_hash) {
            fail("loader: {s} source hash 0x{x:0>8} does not match embedded source hash 0x{x:0>8}", .{
                loader_path, expected_hash, parsed.layout.source_hash,
            });
        }
    }

    const encrypted = try allocator.alloc(u8, parsed.packlen);
    defer allocator.free(encrypted);
    for (parsed.payload, 0..) |byte, i| encrypted[i] = byte ^ parsed.key[i & 127];

    const raw = try allocator.alloc(u8, parsed.rawlen);
    defer allocator.free(raw);
    @memset(raw, 0);
    depack.depack(encrypted, raw);

    if (opts.raw_out) |raw_path| {
        std.fs.cwd().writeFile(.{ .sub_path = raw_path, .data = raw }) catch |err| {
            fail("write {s}: {s}", .{ raw_path, @errorName(err) });
        };
    }
    if (opts.loader_out) |loader_path| {
        std.fs.cwd().writeFile(.{ .sub_path = loader_path, .data = parsed.loader }) catch |err| {
            fail("write {s}: {s}", .{ loader_path, @errorName(err) });
        };
    }

    const stdout = std.io.getStdOut().writer();
    try stdout.print("kind={s} arch={s} wipe={s} rlen={d} packlen={d} loader_len={d} layout_seed=0x{x} loader_src=0x{x:0>8} loader_out=0x{x:0>8} junk={d} layout_flags=0x{x}\n", .{
        @tagName(parsed.kind),
        @tagName(parsed.arch),
        if (parsed.wipe) |w| if (w != 0) "1" else "0" else "-",
        parsed.rawlen,
        parsed.packlen,
        parsed.loader.len,
        parsed.layout.seed,
        parsed.layout.source_hash,
        parsed.layout.output_hash,
        parsed.layout.junk_count,
        parsed.layout.flags,
    });

    if (parsed.kind == .pe) {
        const maybe_blob = blob.parse(raw);
        if (maybe_blob) |b| {
            try stdout.print(
                "blob magic={x} version={d} type={d} asm_len={d} runtime='{s}' domain='{s}' class='{s}' method='{s}' args_len={d}\n",
                .{ blob.magic, blob.version, b.typ, b.assembly.len, b.runtime, b.domain, b.cls, b.method, b.args.len },
            );
            if (opts.expect_type) |expected| {
                if (expected != b.typ) fail("type: expected {d}, got {d}", .{ expected, b.typ });
            }
            if (opts.expect_runtime) |expected| expectField("runtime", expected, b.runtime);
            if (opts.expect_domain) |expected| expectField("domain", expected, b.domain);
            if (opts.expect_class) |expected| expectField("class", expected, b.cls);
            if (opts.expect_method) |expected| expectField("method", expected, b.method);
            if (opts.expect_args_len) |expected| {
                if (expected != b.args.len) fail("args_len: expected {d}, got {d}", .{ expected, b.args.len });
            }
            if (opts.expect_asm_len) |expected| {
                if (expected != b.assembly.len) fail("asm_len: expected {d}, got {d}", .{ expected, b.assembly.len });
            }
            if (b.assembly.len < 2 or b.assembly[0] != 'M' or b.assembly[1] != 'Z') {
                fail("assembly does not start with MZ", .{});
            }
        } else |err| {
            if (opts.expect_type != null or opts.expect_runtime != null or
                opts.expect_domain != null or opts.expect_class != null or
                opts.expect_method != null or opts.expect_args_len != null or
                opts.expect_asm_len != null)
            {
                fail("not a .NET blob: {s}", .{@errorName(err)});
            }
            if (raw.len < 2 or raw[0] != 'M' or raw[1] != 'Z') fail("PE payload does not start with MZ", .{});
            try stdout.print("blob=none pe_sig=5a4d asm_len={d}\n", .{raw.len});
        }
    } else {
        if (raw.len < 4 or !std.mem.eql(u8, raw[0..4], "\x7fELF")) fail("ELF payload has no ELF magic", .{});
        try stdout.print("elf class={d} data={d} type={d} machine={d} len={d}\n", .{
            raw[4], raw[5], rd16(raw, 16), rd16(raw, 18), raw.len,
        });
    }
}

fn rd16(p: []const u8, off: usize) u16 {
    return @as(u16, p[off]) | (@as(u16, p[off + 1]) << 8);
}

fn fnv1a(data: []const u8) u32 {
    var h: u32 = 0x811c9dc5;
    for (data) |b| {
        h ^= b;
        h *%= 0x01000193;
    }
    return h;
}
