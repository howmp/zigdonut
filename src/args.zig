//! Pure command-line parser for the generator.
//!
//! Kept free of libc/Windows dependencies so it can be unit tested on the host
//! and reused by the cross-compiled generator.

const std = @import("std");

pub const Arch = enum { x86, x64, arm64 };

pub const Options = struct {
    wipe_header: bool = false,
    arch: Arch = .x64,
    arch_set: bool = false,
    cls: []const u8 = "",
    method: []const u8 = "",
    args: []const u8 = "",
    runtime: []const u8 = "",
    domain: []const u8 = "",
    seed: u64 = 0,
    seed_set: bool = false,
    count: usize = 1,
    infile: []const u8 = "",
    outfile: []const u8 = "",
    dry_run: bool = false,
    help: bool = false,
};

pub const ParseError = error{
    /// An option that needs a value was the last argument.
    MissingValue,
    /// Option name is not recognized.
    UnknownOption,
    /// -a value is not x86, x64, or arm64.
    BadArch,
    BadSeed,
    /// -n value is not a positive integer.
    BadCount,
    /// Exactly two positional arguments (infile, outfile) are required
    /// unless --dry-run is set, in which case infile is sufficient.
    PositionalCount,
    /// More than two positional arguments.
    TooManyPositionals,
    /// argv did not even contain the program name.
    NoProgramName,
};

/// Parse `argv` (including the program name at index 0).
///
/// The returned string slices point into `argv`, so the caller must keep the
/// argument storage alive for as long as the options are used.
pub fn parse(argv: []const [*:0]const u8) ParseError!Options {
    if (argv.len == 0) return error.NoProgramName;

    var opts = Options{};
    var pos: [2][]const u8 = undefined;
    var npos: usize = 0;

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const a = std.mem.span(argv[i]);

        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            opts.help = true;
            return opts;
        }
        if (std.mem.eql(u8, a, "-w")) {
            opts.wipe_header = true;
            continue;
        }
        if (std.mem.eql(u8, a, "--dry-run") or std.mem.eql(u8, a, "--dryrun")) {
            opts.dry_run = true;
            continue;
        }

        if (a.len > 0 and a[0] == '-') {
            if (i + 1 >= argv.len) return error.MissingValue;
            const v = std.mem.span(argv[i + 1]);
            i += 1;

            if (std.mem.eql(u8, a, "-a")) {
                if (std.mem.eql(u8, v, "x86")) {
                    opts.arch = .x86;
                } else if (std.mem.eql(u8, v, "x64")) {
                    opts.arch = .x64;
                } else if (std.mem.eql(u8, v, "arm64")) {
                    opts.arch = .arm64;
                } else {
                    return error.BadArch;
                }
                opts.arch_set = true;
            } else if (std.mem.eql(u8, a, "-c")) {
                opts.cls = v;
            } else if (std.mem.eql(u8, a, "-m")) {
                opts.method = v;
            } else if (std.mem.eql(u8, a, "-p")) {
                opts.args = v;
            } else if (std.mem.eql(u8, a, "-r")) {
                opts.runtime = v;
            } else if (std.mem.eql(u8, a, "-d")) {
                opts.domain = v;
            } else if (std.mem.eql(u8, a, "-s") or std.mem.eql(u8, a, "--seed")) {
                opts.seed = std.fmt.parseInt(u64, v, 0) catch return error.BadSeed;
                opts.seed_set = true;
            } else if (std.mem.eql(u8, a, "-n") or std.mem.eql(u8, a, "--count")) {
                opts.count = std.fmt.parseInt(usize, v, 10) catch return error.BadCount;
                if (opts.count == 0) return error.BadCount;
            } else if (std.mem.eql(u8, a, "--dry-run") or std.mem.eql(u8, a, "--dryrun")) {
                return error.UnknownOption;
            } else {
                return error.UnknownOption;
            }
            continue;
        }

        if (npos >= pos.len) return error.TooManyPositionals;
        pos[npos] = a;
        npos += 1;
    }

    if (opts.dry_run) {
        if (npos == 0) return error.PositionalCount;
    } else if (npos != pos.len) {
        return error.PositionalCount;
    }
    opts.infile = pos[0];
    if (npos == pos.len) opts.outfile = pos[1];
    return opts;
}
