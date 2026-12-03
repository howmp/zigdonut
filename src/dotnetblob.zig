//! Shared .NET blob format used by the generator and the Windows loader.
//!
//! Layout (little endian, no NUL terminators):
//!
//!   0   u32  magic "DLN1"            (0x314E4C44)
//!   4   u32  version (1)
//!   8   u32  module type (1=DLL, 2=EXE)
//!   12  u32  assembly length
//!   16  u16  runtime length
//!   18  u16  domain length
//!   20  u16  class length
//!   22  u16  method length
//!   24  u16  args length
//!   26  u16  reserved
//!   28  ...  runtime, domain, class, method, args, assembly (no NULs)
//!
//! The module is deliberately allocator- and OS-free: the same code runs in
//! host unit tests and inside the position-independent Windows loader.

const std = @import("std");
const wire = @import("wire");

pub const magic: u32 = 0x314E4C44; // "DLN1" as little-endian bytes
pub const version: u32 = 1;
pub const type_dll: u32 = 1;
pub const type_exe: u32 = 2;
pub const header_len: usize = 28;
/// Names must be shorter than this; 255 bytes is the maximum accepted length.
pub const max_name: usize = 256;
/// Maximum command line passed to Main/method.
pub const max_args: usize = 8100;

/// On-disk header layout; also used by tests to pin field offsets.
pub const Header = extern struct {
    magic: u32,
    version: u32,
    typ: u32,
    asm_len: u32,
    runtime_len: u16,
    domain_len: u16,
    class_len: u16,
    method_len: u16,
    args_len: u16,
    reserved: u16,
};

pub const Input = struct {
    typ: u32,
    runtime: []const u8 = "",
    domain: []const u8 = "",
    cls: []const u8 = "",
    method: []const u8 = "",
    args: []const u8 = "",
    assembly: []const u8,
};

// `parse` runs inside the carved shellcode. Keep these byte-by-byte helpers
// instead of `wire.rd16/rd32`: the `std.mem.readInt` form lets LLVM's SLP
// vectorizer fold the five length loads into one SSE load and compare them
// with masks stored in .rdata, which breaks the "no .rdata reference inside
// go..goEnd" invariant (check_shellcode catches it).
//
// They must stay `inline`: an out-of-line helper emitted after goEnd would be
// missing from the payload.
inline fn rd16(p: []const u8, off: usize) u16 {
    return @as(u16, p[off]) | (@as(u16, p[off + 1]) << 8);
}

inline fn rd32(p: []const u8, off: usize) u32 {
    return @as(u32, p[off]) |
        (@as(u32, p[off + 1]) << 8) |
        (@as(u32, p[off + 2]) << 16) |
        (@as(u32, p[off + 3]) << 24);
}

pub const WriteError = error{
    InvalidType,
    NameTooLong,
    ArgsTooLong,
    BufferTooSmall,
};

pub fn encodedLen(in: Input) usize {
    return header_len + in.runtime.len + in.domain.len + in.cls.len +
        in.method.len + in.args.len + in.assembly.len;
}

/// Serialize `in` into `buf`, returning the exact slice that was written.
pub fn write(buf: []u8, in: Input) WriteError![]u8 {
    if (in.typ != type_dll and in.typ != type_exe) return error.InvalidType;
    if (in.runtime.len >= max_name or in.domain.len >= max_name or
        in.cls.len >= max_name or in.method.len >= max_name) return error.NameTooLong;
    if (in.args.len > max_args) return error.ArgsTooLong;

    const total = encodedLen(in);
    if (buf.len < total) return error.BufferTooSmall;

    @memset(buf[0..header_len], 0);
    wire.wr32(buf, 0, magic);
    wire.wr32(buf, 4, version);
    wire.wr32(buf, 8, in.typ);
    wire.wr32(buf, 12, @intCast(in.assembly.len));
    wire.wr16(buf, 16, @intCast(in.runtime.len));
    wire.wr16(buf, 18, @intCast(in.domain.len));
    wire.wr16(buf, 20, @intCast(in.cls.len));
    wire.wr16(buf, 22, @intCast(in.method.len));
    wire.wr16(buf, 24, @intCast(in.args.len));

    var off: usize = header_len;
    @memcpy(buf[off .. off + in.runtime.len], in.runtime);
    off += in.runtime.len;
    @memcpy(buf[off .. off + in.domain.len], in.domain);
    off += in.domain.len;
    @memcpy(buf[off .. off + in.cls.len], in.cls);
    off += in.cls.len;
    @memcpy(buf[off .. off + in.method.len], in.method);
    off += in.method.len;
    @memcpy(buf[off .. off + in.args.len], in.args);
    off += in.args.len;
    @memcpy(buf[off .. off + in.assembly.len], in.assembly);
    off += in.assembly.len;
    std.debug.assert(off == total);

    return buf[0..total];
}

pub const Parsed = struct {
    typ: u32,
    runtime: []const u8,
    domain: []const u8,
    cls: []const u8,
    method: []const u8,
    args: []const u8,
    assembly: []const u8,
};

pub const ParseError = error{
    TooSmall,
    BadMagic,
    BadVersion,
    InvalidType,
    NameTooLong,
    ArgsTooLong,
    Truncated,
    LengthMismatch,
};

pub fn parse(blob: []const u8) ParseError!Parsed {
    if (blob.len < header_len) return error.TooSmall;
    if (rd32(blob, 0) != magic) return error.BadMagic;
    if (rd32(blob, 4) != version) return error.BadVersion;

    const typ = rd32(blob, 8);
    if (typ != type_dll and typ != type_exe) return error.InvalidType;

    const asm_len: usize = rd32(blob, 12);
    const rt_len: usize = rd16(blob, 16);
    const dm_len: usize = rd16(blob, 18);
    const cls_len: usize = rd16(blob, 20);
    const mth_len: usize = rd16(blob, 22);
    const arg_len: usize = rd16(blob, 24);

    if (rt_len >= max_name or dm_len >= max_name or cls_len >= max_name or mth_len >= max_name)
        return error.NameTooLong;
    if (arg_len > max_args) return error.ArgsTooLong;

    var off: usize = header_len;
    if (off > blob.len or rt_len > blob.len - off) return error.Truncated;
    const runtime = blob[off .. off + rt_len];
    off += rt_len;
    if (off > blob.len or dm_len > blob.len - off) return error.Truncated;
    const domain = blob[off .. off + dm_len];
    off += dm_len;
    if (off > blob.len or cls_len > blob.len - off) return error.Truncated;
    const cls = blob[off .. off + cls_len];
    off += cls_len;
    if (off > blob.len or mth_len > blob.len - off) return error.Truncated;
    const method = blob[off .. off + mth_len];
    off += mth_len;
    if (off > blob.len or arg_len > blob.len - off) return error.Truncated;
    const args = blob[off .. off + arg_len];
    off += arg_len;
    if (off > blob.len or asm_len > blob.len - off) return error.Truncated;
    const assembly = blob[off .. off + asm_len];
    off += asm_len;
    if (off != blob.len) return error.LengthMismatch;

    return .{
        .typ = typ,
        .runtime = runtime,
        .domain = domain,
        .cls = cls,
        .method = method,
        .args = args,
        .assembly = assembly,
    };
}

/// Runtime lookup order used by the loader: v4, then v2, then the version
/// recorded in the assembly metadata. Empty candidates are skipped.
pub fn runtimeCandidates(blob_runtime: []const u8) [3]?[]const u8 {
    return .{
        "v4.0.30319",
        "v2.0.50727",
        if (blob_runtime.len != 0) blob_runtime else null,
    };
}
