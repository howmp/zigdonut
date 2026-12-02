//! Minimal PEB + export-table resolver shared by the loaders.
//!
//! Both peloader.zig and dotnetloader.zig used to carry their own copy of the
//! PEB walk, export scan and API hash.  Keeping one copy here makes the two
//! loaders agree on module iteration and name matching.
//!
//! Everything must stay `inline`: the loaders are carved as `go..goEnd` and an
//! out-of-line helper would be emitted outside that range.

const std = @import("std");
const st = @import("pe.zig");

/// Hash used to match export names against the `Api` struct's field names.
pub inline fn hash(name: []const u8) u32 {
    var h: u32 = 0x6c6c6a62;
    for (name) |c| h = h *% 31 +% (c | 0x20);
    return h;
}

inline fn hashZ(name: [*:0]const u8) u32 {
    var h: u32 = 0x6c6c6a62;
    var i: usize = 0;
    while (name[i] != 0) : (i += 1) h = h *% 31 +% (name[i] | 0x20);
    return h;
}

pub inline fn allPresent(comptime Api: type, api: *const Api) bool {
    inline for (@typeInfo(Api).Struct.fields) |field| {
        if (@field(api, field.name) == null) return false;
    }
    return true;
}

pub inline fn anyPresent(comptime Api: type, api: *const Api) bool {
    inline for (@typeInfo(Api).Struct.fields) |field| {
        if (@field(api, field.name) != null) return true;
    }
    return false;
}

pub const max_slots = 8;

pub const SlotBuf = struct {
    hashes: [max_slots]u32 = undefined,
    slots: [max_slots]*?*const anyopaque = undefined,
};

pub const Target = struct {
    base: *anyopaque,
    hashes: []const u32,
    slots: []*?*const anyopaque,
};

pub inline fn makeTarget(comptime Api: type, api: *Api, base: *anyopaque, buf: *SlotBuf) Target {
    const n = @typeInfo(Api).Struct.fields.len;
    comptime if (n > max_slots) @compileError("too many API fields");
    const hashes: [*]volatile u32 = @ptrCast(&buf.hashes);
    inline for (@typeInfo(Api).Struct.fields, 0..) |field, i| {
        hashes[i] = comptime hash(field.name);
        buf.slots[i] = @ptrCast(&@field(api, field.name));
    }
    return .{
        .base = base,
        .hashes = buf.hashes[0..n],
        .slots = buf.slots[0..n],
    };
}

inline fn scanArrays(base: *anyopaque, hashes: []const u32, slots: []*?*const anyopaque) void {
    const dos: *const st.IMAGE_DOS_HEADER = @ptrCast(@alignCast(base));
    if (dos.e_magic != 0x5A4D) return;

    const nt: *const st.IMAGE_NT_HEADERS = @ptrFromInt(@intFromPtr(base) + @as(usize, @intCast(dos.e_lfanew)));
    if (nt.Signature != 0x00004550) return;
    if (nt.OptionalHeader.NumberOfRvaAndSizes < 1) return;

    const rva = nt.OptionalHeader.DataDirectory[st.IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (rva == 0) return;

    const exp: *const st.IMAGE_EXPORT_DIRECTORY = @ptrFromInt(@intFromPtr(base) + rva);
    const count = exp.NumberOfNames;
    if (count == 0) return;

    const funcs: [*]const u32 = @ptrFromInt(@intFromPtr(base) + exp.AddressOfFunctions);
    const names: [*]const u32 = @ptrFromInt(@intFromPtr(base) + exp.AddressOfNames);
    const ords: [*]const u16 = @ptrFromInt(@intFromPtr(base) + exp.AddressOfNameOrdinals);

    var i: usize = 0;
    while (i < count) : (i += 1) {
        const name: [*:0]const u8 = @ptrFromInt(@intFromPtr(base) + names[i]);
        const h = hashZ(name);
        for (hashes, slots) |want, slot| {
            if (h == want) {
                slot.* = @ptrFromInt(@intFromPtr(base) + funcs[ords[i]]);
                break;
            }
        }
    }
}

pub inline fn scanTargets(targets: []const Target) void {
    for (targets) |target| scanArrays(target.base, target.hashes, target.slots);
}

/// Walk the PEB's InLoadOrder module list and fill every field of `api`
/// whose name matches an export. Returns true when no field is left null.
pub inline fn resolve(comptime Api: type, api: *Api) bool {
    const peb = std.os.windows.peb();
    const head = &peb.Ldr.InLoadOrderModuleList;
    var cur = head.Flink;
    var buf: SlotBuf = undefined;
    while (cur != head) : (cur = cur.Flink) {
        const entry: *const st.LDR_DATA_TABLE_ENTRY = @ptrCast(@alignCast(cur));
        if (entry.DllBase) |base| scanTargets(&.{makeTarget(Api, api, base, &buf)});
        if (allPresent(Api, api)) return true;
    }
    return false;
}
