//! Minimal PEB + export-table resolver shared by the loaders.
//!
//! Both peloader.zig and dotnetloader.zig used to carry their own copy of the
//! PEB walk, export scan and API hash.  Keeping one copy here makes the two
//! loaders agree on module iteration and name matching.
//!
//! Everything must stay `inline`: the loaders are carved as `go..goEnd` and an
//! out-of-line helper would be emitted outside that range.

const std = @import("std");
const st = @import("struct.zig");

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

inline fn isComplete(comptime Api: type, api: *const Api) bool {
    inline for (@typeInfo(Api).Struct.fields) |field| {
        if (@field(api, field.name) == null) return false;
    }
    return true;
}

inline fn scanExports(comptime Api: type, api: *Api, base: *anyopaque) void {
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
        const addr = @intFromPtr(base) + funcs[ords[i]];
        inline for (@typeInfo(Api).Struct.fields) |field| {
            if (h == comptime hash(field.name)) {
                @field(api, field.name) = @ptrFromInt(addr);
            }
        }
    }
}

/// Walk the PEB's InLoadOrder module list and fill every field of `api`
/// whose name matches an export. Returns true when no field is left null.
pub inline fn resolve(comptime Api: type, api: *Api) bool {
    const peb = std.os.windows.peb();
    const head = &peb.Ldr.InLoadOrderModuleList;
    var cur = head.Flink;
    while (cur != head) : (cur = cur.Flink) {
        const entry: *const st.LDR_DATA_TABLE_ENTRY = @ptrCast(@alignCast(cur));
        if (entry.DllBase) |base| scanExports(Api, api, base);
        if (isComplete(Api, api)) return true;
    }
    return false;
}
