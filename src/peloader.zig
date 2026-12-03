const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;
const st = @import("pe.zig");
const depack = @import("depack.zig");
const arm64reloc = @import("arm64reloc.zig");
const wire = @import("wire");
const peb = @import("peb.zig");
const ldrp = @import("ldrp.zig");
const log = @import("log.zig");
pub export fn go(data: [*c]u8) void {
    var apis = ApiAddr{};
    log.print("[+]getApi", .{});
    if (!peb.resolve(ApiAddr, &apis)) {
        log.print("[x]apis not found", .{});
        return;
    }

    // rlen, packlen, key, wipe flag
    const info = data[0..wire.pe_info_len];
    const rlen: usize = wire.rd32(info, wire.rawlen_off);
    const packlen: usize = wire.rd32(info, wire.packlen_off);
    if (!wire.lengthsValid(rlen, packlen)) {
        apis.ExitProcess.?(-1);
    }
    const keyBytes = info[wire.key_off..][0..wire.key_len];
    const wipeHeader = info[wire.wipe_off];
    log.print("[+]parse info", .{});
    log.print("[+] keyBytes: {s}", .{std.fmt.fmtSliceHexLower(keyBytes)});
    log.print("[+] reallen:{} packlen:{} wipeheader:{}", .{ rlen, packlen, wipeHeader });
    var newdata = apis.VirtualAlloc.?(
        0,
        packlen,
        windows.MEM_COMMIT | windows.MEM_RESERVE,
        windows.PAGE_READWRITE,
    );
    const payload = (data + wire.pe_info_len)[0..packlen];
    var inst = newdata[0..packlen];
    std.mem.copyForwards(u8, inst, payload);
    // decrypt
    for (0..inst.len) |i| {
        inst[i] ^= keyBytes[i % keyBytes.len];
    }
    // uncompress
    var unpck = apis.VirtualAlloc.?(
        0,
        rlen,
        windows.MEM_COMMIT | windows.MEM_RESERVE,
        windows.PAGE_READWRITE,
    );
    log.print("[+]decompress src:0x{X} dst:0x{X}", .{
        @intFromPtr(inst.ptr),
        @intFromPtr(unpck),
    });
    depack.depack(inst, unpck[0..rlen]);
    _ = apis.VirtualFree.?(newdata, 0, windows.MEM_RELEASE);
    inst = unpck[0..rlen];
    apis.ExitProcess.?(runPE(&apis, inst, wipeHeader != 0));
}

pub export fn goEnd() void {}
const PeImage = struct {
    apis: *ApiAddr,
    inst: []u8,
    cs: []u8,
    nt: *const st.IMAGE_NT_HEADERS,
    sections: [*]const st.IMAGE_SECTION_HEADER,
    header_len: usize,
    tls_entry: *st.LDR_DATA_TABLE_ENTRY,
};

inline fn mapImage(apis: *ApiAddr, inst: []u8) ?PeImage {
    const dos: *const st.IMAGE_DOS_HEADER = @ptrCast(@alignCast(inst.ptr));
    const nt = rva2va(*const st.IMAGE_NT_HEADERS, @ptrCast(inst.ptr), @as(u32, @bitCast(dos.e_lfanew)));
    const has_reloc = (nt.FileHeader.Characteristics & st.IMAGE_FILE_RELOCS_STRIPPED) == 0;
    const image_size = nt.OptionalHeader.SizeOfImage;

    const prefer_image_base = comptime builtin.cpu.arch == .aarch64;
    var tmp = apis.VirtualAlloc.?(
        if (!has_reloc or prefer_image_base) nt.OptionalHeader.ImageBase else 0,
        image_size + 4096,
        windows.MEM_COMMIT | windows.MEM_RESERVE,
        windows.PAGE_READWRITE,
    );
    if (tmp == null and has_reloc and prefer_image_base) {
        tmp = apis.VirtualAlloc.?(
            0,
            image_size + 4096,
            windows.MEM_COMMIT | windows.MEM_RESERVE,
            windows.PAGE_READWRITE,
        );
    }
    if (tmp == null) return null;

    return .{
        .apis = apis,
        .inst = inst,
        .cs = tmp[0 .. image_size + 4096],
        .nt = nt,
        .sections = @ptrFromInt(@intFromPtr(inst.ptr) + @as(usize, @intCast(dos.e_lfanew)) + @sizeOf(st.IMAGE_NT_HEADERS)),
        .header_len = nt.OptionalHeader.SizeOfHeaders,
        .tls_entry = @as(*st.LDR_DATA_TABLE_ENTRY, @alignCast(@ptrCast(&tmp[image_size]))),
    };
}

inline fn copyImage(img: *const PeImage) void {
    std.mem.copyForwards(u8, img.cs[0..img.header_len], img.inst[0..img.header_len]);
    for (0..img.nt.FileHeader.NumberOfSections) |i| {
        const section = img.sections[i];
        const len = section.SizeOfRawData;
        const dst = section.VirtualAddress;
        const src = section.PointerToRawData;
        std.mem.copyForwards(u8, img.cs[dst..][0..len], img.inst[src..][0..len]);
    }
}

inline fn applyRelocations(img: *const PeImage) bool {
    const rva = img.nt.OptionalHeader.DataDirectory[st.IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    if (rva == 0) return true;
    const load_delta: i64 = @bitCast(@as(u64, @intFromPtr(img.cs.ptr)) -% img.nt.OptionalHeader.ImageBase);

    var block: [*c]st.IMAGE_BASE_RELOCATION = rva2va([*c]st.IMAGE_BASE_RELOCATION, img.cs.ptr, rva);
    while (block.*.VirtualAddress != 0) {
        var entry: [*c]st.IMAGE_RELOC = @ptrCast(block + 1);
        const block_end = @intFromPtr(block) + block.*.SizeOfBlock;
        while (@intFromPtr(entry) != block_end) : (entry += 1) {
            if (entry.*.typ == 0) continue;
            const target = img.cs.ptr + block.*.VirtualAddress + entry.*.offset;
            if (entry.*.typ == st.IMAGE_REL_TYPE) {
                const ptr: *align(1) usize = @ptrCast(target);
                if (comptime @sizeOf(usize) == 8) {
                    ptr.* +%= @as(usize, @bitCast(load_delta));
                } else {
                    ptr.* +%= @as(usize, @truncate(@as(u64, @bitCast(load_delta))));
                }
            } else if (comptime builtin.cpu.arch == .aarch64) {
                const insn: *align(1) u32 = @ptrCast(target);
                const patched = arm64reloc.apply(insn.*, entry.*.typ, load_delta);
                if (patched == 0) return false;
                insn.* = patched;
            }
        }
        block = @ptrCast(@alignCast(entry));
    }
    return true;
}

inline fn resolveImports(img: *const PeImage) void {
    const rva = img.nt.OptionalHeader.DataDirectory[st.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (rva == 0) return;

    var imp: [*c]st.IMAGE_IMPORT_DESCRIPTOR = rva2va([*c]st.IMAGE_IMPORT_DESCRIPTOR, img.cs.ptr, rva);
    while (imp.*.Name != 0) : (imp += 1) {
        const dll_name: [*c]u8 = rva2va([*c]u8, img.cs.ptr, imp.*.Name);
        const dll = img.apis.LoadLibraryA.?(dll_name);
        zero(dll_name);

        var original: [*c]st.IMAGE_THUNK_DATA = rva2va([*c]st.IMAGE_THUNK_DATA, img.cs.ptr, imp.*.OriginalFirstThunk);
        var thunk: [*c]st.IMAGE_THUNK_DATA = rva2va([*c]st.IMAGE_THUNK_DATA, img.cs.ptr, imp.*.FirstThunk);
        while (original.*.AddressOfData != 0) : ({
            original += 1;
            thunk += 1;
        }) {
            if (original.*.IMAGE_SNAP_BY_ORDINAL()) {
                thunk.*.Function = img.apis.GetProcAddress.?(dll, @ptrFromInt(original.*.IMAGE_ORDINAL()));
            } else {
                const ibn = rva2va(*st.IMAGE_IMPORT_BY_NAME, img.cs.ptr, original.*.AddressOfData);
                const api_name: [*c]u8 = @ptrCast(&ibn.Name[0]);
                thunk.*.Function = img.apis.GetProcAddress.?(dll, api_name);
                zero(api_name);
            }
        }
    }
}

inline fn protectSections(img: *const PeImage) void {
    for (0..img.nt.FileHeader.NumberOfSections) |i| {
        const section = img.sections[i];
        if (section.Characteristics & st.IMAGE_SCN_MEM_EXECUTE == 0) continue;

        const protect: windows.DWORD = if (section.Characteristics & st.IMAGE_SCN_MEM_WRITE != 0)
            windows.PAGE_EXECUTE_READWRITE
        else
            windows.PAGE_EXECUTE_READ;

        var old_protect: windows.DWORD = undefined;
        _ = img.apis.VirtualProtect.?(
            img.cs.ptr + section.VirtualAddress,
            section.SizeOfRawData,
            protect,
            &old_protect,
        );
    }
}

inline fn flushCode(img: *const PeImage) void {
    if (comptime builtin.cpu.arch == .aarch64) {
        var api = FlushApi{};
        if (!peb.resolve(FlushApi, &api)) img.apis.ExitProcess.?(-1);
        const process_handle: windows.HANDLE = @ptrFromInt(@as(usize, @bitCast(@as(isize, -1))));
        _ = api.FlushInstructionCache.?(process_handle, img.cs.ptr, img.nt.OptionalHeader.SizeOfImage);
    }
}

inline fn installTls(img: *const PeImage) void {
    const tls_ldr = ldrp.find(img.apis.LoadLibraryA.?);
    log.print("[+]LdrpHandleTlsData: 0x{X}", .{tls_ldr});
    if (tls_ldr != ldrp.not_found) {
        img.tls_entry.DllBase = img.cs.ptr;
        if (comptime builtin.cpu.arch == .aarch64) {
            img.tls_entry.EntryPoint = @ptrFromInt(rva2va(usize, img.cs.ptr, img.nt.OptionalHeader.AddressOfEntryPoint));
            img.tls_entry.SizeOfImage = img.nt.OptionalHeader.SizeOfImage;
            img.tls_entry.TimeDateStamp = img.nt.FileHeader.TimeDateStamp;
        }
        if (@sizeOf(usize) == 8) {
            @as(st.FnStdCallLdrpHandleTlsData, @ptrFromInt(tls_ldr))(img.tls_entry);
        } else {
            const peb_data = std.os.windows.peb();
            const version = @as(u16, @truncate(peb_data.OSMajorVersion)) << 8 | @as(u16, @truncate(peb_data.OSMinorVersion));
            if (version >= st.WIN32_WIN_NT_WINBLUE) {
                @as(st.FnThisCallLdrpHandleTlsData, @ptrFromInt(tls_ldr))(img.tls_entry);
            } else {
                @as(st.FnStdCallLdrpHandleTlsData, @ptrFromInt(tls_ldr))(img.tls_entry);
            }
        }
    }

    const rva = img.nt.OptionalHeader.DataDirectory[st.IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    log.print("[+]TLS directory RVA: 0x{X}", .{rva});
    if (rva == 0) return;
    const tls = rva2va(*const st.IMAGE_TLS_DIRECTORY, img.cs.ptr, rva);
    var callback = tls.AddressOfCallBacks;
    while (callback.*) |cb| : (callback += 1) {
        cb(img.cs.ptr, st.DLL_PROCESS_ATTACH, null);
    }
}

inline fn callEntry(img: *const PeImage, wipe_header: bool) i32 {
    if (wipe_header) {
        for (img.cs[0..img.header_len]) |*byte| byte.* = 0;
    }

    // `inst` is freed below; read everything from the source image first.
    const oep = rva2va(usize, img.cs.ptr, img.nt.OptionalHeader.AddressOfEntryPoint);
    const is_dll = img.nt.FileHeader.Characteristics & st.IMAGE_FILE_DLL != 0;
    _ = img.apis.VirtualFree.?(img.inst.ptr, 0, windows.MEM_RELEASE);

    if (is_dll) {
        const dllmain: *const fn (windows.PVOID, u32, u32) callconv(windows.WINAPI) windows.BOOL = @ptrFromInt(oep);
        _ = dllmain(img.cs.ptr, 1, 0);
        return 0;
    }
    const main: *const fn () i32 = @ptrFromInt(oep);
    return main();
}

inline fn runPE(apis: *ApiAddr, inst: []u8, wipe_header: bool) i32 {
    log.print("[+]runPE", .{});
    const img = mapImage(apis, inst) orelse {
        log.print("[x]alloc error", .{});
        return -2;
    };
    copyImage(&img);
    if (!applyRelocations(&img)) return -3;
    resolveImports(&img);
    protectSections(&img);
    flushCode(&img);
    installTls(&img);
    return callEntry(&img, wipe_header);
}

const ApiAddr = struct {
    GetProcAddress: ?*const fn (
        hModule: windows.PVOID,
        lpProcName: windows.LPCSTR,
    ) callconv(windows.WINAPI) usize = null,
    LoadLibraryA: ?*const fn (
        lpLibFileName: windows.LPCSTR,
    ) callconv(windows.WINAPI) windows.PVOID = null,
    VirtualAlloc: ?*const fn (
        lpAddress: usize,
        dwSize: windows.SIZE_T,
        flAllocationType: windows.DWORD,
        flProtect: windows.DWORD,
    ) callconv(windows.WINAPI) [*c]u8 = null,

    VirtualFree: ?*const fn (
        lpAddress: [*c]u8,
        dwSize: windows.SIZE_T,
        dwFreeType: windows.DWORD,
    ) callconv(windows.WINAPI) windows.DWORD = null,
    VirtualProtect: ?*const fn (
        lpAddress: [*c]u8,
        dwSize: windows.SIZE_T,
        flProtect: windows.DWORD,
        lpflOldProtect: *windows.DWORD,
    ) callconv(windows.WINAPI) windows.DWORD = null,
    ExitProcess: ?*const fn (
        nExitCode: windows.LONG,
    ) callconv(windows.WINAPI) noreturn = null,
};

const FlushApi = struct {
    FlushInstructionCache: ?*const fn (
        hProcess: windows.HANDLE,
        lpBaseAddress: *const anyopaque,
        dwSize: usize,
    ) callconv(windows.WINAPI) windows.BOOL = null,
};

pub fn rva2va(comptime T: type, base: *const anyopaque, rva: usize) T {
    const ptr = @intFromPtr(base) + rva;
    return switch (@typeInfo(T)) {
        .Pointer => {
            return @as(T, @ptrFromInt(ptr));
        },
        .Int => {
            if (T != usize) {
                @compileError("expected usize, found '" ++ @typeName(T) ++ "'");
            }
            return @as(T, ptr);
        },
        else => {
            @compileError("expected pointer or int, found '" ++ @typeName(T) ++ "'");
        },
    };
}

inline fn zero(buf: [*c]u8) void {
    var p = buf;
    while (p.* != 0) {
        p.* = 0;
        p += 1;
    }
}
