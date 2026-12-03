//! COM / Automation ABI types shared by the .NET loader and tests.
//!
//! This module only contains extern type definitions and compile-time layout
//! assertions; it does not touch the OS.  The x86 layout is exercised by
//! compiling `test/unit/abi_check.zig` for i386.

const std = @import("std");

/// COM vtable slots used by the CLR hosting / Automation interfaces.
/// Values match donut's loader/clr.h and the ICorRuntimeHost documentation.
pub const slot_qi: usize = 0;
pub const slot_release: usize = 2;
pub const slot_metahost_getruntime: usize = 3;
pub const slot_runtimeinfo_getinterface: usize = 9;
pub const slot_runtimeinfo_isloadable: usize = 10;
pub const slot_runtimehost_start: usize = 10;
pub const slot_runtimehost_stop: usize = 11;
pub const slot_runtimehost_createdomain: usize = 12;
pub const slot_runtimehost_getdefaultdomain: usize = 13;
pub const slot_runtimehost_unloaddomain: usize = 20;
pub const slot_assembly_entrypoint: usize = 16;
pub const slot_assembly_gettype2: usize = 17;
pub const slot_methodinfo_getparameters: usize = 18;
pub const slot_methodinfo_invoke3: usize = 37;
pub const slot_appdomain_load3: usize = 45;
pub const slot_type_invokemember3: usize = 57;

pub const HRESULT = i32;
pub const BSTR = ?[*:0]u16;
pub const Wide = [*:0]const u16;

pub const GUID = extern struct {
    Data1: u32,
    Data2: u16,
    Data3: u16,
    Data4: [8]u8,
};

pub const SAFEARRAYBOUND = extern struct {
    cElements: u32,
    lLbound: i32,
};

pub const SAFEARRAY = extern struct {
    cDims: u16,
    fFeatures: u16,
    cbElements: u32,
    cLocks: u32,
    pvData: ?*anyopaque,
    rgsabound: [1]SAFEARRAYBOUND,
};

/// x86 passes stack aggregates with 4-byte alignment. Including i64 in the
/// x86 union makes Zig align VARIANT to 8 and insert a 4-byte hole before it,
/// which shifts every following argument and makes Invoke_3 return
/// E_INVALIDARG. Keep the 8-byte-aligned payload for 64-bit targets.
pub const VariantData32 = extern union {
    plVal: ?*anyopaque,
    bstrVal: BSTR,
    parray: ?*SAFEARRAY,
    pvarVal: ?*VARIANT,
    punkVal: ?*anyopaque,
    brec: extern struct {
        pvRecord: ?*anyopaque,
        pRecInfo: ?*anyopaque,
    },
};

pub const VariantData64 = extern union {
    llVal: i64,
    plVal: ?*anyopaque,
    bstrVal: BSTR,
    parray: ?*SAFEARRAY,
    pvarVal: ?*VARIANT,
    punkVal: ?*anyopaque,
    brec: extern struct {
        pvRecord: ?*anyopaque,
        pRecInfo: ?*anyopaque,
    },
};

pub const VariantData = if (@sizeOf(usize) == 4) VariantData32 else VariantData64;

pub const VARIANT = extern struct {
    vt: u16,
    wReserved1: u16,
    wReserved2: u16,
    wReserved3: u16,
    data: VariantData,
};

comptime {
    const is32 = @sizeOf(usize) == 4;
    if (@sizeOf(VARIANT) != (if (is32) @as(usize, 16) else @as(usize, 24))) @compileError("VARIANT size mismatch");
    // x86 stack arguments are 4-byte aligned; 8 would insert a padding hole.
    if (@alignOf(VARIANT) != (if (is32) @as(usize, 4) else @as(usize, 8))) @compileError("VARIANT align mismatch");
    if (@sizeOf(SAFEARRAY) != (if (is32) @as(usize, 24) else @as(usize, 32))) @compileError("SAFEARRAY size mismatch");
    if (@sizeOf(GUID) != 16) @compileError("GUID size mismatch");
}
