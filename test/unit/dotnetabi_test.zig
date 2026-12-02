const std = @import("std");
const abi = @import("dotnetabi");

test "GUID is a 16-byte COM GUID" {
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(abi.GUID));
    try std.testing.expectEqual(@as(usize, 0), @offsetOf(abi.GUID, "Data1"));
    try std.testing.expectEqual(@as(usize, 4), @offsetOf(abi.GUID, "Data2"));
    try std.testing.expectEqual(@as(usize, 6), @offsetOf(abi.GUID, "Data3"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(abi.GUID, "Data4"));
}

test "x86_64 VARIANT and SAFEARRAY ABI" {
    if (@sizeOf(usize) != 8) return error.SkipZigTest;

    try std.testing.expectEqual(@as(usize, 24), @sizeOf(abi.VARIANT));
    try std.testing.expectEqual(@as(usize, 8), @alignOf(abi.VARIANT));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(abi.VARIANT, "data"));

    try std.testing.expectEqual(@as(usize, 32), @sizeOf(abi.SAFEARRAY));
    try std.testing.expectEqual(@as(usize, 8), @alignOf(abi.SAFEARRAY));
    try std.testing.expectEqual(@as(usize, 24), @offsetOf(abi.SAFEARRAY, "rgsabound"));
}

test "COM vtable slot values are pinned" {
    try std.testing.expectEqual(@as(usize, 0), abi.slot_qi);
    try std.testing.expectEqual(@as(usize, 2), abi.slot_release);
    try std.testing.expectEqual(@as(usize, 3), abi.slot_metahost_getruntime);
    try std.testing.expectEqual(@as(usize, 9), abi.slot_runtimeinfo_getinterface);
    try std.testing.expectEqual(@as(usize, 10), abi.slot_runtimeinfo_isloadable);
    try std.testing.expectEqual(@as(usize, 10), abi.slot_runtimehost_start);
    try std.testing.expectEqual(@as(usize, 11), abi.slot_runtimehost_stop);
    try std.testing.expectEqual(@as(usize, 12), abi.slot_runtimehost_createdomain);
    try std.testing.expectEqual(@as(usize, 13), abi.slot_runtimehost_getdefaultdomain);
    try std.testing.expectEqual(@as(usize, 20), abi.slot_runtimehost_unloaddomain);
    try std.testing.expectEqual(@as(usize, 16), abi.slot_assembly_entrypoint);
    try std.testing.expectEqual(@as(usize, 17), abi.slot_assembly_gettype2);
    try std.testing.expectEqual(@as(usize, 18), abi.slot_methodinfo_getparameters);
    try std.testing.expectEqual(@as(usize, 37), abi.slot_methodinfo_invoke3);
    try std.testing.expectEqual(@as(usize, 45), abi.slot_appdomain_load3);
    try std.testing.expectEqual(@as(usize, 57), abi.slot_type_invokemember3);
}
