const std = @import("std");
const reloc = @import("arm64reloc");

test "ARM64 ADRP page relocation updates the page delta" {
    const adrp_x0_one_page: u32 = 0xB000_0000;
    try std.testing.expectEqual(@as(u32, 0xF000_0000), reloc.apply(adrp_x0_one_page, reloc.pagebase_rel21, 0x2000));
}

test "ARM64 REL21 relocation updates an ADR byte delta" {
    const adr_x0_0x100: u32 = 0x1000_0800;
    try std.testing.expectEqual(@as(u32, 0x1000_0000), reloc.apply(adr_x0_0x100, reloc.rel21, -0x100));
}

test "ARM64 PAGEOFFSET relocations update ADD and LDR immediates" {
    const add_x0_x0_0x20: u32 = 0x9100_8000;
    try std.testing.expectEqual(@as(u32, 0x9105_0C00), reloc.apply(add_x0_x0_0x20, reloc.pageoffset_12a, 0x123));

    const ldr_x0_x0_0x20: u32 = 0xF940_1000;
    try std.testing.expectEqual(@as(u32, 0xF940_3000), reloc.apply(ldr_x0_x0_0x20, reloc.pageoffset_12l, 0x40));
}

test "ARM64 ADRP and ADD helpers recover a string address" {
    const adrp_x0_one_page: u32 = 0xB000_0000;
    const add_x0_x0_0x30: u32 = 0x9100_C000;
    const page = reloc.adrpPage(adrp_x0_one_page, 0x1234);
    try std.testing.expectEqual(@as(usize, 0x2000), page);
    try std.testing.expectEqual(@as(usize, 0x2030), reloc.addLo12Target(add_x0_x0_0x30, page));
}

test "ARM64 ADR helper follows negative PC-relative targets" {
    const adr_x0_minus_4: u32 = 0x10FF_FFE0;
    try std.testing.expectEqual(@as(usize, 0x0FFC), reloc.adrTarget(adr_x0_minus_4, 0x1000));
}
