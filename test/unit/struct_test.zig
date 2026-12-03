const std = @import("std");
const pe = @import("pe");
const elf = @import("elf");

test "PE headers have stable layout" {
    try std.testing.expectEqual(@as(usize, 64), @sizeOf(pe.IMAGE_DOS_HEADER));
    try std.testing.expectEqual(@as(usize, 0x3C), @offsetOf(pe.IMAGE_DOS_HEADER, "e_lfanew"));

    try std.testing.expectEqual(@as(usize, 20), @sizeOf(pe.IMAGE_FILE_HEADER));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(pe.IMAGE_SECTION_HEADER));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(pe.IMAGE_DATA_DIRECTORY));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(pe.IMAGE_EXPORT_DIRECTORY));

    try std.testing.expectEqual(@as(usize, 224), @sizeOf(pe.IMAGE_OPTIONAL_HEADER32));
    try std.testing.expectEqual(@as(usize, 240), @sizeOf(pe.IMAGE_OPTIONAL_HEADER64));
    try std.testing.expectEqual(@as(usize, 248), @sizeOf(pe.IMAGE_NT_HEADERS32));
    try std.testing.expectEqual(@as(usize, 264), @sizeOf(pe.IMAGE_NT_HEADERS64));

    try std.testing.expectEqual(@as(usize, 24), @offsetOf(pe.IMAGE_NT_HEADERS32, "OptionalHeader"));
    try std.testing.expectEqual(@as(usize, 24), @offsetOf(pe.IMAGE_NT_HEADERS64, "OptionalHeader"));
    try std.testing.expectEqual(@as(usize, 96), @offsetOf(pe.IMAGE_OPTIONAL_HEADER32, "DataDirectory"));
    try std.testing.expectEqual(@as(usize, 112), @offsetOf(pe.IMAGE_OPTIONAL_HEADER64, "DataDirectory"));
}

test "PE relocation and import structures" {
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(pe.IMAGE_BASE_RELOCATION));
    try std.testing.expectEqual(@as(usize, 2), @sizeOf(pe.IMAGE_RELOC));
    try std.testing.expectEqual(@as(usize, 20), @sizeOf(pe.IMAGE_IMPORT_DESCRIPTOR));
    // The TLS structs use host pointers, so their size depends on the host
    // pointer width even for the "32" variant.
    const ptr = @sizeOf(usize);
    try std.testing.expectEqual(@as(usize, 16 + 2 * ptr), @sizeOf(pe.IMAGE_TLS_DIRECTORY32));
    try std.testing.expectEqual(@as(usize, 24 + 2 * ptr), @sizeOf(pe.IMAGE_TLS_DIRECTORY64));
    try std.testing.expectEqual(@as(usize, 4), @sizeOf(pe.IMAGE_THUNK_DATA32));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(pe.IMAGE_THUNK_DATA64));
}

test "ELF64 structures have stable layout" {
    try std.testing.expectEqual(@as(usize, 64), @sizeOf(elf.Elf64_Ehdr));
    try std.testing.expectEqual(@as(usize, 56), @sizeOf(elf.Elf64_Phdr));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(elf.Elf64_Dyn));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(elf.Elf64_Rela));

    try std.testing.expectEqual(@as(usize, 16), @offsetOf(elf.Elf64_Ehdr, "e_type"));
    try std.testing.expectEqual(@as(usize, 18), @offsetOf(elf.Elf64_Ehdr, "e_machine"));
    try std.testing.expectEqual(@as(usize, 24), @offsetOf(elf.Elf64_Ehdr, "e_entry"));
    try std.testing.expectEqual(@as(usize, 32), @offsetOf(elf.Elf64_Ehdr, "e_phoff"));
    try std.testing.expectEqual(@as(usize, 40), @offsetOf(elf.Elf64_Ehdr, "e_shoff"));
    try std.testing.expectEqual(@as(usize, 56), @offsetOf(elf.Elf64_Ehdr, "e_phnum"));

    try std.testing.expectEqual(@as(usize, 0), @offsetOf(elf.Elf64_Phdr, "p_type"));
    try std.testing.expectEqual(@as(usize, 4), @offsetOf(elf.Elf64_Phdr, "p_flags"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(elf.Elf64_Phdr, "p_offset"));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(elf.Elf64_Phdr, "p_vaddr"));
    try std.testing.expectEqual(@as(usize, 32), @offsetOf(elf.Elf64_Phdr, "p_filesz"));
    try std.testing.expectEqual(@as(usize, 40), @offsetOf(elf.Elf64_Phdr, "p_memsz"));
}

test "ELF32 structures have stable layout" {
    try std.testing.expectEqual(@as(usize, 52), @sizeOf(elf.Elf32_Ehdr));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(elf.Elf32_Phdr));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(elf.Elf32_Dyn));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(elf.Elf32_Rel));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(elf.Elf32_Sym));

    try std.testing.expectEqual(@as(usize, 24), @offsetOf(elf.Elf32_Ehdr, "e_entry"));
    try std.testing.expectEqual(@as(usize, 28), @offsetOf(elf.Elf32_Ehdr, "e_phoff"));
    try std.testing.expectEqual(@as(usize, 40), @offsetOf(elf.Elf32_Ehdr, "e_ehsize"));
    try std.testing.expectEqual(@as(usize, 44), @offsetOf(elf.Elf32_Ehdr, "e_phnum"));
    try std.testing.expectEqual(@as(usize, 4), @offsetOf(elf.Elf32_Phdr, "p_offset"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(elf.Elf32_Phdr, "p_vaddr"));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(elf.Elf32_Phdr, "p_filesz"));
    try std.testing.expectEqual(@as(usize, 24), @offsetOf(elf.Elf32_Phdr, "p_flags"));
}
