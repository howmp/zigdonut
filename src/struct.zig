const std = @import("std");
const windows = std.os.windows;

pub const LDR_DATA_TABLE_ENTRY = extern struct {
    InLoadOrderLinks: windows.LIST_ENTRY,
    InMemoryOrderLinks: windows.LIST_ENTRY,
    Reserved2: [2]windows.PVOID,
    DllBase: ?windows.PVOID,
    EntryPoint: windows.PVOID,
    SizeOfImage: windows.ULONG,
    FullDllName: windows.UNICODE_STRING,
    Reserved4: [8]windows.BYTE,
    Reserved5: [3]windows.PVOID,
    DUMMYUNIONNAME: extern union {
        CheckSum: windows.ULONG,
        Reserved6: windows.PVOID,
    },
    TimeDateStamp: windows.ULONG,
};

pub const IMAGE_DOS_HEADER = extern struct {
    e_magic: windows.WORD,
    e_cblp: windows.WORD,
    e_cp: windows.WORD,
    e_crlc: windows.WORD,
    e_cparhdr: windows.WORD,
    e_minalloc: windows.WORD,
    e_maxalloc: windows.WORD,
    e_ss: windows.WORD,
    e_sp: windows.WORD,
    e_csum: windows.WORD,
    e_ip: windows.WORD,
    e_cs: windows.WORD,
    e_lfarlc: windows.WORD,
    e_ovno: windows.WORD,
    e_res: [4]windows.WORD,
    e_oemid: windows.WORD,
    e_oeminfo: windows.WORD,
    e_res2: [10]windows.WORD,
    e_lfanew: windows.LONG,
};

pub const IMAGE_DATA_DIRECTORY = extern struct {
    VirtualAddress: windows.DWORD,
    Size: windows.DWORD,
};

pub const PIMAGE_TLS_CALLBACK = ?*const fn (windows.PVOID, windows.DWORD, ?windows.PVOID) callconv(windows.WINAPI) void;

pub const IMAGE_TLS_DIRECTORY32 = extern struct {
    StartAddressOfRawData: windows.DWORD,
    EndAddressOfRawData: windows.DWORD,
    AddressOfIndex: *windows.DWORD,
    AddressOfCallBacks: [*c]PIMAGE_TLS_CALLBACK,
    SizeOfZeroFill: windows.DWORD,
    Characteristics: windows.DWORD,
};

pub const IMAGE_TLS_DIRECTORY64 = extern struct {
    StartAddressOfRawData: windows.ULONGLONG,
    EndAddressOfRawData: windows.ULONGLONG,
    AddressOfIndex: *windows.ULONGLONG,
    AddressOfCallBacks: [*c]PIMAGE_TLS_CALLBACK,
    SizeOfZeroFill: windows.DWORD,
    Characteristics: windows.DWORD,
};

pub const IMAGE_TLS_DIRECTORY = if (@sizeOf(usize) == 4) IMAGE_TLS_DIRECTORY32 else IMAGE_TLS_DIRECTORY64;

pub const IMAGE_OPTIONAL_HEADER32 = extern struct {
    Magic: windows.WORD,
    MajorLinkerVersion: windows.BYTE,
    MinorLinkerVersion: windows.BYTE,
    SizeOfCode: windows.DWORD,
    SizeOfInitializedData: windows.DWORD,
    SizeOfUninitializedData: windows.DWORD,
    AddressOfEntryPoint: windows.DWORD,
    BaseOfCode: windows.DWORD,
    BaseOfData: windows.DWORD,
    ImageBase: windows.DWORD,
    SectionAlignment: windows.DWORD,
    FileAlignment: windows.DWORD,
    MajorOperatingSystemVersion: windows.WORD,
    MinorOperatingSystemVersion: windows.WORD,
    MajorImageVersion: windows.WORD,
    MinorImageVersion: windows.WORD,
    MajorSubsystemVersion: windows.WORD,
    MinorSubsystemVersion: windows.WORD,
    Win32VersionValue: windows.DWORD,
    SizeOfImage: windows.DWORD,
    SizeOfHeaders: windows.DWORD,
    CheckSum: windows.DWORD,
    Subsystem: windows.WORD,
    DllCharacteristics: windows.WORD,
    SizeOfStackReserve: windows.DWORD,
    SizeOfStackCommit: windows.DWORD,
    SizeOfHeapReserve: windows.DWORD,
    SizeOfHeapCommit: windows.DWORD,
    LoaderFlags: windows.DWORD,
    NumberOfRvaAndSizes: windows.DWORD,
    DataDirectory: [16]IMAGE_DATA_DIRECTORY,
};
pub const IMAGE_OPTIONAL_HEADER64 = extern struct {
    Magic: windows.WORD,
    MajorLinkerVersion: windows.BYTE,
    MinorLinkerVersion: windows.BYTE,
    SizeOfCode: windows.DWORD,
    SizeOfInitializedData: windows.DWORD,
    SizeOfUninitializedData: windows.DWORD,
    AddressOfEntryPoint: windows.DWORD,
    BaseOfCode: windows.DWORD,
    ImageBase: windows.ULONGLONG,
    SectionAlignment: windows.DWORD,
    FileAlignment: windows.DWORD,
    MajorOperatingSystemVersion: windows.WORD,
    MinorOperatingSystemVersion: windows.WORD,
    MajorImageVersion: windows.WORD,
    MinorImageVersion: windows.WORD,
    MajorSubsystemVersion: windows.WORD,
    MinorSubsystemVersion: windows.WORD,
    Win32VersionValue: windows.DWORD,
    SizeOfImage: windows.DWORD,
    SizeOfHeaders: windows.DWORD,
    CheckSum: windows.DWORD,
    Subsystem: windows.WORD,
    DllCharacteristics: windows.WORD,
    SizeOfStackReserve: windows.ULONGLONG,
    SizeOfStackCommit: windows.ULONGLONG,
    SizeOfHeapReserve: windows.ULONGLONG,
    SizeOfHeapCommit: windows.ULONGLONG,
    LoaderFlags: windows.DWORD,
    NumberOfRvaAndSizes: windows.DWORD,
    DataDirectory: [16]IMAGE_DATA_DIRECTORY,
};
pub const IMAGE_FILE_HEADER = extern struct {
    Machine: windows.WORD,
    NumberOfSections: windows.WORD,
    TimeDateStamp: windows.DWORD,
    PointerToSymbolTable: windows.DWORD,
    NumberOfSymbols: windows.DWORD,
    SizeOfOptionalHeader: windows.WORD,
    Characteristics: windows.WORD,
};
pub const IMAGE_NT_HEADERS64 = extern struct {
    Signature: windows.DWORD,
    FileHeader: IMAGE_FILE_HEADER,
    OptionalHeader: IMAGE_OPTIONAL_HEADER64,
};

pub const IMAGE_NT_HEADERS32 = extern struct {
    Signature: windows.DWORD,
    FileHeader: IMAGE_FILE_HEADER,
    OptionalHeader: IMAGE_OPTIONAL_HEADER32,
};

pub const IMAGE_OPTIONAL_HEADER = if (@sizeOf(usize) == 4) IMAGE_OPTIONAL_HEADER32 else IMAGE_OPTIONAL_HEADER64;
pub const IMAGE_NT_HEADERS = if (@sizeOf(usize) == 4) IMAGE_NT_HEADERS32 else IMAGE_NT_HEADERS64;

pub const IMAGE_EXPORT_DIRECTORY = extern struct {
    Characteristics: windows.DWORD,
    TimeDateStamp: windows.DWORD,
    MajorVersion: windows.WORD,
    MinorVersion: windows.WORD,
    Name: windows.DWORD,
    Base: windows.DWORD,
    NumberOfFunctions: windows.DWORD,
    NumberOfNames: windows.DWORD,
    AddressOfFunctions: windows.DWORD,
    AddressOfNames: windows.DWORD,
    AddressOfNameOrdinals: windows.DWORD,
};

pub const IMAGE_DIRECTORY_ENTRY_EXPORT = @as(c_int, 0);
pub const IMAGE_DIRECTORY_ENTRY_IMPORT = @as(c_int, 1);
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE = @as(c_int, 2);
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION = @as(c_int, 3);
pub const IMAGE_DIRECTORY_ENTRY_SECURITY = @as(c_int, 4);
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC = @as(c_int, 5);
pub const IMAGE_DIRECTORY_ENTRY_DEBUG = @as(c_int, 6);
pub const IMAGE_DIRECTORY_ENTRY_ARCHITECTURE = @as(c_int, 7);
pub const IMAGE_DIRECTORY_ENTRY_GLOBALPTR = @as(c_int, 8);
pub const IMAGE_DIRECTORY_ENTRY_TLS = @as(c_int, 9);
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = @as(c_int, 10);
pub const IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = @as(c_int, 11);
pub const IMAGE_DIRECTORY_ENTRY_IAT = @as(c_int, 12);
pub const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = @as(c_int, 13);
pub const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = @as(c_int, 14);

pub const IMAGE_SECTION_HEADER = extern struct {
    Name: [8]windows.UCHAR,
    VirtualSize: windows.ULONG,
    VirtualAddress: windows.ULONG,
    SizeOfRawData: windows.ULONG,
    PointerToRawData: windows.ULONG,
    PointerToRelocations: windows.ULONG,
    PointerToLinenumbers: windows.ULONG,
    NumberOfRelocations: windows.USHORT,
    NumberOfLinenumbers: windows.USHORT,
    Characteristics: windows.ULONG,
};

pub const IMAGE_BASE_RELOCATION = extern struct {
    VirtualAddress: windows.DWORD,
    SizeOfBlock: windows.DWORD,
};

pub const IMAGE_RELOC = packed struct(u16) {
    offset: u12,
    typ: u4,
};
pub const IMAGE_REL_BASED_DIR64: u6 = 10;
pub const IMAGE_REL_BASED_HIGHLOW: u6 = 3;
pub const IMAGE_REL_TYPE = if (@sizeOf(usize) == 4) IMAGE_REL_BASED_HIGHLOW else IMAGE_REL_BASED_DIR64;

pub const IMAGE_IMPORT_DESCRIPTOR = extern struct {
    OriginalFirstThunk: windows.DWORD,
    TimeDateStamp: windows.DWORD,
    ForwarderChain: windows.DWORD,
    Name: windows.DWORD,
    FirstThunk: windows.DWORD,
};
pub const IMAGE_THUNK_DATA64 = extern union {
    const Self = @This();
    ForwarderString: windows.ULONGLONG,
    Function: windows.ULONGLONG,
    Ordinal: windows.ULONGLONG,
    AddressOfData: windows.ULONGLONG,
    pub fn IMAGE_SNAP_BY_ORDINAL(self: *Self) bool {
        return (self.Ordinal & 0x8000000000000000) != 0;
    }
    pub fn IMAGE_ORDINAL(self: *Self) usize {
        return self.Ordinal & 0xFFFF;
    }
};
pub const IMAGE_THUNK_DATA32 = extern union {
    const Self = @This();
    ForwarderString: windows.DWORD,
    Function: windows.DWORD,
    Ordinal: windows.DWORD,
    AddressOfData: windows.DWORD,
    pub fn IMAGE_SNAP_BY_ORDINAL(self: *Self) bool {
        return (self.Ordinal & 0x80000000) != 0;
    }
    pub fn IMAGE_ORDINAL(self: *Self) usize {
        return self.Ordinal & 0xFFFF;
    }
};

pub const IMAGE_THUNK_DATA = if (@sizeOf(usize) == 4) IMAGE_THUNK_DATA32 else IMAGE_THUNK_DATA64;

pub const IMAGE_IMPORT_BY_NAME = extern struct {
    Hint: windows.WORD,
    Name: [1]windows.CHAR,
};

pub const IMAGE_FILE_RELOCS_STRIPPED = 0x0001;
pub const IMAGE_FILE_DLL = 0x2000;

pub const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
pub const IMAGE_SCN_MEM_READ = 0x40000000;
pub const IMAGE_SCN_MEM_WRITE = 0x80000000;

pub const DLL_PROCESS_ATTACH = 1;

pub const FnStdCallLdrpHandleTlsData = *const fn (*LDR_DATA_TABLE_ENTRY) callconv(windows.WINAPI) void;
pub const FnThisCallLdrpHandleTlsData = *const fn (*LDR_DATA_TABLE_ENTRY) callconv(.Thiscall) void;

pub const UNWIND_INFO_HDR = packed struct {
    Version: u3,
    Flags: u5,
    PrologSize: u8,
    CntUnwindCodes: u8,
    FrameRegister: u4,
    FrameOffset: u4,
};
pub const WIN32_WIN_NT_NT4: u16 = 0x0400;
pub const WIN32_WIN_NT_WIN2_K: u16 = 0x0500;
pub const WIN32_WIN_NT_WINXP: u16 = 0x0501;
pub const WIN32_WIN_NT_WS03: u16 = 0x0502;
pub const WIN32_WIN_NT_WIN6: u16 = 0x0600;
pub const WIN32_WIN_NT_VISTA: u16 = 0x0600;
pub const WIN32_WIN_NT_WS08: u16 = 0x0600;
pub const WIN32_WIN_NT_LONGHORN: u16 = 0x0600;
pub const WIN32_WIN_NT_WIN7: u16 = 0x0601;
pub const WIN32_WIN_NT_WIN8: u16 = 0x0602;
pub const WIN32_WIN_NT_WINBLUE: u16 = 0x0603;
pub const WIN32_WIN_NT_WIN10: u16 = 0x0A00;

// elf

pub const Elf64_Ehdr = extern struct {
    e_ident: [16]u8,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
};

pub const Elf64_Phdr = extern struct {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
};

pub const Elf64_Dyn = extern struct {
    d_tag: i64,
    d_un: extern union {
        d_val: u64,
        d_ptr: u64,
    },
};

pub const Elf64_Rela = extern struct {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
};
// ELF constants
pub const ELFMAG = "\x7fELF";
pub const SELFMAG: usize = 4;
pub const EI_CLASS: usize = 4;
pub const EI_DATA: usize = 5;
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const DT_NULL: i64 = 0;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;

pub const R_X86_64_RELATIVE: u32 = 8;

// Auxiliary vector types
pub const AT_NULL: usize = 0;
pub const AT_PHDR: usize = 3;
pub const AT_PHENT: usize = 4;
pub const AT_PHNUM: usize = 5;
pub const AT_PAGESZ: usize = 6;
pub const AT_ENTRY: usize = 9;
pub const AT_RANDOM: usize = 25;

// Compile-time layout contract for the structures used by the loaders and
// generator. Host unit tests assert the same values; keeping them here also
// protects the cross-compiled Windows/Linux artifacts.
comptime {
    if (@sizeOf(IMAGE_DOS_HEADER) != 64) @compileError("IMAGE_DOS_HEADER size");
    if (@offsetOf(IMAGE_DOS_HEADER, "e_lfanew") != 0x3C) @compileError("IMAGE_DOS_HEADER.e_lfanew");
    if (@sizeOf(IMAGE_FILE_HEADER) != 20) @compileError("IMAGE_FILE_HEADER size");
    if (@sizeOf(IMAGE_SECTION_HEADER) != 40) @compileError("IMAGE_SECTION_HEADER size");
    if (@sizeOf(IMAGE_DATA_DIRECTORY) != 8) @compileError("IMAGE_DATA_DIRECTORY size");
    if (@sizeOf(IMAGE_EXPORT_DIRECTORY) != 40) @compileError("IMAGE_EXPORT_DIRECTORY size");
    if (@sizeOf(IMAGE_OPTIONAL_HEADER32) != 224) @compileError("IMAGE_OPTIONAL_HEADER32 size");
    if (@sizeOf(IMAGE_OPTIONAL_HEADER64) != 240) @compileError("IMAGE_OPTIONAL_HEADER64 size");
    if (@sizeOf(IMAGE_NT_HEADERS32) != 248) @compileError("IMAGE_NT_HEADERS32 size");
    if (@sizeOf(IMAGE_NT_HEADERS64) != 264) @compileError("IMAGE_NT_HEADERS64 size");
    if (@offsetOf(IMAGE_OPTIONAL_HEADER32, "DataDirectory") != 96) @compileError("PE32 DataDirectory offset");
    if (@offsetOf(IMAGE_OPTIONAL_HEADER64, "DataDirectory") != 112) @compileError("PE32+ DataDirectory offset");
    if (@sizeOf(IMAGE_BASE_RELOCATION) != 8) @compileError("IMAGE_BASE_RELOCATION size");
    if (@sizeOf(IMAGE_RELOC) != 2) @compileError("IMAGE_RELOC size");
    if (@sizeOf(IMAGE_IMPORT_DESCRIPTOR) != 20) @compileError("IMAGE_IMPORT_DESCRIPTOR size");

    if (@sizeOf(Elf64_Ehdr) != 64) @compileError("Elf64_Ehdr size");
    if (@sizeOf(Elf64_Phdr) != 56) @compileError("Elf64_Phdr size");
    if (@sizeOf(Elf64_Dyn) != 16) @compileError("Elf64_Dyn size");
    if (@sizeOf(Elf64_Rela) != 24) @compileError("Elf64_Rela size");
    if (@offsetOf(Elf64_Ehdr, "e_phoff") != 32) @compileError("Elf64_Ehdr.e_phoff");
    if (@offsetOf(Elf64_Ehdr, "e_phnum") != 56) @compileError("Elf64_Ehdr.e_phnum");
}
