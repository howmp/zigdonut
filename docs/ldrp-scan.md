# Locating `ntdll!LdrpHandleTlsData`

Windows expects the image loader to have called `LdrpHandleTlsData` before
running TLS callbacks. The function is not exported, so the loaders find it by
scanning `ntdll`'s code for the `"LdrpHandleTlsData"` string reference and the
surrounding SEH / unwind metadata. This is the annotated disassembly the scans
were derived from; the code in `src/ldrp.zig` only keeps short comments.

## x86

The string is referenced from the filter function of an `__except` block:

```
.text:7DEF201C                         loc_7DEF201C:              ; DATA XREF: .text:stru_7DE9C120↑o
.text:7DEF201C                         ;   __except filter
.text:7DEF201C 8B 45 EC                mov     eax, [ebp+ms_exc.exc_ptr]
.text:7DEF201F 8B 08                   mov     ecx, [eax]
.text:7DEF2021 8B 09                   mov     ecx, [ecx]
.text:7DEF2023 89 4D BC                mov     [ebp+var_44], ecx
.text:7DEF2026 68 58 48 E9 7D          push    offset aLdrphandletlsd ; "LdrpHandleTlsData"
.text:7DEF202B 50                      push    eax
.text:7DEF202C E8 89 F8 01 00          call    _LdrpGenericExceptionFilter@8
.text:7DEF2031 C3                      retn
```

1. Find the string, then find a reference to its address (`strptr`).
2. The filter function starts two bytes before the `EC 8B` signature
   (`mov eax, [ebp+...]; mov ecx, [eax]`).
3. `_EH4_SCOPETABLE` embeds the filter pointer:

```
struct _EH4_SCOPETABLE {
    DWORD GSCookieOffset;
    DWORD GSCookieXOROffset;
    DWORD EHCookieOffset;
    DWORD EHCookieXOROffset;
    _EH4_SCOPETABLE_RECORD ScopeRecord[1];
};
struct _EH4_SCOPETABLE_RECORD {
    DWORD EnclosingLevel;
    long (*FilterFunc)();
};
.text:7DE9C120 FE FF FF FF 00 00 00 00 88 FF FF FF 00 00 00 00 stru_7DE9C120
.text:7DE9C120 FE FF FF FF                      ; EnclosingLevel, ...
.text:7DE9C120 1C 20 EF 7D 32 20 EF 7D          ; FilterFunc, HandlerAddress
```

4. `LdrpHandleTlsData` pushes the scope table address:

```
.text:7DEAFFDE _LdrpHandleTlsData@4 proc near
.text:7DEAFFDE 6A 58                   push    58h
.text:7DEAFFE0 68 20 C1 E9 7D          push    offset stru_7DE9C120
```

## x86_64

The string is referenced by a `lea rdx, [rip+disp]` inside the filter:

```
.text:180166680 LdrpHandleTlsData$filt$0:
.text:180166680 40 55                   push    rbp
.text:180166682 48 83 EC 30             sub     rsp, 30h
.text:180166686 48 8B EA                mov     rbp, rdx
.text:180166689 48 8D 15 C8 3A 03 00    lea     rdx, aLdrphandletlsd ; "LdrpHandleTlsData"
.text:180166690 E8 43 5F FF FF          call    LdrpGenericExceptionFilter
.text:180166695 90                      nop
.text:180166696 48 83 C4 30             add     rsp, 30h
.text:18016669A 5D                      pop     rbp
.text:18016669B C3                      retn
```

1. Find the `48 8D` whose RIP-relative displacement points at the string.
2. Walk backwards to `40 55` (`push rbp`) to get the filter's RVA.
3. Find the `C_SCOPE_TABLE` that references the filter:

```
.rdata:1801A1C9C 0C 70                   UNWIND_CODE <0Ch, 0, 7>
.rdata:1801A1C9E 00 00                   align 4
.rdata:1801A1CA0 B4 F2 15 00             dd rva __GSHandlerCheck_SEH
.rdata:1801A1CA4 01 00 00 00             dd 1                    ; ScopeCount
.rdata:1801A1CA8 87 B7 00 00 A9 B7 00 00 C_SCOPE_TABLE <begin, end, ...>
.rdata:1801A1CA8 80 66 16 00 A9 B7 00 00              <LdrpHandleTlsData$filt$0, end>
```

The count (`1`) is 12 bytes before the first entry; the table starts 8 bytes
before the filter reference.

4. Scan backwards for `UNWIND_INFO` (version 1, `UNW_FLAG_EHANDLER`, matching
   unwind-code count). Start 16 bytes before the scope table; the low `u16` at
   `scopeTable - 10` tells whether there is one or two codes of alignment
   padding.
5. The `RUNTIME_FUNCTION` that follows contains the function RVA 8 bytes before
   its `UnwindData` pointer:

```
.pdata:1801D3930 70 B5 00 00 B5 BB 00 00   RUNTIME_FUNCTION <BeginAddress, EndAddress>
.pdata:1801D3930 84 1C 1A 00                 UnwindData
```
