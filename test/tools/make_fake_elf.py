#!/usr/bin/env python3
"""Create tiny invalid ELF headers for the generator's negative tests.

Usage: make_fake_elf.py <outdir>
Writes et_exec.bin, em386.bin and elf32.bin.
"""
import os
import struct
import sys


def header(path: str, elf_class: int, e_type: int, machine: int) -> None:
    h = bytearray(64)
    h[:4] = b"\x7fELF"
    h[4] = elf_class
    h[5] = 1  # ELFDATA2LSB
    h[6] = 1  # EV_CURRENT
    struct.pack_into("<H", h, 16, e_type)
    struct.pack_into("<H", h, 18, machine)
    with open(path, "wb") as f:
        f.write(h)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: make_fake_elf.py <outdir>", file=sys.stderr)
        return 2
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    header(os.path.join(out, "et_exec.bin"), 2, 2, 62)  # ET_EXEC x86_64
    header(os.path.join(out, "em386.bin"), 2, 3, 3)     # ET_DYN i386
    header(os.path.join(out, "elf32.bin"), 1, 3, 62)   # ELFCLASS32
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
