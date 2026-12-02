#!/usr/bin/env python3
"""Copy a .NET PE and set its export data directory, making it mixed-mode.

Usage: mutate_mixed.py <input.exe> <output.exe>
"""
import struct
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: mutate_mixed.py <input.exe> <output.exe>", file=sys.stderr)
        return 2
    data = bytearray(open(sys.argv[1], "rb").read())
    if len(data) < 0x40 or data[:2] != b"MZ":
        print("not a PE", file=sys.stderr)
        return 1
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if data[nt : nt + 4] != b"PE\0\0":
        print("bad NT signature", file=sys.stderr)
        return 1
    magic = struct.unpack_from("<H", data, nt + 24)[0]
    dd = nt + 24 + (112 if magic == 0x20B else 96)
    # Export directory: VirtualAddress + Size.
    struct.pack_into("<II", data, dd, 0x1000, 0x40)
    open(sys.argv[2], "wb").write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
