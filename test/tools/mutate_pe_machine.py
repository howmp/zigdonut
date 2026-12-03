#!/usr/bin/env python3
"""Copy a PE file and replace its COFF Machine field.

Usage: mutate_pe_machine.py <input.exe> <output.exe> <machine>
"""
import struct
import sys


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: mutate_pe_machine.py <input.exe> <output.exe> <machine>", file=sys.stderr)
        return 2
    data = bytearray(open(sys.argv[1], "rb").read())
    try:
        machine = int(sys.argv[3], 0)
    except ValueError:
        print("machine must be an integer", file=sys.stderr)
        return 2
    if not 0 <= machine <= 0xFFFF:
        print("machine must fit in u16", file=sys.stderr)
        return 2
    if len(data) < 0x40 or data[:2] != b"MZ":
        print("not a PE", file=sys.stderr)
        return 1
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if nt + 24 > len(data) or data[nt : nt + 4] != b"PE\0\0":
        print("bad NT headers", file=sys.stderr)
        return 1
    struct.pack_into("<H", data, nt + 4, machine)
    open(sys.argv[2], "wb").write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
