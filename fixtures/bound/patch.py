#!/usr/bin/env python3
"""Patch only our original, locally linked fixture's delay descriptor.

The reserved zeros are original static data in the read-only PE section.
The PE delay descriptor must be the single LLD-generated RVA-based descriptor.
"""
import pathlib
import struct
import sys


def patch(source, output, variant):
    data = bytearray(source.read_bytes())
    dword = lambda at: struct.unpack_from("<I", data, at)[0]
    word = lambda at: struct.unpack_from("<H", data, at)[0]
    assert data[:2] == b"MZ"
    pe = dword(0x3c)
    assert data[pe:pe + 4] == b"PE\0\0" and word(pe + 4) == 0xaa64
    opt = pe + 24
    assert word(opt) == 0x20b and dword(opt + 108) >= 14
    sect = opt + word(pe + 20)
    sections = []
    for i in range(word(pe + 6)):
        at = sect + i * 40
        vsize, rva, size, raw = struct.unpack_from("<IIII", data, at + 8)
        sections.append((rva, min(vsize, size), raw, dword(at + 36)))

    def locate(rva, size):
        matches = [(raw + rva - start, flags) for start, length, raw, flags in sections
                   if start <= rva and rva + size <= start + length]
        assert len(matches) == 1
        return matches[0]

    descriptor, size = struct.unpack_from("<II", data, opt + 112 + 13 * 8)
    assert size == 64, "expected one delay descriptor and terminator"
    offset, flags = locate(descriptor, size)
    assert flags & 0x40000000 and not flags & 0xa0000000
    attrs, name, hmod, iat, names, bound, unload, stamp = struct.unpack_from("<8I", data, offset)
    assert attrs == 1 and name and hmod and iat and names and (bound, unload, stamp) == (0, 0, 0)
    assert not any(data[offset + 32:offset + 64])
    name_offset, _ = locate(name, len(b"wp-delay.dll\0"))
    assert data[name_offset:name_offset + len(b"wp-delay.dll\0")] == b"wp-delay.dll\0"
    marker = struct.pack("<4Q", 0x4556424f554e4431, 0, 0, 0x4556424f554e4432)
    assert data.count(marker) == 1
    reserved = data.index(marker) + 8
    locations = [(rva + reserved - raw, flags) for rva, length, raw, flags in sections
                 if raw <= reserved and reserved + 16 <= raw + length]
    assert len(locations) == 1
    rva, flags = locations[0]
    assert rva % 8 == 0 and flags & 0x40000000 and not flags & 0xa0000000
    assert not any(data[reserved:reserved + 16])
    struct.pack_into("<I", data, offset + 20, rva)
    if variant == "slot":
        struct.pack_into("<Q", data, reserved, 1)
    elif variant == "stamp":
        struct.pack_into("<I", data, offset + 28, 1)
    else:
        assert variant == "valid"
    output.write_bytes(data)


if __name__ == "__main__":
    assert len(sys.argv) == 4
    patch(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3])
