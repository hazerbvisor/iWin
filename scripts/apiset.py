#!/usr/bin/env python3
"""Generate an original, one-contract API-set v6 test namespace."""
import struct
from pathlib import Path

contract = "api-winpad-test-l1-1-0"
prefix = contract.rsplit("-", 1)[0]
factor = 31
key = 0
for character in prefix:
    key = (key * factor + ord(character)) & 0xffffffff

# Header, one contract, one hash index and two 20-byte host records.
entry = 28
index = entry + 24
values = index + 8
data = bytearray(values + 2 * 20)


def put(text):
    offset = len(data)
    data.extend(text.encode("utf-16-le"))
    return offset, len(data) - offset


struct.pack_into("<6I", data, entry, 0, *put(contract), 2 * len(prefix), values, 2)
struct.pack_into("<2I", data, index, key, 0)
struct.pack_into("<5I", data, values, 0, 0, 0, *put("Wp-Forward.DLL"))
struct.pack_into("<5I", data, values + 20, 0, *put("Wp-Overridden.EXE"), *put("wp-alias.dll"))
struct.pack_into("<7I", data, 0, 6, len(data), 0, 1, entry, index, factor)
output = Path(__file__).resolve().parents[1] / "fixtures" / "sample.apiset"
output.write_bytes(data)
print(f"{output.name}: {len(data)} bytes")
