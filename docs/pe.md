# Loading a Windows ARM64 executable

The Rust entry point is `pe::load(file, base)`. Use `None` for the preferred image base or supply a 64 KiB-aligned guest address for relocation tests. The returned `Image` contains guest data. No guest bytes are mapped into host executable memory.

1. Check MZ, PE, machine, executable type, PE32+ optional header, subsystem, alignment, directories, section extents and entry point.
2. Copy headers and section contents into a zeroed vector. Map only the validated SizeOfHeaders data at each guest image base as a read-only, non-executable region. Each section exposes its virtual size (or raw size when virtual size is zero). Discard file padding and preserve zero-filled storage. Reject writable executable sections and overlapping file or virtual sections.
3. Read names or ordinals from the lookup table or fall back to an unbound import address table (IAT). Each `Import.iat` is a byte offset in `Image.bytes`. The runtime binds these eight-byte slots to service traps or guest DLL export addresses before applying guest section permissions. The loader never opens a host DLL.
4. Validate relocation blocks even at the preferred base. For a moved image, add the base difference modulo 2⁶⁴ to each DIR64 target. ABSOLUTE entries are padding. The loader collects targets before writing and rejects overlapping records and attempts to patch the relocation directory itself.
5. Return the absolute guest entry address and section permissions. The interpreter maps the listed sections only. Header and alignment bytes in the intermediate vector confer no guest access.

## Deliberate limits

| Resource | Limit |
| --- | --- |
| File and mapped image | 32 MiB input, 64 MiB mapped image |
| Address range | Entire image within `[0x10000, 0x7000_0000_0000)` |
| Sections | 1–96 ordered, page-aligned sections |
| Imports | 256 descriptors, 4,096 named imports, 256 printable non-space ASCII bytes per name |
| Relocations | 1 MiB table, 65,536 DIR64 fixups |

These are WinPad limits. The plain entrypoint accepts classic ARM64 GUI and console EXEs, not DLLs. The explicit linked path maps guest DLLs and handles named and ordinal imports, direct and forwarded exports, and a limited static DllMain process-attach sequence. A bounded static PE TLS startup and clean thread-notification subset is supported for ordinary ARM64 EXE and linked DLL execution; see [TLS and lifecycle](tls.md). Dynamic TLS, process detach and exception/unwind metadata in TLS-bearing execution remain unsupported. The original-verified [delay import subset](delay.md) accepts only validated unbound RVA-based delay tables (including immutable timestamp-zero, fully zero-filled reserved bound tables) and leaves them for the guest helper; nonzero bound addresses or timestamps and unsupported table profiles still fail closed. System images, bound imports, CLR and load configurations are rejected for execution (some metadata can still be inspected). A hybrid binary can advertise ordinary ARM64 in its header. WinPad conservatively rejects the entire load configuration directory for execution, including binaries with CHPE metadata or dynamic relocations. The [read-only load-configuration summary](load-config.md) describes bounded structures without applying fixups or changing any execution check. This excludes some ordinary ARM64 programs too.

An accepted file can still fail at import binding, instruction decoding or execution. The loader checks ranges for ancillary directories but implements only a [diagnostic packed ARM64 stack-capture subset](unwind.md), not native exception unwind/dispatch or security metadata handling. Resource processing, Authenticode verification and activation contexts remain unsupported. Successful parsing says nothing about provenance.

## Reproduce

Run `cargo test pe::tests` from the checkout. For the loader in isolation, run the following with Rust 2021 support.

```sh
mkdir -p target
rustc --edition 2021 --test src/pe.rs -o target/pe-tests
target/pe-tests
```

The tests use the original C fixtures compiled by `scripts/fixtures.sh`. They check all three executables, move the greeting pointer both directions, cover the unbound IAT fallback and zero fill, reject every truncated prefix of the greeting EXE, and exercise malformed headers, sections, imports and relocations.

See Microsoft's [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) for the underlying structures and [Arm64X PE files](https://learn.microsoft.com/en-us/windows/arm/arm64x-pe) for the dual architecture model.
