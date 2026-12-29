# Read-only PE load configuration diagnostics

WinPad's PE32+ metadata inspection now provides a typed `Metadata.load_config`
summary in addition to the existing unsupported-feature indicators. It
does not turn any load-configuration or hybrid PE into a runnable image.
The ordinary loader continues to reject every nonempty load configuration,
ARM64EC and ARM64X. No security cookie, CFG/EH guard table, CHPE dispatch
target, or dynamic relocation is activated, changed, or applied.

## What the report means

* The declared structure size and data-directory length are distinct. Read
  only the intersection; inconsistent or missing size information produces
  a warning rather than treating absent fields as validated.
* Report GuardFlags and presence of SecurityCookie, GuardCFFunctionTable,
  GuardEHContinuationTable, CHPEMetadataPointer and
  DynamicValueRelocTable/Section. Report declared numeric counts for
  GuardCFFunctionCount, GuardAddressTakenIatEntryCount,
  GuardLongJumpTargetCount and GuardEHContinuationCount when their fields
  are within the bounded structure. These counts are **not** validation of
  any corresponding guard table or security semantics.
* If a CHPE pointer is present, it must refer into the preferred image.
  For recognized versions 1 and 2, report the three declared counts for
  code map, entry-point ranges and redirection metadata; validate the
  table spans against file-backed sections, alignment and a 65,536-entry
  cap per table. Unknown versions or truncated headers retain presence
  and version evidence where available, with diagnostics. Do not read or
  print individual code ranges, redirection targets or dispatch pointers.
* For a dynamic relocation table, prefer the one-based section index and
  section-relative offset; a legacy image VA is a fallback. Report
  inconsistencies without applying records. Validate version and
  file-backed payload size, up to 8 MiB. For v1/v2, count numeric record
  kinds after checking each header extent, up to 4,096 records. Record
  payloads remain opaque except for the narrow read-only decoding of
  v1 symbol-6 ARM64X records. That report counts validated block/fixup
  kinds and destination widths only; does not print targets or values;
  and does not apply any fixups to a real image. “Complete headers”
  means the declared byte range was traversed structurally, not that
  fixups or security semantics are supported. A malformed or unsupported
  symbol-6 payload yields a separate warning without hiding other
  complete headers. See [the original-data transaction](dvrt.md).
* No raw pointer values or fixup destinations are printed. The rest of the
  dependency inventory remains available when optional nested metadata
  is malformed. The existing hard loader rejection still applies.

The PE tests use synthetic file-backed mappings created in test code, plus
mutations of the existing original fixture. They cover valid bounded
v1/v2 metadata, short declarations, oversized counts and payloads,
invalid section/range declarations, incomplete records, and unknown
versions. Authentic Windows module behavior is not established by these
tests.

References: Microsoft's [PE format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
[Arm64X PE overview](https://learn.microsoft.com/windows/arm/arm64x-pe),
and the open-source LLVM [COFF structure declarations](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Object/COFF.h)
and [read-only COFF parser](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Object/COFFObjectFile.cpp).


## Actual authorized-media cross-check

The read-only Explorer startup audit documented in [explorer-check.md](explorer-check.md)
also exercised this parser on 44 genuine ARM64 PE images from an independently
SHA-256-verified Windows 11 Pro ARM64 build 26300 ISO. All 44 had a
328-byte load configuration and version-1 dynamic relocation table.
43 had CHPE version 2. The earlier parser traversed the bounded record
headers without warning, but did not interpret or apply the payloads.
This previous observation is **not** validation of the newer symbol-6
decoder against genuine images; the temporary media was no longer
available in the restored workspace for this fixture-only revision.
Independent LLVM 19 metadata inspection of four selected files matched
the load configuration sizes, declared guard counts and CHPE versions.
This is real-format metadata validation, not a verified Windows guest
runtime. The Microsoft image and all selected temporary binaries were
excluded from the source archive.
