# ARM64X v1 dynamic relocation data experiment

The earlier genuine-media audit established version-1 dynamic relocation
headers with kinds 6 and/or 7 in the Explorer dependency graph. Windows
image execution was and remains unimplemented. This revision implements
a narrowly bounded, transactional data translation primitive modeled on
[Microsoft's Arm64X PE overview](https://learn.microsoft.com/en-us/windows/arm/arm64x-pe)
and the public LLVM
[COFF declarations](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Object/COFF.h)
and [Arm64XRelocRef reader](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Object/COFFObjectFile.cpp).
Microsoft's overview establishes the dual-view format's purpose; LLVM is
an independent public format reference, not proof of complete Windows
loader behavior.

## Implemented original-data behavior

- Traverse a version-1 table and kind-6 records with strict bounds,
  checked header extents, 4 KiB page alignment, valid DWORD-aligned block
  framing, and at most one final padding word after a real fixup.
- Decode zero-fill widths 1/2/4/8 bytes, literal value widths 2/4/8
  bytes, and signed scaled-delta items for 32-bit fields. Delta uses
  checked arithmetic with no wraparound in this intentionally narrow
  WinPad profile; Windows' overflow behavior is not asserted.
- Require the application view to be the original fixture's bounded
  non-executable data window, logically disjoint from its relocation
  metadata. Validate target alignment and extents, reject duplicate or
  overlapping target ranges, and stage every patch using the original
  bytes before modifying anything.
- Reject unknown table versions, symbols, record types, malformed
  sizes/padding, invalid or overlapping ranges, header/page-zero
  application, out-of-window targets, or delta overflow/underflow.
  The private transaction returns counts and cannot alter mappings,
  permissions, PE headers, security metadata or executable code.
- The only non-test call is a fixed embedded self-test with no file,
  image or external input. There is **no** public general-image apply
  entry point. The PE metadata diagnostic independently decodes only
  aggregate kind/width/block counts for structurally accepted v1 kind-6
  payloads; other record kinds and versions remain opaque. Read-only
  diagnostics may count page-zero records without applying them.

Try the actual development entry point:

```sh
cargo run --locked --offline -- dvrt-selftest
```

The original synthetic 64-byte data window contains disjoint scalar
values. The self-test stages six fixups (2 zero-fill, 2 literal value and
2 delta), checks the complete expected vector with 17 changed bytes,
then performs a late invalid-delta transaction and checks byte-identical
rollback. Five module tests cover valid and malformed data, including
explicit nonzero patterned rejection buffers. Separate CLI regressions
verify expected output and refusal of input-file arguments. A third
integration regression augments a copy of the original HELLO PE in
memory with a valid kind-6 record in unused read-only storage, confirms
that metadata counts the record without mutation, and verifies normal
`pe::load` and `run` both continue to reject the nonempty load config.

## Deliberate limits

No executable hybrid image is admitted. The normal PE loader continues
to reject a nonempty load configuration and ARM64EC/ARM64X; security
cookie, CFG/PAC/guard, exception/unwind and code/header transformations
remain unsupported. Kind-7 payloads remain opaque, and WinPad has no
CHPE dispatch/ARM64EC/x64 execution semantics. The read-only symbol-6
summary does not validate all target sections or their security purpose,
or apply anything. The implementation is an original-data transaction
building block for future faithfully implemented loaders; it is not a
general Windows fixup utility or evidence of a boot.

The restored cloud workspace did not retain the previously authorized,
SHA-verified Microsoft ISO or downloaded toolchain. The exact latest
source history was recovered from its verified Git bundle, Rust/Apple
standard libraries were restored locally, and no ISO was downloaded
for this original-fixture revision. Earlier genuine-media metadata
evidence remains separately recorded, but this revision does not assert
that its new payload decoder was tested on Microsoft binaries.
