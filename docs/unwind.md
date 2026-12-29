# ARM64 packed unwind: read-only original guest stack capture

The Windows ARM64 exception directory describes stack-manipulating
functions. WinPad now validates one small documented canonical packed
and corresponding full-xdata frame profile and implements a bounded diagnostic stack walk through
the actual guest CPU's active call frames. This is a subset of
`RtlCaptureStackBackTrace`, not structured exception dispatch,
RtlVirtualUnwind/handler invocation, pointer authentication, CFG,
guard metadata processing, context restoration, or control transfer.
No host process address, stack, instruction, or native unwind API is
read or used.

Primary documentation: Microsoft
[ARM64 exception handling](https://learn.microsoft.com/cpp/build/arm64-exception-handling)
and
[RtlCaptureStackBackTrace](https://learn.microsoft.com/windows/win32/api/winnt/nf-winnt-rtlcapturestackbacktrace).
The [driver API remarks](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcapturestackbacktrace)
clarify return-address ordering; WinPad implements only its isolated
user-mode guest counterpart. No kernel API is invoked.

## Narrow canonical profile

- A classic ARM64 PE's exception directory is an ordered array of
  non-overlapping eight-byte .pdata entries. WinPad checks alignment,
  length, file-backed range and read-only/NX permissions, rejects
  overlap with other directories and actual IAT/delay ranges even
  when the optional IAT directory is absent, and caps a table at
  4,096 records.
  The relevant table and every function range must equal the original
  file-backed bytes after any existing loader relocations. Function
  bytes must be in read-only executable guest regions. No arbitrary
  writable/dynamic function table is accepted.
- The initial packed-only profile admits Flag=1,
  CR=3 unsigned chained FP/LR, RegI=0, RegF=0, H=0, and frame
  size 16..496 bytes aligned to 16. Its function range is verified
  against the exact canonical pre-index STP x29/LR, MOV x29,SP and
  mirrored post-index LDP x29/LR, RET. The maximum 496 follows
  the signed scaled A64 post-index LDP encoding of this exact
  mirrored profile. Other canonical forms that can represent 512
  bytes or more are outside the profile.
- Nonzero other register/home counts, CR1/CR0, PAC-signed CR2,
  full .xdata (except the narrow follow-up below), Flag2 fragments, Flag3 links, unknown or malformed
  data, and prolog/epilog unwind PCs fail closed. Mixed tables
  receive an unsupported diagnostic, not partial authorization.
  CR1 was deliberately excluded after verifying that LLVM 19
  emits an unpacked .xdata record for the original split x19/LR
  frame and later LLVM work distinguishes its asymmetric
  prolog/epilog from the mirrored pre-index pair. See official LLVM
  [readobj correction](https://github.com/llvm/llvm-project/commit/885509b1a2c08071c6b14eba84a2d80741cc9520)
  and [compiler restriction](https://github.com/llvm/llvm-project/commit/535f604dabfb6563dab2a2478fb665699523fd0a).
  No speculative implementation or fabricated packed fixture.
- The original runtime imports `ntdll.dll!RtlCaptureStackBackTrace`
  as a guest service. Capture starts at the guest return PC after the
  imported call. Return addresses are newest first; actual BL/BLR
  call-site at RA-4 determines the fully established body frame.
  The returned value is the original guest RA, not the call-site
  address. Each reconstructed caller SP must progress outwards
  within the scheduler-owned (not guest TEB-derived) stack bounds,
  and chained FP must match established SP. Validate full saved pair
  extent, alignment, FP progression, and the next guest executable
  return PC. The synthetic outer RETURN sentinel terminates only
  at canonical stack top and zero FP; it is never returned as an
  application address. No arbitrary leaf fallback, no partial
  unverified trace, and no live guest register changes.
- Maximum 16 captured+skipped frames per request and 32 verified
  total frames. Optional hash must be NULL; no native hash behavior
  is claimed. Output buffer must be valid and fully writable.
  Entire chain is checked before any output; even a requested subset
  cannot alias any walked saved FP/LR pair. Only the actual captured
  return pointers are written, leaving unused slots untouched.
  Invalid frame, unsupported table, unaligned/cross-stack addresses,
  incorrect sentinel, resource limits or aliasing fail explicitly.
- Ordinary loader admission is **not broadened** by this metadata.
  The existing hard rejects of load configuration/CHPE/hybrid
  images, writable executable sections, and TLS plus unwind metadata
  remain. Legacy classic images that do not invoke stack capture
  retain previous ancillary-directory behavior; their unsupported
  unwind data cannot become a runnable unwind service. Metadata
  inspection prints a stack-capture profile summary only, never
  activates exceptions or claims protected-image support.

## Original test program

`fixtures/unwind/unwind.s` contains genuine original ARM64 code with
three assembler-generated packed records using actual canonical
prologs and epilogs (frame sizes 16, 32 and 64 bytes), calling
start→middle→inner→RtlCaptureStackBackTrace through the IAT. The guest
asserts exact return-address values from its original function labels,
newest-first ordering, skip/count and untouched output slots. The
root returns normally after capture (no exception transfer). A negative
fixture requests optional hash, another deliberately tests a one-word
output overlapping its own saved frame; both reject, with no
stack mutation or control transfer.

```sh
scripts/unwind-fixtures.sh
llvm-readobj --unwind fixtures/unwind/unwind-root.exe
cargo run --locked --offline -- inspect fixtures/unwind/unwind-root.exe
cargo run --locked --offline -- run fixtures/unwind/unwind-root.exe
cargo run --locked --offline -- aot fixtures/unwind/unwind-root.exe
# Exact original sample only, Linux host block JIT:
cargo run --locked --offline --features llvm-jit -- jit fixtures/unwind/unwind-root.exe
```

Core unit tests cover malformed/unsorted/overlapping records, exact
instruction mismatches, unsupported PAC/CR1/Flag0/2/3, body-only
lookup, strictly bounded SP/FP and read-only caller derivation. Guest
integration tests verify actual stack capture, short capture,
skip beyond frames, zero count, alias rejection before output writes,
cross-thread frame rejection, invalid return PCs/sentinel, immutable
metadata, and preservation of PE load-config/hybrid guards.

The original program exits 0 in 134 steps with exactly three
RtlCaptureStackBackTrace calls in interpreter, exact bundled AOT
and Linux LLVM JIT (42 native calls covering 97 instructions). Both
negative guest fixtures reject. The documented original root's
LLVM inspection confirms three packed CR3 records, no hand-patched
unwind metadata.

## Authentic Explorer metadata measurement

A new read-only check of just Windows/explorer.exe from Windows 11
Pro index 3 of the previously independently SHA-256-verified official
ARM64 ISO (8,528,523,264 bytes; digest
8992f2d2cfd2fa647e579e9eb31fc21f34da8333c29b6170fde17d2ed6623e9c)
used the pinned wimlib 1.14.5 no-copy ISO extent helper. The source
file was unchanged; extracted Microsoft bytes were kept temporarily,
used only for aggregate .pdata field counts and removed. No code
or Microsoft binaries are included here.

Of 7,052 .pdata records, 2,961 are Flag0/full .xdata and 4,091
Flag1/packed. There are no Flag2/3 records. The packed subset contains
4,082 CR2 (PAC-associated chained) and 9 CR0, no CR1 or CR3. All
4,091 have H=0; their frame sizes span 16..480 bytes. RegF=0 for
4,083 and nonzero for eight. **Zero** records match the current
CR3/RegI=RegF=H=0 field-only profile, and the real table exceeds
the 4,096-record implementation cap. This is aggregate metadata,
not proof of unwind execution, code authenticity, or a compatibility
percentage. The packed-frame implementation supplies a real diagnostic
mechanism on original inputs but does not remove the authentic
Explorer blocker. Full .xdata handling, the appropriate PAC-related
unwind semantics, other register layouts, and protected hybrid load
configuration remain genuine requirements. No signed return address
is treated as an unsigned address as a shortcut.

This implements a verified diagnostic use of a real ARM64 unwind
layout; it does not establish a genuine Windows Explorer process or
desktop. Full ARM64 exception dispatch, .xdata and chained fragments,
PAC/CFG/EH continuation, ARM64X/DVRT/CHPE runtime semantics, broader
Windows OS and iPad execution remain blockers.

## Narrow unsigned full-xdata follow-up

The follow-up distinguishes the full .xdata record format from
packed words rather than conflating their prolog/epilog encodings.
A second aggregate-only read of the same official Explorer .pdata
records found all 2,961 full records were version 0; 1,126 had X=0
(no declared handler) and 1,835 had X=1, 1,898 used E=1, and 1,063
used E=0. PAC unwind markers occurred in 2,947 of the referenced
metadata sequences; only 14 did not contain a marker (not a proof
that the actual code is unsigned). Twelve full records were
field-only no-handler, ordinary integer-operation candidates;
five had exactly one epilogue scope. Of those five:

- Two E=1 records had only stack allocation/end categories.
- Three E=0 one-scope records included one allocation/end, one
  end-only, and **one** set_fp, saved FP/LR pre-index, and end
  category. No candidate had an unchained LR pair or individual
  LR-save category.

The remaining unsigned-marker-absent records include zero-epilogue
and special-frame metadata outside this narrow profile. The nine
packed CR0 records include three with no saved register counts and
16 bytes of stack, but they do not describe a spilled LR. They
cannot be assumed to be older suspended callers in the existing
import-based stack capture. No unverified leaf LR reconstruction
was introduced.

This justified implementing the specific full-xdata chained family:
one version-0 record with X=0, one explicit epilogue scope (E=0),
or the same document-defined single epilog at function end (E=1),
a short exact set_fp/save_fplr_x/end unwind sequence, and the same
16..496-byte unsigned chained frame. The code verifies the actual
canonical prologue, explicit epilogue scope/index, reverse unwind
operations and exact matching instructions. An explicit epilogue
may use the documented MOV SP,FP before the mirrored LDP/RET;
after-epilogue code is outside supported body lookup. Only minimal
word-alignment extent is allowed after the two completely verified
END-terminated sequences; the final 0..3 unreferenced alignment
bytes are inert and never decoded or indexed. Microsoft specifies
the extent, not a prescribed padding byte. Unknown
opcodes, extra scopes, exception handlers, extended headers,
fragment links, PAC-marked data and malformed/overlapping
metadata remain rejected. The entire mixed table must match;
no partial metadata acceptance opens a protected execution path.

The original fixtures/unwind/unwind-full-root.exe is generated by
LLVM from our assembly, not patched metadata: two genuine packed
CR3 call frames and one full E=0/X=0 v0 explicit-scope frame.
Its epilogue actually restores SP from FP before the pair load.
The guest uses the same nested RtlCaptureStackBackTrace assertions
to check return addresses, skip/count and untouched output slots.
The raw Microsoft function code and individual unwind addresses
were not inspected, executed, retained or copied into tests.
The original full fixture exits 0 in 135 interpreter/AOT/host-LLVM-JIT
steps with three capture calls and 43 native JIT calls covering 98 instructions.
The original packed fixture remains byte-identical and unchanged
at 134 steps.

A final aggregate-only comparison against the exact documented
metadata shape found **one of 2,961** actual Explorer full records
matches the metadata rules, including minimal alignment extent,
complete referenced sequences, scope/index and frame geometry.
The initially LLVM-specific E3 padding restriction gave zero
matches; the documented inert-final-alignment rule gives one
without accepting any referenced PAC operation or unknown opcode.
The other first-failure categories are 1,835 handler-bearing,
134 epilog/codeword, 986 PAC-marker, and five prolog-sequence
records. The one field-level match is not verified real code or
unwind compatibility; the genuine Explorer table still mixes thousands of
PAC-associated/full unsupported records and remains outside
WinPad's protected-image admission.
