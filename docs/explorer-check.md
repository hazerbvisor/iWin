# First check with genuine Windows files

These tests do not promise that Windows Explorer runs. They separate facts measured against a real OS build from progress on the original regression programs.

**Media requirements.** Use a Windows 11 **Arm64** ISO you are entitled to use, with the matching published SHA-256 from [Microsoft](https://www.microsoft.com/en-us/software-download/windows11arm64). Record edition, language, build and the installation image index. An x64 ISO, a generic product key, or a screen recording of Windows running in a different VM is not a substitute. Never send a product key or a signing password. Keep the OS image and its files out of Git and release archives.

**Inspect locally, without running any guest code.** On a POSIX development host with Python 3, Rust and wimlib-imagex:

```sh
cargo build --locked --release
target/release/winpad media "/path/to/Windows-Arm64.iso"
```

Select the image index for your edition from that report; do not assume it is index 1. Then run:

```sh
python3 scripts/audit-media.py "/path/to/Windows-Arm64.iso" \
  --index <YOUR_EDITION_INDEX> --sha256 <MICROSOFT_SHA256> \
  --winpad "$PWD/target/release/winpad" > explorer-inventory.txt
```

Replace the angle-bracketed placeholders. For low-disk GNU/Linux hosts use the optional `--iso-view` helper in
[audit-media.md](audit-media.md) to avoid duplicating the WIM/ESD. The host
extracts selected files to a private temporary workspace and reports the first missing imports/forwarders, unreadable PE features, and budget limits. It does not execute Explorer. Exit 2 means a partial report and can be the expected useful result. Share the text (redacting personal paths), not the ISO or Windows binaries. A supported WIM, ESD or extracted volume is also usable; matching hashes then address that source instead. A media-format error is a media reader limitation, not evidence about Explorer.

**Test the iPad app separately.** Prepare the Rust device library, build with Xcode on macOS, select your development team, and run on the iPad as documented in [the device guide](../ios/README.md). Collect the device model, iPadOS version, and the text produced by **Run linked DLLs**, **Run DLL startup** and **Run TLS startup** in Interpreter and AOT. No entitlement changes or JIT-enabling steps are required. Passing those tests establishes original sample execution on that hardware, not shell compatibility.

## Measured genuine media inspection (2026-12-29)

Authorized Microsoft Windows 11 ARM64 26H2 en-US installation ISO, exact size
8,528,523,264 bytes, independently verified SHA-256
`8992f2d2cfd2fa647e579e9eb31fc21f34da8333c29b6170fde17d2ed6623e9c`.
The supported UDF reader identified a non-split embedded install.wim
spanning eight ranges and three ARM64 editions (build 26300): Home #1,
Home Single Language #2, Pro #3. The audit selected Pro #3, used the
read-only no-copy helper, and deleted temporary files after the run.

- Actual Explorer is classic ARM64 PE32+ (machine 0xAA64), 3,290,736
  bytes. Its 915 imported symbols include 773 ordinary imports and 142 delay
  imports across 43 delay groups.
- The first audit exposed non-DLL entries in the genuine API-set v6 map and
  unresolved older contract revisions. Correcting parser handling and
  conservative same-prefix revision lookup eliminated all 323 unresolved
  older-revision import edges in the root.
- The broader all-import audit staged 129 files, 203,503,560 bytes. It
  parsed 128 ARM64 images and reported 10,798 edges: 10,290 terminal export
  edges, 416 forwarded edges, 77 WinPad service edges, 14 unresolved
  transitive contract edges, one module-limit edge. All 915 **Explorer root**
  import chains structurally ended at an export (902) or existing WinPad
  service (13), including 47 root forwarder chains. This is metadata
  resolution, not working API coverage or successful execution.
- The 14 unavailable transitive contract entries matched delay-only groups
  across five DLLs. Their recorded host mappings are empty/unavailable.
  No stub substitute or inappropriate driver mapping was attempted.
- Across the inspected 128 modules, 125 DLLs require process attach,
  50 have TLS callbacks, 114 have delay imports, 126 have CHPE metadata
  pointers, and all 128 report load configuration/dynamic relocation
  requirements. This identifies substantial additional loader and Windows
  runtime semantics which are not implemented by resolving the file graph.

The all-import audit stopped at the stated module-count limit and returned
partial exit status 2. The separate startup-only audit used the same media,
`--eager-only` and source checksum. It staged 45 selected files
(120,279,384 bytes), parsed 44 ARM64 images, and traversed the complete
bounded ordinary-import graph without truncation. Of 16,409 edges,
15,251 were exports, 1,053 were forwarders and 105 reached WinPad's
limited service implementations. There were no missing modules, missing
exports, unresolved contracts or budget failures in the ordinary graph.
Explorer's 773 ordinary root import chains concluded at 768 guest exports
and five existing services. Its 47 forwarded root chains were resolved.

This startup graph still reported 1,225 loader-capability indicators:
1,016 delay-import groups and 209 other feature requirements. Those are
not 1,225 broken references. The 44 parsed images all have load
configuration/dynamic relocations; 43 have CHPE metadata pointers, 20
have TLS callback tables, 41 DLLs require process initialization and
38 images contain delay imports. The API names are now mapped, but the
semantics, load configuration, hybrid relocations, real guest execution,
NT service implementations, COM/graphics/window management and iPad
device validation remain necessary. Do not skip or disable protection
features to make binaries start.

The final metadata-only rerun preserved the same eager graph (44 images,
16,409 edges, no missing or unresolved eager imports). Every inspected image
has a 328-byte declared/file-backed load configuration. All 44 report a
nonzero declared CFG function count, and 41 have nonzero declared EH
continuation counts. The 43 DLLs with CHPE metadata report version 2,
and all 44 dynamic relocation tables report version 1 with structurally
complete bounded record headers. Numeric record kind 6 occurs 43 times,
kind 7 occurs 43 times; the root Explorer's 80-byte dynamic-relocation
payload has one kind 7 record and no CHPE pointer. No nested metadata
warnings were produced. This identifies the actual loader formats and
requirements without interpreting fixup targets, disabling guard checks,
or asserting executable compatibility. An independent LLVM 19
`llvm-readobj --coff-load-config` inspection of Explorer, kernel32,
ntdll and combase matched the reported declared sizes, guard counts,
and CHPE version evidence. See [load configuration diagnostics](load-config.md)
for the exact limits.

No Microsoft code was executed or added to Git. The original ISO was
preserved and hashed again by the audits. The metadata report establishes
a concrete, finite startup dependency set, not a boot percentage. Future
runtime tests should use original regression fixtures until the runtime is
ready for separately authorized testing.

## Delay loader follow-up (same verified image)

The [bounded delay loader](delay.md) now executes genuine original LLD
delay thunks, including first-call DLL admission, cached IAT and absent
optional libraries. The corresponding **metadata-only** eager audit
still staged 45 files (120,279,384 bytes), parsed the same 44 images and
reported 16,409 edges with no missing/unresolved ordinary import and no
truncation. Three edges now use the additional bounded service implementations
(15,248 export, 1,053 forwarder, 108 service). This does not increase actual
Microsoft guest execution coverage until its executable loader requirements
are implemented.

All 38 of those images with delay-import tables were rejected by the narrow
unbound delay-table profile. A separate read-only field count of those
previously inspected files found 1,017 descriptors, all with a nonzero
bound-IAT field, and none with unload-IAT fields, nonzero timestamps or
non-RVA attributes. Explorer itself has 43 such descriptors, all with
bound-IAT fields. That identifies the next faithful delay-loader requirement:
validate bound metadata and implement the documented helper, guest module
header, address/timestamp matching and protection semantics. Do not discard
bound data or make a protected IAT writable merely to pass validation.
All other load configuration/guard/CHPE/unwind requirements remain.
The authentic image was checked read-only; no Microsoft executable code was
run or included.

## Reserved bound-table follow-up

The next read-only refinement confirmed that Explorer (43 descriptors, 142
delay imports), kernel32 (3 descriptors, 18 imports) and combase
(47 descriptors, 168 imports) have immutable all-zero bound reservations
with zero terminators and zero timestamps. Their ordinary delay IATs
are writable in the inspected image. The validated original
reserved-table runtime profile now supports this zero-only reservation
without consuming any bound pointers. Nonzero data/timestamps still
fail explicitly.

With the new preferred-base diagnostic, the same SHA-256-verified image's
44-module, 16,409-edge ordinary graph remains untruncated and fully
resolved (15,248 export, 1,053 forward, 108 bounded service edges).
Six of the 38 delay-bearing images meet the bounded reserved-table layout
profile, accounting for 34 descriptors and 127 delayed imports. No actual
guest helper or Microsoft code execution was attempted. The other 32
are rejected conservatively: 31 (including Explorer) because a metadata
or writable-slot range overlaps another protected table, one because its
IAT/INT terminator shape is outside the profile. These are WinPad profile
limitations, not proof that genuine Windows images are malformed.

The next loader investigation should distinguish exact shared immutable
metadata from mutable/protected-range overlap using documented format
semantics and original tests. Preserve the hard separation of writable
slots, immutable descriptors and security-related directories. The
full load-config/CHPE/DVRT/guard, Windows ABI and OS/runtime requirements
remain after resolving the reservation layout.

A desktop claim needs independent evidence that the actual imported explorer.exe started, owns the interactive desktop or taskbar, handles input, and launches a second guest application. Static metadata, passing fixture tests, a SwiftUI window, host JIT measurements and device-target compilation cannot establish that.


## Shared zero reservation slots: preferred-base metadata

The bounded parser now distinguishes an exact immutable zero reservation
item from any other overlapping range. A field-by-field comparison of
the 31 previous failures identified 391 reservation/reservation span
intersections. Of these, 314 also intersect the import-count core range;
77 share only the extra reserved slot. No intersecting pair had equal
whole spans. All examined reservation slots were zero. See the documented
per-import indexing basis and strict original fixture regressions in
[delay loading](delay.md) for WinPad's narrow slot-level interpretation.

Re-auditing the verified 8,528,523,264-byte original ISO (SHA-256
`8992f2d2cfd2fa647e579e9eb31fc21f34da8333c29b6170fde17d2ed6623e9c`)
stages exactly 45 files (120,279,384 bytes), with the same untruncated
44-module and 16,409-edge eager inventory. The preferred-base delay
layout advances from 6/38 to 37/38 images (1,014 descriptors, 6,975
delay imports, 1,248 additional shared zero-slot references), including
Explorer's own 43 descriptors, 142 imports and 16 shared references.
The remaining msvcp_win.dll fails the bounded IAT/INT terminator check.
This is **metadata**, not execution coverage. The loader still refuses
the authentic Explorer load configuration and dynamic relocation table;
43 dependencies additionally declare CHPE version 2. All 44 images
declare guard table counts and the larger Windows ABI, process, system
service, COM and desktop requirements remain unimplemented. A successful
layout check does not authorize execution or establish nested guard
compatibility. No copied Microsoft code is included in source or fixtures.


## ARM64 unwind measurement and original guest capture

The next authorized read-only check extracted only Explorer from the
same verified official ISO Pro index3 with the no-copy wimlib helper.
7,052 exception directory records comprise 2,961 Flag0/full .xdata
and 4,091 Flag1/packed. Of the latter, 4,082 CR2 (PAC-associated
chained) and 9 CR0, zero CR1/CR3. The narrow [original packed CR3
diagnostic stack-capture implementation](unwind.md) matches **zero**
records at field level and the authentic table exceeds its record
cap. Thus this round establishes real original RtlCaptureStackBackTrace
semantics and concrete authentic unwind requirements, not executable
Explorer progress or bypass of PAC/CFG/load configuration. All temporary
Microsoft bytes were deleted and no Microsoft code was executed.


The follow-up aggregate-only full-xdata classification found
2,947 of 2,961 records contain PAC unwind markers; 14 do not.
Only five are no-handler, one-epilogue ordinary integer metadata
candidates, with just one E0 explicit-scope saved FP/LR+set_fp+end
category that motivated a genuine original full-xdata fixture.
This is a structural candidate, not verified authentic compatibility;
no actual Microsoft code was read for prologue matching or executed.
The mixed authentic table, its declared size, and protected
load configuration continue to block admission.


Final exact metadata-only validation of the narrow full-record
profile scores one matching shape of the 2,961 full records,
after accepting only unreferenced final alignment bytes after
complete exact END-terminated sequences (Microsoft specifies
word-alignment extent, not padding contents). No index may point
into that inert padding and no referenced PAC/unknown opcode is
accepted. The genuine original mixed packed/full fixture passes
actual guest nested stack capture; Microsoft's function code was
not inspected for matching, so this is a single structural
metadata match rather than execution coverage.
