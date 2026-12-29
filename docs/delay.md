# Bounded guest delay loading

WinPad now executes a deliberately small classic ARM64 PE delay-import
profile, using the guest's own delay thunk/helper. The host loader does
not bind those IAT slots during static startup. This follows the standard
Windows delay-load division of responsibility documented by [Microsoft's
linker delay-load support](https://learn.microsoft.com/en-us/cpp/build/reference/linker-support-for-delay-loaded-dlls?view=msvc-170)
and [helper function](https://learn.microsoft.com/en-us/cpp/build/reference/understanding-the-helper-function).
The original fixture has its own minimal helper and uses LLD's real
ARM64 `/delayload` output; no Windows helper or import library is
redistributed.

## Verified subset

- Validate RVA-based PE32+ delay descriptors, module names, readable
  immutable metadata and bounded independent INT/IAT tables, exact
  terminators, writable nonexecuting zero module handle storage, and
  initial IAT values pointing into the owning image's immutable
  executable thunk code. Reject overlap with ordinary import/export
  metadata, TLS metadata and other protected ranges. Validate original and
  relocated thunk RVAs; do not bind these slots eagerly. A timestamp-zero
  descriptor may include a strictly validated immutable, aligned,
  all-zero reserved bound-IAT table matching the INT length and
  terminator. Identical eight-byte zero reservation slots may be shared
  by two such descriptors, only after their entire extents are validated
  read-only, file-backed, aligned and all-zero. All other overlaps fail.
  Reservation bytes are never used to resolve an address. Nonzero
  stale data, timestamps, malformed, writable or protected overlaps, and
  unload tables still fail closed.
- The guest helper invokes the process-local
  `LoadLibraryA/W`, `GetProcAddress` and optionally
  `GetModuleHandleA/W` service subset. Guest module names are bounded
  literal simple names, not host search paths. API-set lookup may use an
  explicitly supplied v6 schema. The guest receives a guest image base or
  an opaque synthetic handle for one of WinPad's existing virtual service
  namespaces, never a native host module/pointer.
- Lazy admission of ordinary classic ARM64 guest DLLs with **no DllMain
  entry and no TLS initialization**, including their ordinary imports
  and named/ordinal export forwarders, in interpreter mode. Validate and
  bind an entire new bounded graph before adding any guest mappings or
  import traps. Existing guest DLLs return the same handle. No guest
  code is executed by the admission transaction. An unavailable DLL,
  absent export or invalid handle/name returns zero with a corresponding
  Win32-style error code; malformed or unimplemented loading fails
  explicitly. The mapping/read/import/forwarder and API budgets remain
  bounded. There is no native host loader or guest file access beyond the
  caller-supplied local module store. Validated PE SizeOfHeaders bytes
  are mapped read-only and non-executable at each guest HMODULE base so
  ordinary guest module-header inspection can succeed; no guest header
  permissions are elevated.
- The ARM64 interpreter implements 128-bit Q-register paired load/store
  operations for the real LLD-generated thunk. Its stack save/restores
  preserve all 128 bits per register, handle offset/pre/post addressing,
  and enforce guest memory permissions/alignment. Other unsupported SIMD
  instructions remain rejected. This is not a full SIMD backend.

The original LLD fixture `delay-client.exe` calls `wp-delay.dll!Answer`
twice. Its guest helper writes the guest handle/IAT only at first use.
WinPad's interpreter runs 126 steps, exactly one LoadLibraryA and one
GetProcAddress, outputs `Delay import cached: 42, 43.`, and exits 0.
`delay-optional.exe` reaches no delayed calls, performs zero DLL reads
or dynamic API calls, outputs `Delay import unused.`, and exits 0 in
27 steps. Without the DLL, the first-use helper exits 61; with the original
missing-export fixture supplied, it exits 62. Malformed images and
unsupported dynamic initializers fail without a partial new guest mapping.

Try on a development host:

```sh
cargo run --locked -- link fixtures/delay/delay-client.exe
cargo run --locked -- link fixtures/delay/delay-optional.exe
cargo test --locked --test delay
```

The Swift app's **Run delay import (Interpreter)** uses the same original
embedded sample and reports interpreter mode even if the AOT toggle is on.

## Deliberate limitations

The runtime does not implement full Windows DLL search paths, default
MSVC helper exception/hook semantics, trusted nonzero bound addresses,
nonzero timestamps or unload delay tables, explicit unloading/refcount lifecycle, dynamic DllMain/TLS
initialization, dynamic loading while an initializer is active, concurrent
or noninitial-thread dynamic loader use. Modules remain pinned for this process run. Virtual
service module handles expose only explicitly implemented WinPad APIs.
The interpreter and opt-in Linux `link-hybrid` mode allow bounded dynamic
guest DLL loading. The exact-image AOT, portable block and `link-jit`
comparison modes retain their manifest checks.
No load configuration, guard, CHPE/ARM64X, exception/unwind or protected
read-only IAT execution checks were removed. The actual Microsoft
Explorer process is not ready.

The read-only metadata inventory also reports whether the delay-table
layout at the preferred image base meets the bounded profile. A successful
diagnostic is **not** a claim that relocation, a guest helper, the loader's
other requirements, or runtime execution is supported. A failed layout
is reported without suppressing the metadata dependency graph, and an
execution attempt still rejects it.


## Comparison against genuine installation metadata

A follow-up read-only audit of the same verified Win11 Pro ARM64 build
26300 image found bound-IAT fields in all 1,017 delay descriptors
across the 38 delayed modules reached by the ordinary graph, including
all 43 Explorer delay descriptors. No unload-IAT fields, nonzero
timestamps or non-RVA attributes were observed. The first delay-loader revision rejected these bound fields. Targeted
read-only confirmation found their slots and terminators zero in Explorer,
kernel32 and combase. The newer reserved-table profile accepts **only**
validated zero reservations with zero timestamps, while continuing normal
guest symbol resolution and never using bound data as a pointer. See
[the recorded real-media comparison](explorer-check.md). None of these
metadata observations establishes real Microsoft runtime compatibility.

## Original reserved bound-table regression

The first-party fixture in `fixtures/bound` uses genuine LLD delay metadata
and a deterministic source build step to point its bound field at its own
immutable two-slot zero reservation. The guest helper checks timestamp zero
and the reservation, then takes the standard normal LoadLibrary/GetProcAddress
path. It additionally checks the dynamically loaded guest module's MZ/PE
header from its HMODULE. Both calls return the real original DLL's results;
the first call binds once and the second uses the patched guest IAT.

- `bound-client.exe`: 178 interpreted guest steps, exit 0, one
  LoadLibraryA/GetProcAddress each, stdout
  `Bound reservation cached: 42, 43; guest headers OK.`
- `bound-optional.exe`: 27 steps, exit 0, zero DLL reads or dynamic API
  calls, stdout `Bound reservation unused.`
- `bound-stale-slot.exe` and `bound-stale-stamp.exe`: rejected before
  guest execution or DLL lookup; the loader never trusts a stale pointer
  or uses nonzero binding/timestamp metadata.

Synthetic parser tests also reject truncated, overlapping, writable,
executable, misaligned or TLS-aliased reservations and nonzero terminators.
The original fixture tests use a caller-supplied original `wp-delay.dll`
from `fixtures/delay`; no Microsoft binary participates. The reserved
profile is **not** full nonzero bound-IAT resolution. Supporting genuinely
bound addresses would require faithful timestamp/base/export validation
and all applicable Windows loader/security semantics.


The subsequent authentic preferred-base diagnostic accepted six of 38
delay-bearing images (34 reservations, 127 imports). It rejected the
remaining 31 for conservative range overlap and one for an IAT/INT
terminator shape. No legitimate writable/protected overlap was accepted
just to broaden coverage. [Detailed audit results](explorer-check.md)
identify the next metadata investigation.


## Shared immutable reservation-slot profile

Read-only classification of the 31 previous overlap rejections found
391 intersecting reservation-span pairs. Each was reservation versus
reservation, not hint/name, writable IAT or another declared/protected
table. 314 pairs intersected within the import-count slot range (29 images);
77 pairs shared only the additional zero slot checked by the bounded
profile (23 images). Whole-table spans were not identical. The
examined reservations, including those additional slots, were all zero.

[Microsoft's PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#delay-bound-import-address-table-and-time-stamp)
defines BIAT entries as thunk-sized items; the
[delay helper documentation](https://learn.microsoft.com/en-us/cpp/build/reference/understanding-the-helper-function)
defines per-import indexing, with the bound timestamp zero for unbound
images. Microsoft does not promise arbitrary overlapping BIAT spans.
Accordingly, WinPad accepts only the identity of each individually
validated immutable eight-byte **zero slot** shared between timestamp-zero
reservations. This is a conservative WinPad compatibility profile inferred
from the measured files, not a general Windows alias guarantee. It never
uses a bound pointer, permits an unaligned alias, relaxes IAT write
permissions or admits overlaps with ordinary import/export records,
TLS, other tables, or protected data directories. Any nonzero slot,
including one produced by relocation, still rejects the image.
Typed collision diagnostics identify the conflicting table classes.

The original parser regression adds two independent delay descriptors and
tests distinct, completely shared, and partially shared spans at
eight-byte slot boundaries, at preferred and relocated guest base.
Malformed copies exercise misaligned/truncated/nonzero reservations,
protected/ordinary data overlaps, nonzero timestamp, relocation into a
shared zero slot, and an explicit load-configuration rejection. The
original guest helper still exercises the normal LoadLibrary/GetProcAddress
route and the existing no-call negative path.

On the same genuine Windows 11 Pro ARM64 build 26300 media, 37/38 delayed
module layouts now pass this metadata-only preferred-base check: 1,014
descriptors, 6,975 delayed imports and 1,248 additional shared zero-slot
references. Explorer passes with 43 descriptors, 142 delayed imports
and 16 shared references. The remaining msvcp_win.dll layout is still
rejected for an inconsistent/empty IAT/INT terminator; it was not silently
accepted. No Microsoft code executed. All existing ARM64X/CHPE/DVRT,
load-configuration, guard and other execution constraints remain.
