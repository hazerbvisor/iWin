
# WinPad handoff

## Native block compiler

The [execution engine](docs/runtime.md) now uses the same SSA compiler for native AOT and Linux LLVM ORC JIT. Earlier entries below record historical results, including the retired arithmetic-only backend.

On x86-64 Linux with Rust 1.85.1 and LLVM 19, 206 default debug tests and 219 LLVM-enabled release tests passed. The release suite compared all 2,648 generated spans with the CPU interpreter using 16 register and NZCV input patterns per span. It also tested fuel, quantum boundaries, a new loop in a PE outside the build manifest, mixed known and new guest modules, and first-use DLL binding. All 66 fixture checksum entries passed.

All four runs of `draw.exe` returned 0, completed 1,153,538 scheduler steps, made 64,000 SetPixelV calls and produced identical 256,000-byte BGRA output. Synthetic trap and return ticks are excluded from the instruction columns.

| Mode | AOT calls | AOT instructions | JIT compilations | JIT calls | JIT instructions | Interpreted instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AOT | 192,247 | 1,089,293 | 0 | 0 | 0 | 233 |
| JIT | 0 | 0 | 52 | 192,446 | 1,089,492 | 34 |
| Hybrid | 192,247 | 1,089,293 | 1 | 199 | 199 | 34 |

The table below gives median full launch times in milliseconds over 21 runs of `cargo run --release --locked --offline --features llvm-jit --example bench -- 21` on this shared x86-64 host. Each launch starts with an empty per-process cache. Timing varied with host load. The JIT-only draw run spent 81.829 ms compiling code in the median launch. Hybrid compiled only one missing block and reused it for 199 calls.

| Windows ARM64 program | Interpreter | AOT | JIT | Hybrid |
| --- | ---: | ---: | ---: | ---: |
| hello.exe | 0.064 | 0.013 | 12.526 | 0.018 |
| services.exe | 0.034 | 0.050 | 176.502 | 0.057 |
| draw.exe | 17.701 | 12.436 | 97.135 | 14.947 |

The ARM64 Linux build ran under QEMU 10.0.13 with ARM64 LLVM 19. All 21 runtime, delay-load and linked-module tests passed when the CLI subprocess also used the QEMU launcher. AOT, JIT and hybrid draw output matched the x86-64 interpreter byte for byte. These are emulation checks. Physical ARM64 performance remains unverified.

The Swift 6.0.3 Linux bridge smoke test passed, including the complete pixel comparison. The offline iOS preparation script produced a Mach-O ARM64 static archive with the bridge exports and no LLVM ORC references. The Codemagic workflow builds an ad-hoc signed IPA carrying `WinPad.entitlements` for later sideload re-signing. Xcode linking, Codemagic execution, final device signing and physical iPad verification remain outstanding. The iOS Hybrid scalar backend has not been verified on device.

## Historical checkpoints

Verified on the Linux x86-64 cloud host. Three standalone original Windows ARM64 programs returned exit code 0 in interpreter, build-time AOT and optional hybrid LLVM JIT modes.

| File | Steps | Linux JIT arithmetic calls | Verified effects |
|---|---:|---:|---|
| hello.exe | 24 | 1 | Printed Hello from Windows ARM64! |
| services.exe | 278 | 23 | Two virtual threads, pipe transfer, file and registry round-trips, NT time, last error and COM apartment state |
| draw.exe | 1,153,538 | 256,806 | Guest window procedure dispatched once, 64,000 SetPixelV calls, full BGRA match |

- Rust 1.85.1 passed 21 default tests in debug and release. With the opt-in LLVM 19 Linux backend, 22 tests passed, including parity for exit status, step counts, API counts, stdout and frames. The JIT count measures compiled arithmetic operations. Other operations were interpreted.
- Swift 6.0.3 on Linux ran six launches through the app's Swift file reader and Rust bridge. All pixels matched the guest formula. Short buffers, altered AOT inputs, malformed, empty and oversized files were checked.
- Five offline Swift media checks passed, including interrupted transfer, restart, resume, checksum mismatch, preservation, cleanup and rejection of non-ISO data with a matching hash. Rust tests inspect synthetic WIM, ESD and fragmented UDF metadata.
- All three binaries reproduced byte for byte with Clang and LLD 19.1.7. SHA-256 values are in `fixtures/SHA256SUMS`.
- Both ARM64 iOS 17 device and simulator static archives cross-compiled and exported `winpad_run`, `winpad_run_aot` and `winpad_inspect_media`. The iOS Swift files passed syntax parsing. The SwiftUI and MetalKit targets need an Apple SDK for type checking and linking.

## Linked-module release

A fourth original ARM64 program was built with Clang/LLD alongside two WinPad guest DLLs. The EXE imports `api-winpad-test-l1-1-0!Answer`; a v6 API-set schema selects `wp-forward.dll`, whose real PE export forwards to `wp-core.Compute`. Both DLLs request the same image base, so the latter is relocated. Its code calls the guest thread-ID service, reads a relocated data pointer, and returns 42 to the EXE. All three execution modes printed `Guest DLL returned 42.`, completed 40 steps, and returned exit code 0. Four of those steps ran as native arithmetic via LLVM in Linux hybrid JIT mode. Build-time AOT uses an immutable table of decoded instructions compiled into the runtime; it is not whole-program native Windows execution.

- The linker rejects unresolved contracts/exports, forwarder cycles, malformed PE inputs, and runaway import graphs. It implements a subset of ARM64 loading. Static process attach is described below. At this checkpoint TLS callbacks were not yet implemented; the subsequent bounded original-fixture TLS subsystem is described below.
- The iPad app’s **Run linked DLLs** button passes the fixture through a real Rust C bridge. Linux Swift smoke tests ran both interpreter and AOT, including output/status, negative cases and buffer handling; this does not measure device performance.
- All 15 host importer tests passed with wimlib 1.14.5 using original/synthetic input, including WIM/solid ESD extraction, UDF ISO→WIM, manifest verification and execution of the staged multi-module client.
- The original checkpoint is `55b22c4`. No Microsoft image or library was included in this source.
- No real Windows 11/Explorer session, iPad JIT, signed application or device test is claimed.

## Static process initialization and dependency inventory

A new original client imports two ARM64 DLLs that each have a genuine PE entry point. The loader binds all imports first, then calls both guest DllMain routines in dependency order, once each. They check the relocated HINSTANCE, DLL_PROCESS_ATTACH reason and opaque non-null reserved parameter, and persist state in guest memory. The EXE confirmed 17 → 42 in 81 steps under interpreter, build-time AOT and Linux hybrid JIT (2 native arithmetic calls). The Swift app bridge gave matching 81-step output in interpreter and AOT on the host. Both physical-iPad and Apple-Silicon-simulator Rust static libraries cross-compiled with the linked and process-attach bridge symbols. Another fixture intentionally returns FALSE; the loader reports the DLL name without ever entering the EXE. The executable and guest initializers share the same thread and fuel budget. This checkpoint is not full TLS, loader-lock semantics, detach or an actual Explorer process.

`winpad inventory` performs metadata-only dependency tracing on user-supplied ARM64 module sets. It follows API-set contracts, symbols, ordinals and referenced forwarded exports and distinguishes missing libraries, unknown symbols, unsupported loader features and explicit count/range limits. The original 3-module fixture had 6 dependency edges and no issues with its v6 schema, and an unresolved contract without it. At that checkpoint no genuine media was present; subsequent authorized read-only comparison is described below. Windows support cannot be inferred from the fixtures.

### Final verification of the startup + inventory revision

- 53 Rust tests passed in each default debug and default release run. LLVM-enabled debug passed 57.
- The 15 selected-file importer tests and all 11 automatic media-audit tests passed (no skips) using wimlib 1.14.5, generated WIM/solid ESD/UDF images and original guest code. The audit can stage dependencies it actually discovers from a locally authorized volume, not a public upload.
- The Swift host suite exercised five original positive samples in both interpreter and AOT, checked all 64,000 drawing pixels, tested error buffers, and passed five media checks.
- All 12 checksum entries, including the API-set namespace, reproduced from original sources. Both ARM64 Apple Rust archives exported the linked and attach sample bridges. None of these tests ran a signed iPad app, Microsoft's Explorer, or hardware JIT on iPad.

## Reproduce in this cloud checkout

The local toolchain in ignored `.tools` is specific to this machine. Other hosts can use [the normal instructions](README.md). Keep LLVM 19 before Swift's bundled Clang on PATH for matching fixture bytes.

```sh
. .tools/env
export PATH="$PATH:$PWD/.tools/swift/usr/bin"
scripts/verify.sh --llvm-jit
cargo test --locked --release --offline
sha256sum -c fixtures/SHA256SUMS
```

For Rust-only cross-builds use the separate rustup installation already provisioned here.

```sh
export RUSTUP_HOME="$PWD/.tools/rustup" CARGO_HOME="$PWD/.tools/rust-home"
export PATH="$PWD/.tools/rust-home/bin:$PATH"
for triple in aarch64-apple-ios aarch64-apple-ios-sim; do
  IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build --locked --offline --release --lib --target "$triple"
done
```

Local artifacts are in `target/attach-verify.log`, `target/attach-release.log` and `target/<triple>/release/libwinpad.a`. These are build outputs outside Git. The project has no remote.

## Initial-thread static TLS startup

New original standalone and linked ARM64 TLS fixtures both print
`Static TLS callbacks: 29 + 13 = 42.` with exit 0, at 78 and 167 guest
steps respectively. They exercise bounded initialized TLS template and
zero-fill data, separate EXE/DLL slots, relocated VA validation, and
TLS callback-before-DllMain/main ordering. Interpreter, compiled
fixture AOT and Linux hybrid arithmetic JIT results match. The loader
explicitly rejects unsupported TLS thread notifications and exception/unwind
metadata rather than simulating them. See [TLS startup](docs/tls.md).
This does not establish that any actual Microsoft TLS callback can execute.

The current combined revision passed 63 Rust tests in default debug and
release, 68 with the optional Linux LLVM backend, 17 selected-file importer
tests and 15 automatic media-audit tests. The six Swift host sample routes
passed in both interpreter and AOT modes (including exact TLS output and
167 steps), along with 64,000 pixel comparisons and five media tests.
All 16 original fixture checksums passed. Both ARM64 iOS device and
Apple-Silicon simulator Rust static archives cross-compiled and export the
linked, DLL startup and TLS sample bridge functions. Xcode device/simulator
execution and signing have not been performed.

## Verified official-media static audit

An authorized official Microsoft Windows 11 ARM64 26H2 ISO was downloaded and checked against its published SHA-256. WinPad identified and inspected Pro image #3 without copying the installation archive or executing any Windows binaries. Its actual root Explorer import chains all structurally resolve after correcting API-set schema and revision lookup. The broader graph remained bounded and partial (128 parsed images, 10,798 edges). The new eager-only audit completed the entire ordinary import graph without truncation: 44 ARM64 images and 16,409 edges, zero missing symbols, unavailable modules or unresolved eager contracts. The final metadata-only load configuration parser reported all 44 genuine
images' bounded 328-byte configurations and version-1 dynamic relocation
headers, as well as 43 CHPE version-2 headers; independent LLVM 19 checks
of four modules matched sizes and declared guard counts. Nothing applied
fixups or changed guard checks. Actual Windows load configuration, hybrid
relocations and OS behavior remain substantial blockers. See [real-media evidence](docs/explorer-check.md) for exact measured counts and scope. The ISO and temporary extracted modules are excluded from Git and source distributions.

## Bounded guest delay loading

Original classic ARM64 LLD-generated delay thunks now execute in the
interpreter. The first-use helper resolves the original guest DLL, writes
its guest module handle and IAT slot and caches the second call. The result
is `Delay import cached: 42, 43.` (126 steps, exit 0, one LoadLibraryA
and one GetProcAddress). The optional program exits 0 in 27 steps without
any DLL reads or dynamic API calls. Missing DLL/export negative fixtures
exit 61 and 62. Malformed DLLs and unsupported dynamic initialization
fail before partial mapping. See [delay loading](docs/delay.md) for exact
restrictions. The app's interpreter-only delay button does not silently
use AOT/JIT. The static metadata diagnostics can inspect delay layouts
without authorizing executable admission. The same verified-image
ordinary import graph remains fully resolved; all 38 delayed modules
contain bound-IAT fields in all 1,017 descriptors (43/43 in Explorer),
which the narrow execution profile explicitly rejects. No protection or
loader checks have been discarded. The current revision passed
78 Rust tests in default debug and release, 83 with the opt-in Linux LLVM
backend, 17 importer and 15 media-audit host tests, all 20 fixture
checksums, and the seven original Swift host app sample routes. Both ARM64
iOS device and simulator Rust static archives rebuild and export
`winpad_run_delay_sample` along with the existing linked/TLS/startup
bridges. This is not a signed IPA or iPad execution.

## Zero-reserved bound table and guest headers

The original LLD reserved-table fixture accepts a timestamp-zero immutable
all-zero bound-IAT reservation and still resolves only through the guest
helper's LoadLibrary/GetProcAddress. It checks the mapped guest module's
MZ/PE header and prints `Bound reservation cached: 42, 43; guest headers OK.`
in 178 steps, exit 0. Its unused counterpart exits 0 in 27 steps with zero
DLL reads, while nonzero stale-pointer and stale-timestamp variants are
rejected before DLL lookup. Validated PE headers are readable, immutable
and non-executable. Nonzero bound addresses/timestamps, unload metadata,
protected/overlapping table ranges and all previous unsupported security/
hybrid loader features remain fail-closed.

85 default Rust tests passed in debug and release; 90 with the optional
Linux LLVM backend. 17 importer tests, 15 media-audit tests, all 24
original fixture checksums, eight Swift host sample routes (the two
dynamic-load samples interpreter-only), 64,000 drawing pixels and five media
checks passed. Both ARM64 iOS device/simulator Rust static archives
cross-compiled and exported the new `winpad_run_bound_sample` bridge.
There is still no signed IPA or verified iPad execution. The follow-up
official-media diagnostic accepts six of the 38 delay-bearing images'
preferred-base reserved-table layout (34 descriptors, 127 imports).
31 remain conservatively rejected for table overlap and one for
terminator shape. Actual Explorer continues to fail the bounded
execution profile and requires documented hybrid/load-configuration
semantics. No Microsoft executable was run.

## Identical immutable delay reservation slots

The measured overlap profile was refined at the granularity of eight-byte
indexed unbound reservation entries, with identical all-zero read-only
file-backed slots only. Other metadata overlap, any stale/nonzero data,
timestamps, malformed permissions and relocations into a zero slot still
fail. Original parser tests cover same and adjacent overlapping zero-slot
reservations, relocation and malformed copies. The SHA-verified genuine
eager inventory remains 44 images and 16,409 edges. 37/38 delay layouts
now pass the preferred-base metadata diagnostic (1,014 descriptors,
6,975 delay imports, 1,248 additional shared zero-slot references).
Explorer itself passes the isolated reservation layout diagnostic
(43 descriptors, 142 imports, 16 shared references), while msvcp_win's
terminator shape still rejects. Actual Explorer execution is still
blocked by load configuration, dynamic relocation, guard and broader
Windows runtime support. See [delay loader scope](docs/delay.md).

Final original-fixture verification: 86 Rust tests in debug and release,
91 with Linux LLVM JIT, 17 importer and 15 media-audit tests, all 24
fixture digests, eight Swift app sample routes (six matched interpreter/AOT
and two interpreter-only), 64,000 drawing pixels and five media checks.
Both ARM64 iOS device/simulator Rust archives rebuilt and retained all five
linked/attach/TLS/delay/bound sample bridge exports. No physical device
session, signed IPA or Microsoft executable run was verified.

## ARM64X v1 original data transaction

After temporary cloud workspace loss, the preceding verified Git
bundle was recovered byte-for-byte and checked out at `6d0c062`. The
official Rust 1.101.0 toolchain and Apple targets were restored; the
authorized ISO was not redownloaded, so earlier genuine-media
observations remain historical rather than fresh results for this
revision.

The private [ARM64X v1 data transaction](docs/dvrt.md) validates
documented kind-6 zero-fill, literal and scaled-delta records before
applying an original non-executable synthetic data vector. It is not
an arbitrary image transformer or an execution admission path. The
fixed, no-input `winpad dvrt-selftest` checks six fixups and 17 changed
bytes in a 64-byte vector, complete expected contents, and byte-identical
rollback when a late delta is invalid. The read-only PE diagnostic
now counts well-framed v1 symbol-6 payloads; original malformed and
valid augmented PE fixtures confirm no mutation and continued
execution rejection. Kind 7, other unsupported payloads, complete
CHPE processing, CFG/PAC/guard, load configuration, unwind and
authentic Windows service semantics are not implemented.

This restored revision passed 95 default Rust tests in debug and
release, 100 with the optional Linux LLVM JIT, all 24 original fixture
checksums and both debug/release CLI self-tests. The existing hello,
services, drawing and linked-module LLVM sample commands succeeded.
Both ARM64 iOS device/simulator Rust static archives rebuilt and
exported all five linked/attach/TLS/delay/bound sample bridge symbols.
Swift and wimlib were not present after the cloud reset; their previous
verified tests are not freshly claimed here. There is no signed IPA,
actual iPad/JIT execution or Windows desktop.

## Actual original ARM64 guest thread lifecycle

The bounded [TLS worker lifecycle](docs/tls.md) now allocates
independent per-thread original-template/zero-fill storage with
process indices assigned only once; serializes TLS and DllMain
thread attach/detach callbacks on their owning guest thread; restores
worker arguments; and signals exit only after successful detach and
retirement of the canonical TEB/stack/TLS mappings. Only the existing
initializer API allowlist is permitted. Thread DllMain FALSE is
ignored, while process attach remains checked.

Five new original fixtures, reproducibly built with the restored
official Clang/LLD 19.1.7 tools, extend the existing byte-for-byte
fixture set to 29. The standalone and linked worker lifecycle programs
each run three guest threads, two workers returning 102/103 and a
parent validating completed detach markers before signaled waits.
They print `TLS workers: isolated attach, detach, return and ExitThread.`
with exit 0 in 680/1,564 steps in interpreter, exact bundled AOT and
Linux hybrid LLVM JIT (38/100 native arithmetic calls). The linked
fixture verifies callbacks-before-DllMain ordering and independent
DLL/EXE slots. A forbidden WriteFile request in thread attach fails
explicitly. The initial-thread ExitThread program leaves its worker
alive (two threads, 387 steps, process status 102), with documented
initial-thread TLS limitations.

105 Rust tests passed in default debug/release and 111 with LLVM JIT.
Both ARM64 iOS device/simulator Rust static archives rebuilt and
retained the five sample bridge symbols. All prior fixture checksums
were unchanged and all 29 passed after a deterministic rebuild.
The old single-thread TLS sample remains available; the new runtime
also works through CLI on the original lifecycle fixtures. Swift
and wimlib host tests were not freshly rerun after workspace reset.
No Microsoft binary or ISO data was accessed in this round. Process
detach, actual hybrid execution, full Windows OS/CRT/service support,
device signing, iOS JIT and genuine Explorer remain unverified or
unimplemented.

## Actual original guest synchronization

The [bounded synchronization runtime](docs/sync.md) implements unnamed
manual/auto events, recursive mutex ownership with nonowner error 288,
abandonment on clean thread exit after TLS detach, monotonic bounded
finite timeout and zero/infinite single-object waits on guest
thread/event/mutex handles. Auto grants cannot be stolen or revoked by
later reset; manual signals release registered waiters. FIFO is the
local deterministic queue choice, not a Windows ordering guarantee.
Invalid/stale handles fail; pending-close, named/attributed objects,
overlong wait requests and unsignaled infinite deadlock reject.
All object handles are virtual and process-local.

Seven additional original ARM64 fixtures were deterministically
rebuilt with unchanged prior binaries; 36 total fixture checksums
passed. The seven-thread positive root runs 912 steps in
interpreter/AOT/Linux LLVM JIT (18 native arithmetic calls), with 35
waits and exit 0. The three-thread queued-handoff/abandoned-transfer
and finite thread-timeout fixture runs 192 steps in each engine
(6 native JIT arithmetic calls) and exits 0. Object and scheduler unit
tests verify ownership, recursion, cancellation, bounded IDs and
exact reserved wake delivery. 121 Rust tests passed in default
debug/release; 128 with LLVM JIT. Both ARM64 iOS static archives
rebuilt and retain all five original bridge exports. Swift/wimlib
host integration not freshly rerun after workspace reset. No Microsoft
image data was accessed or executable run in this round. Process
detach, full Windows hybrid/security loader semantics, broader object
families, full process/COM/UI services and actual iPad/Explorer
execution remain unimplemented or unverified.

## Actual original guest private virtual memory

The bounded [guest data arena](docs/vmem.md) implements Win32 reserve,
commit, decommit, release, query, and NOACCESS/READONLY/READWRITE
protection with 4 KiB pages and 64 KiB reservation granularity. A
dedicated guest arena has a 64 MiB reserve cap, 16 MiB commitment
cap and 128 simultaneous reservation limit. All data access is
page-validated; no arena address can execute, affect immutable
PE/header/TEB/stack mappings, or designate a host process or pointer.
Current-process NT allocate/free wrappers support synthetic pseudo
handle -1, zero ZeroBits, disjoint validated in/out buffers, rounded
spans, and explicit NTSTATUS errors. Unsupported protections and
remote-process requests hard-reject.

Ten additional original ARM64 fixtures were built reproducibly with
unchanged prior binaries; all 46 fixture checksums passed. Win32 root
runs 765 steps with 15 allocate/11 free/2 protect/9 query calls,
64 MiB/16 MiB peaks and zero live allocation at exit. NT root runs
192 steps, 5 allocate/3 free calls, 12 KiB/4 KiB peaks and zero live
allocation. Shared-worker fixture runs 91 steps across two threads,
deliberately retains one 8 KiB reserved/4 KiB committed allocation at
the pre-disposal accounting point, and verifies process-independent
fresh zero-filled runs. All three have identical interpreter/AOT/Linux
hybrid JIT output, steps, API counts and allocation accounting
(17/22/4 JIT native arithmetic operations). Seven negative original
fixtures reject invalid reserved/decommitted/freed/NOACCESS reads,
readonly writes and executable/guard protection. API unit tests
verify atomic invalid-output and cross-page failure behavior.

136 Rust tests passed in default debug/release and 144 with optional
Linux LLVM JIT. Both ARM64 iOS device/simulator Rust static libraries
rebuilt and retained all five original sample bridge exports.
Swift/wimlib suites were not freshly rerun after the cloud reset.
No Microsoft binary/media data was accessed in this round. Heap
allocation metadata and general OS process, mapped memory, COM/UI,
hybrid security/unwind and real Explorer/iPad execution remain
unimplemented or unverified.

## Actual original guest default process heap

The [bounded guest heap](docs/heap.md) supports serialized process-wide
GetProcessHeap, HeapAlloc, HeapReAlloc, HeapFree and HeapSize. A distinct
16 MiB NX address band provides aligned blocks, at most 4,096 live
allocations, zeroed allocation/growth, scrubbing on shrink/free,
exact requested-size bounds, coalescing and transactional move/resize.
Guest allocations and heap metadata cannot overlap PE, virtual-memory
or thread storage; neither memory service family can free or protect
the other's storage. Unsupported flags, stale/out-of-bounds positive
data accesses and heap instruction fetch fail safely. Raw addresses
can be reused; no native Windows heap corruption behavior is emulated.

Seven additional original ARM64 fixtures were rebuilt deterministically,
all 53 fixture digests passed. The root exits 0 in 567 steps across
two threads (6 alloc, 8 realloc, 10 free, 15 size calls) with 3-block /
4,160-byte peaks and zero live blocks. The retained fixture exits 0
in 69 steps with one deliberately retained 33-byte block and 2-block /
33-byte peaks, verifying fresh independent zeroed runs. Both match
interpreter, AOT and host-only hybrid LLVM JIT (9 and 2 native arithmetic
calls). Negative fixtures reject read-after-free, zero-sized read,
write into hidden alignment padding, heap fetch and unsupported flags.
148 Rust tests passed debug/release, 157 with optional LLVM JIT.
Both Apple ARM64 Rust static libraries rebuilt and retained all five
original sample bridge exports. Swift/wimlib integration was not freshly
rerun after cloud reset. No Windows binary or ISO data was accessed.
Full protected-image/hybrid execution, general process, GUI, COM and
real iPad/Explorer behavior remain unimplemented or unverified.

## Actual original process environment and module identity

The [guest process environment](docs/process-environment.md) provides
immutable UTF-16 command line, synthetic filenames for verified
loaded guest modules and service tokens, process-local IDs, fixed
synthetic directories, bounded Unicode environment variable lookup/
mutation, and sorted read-only independent environment snapshots.
The allocator validates string boundaries, full UTF-16 surrogate
pairs, preflighted guest output and proper size/truncation returns.
Snapshots have non-reused tokens, release invalidates the address,
and the dedicated environment arena remains read-only/NX. No host
environment, OS paths, PID, or hypothetical PEB layout is exposed.

Six newly compiled original ARM64 EXEs extend the verified fixture
set to 59, with previous digests unchanged. The standalone program
exits 0 in 5,545 steps/two threads, including 9 environment reads,
11 changes/removals, two snapshot allocations and four release
requests, five module filename queries, and Unicode round-trip.
The linked EXE validates registered executable and mapped wp-core.dll
paths and imported Compute returning 42, exiting 0 in 737 steps.
Interpreter, exact bundled AOT and Linux hybrid JIT match, with
358 and 25 native arithmetic calls. Four negative programs reject
command-line/snapshot writes, instruction fetch and stale snapshot
read. Additional units cover resource caps, Unicode errors, cross-
allocation read and atomic output faults, guest-only module handles.

163 Rust tests passed in default debug/release; 173 with LLVM JIT.
Both Apple ARM64 static Rust libraries rebuilt and retain all five
existing sample bridge exports. Swift/wimlib suites not freshly
rerun after cloud reset. No Microsoft executable or media data used.
Native Windows process/PEB/CRT, protected hybrid image execution,
GUI/session, and real iPad/Explorer execution remain incomplete.

## Actual original guest window input and paint

The [bounded guest input](docs/window-input.md) extends the actual
guest window message loop with a typed, prevalidated finite host
script (focus loss/gain, key press/release, client pointer press/
release, close), exact single-use dequeued MSG provenance, explicit
client rect/focus, bounded update-region bitmap, invalidation/validation
and clip-aware BeginPaint/EndPaint. DC leases validate their caller
thread and pixel bounds; one popup lifetime avoids stale handle reuse.
No host input or native HWND is exposed. Legacy custom posted-message
drawing works with unchanged dispatch/API counts.

Three original ARM64 fixtures were reproducibly compiled, all 62
fixture digests passed. A(140,90) and B(240,130) guest replays exit 0
in 172,497 steps each, 4 matched BeginPaint/EndPaint, 11 dispatched
messages, 12 GetMessage and 17,103 SetPixelV requests. Complete
guest-generated 256,000-byte frames differ visibly (amber vs teal
panel and green pointer-marker position) and match across interpreter,
exact AOT and host-only LLVM hybrid JIT (16,854 native arithmetic
calls each). The negative EndPaint input rejects; a foreign guest
thread cannot use the owner's DC, but the owner still paints. Direct
unit tests cover message rollback, disjoint clipping, bounded events,
ownership and destruction. All-pixel assertions independently verify
expected buffers; key and pointer are varied independently.

172 Rust tests passed default debug/release and 183 with LLVM JIT.
Both Apple ARM64 static builds retain six sample bridge exports,
including the new bounded input demo. C header syntax and host C ABI
frame-copy/argument tests pass. SwiftUI source supplies user-triggered
A/B selection and bounded X/Y sliders, re-running the original guest
with a finite sequence and presenting its real final frame through
the existing MetalKit view; not a persistent live desktop session.
Swift/Xcode/device UI build and testing remain unverified. No original
Microsoft binaries/media were executed or read. General window
management, Windows shell/session/COM and protected hybrid loading
remain beyond the current bounded runtime.

## Actual original ARM64 packed unwind and authentic metadata gap

The [bounded packed unwind](docs/unwind.md) profile implements
read-only stack reconstruction for classic ARM64 Flag1 CR3 unsigned
chained FP/LR frames, RegI=RegF=H=0, 16..496-byte fixed aligned
frames and exact mirrored canonical prolog/epilog. Immutable
file-backed .pdata and RX function spans must agree with original
file bytes; unsupported records or aliased/protected storage reject
capture. The actual guest RtlCaptureStackBackTrace service walks
canonical thread allocator-owned bounds and real guest call-site
and return PCs, validates sentinel, stages the entire bounded
chain, then writes requested return-address slots only. No guest
control transfer, native unwind invocation, exception handler,
PAC treatment or security loader admission change occurs. CR1
preindexed assumption was explicitly removed after independent
LLVM compiler/format review.

Three deterministic original assembly EXEs extend the fixture digest
set to 65. The LLVM-generated positive root has three actual packed
CR3 records with frame sizes16/32/64, validates real nested return
address ordering and skip/count/unused slots, and exits0 in134
steps / three capture calls in interpreter, exact AOT and host
LLVM hybrid JIT (nine native arithmetic calls). Optional hash and
saved-frame output alias negative guests reject. Unit tests cover
malformed metadata/prologs, PAC/CR1/xdata/fragment/link rejects,
canonical stack bounds, non-call return PCs, false terminal sentinel,
and no partial output on error.

An authorized new read-only aggregate count of just actual Pro
index3 Explorer found 7,052 .pdata records, 2,961 full .xdata and
4,091 packed; packed CR2=4,082 (PAC-associated), CR0=9, CR1/CR3=0.
No records match this narrow CR3 profile and the actual table
exceeds our cap. Thus the original diagnostic mechanism is verified,
but none of authentic Explorer's unwind paths are claimed supported.
This identifies full xdata and proper PAC-associated unwind behavior
as concrete obstacles in addition to protected hybrid load config.
Temporary Microsoft bytes deleted, no Microsoft code executed.

183 Rust tests passed debug/release, 194 with LLVM JIT. Restored
pinned wimlib/no-copy helper; 17 synthetic container and 15 synthetic
audit regressions passed. Both Apple ARM64 static libraries rebuilt
and retain all six existing sample bridge exports. Swift/Xcode/iPad
execution remains unverified.

## Actual original unsigned full-xdata unwind

The [narrow full xdata follow-up](docs/unwind.md) adds version0,
no-handler, single explicit (E0) or end-packed (E1) epilogue scope
metadata for the exact set_fp/save_fplr_x/end chained frame family.
Validated function/metadata ranges, real canonical instruction
matching, explicit epilogue scope/index, no post-epilogue/body alias,
and shared exact immutable record checks are required. The document-
defined minimal final alignment extent allows only 0..3 unreferenced
bytes after complete exact END sequences; these padding bytes are
never decoded/indexed. Actual IAT slots and delay ranges are checked
even if the optional IAT directory is absent. PAC-marked/handler/
fragment/link/unknown referenced operations, unsupported frames and
hybrid/guard execution paths remain rejected.

LLVM generates one genuine original E0 full record alongside two
packed CR3 frames in the new nested-call EXE. It restores SP from FP
in its actual epilogue; guest stack-capture assertions pass in
135 steps, 3 API calls and exit0 in interpreter, AOT and Linux
hybrid JIT (9 native arithmetic calls). Prior packed root remains
134 steps and byte-identical; all 66 fixture digests pass. Unit
tests cover explicit/compact scope, shared/duplicate sequences,
unaligned/malformed/overlapping refs, exact code words, inert
nonzero alignment padding and referenced-pad/PAC reject paths.

Authentic read-only aggregate measurement found 2,947 of 2,961
Explorer full records reference PAC markers; 14 do not, twelve
no-handler ordinary integer candidates and five with one epilogue.
Only one E0 saved FP/LR+set_fp+end candidate matches the final
narrow metadata shape (minimal inert alignment extent correction).
That is 1/2,961 **metadata matches only**; actual Microsoft code
was not checked for prologue/epilogue matching, no genuine runtime
coverage is claimed, and the table exceeds the current cap and
contains unsupported mixed records. Native protected load
configuration/CHPE/CFG/PAC and full exception dispatch remain
independent hard barriers. Temporary Microsoft files were deleted,
the verified ISO remained unchanged, and no Microsoft executable ran.

191 Rust tests pass in default debug/release, 202 with LLVM JIT.
17 synthetic container +15 synthetic audit regressions pass, and
both Apple ARM64 Rust static archives retain the six sample bridges.
Swift/Xcode/device execution not tested.

## Outstanding validation

No Xcode, iPad, simulator execution, app signing, iOS JIT, Windows installation or Explorer session was verified. No standalone IPA exists. The [iPad checklist](ios/README.md) covers local Xcode testing. The [roadmap](docs/runtime.md) records work needed beyond these original programs. Device performance is unknown.

See [next test with genuine Windows media](docs/explorer-check.md) for a specific reproducible input and evidence gate.
