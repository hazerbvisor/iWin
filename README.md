
# iWin

iWin (formerly WinPad) is an experimental user-space runtime for Windows ARM64 programs on iPadOS and, eventually, iOS. The current Xcode target is iPad-only. It runs original PE32+ examples, including guest DLL forwarders and dependency-ordered startup routines. A separate host tool can stage explicitly selected files from installation media. **Windows 11 and Explorer do not run.** No Windows image, Microsoft binary, activation code or Windows SDK library is included.

## Project status

The verified baseline runs original ARM64 PE examples on Linux and cross-compiles its Rust static library for iOS ARM64. It does **not** boot Windows, run genuine Explorer, or provide an installable signed IPA. Desktop support remains a research goal; see [STATUS.md](STATUS.md).

## Run locally

The core needs 64-bit Rust 1.85 or newer and a host linker. Cargo has no external crate dependencies. The included test programs need no ISO.

```sh
cargo test --locked --offline
cargo run --release --locked --offline -- dvrt-selftest
cargo run --release --locked --offline -- inspect fixtures/hello.exe
cargo run --release --locked --offline -- run fixtures/hello.exe
cargo run --release --locked --offline -- run fixtures/services.exe
cargo run --release --locked --offline -- run fixtures/draw.exe target/orbit.bgra
cargo run --release --locked --offline -- aot fixtures/draw.exe
cargo run --release --locked --offline -- link-aot fixtures/modules/client.exe fixtures/sample.apiset
cargo run --release --locked --offline -- link fixtures/attach/attach-root.exe
cargo run --release --locked --offline -- run fixtures/tls-lifecycle/tls-root.exe
cargo run --release --locked --offline -- link fixtures/tls-lifecycle/tls-linked.exe
cargo run --release --locked --offline -- run fixtures/sync/sync-root.exe
cargo run --release --locked --offline -- run fixtures/sync/sync-handoff.exe
cargo run --release --locked --offline -- run fixtures/vmem/vmem-root.exe
cargo run --release --locked --offline -- run fixtures/vmem/vmem-nt-root.exe
cargo run --release --locked --offline -- inventory fixtures/modules/client.exe fixtures/sample.apiset
```

The last argument to `run` is optional. It saves a new 320 × 200, top-down BGRA8 file without overwriting an existing file. Exit status mirrors the guest code up to 255. The text report distinguishes a guest return from loader and runtime errors.

| Program | What it actually does |
| --- | --- |
| [hello](fixtures/hello.c) | Resolves Kernel32 imports, follows a relocatable data pointer and writes a greeting to guest stdout. |
| [services](fixtures/services.c) | Checks NT time, thread-local error state, COM initialization, an anonymous pipe, DWORD registry lookup and a case-insensitive virtual file round-trip. |
| [modules/client](fixtures/modules/client.c) | Resolves an API contract through a forwarded export, calls code in a second DLL relocated away from its preferred base, and prints `Guest DLL returned 42.` |
| [attach](fixtures/attach/client.c) | Two guest DLL process-attach routines run before EXE startup. Their return/state proves the dependency initialized once and before its importer. A separate failure variant must stop before the EXE. |
| [draw](fixtures/draw.c) | Registers a window class, creates a logical popup, posts and dispatches an application message, paints a ring in the guest window procedure and posts quit. |

See [iPad build and UI tests](ios/README.md), [media setup](docs/media.md), [metadata inspection](docs/inspection.md), [runtime design](docs/runtime.md) and [current evidence](STATUS.md).

## Native execution

The default build includes native AOT for known programs. Cargo generates the functions before Xcode links the app. Codemagic exports an ad-hoc signed IPA carrying `WinPad.entitlements` (including `get-task-allow`); re-sign it when sideloading and keep those entitlements. Imported ARM64 files default to interpretation. Selecting Hybrid enables AOT matches and opportunistic scalar JIT on supported development devices (see the iPad instructions).

On Linux x86-64 or ARM64 hosts authorized to run native dynamic code, install libLLVM-19 and explicitly enable the feature. The following commands compare the same Windows ARM64 program across modes.

```sh
cargo test --locked --offline --release --features llvm-jit
cargo build --locked --offline --release --features llvm-jit
target/release/winpad aot fixtures/draw.exe
target/release/winpad jit fixtures/draw.exe
target/release/winpad hybrid fixtures/draw.exe
target/release/winpad link-hybrid fixtures/modules/client.exe fixtures/sample.apiset
target/release/winpad link-hybrid fixtures/delay/delay-client.exe
cargo run --locked --offline --release --features llvm-jit --example bench -- 9
```

Use `hybrid` or `link-hybrid` for supported, trusted PE inputs beyond the bundled manifest. They prefer existing AOT blocks and compile new eligible blocks on first use. The separate `jit` and `link-jit` comparison modes retain the exact bundled fixture checks. The portable `block` mode interprets predecoded instructions. See [runtime design](docs/runtime.md) for isolation, limits and counter definitions.

The benchmark checks outputs against the interpreter and reports median full launch time, including compilation and teardown. Cache reuse occurs within each launch. Run without the feature to measure the interpreter and AOT alone.

## Verify

With Swift 6 and Rust installed, run `scripts/verify.sh` to test the CLI, Swift file reader and Rust C interfaces. Add `--llvm-jit` on supported Linux hosts to include native JIT tests. The iPad UI itself needs Xcode.

To rebuild the test programs, put Clang, llvm-dlltool and lld-link 19.1.7 on PATH, run `scripts/fixtures.sh`, `scripts/modules.sh`, `scripts/attach-fixtures.sh`, `scripts/tls-fixtures.sh`, `scripts/tls-lifecycle-fixtures.sh`, `scripts/sync-fixtures.sh`, `scripts/vmem-fixtures.sh`, `scripts/delay-fixtures.sh`, `scripts/bound-fixtures.sh`, and `python3 scripts/apiset.py`, then check `sha256sum -c fixtures/SHA256SUMS`. The script builds import libraries from the declarations in this repository and links without a CRT. Different compiler versions can change the machine code. Rebuild the Rust library after changing any fixture.

## Media

Use a legally obtained image from [Microsoft's Arm64 download page](https://www.microsoft.com/en-us/software-download/windows11arm64). WinPad accepts a direct Microsoft ISO link or a Files import and checks against the SHA-256 you supply. The experimental app now offers an optional bounded four-connection range downloader with validated resume and sequential fallback. Offline Swift 6.0.3 host HTTP fixtures passed, including cancellation and whole-image checksum preservation; Xcode and physical-device verification remain pending. Inspection is separate from execution. The host command `cargo run -- media /path/to/Windows.iso` inspects the file directly and does not verify its SHA-256. The optional POSIX [selected-file importer](docs/container.md) uses wimlib to stage and hash requested files without mounting the archive. This is host tooling, not an on-device installer; it does not activate Windows.

The linked fixture also runs through the native iPad app’s **Run linked DLLs** button (interpreter, bundled build-time AOT and portable blocks). See [API-set support](docs/apiset.md) for limits.

For user-provided modules, [dependency inventory](docs/inventory.md) traces real PE imports and reports unprovided symbols/modules without executing them. A complete inventory does not imply the code can run.

For the first genuine Windows check, use the [Explorer media and iPad test instructions](docs/explorer-check.md). No Windows activation key is needed for that read-only check.


### Static TLS and genuine media metadata

The bounded [TLS and clean thread lifecycle](docs/tls.md) subset is verified
on original ARM64 EXE and linked DLL fixtures, including two workers with
independent TLS and completed detach before signaled waits. It is not full
Windows TLS, process teardown or native threading support. A separately authorized, SHA-256-verified Windows 11 ARM64
ISO was inspected without executing Microsoft binaries; the
[real-media audit](docs/explorer-check.md) distinguishes dependency-name
resolution from actual Windows loader and operating-system behavior. A
[read-only load configuration parser](docs/load-config.md) inventories
documented CHPE/dynamic relocation headers and guard requirements;
unsupported executable paths are still rejected. The
[ARM64X v1 data experiment](docs/dvrt.md) validates and applies documented
zero/value/delta data records transactionally on a fixed original
synthetic non-executable data vector only. The self-test accepts no
external image or file and does not change any PE or security metadata.

### Guest delay imports

A [bounded interpreter-only lazy guest DLL path](docs/delay.md) now runs
genuine original LLD delay thunks, including first-use LoadLibrary and
GetProcAddress, cached subsequent calls and absent optional DLL handling.
It does not bypass or implement any Windows hybrid/load configuration
protections, nor does it prove real Explorer execution.

The same guest delay path also accepts a narrowly validated timestamp-zero
reserved bound-IAT table consisting entirely of immutable zero slots,
never using stored addresses. The original reserved-table fixture verifies
normal symbol resolution and read-only guest PE headers.


### Process-local synchronization

[Guest synchronization](docs/sync.md) implements unnamed manual/auto
events, recursive mutex ownership/abandonment and bounded single-object
waits on guest thread/event/mutex objects. The original synchronization
fixtures exercise real guest scheduling, with deterministic local queue
policy, no native host object handles and no Windows execution claim.


### Guest private virtual memory

[Bounded virtual memory](docs/vmem.md) implements actual guest-private
reserve/commit/decommit/release, query and data-only page protection, plus
the current-process NT allocate/free subset. The original ARM64 tests
verify zeroing, recommit preservation, isolation across runs, shared
thread data and precise current/peak allocation accounting. No arena
page is executable; no security admission restrictions were relaxed.


### Default process heap

[Bounded guest heap](docs/heap.md) implements GetProcessHeap,
HeapAlloc, HeapReAlloc, HeapFree and HeapSize, including serialized
cross-thread allocation access, zeroing, complete failed-realloc
rollback and exact current/peak requested-byte accounting. The heap
is separately bounded, NX and inaccessible to virtual-memory
protection/free APIs. No native heap handles or executable memory are
exposed. Original positive and negative ARM64 fixtures validate the
supported profile.


### Process environment and module identity

[Guest process environment](docs/process-environment.md) provides
immutable Unicode command line, synthetic executable/DLL filenames,
process-local IDs and directories, bounded Unicode variable updates,
and independent sorted read-only environment snapshots. Original
ARM64 standalone and linked programs exercise thread-shared state,
Unicode buffer semantics, exact module identity and enforced NX
memory. No host paths, variables, IDs, or executable memory are exposed.


### Original guest window input

[Bounded guest input and paint](docs/window-input.md) extends the
original window runtime with typed focus, key and pointer events,
client invalidation/paint transactions and DC ownership. A guest
callback produces different actual surface pixels after different
input. The iPad source offers a user-triggered original preview replay
with the final 320 × 200 guest-generated frame; it is explicitly
not a live Windows desktop.


### Original ARM64 packed unwind and stack capture

[Bounded packed unwind](docs/unwind.md) validates a documented
unsigned chained FP/LR pattern in genuine assembler-generated
packed .pdata and narrowly verified full .xdata
and uses it to implement original guest RtlCaptureStackBackTrace.
The guest verifies its actual nested-call return addresses; the
walker is diagnostic only, never changes live PC/registers or invokes
an exception handler. Unsupported metadata, PAC, load configuration
and hybrid image restrictions are preserved.
