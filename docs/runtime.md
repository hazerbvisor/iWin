# Runtime design and compatibility boundaries

## One process per run

The [PE loader](pe.md) validates a classic ARM64 EXE and applies DIR64 fixups when a relocation base is requested. Standalone imports must match a DLL and function on the allowlist. Linked runs can additionally resolve imports by name or ordinal across supplied guest DLLs, API-set v6 aliases and forwarded exports. Binding installs either a bounded host-service trap or a mapped guest address in the IAT. The scheduler interprets a transfer to such an address as an indexed request. No native DLL or host address is exposed.

For static guest DLLs bearing an entry, the interpreter orders process-attach calls dependency-first, once per module. All calls run on the initial guest thread with its original TEB and shared instruction/API budget. A FALSE return prevents EXE startup. During initialization only basic thread-ID, module-handle and last-error service calls are accepted; calls to other guest code are still interpreted normally. Cycles containing initializer-bearing dependency graphs fail rather than guess loader-lock behavior. A bounded static TLS vector, startup callbacks and clean worker-thread attach/detach now work for classic ARM64 images meeting the [TLS constraints](tls.md). Notifications execute before worker entry or before its exit becomes observable; DllMain process-attach return remains checked. Process detach and full Windows initialization are not implemented. The later [bounded guest delay-loader](delay.md) provides initial-thread LoadLibrary/GetProcAddress and no-initializer DLL admission without using the host library loader; calls during static initialization remain rejected.

Each execution owns its images, stack mappings, handle tables, message queue and services. Every data operation must fit one permitted region. Instruction fetch requires a four-byte-aligned address and execute permission. No guest section can be writable and executable. Executable mappings remain immutable. The validated PE header range at each guest HMODULE base is mapped read-only/NX, allowing ordinary module-header inspection without mapping or changing host memory. The PE loader caps file and image sizes at 32 and 64 MiB. Mapping temporarily copies section data from the loader vector. A separate [bounded private virtual-memory arena](vmem.md) provides page-validated guest data allocations; no arena page can execute and no API can change PE, TEB, stack or host permissions.

The scheduler rotates threads after import traps and 4,096-step quanta. All threads share a four-million-step budget and 100,000-call ceiling, including repeated traps. Threads have separate integer registers, NZCV flags, 256 KiB stacks and minimal TEB data at x18. Memory operations through SP require 16-byte alignment. At most eight threads can be created. The TEB is incomplete, but each thread owns separately copied static TLS storage. A guest notification sequence runs exclusively in the scheduler; clean detach completes before an exiting worker's canonical memory band is retired or a waiter observes its exit code. Process-local [event and mutex synchronization](sync.md) uses bounded virtual object handles, queued grants and monotonic deadline checks. No PEB, SEH, APC, native Windows synchronization or cross-process object namespace is provided.

## Execution engines

- **Interpreter** uses the shared A64 decoder in `src/ir.rs`. A 4,096-slot cache per run stores tagged instructions by guest PC. Integer branches, conditional selects, addressing, logical operations, arithmetic and scalar transfers cover a subset of A64. Unsupported operations report a PC and opcode. Floating point, SIMD and atomics are missing.
- **AOT** runs only exact bundled fixture sets, including explicitly allowlisted linked guest DLLs at relocated image bases. Cargo's `build.rs` maps and decodes their executable sections, emits per-PC Rust expressions with constant instruction operands, and compiles them into the host binary. Optimized builds inline the shared instruction semantics. This still dispatches by guest PC and uses the same fuel, scheduler and memory checks. On an Apple device, these functions would be signed as part of the normal app build. Imported EXEs never trigger compilation.
- **Hybrid JIT** is an opt-in Linux x86-64 experiment. LLVM 19 compiles integer add/subtract and multiply-accumulate templates at run time for the same exact samples. The generated functions receive only integer operands and return an integer. The cache maps instruction words to these functions for one run. All other steps use the interpreter. The count in the report measures actual compiled calls. There is no speed claim. iOS builds omit the LLVM binding. A future iPad JIT needs a legitimate platform facility and authorization before implementation.

## Implemented service subsets

| Group | Current scope |
| --- | --- |
| Kernel32 and NT | Standard output, exit, time, last error, module base, thread creation, bounded single-object waits and exit codes. |
| Virtual memory | Dedicated guest-only private arena: reserve/commit/decommit/release, NX permissions, query, current-process NT in/out subset and current/peak accounting. No mapped sections, remote process, executable or guard pages. |
| Stack capture | Bounded read-only canonical ARM64 packed CR3 and narrow unsigned full-xdata unwind metadata and guest RtlCaptureStackBackTrace; validates actual return addresses and current thread stack with atomic output. No full exception dispatch, PAC or guard support. |
| Guest process environment | Immutable UTF-16 command line and synthetic mapped/virtual module filenames, process-local PID, fixed guest directories, bounded mutable Unicode variables, sorted independent read-only snapshots. No host process state, PEB, cross-process access or native filesystem paths. |
| Default process heap | Separate 16 MiB serialized guest data heap, aligned alloc/realloc/free/size, exact requested bounds, zeroing and pre-disposal count/byte peaks. No executable/private heaps or host pointers. |
| Synchronization | Unnamed manual/auto-reset events and recursive mutexes, owner checks, abandonment, bounded zero/finite/infinite thread/event/mutex waits and handle close. No native OS handles. |
| Storage | Up to 16 exclusive in-memory C-drive root files, 256 KiB each. ASCII filenames only. Create-always or open-existing, synchronous sequential access. 4 MiB total requested I/O and 16 KiB stdout. No host file mapping. |
| Registry and COM | Up to 64 named DWORD values directly under the virtual HKCU. Per-thread STA/MTA initialization counts and mode conflicts. No COM object activation or marshaling. |
| Pipes | One 64 KiB anonymous byte pipe in the guest process. Reads and writes that would block stop with an explicit error. The test joins its writer thread before reading. |
| USER32 and GDI | One class and 320 × 200 popup on the primary thread, explicit application/quit and bounded typed host-scripted guest input messages, client rect/focus, update-region validation, clipped BeginPaint/EndPaint and owner-checked DC/SetPixelV. No automatic creation notifications, persistent live/blocking event loop or native window. |
| Display | SwiftUI receives the final actual guest software frame; user-triggered A/B and coordinate replay through the C bridge. MetalKit stages it for display. No continuous compositor, native input injection, Direct3D or DirectComposition translation. |

## Path to a real shell

1. Validate the host selected-file importer and dependency inventory against separately licensed media. On-device extraction and session overlays are still missing.
2. Use the existing module graph and API-set inventory to identify genuine missing dependencies. Extend the bounded static TLS subset as needed and develop faithful hybrid ARM64X, process environment, exception unwinding and A64 instruction support without discarding loader checks.
3. Expand process and object semantics, waits, session and token state, registry hives, IPC, COM activation and service brokers. Test with small original programs before any shell attempt.
4. Add event-driven windows, input, GDI surfaces and a measured graphics bridge. DirectComposition requires session and compositor behavior in addition to rendering.
5. Verify separate milestones for launching the genuine Explorer process, a guest-painted folder window, desktop and taskbar ownership, shell and Start package activation and independent child-app launch. Treat each as unverified until exercised. x86/x64 guests remain future work.

Reference material includes the [Windows ARM64 ABI](https://learn.microsoft.com/en-us/cpp/build/arm64-windows-abi-conventions), [Win32 message dispatch](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-dispatchmessagew), [COM initialization](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-coinitializeex), [DirectComposition architecture](https://learn.microsoft.com/en-us/windows/win32/directcomp/architecture-and-components) and [LLVM C execution engine](https://llvm.org/doxygen/group__LLVMCExecutionEngine.html).

The [ARM64X data-relocation experiment](dvrt.md) verifies a bounded v1
kind-6 transaction on an original synthetic data vector, with complete
rollback on invalid input. It is not connected to executable image
loading, and all hybrid, load-configuration and guard admission checks
are unchanged.

The [delay-load sample](delay.md) uses LLD-generated ARM64 thunk code with
Q-register paired load/store instructions. Q registers retain their full
128-bit contents, with guest memory checks in the interpreter. This does
not add general SIMD arithmetic or native SIMD JIT lowering.
