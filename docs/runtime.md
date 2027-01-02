
# Runtime design and compatibility boundaries

## One process per run

The [PE loader](pe.md) validates a classic ARM64 EXE and applies DIR64 fixups when a relocation base is requested. Standalone imports must match a DLL and function on the allowlist. Linked runs can additionally resolve imports by name or ordinal across supplied guest DLLs, API-set v6 aliases and forwarded exports. Binding installs either a bounded host-service trap or a mapped guest address in the IAT. The scheduler interprets a transfer to such an address as an indexed request. No native DLL or host address is exposed.

For static guest DLLs bearing an entry, the interpreter orders process-attach calls dependency-first, once per module. All calls run on the initial guest thread with its original TEB and shared instruction/API budget. A FALSE return prevents EXE startup. During initialization only basic thread-ID, module-handle and last-error service calls are accepted; calls to other guest code are still interpreted normally. Cycles containing initializer-bearing dependency graphs fail rather than guess loader-lock behavior. A bounded static TLS vector, startup callbacks and clean worker-thread attach/detach now work for classic ARM64 images meeting the [TLS constraints](tls.md). Notifications execute before worker entry or before its exit becomes observable; DllMain process-attach return remains checked. Process detach and full Windows initialization are not implemented. The later [bounded guest delay-loader](delay.md) provides initial-thread LoadLibrary/GetProcAddress and no-initializer DLL admission without using the host library loader; calls during static initialization remain rejected.

Imports from the shim's `ntdll.dll` syscall surface (`Nt*`, their `Zw*` aliases and the bounded `RtlCaptureStackBackTrace`) bind to an immutable executable guest stub region instead of the trap slots: one `svc #slot; ret` pair per name, with slots assigned in sorted name order for the run. The dispatcher intercepts a PC inside that region before decoding, charges the same scheduler tick and answers the call by name; the immediate never reaches hardware. Stub bytes are verified before each answer, and unknown slots or mismatched bytes fail closed. Other imports continue to use the synthetic trap slots.

Each execution owns its images, stack mappings, handle tables, message queue and services. Every data operation must fit one permitted region. Instruction fetch requires a four-byte-aligned address and execute permission. No guest section can be writable and executable. Executable mappings remain immutable. The validated PE header range at each guest HMODULE base is mapped read-only/NX, allowing ordinary module-header inspection without mapping or changing host memory. The PE loader caps file and image sizes at 32 and 64 MiB. Mapping temporarily copies section data from the loader vector. A separate [bounded private virtual-memory arena](vmem.md) provides page-validated guest data allocations; no arena page can execute and no API can change PE, TEB, stack or host permissions.

The scheduler rotates threads after import traps and 4,096-step quanta. All threads share a four-million-step budget and 100,000-call ceiling, including repeated traps. Threads have separate integer registers, NZCV flags, 256 KiB stacks and minimal TEB data at x18. Memory operations through SP require 16-byte alignment. At most eight threads can be created. The TEB is incomplete, but each thread owns separately copied static TLS storage. A guest notification sequence runs exclusively in the scheduler; clean detach completes before an exiting worker's canonical memory band is retired or a waiter observes its exit code. Process-local [event and mutex synchronization](sync.md) uses bounded virtual object handles, queued grants and monotonic deadline checks. No PEB, SEH, APC, native Windows synchronization or cross-process object namespace is provided.

## Execution engines

- **Interpreter** uses the shared A64 decoder in `src/ir.rs`. A 4,096-slot cache per run stores tagged instructions by guest PC. Integer branches, conditional selects, addressing, logical operations, arithmetic and scalar transfers cover a subset of A64. Unsupported operations report a PC and opcode. Floating point, SIMD and atomics are missing.
- **Portable blocks** group up to 16 predecoded instructions from exact bundled fixtures. Every instruction goes through the checked CPU interpreter.
- **AOT** requires exact bundled images and approved dependency sets. Cargo maps their executable sections and emits Rust functions for eligible runs, including overlapping entries for direct branch targets. The target compiler optimizes and links them into the normal binary before signing. The build never runs PE code. Rebasing works because the functions read the current guest PC.
- **JIT** forces runtime compilation for the same exact samples. **Hybrid** selects AOT independently for each recognized module and can also compile new code in validated PE mappings, including supported delay-loaded DLLs. The LLVM modes require the explicit Linux x86-64 or ARM64 `llvm-jit` feature with LLVM 19. iOS Hybrid instead uses fixed-register single-instruction ARM64 leaves for non-flag-setting add/sub and multiply-add/sub on supported devices with external JIT authorization. No LLVM or debugger is embedded. Each run caps native leaves at 512 and stops requesting executable memory after a denial.

### Shared compiler and dispatcher

`src/compiler.rs` converts decoded ARM64 instructions into straight-line SSA with integer inputs, constants and temporary values. It folds constants, propagates copies and discards dead expressions. Values flow between operations without intermediate register stores. The Rust and LLVM emitters leave physical register allocation to the target compiler. The supported subset includes wide moves, PC-relative addresses, arithmetic with NZCV, logical and bitfield operations, multiply-accumulate, conditional selects and terminal branches. Unsupported lowerings fall back to checked CPU execution. Unsupported CPU instructions still fail with the guest PC.

The dispatcher looks up the guest PC in a 1,024-slot direct cache backed by a per-process map of up to 8,192 entries. It checks execute permission and live bytes before each native call. Pure spans contain at most 16 instructions, with control transfer allowed only at the end. If the remaining quantum or fuel cannot cover a span, the dispatcher executes one checked instruction. Guest memory transfers use the original permission checks. Indirect targets remain guest integers. The next dispatcher iteration handles returns, imports and Windows services normally.

LLVM ORC compiles at most 512 spans per process on demand. Its native functions access only constant offsets in the guest integer register array and a six-word SP, PC and NZCV snapshot. No guest integer supplies a host pointer, symbol or IR string. The process owns the compiled functions and releases them on exit. Existing entries remain usable at the limits, while further misses use checked fallback. Use trusted inputs on an authorized host. The PE loader, interpreter and LLVM remain in the host process.

### Measurements

Reports count completed AOT and JIT calls and the guest instructions those calls cover. Interpreted fallback instructions are separate. Cache hits include fallback entries. Scheduler steps also include synthetic traps and returns. Compile time includes lazy LLVM initialization and materialization. Runtime starts after image loading and linking and includes guest startup, waits and API calls. The benchmark measures the entire launch separately. Earlier arithmetic-only JIT counts in historical fixture reports describe the previous implementation.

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
