# NT shim: running Windows user-mode code on iPadOS

Status: design proposal. This document changes no runtime code. It describes how iwin
should become an iPadOS runtime for real Windows ARM64 user-mode programs, using the
same idea as [tiann/iDroid](https://github.com/tiann/iDroid): run unmodified guest
user-mode code on the device's own CPU and put the operating system's kernel interface
in a user-space shim. For iDroid the guest kernel interface is XNU; for iwin it is the
NT kernel and Win32 (win32k). Apps-first: the first deliverable runs a real Windows
console program, not Windows 11. Booting a full Windows image remains a later,
separate goal.

The repository never ships, links or embeds Microsoft binaries, images, DLLs or SDK
libraries. Any genuine Windows executable or system DLL used to verify a milestone
comes from the owner's own licensed media or their own build, stays outside Git, and
stays outside releases, as [container.md](container.md) already requires.

## 1. iDroid and the mirror

iDroid runs iOS user space natively on Android. `ikernel` is a static ARM64 binary
that maps the dyld shared cache, `dyld` and the target Mach-O, then enters guest code.
Every `svc` the guest executes is trapped by a seccomp filter keyed on the
instruction's address and answered by `ikernel`, which implements the kernel surface
the guest sees: BSD system calls, Mach traps, Mach IPC (ports, rights, messages, MIG
requests), `kqueue`/`kevent`, the pthread workqueue and IOKit. Each iOS process is a
Linux process; kernel state shared across processes lives in a shared arena. File
access uses Mach fileports carrying the original open file description. Hardware is
described, not emulated: the IOKit registry is generated from the phone's own device
tree; the display is either a software framebuffer or Metal, whose driver is carried
into the guest and executed on Vulkan by a host process (`reims-vgpu` +
`metal2vulkan`).

The mirror for NT is a shim that plays the NT kernel and win32k while the guest's
Windows user-mode code — `ntdll` syscall stubs, `kernelbase`/`kernel32`, `user32`,
`gdi32`, D3D user-mode drivers, UCRT — runs as the guest program on the iPad CPU.
The decisive difference is where the trap lives. iDroid's guest executes native code
on the CPU, so `svc` is a real hardware exception that a seccomp filter can catch.
iwin executes guest instructions through its own interpreter, AOT spans and JIT, and
iPadOS gives an application no facility to intercept `svc`: an unhandled `svc` from
inside the app would enter the host XNU kernel on iwin's behalf, not the guest's.
Therefore iwin must recognise every guest syscall transition before the instruction
runs, inside its dispatcher. The user-space shim boundary, not a kernel filter, is
the trap.

| Concern | iDroid (`ikernel` for XNU) | iwin NT shim counterpart | iwin today |
| --- | --- | --- | --- |
| Kernel-entry trap | seccomp on the `svc` instruction address; SIGSYS handler | dispatcher recognises the NT syscall stub (`svc #imm; ret`) and never executes it | IAT slot bound to a synthetic `TRAPS + 8*i` address; `Event::Import` in `cpu.rs` |
| Syscall dispatch | handler table by syscall number, names registered per stub SSN | shim table keyed by name, with SSNs parsed from the guest's own `ntdll` stubs | `lib.rs` match over an allowlist in `services::supported` |
| BSD syscalls | XNU `sysent` subset | `ntdll` `Nt*`/`Zw*` syscalls (process, memory, files, registry keys, synchronisation, info classes) | four `ntdll` exports only |
| Mach traps | `mach_trap_table` calls | `win32k`-class `NtUser*`/`NtGdi*` syscalls from `win32u.dll`; light-weight kernel calls in the same svc form | none |
| Mach IPC: ports, rights, messages, MIG | port namespace, send/receive rights, messages, MIG request dispatch | NT object manager: named objects, handles with granted access, duplicate/close, ALPC ports/messages; process-local first, cross-process later | named events/mutexes only, handle table, no namespace |
| `kqueue`/`kevent`, pthread workqueue | event queues and wait registration | waits (`NtWaitForSingleObject`/`MultipleObjects`), APC delivery (`NtQueueApcThread`), completion ports, thread-pool wait registration; user-mode `WaitOnAddress` | bounded single-object waits, no APC or IOCP |
| IOKit registry and drivers | registry generated from the device tree; HID/display services | registry hives describing a synthetic device tree (`HKLM\SYSTEM\CurrentControlSet\Enum`, `\Services`), `NtDeviceIoControlFile` to synthetic device objects; no real drivers | virtual HKCU DWORDs and a virtual C: store |
| Display and GPU | Metal driver in guest, `gpu-host` on Vulkan | D3D/DXGI/D3DKMT user-mode path and win32k/GDI over Metal; GDI software raster first | one 320×200 BGRA frame staged to MetalKit, no compositor |
| Loader | dyld shared cache, `dyld`, firmware binaries | PE loader, API-set schema, import binding, relocations, hybrid/load-config admission, genuine guest system DLLs | classic ARM64 loader; rejects load config/CHPE; original fixtures and user-supplied DLLs only |
| Process model | each iOS process is a Linux process, forked by ikernel; shared state arena | NT process/thread objects; one guest process per host run first, `NtCreateUserProcess` later | one host process, up to eight cooperative guest threads |
| Timing and capability page | commpage, `sysctl` identity | `KUSER_SHARED_DATA` at fixed `0x7FFE0000` (time, tick count, version, processor features) | absent |
| Image preparation | `fwprep cache`: rebase, rewrite thread-pointer reads, strip `arm64e` PAC forms, LSE fallbacks | PE relocations already present; A64 gaps (FP/SIMD/atomics) lowered by the engine or, where static, patched during user-side staging | LLD fixtures only; interpreter lacks FP/SIMD/atomics |
| Exceptions | XNU exception ports, guest `exc_server` | Windows unwind metadata, `KiUserExceptionDispatcher`, SEH; `RtlLookupFunctionEntry`/`RtlVirtualUnwind` | bounded stack-capture subset only |
| Hardware | described from the phone's device tree, not emulated | a fixed synthetic Windows device set; the iPad's GPU reaches the guest only through Metal | synthetic display and input script |

The last row that matters for graphics: iDroid carries Metal *down* to Vulkan because
its guest speaks Metal and its host offers Vulkan. iwin's guest speaks GDI/D3D and
iPadOS offers Metal natively, so the translation runs the other way, and the only
faithful endpoint is Metal. The existing MetalKit frame path is the seed of that
endpoint; D3D comes much later and should not be assumed for the first app.

## 2. The Windows ARM64 user-to-kernel mechanism

These are facts about Windows, gathered from public sources; the repository contains
no Microsoft code to check them against, and none of this has been measured under this
project.

- **Syscall instruction and number.** On ARM64 Windows each `Nt*`/`Zw*` export in
  `ntdll.dll` is a short stub whose system service number is the 16-bit immediate of
  `svc #imm16`, followed by `ret`. Disassembly shows `NtDeviceIoControlFile` as
  `SVC 7; RET` ([gracefulbits](https://gracefulbits.wordpress.com/2018/07/26/system-call-dispatching-for-windows-on-arm64)),
  and a measured service-encoding check reports the same for ARM64 (`NtClose` is
  `svc #0xF`) with `amd64` as the contrast in `eax`
  ([systrap measurements](https://gvx.gfire.dev/docs/systrap-windows)). The kernel
  reads the number from the SVC exception's ESR (`KiSystemService` extracts it from
  ESR_EL1), not from a general-purpose register. Some community references list
  `w8` as an ARM64 syscall-number register; that is the Linux ARM64 convention
  (`svc #0` with the number in `x8`). A shim should read the `svc` immediate and
  ignore `x8` (and reject unknown immediates), which is right under either reading.
  `win32u.dll` syscall stubs use the same `svc` mechanism with their own numbering
  space, which is how win32k-class `NtUser*`/`NtGdi*` calls reach the kernel
  ([PocketNT](https://github.com/everettjf/PocketNT/blob/main/docs/architecture.md)).
- **Registers.** The ARM64 calling convention passes arguments 1–8 in `x0`–`x7`, the
  return value in `x0` (an `NTSTATUS` for `Nt*`), and reserves `x18` as the platform
  register, which Windows uses for the TEB; the PEB is read at `[x18+0x60]`
  ([Windows ARM64 ABI](https://learn.microsoft.com/en-us/cpp/build/arm64-windows-abi-conventions)).
  iwin already places a minimal TEB at `x18`, and the shim must preserve `x18`
  across every trap (the values in `x18` are guest state, not the host's).
- **Shared user data.** `KUSER_SHARED_DATA` is a single read-only page mapped into
  every user process at the fixed address `0x7FFE0000` on all 64-bit Windows,
  including ARM64, and is read by absolute-address loads, not through an API
  ([Geoff Chappell](https://geoffchappell.com/studies/windows/km/ntoskrnl/inc/api/ntexapi_x/kuser_shared_data/index.htm),
  [MSRC](https://www.microsoft.com/en-us/msrc/blog/2022/04/randomizing-the-kuser_shared_data-structure-on-windows)).
  Microsoft's ARM64 CRT reads it directly during CPU-feature detection (for example
  `0x7FFE0296`, inside `ProcessorFeatures`), and faults where the address is unmapped.
  This makes the fixed mapping a hard requirement, not an optimisation.

## 3. Where iwin is today

The current runtime binds imports at load time. Each import slot in the guest IAT is
written with `TRAPS + 8 * index` (`src/linker.rs`, `src/lib.rs`), where `TRAPS` is a
synthetic address above the return sentinel (`src/memory.rs`). When the guest calls
through the IAT, the interpreter's dispatcher sees the PC inside `TRAPS` and returns
`Event::Import(index)` (`src/cpu.rs`); the scheduler looks the slot up in a name table
and runs a match arm in `src/lib.rs`. The import must be on the allowlist in
`services::supported` (`src/services.rs`). Every engine reaches that boundary the same
way: AOT spans and JIT blocks contain only straight-line integer instructions with a
terminal branch, verified against live bytes before each native call, and anything
else falls back to the checked CPU interpreter. That is why traps work identically in
Interpreter, AOT, LLVM JIT, Hybrid and the iOS single-instruction leaf today.

What is missing for real Windows code is therefore not a trap mechanism but the
*shape* of the trap and the depth of the surface behind it:

- Every service is a named host API in an allowlist, not a syscall layer; there is no
  `ntdll` module whose `Nt*` exports resolve to syscall stubs.
- The TEB is minimal and there is no PEB, no `KUSER_SHARED_DATA` mapping and no
  process/thread information classes.
- The loader rejects the load-configuration directory, which every genuine Windows
  ARM64 image carries, and therefore rejects CHPE/ARM64X metadata and dynamic
  relocations (see [explorer-check.md](explorer-check.md)).
- The interpreter lacks FP/SIMD and atomics, which compiled Windows code uses freely,
  though scalar integer code and simple CRT paths may not.

## 4. Trap design

### 4.1 A synthetic ntdll-shaped trap layer

Keep the existing IAT-slot dispatch for the current `kernel32` allowlist, and add a
second, syscall-shaped layer beside it:

1. A per-run stub module maps a read-only, execute-only guest region holding one
   `svc #imm16; ret` pair per bound syscall. Its exports are the shim's `ntdll`
   surface (`Nt*`, and `Zw*` as aliases where the guest asks for them, plus the small
   `Rtl*` set that is a kernel call rather than user-mode code). `imm16` is an index
   into a per-run name table, allocated deterministically by sorting the bound
   `(module, name)` pairs, not by load order.
2. The dispatcher recognises a PC inside the stub region before decoding it and
   returns a syscall event carrying `imm16` and the eight argument registers. The
   `svc` word is never passed to the interpreter's decoder or to hardware. An unknown
   slot, a non-`svc` word in a stub, or a fetched byte mismatch fails closed.
3. If a genuine guest `ntdll.dll` is loaded instead of the synthetic one, the shim
   parses each exported stub: read the `svc` immediate and index handlers by *name*,
   building the SSN map from that binary rather than hardcoding build numbers. This
   matches Windows' own build-to-build renumbering and the way iDroid's
   `bind_syscalls` reads each stub's immediate before binding a handler. A syscall
   with an SSN the loaded `ntdll` does not declare is rejected, not guessed.
4. Syscall handlers live behind a named `Syscall` enum in the shim, independent of
   both the import allowlist and the numbering. The dispatch into a handler charges
   one scheduler iteration and the shared call budget exactly as an import trap does,
   so accounting and the existing four-million-step and 100,000-call ceilings remain
   engine-independent.

This is a strict superset of the current mechanism: the existing IAT slots still
work, and a stub table entry can be bound from the same name table for either kind
of call.

### 4.2 Interpreted versus AOT/JIT code

- **Interpreter.** The dispatcher checks the stub region before `step`. A guest
  `svc` anywhere else (an inline syscall, a tool's own stub, a hook) is decoded as an
  unsupported instruction or, if we choose, as a trap when its immediate is in the
  loaded map. Either way it never reaches the host CPU. No block may contain a `svc`
  in its decoded span; it ends the span and falls back to checked execution.
- **AOT.** AOT is a build-time emitter for exact bundled original fixtures
  (`src/aot.rs`, `src/compiler.rs`). It must stay that way: no genuine Microsoft
  system DLL is ever compiled at build time, and no AOT-generated span may lower a
  trap. A trap is always a dispatcher boundary. Determinism is preserved by making
  the stub table a pure function of the admitted image identities and the sorted name
  list, by comparing live bytes before every native call as the engine already does,
  and by keeping the trap list out of any native call's inputs. Original fixtures
  must show identical exit status, API call counts, trap counts and output across
  Interpreter, AOT, JIT and Hybrid, as the existing `services.exe`, `draw.exe` and
  linked-DLL checks already require.
- **LLVM JIT and the iOS leaf.** A syscall is never in the compile subset, so it
  always lands in the checked fallback and then the dispatcher. The iOS
  single-instruction leaf is an arithmetic leaf only and is unaffected. Hybrid mode
  can run a stub's `svc` and `ret` entirely in checked fallback with no native
  emission, which is what we want: the trap boundary is not worth JITting, and
  compiling it would defeat interception.
- **Budget.** The trap is charged like any other scheduler tick, and the existing
  per-run cap on native leaves and JIT blocks is unchanged. A guest that calls `Nt*`
  in a loop is bounded the same way the allowlist is today.

### 4.3 What this means for ntdll

Three tiers, recommended in order:

- **Tier 0 (today).** `kernel32`-level names bound directly to host services by IAT
  slot. Keep for the existing fixtures and for any API not worth a syscall shim.
- **Tier 1 (next).** A synthetic `ntdll` whose exports are the shim's syscall stubs,
  with enough `Rtl*` helpers implemented in the shim to start a CRT. Guest code
  imports from it exactly as from Windows `ntdll`, and every `Nt*` goes through the
  syscall layer. This is the tier the first real app targets.
- **Tier 2 (strategic).** Load the user's genuine `ntdll.dll`, `kernelbase.dll`,
  `kernel32.dll` and higher DLLs as real guest PE modules — the iDroid posture, where
  the guest's own libSystem runs and only the syscall boundary is the shim. This buys
  fidelity and coverage (locale tables, heap, loader, string helpers) at the cost of
  executing a large, real A64 corpus: SIMD, atomics, unwind metadata, security
  cookies, load configuration and the actual Win32 implementation above the syscalls
  must all work. It is the right end state and a poor first step; the owner decides
  when to take it.

## 5. Minimal surface for a first real app

### 5.1 Target selection

Criteria: a classic ARM64 (`IMAGE_FILE_MACHINE_ARM64`) console executable, no x64
component and no requirement for the ARM64EC/hybrid paths, smallest import closure,
and a result that is checkable without a desktop. The proposed primary target is
**`hostname.exe` from the owner's own Windows 11 ARM64 media**, whose single job is
to print the computer name and exit. As a stepping stone with identical call shape,
the owner can also build a trivial MSVC ARM64 `/MT` (static CRT) console program from
their own source; that removes the UCRT DLL from the import graph while exercising the
same startup path and the same `KUSER_SHARED_DATA` reads.

The exact import list is not guessed here: the repo's metadata-only `winpad inventory`
already resolves API sets and reports the closure without executing code, so the first
implementation step is to run it on the owner's staged copy and record the list in a
private note. The expected surface below is what a small console binary of this shape
reaches, grouped by what it needs.

**Loader and process state that must exist before the first instruction of a genuine
image runs:**

- Classic ARM64 PE admission past a genuine load-configuration directory (bounded to
  what the image actually uses), given that every genuine image carries one.
- TEB fields the CRT reads (stack bounds, self pointer, client ID, PEB pointer,
  last-error slot, static TLS pointers) and a minimal PEB (`ImageBaseAddress`, `Ldr`,
  `ProcessHeap`, OS version fields, `ProcessParameters`).
- The `KUSER_SHARED_DATA` page at `0x7FFE0000`, read-only, with version and
  `ProcessorFeatures` (including `0x294`/`0x296`) populated.
- API-set contract resolution (already implemented; [apiset.md](apiset.md)) and the
  user-supplied file store ([container.md](container.md)).

**Expected NT syscalls for a console CRT program (names, not build SSNs):**

| Area | Syscalls |
| --- | --- |
| Memory | `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory` |
| Process and thread info | `NtQueryInformationProcess` (basic information), `NtQueryInformationThread`, `NtQuerySystemInformation` (basic, kernel-debugger), `NtQueryPerformanceCounter` |
| Synchronisation | `NtWaitForSingleObject`, `NtCreateEvent`/`NtSetEvent`/`NtResetEvent`, `NtClose` |
| Console and handles | `NtWriteFile`/`NtWriteConsole` path via the standard handle, `NtReadFile` if input is needed, `NtDuplicateHandle`, `NtQueryInformationFile` |
| Files | `NtCreateFile`/`NtOpenFile`/`NtQueryAttributesFile`/`NtReadFile` for system DLLs and NLS files opened by the loader or CRT, confined to the user-supplied read-only store or synthetic directories |
| Registry | `NtOpenKey`/`NtQueryValueKey` for code-page, locale and environment lookups |
| Exit | `NtTerminateProcess`, `NtExitThread` |
| Optional, only if the image reaches them | `NtQuerySystemTime`, `NtOpenProcessToken`/`NtQueryInformationToken`, `NtQueryLicenseValue`, `NtSetInformationThread` (hide-from-debugger is a no-op success) |

**Expected Win32 and CRT entry points**, reached either through a synthetic
`kernel32`/`kernelbase` implementing them over the shim's syscalls, or later as real
guest DLLs: `GetStdHandle`, `WriteConsoleW`/`WriteFile`, `GetCommandLineW`,
`GetEnvironmentStringsW`/`FreeEnvironmentStringsW`, `GetEnvironmentVariableW`,
`GetCurrentProcessId`, `GetCurrentThreadId`, `GetSystemInfo`,
`GetNativeSystemInfo`, `GetVersionExW`, `GetComputerNameExW`, `GetACP`/`GetCPInfo`,
`GetProcessHeap`/`HeapAlloc`/`HeapFree`, `GetModuleHandleW`, `GetProcAddress`,
`LoadLibraryExW`, `QueryPerformanceCounter`, `MultiByteToWideChar`/
`WideCharToMultiByte`, `SetUnhandledExceptionFilter`/`UnhandledExceptionFilter`,
`IsDebuggerPresent`, `ExitProcess`, and `RtlCaptureContext`/`RtlLookupFunctionEntry`/
`RtlVirtualUnwind` for stack unwinding. The CRT startup path additionally reads
`KUSER_SHARED_DATA` and the TEB directly, which is why those two are prerequisites
rather than API calls.

### 5.2 Non-negotiable rules

- No Microsoft binary is added to the repository, fixtures, tests or releases. The
  first-app checks load a path the owner selects at run time, in the same spirit as
  the existing private staging tool; failures are reported by name and phase.
- Original fixtures stay the only thing the test suite builds and compares. A real
  image is an optional manual verification, never a CI dependency.
- Success for this milestone is the program's observable behaviour: it prints the
  expected computer name and returns 0, under the interpreter first and then under
  the other engines where supported. A program that merely reaches `main` without
  producing that output is not done.

## 6. Staged roadmap

Each milestone names its evidence. Verification begins on the Linux x86-64 host and
moves to the iPad only when the host checks are stable; device runs use the existing
Swift bridge and report buffers.

| Milestone | Work | Verification |
| --- | --- | --- |
| M0. Baseline and inventory | Run metadata-only `winpad inventory` on the owner's staged `hostname.exe` and record its import closure and required loader features privately. Define the synthetic device/data set. | The inventory report names the missing APIs/syscalls; no code and no Microsoft file committed. |
| M1. Syscall-shaped trap layer | Add the stub region, `svc #imm; ret` encoding, dispatcher interception before decode, deterministic sorted name table, one scheduler charge, fail-closed unknown slots. Route the existing `ntdll` exports through it. | All existing Rust tests pass in debug and release; existing interpreter/AOT/JIT/Hybrid outputs and counts identical; a new original fixture that calls an `ntdll` stub prints expected output in every engine; a hand-written inline `svc` with an unknown immediate is rejected; an `svc` placed after a branch still traps (block ends before it). |
| M2. Real process state and shared page | Real TEB/PEB layout, the read-only `0x7FFE0000` page with version and `ProcessorFeatures`, stack bounds, last-error slot, minimal loader data. | Original fixtures read `KUSER_SHARED_DATA` at absolute addresses and print fields; TEB/PEB reads match expected values; the page is read-only and outside the executable mapping; existing vmem/sync/TLS tests unchanged. |
| M3. Genuine-image admission | Bounded load-configuration admission for what the chosen image declares (not the whole structure class), pending the private inventory, plus API-set resolution already in place. Keep remaining load-config/hybrid features fail-closed. | The owner's `hostname.exe` loads and reaches its entry point in the interpreter with metadata diagnostics; a deliberately unsupported image feature still fails closed with a named reason; no Microsoft file in tests. |
| M4. CRT startup and first console output | Implement the Tier 1 syscall set from section 5 for memory, thread/process info, waits, console write, exit; a synthetic `kernel32` layer over them. Iterate against the owner's binary privately. | The owner's `hostname.exe` prints the expected name and exits 0 under the interpreter on Linux; original-fixture outputs and counts unchanged; the run stays within step and call budgets. |
| M5. Engine parity and determinism | Extend the compiler/checked fallback so the new trap paths and the guest code the app uses execute under AOT (original fixtures only), LLVM JIT and Hybrid, with the same accounting. Add FP/SIMD/atomics only as the app requires, each with interpreter-versus-native parity tests. | Interpreter, AOT (fixtures), JIT and Hybrid give identical output, exit, trap and call counts on every original fixture, including the M1/M2 trap fixtures; a new span containing an unsupported opcode falls back rather than trapping; FP/SIMD parity fixture passes where enabled. |
| M6. Device run, interpreter first | Cross-compile for iOS as today, expose the private-file loader through the Swift bridge, run the same M4 checks on the iPad without JIT. | On device, the original fixtures pass and the privately supplied `hostname.exe` prints the expected output and exits 0 under the interpreter. Record iPadOS version and device. If Apple JIT authorization is present, repeat under Hybrid leaf mode; otherwise report interpreter only. |
| M7. Higher user-mode fidelity | Optional Tier 2: genuine guest `ntdll`/`kernelbase`/CRT DLLs loaded from owner media, unwind/SEH subset, registry hives, read-only file store for system paths. | Original fixtures plus user-supplied console programs across more of the API set; identical outputs across engines; every failure names the missing syscall or loader feature. |
| M8. Windowing and graphics | win32k-class `NtUser*`/`NtGdi*` surface, real window procedure dispatch, GDI software raster into the current BGRA host path and MetalKit presentation; D3D/DXGI over Metal only after GDI is verified. | An original fixture window paints a checked frame on device; a simple user-supplied GUI program paints identically under interpreter and JIT; rendered frames match a reference. |

Detailed status and limits for the current loader, engines and services remain in
[runtime.md](runtime.md), [pe.md](pe.md), [vmem.md](vmem.md) and the other existing
docs; this roadmap adds to them and changes none of their bounds.

## 7. Open decisions for the owner

1. **Guest-ntdll posture.** Do we eventually load the owner's genuine `ntdll.dll` and
   other system DLLs as guest code (Tier 2, high fidelity, large A64 and unwind
   surface), or keep synthetic system DLLs and host Rust implementations behind the
   syscall layer (Tier 1, smaller, less faithful)? Recommendation: commit to Tier 1
   for the first app and treat Tier 2 as a later decision after M6.
2. **First target and its provenance.** Is `hostname.exe` the chosen binary, and can
   the owner supply a Windows 11 ARM64 image (or a build of their own) and run the
   private staging step? Recommendation: try `hostname.exe` and the MSVC `/MT`
   stepping stone in parallel.
3. **ARM64EC/ARM64X scope.** Many Windows 11 inbox apps are hybrid ARM64X/ARM64EC.
   Should iwin support classic ARM64 only for now, or invest in the bounded hybrid
   path early? The x64-to-ARM64 translation question assessed in a sibling thread is
   referenced here as an open question and is not resolved in this document.
4. **Fidelity of the loader admission.** Is accepting the subset of a genuine
   load-configuration directory that the chosen image uses acceptable, given the
   current fail-closed rule, or should the first app be limited to images that need
   none? Recommendation: bounded per-image admission with named diagnostics.
5. **Graphics endpoint.** GDI software rendering into the existing MetalKit frame
   path first (small, verifiable), with D3D/DXGI over Metal deferred, or a direct
   D3D-to-Metal translation as the primary target? Recommendation: GDI first.
6. **Security and host access.** Guest code from owner-supplied media executes on the
   iPad; confirm the profile stays read-only toward the host with no host filesystem
   or network access beyond the private store, and that file import happens only
   through an explicit user-selected path.
7. **Workbench split.** Confirm the Linux-first verification plan and whether a real
   Windows ARM64 machine/VM is available to the owner for building the stepping-stone
   program and inspecting its imports.

## 8. References

- [iDroid architecture](https://github.com/tiann/iDroid/blob/main/docs/architecture.md)
  and its [GPU host](https://github.com/tiann/iDroid/blob/main/gpu/README.md).
- [Windows ARM64 ABI conventions](https://learn.microsoft.com/en-us/cpp/build/arm64-windows-abi-conventions).
- [System call dispatching for Windows on ARM64](https://gracefulbits.wordpress.com/2018/07/26/system-call-dispatching-for-windows-on-arm64).
- [Windows `systrap` measurements](https://gvx.gfire.dev/docs/systrap-windows).
- [KUSER_SHARED_DATA](https://ntdoc.m417z.com/kuser_shared_data) and
  [MSRC on the shared-data page](https://www.microsoft.com/en-us/msrc/blog/2022/04/randomizing-the-kuser_shared_data-structure-on-windows).
- [API-set loader operation](https://learn.microsoft.com/en-us/windows/win32/apiindex/api-set-loader-operation)
  and [Arm64X PE files](https://learn.microsoft.com/en-us/windows/arm/arm64x-pe).
