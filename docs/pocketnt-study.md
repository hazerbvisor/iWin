# PocketNT study

A focused architecture comparison for iwin, from [everettjf/PocketNT](https://github.com/everettjf/PocketNT)
(the README, `docs/architecture.md`, `kernel/src/trap.cpp`, `app/src` and `driver/gpu` as read
on 2027-01-02). PocketNT is a GPLv3 user-mode NT kernel that runs real Windows ARM64 programs
natively on Android, with x64 and x86 through Windows' Prism translator, and in beta on Linux
and macOS (on a Mac it runs a small Linux VM, not a native Mac process). This study records
what to borrow, what not to, and a verdict on forking it versus keeping iwin.

Nothing here copies PocketNT code; no code or data from its tree is added to this repository.

## 1. How it traps syscalls and isolates processes

PocketNT does not use ptrace. `kernel/src/trap.cpp` installs a Linux seccomp BPF filter with
`PR_SET_NO_NEW_PRIVS`. The filter reads `/proc/self/maps`, collects every executable host
range (the kernel binary and libc), allows an `svc` whose instruction pointer is in one of
those ranges, and returns `SECCOMP_RET_TRAP` for any other `svc`. That raises `SIGSYS`; the
handler saves the Windows registers, switches `x18` (Windows' TEB register; host code gets
its own value), and dispatches by syscall number. Numbers are not hardcoded: at start
`bind_syscalls` reads the `svc` immediate of each exported `Nt*` stub in `ntdll.dll` (and
later `win32u.dll`) and binds it to a handler registered by name. A guest syscall with no
handler is logged with its arguments. (Its architecture doc says the number is in `x8` on
ARM64, but the code uses the `svc` immediate; iwin's M1 design reads the immediate and
ignores `x8`, which matches both the code and the public measurements.)

Faults take the other half of the signal machinery: `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGTRAP`
and `SIGFPE` handlers emulate Windows exceptions, grow stacks through guard pages, make
clean code pages copy-on-write for the translator and for modified code, and handle unaligned
accesses or instructions the phone does not implement. Thread suspension and debugger-like
stops also use signals. This works because Windows code runs natively on the phone CPU: an
`svc` is a real trap instruction the kernel can let through or redirect.

Isolation is Linux process isolation:

- Every Windows process is a separate host Linux process, forked from a session zygote
  (`spawn.hpp`). The child runs its own copy of the kernel after fork; the parent sends a
  `BootSpec` and inherited file descriptors over a control socket.
- State shared across processes lives in a session shared-memory arena mapped at the same
  address in every process: windows, GDI objects, registry changes, and shared kernel
  objects. ALPC ports use a futex in that arena.
- Files use host filesystems with case-insensitive lookup and `inotify` for directory-change
  notifications; the session registry has a journal; share modes and locks use host locks.
- There is no extra sandbox: Windows programs run with the rights and Android sandbox of
  the hosting application.

### Which of those mechanisms exist on iOS

| Mechanism PocketNT relies on | iOS |
| --- | --- |
| seccomp `SECCOMP_RET_TRAP` + `SIGSYS` for syscall interception | No seccomp. A guest `svc` cannot be trapped in-process: it enters the host XNU kernel as iwin's own process. There is no `SIGSYS` path from user code. |
| Native execution of guest code from user-supplied images | No arbitrary writable/executable mappings; executable JIT memory requires an Apple entitlement and is bounded. The "program runs directly on the CPU" premise fails without a rewrite around an interpreter/JIT. |
| `fork` / zygote for processes, `pidfd`, cross-process shared memory at a fixed address | No `fork`; multi-process session kernel and ALPC-by-futex lose their foundation. Everything must be emulated in one process. |
| `SIGSEGV/SIGBUS/SIGILL` handlers as exception delivery | Signal handlers exist, but the fault sources PocketNT needs (native guest traps, W^X faulting for translation, guard-page stack growth without executing guest code natively) mostly disappear under an interpreter/JIT. |
| `/proc/self/maps`, `inotify`, futexes, `dma-buf`/`/dev/dma_heap`, memfd, `/dev/ion` | Not available (or no equivalent) on iOS. |
| Android `Vulkan` GPU process (`pntgpu`), Android libc separation | No Vulkan, no spawning arbitrary helper executables, no loading libc from another distribution. Metal is the only native GPU API. |

The Mac port confirms the point: PocketNT did not port its trap layer to macOS, it ships a
small Linux VM and runs the same Linux kernel inside it, with the Mac-side display working
through a virtiofs shared file and MoltenVK. So there is no existing iOS path to reuse for
the trap or process model.

## 2. How it loads genuine Windows DLLs

`boot.cpp` maps the guest program and `ntdll.dll`, builds the PEB, first thread TEB,
`KUSER_SHARED_DATA` (one session page, kept current at 250 Hz while drawing and 64 Hz when
idle), process parameters, the API-set schema and NLS tables, and enters
`LdrInitializeThunk`. The real Windows loader inside `ntdll.dll` then loads DLLs, runs their
initializers and calls the program's entry point. The kernel answers system calls only.

Notable consequences and supporting pieces:

- System DLLs are the user's genuine Microsoft files. API-set resolution, WinSxS activation
  contexts (a hint that common controls are v6 and where assemblies live), TLS, SEH and the
  Windows loader all run as guest code. On ARM64X images, the other processor view is
  applied from the file's own metadata when needed (`image.cpp`).
- Shared images are copied into page-aligned, rebased images next to the root
  (`rootfs.images`) so DLL pages exist once across processes and can be dropped and re-read;
  code a program patches becomes copy-on-write private memory. On Android this saved memory
  across a 13-process desktop (~255 MB vs ~620 MB).
- `x64` programs are not translated by PocketNT. Windows 11 ARM64's Prism (`xtajit64.dll`)
  is an ordinary DLL loaded into the x64 process; system DLLs use their x64 view, whose code
  is still ARM64 (ARM64EC). The kernel supplies the `EcCodeBitMap` PEB map,
  `CHPEV2_CPUAREA_INFO` and a second stack per thread, the `KiUserEmulationDispatcher` entry,
  the translator doorbell for thread stops, clean-page write tracking, the `XtaCache`
  service, and unaligned-access handling where ARM64 requires alignment. 32-bit x86 uses
  Microsoft's `wow64.dll`/`xtajit.dll` with the 32-bit layout cases in the kernel.

For iwin this is the Tier 2 posture in [nt-shim.md](nt-shim.md): genuine system DLLs run,
only the syscall boundary is the shim. It is the long-term fidelity route, not the first app
step. What is worth borrowing now is the boot order and the required state list (PEB, TEB,
shared page, process parameters, API-set and NLS), which section 2 of iwin's M2 implements
in bounded form, and later the Windows loader hand-off. What not to borrow: PocketNT runs a
large body of Microsoft code with Linux protecting the address space; iwin deliberately
keeps every guest memory access inside its checked regions and budgets. Mapping genuine
images and executing an unchecked loader on raw executable guest pages conflicts with
iwin's current fail-closed design unless done through the existing interpreter/JIT checks.

## 3. x64 story: Prism versus FEXCore

PocketNT has no x64 translator of its own. It relies entirely on Microsoft's Prism, an
ordinary user-mode DLL that `ntdll` loads into an x64 process, with ARM64EC system DLLs so
only the x64 program's own code is translated. That requires: genuine Windows 11 ARM64
userland, the real Windows loader/ARM64X relocation machinery, the EcCodeBitMap and CHPEv2
CPU area, and kernel-side hooks for translator doorbells, clean-page tracking and unaligned
accesses. Prism is proprietary and cannot be shipped by iwin; a fork would have to ask the
owner to supply a Windows 11 ARM64 root (as PocketNT does) or replace it. It also lifts
PRISM's assumptions into the kernel interface, increasing the ARM64 fidelity required.

The sibling thread's FEXCore plan keeps the translator inside iwin (open source, embeddable
on iOS's CPU, matching iwin's JIT/AOT model) without requiring Microsoft's emulator DLL or
the full ARM64EC system-DLL set. That is the right default for iwin's own direction; Prism
is only a later option under Tier 2 and is not something to resolve in this study. Neither
PocketNT's ARM64X/CHPEv2 kernel interface nor its 32-bit wow64 layout is needed for M1–M6.

## 4. Windowing and graphics

PocketNT runs Microsoft's `user32`/`gdi32`/`win32u` above its own win32k in the kernel
process (`kernel/src/win32k/`):

- Shared info, a desktop heap, handle tables and per-thread message queues in the session
  arena; user-mode callbacks call into `user32` on the thread's stack and return through
  `NtCallbackReturn`; a real window/message/class/defwnd implementation; hooks, clipboard,
  menus, sizing and a TrueType text stack and rasterizer.
- Each top-level window has a surface in the session; the session host composes surfaces
  into a framebuffer, takes input and exposes frames over a socket with shared memory.
  The Android app displays that framebuffer in a `View`/bitmap and sends touch/key events
  back; per-program windows are Android windows. This is a self-contained user-space
  compositor, not a SurfaceFlinger client for Windows windows.
- Graphics: Microsoft's Direct3D 11, DXGI, Direct2D, DirectWrite and DirectComposition are the
  guest DLLs. The kernel only answers `D3DKMT` calls (adapters, contexts, allocations,
  presents). It exposes two adapters: **WARP** (Microsoft's CPU rasterizer, including D3D12
  on WARP and the fallback for D3D9) and a **GPU adapter** through a custom UMD
  `pntd3d.dll` writing commands into a ring shared with `pntgpu` (an Android program on
  Vulkan). Shaders are DXBC translated to SPIR-V. Textures shared between processes are
  copied through shared memory. OpenGL 3.3 is a custom `pntgl.dll` translating GLSL through
  HLSL/Direct3D 11; D3D9 is a driver shim with shader translation.

What it assumes on the host: Vulkan (with device memory accessible to CPU and GPU via
Vulkan export, dma-buf, `/dev/dma_heap` or ion), an Android process to host `pntgpu`, and
Android's UI stack for display/input. None of those exist on iOS. The WARP path is pure
Microsoft software rendering and could in principle draw on an iPad, but it still needs the
genuine Windows user-mode DLL stack to be executed, and its frames still go through the
session host. The Win32k model (top-level window surfaces, session host compositor, message
queues, user-mode callbacks) is portable in design and directly relevant to iwin's M8.
iwin should borrow that model, while keeping its chosen GDI-software-raster → MetalKit frame
path (per the owner's default); no Vulkan, no `pntgpu`, no UMD ring, no Android UI code.

## 5. C++ NT layer portability to an iOS app

The NT object manager, registry, file, sync, win32k, message and GDI layers are largely
ordinary C++ that is not intrinsically Linux-specific. The cost of a fork is everything
underneath and around them:

- The execution and trap core (seccomp/SIGSYS, native execution, signals as exceptions,
  self-modifying/clean page tracking) is Linux-only and has no iOS counterpart. Replacing
  it means exactly iwin's interpreter/JIT dispatcher work.
- One process per Windows process, the zygote, ALPC-by-futex, cross-process shared textures,
  inotify, `/proc`, and host filesystem semantics collapse to a single process on iOS; the
  cross-process parts of its compatibility (services, shell, browser multi-process, COM
  local RPC) would need in-process emulation or a much smaller app target.
- iOS forbids spawning helper executables (`pntgpu`, `pntsound`, child kernels) and loading
  arbitrary dylibs. JIT/W^X needs an Apple entitlement (already required by iwin's iOS leaf).
- The Android app, its View/Surface display and Vulkan GPU pipeline are a rewrite in
  SwiftUI/MetalKit and Metal; the Mac port did not prove an iOS port, it proved a VM.
- GPLv3: PocketNT is GPLv3, and this repository's `LICENSE` is also GPLv3. A fork that
  shipped both would be a GPLv3 combined work: source must stay available, notices kept,
  and App Store distribution has the usual GPLv3/Apple-terms friction (sideloading is the
  practical route). Even though the licences are compatible, this study takes the stronger
  rule the brief sets: learn ideas, do not copy code across the boundary.

What is portable is the *design knowledge*: boot sequence and required state, real
`ntdll` loader hand-off, session/host split for Win32k, window-surface compositor, callback
mechanism, image preparation ideas, and the shape of the syscall surface.

## 6. Verdict: keep iwin and borrow lessons

**Do not fork PocketNT and scrap iwin.** Its central mechanism (native execution + seccomp
`SIGSYS`) is unavailable on iOS, and its process/session model assumes fork and shared
cross-process memory that iOS does not have. Making it run on iPadOS would mean replacing
the very layer that makes PocketNT work — the trap and native-execution core — with iwin's
interpreter/JIT and single-process runtime, while also rewriting the Android UI,
process isolation, GPU Vulkan path and permissions. iwin already has those pieces, its
checked guest memory model, its test suite, its iOS bridge and MetalKit display path, and
the staged NT shim plan is compatible with the same goal. Forking would also bring the
GPLv3 distribution/review burden and abandon iwin's bounded, original-fixture verification.

**Borrow these ideas into iwin's plan:**

- Keep the syscall boundary a dispatcher-level trap (`svc #imm; ret` stubs), independent of
  Linux seccomp; M1 already does this and is the portable version of `bind_syscalls`.
- Use PocketNT's boot order as a checklist for Tier 2 later: PEB/TEB,
  `KUSER_SHARED_DATA`, process parameters, API-set schema, NLS, then `LdrInitializeThunk`.
  M2 starts the subset a first app needs.
- Load genuine system DLLs only from owner-supplied media, with the Windows loader
  eventually running above a syscall-only shim; keep iwin's image validation and budgets.
- Model Win32k as its own session layer with per-window surfaces, a host compositor, and
  user-mode callbacks for window procedures when M8 arrives — not host-side window
  procedure dispatch.
- For x64, keep the FEXCore plan rather than depending on Prism; Prism is a Tier 2 option
  tied to genuine Windows userland.
- Reuse the syscall-set discovery approach (reading SSNs from the loaded `ntdll` stubs) and
  the idea of clean/copy-on-write code tracking only if future JIT invalidation needs it;
  iwin's live-byte checks already serve the same guarantee.

**Avoid:** seccomp/SIGSYS as a portability assumption, native execution of untrusted guest
pages outside the checked engine, fork/zygote or cross-process shared-memory requirements,
Vulkan/Android GPU and UI dependencies, and copying any GPLv3 PocketNT source into iwin.
