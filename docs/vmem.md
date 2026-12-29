# Bounded guest private virtual memory

WinPad now implements a coherent data-only Win32 virtual-memory family
and the current-guest-process NT allocate/free subset. This is actual
guest-memory state and page permission validation, not native OS memory
mapping or arbitrary process-memory access.

Primary semantics: Microsoft
[VirtualAlloc](https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc),
[VirtualFree](https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualfree),
[VirtualProtect](https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect),
[VirtualQuery](https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualquery),
[MEMORY_BASIC_INFORMATION](https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-memory_basic_information),
[Nt/ZwAllocateVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwallocatevirtualmemory)
and [NtFreeVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfreevirtualmemory).

## Supported profile

- One isolated private 64 MiB **guest-address** arena, above the admissible
  PE image range and below the reserved thread/TEB/trap bands. At most 128
  simultaneous reservations and 16 MiB logically committed pages. Each
  reservation has a bounded plain-data backing allocation and explicit
  per-page state. This is not demand-paged native Windows or Apple virtual
  memory; dense host backing is intentionally capped. No guest address
  is a host pointer or a host OS allocation handle.
- `VirtualAlloc` supports MEM_RESERVE, MEM_COMMIT and their combination,
  with a NULL base or a valid guest arena address. NULL commit-only is a
  supported reserve/commit convenience. Reservation addresses round down
  to 64 KiB and covered ends up to 4 KiB pages; commit-only within an
  existing reservation rounds to covered 4 KiB pages. Newly committed
  bytes start zero. Recommit preserves data if the already committed
  pages have the same protection; a different-protection recommit is
  explicitly outside this narrow profile (use the supported
  VirtualProtect path).
- `VirtualFree` with MEM_DECOMMIT changes only the covered pages to
  reserved/uncommitted state and clears their contents, so recommit
  returns zero. Decommit size zero applies to an exact reservation base.
  MEM_RELEASE requires the exact reservation base and size zero,
  releases the whole reservation, and recovers both budgets. Failed
  requests preserve all state. Free ranges may be reused.
- `VirtualProtect` supports PAGE_NOACCESS, PAGE_READONLY and
  PAGE_READWRITE on committed pages in one reservation; returns the
  previous first-page protection. It validates the guest output buffer
  beforehand and refuses an output buffer aliasing the affected page
  range. Invalid requests do not partly change protections. Executable
  protections, guard modifiers, image/header/stack/TEB changes and
  unknown flags are explicitly rejected. All arena pages remain **NX**
  regardless of their data protection.
- Every guest read/write validates its complete covered page range,
  within a single reservation. Reads require committed RO or RW data,
  writes require committed RW data. A failed cross-boundary write
  changes no bytes. Reserved, NOACCESS, decommitted and freed pages
  are not accessible. Instruction fetch always rejects the arena,
  including when a page is readable or writable.
- `VirtualQuery` returns the ARM64 48-byte MEMORY_BASIC_INFORMATION
  structure for a page within this arena, including from that page
  through its contiguous identical-state/protection run in the same
  reservation. Reports MEM_FREE, MEM_RESERVE, MEM_COMMIT and MEM_PRIVATE
  where applicable; undefined free-region fields are deterministic
  zero. The caller's output buffer must fit and be writable; unused
  bytes are untouched. It does not pretend to enumerate arbitrary PE,
  TEB, stack, kernel or host regions.
- `GetCurrentProcess` returns the synthetic current-process pseudo
  handle -1. `NtAllocateVirtualMemory` and `NtFreeVirtualMemory` accept
  only that guest pseudo handle, zero ZeroBits, supported flags and
  writable, aligned, separate guest in/out fields, disjoint from the
  edited page range. NT specified reservation bases must be 64 KiB
  aligned; commit and decommit round their covered page range. Success
  updates base and actual rounded span size, including full release;
  ordinary bounded errors return NTSTATUS and preserve Win32 last error.
  Cross-process handles, nonzero ZeroBits, executable/guard and other
  unsupported semantics are explicitly outside the profile.
- The outcome records current and peak reserved/committed bytes and
  current allocation count **before process disposal**. This is guest
  allocation accounting, not a host leak. A new run owns a fresh arena.
  Previous retained guest data does not carry over. All backing belongs
  to the run and is dropped with it.

## Original verified programs

`fixtures/vmem` contains freestanding original ARM64 C programs,
reproducible with Clang/LLD 19.1.7 via `scripts/vmem-fixtures.sh`.
The Win32 fixture reserves, commits, queries, toggles RO/RW, verifies
recommit preservation and zero after decommit, releases everything,
and forces/reclaims both 64 MiB reserve and 16 MiB commitment limits.
The NT fixture exercises current-process/-1 semantics, rounded in/out
fields, statuses, zero and release, and preserved LastError. Both
report zero live allocations at exit. The additional shared-worker
fixture sees a value written by another guest thread after a wait and
deliberately leaves one 8 KiB reservation / 4 KiB commitment active at
exit, verifying exact live accounting and fresh independent runs.
Negative original programs fail on reserved, decommitted, freed and
NOACCESS reads, readonly write, executable and guard protection requests.

```sh
cargo run --locked --offline -- run fixtures/vmem/vmem-root.exe
cargo run --locked --offline -- run fixtures/vmem/vmem-nt-root.exe
cargo run --locked --offline -- run fixtures/vmem/vmem-shared.exe
cargo run --locked --offline -- aot fixtures/vmem/vmem-root.exe
cargo run --locked --offline -- aot fixtures/vmem/vmem-nt-root.exe
# Optional Linux host hybrid JIT: exact original samples only.
cargo run --locked --offline --features llvm-jit -- jit fixtures/vmem/vmem-root.exe
```

All three positive fixtures exit 0 with matching output, API counts,
steps and accounting across interpreter, exact bundled AOT and optional
Linux hybrid LLVM JIT. Win32 root: 765 steps, 15 VirtualAlloc/11
VirtualFree/2 VirtualProtect/9 VirtualQuery calls, 64 MiB peak reserve,
16 MiB peak commitment, live zero (17 native JIT arithmetic operations).
NT root: 192 steps, 5 allocation/3 free calls, 12 KiB/4 KiB peaks,
live zero (22 JIT arithmetic operations). Shared worker: 91 steps,
two guest threads, deliberate 8 KiB reserved/4 KiB committed/one live
allocation (4 JIT arithmetic operations). These are verified original guest
measurements, not iPad device or Windows-system performance.

## Deliberate limitations

The separate [guest heap](heap.md) provides bounded HeapAlloc/ReAlloc/Free/Size,
without exposing native heap metadata. Virtual-memory mapped files/sections,
copy-on-write, large/reset/write-watch/guard pages, remote memory or
process APIs, arbitrary process-wide memory query, executable
allocation and native code generation are not implemented. Full Windows
exceptions/unwind, security/load-configuration/guard and hybrid image
admission remain unimplemented. The existing initializer API allowlist is unchanged;
arbitrary memory services are not admitted during loader notifications.
This arena was tested on original
guest files only; no Microsoft binary was executed or accessed in the
revision, no iPad throughput is claimed, and actual Explorer desktop
execution remains unverified.
