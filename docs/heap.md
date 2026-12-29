# Bounded default guest process heap

WinPad implements an isolated, serialized process heap using ordinary
plain-data backing. This is not a host heap handle, native Windows heap
metadata layout, or executable memory facility. The virtual-address
range is separate from admissible PE images, the private virtual-memory
arena, thread storage and trap bands.

Primary semantics: Microsoft
[GetProcessHeap](https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-getprocessheap),
[HeapAlloc](https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapalloc),
[HeapReAlloc](https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heaprealloc),
[HeapFree](https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapfree),
and [HeapSize](https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapsize).

## Supported profile

- One default heap per guest process; stable opaque handle, shared by all
  its guest threads. The synchronous cooperative service call is the
  serialization boundary. This does not expose native synchronization or
  host pointers. A separately bounded 16 MiB guest data region uses
  lazy fixed-size backing, 16-byte alignment and at most 4,096 live
  blocks. Host-managed metadata never appears in guest memory.
- HeapAlloc accepts flags zero or HEAP_ZERO_MEMORY. Allocated blocks
  start zero even when zeroing is not requested (a deterministic local
  policy stronger than unspecified native contents). Allocation failure
  returns NULL without changing LastError. A zero-byte allocation
  consumes a minimum 16-byte aligned extent, returns a distinct nonzero
  address, reports size zero and grants no positive-length data access.
- HeapReAlloc accepts zero, HEAP_ZERO_MEMORY and/or
  HEAP_REALLOC_IN_PLACE_ONLY. Shrink or in-place growth is supported
  when space allows; other growth may move to a disjoint free extent.
  In-place-only never moves. Success preserves the requested-size
  prefix through min(old,new); newly exposed bytes are zero, and removed
  bytes are scrubbed. Failed growth preserves the exact old block
  and contents. Zero-size reallocation retains a zero-sized allocation;
  NULL is not assumed to mean malloc. These are local policies for
  otherwise underspecified cases, not a native CRT implementation.
- HeapSize returns the requested size, not rounded capacity, and uses
  SIZE_T(-1) on failure, with LastError unchanged. HeapFree requires a
  live exact-start address (NULL succeeds as a no-op under this profile).
  Freed extents are cleared, coalesced, and reusable. All data access
  validates the entire requested range within one live block; alignment
  padding, free space, and adjacent-block-crossing accesses fail.
- Invalid heap tokens and interior or stale addresses fail safely. The
  native documentation does not prescribe safe behavior for all invalid
  pointer cases. Our deterministic HeapFree failure diagnostics are
  error 6 for invalid handles and 87 for invalid pointers; successful
  HeapFree leaves LastError unchanged. Raw guest address values can be
  reused, so an old pointer after reuse cannot be distinguished from a
  current one solely by its number.
- Unknown flags, HEAP_NO_SERIALIZE on the default process heap,
  HEAP_GENERATE_EXCEPTIONS, private heaps and executable allocations are
  explicitly unsupported. All heap addresses are NX. VirtualAlloc/
  VirtualFree/VirtualProtect cannot manipulate this heap's data or
  metadata, and heap services cannot free virtual-memory allocations.
  Existing image/header protection, loader checks and initialization
  API allowlists remain unchanged.
- Outcome records current live block count and sum of requested bytes,
  and peak counts/bytes before disposal. An internal realloc move is
  one logical allocation. Hidden alignment padding is excluded.
  All process state is disposed at exit, and a separate run has a
  fresh heap; retained guest blocks are not host memory leaks.

## Original verified programs

The original freestanding ARM64 C fixtures in fixtures/heap can be
rebuilt using scripts/heap-fixtures.sh. The root exercises zero-size
and aligned allocations, exact sizes, blocked in-place growth,
successful moving realloc, preserved prefix and zero suffix, failed
oversize realloc rollback, shrink/regrow, pointer/handle diagnostics,
null and ordinary free, and thread-shared allocations. The worker
writes a parent-owned block and frees a separate allocation.
The retained fixture verifies a fresh zeroed allocation and exits
successfully with one deliberately nonzero-filled 33-byte allocation
active. Negative programs reject stale and zero-sized reads, writes
beyond logical bounds, heap instruction fetch, and unsupported flags.

```sh
cargo run --locked --offline -- run fixtures/heap/heap-root.exe
cargo run --locked --offline -- run fixtures/heap/heap-retained.exe
cargo run --locked --offline -- aot fixtures/heap/heap-root.exe
cargo run --locked --offline -- aot fixtures/heap/heap-retained.exe
# Linux host-only hybrid JIT of exact original fixtures; no iPad JIT claim.
cargo run --locked --offline --features llvm-jit -- jit fixtures/heap/heap-root.exe
```

Both positive fixtures passed with identical output, API counts, step
counts and heap accounting across interpreter, exact bundled AOT and
Linux hybrid LLVM JIT. The root exits 0 in 567 steps, two guest
threads, 6 HeapAlloc, 8 HeapReAlloc, 10 HeapFree and 15 HeapSize
calls, peak 3 blocks / 4,160 requested bytes, no live allocation
at exit (9 native JIT arithmetic operations). The retained fixture
exits 0 in 69 steps with one live block/33 requested bytes and peak
two blocks/33 bytes (2 native JIT arithmetic operations). Independent
runs each verify their initial data is zero.

The fixture results validate only this bounded guest process heap.
No actual Windows PE, Explorer desktop, iPad installation, or Apple
runtime code generation was exercised. General private heaps, heap
inspection/control, process environment structures, COM/CRT services,
exceptions/unwind and hybrid protected-image execution remain beyond
this scope.
