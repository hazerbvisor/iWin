# Bounded guest synchronization and waits

The cooperative WinPad runtime now supports a coherent, process-local
subset of documented Win32 synchronization. This is actual guest state
and scheduling, not calls into the host Windows or Apple synchronization
namespace. Primary format/behavior references:
[Event objects](https://learn.microsoft.com/windows/win32/sync/event-objects),
[SetEvent](https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-setevent),
[Mutex objects](https://learn.microsoft.com/windows/win32/sync/mutex-objects),
[ReleaseMutex](https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-releasemutex),
[WaitForSingleObject](https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject).

## Supported profile

- `CreateEventW(NULL, manual, initial, NULL)`, `SetEvent` and
  `ResetEvent` support manual-reset and auto-reset events. A manual signal
  satisfies all registered waits and remains signaled until reset. An
  auto signal satisfies one registered waiter, or persists for one
  later wait if none was queued. Repeated Set on an already-signaled
  auto event does not accumulate a count. A granted wake is reserved
  at signal time; later reset does not revoke it and another waiter
  cannot steal it.
- `CreateMutexW(NULL, initialOwner, NULL)` and `ReleaseMutex` track the
  owning guest thread and recursive acquisition depth (up to 1,024).
  Only the owner can release, one depth at a time; a non-owner gets
  FALSE and last-error 288. Full release reserves ownership for one
  queued waiter. When a cleanly exiting worker finishes all TLS/DllMain
  detach notifications, its remaining mutex ownership becomes abandoned:
  the next waiter acquires ownership with result 128
  (`WAIT_ABANDONED`), and ordinary recursive/release behavior resumes.
  Process termination tears down the entire virtual process rather
  than creating a cross-process abandoned handle.
- `WaitForSingleObject` works on open guest thread/event/mutex handles.
  Immediate success returns zero; zero-timeout unavailable objects
  return 258; invalid/closed handles return 0xffffffff with last-error
  6. An actually blocking finite wait uses a monotonic host deadline,
  with at most 1,000 ms per request and 4,000 ms total requested blocking
  budget per run. No budget is consumed by a wait already satisfiable.
  The scheduler retires deadline-expired queue entries before handling
  each subsequent trap/exit. If no guest can run and a finite deadline
  exists, it sleeps only until the earliest deadline and rechecks.
  An infinite wait with no runnable guest/deadline fails explicitly
  rather than hanging the host. Host timer accuracy/suspend behavior is
  not claimed to match Windows.
- Up to 64 total event/mutex IDs are allocated monotonically, without
  reuse, in a guest-only range disjoint from other services. There is
  no host HANDLE, shared kernel object, named namespace, privilege or
  security descriptor. Closing an object with a pending wait is
  explicitly rejected (Windows documents such behavior as undefined).
  Stale handles remain invalid. The scheduler releases each wait
  exactly once, including cancellation on timeout. Thread exit and
  abandonment are published only after successful clean detach.
- Waiter grants use a deterministic local FIFO registration order for
  reproducible original fixtures. Native Windows specifically does
  **not** guarantee FIFO, so do not assume this policy for Windows
  programs. Threads themselves still use the bounded cooperative
  scheduler, not native host thread execution.

## Original verified fixtures

`fixtures/sync` contains freestanding ARM64 programs built from our own
C source and generated import declarations with
`scripts/sync-fixtures.sh`. No Microsoft SDK binary or Windows code is
included. The positive root guest exercises six workers, manual and auto
events, zero/finite/infinite waits, recursion and owner errors, abandoned
mutexes after both normal return and ExitThread, and closing/stale
handles. The positive handoff guest exercises queued recursive mutex
release, abandonment to a pending owner, and a finite wait on a live
thread which later completes normally. Negative fixtures reject
unsignaled deadlock, closing a pending wait, named objects, non-null
attributes and an overlong finite blocking timeout. Pure object and
scheduler unit tests further check exact cancellation, queue reservation,
ownership transfer and non-revocable grants.

```sh
cargo run --locked --offline -- run fixtures/sync/sync-root.exe
cargo run --locked --offline -- run fixtures/sync/sync-handoff.exe
cargo run --locked --offline -- aot fixtures/sync/sync-root.exe
cargo run --locked --offline -- aot fixtures/sync/sync-handoff.exe
# Optional Linux x86-64 host hybrid JIT, exact original samples only:
cargo run --locked --offline --features llvm-jit -- jit fixtures/sync/sync-root.exe
cargo run --locked --offline --features llvm-jit -- jit fixtures/sync/sync-handoff.exe
```

Both positive fixtures completed with exit 0 and identical stdout,
step and API counts in interpreter, exact bundled AOT and Linux hybrid
LLVM JIT. The seven-thread root printed
`Sync: events, recursive and abandoned mutexes, waits.` (912 steps,
35 waits; 18 native JIT arithmetic operations). The three-thread
handoff guest printed `Sync: queued ownership and thread timeout.`
(192 steps, 7 waits; 6 native JIT arithmetic operations). These are
original guest-runtime results, not iPad performance measurements.

## What remains unsupported

Named/interprocess or inherited synchronization, security/access
descriptors, handle duplication, WaitForMultipleObjects, alertable/APC
waits, PulseEvent, timers, semaphores, critical sections, SRW locks,
condition variables, native atomic instructions, priorities and
suspension, complete loader-lock or process teardown semantics, and
unbounded blocking times are outside this profile. Initialization and
notification code still cannot call arbitrary synchronization or loader
services; the previous strict notification allowlist holds. The real
WinPad PE loader still refuses unsupported hybrid/load-configuration,
guard and unwind paths. No Microsoft executable was run. This verified
runtime family narrows the compatibility gap, not the unverified
Explorer desktop status.
