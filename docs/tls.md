# Bounded static ARM64 PE TLS and thread lifecycle

The interpreter and exact bundled AOT/LLVM JIT samples implement a small,
statically linked PE32+ TLS and clean thread-notification subset. No host TLS slot, native
DLL loader, host execution permission, Windows kernel, or downloaded
system binary is involved.

Supported subset:

* Relocated 40-byte TLS directory with validated VA fields referring back
  to the same guest image. Template and callback metadata must fit
  file-backed readable nonexecuting sections. The directory and callback
  pointer array must be immutable. The TLS index must be an aligned,
  writable, nonexecuting four-byte destination and not overlap imports,
  template, directory, or callback table.
* Up to 33 module slots, with at most 4 KiB of initialized template and
  zero-filled bytes per slot. Each slot has a distinct guest RW/NX region
  aligned to a 4 KiB guest page. Its guest address is stored in the
  synthetic thread TLS vector, and synthetic ARM64 TEB (x18) points to
  that vector through offset 0x58. Process-wide PE TLS module indices
  are validated and assigned once before initialization. Every created
  thread copies the original template and zero-fill into its own bounded
  guest RW/NX vector and slots. No worker rewrites image indices, and no
  existing thread data is reused. Never dereference guest VAs as host pointers.
* Up to 16 callbacks per module. Their array must have a null terminator;
  each function address must be aligned and point into immutable
  file-backed executable guest code. Static DLL dependencies initialize
  in dependency-first order. TLS callbacks run before their module's
  DllMain, and the EXE callbacks run before the EXE entry. Callbacks return
  void rather than BOOL. The existing fuel, guest permissions,
  startup-stack restore, x18/SP checks, bounded service calls and
  no-loader-lock-work restrictions apply.
* Original C fixtures in `fixtures/tls` verify initialized and zero-fill
  storage, two ordered callbacks, module identity/reason/reserved argument,
  independent DLL and EXE TLS slots, TLS callback-before-DllMain ordering
  and rebase. Build them locally with `scripts/tls-fixtures.sh`. The
  original lifecycle fixtures below add actual multithreaded coverage.

## Bounded thread lifecycle

The [PE TLS specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-tls-section),
[DllMain documentation](https://learn.microsoft.com/en-us/windows/win32/dlls/dllmain),
and [ExitThread documentation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-exitthread)
define per-thread TLS data, callback parameters, clean detach and
thread completion. The public
[Wine loader](https://github.com/wine-mirror/wine/blob/master/dlls/ntdll/loader.c)
is an independent compatibility reference for module ordering, not proof
of the exact Windows loader algorithm across versions.

- A bounded CreateThread allocates its canonical TEB, stack and independent
  static TLS before executing its entry. TLS callbacks and DllMain
  receive the new thread context, reason 2 (thread attach), null reserved
  argument, and guest module base. Callback arrays retain forward order
  and DLL startup order is dependency-first, with EXE callbacks afterward.
  The worker's original argument and CPU state are restored before entry.
- Worker return and explicit ExitThread trigger reason 3 (thread detach)
  on the exiting thread. DLL groups are processed in reverse initialization
  order, preserving callback-array order and callbacks-before-DllMain in
  each group; EXE TLS callbacks follow DLLs. DllMain thread notification
  BOOLs and TLS callback results are ignored; only failed process-attach
  DllMain still aborts startup. Thread-private data stays mapped through
  detach. After notifications finish, the scheduler retires the canonical
  TEB/stack/TLS band and publishes exit status, so a completed wait cannot
  observe a worker before detach.
- Notifications are exclusive across the cooperative scheduler, including
  every instruction quantum and API trap. Only the previous bounded
  GetCurrentThreadId/GetModuleHandle/GetLastError/SetLastError service
  allowlist is accepted. Nested loader calls, COM, waits, thread creation,
  and other services remain explicitly unsupported inside notifications.
  This is not a general native loader lock implementation.
- Host allocator-owned TEB and stack bounds are independent of guest
  mutable TEB fields. The existing SP/x18 preservation checks and
  startup-stack restore also apply to thread notifications. Guest data
  and other threads remain mapped; a forged guest TEB cannot redirect
  storage release.
- Initial-thread explicit ExitThread with workers still running does
  not terminate the process. The profile sends DLL DllMain thread detach
  without claiming initial-thread TLS callback parity beyond the PE
  specification's initial-thread exclusion. Ordinary EXE return and
  explicit ExitProcess retain process-termination semantics, not a
  sequence of synthetic individual thread detaches. Full process-detach
  notification is not yet implemented.

Limitations: no dynamic TLS allocation APIs, full Windows loader-lock
semantics, native threads, suspension, cancellation, unbounded finite
waits, exception dispatch/unwind, process detach, or general CRT/OS
compatibility. Dynamic DLL loading remains the separately bounded
initial-thread, no-initializer profile. TLS-bearing images with
exception/unwind metadata are still rejected. See [bounded synchronization](sync.md) for supported ordinary worker
waits outside notifications. The static metadata inventory does not
certify executable compatibility. No Windows
system binary participates in these original tests, and Windows
Explorer and Windows boot are not demonstrated.

Example original fixture commands:
```
winpad run fixtures/tls/tls-root.exe
winpad link fixtures/tls/tls-linked.exe
winpad aot fixtures/tls/tls-root.exe
winpad link-aot fixtures/tls/tls-linked.exe
# Opt-in authorized Linux x86-64 LLVM build only:
winpad jit fixtures/tls/tls-root.exe
winpad link-jit fixtures/tls/tls-linked.exe
```
Both success cases print `Static TLS callbacks: 29 + 13 = 42.` and
exit zero. The standalone fixture requires 78 steps and the linked
fixture 167 steps. The earlier `tls-thread.exe` now admits CreateThread,
but deliberately exits without waiting; it is not the proof of full
worker notification behavior.

## Original lifecycle fixtures

New first-party freestanding C programs in `fixtures/tls-lifecycle`
exercise actual guest thread creation and both termination paths. Use
`scripts/tls-lifecycle-fixtures.sh` with Clang/LLD 19.1.7; all preexisting
fixture bytes remain unchanged.

```sh
winpad run fixtures/tls-lifecycle/tls-root.exe
winpad link fixtures/tls-lifecycle/tls-linked.exe
winpad aot fixtures/tls-lifecycle/tls-root.exe
winpad link-aot fixtures/tls-lifecycle/tls-linked.exe
winpad run fixtures/tls-lifecycle/tls-forbidden.exe   # intentionally rejected
winpad run fixtures/tls-lifecycle/tls-main-exit.exe   # expected process exit 102
```

The standalone and linked success cases verify two independently
initialized workers, preserving TLS and main-thread data; one returns
normally and the other calls ExitThread. The parent waits, observes
completed detach markers and retrieves exit codes 102/103. The linked
fixture additionally proves DllMain follows each TLS callback array
and ignores FALSE for thread notifications while requiring success
for process attach. The forbidden fixture fails at nested WriteFile in
thread attach. The main-exit fixture verifies that an initial-thread
ExitThread with status 91 preserves its worker, and the final worker
return 102 becomes the process status. Interpreter and exact bundled
AOT/optional Linux LLVM JIT tests compare output, API counts, and steps.
The standalone/linked lifecycle fixtures print
`TLS workers: isolated attach, detach, return and ExitThread.` and
return 0, respectively in 680 and 1,564 steps in each engine; the
Linux hybrid JIT executes 38 and 100 native arithmetic operations.
The initial-exit fixture returns the remaining worker's status 102
in 387 interpreted steps with two threads. No iPad performance or
native Windows compatibility claim follows from these measurements.
