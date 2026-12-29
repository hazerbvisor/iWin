# Guest process environment and module identity

WinPad provides a bounded synthetic process-wide environment through
ordinary Unicode Win32 services. No host environment, user name,
working directory, command-line arguments, OS PID or host paths are
read or exposed. The returned names are identification metadata only;
they do not imply that Windows files exist at those paths or create a
host filesystem mapping.

Primary semantics: Microsoft
[GetCommandLineW](https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-getcommandlinew),
[GetEnvironmentVariableW](https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-getenvironmentvariablew),
[SetEnvironmentVariableW](https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-setenvironmentvariablew),
[GetEnvironmentStringsW](https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-getenvironmentstringsw),
[FreeEnvironmentStringsW](https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-freeenvironmentstringsw),
[GetModuleFileNameW](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulefilenamew),
[GetCurrentDirectory](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getcurrentdirectory),
[GetWindowsDirectoryW](https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectoryw),
and [GetSystemDirectoryW](https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemdirectoryw).

## Supported profile

- GetCommandLineW returns a stable UTF-16LE NUL-terminated string
  initialized once from the guest executable identity. The standalone
  byte-input launcher uses `C:\WinPad\main.exe`. Linked mode uses the
  registered validated ASCII executable leaf under `C:\WinPad`.
  No argument parsing or native process environment block is implied.
- GetModuleFileNameW accepts zero (main), exact mapped guest module
  bases, and already-loaded virtual service module handles. Mapped
  modules report `C:\WinPad\<leaf>`; virtual service modules use
  `C:\Windows\System32\<name>`. Paths are synthesized from checked
  guest leaves; no loading occurs when querying names. Unknown, absent
  and interior handles fail with error 6. Success returns UTF-16
  length excluding NUL. The modern truncation path returns nSize,
  writes at most nSize-1 units then NUL and sets error 122.
- GetCurrentProcessId returns synthetic guest process ID 1; the
  existing GetCurrentThreadId returns the 1-based guest thread ID.
  These IDs have process-local meaning only, not native system IDs.
- GetCurrentDirectoryW, GetWindowsDirectoryW and GetSystemDirectoryW
  report fixed synthetic directories `C:\WinPad`, `C:\Windows` and
  `C:\Windows\System32`. The required-size result includes NUL;
  the success result excludes it. Sizing and undersized queries leave
  output untouched. Mutable filesystem/current-directory state is
  not implemented.
- Default variables are seven synthetic values only: ComSpec
  (`C:\Windows\System32\cmd.exe`), PATH
  (`C:\Windows\System32;C:\Windows`), SystemDrive (C:), SystemRoot
  and WINDIR (`C:\Windows`), TEMP and TMP (`C:\Temp`). The default
  environment is independent for every process run.
- GetEnvironmentVariableW and SetEnvironmentVariableW accept valid
  UTF-16 including surrogate pairs, at most 255 name and 4,096 value
  units. Embedded NUL and equals in a variable name are invalid.
  ASCII letters in names compare case-insensitively; non-ASCII
  code units compare exactly (not full native Windows Unicode case
  behavior). Updating preserves the original spelling. NULL deletes,
  empty is an actual value. Missing lookup or missing deletion yields
  error 203. Existing empty value with enough output capacity writes NUL,
  returns zero, and explicitly clears LastError to disambiguate the
  successful empty-string result. For ordinary success nonempty
  results and insufficient buffer sizing, LastError is unchanged.
- GetEnvironmentStringsW provides read-only independent snapshots,
  sorted by ASCII-folded UTF-16 key order, containing consecutive
  Name=Value records ending in double NUL. Empty map returns two NULs.
  Mutations never affect earlier snapshots. FreeEnvironmentStringsW
  requires exact live snapshot base, otherwise returns error 487.
  There are at most 128 variables, 32,768 UTF-16 block units, eight
  concurrent snapshots, and sixteen lifetime snapshot allocations
  in this intentionally bounded profile. Tokens are not reused within
  a process. Full-size/ID limits report error 8.
- All input/output must fit one valid guest mapping through actual
  used lengths; malformed UTF-16 returns error 87 and unavailable
  input/output memory error 998. Capacity probes never dereference
  an output pointer. Successful writes are preflighted and atomic.
  Environment memory has a separate immutable NX arena: guest
  writes and fetch reject even on valid string pointers, freed
  snapshot reads reject, and heap/virtual memory APIs cannot
  release its backing. The existing image permissions, initializer
  allowlist, hybrid/guard admission policies remain unchanged.
- Full Unicode environment names, ANSI/OEM variants, arguments,
  PEB layout, native current-directory/filesystem behavior,
  process creation, system/other-process environment access, and
  a real Windows session are outside this profile. No claims of
  Windows shell readiness are made.

## Original programs

Original freestanding ARM64 fixtures in `fixtures/environment`
are reproducible with `scripts/environment-fixtures.sh`.
The standalone fixture exercises the process/environment API
family, Unicode (including a surrogate pair), size queries, module
filename truncation, snapshot order/mutation independence, freeing,
and a separate guest thread that observes and updates shared state.
Four negatives reject writes to command line/snapshot, command-line
instruction fetch, and reading a released snapshot.
A linked fixture imports original wp-core.dll Compute and checks
main and real mapped DLL synthetic paths; its DLL returns 42.
The source unit tests independently validate malformed Unicode,
cross-allocation input, preflighted output and snapshot resource
limits including empty environment behavior.

```sh
cargo run --locked --offline -- run fixtures/environment/environment-root.exe
cargo run --locked --offline -- aot fixtures/environment/environment-root.exe
mkdir -p target/environment-linked
cp fixtures/environment/environment-linked.exe fixtures/modules/wp-core.dll target/environment-linked/
cargo run --locked --offline -- link target/environment-linked/environment-linked.exe
cargo run --locked --offline -- link-aot target/environment-linked/environment-linked.exe
# Optional Linux host-only hybrid JIT of exact original fixtures.
cargo run --locked --offline --features llvm-jit -- jit fixtures/environment/environment-root.exe
cargo run --locked --offline --features llvm-jit -- link-jit target/environment-linked/environment-linked.exe
```

The standalone fixture exits 0 in 5,545 guest steps, with two threads,
9 environment-variable reads, 11 writes/removals, 2 snapshot creation
and 4 release requests, and 5 module filename queries. The linked
fixture exits 0 in 737 steps and four module filename queries.
Both have matching output, step totals and API counts across
interpreter, AOT and Linux hybrid LLVM JIT (358 and 25 native
arithmetic operations respectively).

These are original guest programs only. No Microsoft binaries or
host environment secrets are used. Real iPad execution, signing,
iPad JIT, protected hybrid load execution, system processes and GUI
are unverified or unimplemented.
