# Static dependency inventory

Use `winpad inventory FILE [SCHEMA]` to inspect an authorized, locally
available PE32+ executable and DLLs in its supplied module store. For a
startup-focused view use `winpad inventory-eager FILE [SCHEMA]`. Nothing
is executed or installed. The optional schema is an API-set v6 namespace
(either raw or in a PE `.apiset` section). Well-formed driver targets
(`.sys`, `.drv`) remain unsupported for user-space loading, but do not
invalidate unrelated mappings. Exact names are preferred; for a versioned
contract with the expected stored hash prefix, an older final revision may
resolve through the newer mapping from the supplied schema. Newer revisions,
different levels, or ambiguous prefixes remain unsupported rather than
guessed. For context see Microsoft's
[API set contract overview](https://learn.microsoft.com/windows/win32/apiindex/windows-apisets)
and [loader operation](https://learn.microsoft.com/windows/win32/apiindex/api-set-loader-operation).

Where delay metadata is present, the [bounded delay-layout diagnostic](delay.md)
checks its preferred-base table profile without loading or resolving the
guest helper, and reports incompatible layouts separately. Service edges
indicate existing bounded WinPad API implementations, not complete Win32
semantics. The report lists the successfully parsed modules and their machine type,
DLL flag, process-attach initialization requirement, import count, export-table key count, static loader limitations,
the bounded read-only [load-configuration summary](load-config.md)
where present, and the dependency edges seen while inspecting the root and
discovered modules. Edges show original imports, contract host resolution, WinPad
service implementations, named/ordinal guest exports, forwarded exports,
missing modules and missing exports, malformed dependencies, unknown API
contracts, and cycles/depth limits. An unavailable module does not prevent
inspection of other reachable dependencies.

This inventory follows imported symbols and only the forwarded export
chains reached by those imports. It does not load DLLs merely because an
unused export could forward into them. Delay-load imports reported by the
metadata parser are included by default; they also remain a loader limitation.
Eager scope follows only ordinary import tables, while recording each module's
total/eager import count and delay metadata. It does not assert that any
particular delay-loaded path is safe to skip at runtime.
A resolved WinPad service is recorded as a service edge without requiring
a corresponding Windows system module from disk. Missing native services
are not assumed available simply because a DLL of that name exists.

The parser and inventory impose limits: 32 MiB per input module, 512 MiB
cumulative file bytes, 128 distinct module attempts including missing
files, 262,144 import/export metadata entries, 131,072 dependency edges and
32 forwarder hops. Exhausting a cumulative inventory limit produces a
partial report with `Truncated: true`; malformed root input returns an
error. Inputs above parser limits are reported unreadable. A caller must
confine module lookup to the authorized local store and bound file reads.
No host DLL loader, networking or execution backend participates.

"Complete" means no structural dependency/loader issue was reported
within these bounds, not that the program runs on Windows or WinPad:
metadata cannot prove instruction coverage, dynamic API use, initialization,
threading, ABI behavior, or operating system compatibility.

The original bundled client and two DLL fixtures exercise API-set
resolution, export forwarding, a guest DLL's own imports, WinPad service
resolution, partial availability, incorrect machine architecture and
cycles. The regression tests use original fixtures. A separate authorized,
SHA-256-verified Windows 11 ARM64 installation image has also been inspected
read-only; see [the real media check](explorer-check.md).
