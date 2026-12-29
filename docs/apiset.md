# API-set v6 resolution

Windows separates the imported API contract from the DLL implementing it. An OS image supplies its own host mappings. See Microsoft’s [API set loader operation](https://learn.microsoft.com/en-us/windows/win32/apiindex/api-set-loader-operation). The v6 field layout is described in the [Windows Internals API-set definitions](https://github.com/zodiacon/WindowsInternals/blob/master/APISetMap/ApiSet.h).

## Inputs and lookup

`Schema::parse(&bytes)` reads a version 6 namespace, either directly or from a single `.apiset` section in a PE file. The PE path reads the section’s file offset, accounts for padding, and treats the DLL as a data container. It never invokes the DLL. Namespace offsets are relative to the beginning of the namespace.

`schema.resolve(contract, importer)` returns one lowercase host DLL filename. Pass the importing module’s simple filename or an empty string for the default. Contract names begin with `api-` or `ext-`. Matching ignores ASCII case and the contract’s optional `.dll` suffix. A matching importer entry takes precedence over the default. An explicitly empty host means unavailable, even if the default is populated. Missing contracts, ambiguous duplicates and unavailable hosts produce errors.

The resolver matches exact contract versions. It bounds-checks the optional hash table and indexes full names in memory. It does not emulate hash-prefix version selection, apply schema extensions or honor Windows-specific namespace flags. The caller remains responsible for locating approved guest DLLs, resolving exports and handling forwarded calls. Resolution itself performs no filesystem lookup.

## Original test data

Run `python3 scripts/apiset.py` to regenerate `fixtures/sample.apiset` from scratch. The namespace contains no Microsoft file data. Its alias is a parser test and does not require a corresponding DLL on disk.

| Contract | Importer | Host |
| --- | --- | --- |
| `api-winpad-test-l1-1-0.dll` | `client.exe` or default | `wp-forward.dll` |
| `api-winpad-test-l1-1-0.dll` | `wp-overridden.exe` | `wp-alias.dll` |

The guest module fixture requests `Answer`. The default DLL forwards that export to `wp-core.Compute`.

Run the independent checks from the repository root.

```sh
mkdir -p target
rustc --edition=2021 --test src/apiset.rs -o target/apiset-test
target/apiset-test
```

## Bounds and coverage

Inputs are limited to 64 MiB, with at most 96 PE sections. A namespace can span up to 8 MiB and hold at most 16,384 contracts and 32,768 host records in total. Repeated string references count separately against an 8 MiB decoding budget. Module names are ASCII identifiers encoded as UTF-16LE, up to 255 characters each. Separators, device names, path traversal, embedded NULs and unsupported encodings are rejected.

Tests cover both synthetic container forms, importer overrides, unavailable entries, invalid table and name ranges, duplicate records and truncation. Compatibility with a specific Windows 11 ARM64 installation remains unverified.
