# Nonexecuting host audit of private Windows media

The optional host CLI can follow static DLL imports, API-set mappings and
forwarded exports directly from caller-owned media. It never runs the entry EXE
or its DLLs. Unlike the explicitly selected permanent container importer in
[container.md](container.md), this tool stages named dependencies on demand in a
private temporary directory, removes them on completion or failure, and prints
the Rust inventory report. No Windows binaries are included or downloaded.

## Usage

Use a trusted POSIX host with Python 3.9+, the locally built WinPad CLI, and
`wimlib-imagex` on PATH for archive inputs. For example:

```sh
cargo build --locked
python3 scripts/audit-media.py /path/to/installation.iso \
  --index 1 --entry explorer.exe --winpad target/debug/winpad
```

Use media you are authorized to inspect. Supply `--sha256 <trusted-hex-digest>`
to compare the entire source ISO/WIM/ESD with an independently trusted hash.
The same command works for a standalone WIM or ESD. The default reads an ISO's
embedded image by copying it to temporary storage. On GNU/Linux with limited
workspace, optionally build the read-only helper against an already built,
trusted static release of wimlib **1.14.5**, configured without FUSE or NTFS-3G:

```sh
# Within your verified local wimlib 1.14.5 source:
./configure --without-fuse --without-ntfs-3g --disable-shared
make -j2
# Within WinPad:
scripts/build-iso-view.sh /path/to/wimlib-1.14.5
python3 scripts/audit-media.py /path/to/installation.iso \
  --index 1 --entry explorer.exe --winpad target/debug/winpad \
  --sha256 <trusted-digest> --iso-view target/iso-wim-view --max-dlls 128
```

The helper reads directly from the original ISO through the WinPad UDF extent
map, including non-contiguous ranges. This avoids staging a second installation
archive. Link-time internal wimlib read/size/seek wrappers apply only to the
selected read-only regular file in the private helper process. Source hashing
and unchanged-source checks remain in force. No privileged mount, FUSE,
preloading or modification of the ISO is needed. This is not a general archive
viewer: it supports the same bounded UDF profile, ordinary non-pipable
WIM/ESD, and literal Windows-root EXE and System32 DLL selections.

For a previously extracted
volume root containing Windows, omit `--index`:

```sh
python3 scripts/audit-media.py /path/to/volume \
  --entry explorer.exe --winpad target/debug/winpad
```

The EXE is selected from Windows and the optional API-set schema and requested
DLLs from Windows/System32. Lookup is literal and case-insensitive; the audit
does not traverse arbitrary subdirectories or follow links in a tree.
The source hash of an extracted tree is the canonical selected-file records
digest, not a checksum of the whole volume. It will depend on which files were
needed and available. There is no signature or authenticity assertion.

The audit first attempts the API-set schema, then uses the WinPad
`inventory-needs` machine-readable command to identify unique missing named
libraries. After staging newly discovered dependencies, it repeats until none
remain or the attempt limit is reached. Finally, `inventory` reports static
metadata, missing exports and loader limitations. An unavailable library is
reported, not substituted, and malformed inputs may be rejected outright.
Add `--eager-only` to trace only ordinary startup dependencies. The report
still lists delay-load metadata and other loader limitations, but the
staging loop does not request dependencies reached solely through delay
imports.

## Limits

- `--max-dlls N` is 1 to 128 and counts the API-set schema and each unique DLL
  lookup, even unavailable files. The default is 32; the larger opt-in budget
  applies only to ephemeral read-only inventory, not the permanent importer.
- Each staged file is limited to 32 MiB; total staged file data is capped at
  512 MiB for the ephemeral audit. Oversized optional dependencies are
  explicitly marked not staged, preserving the partial report; the entry
  executable must fit. Permanent container import retains its 256 MiB cap.
  The Rust inventory has separate bounded item and edge limits.
- Source ISO/WIM/ESD files are limited to 16 GiB. Ordinary ISO unwrapping creates one
  temporary embedded archive, so the host may need substantial free space;
  `--iso-view` avoids this copy on supported GNU/Linux hosts.
  The UDF limitations described in the container documentation also apply here.
- A POSIX alarm bounds the entire audit at 15 minutes, including source hashing,
  stage extraction and child processes; inventory subprocesses also have a
  60-second timeout. An extraction is independently capped at five minutes.
- The temporary directory is private, outside the source tree, and uses the
  normal host temporary-file location. Staged data is deleted on ordinary
  completion and handled errors; an abrupt process kill or host crash can
  leave temporary data behind.
- This is not a sandbox for external parsers, a general archive extractor, or
  protection against concurrent malicious modification of local files. Use
  trusted local tools and private stable media; no administrator privileges or
  mounting are required in ordinary operation.

Exit 0 means the static inventory completed without known structural issues,
not that the application can run. Exit 2 means a partial inventory; read the
missing modules, unsupported features and limit messages. Exit 1 means an
audit error such as a checksum mismatch, invalid input, exceeded file size
budget, or timeout.

## Offline verification

```sh
cargo build --locked
WINPAD_BIN="$PWD/target/debug/winpad" python3 -B tests/audit_media_test.py
```

The tests use only original project fixtures: a tiny synthetic executable,
two DLLs, and a synthetic API-set namespace, copied into a private Windows-style
tree. With wimlib on PATH they also capture a WIM and solid ESD and put a WIM
inside a synthesized UDF ISO. Tests cover missing dependencies and schema,
lookup cap, checksums and index selection, filename validation, oversized
inputs, and temporary cleanup. These tests use original fixtures; see
[the real-media check](explorer-check.md) for separately verified installation
metadata.

## Regression checks for the optional viewer

With the trusted static wimlib helper built, include its absolute path while
running the host suite:

```sh
PATH=/path/to/wimlib-1.14.5:$PATH \
WINPAD_BIN="$PWD/target/debug/winpad" \
ISO_VIEW_BIN="$PWD/target/iso-wim-view" python3 tests/container_test.py
PATH=/path/to/wimlib-1.14.5:$PATH \
WINPAD_BIN="$PWD/target/debug/winpad" \
ISO_VIEW_BIN="$PWD/target/iso-wim-view" python3 tests/audit_media_test.py
```

Tests use original WinPad fixtures inside synthetic fragmented UDF with both
ordinary WIM and solid ESD. They compare exact file hashes and reject invalid
or overlapping view ranges and disallowed paths.
