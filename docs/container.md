# Private Windows module staging (host CLI)

This experimental tool stages *selected* files from Windows installation media you
already own or are authorized to use. It does not download, redistribute, activate
or install Windows. It does not mount the image, execute code during import or
resolve dependencies automatically. Do not commit imported binaries, images or
manifests containing your private file information. Use a private directory outside
the checkout.

## Prerequisites

Use a trusted POSIX host with Python 3.9 or later and the Rust CLI built locally
with `cargo build --locked`. Windows image extraction also needs the separately
installed `wimlib-imagex` on PATH (locally tested with version 1.14.5). Tree imports
need no wimlib. The host-only importer is not wired into iPadOS, and does not need
privilege escalation, administrator access or a mount operation in normal use.

## Example

Select the image index and architecture yourself. The metadata inspector can
help identify an edition; it is not a signature or integrity validator. For ISO,
WIM and ESD inputs, compare the SHA-256 with a trusted known digest when available.
The following illustrates staging a separate entry file and DLLs into a new
directory whose parent already exists:

```sh
cargo build --locked
target/debug/winpad media /path/to/installation.iso

python3 scripts/container.py import /path/to/installation.iso \
  /path/to/private-winpad-modules \
  --index 1 --entry explorer.exe \
  --dll ntdll.dll --dll kernel32.dll \
  --winpad target/debug/winpad
python3 scripts/container.py verify /path/to/private-winpad-modules
```

This is an example of staging only, not a claim that explorer.exe or these DLLs
can be executed. Actual Windows applications need many unsupported services,
imports, APIs and other resources. Explicitly add `--sha256 <trusted-hex-digest>`
to the import command if you have an independently obtained digest for the
selected input file. A standalone WIM or ESD uses the same syntax, without
`--winpad`.

For a previously extracted Windows tree, pass the volume root containing the
Windows directory and omit `--index` and `--winpad`:

```sh
python3 scripts/container.py import /path/to/extracted-volume \
  /path/to/private-winpad-modules --entry explorer.exe --dll ntdll.dll
```

The importer uses fixed paths: `Windows/<entry.exe>` and
`Windows/System32/<name.dll>`. Names match case-insensitively and are normalized
to lowercase at staging. It accepts one entry EXE and up to 32 explicitly named
DLLs, limited to 32 MiB per file and 256 MiB in aggregate. It rejects unsafe
filenames, links in tree inputs, empty files and existing output directories.
The output is flat and private (700 directory and 600 file modes with ordinary
umask), with a manifest of path/name/size/SHA-256 for each file. Partial outputs
from a failed import are cleaned up.

For an ISO-only unwrap, the CLI copies only the embedded installation stream to
a new path supplied by the host; it never overwrites an existing file:

```sh
target/debug/winpad unwrap /path/to/installation.iso /path/to/private-install.wim
```

The UDF reader supports a limited physical-partition subset with 2048-byte
sectors and a fixed `sources/install.wim` or `sources/install.esd` path. It does
not support split archives, metadata/VAT partitions, sparing maps, alternate
filesystem layouts or all UDF allocation formats. It streams the embedded archive
into a temporary private file during an ISO import and may therefore need
substantial free storage (media capped at 16 GiB). Unwrap alone checks recognizable
WIM magic and UDF descriptor geometry, not WIM signatures or all archive contents.
Wimlib handles extraction independently.

## Verification and limits

`verify` checks the staged file set, private modes, sizes and SHA-256 hashes
against the manifest. For an extracted tree, the reported source hash covers
only the canonical selected-file records, not the rest of the volume. For an
ISO, WIM or ESD it covers the entire selected source file. An optional expected
manifest SHA-256, saved separately at import, lets you verify the manifest itself:

```sh
python3 scripts/container.py verify /path/to/private-winpad-modules \
  --manifest-sha256 <trusted-hex-digest>
```

A manifest without a separately trusted digest is a consistency record, not proof
of origin; even a matching digest alone does not establish software authenticity.
The importer is intended for private, stable inputs and a trusted host toolchain;
it does not sandbox wimlib or protect against concurrent hostile modification
of local directories. It does not validate architecture or PE structure at import,
nor guarantee WinPad runtime compatibility.

## Offline tests

```sh
cargo build --locked
WINPAD_BIN="$PWD/target/debug/winpad" python3 tests/container_test.py
```

With wimlib on PATH, the tests capture original synthetic trees into a WIM and
solid ESD and wrap a WIM in a synthetic UDF ISO; no real Windows files are used.
Without wimlib or WINPAD_BIN, the corresponding optional tests are skipped.

### Optional low-disk ISO import (GNU/Linux)

The same `--iso-view PATH` helper described in [audit-media.md](audit-media.md)
can be passed to `scripts/container.py import` for an ISO. It stages only the
explicit files and manifest without copying the embedded WIM/ESD or changing
the source ISO. The normal importer limits and provenance check still apply.
