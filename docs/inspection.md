# Inspect installation metadata

Use a local file you obtained legitimately. The command reads the selected file without mounting it or writing to it.

```sh
cargo run --locked --offline -- media /path/to/Windows.iso
cargo run --locked --offline -- media /path/to/sources/install.wim
cargo run --locked --offline -- media /path/to/sources/install.esd
```

Each row gives the image index, name, edition ID, architecture and build reported in the XML. Missing properties are marked unknown or unnamed. ARM64 is the label for architecture code 12. No guest code runs. The reader neither extracts the Windows filesystem nor confirms that an edition will run.

## What the checks establish

The reader checks bounds and consistency of the WIM header, lookup and XML resource ranges, image indexes and count. If there is an integrity table, it checks the table size and chunk count against its declared coverage. **It does not verify the stored chunk hashes, payload, publisher or authenticity.** Metadata can be forged. Use the [separate SHA-256 workflow](media.md) to compare an ISO with the expected digest from Microsoft.

For UDF, the reader checks tag checksums, descriptor body CRCs and extent bounds on the path it follows. It reads only the root directory and `sources`, looking for one `install.wim` or `install.esd`. Multiple matches fail. It supports short and long recorded extents, including fragmented files, and embedded file data.

## Compatibility and budgets

- Single-part WIM versions `0x10d00` and `0xe00` with plain UTF-16LE XML. The image data may itself be compressed. Encrypted or compressed XML, split images and custom XML dialects are unsupported.
- The XML reader accepts a narrow subset with uppercase WIM field names and sequential double-quoted image indexes. It does not resolve external entities or process DTDs.
- Up to 128 images, 2 MiB XML, 65,536 tags, 32 nested elements and 256 UTF-8 bytes per reported property.
- UDF requires 2,048-byte sectors, an anchor at sector 256, at most 256 main descriptor sectors and a single type-1 physical partition. Each directory has a 2 MiB and 16,384-entry limit. Allocation descriptors must fit in the file entry sector. No ISO 9660 fallback, sparing, virtual partitions, continuation extents or link traversal. For other layouts, supply a standalone installation file.

Run `cargo test --locked --offline media::tests` for the synthetic tests. They construct metadata in memory, including a fragmented UDF example, with no Windows files. Validation against genuine installation media remains outstanding.

Format references include the [WIM header layout](https://github.com/ebiggers/wimlib/blob/master/include/wimlib/header.h), [WIM resource layout](https://github.com/ebiggers/wimlib/blob/master/include/wimlib/resource.h), [integrity table](https://github.com/ebiggers/wimlib/blob/master/src/integrity.c) and [ECMA-167](https://ecma-international.org/publications-and-standards/standards/ecma-167/).
