//! Read-only installation metadata plus explicit host-side UDF stream copying.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

type Res<T> = Result<T, String>;
const MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
const MAX_METADATA: u64 = 2 << 20;
const BLOCK: u64 = 2048;

fn word(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn dword(b: &[u8], i: usize) -> u64 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as u64
}
fn qword(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

// Each pair denotes an absolute byte offset and length in the host file.
// The logical file can cross non-contiguous UDF extents.
struct Stream {
    extents: Vec<(u64, u64)>,
    len: u64,
}

impl Stream {
    fn single(start: u64, len: u64) -> Self {
        Self {
            extents: vec![(start, len)],
            len,
        }
    }

    fn read(&self, file: &mut (impl Read + Seek), mut pos: u64, len: u64) -> Res<Vec<u8>> {
        if len > MAX_METADATA || pos > self.len || len > self.len - pos {
            return Err("metadata outside file or exceeds 2 MiB".into());
        }
        let mut out = vec![0; len as usize];
        let mut left = out.as_mut_slice();
        for &(start, n) in &self.extents {
            if pos >= n {
                pos -= n;
                continue;
            }
            let count = (n - pos).min(left.len() as u64) as usize;
            file.seek(SeekFrom::Start(start + pos))
                .map_err(|e| e.to_string())?;
            file.read_exact(&mut left[..count])
                .map_err(|e| e.to_string())?;
            left = &mut left[count..];
            if left.is_empty() {
                return Ok(out);
            }
            pos = 0;
        }
        Err("incomplete file extents".into())
    }
}

/// Inspect a local WIM, ESD or supported UDF installation ISO.
pub fn inspect(path: &Path) -> Res<String> {
    if !path.is_file() {
        return Err("select a regular media file".into());
    }
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("media must be a regular file".into());
    }
    examine(&mut f, meta.len())
}

/// Absolute physical ranges in logical WIM order, for a separately built,
/// read-only host archive viewer. Do not expose filesystem paths from the ISO.
pub fn iso_extents(source: &Path) -> Res<String> {
    let mut f = File::open(source).map_err(|e| e.to_string())?;
    let info = f.metadata().map_err(|e| e.to_string())?;
    if !info.is_file() || info.len() > 16 << 30 {
        return Err("expected regular ISO up to 16 GiB".into());
    }
    let (_, stream) = udf(&mut f, &Stream::single(0, info.len()))?;
    if stream.len > info.len() || stream.len > 16 << 30 || stream.read(&mut f, 0, 8)? != MAGIC {
        return Err("invalid embedded installation stream".into());
    }
    let mut ordered = stream.extents.clone();
    ordered.sort_unstable();
    if ordered.windows(2).any(|p| p[0].0 + p[0].1 > p[1].0) {
        return Err("overlapping UDF extents".into());
    }
    let mut out = String::new();
    for (offset, length) in stream.extents {
        use std::fmt::Write;
        writeln!(&mut out, "{offset}:{length}").map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Copy just the WIM/ESD stream selected by the bounded UDF reader. The
/// destination is supplied by the host, never by a directory entry on the ISO.
pub fn unwrap_iso(source: &Path, destination: &Path) -> Res<String> {
    if !source.is_file() {
        return Err("expected regular ISO".into());
    }
    let mut f = File::open(source).map_err(|e| e.to_string())?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > 16 << 30 {
        return Err("expected ISO up to 16 GiB".into());
    }
    let (origin, stream) = udf(&mut f, &Stream::single(0, meta.len()))?;
    if stream.len > meta.len() || stream.len > 16 << 30 || stream.read(&mut f, 0, 8)? != MAGIC {
        return Err("invalid embedded installation stream".into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(destination).map_err(|e| e.to_string())?;
    let result = stream
        .copy_to(&mut f, &mut out)
        .and_then(|()| out.sync_all().map_err(|e| e.to_string()));
    if let Err(e) = result {
        drop(out);
        let _ = std::fs::remove_file(destination);
        return Err(e);
    }
    Ok(format!("{origin}, {} bytes copied", stream.len))
}

impl Stream {
    fn copy_to(&self, input: &mut (impl Read + Seek), out: &mut impl std::io::Write) -> Res<()> {
        let mut pos = 0;
        while pos < self.len {
            let bytes = self.read(input, pos, (self.len - pos).min(MAX_METADATA))?;
            out.write_all(&bytes).map_err(|e| e.to_string())?;
            pos += bytes.len() as u64;
        }
        Ok(())
    }
}

fn examine(file: &mut (impl Read + Seek), len: u64) -> Res<String> {
    let disk = Stream::single(0, len);
    let (source, stream) = if disk.read(file, 0, 8)? == MAGIC {
        ("standalone", disk)
    } else {
        udf(file, &disk)?
    };
    let h = stream.read(file, 0, 208)?;
    if &h[..8] != MAGIC || dword(&h, 8) != 208 || !matches!(dword(&h, 12), 0x10d00 | 0xe00) {
        return Err("unsupported WIM/ESD header".into());
    }
    if word(&h, 40) != 1 || word(&h, 42) != 1 || dword(&h, 16) & 0x48 != 0 {
        return Err("split or unfinished WIM images are unsupported".into());
    }
    let count = dword(&h, 44);
    if !(1..=128).contains(&count) || dword(&h, 120) > count {
        return Err("invalid WIM image count or boot index".into());
    }
    let resource = |i: usize| -> Res<(u64, u64)> {
        let offset = qword(&h, i + 8);
        let stored = qword(&h, i) & 0x00ff_ffff_ffff_ffff;
        if stored == 0 || offset < 208 || offset > stream.len || stored > stream.len - offset {
            return Err("WIM resource out of bounds".into());
        }
        if i != 48 && (h[i + 7] & !2 != 0 || stored != qword(&h, i + 16)) {
            return Err("compressed or unsupported WIM metadata resource".into());
        }
        Ok((offset, stored))
    };
    let (lookup, n) = resource(48)?;
    let (xml, size) = resource(72)?;
    if (lookup < xml + size && xml < lookup + n) || size % 2 != 0 {
        return Err("overlapping WIM resources or odd XML length".into());
    }
    let integrity = if h[124..148].iter().all(|&b| b == 0) {
        "no integrity table"
    } else {
        let (at, len) = resource(124)?;
        if len < 12 || (at < xml + size && at + len > xml) || (at < lookup + n && at + len > lookup)
        {
            return Err("invalid WIM integrity range".into());
        }
        let info = stream.read(file, at, 12)?;
        let chunks = dword(&info, 4);
        let chunk_size = dword(&info, 8);
        if dword(&info, 0) != len
            || len != 12 + chunks * 20
            || chunk_size == 0
            || chunks != (lookup + n - 208).div_ceil(chunk_size)
        {
            return Err("invalid WIM integrity table geometry".into());
        }
        "integrity table layout checked, chunk hashes not verified"
    };
    let raw = stream.read(file, xml, size)?;
    let units: Vec<_> = raw.chunks_exact(2).map(|pair| word(pair, 0)).collect();
    let text = String::from_utf16(&units).map_err(|_| "invalid UTF-16LE WIM XML")?;
    let images = editions(&text, count as usize)?;
    Ok(format!(
        "{source} WIM/ESD · {count} image(s) · {integrity}\nUnverified metadata only\n{images}"
    ))
}

// A narrow grammar for WIM's element-only containers and plain text leaves.
// No external entities, DTDs, executable instructions, or recursive expansion.
fn editions(xml: &str, count: usize) -> Res<String> {
    let xml = xml
        .trim_start_matches('\u{feff}')
        .trim_end_matches('\0')
        .trim();
    let xml = if xml.starts_with("<?xml ") {
        xml.split_once("?>")
            .ok_or("invalid XML declaration")?
            .1
            .trim_start()
    } else {
        xml
    };
    let mut stack = Vec::new();
    let mut rows = Vec::new();
    let mut fields = [None; 4];
    let mut root = false;
    let mut leaf = false;
    if !xml.starts_with('<') || xml.contains('\0') {
        return Err("invalid WIM XML".into());
    }
    for (index, part) in xml[1..].split('<').enumerate() {
        if index >= 65536 {
            return Err("WIM XML tag limit exceeded".into());
        }
        let (tag, value) = part.split_once('>').ok_or("malformed WIM tag")?;
        let value = value.trim();
        if let Some(close) = tag.strip_prefix('/') {
            let close = close.trim_end();
            leaf = false;
            if stack.pop() != Some(close) || !value.is_empty() {
                return Err("mismatched WIM XML closing tag".into());
            }
            if close == "IMAGE" {
                let [name, edition, arch, build] = fields;
                let cpu = match arch {
                    Some("12") => "ARM64",
                    Some("9") => "x64",
                    Some("0") => "x86",
                    Some("5") => "ARM",
                    _ => "unknown architecture",
                };
                let name = name.unwrap_or("unnamed").replace("&amp;", "&");
                let edition = edition.unwrap_or("unknown edition");
                let build = build.unwrap_or("unknown");
                rows.push(format!(
                    "#{} {name:?} / {edition:?} / {cpu} / build {build}",
                    rows.len() + 1
                ));
                fields = [None; 4];
            }
            continue;
        }
        if leaf {
            return Err("mixed XML content in WIM".into());
        }
        let empty = tag.ends_with('/');
        let tag = tag.strip_suffix('/').unwrap_or(tag).trim_end();
        let (name, attrs) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        if stack.len() >= 32
            || name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            || (empty && !value.is_empty())
        {
            return Err("unsupported WIM XML element".into());
        }
        if stack.is_empty() {
            if root || name != "WIM" {
                return Err("invalid WIM XML root".into());
            }
            root = true;
        }
        if name == "IMAGE" {
            let index = attrs
                .trim()
                .strip_prefix("INDEX=\"")
                .and_then(|s| s.strip_suffix('"'))
                .and_then(|s| s.parse::<usize>().ok());
            if empty || stack != ["WIM"] || rows.len() >= count || index != Some(rows.len() + 1) {
                return Err("unexpected WIM image index".into());
            }
        } else if !attrs.is_empty() {
            return Err("unsupported WIM XML attributes".into());
        }
        leaf = !value.is_empty();
        if leaf && matches!(name, "WIM" | "IMAGE" | "WINDOWS" | "VERSION") {
            return Err("unexpected WIM container text".into());
        }
        stack.push(name);
        let field = match stack.as_slice() {
            ["WIM", "IMAGE", "NAME"] => Some(0),
            ["WIM", "IMAGE", "WINDOWS", "EDITIONID"] => Some(1),
            ["WIM", "IMAGE", "WINDOWS", "ARCH"] => Some(2),
            ["WIM", "IMAGE", "WINDOWS", "VERSION", "BUILD"] => Some(3),
            _ => None,
        };
        if let Some(i) = field {
            if value.len() > 256
                || fields[i].is_some()
                || value.is_empty()
                || (i >= 2 && value.parse::<u32>().is_err())
            {
                return Err("invalid or duplicate WIM image property".into());
            }
            fields[i] = Some(value);
        }
        if empty {
            stack.pop();
        }
    }
    if !stack.is_empty() || rows.len() != count {
        return Err("incomplete WIM image list".into());
    }
    Ok(rows.join("\n"))
}

// ECMA-167 descriptor tag checksum and descriptor body CRC-16.
fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn tag(data: &[u8], required: usize) -> Res<u16> {
    if data.len() < 16 {
        return Err("short UDF tag".into());
    }
    let end = 16 + word(data, 10) as usize;
    let checksum = data[..16]
        .iter()
        .fold(0u8, |a, &b| a.wrapping_add(b))
        .wrapping_sub(data[4]);
    if checksum != data[4]
        || end < required
        || end > data.len()
        || crc16(&data[16..end]) != word(data, 8)
    {
        return Err("UDF descriptor checksum, CRC or length mismatch".into());
    }
    Ok(word(data, 0))
}

fn icb(b: &[u8], p: usize) -> Res<u64> {
    if word(b, p + 8) != 0 || dword(b, p) == 0 || dword(b, p) >= 1 << 30 {
        return Err("unsupported UDF partition or extent".into());
    }
    Ok(dword(b, p + 4))
}

// Only one type-1 physical partition, no VAT, metadata partition or sparing map.
fn udf(file: &mut (impl Read + Seek), disk: &Stream) -> Res<(&'static str, Stream)> {
    if disk.len < 257 * BLOCK {
        return Err("expected WIM/ESD or a UDF installation ISO".into());
    }
    let anchor = disk.read(file, 256 * BLOCK, BLOCK)?;
    if tag(&anchor, 24)? != 2 {
        return Err("missing UDF anchor at sector 256".into());
    }
    let start = dword(&anchor, 20);
    let len = dword(&anchor, 16);
    if len % BLOCK != 0 || len > 256 * BLOCK {
        return Err("unsupported UDF descriptor sequence size".into());
    }
    let mut pd = None;
    let mut volume = None;
    for block in start..start + len / BLOCK {
        let b = disk.read(file, block * BLOCK, BLOCK)?;
        match tag(&b, 16)? {
            5 if pd.is_none() => {
                tag(&b, 196)?;
                let base = dword(&b, 188) * BLOCK;
                let size = dword(&b, 192) * BLOCK;
                if base > disk.len || size > disk.len - base {
                    return Err("UDF partition outside media".into());
                }
                pd = Some((word(&b, 22), base, Stream::single(base, size)));
            }
            6 if volume.is_none() => {
                tag(&b, 446)?;
                if dword(&b, 212) != BLOCK
                    || dword(&b, 264) != 6
                    || dword(&b, 268) != 1
                    || b[440..442] != [1, 6]
                {
                    return Err("expected one physical UDF partition and 2048-byte sectors".into());
                }
                volume = Some((word(&b, 444), icb(&b, 248)?));
            }
            8 => break,
            1 | 4 | 7 => (),
            _ => return Err("unsupported UDF descriptor sequence".into()),
        }
    }
    let (number, base, part) = pd.ok_or("missing UDF partition")?;
    let (mapped, fsd) = volume.ok_or("missing UDF logical volume")?;
    if mapped != number {
        return Err("inconsistent UDF partition map".into());
    }
    let fs = part.read(file, fsd * BLOCK, BLOCK)?;
    if tag(&fs, 416)? != 256 {
        return Err("invalid UDF file set".into());
    }
    let mut node = icb(&fs, 400)?;
    // Fixed path depth. Do not walk the entire ISO or follow links.
    for depth in 0..2 {
        let dir = entry(file, &part, base, node, 4)?;
        let contents = dir.read(file, 0, dir.len)?;
        let mut rest = contents.as_slice();
        let mut found = None;
        let mut entries = 0;
        while !rest.is_empty() {
            entries += 1;
            if entries > 16384 {
                return Err("UDF directory entry limit exceeded".into());
            }
            if rest.len() < 38 || word(rest, 0) != 257 {
                return Err("malformed UDF directory".into());
            }
            let offset = 38 + word(rest, 36) as usize;
            let end = offset + rest[19] as usize;
            let padded = (end + 3) & !3;
            let fid = rest.get(..padded).ok_or("truncated UDF identifier")?;
            rest = &rest[padded..];
            tag(fid, end)?;
            // Skip parent and deleted entries.
            if fid[18] & 12 != 0 {
                continue;
            }
            let id = &fid[offset..end];
            let name = match id.split_first() {
                Some((8, n)) if n.is_ascii() => String::from_utf8(n.to_vec()).unwrap(),
                Some((16, n)) if n.len() % 2 == 0 => String::from_utf16(
                    &n.chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect::<Vec<_>>(),
                )
                .unwrap_or_default(),
                _ => continue,
            };
            let path = match (depth, name.to_ascii_lowercase().as_str()) {
                (0, "sources") => "sources",
                (1, "install.wim") => "UDF sources/install.wim",
                (1, "install.esd") => "UDF sources/install.esd",
                _ => continue,
            };
            if found.replace((path, icb(fid, 20)?)).is_some() {
                return Err("ambiguous UDF installation path".into());
            }
        }
        let (path, next) = found.ok_or("UDF sources/install.wim or install.esd not found")?;
        if depth == 1 {
            return Ok((path, entry(file, &part, base, next, 5)?));
        }
        node = next;
    }
    Err("no installation image".into())
}

fn entry(
    file: &mut (impl Read + Seek),
    part: &Stream,
    base: u64,
    block: u64,
    kind: u8,
) -> Res<Stream> {
    let b = part.read(file, block * BLOCK, BLOCK)?;
    let header: usize = match word(&b, 0) {
        261 => 176,
        266 => 216,
        _ => return Err("unsupported UDF file entry".into()),
    };
    if b[27] != kind {
        return Err("expected a regular UDF file or directory".into());
    }
    let len = qword(&b, 56);
    let first = header
        .checked_add(dword(&b, header - 8) as usize)
        .ok_or("invalid UDF extended attribute length")?;
    let size = dword(&b, header - 4) as usize;
    if first > b.len() || size > b.len() - first || len == 0 {
        return Err("invalid UDF allocation descriptor bounds".into());
    }
    tag(&b, first + size)?;
    let width = match word(&b, 34) & 7 {
        0 => 8,
        1 => 16,
        3 if len == size as u64 => {
            return Ok(Stream::single(base + block * BLOCK + first as u64, len))
        }
        _ => return Err("unsupported UDF allocation format".into()),
    };
    if size % width != 0 {
        return Err("partial UDF allocation descriptor".into());
    }
    let mut extents = Vec::new();
    let mut total = 0;
    for ad in b[first..first + size].chunks_exact(width) {
        let n = dword(ad, 0);
        let offset = dword(ad, 4) * BLOCK;
        if (width == 16 && word(ad, 8) != 0)
            || n == 0
            || n >= 1 << 30
            || offset > part.len
            || n > part.len - offset
        {
            return Err("unsupported or invalid UDF extent".into());
        }
        extents.push((base + offset, n));
        total += n;
    }
    if total != len {
        return Err("inconsistent UDF file length".into());
    }
    Ok(Stream { extents, len })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn put(b: &mut [u8], p: usize, v: u32) {
        b[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn check(bytes: &[u8]) -> Res<String> {
        examine(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    // Header and table geometry only. No Windows payload or real digests.
    fn wim() -> Vec<u8> {
        let xml = concat!(
            "\u{feff}<WIM><IMAGE INDEX=\"1\"><NAME>Sample &amp; QA</NAME>",
            "<WINDOWS><ARCH>12</ARCH><EDITIONID>Sample</EDITIONID>",
            "<VERSION><BUILD>22222</BUILD></VERSION></WINDOWS></IMAGE>",
            "<IMAGE INDEX=\"2\"><WINDOWS><ARCH>9</ARCH></WINDOWS></IMAGE></WIM>"
        );
        let text: Vec<_> = xml.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut b = vec![0; 290];
        b[..8].copy_from_slice(MAGIC);
        put(&mut b, 8, 208);
        put(&mut b, 12, 0x10d00);
        put(&mut b, 40, 0x10001);
        put(&mut b, 44, 2);
        for (p, off, len) in [(48, 208, 50), (72, 290, text.len() as u32), (124, 258, 32)] {
            put(&mut b, p, len);
            b[p + 7] = 2;
            put(&mut b, p + 8, off);
            put(&mut b, p + 16, len);
        }
        put(&mut b, 258, 32);
        put(&mut b, 262, 1);
        put(&mut b, 266, 4096);
        b.extend(text);
        b
    }

    #[test]
    fn inspect_standalone_wim_and_esd() {
        let mut b = wim();
        let report = check(&b).unwrap();
        for expected in [
            "Sample & QA",
            "ARM64",
            "build 22222",
            "x64",
            "hashes not verified",
        ] {
            assert!(report.contains(expected), "{report}");
        }
        put(&mut b, 12, 0xe00);
        b[124..148].fill(0);
        assert!(check(&b).unwrap().contains("no integrity table"));
    }

    #[test]
    fn reject_incomplete_resources_and_corrupt_geometry() {
        let original = wim();
        for n in 0..original.len() {
            assert!(check(&original[..n]).is_err());
        }
        for (p, v) in [
            (16, 64),
            (40, 0x20001),
            (44, 1),
            (44, 129),
            (56, 0),
            (80, 208),
            (84, u32::MAX),
            (88, 20),
            (262, 2),
            (266, 0),
        ] {
            let mut b = original.clone();
            put(&mut b, p, v);
            assert!(check(&b).is_err(), "field {p}");
        }
        let mut b = original;
        b[79] = 6;
        assert!(check(&b).is_err());
    }

    #[test]
    fn forbid_xml_directives_duplicates_and_unbounded_nesting() {
        for contents in [
            "<ARCH>12</ARCH><ARCH>9</ARCH>",
            "<ARCH>oops</ARCH>",
            "<!DOCTYPE test>",
            "<ARCH>12</VERSION>",
            &"<A>".repeat(33),
        ] {
            let xml =
                format!("<WIM><IMAGE INDEX=\"1\"><WINDOWS>{contents}</WINDOWS></IMAGE></WIM>");
            assert!(editions(&xml, 1).is_err());
        }
    }

    fn seal(b: &mut [u8], id: u16) {
        b[..2].copy_from_slice(&id.to_le_bytes());
        b[2] = 2;
        let crc = crc16(&b[16..]);
        let size = (b.len() - 16) as u16;
        b[8..10].copy_from_slice(&crc.to_le_bytes());
        b[10..12].copy_from_slice(&size.to_le_bytes());
        b[4] = 0;
        b[4] = b[..16].iter().fold(0u8, |a, &v| a.wrapping_add(v));
    }
    fn sector(disk: &mut [u8], block: usize) -> &mut [u8] {
        &mut disk[block * 2048..][..2048]
    }
    fn iso() -> Vec<u8> {
        let mut disk = vec![0; 300 * 2048];
        let a = sector(&mut disk, 256);
        put(a, 16, 3 * 2048);
        put(a, 20, 257);
        seal(a, 2);
        let p = sector(&mut disk, 257);
        put(p, 188, 270);
        put(p, 192, 30);
        seal(p, 5);
        let l = sector(&mut disk, 258);
        put(l, 212, 2048);
        put(l, 248, 2048);
        put(l, 264, 6);
        put(l, 268, 1);
        l[440..442].copy_from_slice(&[1, 6]);
        seal(l, 6);
        seal(sector(&mut disk, 259), 8);
        let fs = sector(&mut disk, 270);
        put(fs, 400, 2048);
        put(fs, 404, 1);
        seal(fs, 256);
        // Embedded directories using both CS0 character widths.
        for (i, name) in [(1, "SOURCES"), (2, "install.esd")] {
            let b = sector(&mut disk, 270 + i);
            b[27] = 4;
            b[34] = 3;
            let mut text = vec![if i == 1 { 8 } else { 16 }];
            for c in name.bytes() {
                if i == 2 {
                    text.push(0);
                }
                text.push(c);
            }
            let len = (38 + text.len() + 3) & !3;
            put(b, 56, len as u32);
            put(b, 172, len as u32);
            let fid = &mut b[176..176 + len];
            fid[19] = text.len() as u8;
            put(fid, 20, 2048);
            put(fid, 24, i as u32 + 1);
            fid[38..38 + text.len()].copy_from_slice(&text);
            seal(fid, 257);
            seal(b, 261);
        }
        // Fragmented file, with XML metadata in the second extent.
        let mut payload = wim();
        let tail = payload.split_off(290);
        payload.resize(2048, 0);
        put(&mut payload, 80, 2048);
        let b = sector(&mut disk, 273);
        b[27] = 5;
        put(b, 56, 2048 + tail.len() as u32);
        put(b, 172, 16);
        put(b, 176, 2048);
        put(b, 180, 8);
        put(b, 184, tail.len() as u32);
        put(b, 188, 11);
        seal(b, 261);
        sector(&mut disk, 278).copy_from_slice(&payload);
        sector(&mut disk, 281)[..tail.len()].copy_from_slice(&tail);
        disk
    }

    #[test]
    fn cap_large_reads_and_follow_partial_extents() {
        let mut data = Cursor::new(b"123456789abcdef");
        let stream = Stream {
            extents: vec![(9, 4), (1, 5)],
            len: 9,
        };
        assert_eq!(stream.read(&mut data, 2, 5).unwrap(), b"cd234");
        assert!(stream.read(&mut data, u64::MAX, 8).is_err());
        assert!(Stream::single(0, u64::MAX)
            .read(&mut data, 0, MAX_METADATA + 1)
            .is_err());
        let many = "<WIM>".to_owned() + &"<A/>".repeat(65536) + "</WIM>";
        assert!(editions(&many, 1).unwrap_err().contains("tag limit"));
    }

    #[test]
    fn read_udf_install_metadata_and_reject_corruption() {
        assert_eq!(crc16(b"123456789"), 0x31c3);
        let mut disk = iso();
        let report = check(&disk).unwrap();
        assert!(report.contains("UDF sources/install.esd"));
        assert!(report.contains("ARM64"));
        let entry = sector(&mut disk, 273);
        put(entry, 188, 31);
        seal(entry, 261);
        assert!(check(&disk).unwrap_err().contains("extent"));
        sector(&mut disk, 256)[40] ^= 1;
        assert!(check(&disk).unwrap_err().contains("CRC"));
    }
}
