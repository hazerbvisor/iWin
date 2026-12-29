//! Read-only API-set v6 namespaces. All offsets in the namespace refer to
//! its first byte, never to the beginning of the containing PE file.
use std::collections::BTreeMap;

type Res<T> = Result<T, String>;
const HEADER: usize = 28;
const MAX_MAP: usize = 8 << 20;
const MAX_CONTRACTS: usize = 16_384;
const MAX_VALUES: usize = 32_768;

#[derive(Clone, Debug)]
pub struct Schema {
    contracts: BTreeMap<String, Hosts>,
    // Only entries whose stored hash length confirms the version prefix are
    // eligible for conservative older-revision lookup.
    versions: BTreeMap<String, (u32, String)>,
}

// Empty importer selects the default. A present but empty host marks an
// unavailable mapping and is distinct from a missing importer override.
type Hosts = BTreeMap<String, Option<String>>;

fn span(bytes: &[u8], offset: usize, len: usize) -> Res<&[u8]> {
    bytes
        .get(offset..)
        .and_then(|b| b.get(..len))
        .ok_or_else(|| format!("API-set range outside input at {offset:#x}, length {len:#x}"))
}

fn u16_at(bytes: &[u8], offset: usize) -> Res<usize> {
    Ok(u16::from_le_bytes(span(bytes, offset, 2)?.try_into().unwrap()) as usize)
}

fn word(bytes: &[u8], offset: usize) -> Res<usize> {
    Ok(u32::from_le_bytes(span(bytes, offset, 4)?.try_into().unwrap()) as usize)
}

/// Only inspect the file layout. Never load or execute the schema DLL.
fn namespace(bytes: &[u8]) -> Res<&[u8]> {
    if bytes.len() > 64 << 20 {
        return Err("API-set input exceeds 64 MiB".into());
    }
    if !bytes.starts_with(b"MZ") {
        return Ok(bytes);
    }
    let pe = word(bytes, 0x3c)?;
    if pe < 64 || span(bytes, pe, 24)?[..4] != *b"PE\0\0" {
        return Err("invalid API-set PE signature".into());
    }
    let count = u16_at(bytes, pe + 6)?;
    let optional = u16_at(bytes, pe + 20)?;
    if !(1..=96).contains(&count)
        || !(96..=4096).contains(&optional)
        || !matches!(u16_at(bytes, pe + 24)?, 0x10b | 0x20b)
    {
        return Err("invalid API-set PE layout".into());
    }
    let table = pe + 24 + optional;
    let mut found = None;
    for section in span(bytes, table, count * 40)?.chunks_exact(40) {
        if &section[..8] != b".apiset\0" {
            continue;
        }
        let raw = word(section, 20)?;
        if found.is_some() || raw < table + count * 40 {
            return Err("duplicate or misplaced .apiset section".into());
        }
        let data = span(bytes, raw, word(section, 16)?)?;
        let size = word(section, 8)?;
        found = Some(if size == 0 {
            data
        } else {
            &data[..size.min(data.len())]
        });
    }
    found.ok_or_else(|| "missing .apiset section".into())
}

pub(crate) fn checked_name(name: &str) -> Res<String> {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err("invalid API-set module name".into());
    }
    let name = name.to_ascii_lowercase();
    let stem = name.split('.').next().unwrap();
    if matches!(stem, "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
    {
        return Err("reserved API-set module name".into());
    }
    Ok(name)
}

fn contract_key(name: &str) -> Res<String> {
    let name = checked_name(name)?;
    let key = name.strip_suffix(".dll").unwrap_or(&name);
    if key.len() <= 4 || !(key.starts_with("api-") || key.starts_with("ext-")) || key.contains('.')
    {
        return Err("invalid API-set contract name".into());
    }
    Ok(key.into())
}

fn revision(name: &str) -> Option<(&str, u32)> {
    let (prefix, last) = name.rsplit_once('-')?;
    let (family, middle) = prefix.rsplit_once('-')?;
    let (_, level) = family.rsplit_once('-')?;
    let decimal = |n: &str| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit());
    if !decimal(level.strip_prefix('l')?) || !decimal(middle) || !decimal(last) {
        return None;
    }
    Some((prefix, last.parse().ok()?))
}

pub(crate) fn host_name(name: &str) -> Res<String> {
    let mut name = checked_name(name)?;
    if !name.ends_with(".dll") {
        if name.contains('.') || name.len() > 251 {
            return Err("expected an API-set host DLL".into());
        }
        name.push_str(".dll");
    }
    Ok(name)
}

// The real namespace contains kernel-mode and legacy driver mappings as
// well as user-space DLLs. A well-formed unsupported target must not make
// unrelated contracts impossible to inspect. Never map or stage drivers.
fn schema_host_name(name: &str) -> Res<String> {
    let name = checked_name(name)?;
    if name.ends_with(".sys") || name.ends_with(".drv") {
        Ok(name)
    } else {
        host_name(&name)
    }
}

fn table(bytes: &[u8], start: usize, count: usize, stride: usize) -> Res<&[u8]> {
    if count == 0 {
        return Ok(&[]);
    }
    if start < HEADER || start % 4 != 0 {
        return Err("misplaced API-set table".into());
    }
    span(
        bytes,
        start,
        count.checked_mul(stride).ok_or("API-set table overflow")?,
    )
}

fn text(bytes: &[u8], offset: usize, len: usize, budget: &mut usize) -> Res<String> {
    if len == 0 {
        return Ok(String::new());
    }
    if offset < HEADER || offset % 2 != 0 || len % 2 != 0 || len > 510 {
        return Err("invalid API-set UTF-16 range".into());
    }
    *budget = budget
        .checked_sub(len)
        .ok_or("API-set string budget exceeded")?;
    let data = span(bytes, offset, len)?;
    // Only ASCII module identifiers are supported. Reject invalid or
    // non-ASCII UTF-16 rather than applying lossy Unicode substitutions.
    data.chunks_exact(2)
        .map(|pair| {
            if pair[1] != 0 || !pair[0].is_ascii() {
                Err("unsupported API-set UTF-16 name".into())
            } else {
                Ok(char::from(pair[0]))
            }
        })
        .collect()
}

impl Schema {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let input = namespace(bytes)?;
        if word(input, 0)? != 6 {
            return Err("only API-set namespace version 6 is supported".into());
        }
        let size = word(input, 4)?;
        if !(HEADER..=MAX_MAP).contains(&size) {
            return Err("invalid API-set namespace size".into());
        }
        let map = span(input, 0, size)?;
        let count = word(map, 12)?;
        if !(1..=MAX_CONTRACTS).contains(&count) {
            return Err("invalid API-set contract count".into());
        }
        let entries = table(map, word(map, 16)?, count, 24)?;
        // Check optional index bounds, but resolve by full strings ourselves.
        let hash_offset = word(map, 20)?;
        if hash_offset != 0 {
            for item in table(map, hash_offset, count, 8)?.chunks_exact(8) {
                if word(item, 4)? >= count {
                    return Err("API-set hash index out of bounds".into());
                }
            }
        }
        let mut contracts = BTreeMap::new();
        let mut versions = BTreeMap::new();
        let mut remaining = MAX_VALUES;
        let mut budget = MAX_MAP;
        for entry in entries.chunks_exact(24) {
            let name_len = word(entry, 8)?;
            let hashed_len = word(entry, 12)?;
            if hashed_len > name_len || hashed_len % 2 != 0 {
                return Err("invalid API-set hash prefix length".into());
            }
            let name = text(map, word(entry, 4)?, name_len, &mut budget)?;
            let key = contract_key(&name)?;
            let n = word(entry, 20)?;
            remaining = remaining
                .checked_sub(n)
                .ok_or("API-set host limit exceeded")?;
            let mut hosts = Hosts::new();
            for value in table(map, word(entry, 16)?, n, 20)?.chunks_exact(20) {
                let alias = text(map, word(value, 4)?, word(value, 8)?, &mut budget)?;
                let importer = if alias.is_empty() {
                    alias
                } else {
                    checked_name(&alias)?
                };
                let host = text(map, word(value, 12)?, word(value, 16)?, &mut budget)?;
                let target = if host.is_empty() {
                    None
                } else {
                    Some(schema_host_name(&host)?)
                };
                if hosts.insert(importer, target).is_some() {
                    return Err(format!("duplicate API-set importer for {key}"));
                }
            }
            if contracts.insert(key.clone(), hosts).is_some() {
                return Err(format!("duplicate API-set contract {key}"));
            }
            if let Some((prefix, version)) = revision(&key) {
                if hashed_len == prefix.len() * 2 {
                    if versions.insert(prefix.to_owned(), (version, key.clone())).is_some() {
                        return Err(format!("ambiguous API-set revision prefix {prefix}"));
                    }
                }
            }
        }
        Ok(Self { contracts, versions })
    }

    pub fn resolve(&self, contract: &str, importer: &str) -> Result<String, String> {
        let key = contract_key(contract)?;
        let parent = if importer.is_empty() {
            String::new()
        } else {
            checked_name(importer)?
        };
        let hosts = self.contracts.get(&key).or_else(|| {
            let (prefix, requested) = revision(&key)?;
            let (available, exact) = self.versions.get(prefix)?;
            // An older minor revision can use the schema's newer mapping.
            // Do not extrapolate to newer revisions or different levels.
            if requested > *available {
                return None;
            }
            self.contracts.get(exact)
        }).ok_or_else(|| format!("unknown API-set contract {key}"))?;
        let target = hosts
            .get(&parent)
            .or_else(|| hosts.get(""))
            .and_then(Option::as_ref)
            .ok_or_else(|| format!("no available API-set host for {key} imported by {parent}"))?;
        if !target.ends_with(".dll") {
            return Err(format!("unsupported non-DLL API-set host {target} for {key}"));
        }
        Ok(target.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = include_bytes!("../fixtures/sample.apiset");
    const CONTRACT: &str = "api-winpad-test-l1-1-0";
    const ALIAS: &str = "wp-overridden.exe";
    const SECTION: usize = 0x80 + 24 + 240;

    fn set(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    // Minimal data container. Include file padding and use different raw
    // and virtual section offsets to catch offset-space confusion.
    fn wrapper() -> Vec<u8> {
        let mut file = vec![0; 1024];
        file[..2].copy_from_slice(b"MZ");
        set(&mut file, 0x3c, 0x80);
        file[0x80..0x84].copy_from_slice(b"PE\0\0");
        set(&mut file, 0x84, 0x0001_aa64);
        set(&mut file, 0x94, 0x2002_00f0);
        set(&mut file, 0x98, 0x20b);
        file[SECTION..SECTION + 8].copy_from_slice(b".apiset\0");
        set(&mut file, SECTION + 8, SAMPLE.len() as u32);
        set(&mut file, SECTION + 12, 0x1000);
        set(&mut file, SECTION + 16, 512);
        set(&mut file, SECTION + 20, 512);
        file[512..512 + SAMPLE.len()].copy_from_slice(SAMPLE);
        file
    }

    #[test]
    fn default_and_importer_override_in_raw_and_pe() {
        for bytes in [SAMPLE, &wrapper()] {
            let schema = Schema::parse(bytes).unwrap();
            assert_eq!(schema.resolve(CONTRACT, "").unwrap(), "wp-forward.dll");
            assert_eq!(
                schema
                    .resolve("API-WinPad-Test-L1-1-0.DLL", "Client.dll")
                    .unwrap(),
                "wp-forward.dll"
            );
            assert_eq!(
                schema.resolve(CONTRACT, "WP-Overridden.exe").unwrap(),
                "wp-alias.dll"
            );
            assert!(schema.resolve("api-winpad-test-l1-1-1", ALIAS).is_err());
        }
    }

    #[test]
    fn exact_alias_can_disable_a_default_and_vice_versa() {
        let mut map = SAMPLE.to_vec();
        set(&mut map, 80 + 16, 0);
        let schema = Schema::parse(&map).unwrap();
        assert!(schema.resolve(CONTRACT, ALIAS).is_err());
        assert_eq!(
            schema.resolve(CONTRACT, "other.exe").unwrap(),
            "wp-forward.dll"
        );

        let mut map = SAMPLE.to_vec();
        set(&mut map, 60 + 16, 0);
        let schema = Schema::parse(&map).unwrap();
        assert_eq!(schema.resolve(CONTRACT, ALIAS).unwrap(), "wp-alias.dll");
        assert!(schema.resolve(CONTRACT, "other.exe").is_err());
    }

    #[test]
    fn no_default_never_uses_an_unrelated_override() {
        let mut map = SAMPLE.to_vec();
        set(&mut map, 28 + 16, 80);
        set(&mut map, 28 + 20, 1);
        let schema = Schema::parse(&map).unwrap();
        assert_eq!(schema.resolve(CONTRACT, ALIAS).unwrap(), "wp-alias.dll");
        assert!(schema.resolve(CONTRACT, "other.exe").is_err());
        assert!(schema.resolve(CONTRACT, "").is_err());
    }

    #[test]
    fn unsafe_names_and_non_ascii_utf16_rejected() {
        let schema = Schema::parse(SAMPLE).unwrap();
        for name in [
            "..",
            "../test.dll",
            "x\\y",
            "x:y",
            "con.dll",
            "lpt9",
            "a\0.dll",
            "x..dll",
            "a.dll ",
            ".dll",
        ] {
            assert!(schema.resolve(CONTRACT, name).is_err(), "{name:?}");
            assert!(host_name(name).is_err(), "{name:?}");
        }
        assert_eq!(host_name("Wp-Forward").unwrap(), "wp-forward.dll");
        assert_eq!(contract_key("EXT-WP-test.DLL").unwrap(), "ext-wp-test");
        for pointer in [32, 72, 84, 92] {
            for bad in [0u16, 47, 92, 0xd800] {
                let mut map = SAMPLE.to_vec();
                let start = word(&map, pointer).unwrap();
                map[start..start + 2].copy_from_slice(&bad.to_le_bytes());
                assert!(Schema::parse(&map).is_err());
            }
        }
    }

    #[test]
    fn older_revisions_resolve_only_with_confirmed_prefix() {
        let mut map = SAMPLE.to_vec();
        let start = word(&map, 32).unwrap();
        let length = word(&map, 36).unwrap();
        map[start + length - 2..start + length].copy_from_slice(&(b'4' as u16).to_le_bytes());
        let schema = Schema::parse(&map).unwrap();
        for older in ["api-winpad-test-l1-1-0", "api-winpad-test-l1-1-3.dll",
                      "API-WINPAD-TEST-L1-1-4.DLL"] {
            assert_eq!(schema.resolve(older, "").unwrap(), "wp-forward.dll");
            assert_eq!(schema.resolve(older, ALIAS).unwrap(), "wp-alias.dll");
        }
        for unknown in ["api-winpad-test-l1-1-5", "api-winpad-test-l1-2-0",
                        "api-winpad-test-l2-1-0", "api-winpad-test-l1-1-x"] {
            assert!(schema.resolve(unknown, "").is_err());
        }
        // Do not infer a family without the matching namespace hash length.
        set(&mut map, 40, 0);
        let schema = Schema::parse(&map).unwrap();
        assert!(schema.resolve(CONTRACT, "").is_err());
        assert_eq!(schema.resolve("api-winpad-test-l1-1-4", "").unwrap(), "wp-forward.dll");
    }

    #[test]
    fn driver_mappings_do_not_break_unrelated_user_mode_contracts() {
        for suffix in ["sys", "drv"] {
            let mut map = SAMPLE.to_vec();
            let start = word(&map, 92).unwrap();
            let size = word(&map, 96).unwrap();
            let bytes: Vec<_> = suffix.encode_utf16().flat_map(u16::to_le_bytes).collect();
            map[start + size - 6..start + size].copy_from_slice(&bytes);
            let schema = Schema::parse(&map).unwrap();
            assert_eq!(schema.resolve(CONTRACT, "").unwrap(), "wp-forward.dll");
            assert!(schema.resolve(CONTRACT, ALIAS).unwrap_err().contains("unsupported non-DLL"));
            assert!(host_name(&format!("wp-alias.{suffix}")).is_err());
        }
    }

    #[test]
    fn bounds_and_duplicate_entries_rejected() {
        for end in 0..SAMPLE.len() {
            assert!(Schema::parse(&SAMPLE[..end]).is_err());
        }
        for (at, value) in [
            (0, 4),
            (4, 128),
            (4, u32::MAX),
            (12, 16385),
            (16, 4),
            (20, 2048),
            (56, 1),
            (32, u32::MAX),
            (36, 3),
            (40, 512),
            (44, u32::MAX),
            (48, 32769),
            (72, 228),
            (76, 513),
            (88, 0),
        ] {
            let mut map = SAMPLE.to_vec();
            set(&mut map, at, value);
            assert!(Schema::parse(&map).is_err(), "at {at} value {value}");
        }
        // Move the contract array to the end and duplicate its entry.
        let mut map = SAMPLE.to_vec();
        map.extend_from_slice(&[0, 0]);
        set(&mut map, 12, 2);
        set(&mut map, 16, 232);
        set(&mut map, 20, 0);
        map.extend_from_slice(&SAMPLE[28..52]);
        map.extend_from_slice(&SAMPLE[28..52]);
        set(&mut map, 4, 280);
        assert!(Schema::parse(&map)
            .unwrap_err()
            .contains("duplicate API-set contract"));
    }

    #[test]
    fn bad_pe_envelopes_rejected() {
        let file = wrapper();
        for end in 0..file.len() {
            assert!(Schema::parse(&file[..end]).is_err());
        }
        for (at, value) in [
            (0x3c, u32::MAX),
            (0x80, 0),
            (0x98, 0),
            (SECTION, 0),
            (SECTION + 8, 120),
            (SECTION + 16, u32::MAX),
            (SECTION + 20, 128),
        ] {
            let mut bad = file.clone();
            set(&mut bad, at, value);
            assert!(Schema::parse(&bad).is_err());
        }
        let mut bad = file.clone();
        set(&mut bad, 0x84, 0x0002_aa64);
        bad.copy_within(SECTION..SECTION + 40, SECTION + 40);
        assert!(Schema::parse(&bad).unwrap_err().contains("duplicate"));
    }
}
