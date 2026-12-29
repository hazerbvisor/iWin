//! Synthetic, process-local command line and environment state.
//! No host environment, host paths, OS process objects or host pointers.
//! Read-only UTF-16LE command line and snapshot buffers use reserved guest
//! integer addresses, separate from images, virtual memory, heap and TEBs.
//!
//! Microsoft documentation:
//! https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-getcommandlinew
//! https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-getenvironmentvariablew
//! https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-setenvironmentvariablew
//! https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-getenvironmentstringsw
//! https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-freeenvironmentstringsw
//! https://learn.microsoft.com/windows/win32/procthread/changing-environment-variables

use std::{collections::BTreeMap, fmt};

pub(crate) const BASE: u64 = 0x7090_0000_0000;
pub(crate) const STRIDE: u64 = 65536;
const MAX_SNAPSHOT_IDS: usize = 16;
const MAX_ACTIVE_SNAPSHOTS: usize = 8;
pub(crate) const END: u64 = BASE + STRIDE * (MAX_SNAPSHOT_IDS as u64 + 1);
const MAX_VARIABLES: usize = 128;
pub(crate) const MAX_NAME_UNITS: usize = 255;
pub(crate) const MAX_VALUE_UNITS: usize = 4096;
const MAX_BLOCK_UNITS: usize = 32768;

const DEFAULT_COMMAND_LINE: &str = r"C:\WinPad\main.exe";
const SYNTHETIC_PREFIX: &str = r"C:\WinPad\";
const DEFAULTS: &[(&str, &str)] = &[
    ("ComSpec", r"C:\Windows\System32\cmd.exe"),
    ("PATH", r"C:\Windows\System32;C:\Windows"),
    ("SystemDrive", "C:"),
    ("SystemRoot", r"C:\Windows"),
    ("TEMP", r"C:\Temp"),
    ("TMP", r"C:\Temp"),
    ("WINDIR", r"C:\Windows"),
];

type Res<T> = Result<T, String>;
type EResult<T> = Result<T, EnvError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EnvError {
    InvalidParameter,
    InvalidAddress,
    NoMemory,
    NotFound,
}
impl EnvError {
    pub(crate) fn win32_code(&self) -> u32 {
        match self {
            Self::InvalidParameter => 87,
            Self::InvalidAddress => 487,
            Self::NoMemory => 8,
            Self::NotFound => 203,
        }
    }
}
impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameter => f.write_str("invalid guest environment parameter"),
            Self::InvalidAddress => f.write_str("invalid guest environment snapshot address"),
            Self::NoMemory => f.write_str("guest environment storage or snapshot bound exceeded"),
            Self::NotFound => f.write_str("guest environment variable not found"),
        }
    }
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A bounded comparison profile: ASCII A-Z/a-z compare identically, all
/// other UTF-16 code units compare exactly. Thus non-ASCII names are valid
/// and preserved, but native Windows full Unicode case-insensitivity is
/// not claimed. The key ordering produces locale-independent UTF-16 order.
fn name_key(name: &str) -> EResult<Vec<u16>> {
    if name.is_empty() || name.contains('\0') || name.contains('=') {
        return Err(EnvError::InvalidParameter);
    }
    let key = name
        .encode_utf16()
        .map(|u| {
            if (b'a' as u16..=b'z' as u16).contains(&u) {
                u - u16::from(b'a' - b'A')
            } else {
                u
            }
        })
        .take(MAX_NAME_UNITS + 1)
        .collect::<Vec<_>>();
    if key.len() > MAX_NAME_UNITS {
        return Err(EnvError::InvalidParameter);
    }
    Ok(key)
}

fn value_len(value: &str) -> EResult<usize> {
    if value.contains('\0') {
        return Err(EnvError::InvalidParameter);
    }
    let len = value.encode_utf16().take(MAX_VALUE_UNITS + 1).count();
    if len > MAX_VALUE_UNITS {
        return Err(EnvError::InvalidParameter);
    }
    Ok(len)
}

fn wide(units: &[u16], limit: usize) -> EResult<String> {
    if units.len() > limit || units.contains(&0) {
        return Err(EnvError::InvalidParameter);
    }
    String::from_utf16(units).map_err(|_| EnvError::InvalidParameter)
}

#[derive(Debug)]
struct Variable {
    name: String,
    value: String,
    /// UTF-16 units in Name=Value\0 (not the block's final terminator).
    units: usize,
}

pub(crate) struct ProcessEnv {
    command_line: Vec<u8>,
    command_line_set: bool,
    vars: BTreeMap<Vec<u16>, Variable>,
    units: usize,
    // Snapshot tokens are never reused during this process.
    snapshots: BTreeMap<u64, Vec<u8>>,
    next_id: usize,
}

impl Default for ProcessEnv {
    fn default() -> Self {
        let mut env = Self {
            command_line: utf16_bytes(DEFAULT_COMMAND_LINE),
            command_line_set: false,
            vars: BTreeMap::new(),
            units: 0,
            snapshots: BTreeMap::new(),
            next_id: 1,
        };
        for &(name, value) in DEFAULTS {
            env.set(name, Some(value))
                .expect("fixed synthetic environment defaults");
        }
        env
    }
}

/// Includes unallocated snapshot slots and freed tokens, avoiding fallback
/// into another guest memory resolver on an invalid/stale environment pointer.
pub(crate) fn in_env(address: u64) -> bool {
    (BASE..END).contains(&address)
}

impl ProcessEnv {
    pub(crate) fn command_line(&self) -> u64 {
        BASE
    }

    /// Called once during guest process setup, before first guest execution.
    /// The only accepted path form is a simple executable filename under
    /// the fixed synthetic C:\WinPad directory; never resolve host paths.
    pub(crate) fn set_command_line(&mut self, path: &str) -> Res<()> {
        if self.command_line_set {
            return Err("guest command line already initialized".into());
        }
        let name = path
            .strip_prefix(SYNTHETIC_PREFIX)
            .ok_or("guest command line must use the synthetic WinPad path")?;
        let upper = name.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or("");
        let device = matches!(stem, "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if name.is_empty()
            || name.len() > 255
            || device
            || !upper.ends_with(".EXE")
            || name.starts_with('.')
            || name.contains("..")
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err("invalid synthetic guest executable name".into());
        }
        self.command_line = utf16_bytes(path);
        self.command_line_set = true;
        Ok(())
    }

    pub(crate) fn get(&self, name: &str) -> EResult<Option<&str>> {
        Ok(self.vars.get(&name_key(name)?).map(|v| v.value.as_str()))
    }

    /// Add, replace or remove a process-local variable. A null/None value
    /// deletes, while an empty string is a real existing value. An absent
    /// deletion returns NotFound. Replacing via a different ASCII case
    /// preserves the first spelling, and all failures are transactional.
    pub(crate) fn set(&mut self, name: &str, value: Option<&str>) -> EResult<()> {
        let key = name_key(name)?;
        let Some(value) = value else {
            let old = self.vars.remove(&key).ok_or(EnvError::NotFound)?;
            self.units -= old.units;
            return Ok(());
        };
        let value_units = value_len(value)?;
        let old = self.vars.get(&key);
        if old.is_none() && self.vars.len() >= MAX_VARIABLES {
            return Err(EnvError::NoMemory);
        }
        let units = key.len() + value_units + 2;
        let next_units = self.units - old.map_or(0, |v| v.units) + units;
        // One final NUL; for an empty block strings() emits two NULs.
        if next_units + 1 > MAX_BLOCK_UNITS {
            return Err(EnvError::NoMemory);
        }
        let spelling = old.map_or(name, |v| v.name.as_str()).to_owned();
        self.vars.insert(
            key,
            Variable {
                name: spelling,
                value: value.to_owned(),
                units,
            },
        );
        self.units = next_units;
        Ok(())
    }

    /// UTF-16-facing convenience methods expect strings without NUL
    /// terminators. Malformed surrogate pairs and interior NULs are rejected.
    pub(crate) fn get_wide(&self, name: &[u16]) -> EResult<Option<Vec<u16>>> {
        let name = wide(name, MAX_NAME_UNITS)?;
        self.get(&name)
            .map(|v| v.map(|s| s.encode_utf16().collect()))
    }

    pub(crate) fn set_wide(&mut self, name: &[u16], value: Option<&[u16]>) -> EResult<()> {
        let name = wide(name, MAX_NAME_UNITS)?;
        let value = value.map(|s| wide(s, MAX_VALUE_UNITS)).transpose()?;
        self.set(&name, value.as_deref())
    }

    /// A new immutable UTF-16LE snapshot. Current map is sorted by its
    /// case-folded UTF-16 name key, and each Name=Value is NUL-terminated.
    /// Empty or nonempty blocks always have the final double NUL.
    pub(crate) fn strings(&mut self) -> EResult<u64> {
        if self.next_id > MAX_SNAPSHOT_IDS || self.snapshots.len() >= MAX_ACTIVE_SNAPSHOTS {
            return Err(EnvError::NoMemory);
        }
        let expected_units = (self.units + 1).max(2);
        if expected_units > MAX_BLOCK_UNITS {
            return Err(EnvError::NoMemory);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected_units * 2)
            .map_err(|_| EnvError::NoMemory)?;
        for v in self.vars.values() {
            for u in v
                .name
                .encode_utf16()
                .chain(std::iter::once(u16::from(b'=')))
                .chain(v.value.encode_utf16())
                .chain(std::iter::once(0))
            {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
        }
        bytes.extend_from_slice(&[0, 0]);
        if self.vars.is_empty() {
            bytes.extend_from_slice(&[0, 0]);
        }
        debug_assert_eq!(bytes.len(), expected_units * 2);
        let address = BASE + self.next_id as u64 * STRIDE;
        self.snapshots.insert(address, bytes);
        self.next_id += 1;
        Ok(address)
    }

    /// Only the exact live snapshot token may be freed, once. The command
    /// line token, interior pointers, and stale/unknown tokens are invalid.
    pub(crate) fn free_strings(&mut self, address: u64) -> EResult<()> {
        self.snapshots
            .remove(&address)
            .map(|_| ())
            .ok_or(EnvError::InvalidAddress)
    }

    /// All bytes must remain within the same actual immutable string block;
    /// gaps and unallocated/freed tokens cannot be read. Zero-length reads
    /// still require an address inside a live block.
    pub(crate) fn bytes(&self, address: u64, n: usize) -> Res<&[u8]> {
        let fault = || format!("guest environment read access fault at {address:#x} ({n} bytes)");
        if !in_env(address) {
            return Err(fault());
        }
        let offset = address - BASE;
        let token = BASE + (offset / STRIDE) * STRIDE;
        let relative = (address - token) as usize;
        let bytes = if token == BASE {
            &self.command_line
        } else {
            self.snapshots.get(&token).ok_or_else(fault)?
        };
        if relative >= bytes.len() || n > bytes.len() - relative {
            return Err(fault());
        }
        Ok(&bytes[relative..relative + n])
    }

    pub(crate) fn validate_write(&self, address: u64, n: usize) -> Res<()> {
        Err(format!(
            "guest environment write fault: read-only arena at {address:#x} ({n} bytes)"
        ))
    }

    pub(crate) fn put(&mut self, address: u64, data: &[u8]) -> Res<()> {
        self.validate_write(address, data.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear(env: &mut ProcessEnv) {
        let names = env
            .vars
            .values()
            .map(|v| v.name.clone())
            .collect::<Vec<_>>();
        for name in names {
            env.set(&name, None).unwrap();
        }
        assert_eq!(env.units, 0);
    }

    fn decode(bytes: &[u8]) -> Vec<u16> {
        bytes
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect()
    }

    fn block_entries(env: &ProcessEnv, token: u64) -> Vec<String> {
        let bytes = &env.snapshots[&token];
        let units = decode(bytes);
        assert!(units.ends_with(&[0, 0]));
        units
            .split(|&u| u == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf16(s).unwrap())
            .collect()
    }

    #[test]
    fn fixed_default_command_line_and_one_time_synthetic_override() {
        let mut env = ProcessEnv::default();
        let ptr = env.command_line();
        assert_eq!(ptr, BASE);
        assert_eq!(
            env.bytes(ptr, utf16_bytes(DEFAULT_COMMAND_LINE).len())
                .unwrap(),
            utf16_bytes(DEFAULT_COMMAND_LINE)
        );
        for (name, value) in DEFAULTS {
            assert_eq!(env.get(&name.to_ascii_lowercase()).unwrap(), Some(*value));
        }
        for invalid in [
            r"C:\Users\Personal\host.exe",
            r"C:\WinPad\..\host.exe",
            r"C:\WinPad\dir/main.exe",
            r"C:\WinPad\NUL.exe",
            "C:\\WinPad\\foo.dll",
            "C:\\WinPad\\é.exe",
            "C:\\WinPad\\foo bar.exe",
        ] {
            assert!(env.set_command_line(invalid).is_err());
        }
        env.set_command_line(r"C:\WinPad\fixture.exe").unwrap();
        assert_eq!(env.command_line(), ptr);
        let expected = utf16_bytes(r"C:\WinPad\fixture.exe");
        assert_eq!(env.bytes(ptr, expected.len()).unwrap(), expected);
        assert!(env.set_command_line(r"C:\WinPad\again.exe").is_err());
        assert!(env.bytes(ptr + expected.len() as u64, 0).is_err());
        assert!(env.bytes(ptr + expected.len() as u64 - 1, 2).is_err());
        assert!(env.validate_write(ptr, 0).is_err());
        assert!(env.put(ptr, &[1]).is_err());
        assert_eq!(env.bytes(ptr, expected.len()).unwrap(), expected);
    }

    #[test]
    fn ascii_case_lookup_replace_empty_delete_and_unicode_values() {
        let mut env = ProcessEnv::default();
        env.set("MiXeD", Some("こんにちは=🌸")).unwrap();
        assert_eq!(env.get("mixed"), Ok(Some("こんにちは=🌸")));
        env.set("MIXED", Some("雪🍣")).unwrap();
        assert_eq!(
            env.get_wide(&"miXeD".encode_utf16().collect::<Vec<_>>())
                .unwrap(),
            Some("雪🍣".encode_utf16().collect())
        );
        env.set("é", Some("small")).unwrap();
        env.set("É", Some("capital")).unwrap();
        assert_eq!(env.get("é"), Ok(Some("small")));
        assert_eq!(env.get("É"), Ok(Some("capital")));
        env.set_wide(&"empty".encode_utf16().collect::<Vec<_>>(), Some(&[]))
            .unwrap();
        assert_eq!(env.get("EMPTY"), Ok(Some("")));
        let token = env.strings().unwrap();
        let entries = block_entries(&env, token);
        assert!(entries.contains(&"MiXeD=雪🍣".to_owned()));
        assert!(entries.contains(&"empty=".to_owned()));
        env.set("mIxEd", None).unwrap();
        assert_eq!(env.get("mixed"), Ok(None));
        assert_eq!(env.set("mixed", None), Err(EnvError::NotFound));
        assert_eq!(EnvError::NotFound.win32_code(), 203);
    }

    #[test]
    fn snapshot_sorted_utf16_and_stable_across_mutation() {
        let mut env = ProcessEnv::default();
        clear(&mut env);
        // Supplementary Unicode begins with surrogate U+D800 in UTF-16,
        // which sorts before BMP U+E000 (unlike scalar UTF-8 order).
        for (name, value) in [
            ("z", "3"),
            ("\u{e000}", "5"),
            ("a", "1"),
            ("\u{10000}", "4"),
            ("B", "2"),
        ] {
            env.set(name, Some(value)).unwrap();
        }
        let old = env.strings().unwrap();
        assert_eq!(old, BASE + STRIDE);
        let original = env.snapshots[&old].clone();
        assert_eq!(
            block_entries(&env, old),
            ["a=1", "B=2", "z=3", "\u{10000}=4", "\u{e000}=5"]
        );
        env.set("A", Some("changed")).unwrap();
        env.set("z", None).unwrap();
        env.set("new", Some("日本")).unwrap();
        let next = env.strings().unwrap();
        assert_eq!(next, BASE + 2 * STRIDE);
        assert_eq!(env.bytes(old, original.len()).unwrap(), original);
        assert_eq!(
            block_entries(&env, next),
            ["a=changed", "B=2", "new=日本", "\u{10000}=4", "\u{e000}=5"]
        );
        assert!(env.put(old + 2, &[9, 9]).is_err());
        assert!(env.bytes(old + original.len() as u64 - 1, 2).is_err());
        assert!(env.bytes(old + original.len() as u64, 0).is_err());
        assert!(env.free_strings(old + 2).is_err());
        assert!(env.free_strings(BASE).is_err());
        env.free_strings(old).unwrap();
        assert!(env.bytes(old, 1).is_err());
        assert!(env.free_strings(old).is_err());
        assert!(env.bytes(next, 1).is_ok());
        assert_eq!(env.strings().unwrap(), BASE + 3 * STRIDE);
    }

    #[test]
    fn empty_environment_has_exact_double_nul() {
        let mut env = ProcessEnv::default();
        clear(&mut env);
        let token = env.strings().unwrap();
        assert_eq!(env.bytes(token, 4).unwrap(), [0; 4]);
        assert!(env.bytes(token, 5).is_err());
    }

    #[test]
    fn malformed_names_values_utf16_and_count_bound_are_transactional() {
        let mut env = ProcessEnv::default();
        clear(&mut env);
        for invalid in [
            "",
            "A=B",
            "\0",
            "name\0suffix",
            &"x".repeat(MAX_NAME_UNITS + 1),
            &"😀".repeat(MAX_NAME_UNITS / 2 + 1),
        ] {
            assert_eq!(env.set(invalid, Some("v")), Err(EnvError::InvalidParameter));
            assert_eq!(env.get(invalid), Err(EnvError::InvalidParameter));
        }
        for invalid in [
            "v\0x",
            &"v".repeat(MAX_VALUE_UNITS + 1),
            &"😀".repeat(MAX_VALUE_UNITS / 2 + 1),
        ] {
            assert_eq!(
                env.set("valid", Some(invalid)),
                Err(EnvError::InvalidParameter)
            );
        }
        assert!(env.set_wide(&[0xd800], Some(&[65])).is_err());
        assert!(env.set_wide(&[65], Some(&[0xdc00])).is_err());
        assert!(env.set_wide(&[65, 0], Some(&[65])).is_err());
        assert!(env.get_wide(&[0xd800]).is_err());
        assert!(env.vars.is_empty());
        for i in 0..MAX_VARIABLES {
            env.set(&format!("Var{i:03}"), Some("ok")).unwrap();
        }
        let before = env.units;
        assert_eq!(env.set("extra", Some("v")), Err(EnvError::NoMemory));
        assert_eq!(env.units, before);
        assert_eq!(env.vars.len(), MAX_VARIABLES);
        env.set("VAR000", Some("changed")).unwrap();
        assert_eq!(env.vars.len(), MAX_VARIABLES);
        assert_eq!(env.get("Var000"), Ok(Some("changed")));
        env.set("var001", None).unwrap();
        env.set("extra", Some("v")).unwrap();
        assert_eq!(env.vars.len(), MAX_VARIABLES);
    }

    #[test]
    fn total_utf16_storage_and_snapshot_lifetime_bounds() {
        let mut env = ProcessEnv::default();
        clear(&mut env);
        for i in 0..7 {
            env.set(&format!("V{i}"), Some(&"x".repeat(MAX_VALUE_UNITS)))
                .unwrap();
        }
        let before = env.units;
        assert_eq!(
            env.set("too-big", Some(&"x".repeat(MAX_VALUE_UNITS))),
            Err(EnvError::NoMemory)
        );
        assert_eq!(env.units, before);
        assert_eq!(env.get("too-big"), Ok(None));
        // Fill the exact aggregate bound including the block's last NUL.
        let capacity = MAX_BLOCK_UNITS - 1 - before;
        let value = "y".repeat(capacity - "last".len() - 2);
        env.set("last", Some(&value)).unwrap();
        assert_eq!(env.units + 1, MAX_BLOCK_UNITS);
        let full = env.strings().unwrap();
        assert_eq!(
            env.bytes(full, STRIDE as usize).unwrap().len(),
            STRIDE as usize
        );
        assert!(env.bytes(full, STRIDE as usize + 1).is_err());
        env.free_strings(full).unwrap();

        // Failed active-cap creation must not consume an ID.
        let mut active = Vec::new();
        for i in 0..MAX_ACTIVE_SNAPSHOTS {
            let p = env.strings().unwrap();
            assert_eq!(p, BASE + (i as u64 + 2) * STRIDE);
            active.push(p);
        }
        assert_eq!(env.strings(), Err(EnvError::NoMemory));
        for p in active {
            env.free_strings(p).unwrap();
        }
        for id in MAX_ACTIVE_SNAPSHOTS + 2..=MAX_SNAPSHOT_IDS {
            let p = env.strings().unwrap();
            assert_eq!(p, BASE + id as u64 * STRIDE);
            env.free_strings(p).unwrap();
        }
        assert_eq!(env.strings(), Err(EnvError::NoMemory));
        assert!(env.snapshots.is_empty());
        assert!(in_env(BASE + STRIDE));
        assert!(in_env(END - 1));
        assert!(!in_env(END));
    }
}
