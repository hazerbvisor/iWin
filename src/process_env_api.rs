//! Unicode guest process environment and synthetic path services. All
//! returned pointers identify immutable process-local guest storage.
//! No native process environment, current directory, or file paths.
use crate::{
    memory::Memory,
    process_env::{EnvError, MAX_NAME_UNITS, MAX_VALUE_UNITS},
    Res,
};

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOACCESS: u32 = 998;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const CURRENT_DIRECTORY: &str = "C:\\WinPad";
const WINDOWS_DIRECTORY: &str = "C:\\Windows";
const SYSTEM_DIRECTORY: &str = "C:\\Windows\\System32";

fn fail(last_error: &mut u32, code: u32) -> Res<u64> {
    *last_error = code;
    Ok(0)
}

fn env_failure(last_error: &mut u32, error: EnvError) -> Res<u64> {
    fail(last_error, error.win32_code())
}

/// Strict valid UTF-16; every prefix including the terminator must fit
/// one permitted guest range, not silently span adjacent heap blocks.
/// Length bounds exclude the final NUL.
fn read_wide(mem: &Memory, ptr: u64, max: usize) -> Result<Vec<u16>, u32> {
    if ptr == 0 || ptr % 2 != 0 {
        return Err(ERROR_NOACCESS);
    }
    let mut units = Vec::new();
    for index in 0..=max {
        let n = (index + 1) * 2;
        let bytes = mem.bytes(ptr, n).map_err(|_| ERROR_NOACCESS)?;
        let unit = u16::from_le_bytes(bytes[n - 2..n].try_into().unwrap());
        if unit == 0 {
            return Ok(units);
        }
        if index == max {
            return Err(ERROR_INVALID_PARAMETER);
        }
        units.push(unit);
    }
    Err(ERROR_INVALID_PARAMETER)
}

fn write_wide(mem: &mut Memory, ptr: u64, value: &[u16], last_error: &mut u32) -> Res<bool> {
    // Only the actual string plus terminating NUL is written/validated.
    // Capacity probes and insufficient buffer paths never dereference it.
    let mut bytes = Vec::with_capacity((value.len() + 1) * 2);
    for unit in value.iter().copied().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    if ptr == 0 || ptr % 2 != 0 || mem.validate_write(ptr, bytes.len()).is_err() {
        *last_error = ERROR_NOACCESS;
        return Ok(false);
    }
    mem.put(ptr, &bytes)?;
    Ok(true)
}

fn query_units(
    units: &[u16],
    ptr: u64,
    cap: u32,
    mem: &mut Memory,
    last_error: &mut u32,
) -> Res<u64> {
    if (cap as usize) <= units.len() {
        // Required size includes the terminator. Preserve buffer and
        // last error on sizing/insufficient-capacity requests.
        return Ok(units.len() as u64 + 1);
    }
    if write_wide(mem, ptr, units, last_error)? {
        Ok(units.len() as u64)
    } else {
        Ok(0)
    }
}

fn query_string(
    path: &str,
    ptr: u64,
    cap: u32,
    mem: &mut Memory,
    last_error: &mut u32,
) -> Res<u64> {
    query_units(
        &path.encode_utf16().collect::<Vec<_>>(),
        ptr,
        cap,
        mem,
        last_error,
    )
}

/// GetModuleFileNameW has different truncation semantics than directory
/// and environment queries. Modern Windows returns nSize, including NUL,
/// and sets ERROR_INSUFFICIENT_BUFFER. The path is a validated ASCII guest
/// module leaf combined with a synthetic directory, not native filesystem.
pub(crate) fn module_filename(
    path: &str,
    ptr: u64,
    cap: u32,
    mem: &mut Memory,
    last_error: &mut u32,
) -> Res<u64> {
    let units: Vec<u16> = path.encode_utf16().collect();
    if cap == 0 {
        return fail(last_error, ERROR_INSUFFICIENT_BUFFER);
    }
    let truncated = (cap as usize) <= units.len();
    let end = if truncated {
        cap as usize - 1
    } else {
        units.len()
    };
    if !write_wide(mem, ptr, &units[..end], last_error)? {
        return Ok(0);
    }
    if truncated {
        *last_error = ERROR_INSUFFICIENT_BUFFER;
        Ok(cap as u64)
    } else {
        Ok(units.len() as u64)
    }
}

pub(crate) fn call(
    name: &str,
    args: &[u64; 31],
    mem: &mut Memory,
    last_error: &mut u32,
) -> Res<u64> {
    let [a, b, c, ..] = *args;
    match name {
        "GetCurrentProcessId" => Ok(1),
        "GetCommandLineW" => Ok(mem.environment().command_line()),
        "GetCurrentDirectoryW" => query_string(CURRENT_DIRECTORY, b, a as u32, mem, last_error),
        "GetWindowsDirectoryW" => query_string(WINDOWS_DIRECTORY, a, b as u32, mem, last_error),
        "GetSystemDirectoryW" => query_string(SYSTEM_DIRECTORY, a, b as u32, mem, last_error),
        "GetEnvironmentVariableW" => {
            let key = match read_wide(mem, a, MAX_NAME_UNITS) {
                Ok(key) => key,
                Err(code) => return fail(last_error, code),
            };
            let value = match mem.environment().get_wide(&key) {
                Ok(Some(value)) => value,
                Ok(None) => return fail(last_error, ERROR_ENVVAR_NOT_FOUND),
                Err(error) => return env_failure(last_error, error),
            };
            // Explicit local policy disambiguates an existing empty
            // value from a missing variable (both return zero).
            if value.is_empty() && c as u32 != 0 {
                if write_wide(mem, b, &value, last_error)? {
                    *last_error = 0;
                }
                return Ok(0);
            }
            query_units(&value, b, c as u32, mem, last_error)
        }
        "SetEnvironmentVariableW" => {
            let key = match read_wide(mem, a, MAX_NAME_UNITS) {
                Ok(key) => key,
                Err(code) => return fail(last_error, code),
            };
            let value = if b == 0 {
                None
            } else {
                match read_wide(mem, b, MAX_VALUE_UNITS) {
                    Ok(value) => Some(value),
                    Err(code) => return fail(last_error, code),
                }
            };
            match mem.environment_mut().set_wide(&key, value.as_deref()) {
                Ok(()) => Ok(1),
                Err(error) => env_failure(last_error, error),
            }
        }
        "GetEnvironmentStringsW" => match mem.environment_mut().strings() {
            Ok(ptr) => Ok(ptr),
            Err(error) => env_failure(last_error, error),
        },
        "FreeEnvironmentStringsW" => match mem.environment_mut().free_strings(a) {
            Ok(()) => Ok(1),
            Err(error) => env_failure(last_error, error),
        },
        _ => Err("unimplemented process environment service".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;
    fn memory() -> Memory {
        Memory::new(pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap())
    }
    fn invoke(name: &str, params: &[u64], mem: &mut Memory, err: &mut u32) -> Res<u64> {
        let mut args = [0; 31];
        args[..params.len()].copy_from_slice(params);
        call(name, &args, mem, err)
    }
    fn text(mem: &mut Memory, ptr: u64, units: &[u16]) {
        let bytes: Vec<_> = units
            .iter()
            .copied()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        mem.put(ptr, &bytes).unwrap();
    }
    #[test]
    fn strict_input_utf16_and_atomic_output_ranges() {
        let mut mem = memory();
        let mut err = 77;
        let (sp, _) = mem.add_thread(0).unwrap();
        let key = sp - 256;
        let value = key + 64;
        text(&mut mem, key, &[b'K' as u16]);
        text(&mut mem, value, &[0xd83d, 0xde80]);
        assert_eq!(
            invoke("SetEnvironmentVariableW", &[key, value], &mut mem, &mut err).unwrap(),
            1
        );
        assert_eq!(err, 77);
        assert_eq!(
            invoke("GetEnvironmentVariableW", &[key, 0, 0], &mut mem, &mut err).unwrap(),
            3
        );
        let out = sp - 32;
        mem.put(out, &[0xa5; 32]).unwrap();
        assert_eq!(
            invoke(
                "GetEnvironmentVariableW",
                &[key, out, 2],
                &mut mem,
                &mut err
            )
            .unwrap(),
            3
        );
        assert_eq!(mem.bytes(out, 32).unwrap(), &[0xa5; 32]);
        // Caller-provided capacity isn't a substitute for real memory bounds.
        let small = mem.heap_mut().allocate(4, true).unwrap();
        mem.put(small, &[0xa5; 4]).unwrap();
        assert_eq!(
            invoke(
                "GetEnvironmentVariableW",
                &[key, small, 3],
                &mut mem,
                &mut err
            )
            .unwrap(),
            0
        );
        assert_eq!(err, ERROR_NOACCESS);
        assert_eq!(mem.bytes(small, 4).unwrap(), &[0xa5; 4]);
        assert_eq!(
            invoke(
                "GetEnvironmentVariableW",
                &[key, out, 3],
                &mut mem,
                &mut err
            )
            .unwrap(),
            2
        );
        assert_eq!(
            mem.bytes(out, 8).unwrap(),
            &[0x3d, 0xd8, 0x80, 0xde, 0, 0, 0xa5, 0xa5]
        );

        // Malformed UTF-16 leaves the existing value unchanged.
        text(&mut mem, value, &[0xd800]);
        assert_eq!(
            invoke("SetEnvironmentVariableW", &[key, value], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, ERROR_INVALID_PARAMETER);
        assert_eq!(mem.environment().get("K").unwrap(), Some("🚀"));

        // A NUL in the next allocation cannot terminate the first block.
        let left = mem.heap_mut().allocate(16, false).unwrap();
        let right = mem.heap_mut().allocate(16, false).unwrap();
        assert_eq!(right, left + 16);
        mem.put(
            left,
            &[
                0x41, 0, 0x41, 0, 0x41, 0, 0x41, 0, 0x41, 0, 0x41, 0, 0x41, 0, 0x41, 0,
            ],
        )
        .unwrap();
        assert_eq!(
            invoke("SetEnvironmentVariableW", &[left, 0], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, ERROR_NOACCESS);
        assert_eq!(mem.environment().get("K").unwrap(), Some("🚀"));
    }

    #[test]
    fn module_query_different_truncation_and_invalid_buffer() {
        let mut mem = memory();
        let mut err = 77;
        let (sp, _) = mem.add_thread(0).unwrap();
        let out = sp - 32;
        mem.put(out, &[0xa5; 32]).unwrap();
        assert_eq!(
            module_filename("C:\\WinPad\\main.exe", out, 0, &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(mem.bytes(out, 32).unwrap(), &[0xa5; 32]);
        assert_eq!(
            module_filename("C:\\WinPad\\main.exe", out, 4, &mut mem, &mut err).unwrap(),
            4
        );
        assert_eq!(
            mem.bytes(out, 10).unwrap(),
            &[b'C', 0, b':', 0, b'\\', 0, 0, 0, 0xa5, 0xa5]
        );
        let cmd = mem.environment().command_line();
        let before = mem.bytes(cmd, 8).unwrap().to_vec();
        assert_eq!(
            module_filename("C:\\WinPad\\main.exe", cmd, 4, &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, ERROR_NOACCESS);
        assert_eq!(mem.bytes(cmd, 8).unwrap(), before);
        assert!(mem.fetch(cmd).is_err());
    }

    #[test]
    fn environment_is_process_local_and_no_heap_free_access() {
        let mut mem = memory();
        let mut err = 0;
        mem.environment_mut().set("UserSetting", Some("a")).unwrap();
        let first = invoke("GetEnvironmentStringsW", &[], &mut mem, &mut err).unwrap();
        assert_ne!(first, 0);
        assert!(mem.heap_mut().free(first).is_err());
        assert!(mem.fetch(first).is_err());
        assert!(mem.put(first, &[0]).is_err());
        assert_eq!(
            invoke("FreeEnvironmentStringsW", &[first], &mut mem, &mut err).unwrap(),
            1
        );
        assert!(mem.bytes(first, 1).is_err());
        assert_eq!(
            invoke("FreeEnvironmentStringsW", &[first], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, 487);
        let new = memory();
        assert_eq!(new.environment().get("UserSetting").unwrap(), None);
        assert!(new.bytes(first, 1).is_err());
    }
}
