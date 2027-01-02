//! Process-local Win32/NT subsets. No guest file ever reaches a host filesystem API.
use crate::{memory::Memory, Res};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FRAME: usize = 320 * 200 * 4;
const STDOUT: u64 = 0x101;
const HKCU: u64 = 0xffff_ffff_8000_0001;
const MAX_FILE: usize = 256 * 1024;
pub const THREAD_BASE: u64 = 0x300;
const INVALID: u64 = u64::MAX;

/// Canonical NT syscall names served through the synthetic stub table.
/// User-mode `Zw` aliases are the same kernel service as `Nt`.
pub fn syscall_name(dll: &str, name: &str) -> Option<&'static str> {
    if !dll.eq_ignore_ascii_case("ntdll.dll") {
        return None;
    }
    match name {
        "NtQuerySystemTime" | "ZwQuerySystemTime" => Some("NtQuerySystemTime"),
        "NtAllocateVirtualMemory" | "ZwAllocateVirtualMemory" => Some("NtAllocateVirtualMemory"),
        "NtFreeVirtualMemory" | "ZwFreeVirtualMemory" => Some("NtFreeVirtualMemory"),
        "RtlCaptureStackBackTrace" => Some("RtlCaptureStackBackTrace"),
        _ => None,
    }
}

pub fn supported(dll: &str, name: &str) -> bool {
    match dll.to_ascii_lowercase().as_str() {
        "kernel32.dll" => matches!(
            name,
            "GetStdHandle"
                | "CreatePipe"
                | "WriteFile"
                | "ReadFile"
                | "CloseHandle"
                | "CreateFileW"
                | "ExitProcess"
                | "GetLastError"
                | "SetLastError"
                | "CreateThread"
                | "WaitForSingleObject"
                | "CreateEventW"
                | "SetEvent"
                | "ResetEvent"
                | "CreateMutexW"
                | "ReleaseMutex"
                | "GetExitCodeThread"
                | "ExitThread"
                | "GetCurrentThreadId"
                | "GetCurrentProcessId"
                | "GetCommandLineW"
                | "GetEnvironmentVariableW"
                | "SetEnvironmentVariableW"
                | "GetEnvironmentStringsW"
                | "FreeEnvironmentStringsW"
                | "GetCurrentDirectoryW"
                | "GetWindowsDirectoryW"
                | "GetSystemDirectoryW"
                | "GetModuleFileNameW"
                | "GetModuleHandleW"
                | "GetModuleHandleA"
                | "LoadLibraryA"
                | "LoadLibraryW"
                | "GetProcAddress"
                | "GetCurrentProcess"
                | "VirtualAlloc"
                | "VirtualFree"
                | "VirtualProtect"
                | "VirtualQuery"
                | "GetProcessHeap"
                | "HeapAlloc"
                | "HeapReAlloc"
                | "HeapFree"
                | "HeapSize"
        ),
        "advapi32.dll" => matches!(name, "RegSetValueExW" | "RegQueryValueExW"),
        "ole32.dll" => matches!(name, "CoInitializeEx" | "CoUninitialize"),
        "ntdll.dll" => matches!(
            name,
            "NtQuerySystemTime"
                | "NtAllocateVirtualMemory"
                | "NtFreeVirtualMemory"
                | "RtlCaptureStackBackTrace"
        ),
        "user32.dll" => matches!(
            name,
            "GetDC"
                | "ReleaseDC"
                | "RegisterClassW"
                | "CreateWindowExW"
                | "DestroyWindow"
                | "PostMessageW"
                | "GetMessageW"
                | "PostQuitMessage"
                | "DispatchMessageW"
                | "DefWindowProcW"
                | "GetClientRect"
                | "GetFocus"
                | "InvalidateRect"
                | "ValidateRect"
                | "BeginPaint"
                | "EndPaint"
        ),
        "gdi32.dll" => name == "SetPixelV",
        _ => false,
    }
}
struct OpenFile {
    path: String,
    offset: usize,
    access: u32,
}
const PIPE_READ: u64 = 0x501;
const PIPE_WRITE: u64 = 0x502;
#[derive(Default)]
struct Pipe {
    read: bool,
    write: bool,
    data: std::collections::VecDeque<u8>,
}
#[derive(Default)]
pub struct Services {
    pipe: Pipe,
    files: BTreeMap<String, Vec<u8>>,
    handles: BTreeMap<u64, OpenFile>,
    registry: BTreeMap<String, u32>,
    pub output: Vec<u8>,
    pub frame: Option<Vec<u8>>,
    pub window: crate::window::Window,
    transferred: usize,
}
fn path(name: &str) -> Res<String> {
    let key = name.to_ascii_lowercase();
    let leaf = key
        .strip_prefix("c:\\")
        .ok_or("only C: root files supported")?;
    if leaf.is_empty()
        || leaf.ends_with('.')
        || !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid guest filename".into());
    }
    Ok(key)
}
impl Services {
    pub fn call(
        &mut self,
        name: &str,
        args: &[u64; 31],
        mem: &mut Memory,
        err: &mut u32,
        thread: usize,
    ) -> Res<u64> {
        let [a, b, c, d, e, f, g, ..] = *args;
        let mut fail = |code, result| {
            *err = code;
            Ok(result)
        };
        match name {
            "GetCurrentProcess"
            | "VirtualAlloc"
            | "VirtualFree"
            | "VirtualProtect"
            | "VirtualQuery"
            | "NtAllocateVirtualMemory"
            | "NtFreeVirtualMemory" => crate::vmem_api::call(name, args, mem, err),
            "GetProcessHeap" | "HeapAlloc" | "HeapReAlloc" | "HeapFree" | "HeapSize" => {
                crate::heap_api::call(name, args, mem, err)
            }
            "GetCurrentProcessId"
            | "GetCommandLineW"
            | "GetEnvironmentVariableW"
            | "SetEnvironmentVariableW"
            | "GetEnvironmentStringsW"
            | "FreeEnvironmentStringsW"
            | "GetCurrentDirectoryW"
            | "GetWindowsDirectoryW"
            | "GetSystemDirectoryW" => crate::process_env_api::call(name, args, mem, err),
            "GetLastError" => Ok(*err as u64),
            "SetLastError" => {
                *err = a as u32;
                Ok(0)
            }
            "NtQuerySystemTime" => {
                let t = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| e.to_string())?;
                mem.store(a, 8, 116444736000000000 + (t.as_nanos() / 100) as u64)?;
                Ok(0)
            }
            "GetStdHandle" => match a as i32 {
                -11 => Ok(STDOUT),
                _ => fail(6, INVALID),
            },
            "CreatePipe" if c == 0 && d as u32 == 0 => {
                if self.pipe.read || self.pipe.write {
                    return Err("only one simultaneous pipe supported".into());
                }
                mem.store(a, 8, PIPE_READ)?;
                mem.store(b, 8, PIPE_WRITE)?;
                self.pipe = Pipe {
                    read: true,
                    write: true,
                    ..Pipe::default()
                };
                Ok(1)
            }
            "CreateFileW" => {
                let Ok(key) = path(&mem.wide(a)?) else {
                    return fail(123, INVALID);
                };
                if c as u32 != 0
                    || d != 0
                    || f as u32 != 0
                    || g != 0
                    || !matches!(b as u32, 0x40000000 | 0x80000000 | 0xc0000000)
                {
                    return Err("unsupported CreateFileW options".into());
                }
                if self.handles.values().any(|h| h.path == key) {
                    return fail(32, INVALID);
                }
                match e as u32 {
                    2 if b & 0x40000000 != 0 => {
                        if self.files.len() >= 16 && !self.files.contains_key(&key) {
                            return fail(4, INVALID);
                        }
                        *err = if self.files.insert(key.clone(), Vec::new()).is_some() {
                            183
                        } else {
                            0
                        };
                    }
                    3 if !self.files.contains_key(&key) => return fail(2, INVALID),
                    3 => (),
                    _ => return Err("unsupported creation disposition".into()),
                }
                let id = (0x400..0x410)
                    .find(|h| !self.handles.contains_key(h))
                    .ok_or("too many handles")?;
                self.handles.insert(
                    id,
                    OpenFile {
                        path: key,
                        offset: 0,
                        access: b as u32,
                    },
                );
                Ok(id)
            }
            "CloseHandle" => {
                if a == PIPE_READ && self.pipe.read {
                    self.pipe.read = false;
                    Ok(1)
                } else if a == PIPE_WRITE && self.pipe.write {
                    self.pipe.write = false;
                    Ok(1)
                } else if self.handles.remove(&a).is_some() {
                    Ok(1)
                } else {
                    fail(6, 0)
                }
            }
            "ReadFile" | "WriteFile" => {
                if e != 0 || d == 0 {
                    return Err("only synchronous I/O supported".into());
                }
                let n = c as u32 as usize;
                if n > MAX_FILE || self.transferred + n > 4 * 1024 * 1024 {
                    return Err("I/O budget exceeded".into());
                }
                self.transferred += n;
                let count = if name == "WriteFile" && a == PIPE_WRITE && self.pipe.write {
                    if !self.pipe.read {
                        return fail(109, 0);
                    }
                    if n + self.pipe.data.len() > 65536 {
                        return Err("pipe would block on write".into());
                    }
                    self.pipe.data.extend(mem.bytes(b, n)?);
                    n
                } else if name == "ReadFile" && a == PIPE_READ && self.pipe.read {
                    if self.pipe.data.is_empty() && n != 0 {
                        if self.pipe.write {
                            return Err("pipe would block on read".into());
                        }
                        mem.store(d, 4, 0)?;
                        return fail(109, 0);
                    }
                    let amount = n.min(self.pipe.data.len());
                    let data: Vec<u8> = self.pipe.data.drain(..amount).collect();
                    mem.put(b, &data)?;
                    amount
                } else if name == "WriteFile" && a == STDOUT {
                    if self.output.len() + n > 16384 {
                        return Err("console limit exceeded".into());
                    }
                    self.output.extend_from_slice(mem.bytes(b, n)?);
                    n
                } else {
                    let Some(h) = self.handles.get_mut(&a) else {
                        return fail(6, 0);
                    };
                    let file = self.files.get_mut(&h.path).ok_or("closed file")?;
                    if name == "WriteFile" {
                        if h.access & 0x40000000 == 0 {
                            return fail(5, 0);
                        }
                        let end = h.offset + n;
                        if end > MAX_FILE {
                            return fail(112, 0);
                        }
                        file.resize(file.len().max(end), 0);
                        file[h.offset..end].copy_from_slice(mem.bytes(b, n)?);
                        h.offset = end;
                        n
                    } else {
                        if h.access & 0x80000000 == 0 {
                            return fail(5, 0);
                        }
                        let end = (h.offset + n).min(file.len());
                        let count = end - h.offset;
                        mem.put(b, &file[h.offset..end])?;
                        h.offset = end;
                        count
                    }
                };
                mem.store(d, 4, count as u64)?;
                Ok(1)
            }
            "RegSetValueExW" | "RegQueryValueExW" => {
                if a != HKCU || c != 0 {
                    return Ok(87);
                }
                let key = mem.wide(b)?.to_ascii_lowercase();
                if name == "RegSetValueExW" {
                    if d as u32 != 4 || f as u32 != 4 {
                        return Ok(87);
                    }
                    if self.registry.len() >= 64 && !self.registry.contains_key(&key) {
                        return Ok(8);
                    }
                    self.registry.insert(key, mem.load(e, 4)? as u32);
                } else {
                    let Some(&v) = self.registry.get(&key) else {
                        return Ok(2);
                    };
                    if d != 0 {
                        mem.store(d, 4, 4)?
                    }
                    if f != 0 {
                        let n = mem.load(f, 4)?;
                        mem.store(f, 4, 4)?;
                        if e != 0 {
                            if n < 4 {
                                return Ok(234);
                            }
                            mem.store(e, 4, v as u64)?;
                        }
                    } else if e != 0 {
                        return Ok(87);
                    }
                }
                Ok(0)
            }
            "GetDC" => self.window.acquire_dc(a, thread),
            "ReleaseDC" => self.window.release_dc(a, b, thread),
            "SetPixelV" => {
                let (x, y) = (b as u32 as usize, c as u32 as usize);
                if !self.window.can_draw(a, x as u64, y as u64, thread) {
                    return Ok(0);
                }
                let frame = self.frame.get_or_insert_with(|| vec![0; FRAME]);
                let pos = (y * 320 + x) * 4;
                frame[pos..pos + 4].copy_from_slice(&[
                    (d >> 16) as u8,
                    (d >> 8) as u8,
                    d as u8,
                    255,
                ]);
                Ok(1)
            }
            _ => Err(format!("unsupported {name} invocation")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guest_paths() {
        for bad in [
            r"\\share\file",
            r"C:\..\file",
            r"C:\.",
            r"C:\a:b",
            "/tmp/out",
            r"D:\a",
            r"C:\a/b",
        ] {
            assert!(path(bad).is_err())
        }
        assert_eq!(path(r"C:\Hello.Txt").unwrap(), r"c:\hello.txt");
    }
}

#[cfg(test)]
mod syscall_tests {
    use super::*;

    #[test]
    fn nt_and_zw_aliases_share_one_canonical_name() {
        assert_eq!(
            syscall_name("ntdll.dll", "NtQuerySystemTime"),
            Some("NtQuerySystemTime")
        );
        assert_eq!(
            syscall_name("NTDLL.DLL", "ZwQuerySystemTime"),
            Some("NtQuerySystemTime")
        );
        assert_eq!(
            syscall_name("ntdll.dll", "NtAllocateVirtualMemory"),
            Some("NtAllocateVirtualMemory")
        );
        assert_eq!(syscall_name("kernel32.dll", "NtQuerySystemTime"), None);
        assert_eq!(syscall_name("ntdll.dll", "NtUnknown"), None);
    }
}
