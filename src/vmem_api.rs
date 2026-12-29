//! Win32 and current-process NT interfaces to WinPad's bounded data arena.
//! No host handles or addresses, executable permissions, remote memory,
//! image/header/TEB protection edits or general NT process semantics.
use crate::{
    memory::Memory,
    vmem::{self, Query, Span, VmError},
    Res,
};

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOACCESS: u32 = 998;
const STATUS_INVALID_PARAMETER: u64 = 0xc000000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc0000005;
const STATUS_CONFLICTING_ADDRESSES: u64 = 0xc0000018;
const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc00000a0;
const STATUS_NO_MEMORY: u64 = 0xc0000017;
const MBI64_SIZE: usize = 48;

fn win_failure(error: VmError, last_error: &mut u32) -> Res<u64> {
    if let Some(code) = error.win32_code() {
        *last_error = code;
        Ok(0)
    } else {
        Err(error.to_string())
    }
}

fn nt_failure(error: VmError, is_free: bool) -> Res<u64> {
    match error {
        VmError::InvalidParameter => Ok(STATUS_INVALID_PARAMETER),
        VmError::InvalidAddress => Ok(if is_free {
            STATUS_MEMORY_NOT_ALLOCATED
        } else {
            STATUS_CONFLICTING_ADDRESSES
        }),
        VmError::NoMemory => Ok(STATUS_NO_MEMORY),
        e @ VmError::Unsupported(_) => Err(e.to_string()),
    }
}

fn serialize_query(query: Query) -> [u8; MBI64_SIZE] {
    // MEMORY_BASIC_INFORMATION (ARM64/PE32+): PVOID, PVOID, DWORD,
    // WORD PartitionId + padding, SIZE_T, DWORD, DWORD, DWORD + padding.
    let mut bytes = [0u8; MBI64_SIZE];
    bytes[0..8].copy_from_slice(&query.base.to_le_bytes());
    bytes[8..16].copy_from_slice(&query.allocation_base.to_le_bytes());
    bytes[16..20].copy_from_slice(&query.allocation_protect.to_le_bytes());
    bytes[24..32].copy_from_slice(&query.region_size.to_le_bytes());
    bytes[32..36].copy_from_slice(&query.state.to_le_bytes());
    bytes[36..40].copy_from_slice(&query.protect.to_le_bytes());
    bytes[40..44].copy_from_slice(&query.kind.to_le_bytes());
    bytes
}

fn overlaps(a: u64, alen: u64, b: u64, blen: u64) -> bool {
    match (a.checked_add(alen), b.checked_add(blen)) {
        (Some(aend), Some(bend)) => alen != 0 && blen != 0 && a < bend && b < aend,
        _ => true,
    }
}

fn output_alias(span: Span, first: u64, second: u64) -> bool {
    overlaps(span.base, span.size, first, 8) || overlaps(span.base, span.size, second, 8)
}

fn nt_input(mem: &Memory, first: u64, second: u64) -> Result<(u64, u64), u64> {
    if first % 8 != 0 || second % 8 != 0 || overlaps(first, 8, second, 8) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // Validate both in/out buffers *before* any state transition. They
    // must remain writable and disjoint from the changed page range.
    if mem.validate_write(first, 8).is_err() || mem.validate_write(second, 8).is_err() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok((
        mem.load(first, 8).map_err(|_| STATUS_ACCESS_VIOLATION)?,
        mem.load(second, 8).map_err(|_| STATUS_ACCESS_VIOLATION)?,
    ))
}

pub(crate) fn call(
    name: &str,
    args: &[u64; 31],
    mem: &mut Memory,
    last_error: &mut u32,
) -> Res<u64> {
    let [a, b, c, d, e, f, ..] = *args;
    match name {
        "GetCurrentProcess" => Ok(u64::MAX),
        "VirtualAlloc" => match mem.arena_mut().allocate(a, b, c as u32, d as u32) {
            Ok(span) => Ok(span.base),
            Err(error) => win_failure(error, last_error),
        },
        "VirtualFree" => match mem.arena_mut().free(a, b, c as u32) {
            Ok(_) => Ok(1),
            Err(error) => win_failure(error, last_error),
        },
        "VirtualProtect" => {
            let span = match vmem::page_span(a, b) {
                Ok(span) => span,
                Err(error) => return win_failure(error, last_error),
            };
            // Changing the output pointer's own protection would make
            // success/failure ambiguous. Explicitly reject this bounded
            // profile instead of making an unvalidated write.
            if overlaps(span.base, span.size, d, 4) {
                return Err("VirtualProtect output aliases changed page range".into());
            }
            if d % 4 != 0 || mem.validate_write(d, 4).is_err() {
                *last_error = ERROR_NOACCESS;
                return Ok(0);
            }
            match mem.arena_mut().protect(a, b, c as u32) {
                Ok(old) => {
                    mem.store(d, 4, u64::from(old))?;
                    Ok(1)
                }
                Err(error) => win_failure(error, last_error),
            }
        }
        "VirtualQuery" => {
            if c < MBI64_SIZE as u64 {
                *last_error = ERROR_INVALID_PARAMETER;
                return Ok(0);
            }
            if mem.validate_write(b, MBI64_SIZE).is_err() {
                *last_error = ERROR_NOACCESS;
                return Ok(0);
            }
            match mem.arena().query(a) {
                Ok(query) => {
                    mem.put(b, &serialize_query(query))?;
                    Ok(MBI64_SIZE as u64)
                }
                Err(error) => win_failure(error, last_error),
            }
        }
        "NtAllocateVirtualMemory" => {
            if a != u64::MAX || c != 0 {
                return Err("NtAllocateVirtualMemory supports only the current guest process pseudo-handle and ZeroBits=0".into());
            }
            let (address, size) = match nt_input(mem, b, d) {
                Ok(values) => values,
                Err(status) => return Ok(status),
            };
            // Restrict specified NT reservation addresses to allocation
            // granularity rather than assume undocumented caller/OS
            // granularity differences. Commit requests use page rounding.
            if address != 0 && e as u32 & vmem::MEM_RESERVE != 0 && address % vmem::GRANULARITY != 0
            {
                return Err(
                    "specified NT reservation address must be allocation-granularity aligned"
                        .into(),
                );
            }
            if address != 0 {
                let extent = match vmem::page_span(address, size) {
                    Ok(span) => span,
                    Err(error) => return nt_failure(error, false),
                };
                if output_alias(extent, b, d) {
                    return Err("NtAllocateVirtualMemory output aliases changed page range".into());
                }
            }
            match mem.arena_mut().allocate(address, size, e as u32, f as u32) {
                Ok(span) => {
                    mem.store(b, 8, span.base)?;
                    mem.store(d, 8, span.size)?;
                    Ok(0)
                }
                Err(error) => nt_failure(error, false),
            }
        }
        "NtFreeVirtualMemory" => {
            if a != u64::MAX {
                return Err(
                    "NtFreeVirtualMemory supports only the current guest process pseudo-handle"
                        .into(),
                );
            }
            let (address, size) = match nt_input(mem, b, c) {
                Ok(values) => values,
                Err(status) => return Ok(status),
            };
            let extent = match mem.arena().free_extent(address, size, d as u32) {
                Ok(span) => span,
                Err(error) => return nt_failure(error, true),
            };
            if output_alias(extent, b, c) {
                return Err("NtFreeVirtualMemory output aliases changed page range".into());
            }
            match mem.arena_mut().free(address, size, d as u32) {
                Ok(span) => {
                    mem.store(b, 8, span.base)?;
                    mem.store(c, 8, span.size)?;
                    Ok(0)
                }
                Err(error) => nt_failure(error, true),
            }
        }
        _ => Err("unimplemented virtual memory service".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;

    fn memory() -> (Memory, u64, u64) {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let entry = image.entry;
        let mut mem = Memory::new(image);
        let (sp, _) = mem.add_thread(0).unwrap();
        (mem, sp - 256, entry)
    }
    fn invoke(name: &str, values: &[u64], mem: &mut Memory, error: &mut u32) -> Res<u64> {
        let mut args = [0; 31];
        args[..values.len()].copy_from_slice(values);
        call(name, &args, mem, error)
    }
    #[test]
    fn virtual_permissions_and_output_preflight_never_modify_image_or_partial_data() {
        let (mut mem, out, entry) = memory();
        let mut error = 0;
        let original_code = mem.fetch(entry).unwrap();
        let base = invoke("VirtualAlloc", &[0, 8192, 0x3000, 4], &mut mem, &mut error).unwrap();
        assert_ne!(base, 0);
        assert!(mem.fetch(base).is_err());
        // Read/write spans require all covered pages to permit access.
        mem.put(base + 4094, &[1, 2, 3, 4]).unwrap();
        // Reject an output pointer into read-only code before changing
        // anything. The arena and executable image remain untouched.
        assert_eq!(
            invoke(
                "VirtualProtect",
                &[base, 4096, 2, entry],
                &mut mem,
                &mut error
            )
            .unwrap(),
            0
        );
        assert_eq!(error, ERROR_NOACCESS);
        assert_eq!(mem.arena().query(base).unwrap().protect, 4);
        assert!(invoke(
            "VirtualProtect",
            &[base, 4096, 2, base],
            &mut mem,
            &mut error
        )
        .is_err());
        assert_eq!(mem.arena().query(base).unwrap().protect, 4);
        assert!(invoke(
            "VirtualProtect",
            &[base, 4096, 0x40, out],
            &mut mem,
            &mut error
        )
        .is_err());
        assert_eq!(mem.arena().query(base).unwrap().protect, 4);
        // Only the second page becomes RO. A failed cross-page write is
        // atomic and doesn't overwrite the first writable page.
        assert_eq!(
            invoke(
                "VirtualProtect",
                &[base + 4096, 1, 2, out],
                &mut mem,
                &mut error
            )
            .unwrap(),
            1
        );
        assert_eq!(mem.load(out, 4).unwrap(), 4);
        assert!(mem.put(base + 4094, &[9, 9, 9, 9]).is_err());
        assert_eq!(mem.bytes(base + 4094, 4).unwrap(), &[1, 2, 3, 4]);
        assert_eq!(
            invoke("VirtualProtect", &[entry, 1, 4, out], &mut mem, &mut error).unwrap(),
            0
        );
        assert_eq!(mem.fetch(entry).unwrap(), original_code);
        assert!(mem.put(entry, &[0]).is_err());
        assert_eq!(
            invoke(
                "VirtualProtect",
                &[base + 4096, 4096, 4, out],
                &mut mem,
                &mut error
            )
            .unwrap(),
            1
        );
        assert_eq!(
            invoke("VirtualFree", &[base, 0, 0x8000], &mut mem, &mut error).unwrap(),
            1
        );
        assert!(mem.bytes(base, 1).is_err());
        let stats = mem.arena().stats();
        assert_eq!(
            (
                stats.reserved_bytes,
                stats.committed_bytes,
                stats.allocations
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn nt_buffers_rounded_results_and_aliasing_fail_without_state_change() {
        let (mut mem, out, entry) = memory();
        let (base_ptr, size_ptr) = (out, out + 8);
        let mut error = 77;
        mem.store(base_ptr, 8, 0).unwrap();
        mem.store(size_ptr, 8, 4097).unwrap();
        let initial = mem.arena().stats();
        // Same in/out field is an explicit invalid parameter, and an
        // immutable code address is never a writable output.
        assert_eq!(
            invoke(
                "NtAllocateVirtualMemory",
                &[u64::MAX, base_ptr, 0, base_ptr, 0x3000, 4],
                &mut mem,
                &mut error
            )
            .unwrap(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            invoke(
                "NtAllocateVirtualMemory",
                &[u64::MAX, entry, 0, size_ptr, 0x3000, 4],
                &mut mem,
                &mut error
            )
            .unwrap(),
            STATUS_ACCESS_VIOLATION
        );
        assert!(invoke(
            "NtAllocateVirtualMemory",
            &[1, base_ptr, 0, size_ptr, 0x3000, 4],
            &mut mem,
            &mut error
        )
        .is_err());
        assert_eq!(mem.arena().stats(), initial);
        assert_eq!(mem.load(base_ptr, 8).unwrap(), 0);
        assert_eq!(mem.load(size_ptr, 8).unwrap(), 4097);
        assert_eq!(
            invoke(
                "NtAllocateVirtualMemory",
                &[u64::MAX, base_ptr, 0, size_ptr, 0x3000, 4],
                &mut mem,
                &mut error
            )
            .unwrap(),
            0
        );
        let base = mem.load(base_ptr, 8).unwrap();
        assert_eq!(mem.load(size_ptr, 8).unwrap(), 8192);
        assert_ne!(base, 0);
        // An in/out pointer within the pages being released would be
        // invalid after the operation; reject before freeing.
        mem.store(base, 8, base).unwrap();
        mem.store(base + 8, 8, 0).unwrap();
        assert!(invoke(
            "NtFreeVirtualMemory",
            &[u64::MAX, base, base + 8, 0x8000],
            &mut mem,
            &mut error
        )
        .is_err());
        assert_eq!(mem.load(base, 8).unwrap(), base);
        assert_eq!(mem.arena().stats().committed_bytes, 8192);
        mem.store(size_ptr, 8, 0).unwrap();
        assert_eq!(
            invoke(
                "NtFreeVirtualMemory",
                &[u64::MAX, base_ptr, size_ptr, 0x8000],
                &mut mem,
                &mut error
            )
            .unwrap(),
            0
        );
        assert_eq!(mem.load(base_ptr, 8).unwrap(), base);
        assert_eq!(mem.load(size_ptr, 8).unwrap(), 8192);
        assert!(mem.bytes(base, 1).is_err());
        assert_eq!(mem.arena().stats().committed_bytes, 0);
        assert_eq!(error, 77);
    }

    #[test]
    fn query_arm64_layout_and_small_or_invalid_buffers() {
        let (mut mem, out, _) = memory();
        let mut error = 0;
        let base = invoke("VirtualAlloc", &[0, 4096, 0x2000, 4], &mut mem, &mut error).unwrap();
        mem.put(out, &[0xa5; 64]).unwrap();
        assert_eq!(
            invoke("VirtualQuery", &[base, out, 47], &mut mem, &mut error).unwrap(),
            0
        );
        assert_eq!(mem.bytes(out, 64).unwrap(), &[0xa5; 64]);
        assert_eq!(error, ERROR_INVALID_PARAMETER);
        assert_eq!(
            invoke("VirtualQuery", &[base, out, 64], &mut mem, &mut error).unwrap(),
            48
        );
        assert_eq!(mem.load(out, 8).unwrap(), base);
        assert_eq!(mem.load(out + 8, 8).unwrap(), base);
        assert_eq!(mem.load(out + 16, 4).unwrap(), 4);
        assert_eq!(mem.load(out + 24, 8).unwrap(), 4096);
        assert_eq!(mem.load(out + 32, 4).unwrap(), 0x2000);
        assert_eq!(mem.load(out + 36, 4).unwrap(), 0);
        assert_eq!(mem.load(out + 40, 4).unwrap(), 0x20000);
        assert_eq!(mem.bytes(out + 48, 16).unwrap(), &[0xa5; 16]);
        assert_eq!(
            invoke("VirtualFree", &[base, 0, 0x8000], &mut mem, &mut error).unwrap(),
            1
        );
        assert_eq!(
            invoke("VirtualQuery", &[base, out, 48], &mut mem, &mut error).unwrap(),
            48
        );
        assert_eq!(mem.load(out + 32, 4).unwrap(), 0x10000);
    }
}
