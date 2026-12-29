//! Serialized default process-heap service subset. The token and all
//! addresses identify only the current isolated guest, never host memory.
use crate::{memory::Memory, Res};

// Distinct from guest file, synchronization, thread and graphics handles.
const PROCESS_HEAP: u64 = 0x800;
const HEAP_ZERO_MEMORY: u32 = 0x8;
const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;

pub(crate) fn call(
    name: &str,
    args: &[u64; 31],
    mem: &mut Memory,
    last_error: &mut u32,
) -> Res<u64> {
    let [handle, raw_flags, ptr_or_size, size, ..] = *args;
    if name == "GetProcessHeap" {
        return Ok(PROCESS_HEAP);
    }
    // DWORD flags consume the documented low 32 bits only. Unknown
    // flags, no serialization and exception generation are not modeled.
    let flags = raw_flags as u32;
    let mask = match name {
        "HeapAlloc" => HEAP_ZERO_MEMORY,
        "HeapReAlloc" => HEAP_ZERO_MEMORY | HEAP_REALLOC_IN_PLACE_ONLY,
        "HeapFree" | "HeapSize" => 0,
        _ => return Err("unimplemented heap service".into()),
    };
    if flags & !mask != 0 {
        return Err(format!("unsupported {name} flags {flags:#x}"));
    }
    if handle != PROCESS_HEAP {
        // Invalid foreign heap arguments are not a native corruption
        // simulation. Fail safely with this documented local policy.
        if name == "HeapFree" {
            *last_error = ERROR_INVALID_HANDLE;
        }
        return Ok(if name == "HeapSize" { u64::MAX } else { 0 });
    }
    match name {
        "HeapAlloc" => match mem
            .heap_mut()
            .allocate(ptr_or_size, flags & HEAP_ZERO_MEMORY != 0)
        {
            Ok(ptr) => Ok(ptr),
            Err(_) => Ok(0),
        },
        "HeapReAlloc" => match mem.heap_mut().reallocate(
            ptr_or_size,
            size,
            flags & HEAP_ZERO_MEMORY != 0,
            flags & HEAP_REALLOC_IN_PLACE_ONLY != 0,
        ) {
            Ok(ptr) => Ok(ptr),
            Err(_) => Ok(0),
        },
        "HeapFree" => {
            // MS documents a nullable argument. Our local policy makes
            // NULL a successful no-op instead of changing heap state.
            if ptr_or_size == 0 {
                return Ok(1);
            }
            match mem.heap_mut().free(ptr_or_size) {
                Ok(()) => Ok(1),
                Err(_) => {
                    *last_error = ERROR_INVALID_PARAMETER;
                    Ok(0)
                }
            }
        }
        "HeapSize" => match mem.heap().size(ptr_or_size) {
            Ok(size) => Ok(size),
            Err(_) => Ok(u64::MAX),
        },
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{pe, vmem_api};

    fn memory() -> Memory {
        Memory::new(pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap())
    }
    fn invoke(name: &str, params: &[u64], mem: &mut Memory, err: &mut u32) -> Res<u64> {
        let mut args = [0; 31];
        args[..params.len()].copy_from_slice(params);
        call(name, &args, mem, err)
    }
    #[test]
    fn heap_handles_flags_and_last_error() {
        let mut mem = memory();
        let mut err = 77;
        let h = invoke("GetProcessHeap", &[], &mut mem, &mut err).unwrap();
        assert_eq!(h, PROCESS_HEAP);
        let p = invoke("HeapAlloc", &[h, 8, 21], &mut mem, &mut err).unwrap();
        assert_eq!(p % 16, 0);
        assert_eq!(mem.bytes(p, 21).unwrap(), &[0; 21]);
        assert_eq!(
            invoke("HeapSize", &[h, 0, p], &mut mem, &mut err).unwrap(),
            21
        );
        assert_eq!(
            invoke("HeapSize", &[h, 0, p + 1], &mut mem, &mut err).unwrap(),
            u64::MAX
        );
        assert_eq!(
            invoke("HeapSize", &[h + 1, 0, p], &mut mem, &mut err).unwrap(),
            u64::MAX
        );
        assert_eq!(
            invoke("HeapAlloc", &[h + 1, 0, 1], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(
            invoke("HeapReAlloc", &[h, 0, p, u64::MAX], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, 77);
        assert!(invoke("HeapAlloc", &[h, 1, 1], &mut mem, &mut err).is_err());
        assert!(invoke("HeapReAlloc", &[h, 4, p, 22], &mut mem, &mut err).is_err());
        assert!(invoke("HeapSize", &[h, 8, p], &mut mem, &mut err).is_err());
        assert!(invoke("HeapFree", &[h, 1, p], &mut mem, &mut err).is_err());
        assert_eq!(err, 77);
        assert_eq!(
            invoke("HeapFree", &[h, 0, 0], &mut mem, &mut err).unwrap(),
            1
        );
        assert_eq!(err, 77);
        assert_eq!(
            invoke("HeapFree", &[h + 1, 0, p], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, ERROR_INVALID_HANDLE);
        assert_eq!(
            invoke("HeapFree", &[h, 0, p + 1], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(err, ERROR_INVALID_PARAMETER);
        assert_eq!(
            invoke("HeapFree", &[h, 0, p], &mut mem, &mut err).unwrap(),
            1
        );
        assert_eq!(err, ERROR_INVALID_PARAMETER);
        assert!(mem.bytes(p, 1).is_err());
        assert_eq!(
            invoke("HeapFree", &[h, 0, p], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(mem.heap().stats().live_count, 0);
    }
    #[test]
    fn heap_nx_and_virtual_data_arena_cannot_cross() {
        let mut mem = memory();
        let mut err = 77;
        let p = invoke("HeapAlloc", &[PROCESS_HEAP, 8, 16], &mut mem, &mut err).unwrap();
        let mut args = [0; 31];
        args[..4].copy_from_slice(&[0, 4096, 0x3000, 4]);
        let v = vmem_api::call("VirtualAlloc", &args, &mut mem, &mut err).unwrap();
        assert_ne!(p, v);
        assert!(mem.fetch(p).is_err());
        assert!(mem.fetch(v).is_err());
        mem.put(p, &[3; 16]).unwrap();
        mem.put(v, &[4; 16]).unwrap();
        // Neither memory API family may mutate allocator-owned ranges of
        // the other. Protect/free requests cannot turn heap data executable.
        args[..3].copy_from_slice(&[p, 0, 0x8000]);
        assert_eq!(
            vmem_api::call("VirtualFree", &args, &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(
            invoke("HeapFree", &[PROCESS_HEAP, 0, v], &mut mem, &mut err).unwrap(),
            0
        );
        assert_eq!(mem.bytes(p, 16).unwrap(), &[3; 16]);
        assert_eq!(mem.bytes(v, 16).unwrap(), &[4; 16]);
        assert!(mem.put(p + 15, &[8, 9]).is_err());
        assert_eq!(mem.bytes(p, 16).unwrap(), &[3; 16]);
        assert!(mem.validate_write(p + 15, 2).is_err());
        let fresh = memory();
        assert!(fresh.bytes(p, 1).is_err());
        assert!(fresh.bytes(v, 1).is_err());
    }
}
