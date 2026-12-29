use winpad::{run_with, Backend, Outcome};

const ROOT: &[u8] = include_bytes!("../fixtures/vmem/vmem-root.exe");
const NT: &[u8] = include_bytes!("../fixtures/vmem/vmem-nt-root.exe");
const READ_RESERVED: &[u8] = include_bytes!("../fixtures/vmem/vmem-read-reserved.exe");
const READ_DECOMMITTED: &[u8] = include_bytes!("../fixtures/vmem/vmem-read-decommitted.exe");
const READ_FREED: &[u8] = include_bytes!("../fixtures/vmem/vmem-read-freed.exe");
const WRITE_RO: &[u8] = include_bytes!("../fixtures/vmem/vmem-write-ro.exe");
const READ_NOACCESS: &[u8] = include_bytes!("../fixtures/vmem/vmem-read-noaccess.exe");
const REQUEST_EXEC: &[u8] = include_bytes!("../fixtures/vmem/vmem-request-exec.exe");
const REQUEST_GUARD: &[u8] = include_bytes!("../fixtures/vmem/vmem-request-guard.exe");
const ROOT_MESSAGE: &[u8] =
    b"Virtual memory: reserve, commit, protection, query, zero and release.\r\n";
const NT_MESSAGE: &[u8] = b"NT virtual memory: current process, rounded spans, NTSTATUS.\r\n";

fn verify(out: &Outcome, nt: bool) {
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(out.output, if nt { NT_MESSAGE } else { ROOT_MESSAGE });
    assert_eq!(out.threads, 1);
    assert_eq!(out.steps, if nt { 192 } else { 765 });
    let vm = out.virtual_memory;
    assert_eq!(
        (vm.allocations, vm.reserved_bytes, vm.committed_bytes),
        (0, 0, 0)
    );
    let peaks = if nt {
        (3 * 4096, 4096)
    } else {
        (64 << 20, 16 << 20)
    };
    assert_eq!((vm.peak_reserved_bytes, vm.peak_committed_bytes), peaks);
    if nt {
        assert_eq!(out.calls["GetCurrentProcess"], 1);
        assert_eq!(out.calls["NtAllocateVirtualMemory"], 5);
        assert_eq!(out.calls["NtFreeVirtualMemory"], 3);
    } else {
        assert_eq!(out.calls["VirtualAlloc"], 15);
        assert_eq!(out.calls["VirtualFree"], 11);
        assert_eq!(out.calls["VirtualProtect"], 2);
        assert_eq!(out.calls["VirtualQuery"], 9);
    }
}

#[test]
fn win32_reserve_commit_query_protect_and_release() {
    verify(&run_with(ROOT, Backend::Interpreter).unwrap(), false);
}

#[test]
fn nt_current_process_rounding_status_and_output_parameters() {
    verify(&run_with(NT, Backend::Interpreter).unwrap(), true);
}

#[test]
fn guest_memory_access_enforces_allocation_and_protection() {
    for fixture in [READ_RESERVED, READ_DECOMMITTED, READ_NOACCESS] {
        let err = run_with(fixture, Backend::Interpreter).unwrap_err();
        assert!(
            err.contains("guest virtual memory read access fault"),
            "{err}"
        );
    }
    // A released allocation is no longer mapped at all, as opposed to a
    // reserved/decommitted or protected page inside an existing allocation.
    let err = run_with(READ_FREED, Backend::Interpreter).unwrap_err();
    assert!(
        err.contains("invalid guest virtual memory address"),
        "{err}"
    );
    let err = run_with(WRITE_RO, Backend::Interpreter).unwrap_err();
    assert!(
        err.contains("guest virtual memory write access fault"),
        "{err}"
    );
}

#[test]
fn executable_and_guard_protection_are_explicitly_unsupported() {
    for fixture in [REQUEST_EXEC, REQUEST_GUARD] {
        let err = run_with(fixture, Backend::Interpreter).unwrap_err();
        assert!(err.contains("non-executable"), "{err}");
    }
}

fn compiled(mode: Backend) {
    for (fixture, nt) in [(ROOT, false), (NT, true)] {
        let a = run_with(fixture, Backend::Interpreter).unwrap();
        let b = run_with(fixture, mode).unwrap();
        verify(&a, nt);
        verify(&b, nt);
        assert_eq!(a.steps, b.steps);
        assert_eq!(a.calls, b.calls);
        assert_eq!(a.virtual_memory, b.virtual_memory);
        assert_eq!(b.jit_steps > 0, mode == Backend::Jit);
    }
}

#[test]
fn virtual_memory_aot_parity() {
    compiled(Backend::Aot);
}

#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn virtual_memory_jit_parity() {
    compiled(Backend::Jit);
}

#[test]
fn shared_guest_allocation_and_live_exit_accounting_are_process_local() {
    const SHARED: &[u8] = include_bytes!("../fixtures/vmem/vmem-shared.exe");
    let a = run_with(SHARED, Backend::Interpreter).unwrap();
    assert_eq!(a.exit, 0, "{}", a.report());
    assert_eq!(a.threads, 2);
    assert_eq!(
        a.output,
        b"Virtual memory: shared worker data and exit accounting.\r\n"
    );
    let vm = a.virtual_memory;
    assert_eq!(
        (vm.allocations, vm.reserved_bytes, vm.committed_bytes),
        (1, 8192, 4096)
    );
    assert_eq!(
        (vm.peak_reserved_bytes, vm.peak_committed_bytes),
        (8192, 4096)
    );
    // Independent processes create fresh arenas, even when an earlier
    // guest deliberately returned while retaining one allocation.
    let b = run_with(SHARED, Backend::Aot).unwrap();
    assert_eq!(a.output, b.output);
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.calls, b.calls);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.virtual_memory, b.virtual_memory);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = run_with(SHARED, Backend::Jit).unwrap();
        assert_eq!(a.output, c.output);
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.calls, c.calls);
        assert_eq!(a.steps, c.steps);
        assert_eq!(a.virtual_memory, c.virtual_memory);
        assert!(c.jit_steps > 0);
    }
}
