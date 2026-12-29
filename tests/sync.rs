use winpad::{run_with, Backend, Outcome};

const ROOT: &[u8] = include_bytes!("../fixtures/sync/sync-root.exe");
const DEADLOCK: &[u8] = include_bytes!("../fixtures/sync/sync-deadlock.exe");
const PENDING_CLOSE: &[u8] = include_bytes!("../fixtures/sync/sync-pending-close.exe");
const NAMED: &[u8] = include_bytes!("../fixtures/sync/sync-named.exe");
const ATTRS: &[u8] = include_bytes!("../fixtures/sync/sync-attrs.exe");
const LONG_WAIT: &[u8] = include_bytes!("../fixtures/sync/sync-long-wait.exe");
const MESSAGE: &[u8] = b"Sync: events, recursive and abandoned mutexes, waits.\r\n";

fn verify(out: &Outcome) {
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(out.output, MESSAGE);
    assert_eq!(out.threads, 7);
    assert_eq!(out.calls["CreateThread"], 6);
    assert_eq!(out.calls["CreateEventW"], 6);
    assert_eq!(out.calls["CreateMutexW"], 3);
    assert_eq!(out.calls["GetExitCodeThread"], 6);
    assert_eq!(out.calls["ExitThread"], 1);
    assert_eq!(out.calls["ExitProcess"], 1);
}

#[test]
fn event_and_mutex_wait_semantics() {
    // The guest tests manual/auto initial state, finite and zero timeout,
    // one auto waiter per signal, all registered manual waiters and reset,
    // recursive ownership, non-owner release, abandonment after both worker
    // exit modes, invalid stale handles, and thread exit codes.
    verify(&run_with(ROOT, Backend::Interpreter).unwrap());
}

#[test]
fn waits_fail_closed_when_no_runnable_thread() {
    let error = run_with(DEADLOCK, Backend::Interpreter).unwrap_err();
    assert!(error.contains("no runnable threads"), "{error}");
}

#[test]
fn pending_wait_handle_cannot_be_closed() {
    let error = run_with(PENDING_CLOSE, Backend::Interpreter).unwrap_err();
    assert!(error.contains("pending wait"), "{error}");
}

#[test]
fn named_and_attributed_objects_are_not_simulated() {
    for fixture in [NAMED, ATTRS] {
        let error = run_with(fixture, Backend::Interpreter).unwrap_err();
        assert!(
            error.contains("named or attributed synchronization objects unsupported"),
            "{error}"
        );
    }
}

#[test]
fn finite_wait_limit_is_bounded() {
    let error = run_with(LONG_WAIT, Backend::Interpreter).unwrap_err();
    assert!(
        error.contains("wait") && (error.contains("limit") || error.contains("1000")),
        "{error}"
    );
}

fn compiled(mode: Backend) {
    let a = run_with(ROOT, Backend::Interpreter).unwrap();
    let b = run_with(ROOT, mode).unwrap();
    verify(&a);
    verify(&b);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
    assert_eq!(b.jit_steps > 0, mode == Backend::Jit);
}

#[test]
fn synchronization_aot_parity() {
    compiled(Backend::Aot);
}

#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn synchronization_jit_parity() {
    compiled(Backend::Jit);
}

#[test]
fn queued_mutex_handoff_abandonment_and_finite_thread_wait() {
    const HANDOFF: &[u8] = include_bytes!("../fixtures/sync/sync-handoff.exe");
    let a = run_with(HANDOFF, Backend::Interpreter).unwrap();
    assert_eq!(a.exit, 0, "{}", a.report());
    assert_eq!(a.threads, 3);
    assert_eq!(a.output, b"Sync: queued ownership and thread timeout.\r\n");
    assert_eq!(a.calls["CreateThread"], 2);
    assert_eq!(a.calls["ReleaseMutex"], 3);
    assert_eq!(a.calls["GetExitCodeThread"], 2);
    let b = run_with(HANDOFF, Backend::Aot).unwrap();
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.output, b.output);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = run_with(HANDOFF, Backend::Jit).unwrap();
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.output, c.output);
        assert_eq!(a.steps, c.steps);
        assert_eq!(a.calls, c.calls);
        assert!(c.jit_steps > 0);
    }
}
