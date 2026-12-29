use winpad::{run_linked_with, run_with, Backend, Outcome};

const ROOT: &[u8] = include_bytes!("../fixtures/tls-lifecycle/tls-root.exe");
const LINKED: &[u8] = include_bytes!("../fixtures/tls-lifecycle/tls-linked.exe");
const FORBIDDEN: &[u8] = include_bytes!("../fixtures/tls-lifecycle/tls-forbidden.exe");
const DLL: &[u8] = include_bytes!("../fixtures/tls-lifecycle/wp-tls-lifecycle.dll");
const MESSAGE: &[u8] = b"TLS workers: isolated attach, detach, return and ExitThread.\r\n";

fn module(name: &str) -> Result<Vec<u8>, String> {
    match name {
        "wp-tls-lifecycle.dll" => Ok(DLL.to_vec()),
        _ => Err(format!("unexpected fixture module: {name}")),
    }
}

fn verify(out: &Outcome) {
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(out.output, MESSAGE);
    assert_eq!(out.threads, 3);
    assert_eq!(out.calls["CreateThread"], 2);
    assert_eq!(out.calls["WaitForSingleObject"], 2);
    assert_eq!(out.calls["GetExitCodeThread"], 2);
    assert_eq!(out.calls["CloseHandle"], 2);
    assert_eq!(out.calls["ExitThread"], 1);
    assert_eq!(out.calls["ExitProcess"], 1);
}

#[test]
fn standalone_tls_per_thread_template_attach_and_detach() {
    // Both workers check initial template/zero fill, callback-composed state,
    // identity and preserved arguments. Main verifies detach markers before
    // signaled waits return, preserved exit codes and its unchanged TLS.
    let out = run_with(ROOT, Backend::Interpreter).unwrap();
    verify(&out);
}

#[test]
fn linked_tls_dll_thread_notifications_and_ignored_false() {
    // DLL callbacks run in array order before DllMain. Thread-attach/detach
    // DllMain's FALSE is intentionally ignored, while process-attach TRUE
    // remains necessary. The two modules' and three threads' slots are distinct.
    let out =
        run_linked_with(LINKED, "tls-linked.exe", None, Backend::Interpreter, module).unwrap();
    verify(&out);
}

#[test]
fn forbidden_thread_notification_service_fails_closed() {
    let err = run_with(FORBIDDEN, Backend::Interpreter).unwrap_err();
    assert!(err.contains("WriteFile"), "{err}");
    assert!(err.to_ascii_lowercase().contains("thread attach"), "{err}");
}

fn equal(a: &Outcome, b: &Outcome) {
    verify(a);
    verify(b);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
}

fn compiled(mode: Backend) {
    let a = run_with(ROOT, Backend::Interpreter).unwrap();
    let b = run_with(ROOT, mode).unwrap();
    equal(&a, &b);
    assert_eq!(b.jit_steps > 0, mode == Backend::Jit);
    let a = run_linked_with(LINKED, "tls-linked.exe", None, Backend::Interpreter, module).unwrap();
    let b = run_linked_with(LINKED, "tls-linked.exe", None, mode, module).unwrap();
    equal(&a, &b);
    assert_eq!(b.jit_steps > 0, mode == Backend::Jit);
}

#[test]
fn lifecycle_aot_parity() {
    compiled(Backend::Aot);
}

#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn lifecycle_jit_parity() {
    compiled(Backend::Jit);
}

#[test]
fn explicit_initial_exit_keeps_other_worker_alive() {
    const MAIN_EXIT: &[u8] = include_bytes!("../fixtures/tls-lifecycle/tls-main-exit.exe");
    let a = run_with(MAIN_EXIT, Backend::Interpreter).unwrap();
    assert_eq!(a.exit, 102, "{}", a.report());
    assert_eq!(a.threads, 2);
    assert_eq!(a.output, b"Initial ExitThread preserved its worker.\r\n");
    assert_eq!(a.calls["ExitThread"], 1);
    assert_eq!(a.calls["CreateThread"], 1);
    assert!(!a.calls.contains_key("ExitProcess"));
    // Only the last worker's clean return determines the process result;
    // its lifecycle callbacks still run.
    assert_eq!(a.calls["GetCurrentThreadId"], 8);
    let b = run_with(MAIN_EXIT, Backend::Aot).unwrap();
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.output, b.output);
    assert_eq!(a.calls, b.calls);
    assert_eq!(a.steps, b.steps);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = run_with(MAIN_EXIT, Backend::Jit).unwrap();
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.output, c.output);
        assert_eq!(a.calls, c.calls);
        assert_eq!(a.steps, c.steps);
        assert!(c.jit_steps > 0);
    }
}
