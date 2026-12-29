use winpad::{run_with, Backend, Outcome};
const ROOT: &[u8] = include_bytes!("../fixtures/environment/environment-root.exe");
const WRITE_COMMAND: &[u8] =
    include_bytes!("../fixtures/environment/environment-write-command.exe");
const FETCH: &[u8] = include_bytes!("../fixtures/environment/environment-fetch-command.exe");
const READ_FREED: &[u8] = include_bytes!("../fixtures/environment/environment-read-freed.exe");
const WRITE_SNAPSHOT: &[u8] =
    include_bytes!("../fixtures/environment/environment-write-snapshot.exe");

fn verify(out: &Outcome) {
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(out.threads, 2);
    assert_eq!(out.steps, 5545);
    assert_eq!(out.calls["GetEnvironmentVariableW"], 9);
    assert_eq!(out.calls["SetEnvironmentVariableW"], 11);
    assert_eq!(out.calls["GetEnvironmentStringsW"], 2);
    assert_eq!(out.calls["FreeEnvironmentStringsW"], 4);
    assert_eq!(out.calls["GetModuleFileNameW"], 5);
    assert_eq!(
        out.output,
        b"Process environment: paths, Unicode, snapshots and threads.\r\n"
    );
}
#[test]
fn process_environment_root() {
    verify(&run_with(ROOT, Backend::Interpreter).unwrap());
}
#[test]
fn environment_is_readonly_nx_and_freed_snapshots_inaccessible() {
    for (sample, expected) in [
        (WRITE_COMMAND, "guest environment write fault"),
        (FETCH, "process environment is NX"),
        (READ_FREED, "guest environment read access fault"),
        (WRITE_SNAPSHOT, "guest environment write fault"),
    ] {
        let error = run_with(sample, Backend::Interpreter).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}
fn parity(mode: Backend) {
    let a = run_with(ROOT, Backend::Interpreter).unwrap();
    let b = run_with(ROOT, mode).unwrap();
    verify(&a);
    verify(&b);
    assert_eq!(a.output, b.output);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
    assert_eq!(a.heap, b.heap);
    assert_eq!(a.virtual_memory, b.virtual_memory);
    assert_eq!(b.jit_steps > 0, mode == Backend::Jit);
}
#[test]
fn environment_aot_parity() {
    parity(Backend::Aot);
}
#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn environment_jit_parity() {
    parity(Backend::Jit);
}

const LINKED: &[u8] = include_bytes!("../fixtures/environment/environment-linked.exe");
const CORE: &[u8] = include_bytes!("../fixtures/modules/wp-core.dll");
fn linked(mode: Backend) -> Outcome {
    winpad::run_linked_with(LINKED, "environment-linked.exe", None, mode, |name| {
        if name == "wp-core.dll" {
            Ok(CORE.to_vec())
        } else {
            Err("unexpected module".into())
        }
    })
    .unwrap()
}
#[test]
fn linked_main_and_dll_identity_are_guest_paths() {
    let a = linked(Backend::Interpreter);
    assert_eq!(a.steps, 737);
    assert_eq!(a.calls["GetModuleFileNameW"], 4);
    assert_eq!(a.exit, 0, "{}", a.report());
    assert_eq!(
        a.output,
        b"Linked environment: main and DLL paths; Compute returned 42.\r\n"
    );
    let b = linked(Backend::Aot);
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.output, b.output);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = linked(Backend::Jit);
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.output, c.output);
        assert_eq!(a.steps, c.steps);
        assert_eq!(a.calls, c.calls);
        assert!(c.jit_steps > 0);
    }
}
