use std::process::Command;
use winpad::{run_linked, Outcome};

const CLIENT: &[u8] = include_bytes!("../fixtures/attach/attach-root.exe");
const FAILED_CLIENT: &[u8] = include_bytes!("../fixtures/attach/attach-fail.exe");
const ROOT: &[u8] = include_bytes!("../fixtures/attach/wp-attach-root.dll");
const DEP: &[u8] = include_bytes!("../fixtures/attach/wp-attach-dep.dll");
const FAIL: &[u8] = include_bytes!("../fixtures/attach/wp-attach-fail.dll");
const STDOUT: &[u8] = b"DLL process attach: 17 -> 42.\r\n";

fn module(name: &str) -> Result<Vec<u8>, String> {
    match name {
        "wp-attach-root.dll" => Ok(ROOT.to_vec()),
        "wp-attach-dep.dll" => Ok(DEP.to_vec()),
        "wp-attach-fail.dll" => Ok(FAIL.to_vec()),
        _ => Err(format!("no such fixture: {name}")),
    }
}

fn check_success(out: Outcome) {
    assert_eq!(out.exit, 0);
    assert_eq!(out.steps, 81);
    assert_eq!(out.threads, 1);
    assert_eq!(out.output, STDOUT);
    assert_eq!(out.calls.len(), 3);
    for service in ["ExitProcess", "GetStdHandle", "WriteFile"] {
        assert_eq!(out.calls[service], 1);
    }
}

#[test]
fn initializes_dlls_in_dependency_order_before_executable() {
    let mut reads = Vec::new();
    let out = run_linked(CLIENT, "attach-root.exe", None, |name| {
        reads.push(name.to_owned());
        module(name)
    })
    .unwrap();
    assert_eq!(reads, ["wp-attach-root.dll", "wp-attach-dep.dll"]);
    // Both initializers compare the relocated HINSTANCE, static-attach
    // arguments and initial state. The EXE checks dependency/root markers.
    check_success(out);
    // A second process begins with fresh DLL state, not cached guest memory.
    check_success(run_linked(CLIENT, "attach-root.exe", None, module).unwrap());
}

#[test]
fn failed_dll_initialization_prevents_executable_entry() {
    let err = run_linked(FAILED_CLIENT, "attach-fail.exe", None, module).unwrap_err();
    assert!(
        err.contains("wp-attach-fail.dll DllMain returned FALSE"),
        "{err}"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_winpad"))
        .args([
            "link",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/fixtures/attach/attach-fail.exe"
            ),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    // The failing initializer writes the success marker before returning FALSE:
    // an incorrect startup would print the success message from the EXE.
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("wp-attach-fail.dll DllMain returned FALSE"));
}

fn replace(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert!(to.len() <= from.len());
    let mut result = data.to_vec();
    let offset = result
        .windows(from.len() + 1)
        .position(|bytes| &bytes[..from.len()] == from && bytes[from.len()] == 0)
        .unwrap();
    result[offset..offset + from.len()].fill(0);
    result[offset..offset + to.len()].copy_from_slice(to);
    result
}

#[test]
fn initializer_dependency_cycle_is_rejected_before_execution() {
    // A self-import in an original test module is enough to require an
    // ordering cycle. Its target export exists, so resolution can finish.
    let client = replace(CLIENT, b"wp-attach-root.dll", b"loop.dll");
    let root = replace(ROOT, b"wp-attach-dep.dll", b"loop.dll");
    let root = replace(&root, b"DependencyReady", b"RootReady");
    let err = run_linked(&client, "attach-root.exe", None, |name| {
        if name == "loop.dll" {
            Ok(root.clone())
        } else {
            module(name)
        }
    })
    .unwrap_err();
    assert!(
        err.contains("cyclic DLL process-attach dependencies"),
        "{err}"
    );
}

#[test]
fn nonexecutable_initializer_is_rejected_by_loader() {
    let mut root = ROOT.to_vec();
    let pe = u32::from_le_bytes(root[0x3c..0x40].try_into().unwrap()) as usize;
    // The fixture's RVA 0x3000 contains the relocated data pointer, not code.
    root[pe + 24 + 16..pe + 24 + 20].copy_from_slice(&0x3000u32.to_le_bytes());
    let err = run_linked(CLIENT, "attach-root.exe", None, |name| {
        if name == "wp-attach-root.dll" {
            Ok(root.clone())
        } else {
            module(name)
        }
    })
    .unwrap_err();
    assert!(err.contains("invalid ARM64 executable entry"), "{err}");
}
