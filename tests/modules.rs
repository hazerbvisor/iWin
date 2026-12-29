use winpad::{apiset::Schema, run_linked_with, Backend, Outcome};
const CLIENT: &[u8] = include_bytes!("../fixtures/modules/client.exe");
const CORE: &[u8] = include_bytes!("../fixtures/modules/wp-core.dll");
const FORWARD: &[u8] = include_bytes!("../fixtures/modules/wp-forward.dll");
const SCHEMA: &[u8] = include_bytes!("../fixtures/sample.apiset");

fn file(name: &str) -> Result<Vec<u8>, String> {
    match name {
        "wp-core.dll" => Ok(CORE.to_vec()),
        "wp-forward.dll" => Ok(FORWARD.to_vec()),
        _ => Err(format!("no such test module: {name}")),
    }
}
fn full(mode: Backend) -> Outcome {
    let schema = Schema::parse(SCHEMA).unwrap();
    let mut visited = Vec::new();
    let result = run_linked_with(CLIENT, "CLIENT.EXE", Some(&schema), mode, |n| {
        visited.push(n.to_owned());
        file(n)
    })
    .unwrap();
    assert_eq!(visited, ["wp-forward.dll", "wp-core.dll"]);
    result
}
fn replace(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert!(to.len() <= from.len());
    let mut out = data.to_vec();
    let i = out
        .windows(from.len() + 1)
        .position(|bytes| &bytes[..from.len()] == from && bytes[from.len()] == 0)
        .unwrap();
    out[i..i + from.len()].fill(0);
    out[i..i + to.len()].copy_from_slice(to);
    out
}
#[test]
fn two_dlls_real_guest_calls_and_aot_parity() {
    let a = full(Backend::Interpreter);
    let b = full(Backend::Aot);
    assert_eq!(a.exit, 0);
    assert_eq!(a.steps, 40);
    assert_eq!(a.output, b"Guest DLL returned 42.\r\n");
    assert_eq!(a.calls["GetCurrentThreadId"], 1);
    assert_eq!(a.calls["ExitProcess"], 1);
    assert_eq!(
        (a.exit, a.steps, a.calls, a.output),
        (b.exit, b.steps, b.calls, b.output)
    );
}
#[cfg(native_jit)]
#[test]
fn linked_jit_parity() {
    let a = full(Backend::Interpreter);
    let b = full(Backend::Jit);
    assert!(b.jit_steps > 0);
    assert_eq!(
        (a.exit, a.steps, a.calls, a.output),
        (b.exit, b.steps, b.calls, b.output)
    );
}
#[test]
fn linker_rejects_missing_dependencies_and_unknown_schema() {
    assert!(
        run_linked_with(CLIENT, "client.exe", None, Backend::Interpreter, file)
            .unwrap_err()
            .contains("schema")
    );
    let schema = Schema::parse(SCHEMA).unwrap();
    assert!(run_linked_with(
        CLIENT,
        "client.exe",
        Some(&schema),
        Backend::Interpreter,
        |name| {
            if name == "wp-core.dll" {
                Err("omitted".into())
            } else {
                file(name)
            }
        }
    )
    .unwrap_err()
    .contains("wp-core.dll"));
    let client = replace(CLIENT, b"Answer", b"Absent");
    assert!(run_linked_with(
        &client,
        "client.exe",
        Some(&schema),
        Backend::Interpreter,
        file
    )
    .unwrap_err()
    .contains("missing export"));
}
#[test]
fn ordinal_forwarding_and_cycle_protection() {
    let schema = Schema::parse(SCHEMA).unwrap();
    let forwarded = replace(FORWARD, b"wp-core.Compute", b"wp-core.#1");
    let out = run_linked_with(
        CLIENT,
        "client.exe",
        Some(&schema),
        Backend::Interpreter,
        |id| {
            if id == "wp-forward.dll" {
                Ok(forwarded.clone())
            } else {
                file(id)
            }
        },
    )
    .unwrap();
    assert_eq!(out.output, b"Guest DLL returned 42.\r\n");
    let client = replace(CLIENT, b"api-winpad-test-l1-1-0.dll", b"loop.dll");
    let cycle = replace(FORWARD, b"wp-core.Compute", b"loop.Answer");
    let err = run_linked_with(&client, "client.exe", None, Backend::Interpreter, |id| {
        if id == "loop.dll" {
            Ok(cycle.clone())
        } else {
            file(id)
        }
    })
    .unwrap_err();
    assert!(err.contains("cycle"), "{err}");
}
#[test]
fn compiled_dlls_must_match_bundled_bytes() {
    let schema = Schema::parse(SCHEMA).unwrap();
    let mut core = CORE.to_vec();
    core[6] ^= 1;
    let mut modes = vec![Backend::Aot];
    if cfg!(all(
        feature = "llvm-jit",
        target_os = "linux",
        target_arch = "x86_64"
    )) {
        modes.push(Backend::Jit);
    }
    for mode in modes {
        assert!(
            run_linked_with(CLIENT, "client.exe", Some(&schema), mode, |name| {
                if name == "wp-core.dll" {
                    Ok(core.clone())
                } else {
                    file(name)
                }
            })
            .is_err()
        );
    }
}

#[cfg(native_jit)]
#[test]
fn hybrid_runs_known_client_and_new_guest_dll_in_one_process() {
    let schema = Schema::parse(SCHEMA).unwrap();
    let result = run_linked_with(
        CLIENT,
        "client.exe",
        Some(&schema),
        Backend::Hybrid,
        |name| {
            let mut bytes = file(name)?;
            if name == "wp-core.dll" {
                bytes[7] ^= 1
            }
            Ok(bytes)
        },
    )
    .unwrap();
    let expected = full(Backend::Interpreter);
    assert_eq!(result.output, expected.output);
    assert_eq!(result.steps, expected.steps);
    assert_eq!(result.calls, expected.calls);
    assert_eq!(result.exit, expected.exit);
    assert!(result.native.aot_calls > 0 && result.native.jit_calls > 0);
}
