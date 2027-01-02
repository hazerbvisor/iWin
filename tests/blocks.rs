//! Compare observable results of portable and native block dispatch against the
//! interpreter for all exact bundled standalone and linked fixture sets.
use std::process::Command;
use winpad::{apiset::Schema, run_input_sample, run_linked_with, run_with, Backend, Outcome};

const MODES: &[Backend] = &[
    Backend::Block,
    Backend::Aot,
    #[cfg(native_jit)]
    Backend::Jit,
    #[cfg(native_jit)]
    Backend::Hybrid,
];

fn compare(name: &str, run: impl Fn(Backend) -> Result<Outcome, String>) {
    let a = run(Backend::Interpreter).unwrap();
    for &mode in MODES {
        let b = run(mode).unwrap_or_else(|e| panic!("{name} {mode:?}: {e}"));
        assert_eq!(b.backend, mode, "{name}");
        assert_eq!(a.exit, b.exit, "{name}");
        assert_eq!(a.steps, b.steps, "{name}");
        assert_eq!(a.threads, b.threads, "{name}");
        assert_eq!(a.calls, b.calls, "{name}");
        assert_eq!(a.output, b.output, "{name}");
        assert_eq!(a.frame, b.frame, "{name}");
        assert_eq!(a.virtual_memory, b.virtual_memory, "{name}");
        assert_eq!(a.heap, b.heap, "{name}");
        if mode != Backend::Block {
            let n = b.native;
            assert!(n.aot_steps + n.jit_steps > 0, "{name} {mode:?}");
            assert!(n.aot_steps + n.jit_steps + n.interpreted <= b.steps);
            assert_eq!(
                n.aot_calls + n.jit_calls + n.interpreted,
                n.cache_hits + n.cache_misses
            );
            assert_eq!(n.jit_steps, b.jit_steps);
            assert_eq!(n.compilations > 0, n.jit_calls > 0);
            continue;
        }
        assert_eq!(b.native, Default::default());
        assert_eq!(b.jit_steps, 0, "{name}");
        assert_eq!(a.blocks, Default::default(), "{name}");
        assert!(b.blocks.instructions <= b.steps, "{name}");
        assert!(
            b.blocks.dispatches < b.blocks.instructions,
            "{name}: {:?}",
            b.blocks
        );
        assert!(
            (2..=16).contains(&b.blocks.max_slice),
            "{name}: {:?}",
            b.blocks
        );
    }
}

const STANDALONE: &[(&str, &[u8])] = &[
    ("hello", include_bytes!("../fixtures/hello.exe")),
    ("services", include_bytes!("../fixtures/services.exe")),
    ("draw", include_bytes!("../fixtures/draw.exe")),
    ("tls-root", include_bytes!("../fixtures/tls/tls-root.exe")),
    (
        "tls-thread",
        include_bytes!("../fixtures/tls/tls-thread.exe"),
    ),
    (
        "tls-lifecycle",
        include_bytes!("../fixtures/tls-lifecycle/tls-root.exe"),
    ),
    (
        "tls-main-exit",
        include_bytes!("../fixtures/tls-lifecycle/tls-main-exit.exe"),
    ),
    (
        "sync-root",
        include_bytes!("../fixtures/sync/sync-root.exe"),
    ),
    (
        "sync-handoff",
        include_bytes!("../fixtures/sync/sync-handoff.exe"),
    ),
    (
        "vmem-root",
        include_bytes!("../fixtures/vmem/vmem-root.exe"),
    ),
    (
        "vmem-nt-root",
        include_bytes!("../fixtures/vmem/vmem-nt-root.exe"),
    ),
    (
        "vmem-shared",
        include_bytes!("../fixtures/vmem/vmem-shared.exe"),
    ),
    (
        "heap-root",
        include_bytes!("../fixtures/heap/heap-root.exe"),
    ),
    (
        "heap-retained",
        include_bytes!("../fixtures/heap/heap-retained.exe"),
    ),
    (
        "environment-root",
        include_bytes!("../fixtures/environment/environment-root.exe"),
    ),
    (
        "unwind-root",
        include_bytes!("../fixtures/unwind/unwind-root.exe"),
    ),
    (
        "unwind-full-root",
        include_bytes!("../fixtures/unwind/unwind-full-root.exe"),
    ),
    (
        "syscall-root",
        include_bytes!("../fixtures/syscall/syscall-root.exe"),
    ),
];

#[test]
fn all_successful_standalone_fixtures_match() {
    for (name, bytes) in STANDALONE {
        compare(name, |mode| run_with(bytes, mode));
    }
}

fn dll(name: &str) -> Result<Vec<u8>, String> {
    Ok(match name {
        "wp-core.dll" => include_bytes!("../fixtures/modules/wp-core.dll").as_slice(),
        "wp-forward.dll" => include_bytes!("../fixtures/modules/wp-forward.dll"),
        "wp-attach-dep.dll" => include_bytes!("../fixtures/attach/wp-attach-dep.dll"),
        "wp-attach-root.dll" => include_bytes!("../fixtures/attach/wp-attach-root.dll"),
        "wp-attach-fail.dll" => include_bytes!("../fixtures/attach/wp-attach-fail.dll"),
        "wp-tls.dll" => include_bytes!("../fixtures/tls/wp-tls.dll"),
        "wp-tls-lifecycle.dll" => include_bytes!("../fixtures/tls-lifecycle/wp-tls-lifecycle.dll"),
        _ => return Err(format!("unexpected fixture: {name}")),
    }
    .to_vec())
}

#[test]
fn all_linked_fixture_sets_match() {
    let schema = Schema::parse(include_bytes!("../fixtures/sample.apiset")).unwrap();
    for (name, bytes, schema) in [
        (
            "client.exe",
            include_bytes!("../fixtures/modules/client.exe").as_slice(),
            Some(&schema),
        ),
        (
            "attach-root.exe",
            include_bytes!("../fixtures/attach/attach-root.exe").as_slice(),
            None,
        ),
        (
            "tls-linked.exe",
            include_bytes!("../fixtures/tls/tls-linked.exe").as_slice(),
            None,
        ),
        (
            "tls-linked.exe",
            include_bytes!("../fixtures/tls-lifecycle/tls-linked.exe").as_slice(),
            None,
        ),
        (
            "environment-linked.exe",
            include_bytes!("../fixtures/environment/environment-linked.exe").as_slice(),
            None,
        ),
    ] {
        compare(name, |mode| run_linked_with(bytes, name, schema, mode, dll));
    }
    let bytes = include_bytes!("../fixtures/attach/attach-fail.exe");
    assert_eq!(
        run_linked_with(bytes, "attach-fail.exe", None, Backend::Interpreter, dll).unwrap_err(),
        run_linked_with(bytes, "attach-fail.exe", None, Backend::Block, dll).unwrap_err()
    );
}

#[test]
fn original_input_and_negative_fixtures_match() {
    for (key, x, y) in [(b'A', 140, 90), (b'B', 240, 130)] {
        compare("input", |mode| run_input_sample(mode, key, x, y));
    }
    let bytes = include_bytes!("../fixtures/tls-lifecycle/tls-forbidden.exe");
    assert_eq!(
        run_with(bytes, Backend::Interpreter).unwrap_err(),
        run_with(bytes, Backend::Block).unwrap_err()
    );
    // This fixture tests rejection of invalid foreign-thread window/DC use by
    // handling the API errors *inside* the guest and exiting successfully.
    let bytes = include_bytes!("../fixtures/input/input-foreign-dc.exe");
    compare("input-foreign-dc", |mode| run_with(bytes, mode));
    let mut changed = include_bytes!("../fixtures/hello.exe").to_vec();
    let pos = changed.windows(5).position(|w| w == b"Hello").unwrap();
    changed[pos..pos + 5].copy_from_slice(b"Howdy");
    assert!(run_with(&changed, Backend::Interpreter)
        .unwrap()
        .output
        .starts_with(b"Howdy"));
    assert!(run_with(&changed, Backend::Block)
        .unwrap_err()
        .contains("exact bundled"));
}

#[test]
fn cli_reports_actual_batched_execution_not_native_jit() {
    let out = Command::new(env!("CARGO_BIN_EXE_winpad"))
        .args(["block", "fixtures/hello.exe"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("Portable block dispatches")
            && text.contains("no native JIT")
            && text.contains("Hello from Windows ARM64!"),
        "{text}"
    );
}
