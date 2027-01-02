//! The synthetic ntdll syscall layer: immutable `svc #slot; ret` guest stubs.
use winpad::{run_with, Backend};

const ROOT: &[u8] = include_bytes!("../fixtures/syscall/syscall-root.exe");
const MESSAGE: &[u8] = b"NT syscall stubs: 42.\r\n";

#[test]
fn syscall_stub_fixture_matches_all_engines() {
    let base = run_with(ROOT, Backend::Interpreter).unwrap();
    assert_eq!(base.exit, 0);
    assert_eq!(base.output, MESSAGE);
    assert_eq!(base.calls["NtQuerySystemTime"], 1);
    assert_eq!(base.calls["NtAllocateVirtualMemory"], 1);
    assert_eq!(base.calls["NtFreeVirtualMemory"], 1);
    let mut modes = vec![Backend::Block, Backend::Aot];
    #[cfg(native_jit)]
    modes.extend([Backend::Jit, Backend::Hybrid]);
    for mode in modes {
        let run = run_with(ROOT, mode).unwrap();
        assert_eq!(run.exit, base.exit, "{mode:?}");
        assert_eq!(run.steps, base.steps, "{mode:?}");
        assert_eq!(run.calls, base.calls, "{mode:?}");
        assert_eq!(run.output, base.output, "{mode:?}");
        assert_eq!(run.threads, base.threads, "{mode:?}");
        if !matches!(mode, Backend::Block) {
            assert!(run.native.aot_steps + run.native.jit_steps > 0, "{mode:?}");
        }
    }
}
