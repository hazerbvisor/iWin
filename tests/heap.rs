use winpad::{run_with, Backend, Outcome};

const ROOT: &[u8] = include_bytes!("../fixtures/heap/heap-root.exe");
const STALE: &[u8] = include_bytes!("../fixtures/heap/heap-stale.exe");
const ZERO_READ: &[u8] = include_bytes!("../fixtures/heap/heap-zero-read.exe");
const OVERWRITE: &[u8] = include_bytes!("../fixtures/heap/heap-overwrite.exe");
const FETCH: &[u8] = include_bytes!("../fixtures/heap/heap-fetch.exe");
const BAD_FLAGS: &[u8] = include_bytes!("../fixtures/heap/heap-bad-flags.exe");

fn verify(out: &Outcome) {
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(
        out.output,
        b"Process heap: zero, resize, failure, shared ownership and free.\r\n"
    );
    assert_eq!(out.threads, 2);
    assert_eq!(out.steps, 567);
    assert_eq!(out.calls["GetProcessHeap"], 3);
    assert_eq!(out.calls["HeapAlloc"], 6);
    assert_eq!(out.calls["HeapFree"], 10);
    assert_eq!(out.calls["HeapReAlloc"], 8);
    assert_eq!(out.calls["HeapSize"], 15);
    assert_eq!((out.heap.live_count, out.heap.live_bytes), (0, 0));
    assert_eq!(
        (out.heap.peak_live_count, out.heap.peak_live_bytes),
        (3, 4160)
    );
    assert_eq!(out.virtual_memory, Default::default());
}
#[test]
fn process_heap_root() {
    verify(&run_with(ROOT, Backend::Interpreter).unwrap());
}
#[test]
fn invalid_heap_read_write_and_fetch_are_rejected() {
    for (sample, expected) in [
        (STALE, "guest heap read access fault"),
        (ZERO_READ, "guest heap read access fault"),
        (OVERWRITE, "guest heap write access fault"),
        (FETCH, "heap data arena is NX"),
        (BAD_FLAGS, "unsupported HeapAlloc flags"),
    ] {
        let err = run_with(sample, Backend::Interpreter).unwrap_err();
        assert!(err.contains(expected), "{err}");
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
fn heap_aot_parity() {
    parity(Backend::Aot);
}
#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn heap_jit_parity() {
    parity(Backend::Jit);
}

#[test]
fn retained_heap_stats_do_not_carry_into_new_processes() {
    const RETAINED: &[u8] = include_bytes!("../fixtures/heap/heap-retained.exe");
    let a = run_with(RETAINED, Backend::Interpreter).unwrap();
    assert_eq!(a.exit, 0, "{}", a.report());
    assert_eq!(a.output, b"Heap: retained 33 data bytes.\r\n");
    assert_eq!(a.steps, 69);
    assert_eq!(a.calls["HeapAlloc"], 2);
    assert_eq!(a.calls["HeapFree"], 1);
    assert_eq!((a.heap.live_count, a.heap.live_bytes), (1, 33));
    assert_eq!((a.heap.peak_live_count, a.heap.peak_live_bytes), (2, 33));
    let b = run_with(RETAINED, Backend::Aot).unwrap();
    assert_eq!(a.output, b.output);
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.calls, b.calls);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.heap, b.heap);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = run_with(RETAINED, Backend::Jit).unwrap();
        assert_eq!(a.output, c.output);
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.calls, c.calls);
        assert_eq!(a.steps, c.steps);
        assert_eq!(a.heap, c.heap);
    }
}
