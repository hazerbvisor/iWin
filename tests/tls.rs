use winpad::{execute, pe, run_linked_with, run_with, Backend, Outcome};
const ROOT: &[u8] = include_bytes!("../fixtures/tls/tls-root.exe");
const LINKED: &[u8] = include_bytes!("../fixtures/tls/tls-linked.exe");
const THREAD: &[u8] = include_bytes!("../fixtures/tls/tls-thread.exe");
const DLL: &[u8] = include_bytes!("../fixtures/tls/wp-tls.dll");
const MESSAGE: &[u8] = b"Static TLS callbacks: 29 + 13 = 42.\r\n";

fn file(name: &str) -> Result<Vec<u8>, String> {
    match name {
        "wp-tls.dll" => Ok(DLL.to_vec()),
        _ => Err("unexpected module".into()),
    }
}
fn equal(reference: &Outcome, result: &Outcome) {
    assert_eq!(reference.output, MESSAGE);
    assert_eq!(reference.exit, 0);
    assert_eq!(reference.steps, result.steps);
    assert_eq!(reference.calls, result.calls);
    assert_eq!(reference.output, result.output);
    assert_eq!(reference.exit, result.exit);
    assert_eq!(reference.threads, result.threads);
}
fn compiled(mode: Backend) {
    let reference = run_with(ROOT, Backend::Interpreter).unwrap();
    let result = run_with(ROOT, mode).unwrap();
    equal(&reference, &result);
    assert_eq!(result.jit_steps > 0, mode == Backend::Jit);
    let reference =
        run_linked_with(LINKED, "tls-linked.exe", None, Backend::Interpreter, file).unwrap();
    let result = run_linked_with(LINKED, "tls-linked.exe", None, mode, file).unwrap();
    equal(&reference, &result);
    assert_eq!(result.jit_steps > 0, mode == Backend::Jit);
    let reference = run_with(THREAD, Backend::Interpreter).unwrap();
    let result = run_with(THREAD, mode).unwrap();
    equal(&reference, &result);
    assert_eq!(result.threads, 2);
    assert_eq!(result.calls["CreateThread"], 1);
}
#[test]
fn tls_storage_and_callback_order() {
    compiled(Backend::Aot);
    let result = execute(ROOT, Some(0x230000), 500).unwrap();
    equal(&run_with(ROOT, Backend::Interpreter).unwrap(), &result);
}
#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn jit_tls_callback_parity() {
    compiled(Backend::Jit);
}
fn field(file: &[u8], off: usize) -> usize {
    u32::from_le_bytes(file[off..off + 4].try_into().unwrap()) as usize
}
fn raw(file: &[u8], rva: usize) -> usize {
    let pe = field(file, 0x3c);
    let count = u16::from_le_bytes(file[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    for i in 0..count {
        let section = pe + 24 + optional + i * 40;
        let vr = field(file, section + 12);
        let size = field(file, section + 16);
        if vr <= rva && rva - vr < size {
            return field(file, section + 20) + rva - vr;
        }
    }
    panic!("fixture RVA not file-backed");
}
fn tls_dir(file: &[u8]) -> (usize, usize) {
    let pe = field(file, 0x3c);
    let dir = pe + 24 + 112 + 9 * 8;
    (dir, raw(file, field(file, dir)))
}
fn set64(file: &mut [u8], off: usize, n: u64) {
    file[off..off + 8].copy_from_slice(&n.to_le_bytes());
}
#[test]
fn malformed_tls_fails_before_guest_start() {
    let (_, t) = tls_dir(ROOT);
    let image = pe::load(ROOT, None).unwrap();
    let valid_index = image.tls.as_ref().unwrap().index;
    let callback_table = u64::from_le_bytes(ROOT[t + 24..t + 32].try_into().unwrap());
    let raw_table = raw(ROOT, (callback_table - image.base) as usize);
    // Index outside guest or into immutable code, callback array into writable
    // data, callback pointer outside image or into data, misaligned target.
    for (off, new) in [
        (t + 16, 1),
        (t + 16, image.entry),
        (t + 24, valid_index),
        (t + 24, 1),
        (raw_table, 1),
        (raw_table, valid_index),
        (raw_table, image.entry + 1),
        (t + 8, 1),
        (t + 8, image.base + 0x4000),
    ] {
        let mut bytes = ROOT.to_vec();
        set64(&mut bytes, off, new);
        let result = pe::load(&bytes, None);
        assert!(
            result.unwrap_err().contains("TLS"),
            "accepted mutation offset {off:#x}"
        );
    }
    for (off, n) in [(t + 32, 4097u32), (t + 36, 1u32)] {
        let mut bytes = ROOT.to_vec();
        bytes[off..off + 4].copy_from_slice(&n.to_le_bytes());
        assert!(pe::load(&bytes, None).unwrap_err().contains("TLS"));
    }
    let mut bytes = ROOT.to_vec();
    let exception = field(ROOT, 0x3c) + 24 + 112 + 3 * 8;
    bytes[exception..exception + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[exception + 4..exception + 8].copy_from_slice(&8u32.to_le_bytes());
    assert!(pe::load(&bytes, None).unwrap_err().contains("unwind"));
    let mut bytes = ROOT.to_vec();
    let (dir, _) = tls_dir(ROOT);
    bytes[dir + 4..dir + 8].copy_from_slice(&8u32.to_le_bytes());
    assert!(pe::load(&bytes, None).unwrap_err().contains("TLS"));
    let result = run_with(THREAD, Backend::Interpreter).unwrap();
    assert_eq!(result.exit, 0);
    assert_eq!(result.output, MESSAGE);
    assert_eq!(result.threads, 2);
    assert_eq!(result.calls["CreateThread"], 1);
}
#[test]
fn callback_table_requires_terminator_and_no_duplicate_callbacks() {
    let (_, t) = tls_dir(ROOT);
    let image = pe::load(ROOT, None).unwrap();
    let addr = u64::from_le_bytes(ROOT[t + 24..t + 32].try_into().unwrap());
    let off = raw(ROOT, (addr - image.base) as usize);
    let mut bytes = ROOT.to_vec();
    set64(
        &mut bytes,
        off + 8,
        image.tls.as_ref().unwrap().callbacks[0],
    );
    assert!(run_with(&bytes, Backend::Interpreter)
        .unwrap_err()
        .contains("duplicate"));
    let mut bytes = ROOT.to_vec();
    // Replace NULL with a valid callback so the following TLS metadata
    // cannot be misinterpreted as an unbounded callback table.
    set64(
        &mut bytes,
        off + 16,
        image.tls.as_ref().unwrap().callbacks[0],
    );
    assert!(pe::load(&bytes, None).unwrap_err().contains("TLS"));
}
