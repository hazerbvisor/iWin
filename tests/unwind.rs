use winpad::{pe, run_with, Backend};
const ROOT: &[u8] = include_bytes!("../fixtures/unwind/unwind-root.exe");
const BAD_HASH: &[u8] = include_bytes!("../fixtures/unwind/unwind-bad-hash.exe");
const BAD_ALIAS: &[u8] = include_bytes!("../fixtures/unwind/unwind-bad-alias.exe");

#[test]
fn canonical_original_frames_capture_actual_return_addresses() {
    let metadata = pe::metadata(ROOT).unwrap();
    let summary = metadata.unwind_summary.unwrap();
    assert!(
        summary.contains("3 verified canonical records"),
        "{summary}"
    );
    assert!(summary.contains("3 chained, 0 unchained"), "{summary}");
    let a = run_with(ROOT, Backend::Interpreter).unwrap();
    assert_eq!(a.exit, 0, "{}", a.report());
    assert_eq!(a.calls["RtlCaptureStackBackTrace"], 3);
    assert_eq!(a.threads, 1);
    assert_eq!(a.steps, 134);
    let b = run_with(ROOT, Backend::Aot).unwrap();
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
    assert_eq!(a.output, b.output);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = run_with(ROOT, Backend::Jit).unwrap();
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.steps, c.steps);
        assert_eq!(a.calls, c.calls);
        assert_eq!(a.output, c.output);
        assert_eq!(c.jit_steps, 9);
    }
}

#[test]
fn unsupported_hash_output_and_saved_frame_alias_fail() {
    let hash = run_with(BAD_HASH, Backend::Interpreter).unwrap_err();
    assert!(hash.contains("optional hash unsupported"), "{hash}");
    let alias = run_with(BAD_ALIAS, Backend::Interpreter).unwrap_err();
    assert!(alias.contains("output aliases saved frame"), "{alias}");
}

fn read_u32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}
fn exception_word_offset(data: &[u8]) -> usize {
    let pe = read_u32(data, 0x3c) as usize;
    let dir = pe + 24 + 112 + 3 * 8;
    let rva = read_u32(data, dir);
    let n = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().unwrap());
    let opt = u16::from_le_bytes(data[pe + 20..pe + 22].try_into().unwrap());
    let table = pe + 24 + opt as usize;
    for i in 0..n as usize {
        let sh = table + 40 * i;
        let start = read_u32(data, sh + 12);
        let raw = read_u32(data, sh + 20);
        let len = read_u32(data, sh + 16);
        if rva >= start && rva - start < len {
            return (raw + rva - start + 4) as usize;
        }
    }
    panic!("no exception directory raw mapping")
}
#[test]
fn pac_metadata_not_accepted_as_unsigned_or_executable_unwind() {
    // Alter only the original test PE's first packed CR field; no
    // protected code or executable payload is copied or manipulated.
    let mut changed = ROOT.to_vec();
    let at = exception_word_offset(&changed);
    let word = (read_u32(&changed, at) & !(3 << 21)) | (2 << 21);
    changed[at..at + 4].copy_from_slice(&word.to_le_bytes());
    let summary = pe::metadata(&changed).unwrap().unwind_summary.unwrap();
    assert!(
        summary.contains("PAC-signed ARM64 packed unwind unsupported"),
        "{summary}"
    );
    let error = run_with(&changed, Backend::Interpreter).unwrap_err();
    assert!(
        error.contains("unsupported ARM64 unwind metadata"),
        "{error}"
    );
    assert!(run_with(&changed, Backend::Aot).is_err());
}

#[test]
fn packed_metadata_is_immutable_and_does_not_relax_loader_guards() {
    let pe = read_u32(ROOT, 0x3c) as usize;
    let opt = pe + 24;
    let d = opt + 112 + 3 * 8;
    let pdata = read_u32(ROOT, d);
    let n = u16::from_le_bytes(ROOT[pe + 6..pe + 8].try_into().unwrap());
    let len = u16::from_le_bytes(ROOT[pe + 20..pe + 22].try_into().unwrap());
    let sh = (0..n as usize)
        .map(|i| opt + len as usize + i * 40)
        .find(|&sh| read_u32(ROOT, sh + 12) == pdata)
        .unwrap();
    // A writable .pdata section is unsupported for read-only capture.
    let mut writable = ROOT.to_vec();
    let chars = read_u32(&writable, sh + 36) | 0x8000_0000;
    writable[sh + 36..sh + 40].copy_from_slice(&chars.to_le_bytes());
    let summary = pe::metadata(&writable).unwrap().unwind_summary.unwrap();
    assert!(
        summary.contains("immutable file-backed metadata"),
        "{summary}"
    );
    assert!(run_with(&writable, Backend::Interpreter)
        .unwrap_err()
        .contains("unsupported ARM64 unwind metadata"));

    let mut malformed = ROOT.to_vec();
    malformed[d + 4..d + 8].copy_from_slice(&7u32.to_le_bytes());
    let summary = pe::metadata(&malformed).unwrap().unwind_summary.unwrap();
    assert!(
        summary.contains("exception directory length/alignment"),
        "{summary}"
    );

    // Existing guard/hybrid admission remains independent of supported
    // packed records. These are mutations of our own original fixture.
    let mut load_config = ROOT.to_vec();
    let config = opt + 112 + 10 * 8;
    load_config[config..config + 4].copy_from_slice(&pdata.to_le_bytes());
    load_config[config + 4..config + 8].copy_from_slice(&8u32.to_le_bytes());
    assert!(pe::load(&load_config, None)
        .unwrap_err()
        .contains("load configuration"));
    let mut hybrid = ROOT.to_vec();
    hybrid[pe + 4..pe + 6].copy_from_slice(&0xa64eu16.to_le_bytes());
    assert!(pe::load(&hybrid, None)
        .unwrap_err()
        .contains("ARM64EC and ARM64X"));
}

const FULL: &[u8] = include_bytes!("../fixtures/unwind/unwind-full-root.exe");

#[test]
fn actual_original_full_xdata_record_and_mixed_packed_frames() {
    let summary = pe::metadata(FULL).unwrap().unwind_summary.unwrap();
    assert!(
        summary.contains("3 verified canonical records"),
        "{summary}"
    );
    assert!(summary.contains("2 packed, 1 full xdata"), "{summary}");
    let a = run_with(FULL, Backend::Interpreter).unwrap();
    assert_eq!(a.exit, 0, "{}", a.report());
    assert_eq!(a.calls["RtlCaptureStackBackTrace"], 3);
    assert_eq!(a.steps, 135);
    let b = run_with(FULL, Backend::Aot).unwrap();
    assert_eq!(a.exit, b.exit);
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.calls, b.calls);
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    {
        let c = run_with(FULL, Backend::Jit).unwrap();
        assert_eq!(a.exit, c.exit);
        assert_eq!(a.steps, c.steps);
        assert_eq!(a.calls, c.calls);
        assert_eq!(c.jit_steps, 9);
    }
}

fn rva_file(data: &[u8], rva: u32) -> usize {
    let pe = read_u32(data, 0x3c) as usize;
    let opt = u16::from_le_bytes(data[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let n = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().unwrap()) as usize;
    for i in 0..n {
        let sh = pe + 24 + opt + i * 40;
        let begin = read_u32(data, sh + 12);
        let extent = read_u32(data, sh + 16);
        let raw = read_u32(data, sh + 20);
        if rva >= begin && rva - begin < extent {
            return (raw + rva - begin) as usize;
        }
    }
    panic!("no original file-backed RVA");
}

#[test]
fn altered_full_xdata_metadata_does_not_enable_unsigned_capture() {
    let pe = read_u32(FULL, 0x3c) as usize;
    let dir = pe + 24 + 112 + 3 * 8;
    let at = rva_file(FULL, read_u32(FULL, dir));
    let len = read_u32(FULL, dir + 4) as usize;
    let record = (at..at + len)
        .step_by(8)
        .find(|&r| read_u32(FULL, r + 4) & 3 == 0)
        .unwrap();
    let xdata = rva_file(FULL, read_u32(FULL, record + 4));
    let header = read_u32(FULL, xdata);
    assert_eq!((header >> 18) & 3, 0);
    assert_eq!((header >> 20) & 1, 0);
    assert_eq!((header >> 21) & 1, 0);
    assert_eq!((header >> 22) & 31, 1);
    let scope = read_u32(FULL, xdata + 4);
    assert_eq!((scope >> 18) & 15, 0);

    // Every alteration is only metadata in our original assembly file.
    // Preserve actual code and never treat a PAC marker as unsigned.
    for (offset, word) in [
        (xdata, header | (1 << 18)),         // version
        (xdata, header | (1 << 20)),         // exception handler
        (xdata + 4, scope | (1 << 18)),      // reserved scope bits
        (xdata + 4, scope | (0x3ff << 22)),  // invalid epilog index
        (xdata + 4, (scope & !0x3ffff) | 2), // prologue/epilogue overlap
    ] {
        let mut data = FULL.to_vec();
        data[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        let summary = pe::metadata(&data).unwrap().unwind_summary.unwrap();
        assert!(summary.contains("stack capture unsupported"), "{summary}");
        assert!(run_with(&data, Backend::Interpreter)
            .unwrap_err()
            .contains("unsupported ARM64 unwind metadata"));
        assert!(run_with(&data, Backend::Aot).is_err());
    }
    let mut signed = FULL.to_vec();
    signed[xdata + 8] = 0xfc;
    let summary = pe::metadata(&signed).unwrap().unwind_summary.unwrap();
    assert!(summary.contains("stack capture unsupported"), "{summary}");
    assert!(run_with(&signed, Backend::Interpreter)
        .unwrap_err()
        .contains("unsupported ARM64 unwind metadata"));
}
