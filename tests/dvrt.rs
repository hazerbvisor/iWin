//! Entry-point regression; accepts no arbitrary data or PE input.
use std::process::Command;

#[test]
fn synthetic_data_transaction_matches_expected_vector_and_rollback() {
    let report = winpad::dvrt_selftest().unwrap();
    assert!(report.contains("Original synthetic data only (ARM64X v1)"));
    assert!(report.contains("zero-fill=2, value=2, delta=2"));
    assert!(report.contains("17 bytes changed"));
    assert!(report.contains("late rollback verified"));
    assert!(report.contains("No PE or executable image transformed"));
    let cli = Command::new(env!("CARGO_BIN_EXE_winpad"))
        .arg("dvrt-selftest")
        .output()
        .unwrap();
    assert!(cli.status.success());
    assert_eq!(String::from_utf8(cli.stdout).unwrap().trim(), report);
    assert!(cli.stderr.is_empty());
}

#[test]
fn synthetic_entry_point_refuses_extra_file_arguments() {
    let cli = Command::new(env!("CARGO_BIN_EXE_winpad"))
        .args(["dvrt-selftest", "no-such-input.exe"])
        .output()
        .unwrap();
    assert!(!cli.status.success());
    assert!(cli.stdout.is_empty());
    assert!(String::from_utf8(cli.stderr)
        .unwrap()
        .contains("accepts no input files"));
}

#[test]
fn original_pe_metadata_counts_symbol6_but_remains_nonexecutable() {
    // Original hello.exe augmented in memory with one new synthetic
    // relocation record targeting its otherwise unused plain .data.
    // The original is never overwritten or executed as a hybrid image.
    let mut file = include_bytes!("../fixtures/hello.exe").to_vec();
    fn u16_at(b: &[u8], p: usize) -> usize {
        u16::from_le_bytes(b[p..p + 2].try_into().unwrap()) as usize
    }
    fn u32_at(b: &[u8], p: usize) -> usize {
        u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize
    }
    fn set(b: &mut [u8], p: usize, value: u32) {
        b[p..p + 4].copy_from_slice(&value.to_le_bytes());
    }
    let pe = u32_at(&file, 0x3c);
    let opt = pe + 24;
    let sections = opt + u16_at(&file, pe + 20);
    let rdata = sections + 40;
    let data = sections + 80;
    let raw_rdata = u32_at(&file, rdata + 20);
    assert_eq!(u32_at(&file, rdata + 12), 0x2000);
    assert_eq!(u32_at(&file, data + 12), 0x3000);
    // New original metadata stays in unused file-backed read-only bytes.
    set(&mut file, rdata + 8, 512);
    set(&mut file, data + 8, 512);
    let config = raw_rdata + 0x100;
    let dir10 = opt + 112 + 10 * 8;
    set(&mut file, dir10, 0x2100);
    set(&mut file, dir10 + 4, 232);
    set(&mut file, config, 232);
    set(&mut file, config + 224, 0xc0);
    file[config + 228..config + 230].copy_from_slice(&2u16.to_le_bytes());
    let table = raw_rdata + 0xc0;
    assert!(file[table..table + 32].iter().all(|&v| v == 0));
    set(&mut file, table, 1);
    set(&mut file, table + 4, 24);
    file[table + 8..table + 16].copy_from_slice(&6u64.to_le_bytes());
    set(&mut file, table + 16, 12);
    set(&mut file, table + 20, 0x3000);
    set(&mut file, table + 24, 12);
    file[table + 28..table + 30].copy_from_slice(&0x8040u16.to_le_bytes());
    let unchanged = file.clone();

    let metadata = winpad::pe::metadata(&file).unwrap();
    let config = metadata.load_config.as_ref().unwrap();
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    let dvrt = config.dynamic_relocations.as_ref().unwrap();
    assert!(dvrt.records_complete);
    assert_eq!(dvrt.arm64x_v1_payloads.len(), 1);
    assert_eq!(dvrt.arm64x_v1_payloads[0].zero_fill, 1);
    assert!(config
        .report_lines()
        .join("\n")
        .contains("no fixups applied"));
    assert!(metadata
        .unsupported
        .iter()
        .any(|reason| reason.contains("load configuration")));
    assert!(winpad::pe::load(&file, None)
        .unwrap_err()
        .contains("load configuration"));
    assert!(winpad::run(&file)
        .unwrap_err()
        .contains("load configuration"));
    assert_eq!(file, unchanged);
}
