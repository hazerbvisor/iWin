use winpad::{run, run_linked, run_linked_with, Backend};
const CLIENT: &[u8] = include_bytes!("../fixtures/delay/delay-client.exe");
const OPTIONAL: &[u8] = include_bytes!("../fixtures/delay/delay-optional.exe");
const DLL: &[u8] = include_bytes!("../fixtures/delay/wp-delay.dll");
const MISSING_SYMBOL: &[u8] = include_bytes!("../fixtures/delay/wp-delay-missing.dll");

#[test]
fn genuine_delay_thunk_loads_and_binds_once() {
    let mut reads = Vec::new();
    let result = run_linked(CLIENT, "delay-client.exe", None, |name| {
        reads.push(name.to_owned());
        assert_eq!(name, "wp-delay.dll");
        Ok(DLL.to_vec())
    })
    .unwrap();
    assert_eq!(reads, ["wp-delay.dll"]);
    assert_eq!(result.exit, 0);
    assert_eq!(result.steps, 126);
    assert_eq!(result.output, b"Delay import cached: 42, 43.\r\n");
    assert_eq!(result.calls.get("LoadLibraryA"), Some(&1));
    assert_eq!(result.calls.get("GetProcAddress"), Some(&1));
}

#[test]
fn uncalled_delay_dependency_never_reads_store_or_calls_helper() {
    let result = run_linked(OPTIONAL, "delay-optional.exe", None, |_| {
        panic!("optional delayed DLL was read at startup")
    })
    .unwrap();
    assert_eq!(result.exit, 0);
    assert_eq!(result.steps, 27);
    assert_eq!(result.output, b"Delay import unused.\r\n");
    assert!(!result.calls.contains_key("LoadLibraryA"));
    assert!(!result.calls.contains_key("GetProcAddress"));
    assert_eq!(run(OPTIONAL).unwrap().output, result.output);
}

#[test]
fn delayed_absent_dll_and_export_fail_only_on_first_use() {
    let mut reads = 0;
    let absent = run_linked(CLIENT, "delay-client.exe", None, |name| {
        reads += 1;
        assert_eq!(name, "wp-delay.dll");
        Err("fixture unavailable".into())
    })
    .unwrap();
    assert_eq!(reads, 1);
    assert_eq!(absent.exit, 61);
    assert_eq!(absent.calls.get("LoadLibraryA"), Some(&1));
    assert!(!absent.calls.contains_key("GetProcAddress"));
    assert!(absent.output.is_empty());
    let missing = run_linked(CLIENT, "delay-client.exe", None, |_| {
        Ok(MISSING_SYMBOL.to_vec())
    })
    .unwrap();
    assert_eq!(missing.exit, 62);
    assert_eq!(missing.calls.get("LoadLibraryA"), Some(&1));
    assert_eq!(missing.calls.get("GetProcAddress"), Some(&1));
    assert!(missing.output.is_empty());
}

#[test]
fn malformed_dll_and_unapproved_compiled_path_fail_closed() {
    let error = run_linked(CLIENT, "delay-client.exe", None, |_| {
        Ok(b"not a PE".to_vec())
    })
    .unwrap_err();
    assert!(error.contains("dynamic loading wp-delay.dll"));
    let error = run_linked_with(CLIENT, "delay-client.exe", None, Backend::Aot, |_| {
        panic!("unapproved compiled image was admitted")
    })
    .unwrap_err();
    assert!(error.contains("requires"));
}

#[test]
fn original_delay_layout_diagnostic_is_nonexecuting() {
    use winpad::pe::{metadata, DelayLayoutSummary};
    let info = metadata(CLIENT).unwrap();
    assert!(matches!(
        info.delay_layout,
        Some(DelayLayoutSummary::Accepted {
            descriptors: 1,
            imports: 1
        })
    ));
    assert_eq!(info.imports.len(), info.eager_imports + 1);
    // A protected-table validation failure remains diagnostic rather than
    // suppressing the ordinary dependency inventory.
    let mut malformed = CLIENT.to_vec();
    let pe = u32::from_le_bytes(malformed[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let sections =
        opt + u16::from_le_bytes(malformed[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let delay_rva = u32::from_le_bytes(
        malformed[opt + 112 + 13 * 8..opt + 116 + 13 * 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let count = u16::from_le_bytes(malformed[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let mut delay_raw = None;
    for i in 0..count {
        let at = sections + i * 40;
        let va = u32::from_le_bytes(malformed[at + 12..at + 16].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(malformed[at + 16..at + 20].try_into().unwrap()) as usize;
        let raw = u32::from_le_bytes(malformed[at + 20..at + 24].try_into().unwrap()) as usize;
        if delay_rva >= va && delay_rva - va < size {
            delay_raw = Some(raw + delay_rva - va);
            break;
        }
    }
    // Advertise unload IAT, which the bounded runtime explicitly rejects.
    let pos = delay_raw.unwrap() + 24;
    malformed[pos..pos + 4].copy_from_slice(&1u32.to_le_bytes());
    let info = metadata(&malformed).unwrap();
    assert!(matches!(
        info.delay_layout,
        Some(DelayLayoutSummary::Rejected(_))
    ));
    assert_eq!(info.imports.len(), info.eager_imports + 1);
    assert!(winpad::pe::load(&malformed, None).is_err());
}

#[cfg(native_jit)]
#[test]
fn hybrid_compiles_delay_loaded_code_on_first_use() {
    let result = run_linked_with(CLIENT, "delay-client.exe", None, Backend::Hybrid, |name| {
        assert_eq!(name, "wp-delay.dll");
        Ok(DLL.to_vec())
    })
    .unwrap();
    assert_eq!(result.steps, 126);
    assert_eq!(result.output, b"Delay import cached: 42, 43.\r\n");
    assert_eq!(result.calls["LoadLibraryA"], 1);
    assert!(result.native.jit_calls > result.native.compilations);
}
