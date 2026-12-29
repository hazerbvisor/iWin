use winpad::{pe, run, run_linked};

const CLIENT: &[u8] = include_bytes!("../fixtures/bound/bound-client.exe");
const OPTIONAL: &[u8] = include_bytes!("../fixtures/bound/bound-optional.exe");
const STALE_SLOT: &[u8] = include_bytes!("../fixtures/bound/bound-stale-slot.exe");
const STALE_STAMP: &[u8] = include_bytes!("../fixtures/bound/bound-stale-stamp.exe");
const DLL: &[u8] = include_bytes!("../fixtures/delay/wp-delay.dll");

#[test]
fn reserved_bound_table_falls_back_to_normal_resolution_and_guest_headers() {
    let mut reads = 0;
    let result = run_linked(CLIENT, "bound-client.exe", None, |name| {
        assert_eq!(name, "wp-delay.dll");
        reads += 1;
        Ok(DLL.to_vec())
    })
    .unwrap();
    println!("{}", result.report());
    assert_eq!(reads, 1);
    assert_eq!(result.exit, 0);
    assert_eq!(result.steps, 178);
    assert_eq!(
        result.output,
        b"Bound reservation cached: 42, 43; guest headers OK.\r\n"
    );
    assert_eq!(result.calls.get("LoadLibraryA"), Some(&1));
    assert_eq!(result.calls.get("GetProcAddress"), Some(&1));
    let info = pe::metadata(CLIENT).unwrap();
    assert!(matches!(
        info.delay_layout,
        Some(pe::DelayLayoutSummary::AcceptedReserved {
            descriptors: 1,
            imports: 1,
            reserved_tables: 1,
            shared_slots: 0
        })
    ));
}

#[test]
fn reserved_bound_table_without_call_never_loads() {
    let result = run_linked(OPTIONAL, "bound-optional.exe", None, |_| {
        panic!("unused reservation read a DLL file")
    })
    .unwrap();
    println!("{}", result.report());
    assert_eq!(result.exit, 0);
    assert_eq!(result.steps, 27);
    assert_eq!(result.output, b"Bound reservation unused.\r\n");
    assert!(!result.calls.contains_key("LoadLibraryA"));
    assert!(!result.calls.contains_key("GetProcAddress"));
    assert_eq!(run(OPTIONAL).unwrap().output, result.output);
}

#[test]
fn stale_bound_pointer_or_timestamp_never_admitted_or_used() {
    for (file, reason) in [
        (STALE_SLOT, "nonzero stale data"),
        (STALE_STAMP, "timestamp"),
    ] {
        let error = run_linked(file, "bad-bound.exe", None, |_| {
            panic!("rejected original fixture read a DLL file")
        })
        .unwrap_err();
        assert!(error.contains(reason), "{error}");
        let info = pe::metadata(file).unwrap();
        assert!(matches!(
            info.delay_layout,
            Some(pe::DelayLayoutSummary::Rejected(_))
        ));
    }
}
