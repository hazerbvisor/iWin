use winpad::{
    apiset::Schema,
    inventory::{inventory, Resolution},
};
const CLIENT: &[u8] = include_bytes!("../fixtures/modules/client.exe");
const CORE: &[u8] = include_bytes!("../fixtures/modules/wp-core.dll");
const FORWARD: &[u8] = include_bytes!("../fixtures/modules/wp-forward.dll");
const SCHEMA: &[u8] = include_bytes!("../fixtures/sample.apiset");

fn file(name: &str) -> Result<Vec<u8>, String> {
    match name {
        "wp-core.dll" => Ok(CORE.to_vec()),
        "wp-forward.dll" => Ok(FORWARD.to_vec()),
        _ => Err("not supplied".into()),
    }
}

fn replace(data: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    assert!(new.len() <= old.len());
    let mut result = data.to_vec();
    let i = result
        .windows(old.len() + 1)
        .position(|b| &b[..old.len()] == old && b[old.len()] == 0)
        .unwrap();
    result[i..i + old.len()].fill(0);
    result[i..i + new.len()].copy_from_slice(new);
    result
}

#[test]
fn follows_contract_forwarder_dll_import_and_service() {
    let schema = Schema::parse(SCHEMA).unwrap();
    let mut reads = Vec::new();
    let result = inventory(CLIENT, "CLIENT.EXE", Some(&schema), |n| {
        reads.push(n.to_owned());
        file(n)
    })
    .unwrap();
    assert_eq!(reads, ["wp-forward.dll", "wp-core.dll"]);
    assert_eq!(result.modules.len(), 3);
    assert!(result.complete(), "{}", result.report());
    assert!(result
        .edges
        .iter()
        .any(|e| e.requested_module == "api-winpad-test-l1-1-0.dll"
            && e.resolved_module.as_deref() == Some("wp-forward.dll")
            && matches!(e.resolution, Resolution::Forward(_))));
    assert!(result.edges.iter().any(|e| e.importer == "wp-forward.dll"
        && e.symbol == "Compute"
        && e.resolution == Resolution::Export));
    assert!(result.edges.iter().any(|e| e.importer == "wp-core.dll"
        && e.symbol == "GetCurrentThreadId"
        && e.resolution == Resolution::Service));
    assert!(result.report().contains("no execution"));
}

#[test]
fn missing_schema_reports_other_imports() {
    let result = inventory(CLIENT, "client.exe", None, |_| {
        panic!("unexpected module lookup")
    })
    .unwrap();
    assert!(!result.complete());
    assert!(result
        .edges
        .iter()
        .any(|e| e.resolution == Resolution::UnresolvedContract));
    assert!(result
        .edges
        .iter()
        .any(|e| e.symbol == "WriteFile" && e.resolution == Resolution::Service));
}

#[test]
fn missing_and_malformed_module_report_partial_inventory() {
    let schema = Schema::parse(SCHEMA).unwrap();
    for malformed in [false, true] {
        let result = inventory(CLIENT, "client.exe", Some(&schema), |n| {
            if n == "wp-core.dll" {
                if malformed {
                    Ok(vec![1, 2, 3])
                } else {
                    Err("unavailable".into())
                }
            } else {
                file(n)
            }
        })
        .unwrap();
        assert_eq!(result.modules.len(), 2);
        assert!(!result.complete());
        assert!(result.edges.iter().any(|e| {
            e.resolved_module.as_deref() == Some("wp-core.dll")
                && e.resolution
                    == if malformed {
                        Resolution::UnreadableModule
                    } else {
                        Resolution::MissingModule
                    }
        }));
        assert!(result
            .edges
            .iter()
            .any(|e| e.symbol == "ExitProcess" && e.resolution == Resolution::Service));
    }
}

#[test]
fn named_and_ordinal_symbols_are_checked() {
    let schema = Schema::parse(SCHEMA).unwrap();
    let client = replace(CLIENT, b"Answer", b"Absent");
    let result = inventory(&client, "client.exe", Some(&schema), file).unwrap();
    assert!(result
        .edges
        .iter()
        .any(|e| e.symbol == "Absent" && e.resolution == Resolution::MissingSymbol));
    let forward = replace(FORWARD, b"wp-core.Compute", b"wp-core.#1");
    let result = inventory(CLIENT, "client.exe", Some(&schema), |n| {
        if n == "wp-forward.dll" {
            Ok(forward.clone())
        } else {
            file(n)
        }
    })
    .unwrap();
    assert!(result.complete());
    assert!(result
        .edges
        .iter()
        .any(|e| e.symbol == "#1" && e.resolution == Resolution::Export));
}

#[test]
fn forwarder_cycle_and_unsafe_module_name_do_not_expand() {
    let client = replace(CLIENT, b"api-winpad-test-l1-1-0.dll", b"loop.dll");
    let forward = replace(FORWARD, b"wp-core.Compute", b"loop.Answer");
    let mut calls = 0;
    let result = inventory(&client, "client.exe", None, |n| {
        calls += 1;
        assert_eq!(n, "loop.dll");
        Ok(forward.clone())
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert!(result
        .edges
        .iter()
        .any(|e| e.resolution == Resolution::ForwarderCycle));
    let client = replace(CLIENT, b"api-winpad-test-l1-1-0.dll", b"con.dll");
    let result = inventory(&client, "client.exe", None, |_| {
        panic!("unsafe module lookup")
    })
    .unwrap();
    assert!(result
        .edges
        .iter()
        .any(|e| e.resolution == Resolution::InvalidTarget));
}

#[test]
fn reports_loader_limitations_without_executing() {
    let schema = Schema::parse(SCHEMA).unwrap();
    let mut core = CORE.to_vec();
    let pe = u32::from_le_bytes(core[0x3c..0x40].try_into().unwrap()) as usize;
    core[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    let result = inventory(CLIENT, "client.exe", Some(&schema), |n| {
        if n == "wp-core.dll" {
            Ok(core.clone())
        } else {
            file(n)
        }
    })
    .unwrap();
    assert_eq!(result.modules["wp-core.dll"].machine, 0x8664);
    assert!(!result.modules["wp-core.dll"].unsupported.is_empty());
    assert!(!result.complete());
}

#[test]
fn malformed_root_and_path_rejected_before_store_access() {
    for (data, name) in [(CLIENT, "../client.exe"), (&b"bad"[..], "client.exe")] {
        assert!(inventory(data, name, None, |_| panic!("unexpected module lookup")).is_err());
    }
}

#[test]
fn dll_process_attach_is_a_requirement_not_a_metadata_failure() {
    const ROOT: &[u8] = include_bytes!("../fixtures/attach/attach-root.exe");
    const DEP: &[u8] = include_bytes!("../fixtures/attach/wp-attach-dep.dll");
    const DLL: &[u8] = include_bytes!("../fixtures/attach/wp-attach-root.dll");
    let report = inventory(ROOT, "attach-root.exe", None, |name| match name {
        "wp-attach-dep.dll" => Ok(DEP.to_vec()),
        "wp-attach-root.dll" => Ok(DLL.to_vec()),
        _ => Err("not supplied".into()),
    })
    .unwrap();
    assert!(report.complete());
    assert!(!report.modules["attach-root.exe"].process_attach);
    assert!(report.modules["wp-attach-dep.dll"].process_attach);
    assert!(report.modules["wp-attach-root.dll"].process_attach);
    assert!(report
        .report()
        .contains("requires DLL process attach initialization"));
}

#[test]
fn eager_scope_reports_but_does_not_stage_delay_dependencies() {
    use winpad::inventory::{inventory_in_scope, Scope};
    const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
    let mut file = HELLO.to_vec();
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let section = opt + u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let data = section + 2 * 40;
    let raw = u32::from_le_bytes(file[data + 20..data + 24].try_into().unwrap()) as usize;
    let rva = u32::from_le_bytes(file[data + 12..data + 16].try_into().unwrap()) as usize;
    assert_eq!(rva, 0x3000);
    fn set(bytes: &mut [u8], pos: usize, val: usize) {
        bytes[pos..pos + 4].copy_from_slice(&(val as u32).to_le_bytes());
    }
    set(&mut file, data + 8, 512);
    set(&mut file, opt + 112 + 13 * 8, 0x3140);
    set(&mut file, opt + 116 + 13 * 8, 64);
    file[raw + 0x140..raw + 0x200].fill(0);
    for (offset, value) in [(0, 1), (4, 0x31a0), (12, 0x3190), (16, 0x3180)] {
        set(&mut file, raw + 0x140 + offset, value);
    }
    file[raw + 0x1a0..raw + 0x1a8].copy_from_slice(b"test.dll");
    set(&mut file, raw + 0x180, 0x31c0);
    file[raw + 0x1c2..raw + 0x1c7].copy_from_slice(b"Probe");

    let full = inventory_in_scope(&file, "hello.exe", None, Scope::All, |name| {
        assert_eq!(name, "test.dll");
        Err("not supplied".into())
    })
    .unwrap();
    assert!(full
        .edges
        .iter()
        .any(|e| e.requested_module == "test.dll" && e.resolution == Resolution::MissingModule));
    let eager = inventory_in_scope(&file, "hello.exe", None, Scope::Eager, |_| {
        panic!("eager scope requested a delay-only DLL")
    })
    .unwrap();
    assert_eq!(
        eager.modules["hello.exe"].imports,
        eager.modules["hello.exe"].eager_imports + 1
    );
    assert!(eager.report().contains("delay imports: test.dll"));
    assert!(eager.report().contains("eager imports only"));
    assert!(!eager.edges.iter().any(|e| e.requested_module == "test.dll"));
}

#[test]
fn load_configuration_summary_is_separate_from_execution_approval() {
    const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
    let mut file = HELLO.to_vec();
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let section = opt + u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let data = section + 2 * 40;
    let raw = u32::from_le_bytes(file[data + 20..data + 24].try_into().unwrap()) as usize;
    fn set(bytes: &mut [u8], pos: usize, val: u32) {
        bytes[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
    }
    set(&mut file, data + 8, 512);
    set(&mut file, opt + 112 + 10 * 8, 0x3100);
    set(&mut file, opt + 116 + 10 * 8, 232);
    file[raw + 0x100..raw + 0x1e8].fill(0);
    set(&mut file, raw + 0x100, 232);
    set(&mut file, raw + 0x100 + 144, 0x100);
    let result = inventory(&file, "hello.exe", None, |_| {
        panic!("unexpected module read")
    })
    .unwrap();
    assert!(!result.complete());
    assert!(result.report().contains("metadata: load config"));
    assert!(result.report().contains("GuardFlags=0x00000100"));
    assert!(result
        .report()
        .contains("unsupported PE feature: load configuration"));
    assert!(winpad::pe::load(&file, None).is_err());
}
