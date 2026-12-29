
use std::process::Command;
use winpad::{execute, run, run_with, Backend};
const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
const DRAW: &[u8] = include_bytes!("../fixtures/draw.exe");
const SERVICES: &[u8] = include_bytes!("../fixtures/services.exe");

// Locate the first instruction via the section table. Test EXEs are linked
// with their entry at the start of .text.
fn program(ops: &[u32]) -> Vec<u8> {
    let mut bytes = HELLO.to_vec();
    let u32_at = |i: usize| u32::from_le_bytes(HELLO[i..i + 4].try_into().unwrap()) as usize;
    let head = u32_at(0x3c);
    let table =
        head + 24 + u16::from_le_bytes(HELLO[head + 20..head + 22].try_into().unwrap()) as usize;
    let mut offset = u32_at(table + 20) + u32_at(head + 24 + 16) - u32_at(table + 12);
    for op in ops {
        bytes[offset..offset + 4].copy_from_slice(&op.to_le_bytes());
        offset += 4;
    }
    bytes
}
#[test]
fn relocated_executable_and_unrecognized_input() {
    let result = execute(HELLO, Some(0x180000000), 500).unwrap();
    assert_eq!(result.exit, 0);
    assert_eq!(result.output, b"Hello from Windows ARM64!\r\n");
    let mut data = HELLO.to_vec();
    let index = data.windows(5).position(|w| w == b"Hello").unwrap();
    data[index..index + 5].copy_from_slice(b"Howdy");
    assert!(run(&data).unwrap().output.starts_with(b"Howdy"));
    assert!(run_with(&data, Backend::Aot)
        .unwrap_err()
        .contains("exact bundled"));
    #[cfg(not(native_jit))]
    assert!(run_with(HELLO, Backend::Jit)
        .unwrap_err()
        .contains("unavailable"));
}
#[test]
fn rejects_unsupported_import_before_start() {
    let mut data = HELLO.to_vec();
    let index = data.windows(9).position(|w| w == b"WriteFile").unwrap();
    data[index] = b'X';
    assert!(run(&data).unwrap_err().contains("XriteFile"));
}
#[test]
fn invalid_control_flow_and_resource_limits() {
    for (ops, msg) in [
        (&[0x14000000][..], "budget"),                // b .
        (&[0xd4000001], "unsupported A64"),           // svc #0
        (&[0xf9400000], "guest R fault"),             // ldr x0,[x0] with x0=0
        (&[0x10000000, 0xf9000000], "guest W fault"), // adr x0, . ; str x0,[x0]
        (&[0x910003e0, 0xd61f0000], "guest X fault"), // branch to non-code
        (&[0xd10023ff, 0xf90003e0], "misaligned SP"),
    ] {
        let err = execute(&program(ops), None, 32).unwrap_err();
        assert!(err.contains(msg), "{err}");
    }
}
#[test]
fn cli_returns_guest_status_and_errors() {
    let bin = env!("CARGO_BIN_EXE_winpad");
    let out = Command::new(bin)
        .args(["run", "fixtures/hello.exe"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("Hello from Windows ARM64!"));
    #[cfg(not(native_jit))]
    {
        let err = Command::new(bin)
            .args(["jit", "fixtures/hello.exe"])
            .output()
            .unwrap();
        assert!(!err.status.success());
        assert!(String::from_utf8(err.stderr)
            .unwrap()
            .contains("JIT unavailable"));
    }
}
#[test]
fn services_and_guest_callback_are_executed() {
    let out = run(SERVICES).unwrap();
    assert_eq!(out.exit, 0);
    assert_eq!(out.threads, 2);
    assert_eq!(
        out.output,
        b"File, registry, thread and NT checks passed.\r\n"
    );
    for api in [
        "NtQuerySystemTime",
        "RegSetValueExW",
        "RegQueryValueExW",
        "CreatePipe",
        "WaitForSingleObject",
    ] {
        assert_eq!(out.calls[api], 1)
    }
    assert_eq!(out.calls["ReadFile"], 2);
    assert_eq!(out.calls["CoInitializeEx"], 4);
    assert_eq!(out.calls["CoUninitialize"], 3);
    let draw = run(DRAW).unwrap();
    assert_eq!(draw.exit, 0);
    assert_eq!(draw.calls["SetPixelV"], 64000);
    assert_eq!(draw.calls["DispatchMessageW"], 1);
    assert_eq!(draw.calls["GetMessageW"], 2);
    let pixels = draw.frame.unwrap();
    assert_eq!(pixels.len(), 320 * 200 * 4);
    assert_eq!(&pixels[128640..128644], &[0x52, 0xba, 0xff, 0xff]);
}
#[test]
fn ahead_of_time_and_interpreted_results_agree() {
    for file in [HELLO, SERVICES, DRAW] {
        let a = run_with(file, Backend::Aot).unwrap();
        let b = run(file).unwrap();
        assert_eq!((a.exit, a.steps, a.threads), (b.exit, b.steps, b.threads));
        assert_eq!(a.output, b.output);
        assert_eq!(a.calls, b.calls);
        assert_eq!(a.frame, b.frame);
    }
}

#[cfg(native_jit)]
#[test]
fn llvm_arithmetic_matches_interpreter() {
    for input in [HELLO, DRAW, SERVICES] {
        let jit = run_with(input, Backend::Jit).unwrap();
        let reference = run(input).unwrap();
        assert!(jit.jit_steps > 0);
        assert_eq!(jit.steps, reference.steps);
        assert_eq!(jit.exit, reference.exit);
        assert_eq!(jit.output, reference.output);
        assert_eq!(jit.frame, reference.frame);
        assert_eq!(jit.calls, reference.calls);
    }
    let mut altered = DRAW.to_vec();
    altered[7] ^= 1;
    assert!(run_with(&altered, Backend::Jit).is_err());
}

#[cfg(native_jit)]
#[test]
fn new_code_compiles_on_demand_reuses_loop_and_checks_faults() {
    // mov w0,#100; subs w0,w0,#1; b.ne -4; ret
    let input = program(&[0x52800c80, 0x71000400, 0x54ffffe1, 0xd65f03c0]);
    let result = run_with(&input, Backend::Hybrid).unwrap();
    assert_eq!((result.exit, result.steps), (0, 203));
    let stats = result.native;
    assert_eq!((stats.aot_calls, stats.interpreted), (0, 0));
    assert_eq!(
        (stats.compilations, stats.jit_calls, stats.jit_steps),
        (3, 101, 202)
    );
    assert_eq!((stats.cache_hits, stats.cache_misses), (98, 3));
    for ops in [
        &[0xd4000001][..],
        &[0xf9400000],
        &[0x10000000, 0xf9000000],
        &[0xd10023ff, 0xf90003e0],
    ] {
        let input = program(ops);
        assert_eq!(
            run_with(&input, Backend::Hybrid).unwrap_err(),
            run(&input).unwrap_err()
        );
    }
}

#[cfg(all(not(native_jit), not(target_os = "ios")))]
#[test]
fn hybrid_requires_native_jit_support() {
    assert!(run_with(HELLO, Backend::Hybrid)
        .unwrap_err()
        .contains("JIT unavailable"));
}

#[test]
fn draw_native_coverage_and_cache_reuse() {
    for mode in [
        Backend::Aot,
        #[cfg(native_jit)]
        Backend::Jit,
        #[cfg(native_jit)]
        Backend::Hybrid,
    ] {
        let out = run_with(DRAW, mode).unwrap();
        let n = out.native;
        assert_eq!(n.aot_steps + n.jit_steps + n.interpreted, 1_089_526);
        assert!(n.cache_hits > 100_000 && n.cache_misses < 150, "{n:?}");
        assert!(n.aot_steps + n.jit_steps > 1_000_000, "{n:?}");
        assert_eq!(n.aot_calls > 0, mode != Backend::Jit);
        assert_eq!(out.jit_steps, n.jit_steps);
        assert!(out.report().contains("Native AOT"));
    }
}
