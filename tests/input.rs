use winpad::{run_input_sample, run_with_input, Backend, GuestInput, Outcome};

fn pixel(frame: &[u8], x: usize, y: usize) -> &[u8] {
    let at = (y * 320 + x) * 4;
    &frame[at..at + 4]
}
fn verify(out: &Outcome, key: u8, x: usize, y: usize) {
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(
        out.output,
        b"Interactive popup: paint, focus, key, pointer and close.\r\n"
    );
    assert_eq!(out.threads, 1);
    assert_eq!(out.steps, 172497);
    assert_eq!(out.calls["BeginPaint"], 4);
    assert_eq!(out.calls["EndPaint"], 4);
    assert_eq!(out.calls["DispatchMessageW"], 11);
    assert_eq!(out.calls["GetMessageW"], 12);
    assert_eq!(out.calls["SetPixelV"], 17103);
    let f = out.frame.as_ref().unwrap();
    assert_eq!(f.len(), 320 * 200 * 4);
    let panel = if key == b'A' {
        [0x24, 0xc8, 0xff, 0xff]
    } else {
        [0xd8, 0xc0, 0x40, 0xff]
    };
    assert_eq!(pixel(f, 10, 10), &panel);
    assert_eq!(pixel(f, x, y), &[0, 0xff, 0, 0xff]);
    assert_eq!(pixel(f, 8, 8), &[0xe0, 0xe0, 0xe0, 0xff]);
    // Independently describe the complete expected guest buffer.
    // All unpainted pixels remain untouched transparent zeros.
    let mut expected = vec![0; 320 * 200 * 4];
    for py in 8..58 {
        for px in 8..88 {
            let at = (py * 320 + px) * 4;
            let color = if px == 8 || px == 87 || py == 8 || py == 57 {
                [0xe0, 0xe0, 0xe0, 0xff]
            } else {
                panel
            };
            expected[at..at + 4].copy_from_slice(&color);
        }
    }
    for py in y - 2..y + 3 {
        for px in x - 2..x + 3 {
            let at = (py * 320 + px) * 4;
            expected[at..at + 4].copy_from_slice(&[0, 0xff, 0, 0xff]);
        }
    }
    assert_eq!(f, &expected);
}
fn checked(mode: Backend, key: u8, x: u16, y: u16) -> Outcome {
    let out = run_input_sample(mode, key, x, y).unwrap();
    verify(&out, key, x as usize, y as usize);
    out
}
#[test]
fn different_input_changes_actual_guest_pixels() {
    let a = checked(Backend::Interpreter, b'A', 140, 90);
    let b = checked(Backend::Interpreter, b'B', 240, 130);
    let af = a.frame.unwrap();
    let bf = b.frame.unwrap();
    assert_ne!(af, bf);
    // Isolate each host event parameter: changing only the key
    // changes the panel, changing only the pointer moves the marker.
    let same_position = checked(Backend::Interpreter, b'B', 140, 90).frame.unwrap();
    let same_key = checked(Backend::Interpreter, b'A', 240, 130).frame.unwrap();
    assert_eq!(pixel(&same_position, 140, 90), pixel(&af, 140, 90));
    assert_ne!(pixel(&same_position, 10, 10), pixel(&af, 10, 10));
    assert_eq!(pixel(&same_key, 10, 10), pixel(&af, 10, 10));
    assert_eq!(pixel(&same_key, 240, 130), &[0, 255, 0, 255]);
    assert_eq!(pixel(&same_key, 140, 90), &[0, 0, 0, 0]);
    assert_eq!(pixel(&af, 240, 130), &[0, 0, 0, 0]);
    assert_eq!(pixel(&bf, 140, 90), &[0, 0, 0, 0]);
}
fn parity(mode: Backend) {
    for (key, x, y) in [(b'A', 140, 90), (b'B', 240, 130)] {
        let a = checked(Backend::Interpreter, key, x, y);
        let b = checked(mode, key, x, y);
        assert_eq!(a.frame, b.frame);
        assert_eq!(a.calls, b.calls);
        assert_eq!(a.steps, b.steps);
        assert_eq!(a.output, b.output);
        assert_eq!(b.jit_steps > 0, mode == Backend::Jit);
    }
}
#[test]
fn guest_window_aot_parity() {
    parity(Backend::Aot);
}
#[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn guest_window_jit_parity() {
    parity(Backend::Jit);
}

#[test]
fn input_script_rejects_invalid_coordinates_keys_and_lifetime() {
    for (key, x, y) in [(b'C', 140, 90), (b'A', 320, 90), (b'B', 240, 200)] {
        assert!(run_input_sample(Backend::Interpreter, key, x, y).is_err());
    }
    // Inclusive display endpoints are valid and marker clipping still
    // leaves the original guest surface bounded at both corners.
    for (x, y) in [(0, 0), (319, 199)] {
        let out = run_input_sample(Backend::Interpreter, b'A', x, y).unwrap();
        assert_eq!(out.exit, 0, "{}", out.report());
        let frame = out.frame.unwrap();
        assert_eq!(frame.len(), 320 * 200 * 4);
        assert_eq!(pixel(&frame, x as usize, y as usize), &[0, 255, 0, 255]);
    }
    const ROOT: &[u8] = include_bytes!("../fixtures/input/input-root.exe");
    for script in [
        vec![GuestInput::Pointer {
            x: 320,
            y: 0,
            down: true,
        }],
        vec![GuestInput::Key {
            virtual_key: 0,
            down: true,
        }],
        vec![GuestInput::Close, GuestInput::Focus(false)],
        vec![GuestInput::Key {
            virtual_key: b'A',
            down: false,
        }],
        vec![GuestInput::Focus(false); 65],
    ] {
        assert!(run_with_input(ROOT, Backend::Interpreter, &script).is_err());
    }
}
#[test]
fn unmatched_endpaint_and_foreign_dc() {
    const INVALID_END: &[u8] = include_bytes!("../fixtures/input/input-invalid-end.exe");
    const FOREIGN_DC: &[u8] = include_bytes!("../fixtures/input/input-foreign-dc.exe");
    assert!(winpad::run(INVALID_END).is_err());
    let out = winpad::run(FOREIGN_DC).unwrap();
    assert_eq!(out.exit, 0, "{}", out.report());
    assert_eq!(out.threads, 2);
    let frame = out.frame.expect("actual guest owner wrote pixel");
    assert_eq!(
        pixel(&frame, 10, 10),
        &[0, 0, 0, 0],
        "foreign DC drew a pixel"
    );
    assert_eq!(pixel(&frame, 11, 11), &[0xd8, 0xc0, 0x40, 0xff]);
}
