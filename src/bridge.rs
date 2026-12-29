
use crate::{run_with, services::FRAME, Backend};
use std::{ffi::c_char, panic::catch_unwind, ptr, slice};

/// # Safety
/// The host supplies disjoint, valid buffers of the stated lengths. No pointers
/// are retained. No guest address is ever converted into a native pointer.
#[no_mangle]
pub unsafe extern "C" fn winpad_run(
    exe: *const u8,
    len: usize,
    report: *mut c_char,
    capacity: usize,
    bgra: *mut u8,
    pixels_len: usize,
) -> i32 {
    unsafe {
        dispatch(
            exe,
            len,
            report,
            capacity,
            bgra,
            pixels_len,
            Backend::Interpreter,
        )
    }
}
/// # Safety
/// The host supplies disjoint, valid buffers of the stated lengths. No pointers
/// are retained. No guest address is ever converted into a native pointer.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_aot(
    exe: *const u8,
    len: usize,
    report: *mut c_char,
    capacity: usize,
    bgra: *mut u8,
    pixels_len: usize,
) -> i32 {
    unsafe { dispatch(exe, len, report, capacity, bgra, pixels_len, Backend::Aot) }
}
/// Run the bounded portable block dispatcher for an exact bundled original sample.
/// # Safety
/// The host supplies disjoint, valid buffers of the stated lengths. No pointers
/// are retained. No guest address is ever converted into a native pointer.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_block(
    exe: *const u8,
    len: usize,
    report: *mut c_char,
    capacity: usize,
    bgra: *mut u8,
    pixels_len: usize,
) -> i32 {
    unsafe { dispatch(exe, len, report, capacity, bgra, pixels_len, Backend::Block) }
}
/// # Safety
/// Same disjoint buffer contract as winpad_run.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_hybrid(
    exe: *const u8, len: usize, report: *mut c_char, capacity: usize,
    bgra: *mut u8, pixels_len: usize,
) -> i32 {
    unsafe { dispatch(exe, len, report, capacity, bgra, pixels_len, Backend::Hybrid) }
}
unsafe fn dispatch(
    exe: *const u8,
    len: usize,
    report: *mut c_char,
    capacity: usize,
    bgra: *mut u8,
    pixels_len: usize,
    backend: Backend,
) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    if exe.is_null() || len == 0 || len > 32 << 20 {
        write("Invalid input size or pointer");
        return -1;
    }
    catch_unwind(
        || match run_with(unsafe { slice::from_raw_parts(exe, len) }, backend) {
            Ok(output) => {
                write(&output.report());
                if let Some(frame) = output.frame {
                    if bgra.is_null() || pixels_len < FRAME {
                        write("Missing pixel buffer");
                        return -1;
                    }
                    unsafe { ptr::copy_nonoverlapping(frame.as_ptr(), bgra, FRAME) }
                    1
                } else {
                    0
                }
            }
            Err(e) => {
                write(&e);
                -2
            }
        },
    )
    .unwrap_or_else(|_| {
        write("Internal interpreter failure");
        -3
    })
}

/// Run only the original multi-module sample embedded at build time. No host
/// filenames, search paths or dynamic-library handles cross this boundary.
/// # Safety
/// report is a writable buffer of at least capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_linked_sample(
    use_aot: i32,
    report: *mut c_char,
    capacity: usize,
) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    let backend = match use_aot {
        0 => Backend::Interpreter,
        1 => Backend::Aot,
        2 => Backend::Block,
        4 => Backend::Hybrid,
        _ => {
            write("Invalid sample execution mode");
            return -1;
        }
    };
    catch_unwind(|| {
        let result = (|| {
            let schema = crate::apiset::Schema::parse(include_bytes!("../fixtures/sample.apiset"))?;
            crate::run_linked_with(
                include_bytes!("../fixtures/modules/client.exe"),
                "client.exe",
                Some(&schema),
                backend,
                |name| match name {
                    "wp-core.dll" => Ok(include_bytes!("../fixtures/modules/wp-core.dll").to_vec()),
                    "wp-forward.dll" => {
                        Ok(include_bytes!("../fixtures/modules/wp-forward.dll").to_vec())
                    }
                    _ => Err(format!("Missing bundled guest module {name}")),
                },
            )
        })();
        match result {
            Ok(output) => {
                if output.frame.is_some() {
                    write("Unexpected pixel output from linked sample");
                    return -2;
                }
                write(&output.report());
                0
            }
            Err(error) => {
                write(&error);
                -2
            }
        }
    })
    .unwrap_or_else(|_| {
        write("Internal linked sample failure");
        -3
    })
}

/// Run the original static DLL process-attach sample embedded at build time.
/// # Safety
/// report is a writable buffer of at least capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_attach_sample(
    use_aot: i32,
    report: *mut c_char,
    capacity: usize,
) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    let backend = match use_aot {
        0 => Backend::Interpreter,
        1 => Backend::Aot,
        2 => Backend::Block,
        4 => Backend::Hybrid,
        _ => {
            write("Invalid sample execution mode");
            return -1;
        }
    };
    catch_unwind(|| {
        let result = crate::run_linked_with(
            include_bytes!("../fixtures/attach/attach-root.exe"),
            "attach-root.exe",
            None,
            backend,
            |name| match name {
                "wp-attach-dep.dll" => {
                    Ok(include_bytes!("../fixtures/attach/wp-attach-dep.dll").to_vec())
                }
                "wp-attach-root.dll" => {
                    Ok(include_bytes!("../fixtures/attach/wp-attach-root.dll").to_vec())
                }
                _ => Err(format!("Missing bundled guest module {name}")),
            },
        );
        match result {
            Ok(output) => {
                if output.frame.is_some() {
                    write("Unexpected pixel output from process-attach sample");
                    return -2;
                }
                write(&output.report());
                0
            }
            Err(error) => {
                write(&error);
                -2
            }
        }
    })
    .unwrap_or_else(|_| {
        write("Internal process-attach sample failure");
        -3
    })
}

/// Run the original linked static TLS startup sample embedded at build time.
/// # Safety
/// report is a writable buffer of at least capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_tls_sample(
    use_aot: i32,
    report: *mut c_char,
    capacity: usize,
) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    let backend = match use_aot {
        0 => Backend::Interpreter,
        1 => Backend::Aot,
        2 => Backend::Block,
        4 => Backend::Hybrid,
        _ => {
            write("Invalid sample execution mode");
            return -1;
        }
    };
    catch_unwind(|| {
        let result = crate::run_linked_with(
            include_bytes!("../fixtures/tls/tls-linked.exe"),
            "tls-linked.exe",
            None,
            backend,
            |name| match name {
                "wp-tls.dll" => Ok(include_bytes!("../fixtures/tls/wp-tls.dll").to_vec()),
                _ => Err(format!("Missing bundled guest module {name}")),
            },
        );
        match result {
            Ok(output) => {
                if output.frame.is_some() {
                    write("Unexpected pixel output from static TLS sample");
                    return -2;
                }
                write(&output.report());
                0
            }
            Err(error) => {
                write(&error);
                -2
            }
        }
    })
    .unwrap_or_else(|_| {
        write("Internal static TLS sample failure");
        -3
    })
}

/// Run the original delay-load sample embedded at build time. Dynamic guest
/// DLL admission is interpreter-only; no execution mode or host path is exposed.
/// # Safety
/// report is a writable buffer of at least capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_delay_sample(report: *mut c_char, capacity: usize) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    catch_unwind(|| {
        let result = crate::run_linked_with(
            include_bytes!("../fixtures/delay/delay-client.exe"),
            "delay-client.exe",
            None,
            Backend::Interpreter,
            |name| match name {
                "wp-delay.dll" => Ok(include_bytes!("../fixtures/delay/wp-delay.dll").to_vec()),
                _ => Err(format!("Missing bundled guest module {name}")),
            },
        );
        match result {
            Ok(output) => {
                if output.frame.is_some() {
                    write("Unexpected pixel output from delay-load sample");
                    return -2;
                }
                write(&output.report());
                0
            }
            Err(error) => {
                write(&error);
                -2
            }
        }
    })
    .unwrap_or_else(|_| {
        write("Internal delay-load sample failure");
        -3
    })
}

/// Run the original bound-reservation sample embedded at build time. Dynamic guest
/// DLL admission is interpreter-only; no execution mode or host path is exposed.
/// # Safety
/// report is a writable buffer of at least capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_bound_sample(report: *mut c_char, capacity: usize) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    catch_unwind(|| {
        let result = crate::run_linked_with(
            include_bytes!("../fixtures/bound/bound-client.exe"),
            "bound-client.exe",
            None,
            Backend::Interpreter,
            |name| match name {
                "wp-delay.dll" => Ok(include_bytes!("../fixtures/delay/wp-delay.dll").to_vec()),
                _ => Err(format!("Missing bundled guest module {name}")),
            },
        );
        match result {
            Ok(output) => {
                if output.frame.is_some() {
                    write("Unexpected pixel output from bound-reservation sample");
                    return -2;
                }
                write(&output.report());
                0
            }
            Err(error) => {
                write(&error);
                -2
            }
        }
    })
    .unwrap_or_else(|_| {
        write("Internal bound-reservation sample failure");
        -3
    })
}

/// # Safety
/// Host-only. The path is a NUL-terminated UTF-8 string to the app's stored
/// media, and report is a distinct writable buffer of at least capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn winpad_inspect_media(
    path: *const c_char,
    report: *mut c_char,
    capacity: usize,
) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let result = catch_unwind(|| {
        if path.is_null() {
            return Err("Missing media path".into());
        }
        let name = unsafe { std::ffi::CStr::from_ptr(path) }
            .to_str()
            .map_err(|_| "Invalid media path")?;
        crate::media::inspect(std::path::Path::new(name))
    })
    .unwrap_or_else(|_| Err("Internal media inspection failure".into()));
    let (status, text) = match result {
        Ok(text) => (0, text),
        Err(err) => (-2, err),
    };
    unsafe { write_report(report, capacity, &text) };
    status
}
// Safety: report must reference capacity > 0 writable bytes.
unsafe fn write_report(report: *mut c_char, capacity: usize, s: &str) {
    let mut n = (capacity - 1).min(s.len());
    while !s.is_char_boundary(n) {
        n -= 1
    }
    unsafe {
        ptr::copy_nonoverlapping(s.as_ptr(), report.cast(), n);
        *report.add(n) = 0;
    }
}

/// Run only the original input demonstration. Host-provided coordinates
/// and A/B selection become a finite sequence of typed guest events;
/// this never calls the host input system or retains pointers.
/// # Safety
/// report and bgra must be disjoint writable buffers valid for their
/// respective lengths for the duration of this synchronous call.
#[no_mangle]
pub unsafe extern "C" fn winpad_run_input_sample(
    use_aot: i32,
    virtual_key: u8,
    x: u16,
    y: u16,
    report: *mut c_char,
    capacity: usize,
    bgra: *mut u8,
    pixels_len: usize,
) -> i32 {
    if report.is_null() || capacity == 0 {
        return -1;
    }
    let write = |s: &str| unsafe { write_report(report, capacity, s) };
    let mode = match use_aot {
        0 => Backend::Interpreter,
        1 => Backend::Aot,
        2 => Backend::Block,
        4 => Backend::Hybrid,
        _ => {
            write("Invalid sample execution mode");
            return -1;
        }
    };
    if !matches!(virtual_key, b'A' | b'B')
        || x >= 320
        || y >= 200
        || bgra.is_null()
        || pixels_len < FRAME
    {
        write("Invalid input sample key, pointer coordinate, or pixel buffer");
        return -1;
    }
    catch_unwind(|| match crate::run_input_sample(mode, virtual_key, x, y) {
        Ok(out) => {
            write(&out.report());
            if out.exit != 0 {
                return -2;
            }
            if let Some(frame) = out.frame {
                if frame.len() != FRAME {
                    write("Unexpected guest pixel output size");
                    return -2;
                }
                unsafe { ptr::copy_nonoverlapping(frame.as_ptr(), bgra, FRAME) };
                1
            } else {
                write("Input sample produced no guest frame");
                -2
            }
        }
        Err(e) => {
            write(&e);
            -2
        }
    })
    .unwrap_or_else(|_| {
        write("Internal guest input sample failure");
        -3
    })
}

#[cfg(test)]
mod input_tests {
    use super::*;

    #[test]
    fn bridge_input_checks_arguments_and_copies_actual_guest_frame() {
        let mut report = [0 as c_char; 8192];
        let mut pixels = vec![0x5a; FRAME];
        for (mode, key, x, y, len) in [
            (3, b'A', 140, 90, FRAME),
            (0, b'C', 140, 90, FRAME),
            (0, b'A', 320, 90, FRAME),
            (0, b'B', 240, 200, FRAME),
            (0, b'A', 140, 90, FRAME - 1),
        ] {
            let code = unsafe {
                winpad_run_input_sample(
                    mode,
                    key,
                    x,
                    y,
                    report.as_mut_ptr(),
                    report.len(),
                    pixels.as_mut_ptr(),
                    len,
                )
            };
            assert_eq!(code, -1);
            assert!(pixels.iter().all(|&v| v == 0x5a));
        }
        let code = unsafe {
            winpad_run_input_sample(
                1,
                b'B',
                240,
                130,
                report.as_mut_ptr(),
                report.len(),
                pixels.as_mut_ptr(),
                FRAME,
            )
        };
        assert_eq!(code, 1);
        let output = unsafe { std::ffi::CStr::from_ptr(report.as_ptr()) }
            .to_str()
            .unwrap();
        assert!(output.contains("Exit code 0"));
        assert!(output.contains("Interactive popup"));
        assert_eq!(
            pixels,
            crate::run_input_sample(Backend::Aot, b'B', 240, 130)
                .unwrap()
                .frame
                .unwrap()
        );
        let reference = pixels.clone();
        pixels.fill(0);
        let code = unsafe {
            winpad_run_input_sample(
                2,
                b'B',
                240,
                130,
                report.as_mut_ptr(),
                report.len(),
                pixels.as_mut_ptr(),
                FRAME,
            )
        };
        assert_eq!(code, 1);
        assert_eq!(pixels, reference);
        let output = unsafe { std::ffi::CStr::from_ptr(report.as_ptr()) }
            .to_str()
            .unwrap();
        assert!(output.contains("Exit code 0"));
        assert!(output.contains("Portable blocks"));
    }
}
