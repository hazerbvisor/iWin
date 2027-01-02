//! One-shot measurement of the executable-memory budget on the StikDebug JIT
//! path. The probe prepares anonymous regions of several sizes, keeps a
//! writable alias of each, detaches the debugger where TXM requires the
//! prepare protocol, then writes, executes and rewrites each region.
//! No guest code, PE image or Microsoft binary is involved.

use std::ffi::c_char;

pub const SIZES: [usize; 7] = [
    16 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    16 << 20,
    64 << 20,
    256 << 20,
];
pub const REWRITES: u64 = 1_000;
pub const TOGGLES: u64 = 2_000;

const MAPPED_EXEC: u8 = 1;
const EXECUTED: u8 = 2;
const REWRITTEN: u8 = 4;
const CONCURRENT: u8 = 8;

pub struct Row {
    pub size: usize,
    /// Bit mask of MAPPED_EXEC, EXECUTED, REWRITTEN and CONCURRENT.
    pub passed: u8,
    pub stage: &'static str,
    pub rx: usize,
    pub rw: usize,
    pub rewrites: u64,
    pub bad_reads: u64,
}

impl Row {
    fn line(&self) -> String {
        let mark = |bit: u8| if self.passed & bit != 0 { "ok" } else { "--" };
        format!(
            "{:>8} KiB  map:{}  exec:{}  rewrite:{}/{}  concurrent:{} bad:{}  {}{}",
            self.size >> 10,
            mark(MAPPED_EXEC),
            mark(EXECUTED),
            self.rewrites,
            REWRITES,
            mark(CONCURRENT),
            self.bad_reads,
            self.stage,
            if self.passed & MAPPED_EXEC != 0 {
                format!("  rx={:#x} rw={:#x}", self.rx, self.rw)
            } else {
                String::new()
            }
        )
    }
}

fn movz_x0(imm: u16) -> u32 {
    0xd280_0000 | (imm as u32) << 5
}

const RET: u32 = 0xd65f_03c0;

#[cfg(any(target_os = "ios", all(target_os = "macos", target_arch = "aarch64")))]
mod device {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const PROT_EXEC: i32 = 4;
    const MAP_PRIVATE_ANON: i32 = 0x1002;
    const VM_FLAGS_ANYWHERE: i32 = 1;
    const VM_INHERIT_NONE: i32 = 0;

    extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn sys_icache_invalidate(addr: *mut c_void, len: usize);
        fn mach_vm_remap(
            task: u32,
            address: *mut usize,
            size: usize,
            mask: usize,
            flags: i32,
            src_task: u32,
            src_address: usize,
            copy: i32,
            cur: *mut i32,
            max: *mut i32,
            inherit: i32,
        ) -> i32;
        fn mach_vm_protect(task: u32, address: usize, size: usize, set_max: i32, prot: i32) -> i32;
        static mach_task_self_: u32;
    }

    #[inline(never)]
    unsafe fn prepare_region(addr: usize, len: usize) -> usize {
        let ret: usize;
        core::arch::asm!(
            "mov x16, #1",
            "brk #0xf00d",
            in("x0") addr,
            in("x1") len,
            lateout("x0") ret,
            out("x16") _,
            options(nostack)
        );
        ret
    }

    #[inline(never)]
    unsafe fn detach_debugger() {
        core::arch::asm!(
            "mov x16, #0",
            "brk #0xf00d",
            out("x16") _,
            options(nostack)
        );
    }

    unsafe fn publish(rw: usize, rx: usize, len: usize) {
        let mut cursor = rw;
        while cursor < rw + len {
            core::arch::asm!("dc cvau, {0}", in(reg) cursor, options(nostack, preserves_flags));
            cursor += 128;
        }
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
        sys_icache_invalidate(rx as *mut c_void, len);
    }

    unsafe fn write_block(rw: usize, offset: usize, word: u32) {
        ((rw + offset) as *mut [u32; 2]).write([word, RET]);
    }

    unsafe fn call_block(rx: usize, offset: usize) -> u64 {
        let f: extern "C" fn(u64) -> u64 = core::mem::transmute(rx + offset);
        f(0)
    }

    /// Reserve one region and (where TXM requires it) have the debug
    /// connection bless it. A writable alias of the same pages is kept.
    pub unsafe fn acquire(size: usize, txm: bool) -> Result<(usize, usize), &'static str> {
        let base = mmap(
            std::ptr::null_mut(),
            size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE_ANON,
            -1,
            0,
        );
        if base as isize == -1 {
            return Err("mmap");
        }
        let rx = base as usize;
        let task = mach_task_self_;
        if txm && prepare_region(rx, size) == 0 {
            munmap(base, size);
            return Err("prepare");
        }
        let (mut alias, mut cur, mut max) = (0usize, 0i32, 0i32);
        if mach_vm_remap(
            task,
            &mut alias,
            size,
            0,
            VM_FLAGS_ANYWHERE,
            task,
            rx,
            0,
            &mut cur,
            &mut max,
            VM_INHERIT_NONE,
        ) != 0
            || alias == 0
        {
            munmap(base, size);
            return Err("remap");
        }
        if mach_vm_protect(task, alias, size, 0, PROT_READ | PROT_WRITE) != 0 {
            munmap(base, size);
            return Err("alias protect");
        }
        if !txm && mprotect(base, size, PROT_READ | PROT_EXEC) != 0 {
            munmap(base, size);
            return Err("mprotect");
        }
        Ok((rx, alias))
    }

    pub fn measure(size: usize, txm: bool, rx: usize, rw: usize, row: &mut Row) {
        row.rx = rx;
        row.rw = rw;
        row.passed |= MAPPED_EXEC;
        let one = unsafe {
            write_block(rw, 0, movz_x0(0x123));
            publish(rw, rx, 8);
            call_block(rx, 0)
        };
        if one != 0x123 {
            row.stage = "exec";
            return;
        }
        row.passed |= EXECUTED;
        for i in 0..REWRITES {
            let imm = (i as u16) & 0xfff;
            let got = unsafe {
                write_block(rw, 0, movz_x0(imm));
                publish(rw, rx, 8);
                call_block(rx, 0)
            };
            if got == imm as u64 {
                row.rewrites += 1;
            } else {
                row.stage = "rewrite";
                return;
            }
        }
        row.passed |= REWRITTEN;

        let offset = 0x2000;
        if size < offset + 8 {
            row.stage = "concurrent: too small";
            return;
        }
        unsafe { write_block(rw, offset, movz_x0(0x111)) };
        unsafe { publish(rw, rx, 8) };
        let stop = Arc::new(AtomicBool::new(false));
        let bad = Arc::new(AtomicU64::new(0));
        let (stop_t, bad_t) = (stop.clone(), bad.clone());
        let worker = std::thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                let got = unsafe { call_block(rx, offset) };
                if got != 0x111 && got != 0x222 {
                    bad_t.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        for i in 0..TOGGLES {
            unsafe {
                write_block(rw, offset, movz_x0(if i % 2 == 0 { 0x222 } else { 0x111 }));
                publish(rw, rx, 8);
            }
        }
        stop.store(true, Ordering::Relaxed);
        let _ = worker.join();
        row.bad_reads = bad.load(Ordering::Relaxed);
        if row.bad_reads == 0 {
            row.passed |= CONCURRENT;
        } else {
            row.stage = "concurrent";
        }
        let _ = txm;
    }

    pub fn detach() {
        unsafe { detach_debugger() }
    }
}

#[cfg(not(any(target_os = "ios", all(target_os = "macos", target_arch = "aarch64"))))]
mod device {
    use super::*;
    pub fn measure(_: usize, _: bool, _: usize, _: usize, row: &mut Row) {
        row.stage = "unsupported host";
    }
    pub fn detach() {}
}

/// Runs the probe and returns `(rows, text)`. `txm` is 1 when the device
/// exposes the TXM property (the prepare protocol and detach are then used),
/// `state` is `iwin_debug_state()`: the debugger must be attached when
/// preparing and detached when measuring.
pub fn run(txm: i32, state: i32) -> (Vec<Row>, String) {
    let txm = txm == 1;
    let mut rows = Vec::new();
    let mut failures = Vec::new();
    for &size in SIZES.iter().rev() {
        let mut row = Row {
            size,
            passed: 0,
            stage: "ok",
            rx: 0,
            rw: 0,
            rewrites: 0,
            bad_reads: 0,
        };
        #[cfg(any(target_os = "ios", all(target_os = "macos", target_arch = "aarch64")))]
        {
            match unsafe { device::acquire(size, txm) } {
                Ok((rx, rw)) => {
                    if state != (if txm { 3 } else { 1 }) {
                        row.stage = "unexpected debugger state";
                    }
                    rows.push((row, rx, rw));
                }
                Err(stage) => {
                    row.stage = stage;
                    failures.push(row);
                }
            }
        }
        #[cfg(not(any(target_os = "ios", all(target_os = "macos", target_arch = "aarch64"))))]
        {
            row.stage = "unsupported host";
            failures.push(row);
        }
    }
    let preparing = rows.len();
    let mut detached = false;
    if txm && preparing > 0 {
        device::detach();
        detached = true;
    }
    let mut measured = Vec::new();
    for (mut row, rx, rw) in rows {
        device::measure(row.size, txm, rx, rw, &mut row);
        measured.push(row);
    }
    let mut text = String::new();
    for row in measured.iter().chain(failures.iter()) {
        text.push_str(&row.line());
        text.push('\n');
    }
    text.push_str(&format!(
        "prepared {} region(s); detach: {}\n",
        preparing,
        if detached {
            "called"
        } else if txm {
            "skipped: nothing prepared"
        } else {
            "skipped: non-TXM path"
        }
    ));
    (measured, text)
}

/// Fills `out` with the probe report. Returns the number of sizes that
/// passed every stage, or -1 when the report buffer is too small.
#[no_mangle]
pub extern "C" fn winpad_jit_probe(txm: i32, state: i32, out: *mut c_char, cap: usize) -> i32 {
    if out.is_null() || cap < 2 {
        return -1;
    }
    let (rows, text) = run(txm, state);
    let bytes = text.as_bytes();
    if bytes.len() + 1 > cap {
        return -1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.cast::<u8>(), bytes.len());
        *out.add(bytes.len()) = 0;
    }
    let full = rows.iter().filter(|r| r.passed == 0xf).count() as i32;
    full
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;

    #[test]
    fn small_region_can_be_written_executed_and_rewritten() {
        let mut row = Row {
            size: SIZES[0],
            passed: 0,
            stage: "ok",
            rx: 0,
            rw: 0,
            rewrites: 0,
            bad_reads: 0,
        };
        let (rx, rw) = unsafe { device::acquire(SIZES[0], false) }.unwrap();
        device::measure(SIZES[0], false, rx, rw, &mut row);
        assert_eq!(row.passed, 0xf, "{}", row.line());
        assert_eq!(row.rewrites, REWRITES);
        assert_eq!(row.bad_reads, 0);
    }
}
