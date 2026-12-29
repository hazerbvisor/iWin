//! One pure guest arithmetic instruction per leaf. No guest pointers or branches.
use crate::{arm64_compile::{lower, Operand, Site}, cpu::Cpu};
use std::ffi::c_void;

unsafe extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn sys_icache_invalidate(addr: *mut c_void, len: usize);
    #[cfg(target_os = "ios")]
    fn __isPlatformVersionAtLeast(platform: u32, major: u32, minor: u32, patch: u32) -> i32;
}

use std::sync::Mutex;

// One process-lifetime mapping; each live leaf exclusively leases one slot.
struct Pool {
    rx: usize,
    rw: usize,
    free: Vec<usize>,
}
static POOL: Mutex<Option<Pool>> = Mutex::new(None);

#[cfg(target_os = "ios")]
#[no_mangle]
pub unsafe extern "C" fn winpad_install_pool(rx: usize, rw: usize, len: usize) -> i32 {
    if rx == 0 || rw == 0 || rx.abs_diff(rw) < len || len < 4096 || (rx | rw) % 8 != 0 {
        return 0;
    }
    let Ok(mut pool) = POOL.lock() else { return 0 };
    if pool.is_some() { return 0; }
    *pool = Some(Pool { rx, rw, free: (0..512).map(|i| i * 8).collect() });
    1
}

#[cfg(target_os = "ios")]
static DIRECT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn winpad_direct_session() -> i32 {
    let mut disabled = false;
    if Leaf::direct(lower(0, 0x91000420).unwrap(), &mut disabled).is_none() { return 0; }
    DIRECT.store(true, std::sync::atomic::Ordering::Release);
    1
}

pub struct Leaf {
    slot: Option<usize>,
    page: *mut c_void,
    site: Site,
}

impl Drop for Leaf {
    fn drop(&mut self) {
        if let Some(offset) = self.slot {
            if let Ok(mut guard) = POOL.lock() {
                if let Some(pool) = guard.as_mut() { pool.free.push(offset); }
            }
        } else {
            unsafe { munmap(self.page, 8); }
        }
    }
}

impl Leaf {
    pub fn compile(word: u32, disabled: &mut bool) -> Option<Self> {
        if *disabled { return None; }
        let site = lower(0, word)?;
        // Fail closed after the first denied allocation or protection change.
        *disabled = true;
        #[cfg(target_os = "ios")]
        if !cfg!(all(target_arch = "aarch64", not(target_abi = "sim")))
            || unsafe { __isPlatformVersionAtLeast(2, 17, 4, 0) == 0 } {
            return None;
        }
        #[cfg(target_os = "ios")]
        if unsafe { __isPlatformVersionAtLeast(2, 26, 0, 0) != 0 }
            && !DIRECT.load(std::sync::atomic::Ordering::Acquire) {
            let mut guard = POOL.lock().ok()?;
            let pool = guard.as_mut()?;
            let offset = pool.free.pop()?;
            let page = (pool.rx + offset) as *mut c_void;
            let write = (pool.rw + offset) as *mut c_void;
            unsafe {
                write.cast::<[u32; 2]>().write([site.native_word, 0xd65f03c0]);
                unsafe extern "C" { fn sys_dcache_flush(addr: *mut c_void, len: usize); }
                sys_dcache_flush(write, 8);
                sys_icache_invalidate(page, 8);
            }
            *disabled = false;
            return Some(Self { page, site, slot: Some(offset) });
        }
        Self::direct(site, disabled)
    }

    fn direct(site: Site, disabled: &mut bool) -> Option<Self> {
        // Darwin MAP_PRIVATE | MAP_ANON. Never map writable and executable together.
        unsafe {
            let page = mmap(std::ptr::null_mut(), 8, 3, 0x1002, -1, 0);
            if page as isize == -1 { return None; }
            let leaf = Self { page, site, slot: None };
            if page.is_null() { return None; }
            page.cast::<[u32; 2]>().write([site.native_word, 0xd65f03c0]); // RET
            if mprotect(page, 8, 5) != 0 { return None; }
            sys_icache_invalidate(page, 8);
            *disabled = false;
            Some(leaf)
        }
    }

    pub fn run(&self, cpu: &mut Cpu) {
        let [a,b,c] = self.site.inputs.map(|input| match input {
            Operand::Register(i) => cpu.x[i as usize],
            Operand::GuestSp => cpu.sp,
            Operand::Zero => 0,
        });
        // Only lower() supplies the opcode; it reads x0..x2 and writes x0.
        let f: unsafe extern "C" fn(u64,u64,u64) -> u64 = unsafe { std::mem::transmute(self.page) };
        cpu.x[self.site.destination as usize] = unsafe { f(a,b,c) };
        cpu.pc = cpu.pc.wrapping_add(4);
    }
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn native_arithmetic() {
    let mut cpu = Cpu::default();
    cpu.x[1] = 42;
    cpu.sp = 0x1000;
    let mut disabled = false;
    for (word, expected) in [(0x91000420,43), (0x5100ac20,0xffff_ffff),
                             (0x910043e0,0x1010), (0x9b010420,1806)] {
        Leaf::compile(word, &mut disabled).unwrap().run(&mut cpu);
        assert_eq!(cpu.x[0], expected);
    }
    assert_eq!(cpu.pc,16);
    assert!(Leaf::compile(0xd65f03c0, &mut disabled).is_none());
    assert!(Leaf::compile(0x91000420, &mut true).is_none());
}
