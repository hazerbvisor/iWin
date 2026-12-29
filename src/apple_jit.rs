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

pub struct Leaf {
    page: *mut c_void,
    site: Site,
}

impl Drop for Leaf {
    fn drop(&mut self) {
        unsafe { munmap(self.page, 8); }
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
            || unsafe { __isPlatformVersionAtLeast(2, 17, 4, 0) == 0
                || __isPlatformVersionAtLeast(2, 19, 0, 0) != 0 } {
            return None;
        }
        // Darwin MAP_PRIVATE | MAP_ANON. Never map writable and executable together.
        unsafe {
            let page = mmap(std::ptr::null_mut(), 8, 3, 0x1002, -1, 0);
            if page as isize == -1 { return None; }
            let leaf = Self { page, site };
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
