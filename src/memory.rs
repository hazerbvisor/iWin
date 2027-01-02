//! Guest addresses never designate host pointers. Every access must fit one mapping.
use crate::{
    heap::{self, Heap},
    pe::{Image, Tls, UnwindInfo},
    process_env::{self, ProcessEnv},
    vmem::{self, Arena},
    Res,
};

const STACK: usize = 256 * 1024;
const TEB: u64 = 0x7100_0000_0000;
const THREAD_STRIDE: u64 = 0x10_0000;
const TLS_VECTOR_OFFSET: u64 = 0x50000;
pub const RETURN: u64 = 0x7200_0000_0000;
pub const TRAPS: u64 = RETURN + 0x1000;
pub const SVC_STUBS: u64 = RETURN + 0x100_0000;
pub const MAX_SYSCALL_SLOTS: usize = 4096;
const SVC_RET: u32 = 0xd65f03c0;

pub(crate) fn svc_word(slot: usize) -> Res<u32> {
    let slot = u16::try_from(slot).map_err(|_| "syscall slot exceeds svc immediate")?;
    Ok(0xd4000001 | ((slot as u32) << 5))
}
pub(crate) fn syscall_stub_address(slot: usize) -> Res<u64> {
    svc_word(slot)?;
    if slot >= MAX_SYSCALL_SLOTS {
        return Err("syscall slot limit exceeded".into());
    }
    Ok(SVC_STUBS + 8 * slot as u64)
}

struct Region {
    base: u64,
    data: Vec<u8>,
    r: bool,
    w: bool,
    x: bool,
}
// Process-owned fixed TLS indices are assigned once; newly created
// threads must use exactly that recipe order, without rewriting image data.
struct UnwindMapping {
    base: u64,
    end: u64,
    info: UnwindInfo,
}
pub struct Memory(
    Vec<Region>,
    Option<Vec<u64>>,
    Arena,
    Heap,
    ProcessEnv,
    Vec<UnwindMapping>,
);

impl Memory {
    pub fn new(image: Image) -> Self {
        let unwind = UnwindMapping {
            base: image.base,
            end: image.base + image.bytes.len() as u64,
            info: image.unwind,
        };
        // A guest HMODULE is the image base, so PE headers must be visible
        // to documented module introspection and delay helpers. Only the
        // loader-validated SizeOfHeaders bytes are mapped, read-only/NX.
        // Sections have already been checked not to overlap this range.
        let mut regions = vec![Region {
            base: image.base,
            data: image.bytes[..image.header_size].to_vec(),
            r: true,
            w: false,
            x: false,
        }];
        for s in image.sections {
            regions.push(Region {
                base: image.base + s.rva as u64,
                data: image.bytes[s.rva..s.rva + s.size].to_vec(),
                r: s.read,
                w: s.write,
                x: s.execute,
            });
        }
        Self(
            regions,
            None,
            Arena::default(),
            Heap::default(),
            ProcessEnv::default(),
            vec![unwind],
        )
    }
    /// All image extents are checked for overlap by the linker before mapping.
    pub fn add_image(&mut self, image: Image) {
        let new = Self::new(image);
        self.0.extend(new.0);
        self.5.extend(new.5);
    }
    pub fn add_thread(&mut self, index: usize) -> Res<(u64, u64)> {
        if index >= crate::MAX_THREADS {
            return Err("thread index exceeds bounded guest range".into());
        }
        let teb = TEB + (index as u64) * THREAD_STRIDE;
        if self
            .0
            .iter()
            .any(|r| r.base < teb + THREAD_STRIDE && teb < r.base + r.data.len() as u64)
        {
            return Err("guest thread storage already mapped".into());
        }
        let limit = teb + 0x10000;
        let sp = limit + STACK as u64;
        for (base, len) in [(teb, 4096), (limit, STACK)] {
            self.0.push(Region {
                base,
                data: vec![0; len],
                r: true,
                w: true,
                x: false,
            });
        }
        self.store(teb + 8, 8, sp)?;
        self.store(teb + 16, 8, limit)?;
        self.store(teb + 0x30, 8, teb)?;
        self.store(teb + 0x48, 8, index as u64 + 1)?;
        Ok((sp, teb))
    }
    /// Host-owned mapping bounds. Guest-mutable TEB fields are informative
    /// to guest code, never trusted as allocator or stack-restoration input.
    pub(crate) fn thread_stack_bounds(&self, teb: u64) -> Res<(u64, u64)> {
        let offset = teb.checked_sub(TEB).ok_or("invalid canonical guest TEB")?;
        if offset % THREAD_STRIDE != 0 || offset / THREAD_STRIDE >= crate::MAX_THREADS as u64 {
            return Err("invalid canonical guest TEB".into());
        }
        let limit = teb + 0x10000;
        let is_region = |base, len| {
            self.0
                .iter()
                .any(|r| r.base == base && r.data.len() == len && r.r && r.w && !r.x)
        };
        if !is_region(teb, 4096) || !is_region(limit, STACK) {
            return Err("guest thread storage is not mapped".into());
        }
        Ok((limit, limit + STACK as u64))
    }

    /// Assign process-wide PE TLS indexes exactly once, before callbacks
    /// begin. Validate every target and template before writing any index.
    pub(crate) fn assign_tls_indices(&mut self, recipes: &[Tls]) -> Res<()> {
        if self.1.is_some() || recipes.len() > 33 {
            return Err("TLS indices already assigned or slot limit exceeded".into());
        }
        let mut indices = Vec::new();
        for t in recipes {
            let len = t
                .template
                .len()
                .checked_add(t.zero_fill)
                .ok_or("TLS length overflow")?;
            if len > 4096 || t.index % 4 != 0 || indices.contains(&t.index) {
                return Err("invalid or repeated TLS index/template".into());
            }
            self.locate(t.index, 4, 'W')?;
            indices.push(t.index);
        }
        for (slot, &index) in indices.iter().enumerate() {
            self.store(index, 4, slot as u64)?;
        }
        self.1 = Some(indices);
        Ok(())
    }

    /// Static TLS storage for each guest thread. The original image recipes
    /// are copied anew, with independent vector/blocks in its reserved
    /// thread band. Existing thread data and process indexes are untouched.
    pub(crate) fn initialize_tls(&mut self, teb: u64, recipes: &[Tls]) -> Res<()> {
        self.thread_stack_bounds(teb)?;
        let indices = self.1.as_ref().ok_or("TLS indices not assigned")?;
        if recipes.len() != indices.len()
            || !recipes.iter().zip(indices).all(|(t, &i)| t.index == i)
        {
            return Err("TLS recipe order changed after process initialization".into());
        }
        if recipes.is_empty() {
            return Ok(());
        }
        let vector = teb + TLS_VECTOR_OFFSET;
        // No partial storage is installed on failure, including duplicate
        // initialization or a mutated guest vector pointer.
        if self.load(teb + 0x58, 8)? != 0
            || self
                .0
                .iter()
                .any(|r| r.base < teb + THREAD_STRIDE && vector < r.base + r.data.len() as u64)
        {
            return Err("thread TLS storage already initialized".into());
        }
        self.locate(teb + 0x58, 8, 'W')?;
        let mut table = vec![0; 4096];
        let mut staged = Vec::with_capacity(recipes.len() + 1);
        for (slot, t) in recipes.iter().enumerate() {
            let base = vector + (slot as u64 + 1) * 4096;
            let len = t
                .template
                .len()
                .checked_add(t.zero_fill)
                .ok_or("TLS length overflow")?;
            if len > 4096 {
                return Err("TLS block limit exceeded".into());
            }
            let mut data = vec![0; len.max(1)];
            data[..t.template.len()].copy_from_slice(&t.template);
            staged.push(Region {
                base,
                data,
                r: true,
                w: true,
                x: false,
            });
            table[slot * 8..slot * 8 + 8].copy_from_slice(&base.to_le_bytes());
        }
        staged.push(Region {
            base: vector,
            data: table,
            r: true,
            w: true,
            x: false,
        });
        self.0.extend(staged);
        self.store(teb + 0x58, 8, vector)?;
        Ok(())
    }

    /// Retire an already-completed thread's allocator-owned band, never
    /// guest-supplied pointers. Callers pass the scheduler's original TEB
    /// identity only after notifications finish. Other threads/images stay mapped.
    pub(crate) fn release_thread(&mut self, teb: u64) -> Res<()> {
        self.thread_stack_bounds(teb)?;
        let end = teb + THREAD_STRIDE;
        if self.0.iter().any(|r| {
            let r_end = r.base + r.data.len() as u64;
            r.base < end && teb < r_end && (r.base < teb || r_end > end)
        }) {
            return Err("guest mapping crosses thread storage band".into());
        }
        self.0.retain(|r| !(r.base >= teb && r.base < end));
        Ok(())
    }

    fn locate(&self, addr: u64, n: usize, mode: char) -> Res<(usize, usize)> {
        for (i, s) in self.0.iter().enumerate() {
            if let Some(offset) = addr.checked_sub(s.base) {
                let j = offset as usize;
                if j <= s.data.len()
                    && n <= s.data.len() - j
                    && match mode {
                        'R' => s.r,
                        'W' => s.w,
                        'X' => s.x,
                        _ => false,
                    }
                {
                    return Ok((i, j));
                }
            }
        }
        Err(format!("guest {mode} fault at {addr:#x} ({n} bytes)"))
    }
    /// Read only previously validated immutable guest module metadata.
    /// Never infer a missing/unsupported record as a leaf frame.
    pub(crate) fn canonical_frame(&self, pc: u64) -> Res<&crate::unwind::Frame> {
        let map = self
            .5
            .iter()
            .find(|m| m.base <= pc && pc < m.end)
            .ok_or("unwind PC outside a mapped image")?;
        match &map.info {
            UnwindInfo::Canonical(table) => {
                table.lookup(u32::try_from(pc - map.base).map_err(|_| "unwind RVA overflow")?)
            }
            UnwindInfo::Absent => Err("no supported unwind table for guest frame".into()),
            UnwindInfo::Unsupported(reason) => {
                Err(format!("unsupported ARM64 unwind metadata: {reason}"))
            }
        }
    }

    pub(crate) fn arena(&self) -> &Arena {
        &self.2
    }
    pub(crate) fn arena_mut(&mut self) -> &mut Arena {
        &mut self.2
    }
    pub(crate) fn heap(&self) -> &Heap {
        &self.3
    }
    pub(crate) fn heap_mut(&mut self) -> &mut Heap {
        &mut self.3
    }
    pub(crate) fn environment(&self) -> &ProcessEnv {
        &self.4
    }
    pub(crate) fn environment_mut(&mut self) -> &mut ProcessEnv {
        &mut self.4
    }
    /// Check an entire guest output range before a guest API mutates its
    /// process state. Virtual-memory backing is separately page-validated.
    pub(crate) fn validate_write(&self, addr: u64, n: usize) -> Res<()> {
        if vmem::in_arena(addr) {
            self.2.validate_write(addr, n)
        } else if heap::in_heap(addr) {
            self.3.validate_write(addr, n)
        } else if process_env::in_env(addr) {
            self.4.validate_write(addr, n)
        } else {
            self.locate(addr, n, 'W').map(|_| ())
        }
    }
    /// Map one immutable executable `svc #slot; ret` stub per bound syscall.
    /// Stub numbers are assigned by the deterministic per-run name table.
    pub(crate) fn map_syscall_stubs(&mut self, count: usize) -> Res<()> {
        if count > MAX_SYSCALL_SLOTS {
            return Err("syscall slot limit exceeded".into());
        }
        if count == 0 {
            return Ok(());
        }
        let end = SVC_STUBS + 8 * count as u64;
        if self
            .0
            .iter()
            .any(|r| r.base < end && SVC_STUBS < r.base + r.data.len() as u64)
        {
            return Err("syscall stub region overlaps a guest mapping".into());
        }
        let mut data = Vec::with_capacity(8 * count);
        for slot in 0..count {
            data.extend(svc_word(slot)?.to_le_bytes());
            data.extend(SVC_RET.to_le_bytes());
        }
        self.0.push(Region {
            base: SVC_STUBS,
            data,
            r: true,
            w: false,
            x: true,
        });
        Ok(())
    }
    /// Validate the exact immutable stub bytes before answering a trap.
    pub(crate) fn verify_syscall_stub(&self, slot: usize) -> Res<()> {
        let expected = svc_word(slot)?;
        let pc = syscall_stub_address(slot)?;
        let (i, j) = self.locate(pc, 8, 'X')?;
        let region = &self.0[i];
        let bytes = [expected.to_le_bytes(), SVC_RET.to_le_bytes()].concat();
        if region.w || region.data[j..j + 8] != bytes {
            return Err(format!("invalid syscall stub at {pc:#x}"));
        }
        Ok(())
    }

    pub fn fetch(&self, pc: u64) -> Res<u32> {
        Ok(u32::from_le_bytes(
            self.fetch_bytes(pc, 4)?.try_into().unwrap(),
        ))
    }
    pub fn fetch_bytes(&self, pc: u64, len: usize) -> Res<&[u8]> {
        // No virtual allocation can ever become executable. Do not route
        // fetch through its data arena, even when a page is readable/RW.
        if vmem::in_arena(pc) {
            return Err(format!(
                "guest X fault at {pc:#x} (virtual data arena is NX)"
            ));
        }
        if heap::in_heap(pc) {
            return Err(format!("guest X fault at {pc:#x} (heap data arena is NX)"));
        }
        if process_env::in_env(pc) {
            return Err(format!(
                "guest X fault at {pc:#x} (process environment is NX)"
            ));
        }
        if pc % 4 != 0 {
            return Err(format!("misaligned PC {pc:#x}"));
        }
        let (i, j) = self.locate(pc, len, 'X')?;
        Ok(&self.0[i].data[j..j + len])
    }
    pub fn bytes(&self, addr: u64, n: usize) -> Res<&[u8]> {
        if vmem::in_arena(addr) {
            return self.2.bytes(addr, n);
        }
        if heap::in_heap(addr) {
            return self.3.bytes(addr, n);
        }
        if process_env::in_env(addr) {
            return self.4.bytes(addr, n);
        }
        let (i, j) = self.locate(addr, n, 'R')?;
        Ok(&self.0[i].data[j..j + n])
    }
    pub fn put(&mut self, addr: u64, data: &[u8]) -> Res<()> {
        if vmem::in_arena(addr) {
            return self.2.put(addr, data);
        }
        if heap::in_heap(addr) {
            return self.3.put(addr, data);
        }
        if process_env::in_env(addr) {
            return self.4.put(addr, data);
        }
        let (i, j) = self.locate(addr, data.len(), 'W')?;
        self.0[i].data[j..j + data.len()].copy_from_slice(data);
        Ok(())
    }
    pub fn load(&self, addr: u64, n: usize) -> Res<u64> {
        let mut value = [0; 8];
        value[..n].copy_from_slice(self.bytes(addr, n)?);
        Ok(u64::from_le_bytes(value))
    }
    pub fn store(&mut self, addr: u64, n: usize, value: u64) -> Res<()> {
        self.put(addr, &value.to_le_bytes()[..n])
    }
    pub fn wide(&self, addr: u64) -> Res<String> {
        let mut words = Vec::new();
        for i in 0..260 {
            let word = self.load(addr.wrapping_add(i * 2), 2)? as u16;
            if word == 0 {
                return String::from_utf16(&words).map_err(|_| "invalid UTF-16".into());
            }
            words.push(word);
        }
        Err("unterminated or long guest name".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;
    #[test]
    fn syscall_stub_region_is_immutable_and_checked() {
        let image =
            pe::load(include_bytes!("../fixtures/syscall/syscall-root.exe"), None).unwrap();
        let mut mem = Memory::new(image);
        mem.map_syscall_stubs(3).unwrap();
        for slot in 0..3 {
            mem.verify_syscall_stub(slot).unwrap();
        }
        assert!(mem.verify_syscall_stub(3).is_err());
        assert!(mem.store(SVC_STUBS, 4, 0).is_err());
        let region = mem
            .0
            .iter_mut()
            .find(|r| r.base == SVC_STUBS)
            .expect("stub region");
        assert!(region.r && !region.w && region.x);
        assert_eq!(
            region.data[..8],
            [svc_word(0).unwrap().to_le_bytes(), SVC_RET.to_le_bytes()].concat()
        );
        region.data[0] ^= 1;
        assert!(mem.verify_syscall_stub(0).is_err());
    }

    #[test]
    fn tls_copied_per_thread_and_released_only_after_lifecycle() {
        let image = pe::load(include_bytes!("../fixtures/tls/tls-root.exe"), None).unwrap();
        let recipes = vec![image.tls.as_ref().unwrap().clone()];
        let mut mem = Memory::new(image);
        let (sp0, teb0) = mem.add_thread(0).unwrap();
        assert_eq!(
            mem.thread_stack_bounds(teb0).unwrap(),
            (sp0 - STACK as u64, sp0)
        );
        mem.assign_tls_indices(&recipes).unwrap();
        assert!(mem.assign_tls_indices(&recipes).is_err());
        mem.initialize_tls(teb0, &recipes).unwrap();
        assert!(mem.initialize_tls(teb0, &recipes).is_err());
        let vec0 = mem.load(teb0 + 0x58, 8).unwrap();
        let block0 = mem.load(vec0, 8).unwrap();
        assert_eq!(
            &mem.bytes(block0, 8).unwrap()[..],
            &[17, 0, 0, 0, 0, 0, 0, 0]
        );
        mem.store(block0, 4, 29).unwrap();
        let (_, teb1) = mem.add_thread(1).unwrap();
        // Image indices are written once. Worker initialization must
        // never silently overwrite a guest-visible image index.
        mem.store(recipes[0].index, 4, 7).unwrap();
        mem.initialize_tls(teb1, &recipes).unwrap();
        assert_eq!(mem.load(recipes[0].index, 4).unwrap(), 7);
        let vec1 = mem.load(teb1 + 0x58, 8).unwrap();
        let block1 = mem.load(vec1, 8).unwrap();
        assert_ne!(vec0, vec1);
        assert_ne!(block0, block1);
        assert_eq!(mem.load(block1, 8).unwrap(), 17);
        assert_eq!(mem.load(block0, 4).unwrap(), 29);
        assert!(mem.fetch(block1).is_err());
        mem.store(block1, 4, 41).unwrap();
        assert_eq!(mem.load(block0, 4).unwrap(), 29);
        mem.release_thread(teb1).unwrap();
        assert!(mem.load(teb1, 8).is_err());
        assert!(mem.load(vec1, 8).is_err());
        assert!(mem.load(block1, 4).is_err());
        assert_eq!(mem.load(block0, 4).unwrap(), 29);
        assert!(mem.release_thread(teb1).is_err());
    }

    #[test]
    fn allocator_bounds_do_not_trust_mutated_guest_teb() {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let mut mem = Memory::new(image);
        let (sp, teb) = mem.add_thread(0).unwrap();
        assert!(mem.add_thread(0).is_err());
        mem.store(teb + 8, 8, 1).unwrap();
        mem.store(teb + 16, 8, 2).unwrap();
        assert_eq!(
            mem.thread_stack_bounds(teb).unwrap(),
            (sp - STACK as u64, sp)
        );
        assert!(mem.thread_stack_bounds(teb + 8).is_err());
    }

    #[test]
    fn guest_module_headers_are_read_only_nonexecutable() {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let base = image.base;
        let entry = image.entry;
        let size = image.header_size;
        let original = image.bytes[..size].to_vec();
        let mut mem = Memory::new(image);
        assert_eq!(mem.bytes(base, size).unwrap(), original);
        assert_eq!(mem.load(base, 2).unwrap(), 0x5a4d);
        let pe = mem.load(base + 0x3c, 4).unwrap();
        assert_eq!(mem.load(base + pe, 4).unwrap(), 0x0000_4550);
        assert!(mem.fetch(base).is_err(), "header must not be executable");
        assert!(
            mem.store(base, 2, 0).is_err(),
            "header must not be writable"
        );
        assert_eq!(mem.load(base, 2).unwrap(), 0x5a4d);
        assert!(mem.bytes(base + size as u64 - 1, 2).is_err());
        assert!(mem.fetch(entry).is_ok());
    }
}
