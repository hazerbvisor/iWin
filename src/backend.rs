//! All modes share the CPU's per-instruction checks. Portable blocks batch a
//! bounded group of predecoded instructions, never allocating executable memory.
use crate::{
    cpu::{Cpu, Event},
    ir::{decode, Instruction, Op::*},
    memory::Memory,
    pe::Image,
    Res,
};
use std::collections::BTreeMap;

include!(concat!(env!("OUT_DIR"), "/aot.rs"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Interpreter,
    Aot,
    Block,
    Jit,
}

const MAX_BLOCK_WORDS: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockStats {
    /// Number of actually dispatched spans (including interior block entries).
    pub dispatches: u64,
    /// Successful guest CPU instructions, not synthetic return/import ticks.
    pub instructions: u64,
    /// Longest span actually executed in a single dispatch.
    pub max_slice: usize,
}

fn ends_block(i: Instruction) -> bool {
    matches!(
        i.op,
        Branch | Indirect | Conditional | TestBit | Unsupported
    )
}

// IDs follow the build-time fixture manifest in build.rs. A linked sample
// may admit only its own dependency set, not another approved sample’s DLLs.
fn linked_dependencies(executable: usize) -> Option<&'static [usize]> {
    match executable {
        3 => Some(&[4, 5]),
        6 => Some(&[8, 9]),
        7 => Some(&[8, 10]),
        12 => Some(&[14]),
        16 => Some(&[18]),
        28 => Some(&[4]),
        _ => None,
    }
}

struct Admission {
    id: usize,
    base: u64,
    end: u64,
}

pub struct Engine {
    mode: Backend,
    linked: bool,
    ready: bool,
    admitted: Vec<Admission>,
    blocks: BTreeMap<u64, Vec<Instruction>>,
    block_stats: BlockStats,
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    words: std::collections::BTreeSet<u32>,
    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    jit: Option<crate::jit::Jit>,
    cache: Vec<Option<(u64, Instruction)>>,
}
impl Engine {
    pub fn new(mode: Backend, bytes: &[u8], image: &Image) -> Res<Self> {
        let mut engine = Self::start(mode, false)?;
        if mode != Backend::Interpreter {
            let id = identify(bytes)?;
            if !matches!(id, 0..=2 | 11 | 13 | 15 | 17 | 19..=27 | 29..=32) {
                return Err(
                    "compiled single-image mode requires a standalone bundled sample".into(),
                );
            }
            engine.admit(id, image)?;
        }
        engine.finish_linked()?;
        Ok(engine)
    }

    pub fn new_linked(mode: Backend, bytes: &[u8], image: &Image) -> Res<Self> {
        let mut engine = Self::start(mode, true)?;
        if mode != Backend::Interpreter {
            let id = identify(bytes)?;
            if linked_dependencies(id).is_none() {
                return Err("compiled linked mode requires the exact bundled client".into());
            }
            engine.admit(id, image)?;
        }
        Ok(engine)
    }

    fn start(mode: Backend, linked: bool) -> Res<Self> {
        #[cfg(not(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64")))]
        if mode == Backend::Jit {
            return Err("JIT unavailable: no authorized backend configured".into());
        }
        Ok(Self {
            mode,
            linked,
            ready: false,
            admitted: Vec::new(),
            blocks: BTreeMap::new(),
            block_stats: BlockStats::default(),
            #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
            words: Default::default(),
            #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
            jit: None,
            cache: if mode == Backend::Interpreter {
                vec![None; 4096]
            } else {
                Vec::new()
            },
        })
    }

    pub fn add_dll(&mut self, bytes: &[u8], image: &Image) -> Res<()> {
        if !self.linked || self.ready {
            return Err("engine does not accept more linked modules".into());
        }
        if self.mode == Backend::Interpreter {
            return Ok(());
        }
        let id = identify(bytes)?;
        if !linked_dependencies(self.admitted[0].id).is_some_and(|ids| ids.contains(&id)) {
            return Err("compiled linked mode requires the exact bundled DLLs".into());
        }
        self.admit(id, image)
    }

    fn admit(&mut self, id: usize, image: &Image) -> Res<()> {
        let end = image
            .base
            .checked_add(image.bytes.len() as u64)
            .ok_or("image address overflow")?;
        if self
            .admitted
            .iter()
            .any(|a| a.id == id || image.base < a.end && a.base < end)
        {
            return Err("duplicate or overlapping compiled sample image".into());
        }
        // Stage a complete image before publishing its blocks. A failed
        // comparison must not make any partial block available to the engine.
        let mut blocks = BTreeMap::new();
        for s in image.sections.iter().filter(|s| s.execute) {
            if s.write || s.size % 4 != 0 {
                return Err("compiled sample code must be immutable and aligned".into());
            }
            let mut start = image.base + s.rva as u64;
            let mut group = Vec::new();
            for (index, bytes) in image
                .bytes
                .get(s.rva..s.rva.checked_add(s.size).ok_or("section overflow")?)
                .ok_or("section outside compiled sample")?
                .chunks_exact(4)
                .enumerate()
            {
                let word = u32::from_le_bytes(bytes.try_into().unwrap());
                let instruction = compiled(id, (s.rva + 4 * index) as u64)?;
                if instruction.raw != word {
                    return Err("mapped sample code differs from bundled code".into());
                }
                if self.mode == Backend::Block {
                    group.push(instruction);
                    if group.len() == MAX_BLOCK_WORDS || ends_block(instruction) {
                        blocks.insert(start, std::mem::take(&mut group));
                        start = image.base + (s.rva + 4 * (index + 1)) as u64;
                    }
                }
                #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
                if self.mode == Backend::Jit {
                    self.words.insert(word);
                }
            }
            if !group.is_empty() {
                blocks.insert(start, group);
            }
        }
        self.blocks.extend(blocks);
        self.admitted.push(Admission {
            id,
            base: image.base,
            end,
        });
        Ok(())
    }

    pub fn finish_linked(&mut self) -> Res<()> {
        if self.ready {
            return Err("engine already initialized".into());
        }
        if self.mode != Backend::Interpreter && self.linked {
            let required =
                linked_dependencies(self.admitted[0].id).ok_or("invalid compiled root image")?;
            if self.admitted.len() != required.len() + 1
                || !required
                    .iter()
                    .all(|id| self.admitted.iter().any(|a| a.id == *id))
            {
                return Err(
                    "compiled linked mode requires the complete bundled fixture set".into(),
                );
            }
        }
        #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
        if self.mode == Backend::Jit {
            self.jit = Some(crate::jit::Jit::new(std::mem::take(&mut self.words))?);
        }
        self.ready = true;
        Ok(())
    }

    pub fn step(&mut self, cpu: &mut Cpu, mem: &mut Memory) -> Res<()> {
        if !self.ready {
            return Err("engine still awaiting linked modules".into());
        }
        if self.mode == Backend::Block {
            let (block, offset) = Self::block_at(&self.blocks, cpu.pc)?;
            Self::checked_block_step(cpu, mem, block[offset])?;
            self.block_stats.dispatches += 1;
            self.block_stats.instructions += 1;
            self.block_stats.max_slice = self.block_stats.max_slice.max(1);
            return Ok(());
        }
        if self.mode != Backend::Interpreter {
            let image = self
                .admitted
                .iter()
                .find(|a| a.base <= cpu.pc && cpu.pc < a.end)
                .ok_or("PC outside compiled sample images")?;
            let instruction = compiled(image.id, cpu.pc - image.base)?;
            if mem.fetch(cpu.pc)? != instruction.raw {
                return Err("fetched code differs from bundled code".into());
            }
            #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
            if let Some(jit) = self.jit.as_mut() {
                if jit.try_step(cpu, instruction) {
                    return Ok(());
                }
            }
            return cpu.step(instruction, mem);
        }

        // Per-image cache. Mapped executable pages are immutable for this run.
        let slot = &mut self.cache[((cpu.pc >> 2) as usize) & 4095];
        let instruction = match *slot {
            Some((pc, i)) if pc == cpu.pc => i,
            _ => {
                let i = decode(mem.fetch(cpu.pc)?);
                *slot = Some((cpu.pc, i));
                i
            }
        };
        cpu.step(instruction, mem)
    }

    fn block_at(blocks: &BTreeMap<u64, Vec<Instruction>>, pc: u64) -> Res<(&[Instruction], usize)> {
        if pc % 4 != 0 {
            return Err("compiled block PC misaligned".into());
        }
        let (start, block) = blocks
            .range(..=pc)
            .next_back()
            .ok_or("PC outside compiled sample blocks")?;
        let offset = pc - start;
        if offset / 4 >= block.len() as u64 {
            return Err("PC outside compiled sample blocks".into());
        }
        Ok((block, (offset / 4) as usize))
    }

    fn checked_block_step(cpu: &mut Cpu, mem: &mut Memory, i: Instruction) -> Res<()> {
        if mem.fetch(cpu.pc)? != i.raw {
            return Err("fetched code differs from bundled code".into());
        }
        cpu.step(i, mem)
    }

    pub(crate) fn uses_blocks(&self) -> bool {
        self.mode == Backend::Block
    }

    /// Execute a suffix of a predecoded block. The caller has already checked
    /// and charged the first iteration. All additional members use the exact
    /// same CPU tick function, including return/import handling and fuel.
    pub(crate) fn run_block(
        &mut self,
        cpu: &mut Cpu,
        mem: &mut Memory,
        budget: &mut u64,
        remaining: &mut usize,
    ) -> Res<Option<Event>> {
        let entry_pc = cpu.pc;
        if !self.ready {
            return Err(format!(
                "engine still awaiting linked modules at {entry_pc:#x}"
            ));
        }
        let (block, offset) =
            Self::block_at(&self.blocks, entry_pc).map_err(|e| format!("{e} at {entry_pc:#x}"))?;
        // No code allocation or scanning while running, and no eager live-byte
        // checks of a later instruction that might not actually be reached.
        self.block_stats.dispatches += 1;
        let mut executed = 0;
        for (index, i) in block[offset..].iter().copied().enumerate() {
            // End the dispatch precisely at the quantum boundary or a changed
            // PC. New dispatches may enter any aligned member of any block.
            if index != 0 {
                if *remaining == 0 || cpu.pc != entry_pc.wrapping_add(4 * index as u64) {
                    break;
                }
                if let Some(event) = cpu.begin_iteration(budget, remaining)? {
                    return Ok(Some(event));
                }
            }
            let pc = cpu.pc;
            Self::checked_block_step(cpu, mem, i).map_err(|e| format!("{e} at {pc:#x}"))?;
            executed += 1;
            self.block_stats.instructions += 1;
            self.block_stats.max_slice = self.block_stats.max_slice.max(executed);
        }
        Ok(None)
    }

    pub fn block_stats(&self) -> BlockStats {
        self.block_stats
    }

    pub fn jit_steps(&self) -> u64 {
        #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
        if let Some(jit) = &self.jit {
            return jit.count;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;
    const CLIENT: &[u8] = include_bytes!("../fixtures/modules/client.exe");
    const CORE: &[u8] = include_bytes!("../fixtures/modules/wp-core.dll");
    const FORWARD: &[u8] = include_bytes!("../fixtures/modules/wp-forward.dll");

    fn check_linked(mode: Backend) {
        let main = pe::load(CLIENT, None).unwrap();
        let dll = pe::load_dll(CORE, Some(0x10000)).unwrap();
        let forward = pe::load_dll(FORWARD, None).unwrap();
        let mut engine = Engine::new_linked(mode, CLIENT, &main).unwrap();
        assert!(engine.finish_linked().is_err());
        let mut tampered = CORE.to_vec();
        tampered[7] ^= 1;
        assert!(engine.add_dll(&tampered, &dll).is_err());
        engine.add_dll(CORE, &dll).unwrap();
        assert!(engine.add_dll(CORE, &dll).is_err());
        engine.add_dll(FORWARD, &forward).unwrap();
        engine.finish_linked().unwrap();

        let mut mem = Memory::new(main);
        let pc = dll.base + dll.sections.iter().find(|s| s.execute).unwrap().rva as u64;
        mem.add_image(dll);
        mem.add_image(forward);
        let mut cpu = Cpu::new(&mut mem, 0, pc, 41).unwrap();
        engine.step(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.pc, pc + 4);
        cpu.pc = pc + 1;
        assert!(engine.step(&mut cpu, &mut mem).is_err());
        cpu.pc = 0;
        assert!(engine.step(&mut cpu, &mut mem).is_err());
    }

    #[test]
    fn linked_aot_exact_set_and_rebased_address() {
        check_linked(Backend::Aot);
    }

    #[test]
    fn linked_blocks_exact_set_and_rebased_address() {
        check_linked(Backend::Block);
    }

    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn linked_jit_exact_set_and_rebased_address() {
        check_linked(Backend::Jit);
    }

    fn check_process_attach(mode: Backend) {
        const ROOT: &[u8] = include_bytes!("../fixtures/attach/attach-root.exe");
        const FAIL: &[u8] = include_bytes!("../fixtures/attach/attach-fail.exe");
        const DEP: &[u8] = include_bytes!("../fixtures/attach/wp-attach-dep.dll");
        const ROOT_DLL: &[u8] = include_bytes!("../fixtures/attach/wp-attach-root.dll");
        const FAIL_DLL: &[u8] = include_bytes!("../fixtures/attach/wp-attach-fail.dll");

        fn file(name: &str) -> Res<Vec<u8>> {
            match name {
                "wp-attach-dep.dll" => Ok(DEP.to_vec()),
                "wp-attach-root.dll" => Ok(ROOT_DLL.to_vec()),
                "wp-attach-fail.dll" => Ok(FAIL_DLL.to_vec()),
                _ => Err("unexpected DLL".into()),
            }
        }
        let reference =
            crate::run_linked_with(ROOT, "attach-root.exe", None, Backend::Interpreter, file)
                .unwrap();
        let compiled = crate::run_linked_with(ROOT, "attach-root.exe", None, mode, file).unwrap();
        assert_eq!(reference.steps, compiled.steps);
        assert_eq!(reference.calls, compiled.calls);
        assert_eq!(reference.output, b"DLL process attach: 17 -> 42.\r\n");
        assert_eq!(reference.output, compiled.output);
        assert_eq!(reference.exit, compiled.exit);
        assert_eq!(compiled.exit, 0);
        assert_eq!(compiled.jit_steps > 0, mode == Backend::Jit);
        assert_eq!(
            crate::run_linked_with(FAIL, "attach-fail.exe", None, mode, file).unwrap_err(),
            "wp-attach-fail.dll DllMain returned FALSE"
        );

        let root = pe::load(ROOT, None).unwrap();
        let fail = pe::load(FAIL, None).unwrap();
        let dll = pe::load_dll_for_attach(ROOT_DLL, None).unwrap();
        let fail_dll = pe::load_dll_for_attach(FAIL_DLL, None).unwrap();
        let mut engine = Engine::new_linked(mode, ROOT, &root).unwrap();
        assert!(engine
            .add_dll(FAIL_DLL, &fail_dll)
            .unwrap_err()
            .contains("exact bundled DLLs"));
        let mut engine = Engine::new_linked(mode, FAIL, &fail).unwrap();
        assert!(engine
            .add_dll(ROOT_DLL, &dll)
            .unwrap_err()
            .contains("exact bundled DLLs"));
    }

    #[test]
    fn attach_aot_parity_and_no_mixed_fixture_set() {
        check_process_attach(Backend::Aot);
    }

    #[test]
    fn attach_blocks_parity_and_no_mixed_fixture_set() {
        check_process_attach(Backend::Block);
    }

    #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn attach_jit_parity_and_no_mixed_fixture_set() {
        check_process_attach(Backend::Jit);
    }

    #[test]
    fn aot_verifies_executable_bytes_at_runtime() {
        const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
        let mut image = pe::load(HELLO, None).unwrap();
        let mut engine = Engine::new(Backend::Aot, HELLO, &image).unwrap();
        let pc = image.entry;
        image.bytes[(pc - image.base) as usize] ^= 1;
        let mut mem = Memory::new(image);
        let mut cpu = Cpu::new(&mut mem, 0, pc, 0).unwrap();
        assert!(engine
            .step(&mut cpu, &mut mem)
            .unwrap_err()
            .contains("differs"));
    }

    #[test]
    fn block_fuel_and_tampering_are_checked_one_member_at_a_time() {
        const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
        let run = |mode: Backend| {
            let image = pe::load(HELLO, None).unwrap();
            let mut engine = Engine::new(mode, HELLO, &image).unwrap();
            // Enter inside the original first block. The ADRP executes; no
            // subsequent member must execute while the budget is exhausted.
            let start = image.entry + 4;
            let mut mem = Memory::new(image);
            let mut cpu = Cpu::new(&mut mem, 0, start, 41).unwrap();
            let mut budget = 1;
            assert_eq!(
                cpu.run(&mut mem, &mut budget, &mut engine).err().unwrap(),
                "instruction budget exhausted"
            );
            assert_eq!(budget, 0);
            assert_eq!(cpu.pc, start + 4);
            if mode == Backend::Block {
                assert_eq!(
                    engine.block_stats(),
                    BlockStats {
                        dispatches: 1,
                        instructions: 1,
                        max_slice: 1
                    }
                );
            }
            cpu.x
        };
        assert_eq!(run(Backend::Block), run(Backend::Interpreter));

        // Change a *later* live word after successful image admission. A
        // short quantum must not eagerly validate or execute that word.
        let mut image = pe::load(HELLO, None).unwrap();
        let mut engine = Engine::new(Backend::Block, HELLO, &image).unwrap();
        let start = image.entry + 4;
        image.bytes[(start + 4 - image.base) as usize] ^= 1;
        let mut mem = Memory::new(image);
        let mut cpu = Cpu::new(&mut mem, 0, start, 41).unwrap();
        let mut budget = 3;
        let mut remaining = 1;
        assert!(cpu
            .begin_iteration(&mut budget, &mut remaining)
            .unwrap()
            .is_none());
        assert!(engine
            .run_block(&mut cpu, &mut mem, &mut budget, &mut remaining)
            .unwrap()
            .is_none());
        assert_eq!((cpu.pc, budget, remaining), (start + 4, 2, 0));
        let regs = cpu.x;
        let err = cpu.run(&mut mem, &mut budget, &mut engine).err().unwrap();
        assert_eq!(
            err,
            format!("fetched code differs from bundled code at {:#x}", start + 4)
        );
        assert_eq!(cpu.x, regs);
        assert_eq!(cpu.pc, start + 4);
        assert_eq!(budget, 1);
        assert_eq!(engine.block_stats().instructions, 1);
    }

    #[test]
    fn block_quantum_ends_before_synthetic_events_and_interior_targets_work() {
        use crate::memory::{RETURN, TRAPS};
        const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
        let image = pe::load(HELLO, None).unwrap();
        let mut engine = Engine::new(Backend::Block, HELLO, &image).unwrap();
        let start = image.entry;
        let mut mem = Memory::new(image);
        let mut cpu = Cpu::new(&mut mem, 0, start + 0x10, 41).unwrap(); // original BLR X8
        for target in [RETURN, TRAPS, start + 4] {
            cpu.pc = start + 0x10;
            cpu.x[8] = target;
            let mut budget = 5;
            let mut remaining = 1;
            assert!(cpu
                .begin_iteration(&mut budget, &mut remaining)
                .unwrap()
                .is_none());
            assert!(engine
                .run_block(&mut cpu, &mut mem, &mut budget, &mut remaining)
                .unwrap()
                .is_none());
            assert_eq!((cpu.pc, budget, remaining), (target, 4, 0));
            match target {
                RETURN => assert!(matches!(
                    cpu.run(&mut mem, &mut budget, &mut engine),
                    Ok(Event::Return(41))
                )),
                TRAPS => assert!(matches!(
                    cpu.run(&mut mem, &mut budget, &mut engine),
                    Ok(Event::Import(0))
                )),
                _ => {
                    // Enter inside the predecoded original block and execute
                    // exactly one instruction under the remaining budget.
                    remaining = 1;
                    assert!(cpu
                        .begin_iteration(&mut budget, &mut remaining)
                        .unwrap()
                        .is_none());
                    assert!(engine
                        .run_block(&mut cpu, &mut mem, &mut budget, &mut remaining)
                        .unwrap()
                        .is_none());
                    assert_eq!(cpu.pc, target + 4);
                }
            }
            assert_eq!(budget, 3);
        }
        for pc in [start + 1, start + 0x1000, 0] {
            cpu.pc = pc;
            let regs = cpu.x;
            let err = cpu.run(&mut mem, &mut 1, &mut engine).err().unwrap();
            assert!(
                err.contains("compiled") && err.contains(&format!("at {pc:#x}")),
                "{err}"
            );
            assert_eq!(cpu.x, regs);
            assert_eq!(cpu.pc, pc);
        }
    }
}
