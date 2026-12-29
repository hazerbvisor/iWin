//! Execution stays behind a single-instruction contract. Fuel, import traps,
//! scheduling and address permissions are owned by the runtime in all modes.
use crate::{
    cpu::Cpu,
    ir::{decode, Instruction, Op::*},
    memory::Memory,
    pe::Image,
    Res,
};

include!(concat!(env!("OUT_DIR"), "/aot.rs"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Interpreter,
    Aot,
    Jit,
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
        for s in image.sections.iter().filter(|s| s.execute) {
            if s.write || s.size % 4 != 0 {
                return Err("compiled sample code must be immutable and aligned".into());
            }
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
                #[cfg(all(feature = "llvm-jit", target_os = "linux", target_arch = "x86_64"))]
                if self.mode == Backend::Jit {
                    self.words.insert(word);
                }
            }
        }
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
}
