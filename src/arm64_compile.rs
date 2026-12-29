
//! Offline AArch64 scalar lowering for the three original, bundled WinPad demos.
//! Each eligible guest instruction becomes one arithmetic instruction over
//! fixed scalar input registers X0, X1, X2 (or their W views), output in X0.
//! Sites are **not a program**: each is independent, has no control-flow or
//! memory operations, and requires the recorded input/destination bindings.
//! This module writes ordinary data only and has no execution or signing path.

use crate::{ir, pe};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sample {
    Hello,
    Services,
    Draw,
}

impl Sample {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Hello => include_bytes!("../fixtures/hello.exe"),
            Self::Services => include_bytes!("../fixtures/services.exe"),
            Self::Draw => include_bytes!("../fixtures/draw.exe"),
        }
    }
}

/// The meaning of register 31 depends on the instruction class. Do not copy
/// guest register numbers into host instructions: X18, SP and LR in particular
/// must never become host register bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operand {
    Register(u8),
    GuestSp,
    Zero,
}

impl Operand {
    fn reg(n: usize) -> Self {
        if n == 31 {
            Self::Zero
        } else {
            Self::Register(n as u8)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Site {
    pub rva: usize,
    pub source: u32,
    /// Numeric instruction encoding. Serialize with `.to_le_bytes()`.
    pub native_word: u32,
    /// Guest sources to supply in X0, X1 and X2, respectively. For unused
    /// inputs the operand is Zero. A W-register instruction ignores high bits.
    pub inputs: [Operand; 3],
    /// Guest general register receiving X0; a W result is already zero-extended.
    pub destination: u8,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub instructions_scanned: usize,
    pub sites: Vec<Site>,
}

pub(crate) fn lower(rva: usize, word: u32) -> Option<Site> {
    use Operand::Zero;
    let i = ir::decode(word);
    if i.rd == 31 {
        return None;
    }
    let width = word & 0x8000_0000;
    let sub = word & 0x4000_0000;
    let rn = Operand::reg(i.rn);
    let rm = Operand::reg(i.rm);
    // The guest provides immediates, never an unchecked opcode or host register.
    let (native_word, inputs) = match i.op {
        ir::Op::AddSub if word & (1 << 29) == 0 && word & (1 << 28) != 0 => {
            let immediate_and_shift = word & 0x007f_fc00;
            let lhs = if i.rn == 31 { Operand::GuestSp } else { rn };
            (
                width | sub | 0x1100_0000 | immediate_and_shift,
                [lhs, Zero, Zero],
            )
        }
        ir::Op::AddSub if word & (1 << 29) == 0 && word & (3 << 22) == 0 => {
            let shift = (word >> 10) & 63;
            if shift >= i.width {
                return None;
            }
            // ADD/SUB X0, X0, X1, LSL #shift (or W form).
            (width | sub | 0x0b01_0000 | shift << 10, [rn, rm, Zero])
        }
        ir::Op::Multiply => {
            // MADD/MSUB X0, X0, X1, X2 (or W form).
            (
                width | 0x1b01_0800 | (word & (1 << 15)),
                [rn, rm, Operand::reg(((word >> 10) & 31) as usize)],
            )
        }
        _ => return None,
    };
    Some(Site {
        rva,
        source: word,
        native_word,
        inputs,
        destination: i.rd as u8,
    })
}

/// Compile eligible sites from exactly one built-in demo. This does not claim
/// arbitrary executable support or mark any runtime backend as available.
pub fn compile_sample(sample: Sample) -> Result<Report, String> {
    const MAX_WORDS: usize = 16_384;
    let image = pe::load(sample.bytes(), None)?;
    let mut report = Report {
        instructions_scanned: 0,
        sites: Vec::new(),
    };
    for s in image.sections.iter().filter(|s| s.execute) {
        if s.write || s.rva % 4 != 0 || s.size % 4 != 0 {
            return Err("expected read-only aligned bundled sample instructions".into());
        }
        let count = s.size / 4;
        if count > MAX_WORDS - report.instructions_scanned {
            return Err("bundled sample exceeds arithmetic compilation budget".into());
        }
        let end = s.rva.checked_add(s.size).ok_or("section end overflow")?;
        let data = image
            .bytes
            .get(s.rva..end)
            .ok_or("sample section outside image")?;
        for (index, bytes) in data.chunks_exact(4).enumerate() {
            if let Some(site) = lower(
                s.rva + 4 * index,
                u32::from_le_bytes(bytes.try_into().unwrap()),
            ) {
                report.sites.push(site);
            }
        }
        report.instructions_scanned += count;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cpu::Cpu, memory::Memory};
    use Operand::{GuestSp, Register as R, Zero};

    #[test]
    fn encodings_and_scalar_bindings() {
        // Independent expected A64 assembly words (destinations and sources
        // deliberately differ from the lowering's fixed scalar registers).
        for (input, output, regs, dest) in [
            (0x917fffe7, 0x917ffc00, [GuestSp, Zero, Zero], 7), // add x7,sp,#4095,lsl #12
            (0x51000528, 0x51000400, [R(9), Zero, Zero], 8),    // sub w8,w9,#1
            (0xcb05fc89, 0xcb01fc00, [R(4), R(5), Zero], 9),    // sub x9,x4,x5,lsl #63
            (0x0b057fe4, 0x0b017c00, [Zero, R(5), Zero], 4),    // add w4,wzr,w5,lsl #31
            (0x9b030884, 0x9b010800, [R(4), R(3), R(2)], 4),    // madd x4,x4,x3,x2
            (0x1b03fc84, 0x1b018800, [R(4), R(3), Zero], 4),    // msub w4,w4,w3,wzr
        ] {
            let site = lower(12, input).unwrap();
            assert_eq!(
                (
                    site.rva,
                    site.source,
                    site.native_word,
                    site.inputs,
                    site.destination
                ),
                (12, input, output, regs, dest)
            );
        }
    }

    #[test]
    fn rejects_everything_outside_fixed_subset() {
        for word in [
            0x9100041f, 0xab020020, 0xcb420020, 0xcb820020, 0x0b028020, 0x8b224020, 0xd65f03c0,
            0x14000000, 0x94000000, 0xf9400020, 0xf9000020, 0xd4000001, 0xffffffff, 0x9b037c1f,
        ] {
            assert!(lower(0, word).is_none(), "{word:#010x}");
        }
    }

    #[test]
    fn emitted_instruction_matches_guest_interpreter() {
        let mut mem = Memory::new(pe::load(Sample::Hello.bytes(), None).unwrap());
        let mut words = vec![
            0x917fffe7, 0x51000528, 0xcb05fc89, 0x0b057fe4, 0x9b030884, 0x1b03fc84,
        ];
        for sample in [Sample::Hello, Sample::Services, Sample::Draw] {
            let report = compile_sample(sample).unwrap();
            assert!(report.instructions_scanned > 0);
            assert!(report.sites.len() <= report.instructions_scanned);
            assert!(report.sites.windows(2).all(|s| s[0].rva < s[1].rva));
            words.extend(report.sites.iter().map(|s| s.source));
        }
        words.sort_unstable();
        words.dedup();
        for word in words {
            let site = lower(0, word).unwrap();
            for seed in [
                0,
                1,
                u64::MAX,
                u32::MAX as u64,
                0x7fff_ffff_ffff_ffff,
                0xc0fe_f00d_cafe_beef_u64,
            ] {
                let mut guest = Cpu::default();
                // Use both repeated and distinct input registers, including overlap
                // with the destination, to exercise materialization before writeback.
                guest.sp = seed.rotate_left(19);
                for (idx, reg) in guest.x.iter_mut().enumerate() {
                    *reg = if seed == 0 || seed == u64::MAX {
                        seed
                    } else {
                        seed.wrapping_add(idx as u64 * 19)
                            .rotate_left(idx as u32 * 7)
                    };
                }
                let mut scalar = Cpu::default();
                for (dst, src) in scalar.x[..3].iter_mut().zip(site.inputs) {
                    *dst = match src {
                        R(i) => guest.x[i as usize],
                        GuestSp => guest.sp,
                        Zero => 0,
                    };
                }
                scalar.step(ir::decode(site.native_word), &mut mem).unwrap();
                guest.step(ir::decode(site.source), &mut mem).unwrap();
                assert_eq!(
                    scalar.x[0], guest.x[site.destination as usize],
                    "guest={word:08x} seed={seed:x}"
                );
            }
        }
    }
}
