//! A64 integer interpreter with bounded Q-register pair transfers. Unsupported encodings stop the guest.
use crate::{
    backend::Engine,
    ir::{Instruction, Op},
    memory::{Memory, RETURN, TRAPS},
    Res,
};

#[derive(Default)]
pub struct Cpu {
    pub x: [u64; 31],
    q: [[u8; 16]; 32],
    pub sp: u64,
    pub pc: u64,
    n: bool,
    z: bool,
    c: bool,
    v: bool,
}
pub enum Event {
    Quantum,
    Return(u32),
    Import(usize),
}

fn signed(x: u32, bits: u32) -> u64 {
    (((x << (32 - bits)) as i32) >> (32 - bits)) as u64
}
impl Cpu {
    pub fn new(mem: &mut Memory, id: usize, pc: u64, arg: u64) -> Res<Self> {
        mem.fetch(pc)?;
        let (sp, teb) = mem.add_thread(id)?;
        let mut cpu = Self {
            sp,
            pc,
            ..Self::default()
        };
        cpu.x[18] = teb;
        cpu.x[30] = RETURN;
        cpu.x[0] = arg;
        Ok(cpu)
    }
    pub fn run(&mut self, mem: &mut Memory, budget: &mut u64, engine: &mut Engine) -> Res<Event> {
        let mut remaining = 4096;
        while remaining != 0 {
            if let Some(event) = self.begin_iteration(budget, &mut remaining)? {
                return Ok(event);
            }
            if engine.uses_blocks() {
                if let Some(event) = engine.run_block(self, mem, budget, &mut remaining)? {
                    return Ok(event);
                }
            } else {
                let pc = self.pc;
                engine
                    .step(self, mem)
                    .map_err(|e| format!("{e} at {pc:#x}"))?;
            }
        }
        Ok(Event::Quantum)
    }

    /// Charge one scheduler iteration in every backend, even for synthetic
    /// return/import events. The block dispatcher calls this same function
    /// before each additional instruction in a slice.
    pub(crate) fn begin_iteration(
        &mut self,
        budget: &mut u64,
        remaining: &mut usize,
    ) -> Res<Option<Event>> {
        debug_assert!(*remaining != 0);
        if *budget == 0 {
            return Err("instruction budget exhausted".into());
        }
        *budget -= 1;
        *remaining -= 1;
        if self.pc == RETURN {
            return Ok(Some(Event::Return(self.x[0] as u32)));
        }
        if self.pc >= TRAPS && self.pc % 8 == 0 {
            let slot = (self.pc - TRAPS) / 8;
            self.pc = self.x[30];
            return Ok(Some(Event::Import(slot as usize)));
        }
        Ok(None)
    }
    fn cond(&self, c: u32) -> bool {
        let flag = match c >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => self.c && !self.z,
            5 => self.n == self.v,
            6 => self.n == self.v && !self.z,
            _ => return true,
        };
        flag ^ (c & 1 != 0)
    }
    fn reg(&self, r: usize, sp: bool) -> u64 {
        if r != 31 {
            self.x[r]
        } else if sp {
            self.sp
        } else {
            0
        }
    }
    fn set(&mut self, r: usize, sp: bool, val: u64) {
        if r != 31 {
            self.x[r] = val
        } else if sp {
            self.sp = val
        }
    }
    #[cfg_attr(not(debug_assertions), inline(always))]
    pub fn step(&mut self, insn: Instruction, mem: &mut Memory) -> Res<()> {
        let Instruction {
            op: kind,
            raw: op,
            rd,
            rn,
            rm,
            width,
        } = insn;
        let pc = self.pc;
        self.pc = pc.wrapping_add(4);
        let bit = |i: u32| op & (1u32 << i) != 0;
        let reg = |i: u32| ((op >> i) & 31) as usize;

        let (a, b) = (self.reg(rn, false), self.reg(rm, false));

        if kind == Op::VectorPair {
            return self.vector_pair(op, rd, rn, mem);
        }
        let mask = u64::MAX >> (64 - width);
        let unsupported = || format!("unsupported A64 instruction {op:08x}");
        let value = if kind == Op::Nop {
            return Ok(());
        } else if kind == Op::Branch {
            if bit(31) {
                self.x[30] = self.pc
            }
            self.pc = pc.wrapping_add(signed(op, 26) << 2);
            return Ok(());
        } else if kind == Op::Indirect {
            if bit(21) {
                self.x[30] = self.pc
            }
            self.pc = a;
            return Ok(());
        } else if kind == Op::Conditional {
            let take = if bit(30) {
                self.cond(op & 15)
            } else {
                (self.reg(rd, false) & mask != 0) == bit(24)
            };
            if take {
                self.pc = pc.wrapping_add(signed(op >> 5, 19) << 2)
            }
            return Ok(());
        } else if kind == Op::TestBit {
            let shift = ((op >> 26) & 32) | ((op >> 19) & 31);
            if ((self.reg(rd, false) >> shift) & 1 != 0) == bit(24) {
                self.pc = pc.wrapping_add(signed(op >> 5, 14) << 2)
            }
            return Ok(());
        } else if kind == Op::Address {
            let delta = signed(((op >> 5) & 0x7ffff) << 2 | ((op >> 29) & 3), 21);
            let address = if bit(31) {
                (pc & !4095).wrapping_add(delta << 12)
            } else {
                pc.wrapping_add(delta)
            };
            self.set(rd, false, address);
            return Ok(());
        } else if kind == Op::MoveWide {
            let shift = ((op >> 21) & 3) * 16;
            if shift >= width {
                return Err(unsupported());
            }
            let imm = (((op >> 5) & 0xffff) as u64) << shift;
            match (op >> 29) & 3 {
                0 => !imm,
                2 => imm,
                3 => (self.reg(rd, false) & !(0xffffu64 << shift)) | imm,
                _ => return Err(unsupported()),
            }
        } else if kind == Op::AddSub {
            let imm = bit(28);
            let lhs = self.reg(rn, imm) & mask;
            let rhs = if imm {
                (((op >> 10) & 4095) as u64) << if bit(22) { 12 } else { 0 }
            } else {
                shifted(b, op, width)?
            } & mask;
            let sub = bit(30);
            let result = if sub {
                lhs.wrapping_sub(rhs)
            } else {
                lhs.wrapping_add(rhs)
            } & mask;
            if bit(29) {
                let sign = 1u64 << (width - 1);
                self.n = result & sign != 0;
                self.z = result == 0;
                self.c = if sub { lhs >= rhs } else { result < lhs };
                self.v =
                    ((lhs ^ result) & (if sub { lhs ^ rhs } else { !(lhs ^ rhs) }) & sign) != 0;
            }
            self.set(rd, imm && !bit(29), result);
            return Ok(());
        } else if kind == Op::Logical {
            let mut rhs = if bit(28) {
                if rd == 31 && (op >> 29) & 3 != 3 {
                    return Err(unsupported());
                }
                logical_immediate(op, width)?
            } else {
                shifted(b, op, width)?
            };
            if !bit(28) && bit(21) {
                rhs = !rhs
            }
            match (op >> 29) & 3 {
                0 => a & rhs,
                1 => a | rhs,
                2 => a ^ rhs,
                _ => {
                    let r = a & rhs & mask;
                    self.n = r >> (width - 1) != 0;
                    self.z = r == 0;
                    self.c = false;
                    self.v = false;
                    r
                }
            }
        } else if kind == Op::Multiply {
            let acc = self.reg(reg(10), false);
            let prod = a.wrapping_mul(b);
            if bit(15) {
                acc.wrapping_sub(prod)
            } else {
                acc.wrapping_add(prod)
            }
        } else if kind == Op::Select {
            if self.cond((op >> 12) & 15) {
                a
            } else {
                (if bit(30) { !b } else { b }).wrapping_add(bit(10) as u64)
            }
        } else if kind == Op::Bitfield {
            let r = (op >> 16) & 63;
            let s = (op >> 10) & 63;
            if r >= width || s >= width {
                return Err(unsupported());
            }
            let field = a & (u64::MAX >> (63 - s));
            if s >= r {
                field >> r
            } else {
                field << (width - r)
            }
        } else if kind == Op::Transfer {
            // Integer LDR/STR unsigned offset, unscaled, pre/post and LDP/STP.
            let pair = !bit(28);
            let size = if pair {
                if bit(31) {
                    8
                } else {
                    4
                }
            } else {
                1usize << (op >> 30)
            };
            let (delta, mode) = if pair {
                (
                    signed(op >> 15, 7).wrapping_mul(size as u64),
                    (op >> 23) & 3,
                )
            } else if bit(23) {
                return Err(unsupported());
            } else if bit(24) {
                ((((op >> 10) & 4095) as u64) * size as u64, 2)
            } else {
                let mode = (op >> 10) & 3;
                if mode == 2 {
                    return Err(unsupported());
                }
                (signed(op >> 12, 9), mode)
            };
            let base = self.reg(rn, true);
            if rn == 31 && base & 15 != 0 {
                return Err("misaligned SP".into());
            }
            let next = base.wrapping_add(delta);
            let mut addr = if mode == 1 { base } else { next };
            for &rt in &[rd, reg(10)][..if pair { 2 } else { 1 }] {
                if bit(22) {
                    self.set(rt, false, mem.load(addr, size)?)
                } else {
                    mem.store(addr, size, self.reg(rt, false))?
                }
                addr = addr.wrapping_add(size as u64);
            }
            if mode & 1 != 0 {
                self.set(rn, true, next)
            }
            return Ok(());
        } else {
            return Err(unsupported());
        };
        self.set(rd, false, value & mask);
        Ok(())
    }

    fn vector_pair(&mut self, op: u32, rt: usize, rn: usize, mem: &mut Memory) -> Res<()> {
        let rt2 = ((op >> 10) & 31) as usize;
        let load = op & (1 << 22) != 0;
        let mode = (op >> 23) & 3;
        if mode == 0 || (load && rt == rt2) {
            return Err("unsupported Q-register pair encoding".into());
        }
        let base = self.reg(rn, true);
        if rn == 31 && base & 15 != 0 {
            return Err("misaligned SP".into());
        }
        let next = base.wrapping_add(signed(op >> 15, 7).wrapping_mul(16));
        let addr = if mode == 1 { base } else { next };
        // Whole-pair read/write; this runtime requires every guest access to
        // fit one permitted mapping. Non-SP unaligned normal memory is allowed.
        if load {
            let pair = mem.bytes(addr, 32)?;
            self.q[rt].copy_from_slice(&pair[..16]);
            self.q[rt2].copy_from_slice(&pair[16..]);
        } else {
            let mut pair = [0u8; 32];
            pair[..16].copy_from_slice(&self.q[rt]);
            pair[16..].copy_from_slice(&self.q[rt2]);
            mem.put(addr, &pair)?;
        }
        if mode & 1 != 0 {
            self.set(rn, true, next);
        }
        Ok(())
    }
}
fn shifted(value: u64, op: u32, width: u32) -> Res<u64> {
    let v = value & (u64::MAX >> (64 - width));
    let n = (op >> 10) & 63;
    if n >= width {
        return Err("invalid shift".into());
    }
    Ok(match (op >> 22) & 3 {
        0 => v << n,
        1 => v >> n,
        2 if width == 32 => ((v as i32) >> n) as u64,
        2 => ((v as i64) >> n) as u64,
        3 if op & (1 << 24) == 0 => {
            if width == 32 {
                (v as u32).rotate_right(n) as u64
            } else {
                v.rotate_right(n)
            }
        }
        _ => return Err("unsupported shift".into()),
    })
}

// Decode a repeated run of rotated ones (N:immr:imms).
fn logical_immediate(op: u32, width: u32) -> Res<u64> {
    let s = (op >> 10) & 63;
    let tag = (((op >> 22) & 1) << 6) | (!s & 63);
    if tag < 2 {
        return Err("reserved bitmask".into());
    }
    let elem = 1 << (31 - tag.leading_zeros());
    let ones = (s & (elem - 1)) + 1;
    if elem > width || ones == elem {
        return Err("invalid bitmask".into());
    }
    let mut result = (1u64 << ones) - 1;
    let mut step = elem;
    while step < 64 {
        result |= result << step;
        step *= 2
    }
    Ok(result.rotate_right((op >> 16) & (elem - 1)))
}

#[cfg(test)]
mod vector_tests {
    use super::*;
    use crate::{ir::decode, pe};

    fn setup() -> (Cpu, Memory) {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let pc = image.entry;
        let mut mem = Memory::new(image);
        let cpu = Cpu::new(&mut mem, 0, pc, 0).unwrap();
        (cpu, mem)
    }

    #[test]
    fn q_pairs_preserve_all_128_bits_and_address_modes() {
        let (mut cpu, mut mem) = setup();
        let sp = cpu.sp;
        let first: [u8; 16] = core::array::from_fn(|i| i as u8 + 1);
        let second: [u8; 16] = core::array::from_fn(|i| 240 + i as u8);
        cpu.q[0] = first;
        cpu.q[1] = second;
        // STP Q0,Q1,[SP,#-32]! and LDP Q0,Q1,[SP],#32.
        cpu.step(decode(0xadbf07e0), &mut mem).unwrap();
        assert_eq!(cpu.sp, sp - 32);
        assert_eq!(mem.bytes(cpu.sp, 16).unwrap(), first);
        assert_eq!(mem.bytes(cpu.sp + 16, 16).unwrap(), second);
        cpu.q[0] = [0; 16];
        cpu.q[1] = [0; 16];
        cpu.step(decode(0xacc107e0), &mut mem).unwrap();
        assert_eq!(cpu.sp, sp);
        assert_eq!(cpu.q[0], first);
        assert_eq!(cpu.q[1], second);
        // Exact lld-generated delay thunk's offset pair.
        cpu.sp -= 256;
        cpu.step(decode(0xad0287e0), &mut mem).unwrap();
        assert_eq!(mem.bytes(cpu.sp + 80, 16).unwrap(), first);
        cpu.q[0] = [0; 16];
        cpu.q[1] = [0; 16];
        cpu.step(decode(0xad4287e0), &mut mem).unwrap();
        assert_eq!(cpu.sp, sp - 256);
        assert_eq!(cpu.q[0], first);
        assert_eq!(cpu.q[1], second);
        // Non-SP normal memory permits unaligned access; Q31 is not XZR.
        cpu.x[2] = cpu.sp + 1;
        cpu.q[31] = first;
        cpu.q[30] = second;
        cpu.step(decode(0xad00785f), &mut mem).unwrap(); // STP Q31,Q30,[X2]
        cpu.q[31] = [0; 16];
        cpu.q[30] = [0; 16];
        cpu.step(decode(0xad40785f), &mut mem).unwrap(); // LDP Q31,Q30,[X2]
        assert_eq!(cpu.q[31], first);
        assert_eq!(cpu.q[30], second);
    }

    #[test]
    fn q_pairs_fault_without_writeback_for_bad_addresses() {
        let (mut cpu, mut mem) = setup();
        let sp = cpu.sp;
        cpu.sp -= 1;
        assert!(cpu
            .step(decode(0xadbf07e0), &mut mem)
            .unwrap_err()
            .contains("misaligned SP"));
        assert_eq!(cpu.sp, sp - 1);
        cpu.sp = sp;
        cpu.q[0] = [7; 16];
        cpu.q[1] = [11; 16];
        let result = cpu.step(decode(0xacc107e0), &mut mem); // post-index reads outside stack
        assert!(result.unwrap_err().contains("guest R fault"));
        assert_eq!(cpu.sp, sp);
        assert_eq!(cpu.q[0], [7; 16]);
        assert_eq!(cpu.q[1], [11; 16]);
        cpu.x[2] = cpu.pc & !3; // executable read-only section
        let result = cpu.step(decode(0xad00785f), &mut mem);
        assert!(result.unwrap_err().contains("guest W fault"));
        assert_eq!(cpu.sp, sp);
    }
}
