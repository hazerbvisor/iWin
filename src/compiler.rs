//! Pure, non-faulting A64 runs lowered to straight-line SSA. Inputs are
//! snapshots. Only the final live version of each register is written back.
//! Memory, trapping encodings and system operations end a run *before* the op.
use crate::ir::{Instruction, Op, MAX_BLOCK_WORDS};

pub const SP: usize = 31;
pub const PC: usize = 32;
pub const N: usize = 33;
pub const Z: usize = 34;
pub const C: usize = 35;
pub const V: usize = 36;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Value {
    Input(usize),
    Imm(u64),
    Temp(usize),
}
use Value::*;

#[derive(Clone, Copy, Debug)]
pub enum Bin {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Lt,
}
use Bin::*;

pub struct Plan {
    pub len: usize,
    pub nodes: Vec<(Bin, Value, Value)>,
    pub regs: [Value; V + 1],
}

fn signed(x: u32, bits: u32) -> u64 {
    (((x << (32 - bits)) as i32) >> (32 - bits)) as u64
}

pub fn displacement(i: Instruction) -> Option<u64> {
    Some(
        match i.op {
            Op::Branch => signed(i.raw, 26),
            Op::Conditional => signed(i.raw >> 5, 19),
            Op::TestBit => signed(i.raw >> 5, 14),
            _ => return None,
        } << 2,
    )
}

impl Plan {
    pub fn lower(code: &[Instruction]) -> Self {
        let mut plan = Self {
            len: 0,
            nodes: Vec::new(),
            regs: std::array::from_fn(Input),
        };
        for &i in code.iter().take(MAX_BLOCK_WORDS) {
            // A failed lowering may leave unused nodes but never commits
            // register changes. The live pass discards those nodes.
            let Some(branch) = plan.append(i) else { break };
            plan.len += 1;
            if branch {
                return plan;
            }
        }
        plan.regs[PC] = plan.bin(Add, Input(PC), Imm(4 * plan.len as u64));
        plan
    }

    pub fn live(&self) -> Vec<bool> {
        let mut live = vec![false; self.nodes.len()];
        for &r in &self.regs {
            if let Temp(k) = r {
                live[k] = true
            }
        }
        for (k, &(_, a, b)) in self.nodes.iter().enumerate().rev() {
            if live[k] {
                for v in [a, b] {
                    if let Temp(j) = v {
                        live[j] = true
                    }
                }
            }
        }
        live
    }

    fn bin(&mut self, op: Bin, a: Value, b: Value) -> Value {
        match (op, a, b) {
            (_, Imm(x), Imm(y)) => Imm(match op {
                Add => x.wrapping_add(y),
                Sub => x.wrapping_sub(y),
                Mul => x.wrapping_mul(y),
                And => x & y,
                Or => x | y,
                Xor => x ^ y,
                Shl => x << y,
                Shr => x >> y,
                Eq => (x == y) as u64,
                Lt => (x < y) as u64,
            }),
            (Lt, _, Imm(0)) => Imm(0),
            (And, _, Imm(0)) | (And, Imm(0), _) => Imm(0),
            (Or | Add | Xor, Imm(0), _) => b,
            (And, _, Imm(u64::MAX)) | (Or | Add | Sub | Xor | Shl | Shr, _, Imm(0)) => a,
            _ => {
                self.nodes.push((op, a, b));
                Temp(self.nodes.len() - 1)
            }
        }
    }

    fn cond(&mut self, c: u32) -> Value {
        let [n, z, carry, v] = [self.regs[N], self.regs[Z], self.regs[C], self.regs[V]];
        let flag = match c >> 1 {
            0 => z,
            1 => carry,
            2 => n,
            3 => v,
            4 | 6 => {
                let nz = self.bin(Xor, z, Imm(1));
                let test = if c >> 1 == 4 {
                    carry
                } else {
                    self.bin(Eq, n, v)
                };
                self.bin(And, test, nz)
            }
            5 => self.bin(Eq, n, v),
            _ => return Imm(1),
        };
        self.bin(Xor, flag, Imm((c & 1) as u64))
    }

    fn select(&mut self, test: Value, yes: Value, no: Value) -> Value {
        let mask = self.bin(Sub, Imm(0), test);
        let diff = self.bin(Xor, yes, no);
        let bits = self.bin(And, diff, mask);
        self.bin(Xor, no, bits)
    }

    fn read(&self, r: usize) -> Value {
        if r == 31 {
            Imm(0)
        } else {
            self.regs[r]
        }
    }

    fn append(&mut self, i: Instruction) -> Option<bool> {
        let Instruction {
            op,
            raw,
            rd,
            rn,
            rm,
            width,
        } = i;
        let bit = |k: u32| raw & (1 << k) != 0;
        let mask = Imm(u64::MAX >> (64 - width.min(64)));
        let a = self.read(rn);
        let b = self.read(rm);
        let old = self.read(rd);
        let mut sp = false;
        let offset = 4 * self.len as u64;
        let result = match op {
            Op::Nop => return Some(false),
            Op::Branch | Op::Indirect | Op::Conditional | Op::TestBit => {
                let next = self.bin(Add, Input(PC), Imm(offset + 4));
                self.regs[PC] = match op {
                    Op::Branch => {
                        if bit(31) {
                            self.regs[30] = next
                        }
                        self.bin(Add, Input(PC), Imm(offset.wrapping_add(displacement(i)?)))
                    }
                    Op::Indirect => {
                        if bit(21) {
                            self.regs[30] = next
                        }
                        a
                    }
                    _ => {
                        let test = if op == Op::Conditional && bit(30) {
                            self.cond(raw & 15)
                        } else {
                            let m = if op == Op::TestBit {
                                let shift = ((raw >> 26) & 32) | ((raw >> 19) & 31);
                                Imm(1 << shift)
                            } else {
                                mask
                            };
                            let value = self.bin(And, old, m);
                            let zero = self.bin(Eq, value, Imm(0));
                            self.bin(Xor, zero, Imm(bit(24) as u64))
                        };
                        let target =
                            self.bin(Add, Input(PC), Imm(offset.wrapping_add(displacement(i)?)));
                        self.select(test, target, next)
                    }
                };
                return Some(true);
            }
            Op::Address => {
                let delta = signed(((raw >> 5) & 0x7ffff) << 2 | ((raw >> 29) & 3), 21);
                let pc = self.bin(Add, Input(PC), Imm(offset));
                let addr = if bit(31) {
                    let page = self.bin(And, pc, Imm(!4095));
                    self.bin(Add, page, Imm(delta << 12))
                } else {
                    self.bin(Add, pc, Imm(delta))
                };
                if rd != 31 {
                    self.regs[rd] = addr
                }
                return Some(false);
            }
            Op::MoveWide => {
                let shift = ((raw >> 21) & 3) * 16;
                if shift >= width {
                    return None;
                }
                let imm = (((raw >> 5) & 65535) as u64) << shift;
                match (raw >> 29) & 3 {
                    0 => Imm(!imm),
                    2 => Imm(imm),
                    3 => {
                        let keep = self.bin(And, old, Imm(!(65535 << shift)));
                        self.bin(Or, keep, Imm(imm))
                    }
                    _ => return None,
                }
            }
            Op::Multiply => {
                let acc = self.read(((raw >> 10) & 31) as usize);
                let product = self.bin(Mul, a, b);
                self.bin(if bit(15) { Sub } else { Add }, acc, product)
            }
            Op::Select => {
                let flag = self.cond((raw >> 12) & 15);
                let alt = if bit(30) {
                    self.bin(Xor, b, Imm(!0))
                } else {
                    b
                };
                let alt = self.bin(Add, alt, Imm(bit(10) as u64));
                self.select(flag, a, alt)
            }
            Op::Bitfield => {
                let r = (raw >> 16) & 63;
                let s = (raw >> 10) & 63;
                if r >= width || s >= width {
                    return None;
                }
                let field = self.bin(And, a, Imm(u64::MAX >> (63 - s)));
                if s >= r {
                    self.bin(Shr, field, Imm(r as u64))
                } else {
                    self.bin(Shl, field, Imm((width - r) as u64))
                }
            }
            Op::Logical | Op::AddSub => {
                let logical = op == Op::Logical;
                let rhs = if bit(28) {
                    if logical {
                        if rd == 31 && (raw >> 29) & 3 != 3 {
                            return None;
                        }
                        Imm(crate::ir::logical_immediate(raw, width).ok()?)
                    } else {
                        sp = !bit(29);
                        Imm((((raw >> 10) & 4095) as u64) << if bit(22) { 12 } else { 0 })
                    }
                } else {
                    let n = (raw >> 10) & 63;
                    if n >= width {
                        return None;
                    }
                    let shifted = match (raw >> 22) & 3 {
                        0 => self.bin(Shl, b, Imm(n as u64)),
                        1 => {
                            let b = self.bin(And, b, mask);
                            self.bin(Shr, b, Imm(n as u64))
                        }
                        _ => return None,
                    };
                    if logical && bit(21) {
                        self.bin(Xor, shifted, Imm(!0))
                    } else {
                        shifted
                    }
                };
                if logical {
                    let kind = (raw >> 29) & 3;
                    let value = self.bin([And, Or, Xor, And][kind as usize], a, rhs);
                    if kind == 3 {
                        let r = self.bin(And, value, mask);
                        self.regs[N] = self.bin(Shr, r, Imm((width - 1) as u64));
                        self.regs[Z] = self.bin(Eq, r, Imm(0));
                        self.regs[C] = Imm(0);
                        self.regs[V] = Imm(0);
                    }
                    value
                } else {
                    let lhs = if bit(28) { self.regs[rn] } else { a };
                    let sub = bit(30);
                    let value = self.bin(if sub { Sub } else { Add }, lhs, rhs);
                    if bit(29) {
                        let lhs = self.bin(And, lhs, mask);
                        let rhs = self.bin(And, rhs, mask);
                        let r = self.bin(And, value, mask);
                        let sign = Imm((width - 1) as u64);
                        self.regs[N] = self.bin(Shr, r, sign);
                        self.regs[Z] = self.bin(Eq, r, Imm(0));
                        self.regs[C] = if sub {
                            let borrow = self.bin(Lt, lhs, rhs);
                            self.bin(Xor, borrow, Imm(1))
                        } else {
                            self.bin(Lt, r, lhs)
                        };
                        let changed = self.bin(Xor, lhs, r);
                        let diff = self.bin(Xor, lhs, rhs);
                        let check = if sub {
                            diff
                        } else {
                            self.bin(Xor, diff, Imm(!0))
                        };
                        let overflow = self.bin(And, changed, check);
                        self.regs[V] = self.bin(Shr, overflow, sign);
                    }
                    value
                }
            }
            _ => return None,
        };
        if rd != 31 || sp {
            self.regs[rd] = self.bin(And, result, mask)
        }
        Some(false)
    }
}
