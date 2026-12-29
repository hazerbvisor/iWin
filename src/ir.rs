//! Shared instruction IR used by the in-memory decoder and Cargo AOT generator.
pub const MAX_BLOCK_WORDS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Nop,
    Branch,
    Indirect,
    Conditional,
    TestBit,
    Address,
    MoveWide,
    AddSub,
    Logical,
    Multiply,
    Select,
    Bitfield,
    Transfer,
    VectorPair,
    Unsupported,
}
#[derive(Clone, Copy, Debug)]
pub struct Instruction {
    pub op: Op,
    pub raw: u32,
    pub rd: usize,
    pub rn: usize,
    pub rm: usize,
    pub width: u32,
}
pub fn decode(op: u32) -> Instruction {
    let bit = |i: u32| op & (1u32 << i) != 0;
    let kind = if op == 0xd503201f {
        Op::Nop
    } else if op & 0x7c000000 == 0x14000000 {
        Op::Branch
    } else if matches!(op & 0xfffffc1f, 0xd61f0000 | 0xd63f0000 | 0xd65f0000) {
        Op::Indirect
    } else if op & 0xff000010 == 0x54000000 || op & 0x7e000000 == 0x34000000 {
        Op::Conditional
    } else if op & 0x7e000000 == 0x36000000 {
        Op::TestBit
    } else if op & 0x1f000000 == 0x10000000 {
        Op::Address
    } else if op & 0x1f800000 == 0x12800000 {
        Op::MoveWide
    } else if op & 0x1f800000 == 0x11000000 || op & 0x1f200000 == 0x0b000000 {
        Op::AddSub
    } else if op & 0x1f000000 == 0x0a000000 || op & 0x1f800000 == 0x12000000 {
        Op::Logical
    } else if op & 0x7fe00000 == 0x1b000000 {
        Op::Multiply
    } else if op & 0x3fe00800 == 0x1a800000 {
        Op::Select
    } else if op & 0x7f800000 == 0x53000000 && bit(22) == bit(31) {
        Op::Bitfield
    } else if op & 0xfe000000 == 0xac000000
        && (op >> 23) & 3 != 0
        && (!bit(22) || (op & 31) != ((op >> 10) & 31))
    {
        // SIMD/FP Q-register STP/LDP. Reject non-temporal mode and
        // constrained-unpredictable LDP with identical destination registers.
        Op::VectorPair
    } else if op & 0x3f000000 == 0x39000000
        || op & 0x3f200000 == 0x38000000
        || op & 0x7e000000 == 0x28000000
    {
        Op::Transfer
    } else {
        Op::Unsupported
    };
    Instruction {
        op: kind,
        raw: op,
        rd: (op & 31) as usize,
        rn: ((op >> 5) & 31) as usize,
        rm: ((op >> 16) & 31) as usize,
        width: if kind == Op::VectorPair {
            128
        } else if bit(31) {
            64
        } else {
            32
        },
    }
}

// Decode a repeated run of rotated ones (N:immr:imms).
pub fn logical_immediate(op: u32, width: u32) -> Result<u64, String> {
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
mod tests {
    use super::*;

    #[test]
    fn q_pair_only_matches_supported_modes() {
        for raw in [0xad0287e0, 0xad4287e0, 0xadbf07e0, 0xacc107e0] {
            let i = decode(raw);
            assert_eq!(i.op, Op::VectorPair, "{raw:08x}");
            assert_eq!(i.width, 128);
        }
        for raw in [
            0xac0007e0, 0xac4007e0, 0x6d0007e0, 0xad4003e0, 0x3dc003e0, 0x4e228420,
        ] {
            assert_eq!(decode(raw).op, Op::Unsupported, "{raw:08x}");
        }
        assert_eq!(decode(0xa9bf07e0).op, Op::Transfer);
    }
}
