//! Bounded diagnostic stack capture from the active guest CPU. Does not
//! unwind the live machine, execute a handler, expose a host pointer, or
//! participate in any protection/CFG/PAC admission decision.
use crate::{
    memory::{Memory, RETURN},
    unwind, Res,
};

const MAX_CAPTURE: usize = 16;
const MAX_WALK: usize = 32;

fn overlaps(a: u64, an: u64, b: u64, bn: u64) -> bool {
    match (a.checked_add(an), b.checked_add(bn)) {
        (Some(ae), Some(be)) => an != 0 && bn != 0 && a < be && b < ae,
        _ => true,
    }
}

fn call_instruction(word: u32) -> bool {
    // BL PC-relative or BLR register; the selected original frames do
    // not use authenticated call/return instructions or tail calls.
    word & 0xfc000000 == 0x94000000 || word & 0xfffffc1f == 0xd63f0000
}

pub(crate) fn capture(
    mem: &mut Memory,
    teb: u64,
    mut sp: u64,
    mut fp: u64,
    mut pc: u64,
    args: &[u64; 31],
) -> Res<u64> {
    let [skip, count, out, hash, ..] = *args;
    let (skip, count) = (skip as u32 as usize, count as u32 as usize);
    if hash != 0 {
        return Err("RtlCaptureStackBackTrace optional hash unsupported".into());
    }
    if skip > MAX_CAPTURE || count > MAX_CAPTURE || skip + count > MAX_CAPTURE {
        return Err("RtlCaptureStackBackTrace bounded capture limit exceeded".into());
    }
    if count == 0 {
        return Ok(0);
    }
    if out % 8 != 0 || out == 0 {
        return Err("RtlCaptureStackBackTrace invalid output alignment/address".into());
    }
    mem.validate_write(out, count * 8)?;
    let bounds = mem.thread_stack_bounds(teb)?;
    let mut addresses = Vec::new();
    let mut save_pairs = Vec::new();

    // Walk the complete bounded, validated chain before any guest
    // output is written. No unverified leaf fallback, no partial trace
    // of an unsupported frame, no control transfer to any return PC.
    loop {
        if pc == RETURN {
            if sp != bounds.1 || fp != 0 {
                return Err("unwind terminal sentinel outside canonical stack entry".into());
            }
            break;
        }
        if addresses.len() >= MAX_WALK {
            return Err("unwind frame walk limit exceeded".into());
        }
        if pc % 4 != 0 {
            return Err("unaligned guest unwind return PC".into());
        }
        let callsite = pc.checked_sub(4).ok_or("guest return PC underflow")?;
        if !call_instruction(mem.fetch(callsite)?) {
            return Err("guest unwind return PC does not follow BL/BLR".into());
        }
        mem.fetch(pc)?;
        let frame = mem.canonical_frame(callsite)?;
        let caller = unwind::unwind_frame(frame, sp, fp, bounds, |addr| {
            let bytes = mem.bytes(addr, 16)?;
            Ok((
                u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                u64::from_le_bytes(bytes[8..].try_into().unwrap()),
            ))
        })?;
        save_pairs.push(caller.save_address);
        addresses.push(pc);
        sp = caller.sp;
        fp = caller.fp;
        pc = caller.lr;
    }
    if save_pairs
        .iter()
        .any(|&pair| overlaps(out, (count * 8) as u64, pair, 16))
    {
        return Err("RtlCaptureStackBackTrace output aliases saved frame".into());
    }
    let result: Vec<u64> = addresses.into_iter().skip(skip).take(count).collect();
    if !result.is_empty() {
        let bytes: Vec<u8> = result.iter().copied().flat_map(u64::to_le_bytes).collect();
        mem.put(out, &bytes)?;
    }
    Ok(result.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;

    fn setup() -> (Memory, u64, u64, u64, u64) {
        let image = pe::load(include_bytes!("../fixtures/unwind/unwind-root.exe"), None).unwrap();
        let base = image.base;
        let mut mem = Memory::new(image);
        let (top, teb) = mem.add_thread(0).unwrap();
        // Original assembly's real three fixed-size frames: inner64,
        // middle32, outer16. Values are original fixture addresses.
        let outer = top - 16;
        let middle = outer - 32;
        let inner = middle - 64;
        mem.store(outer, 8, 0).unwrap();
        mem.store(outer + 8, 8, RETURN).unwrap();
        mem.store(middle, 8, outer).unwrap();
        mem.store(middle + 8, 8, base + 0x100c).unwrap();
        mem.store(inner, 8, middle).unwrap();
        mem.store(inner + 8, 8, base + 0x1020).unwrap();
        (mem, teb, inner, base, top)
    }
    fn args(skip: u64, count: u64, out: u64, hash: u64) -> [u64; 31] {
        let mut a = [0; 31];
        a[..4].copy_from_slice(&[skip, count, out, hash]);
        a
    }
    #[test]
    fn stack_capture_writes_only_count_and_leaves_all_frame_slots_intact() {
        let (mut mem, teb, sp, base, top) = setup();
        let out = sp + 16;
        mem.put(out, &[0xa5; 32]).unwrap();
        let saved: Vec<_> = [sp, sp + 64, top - 16]
            .iter()
            .map(|&a| mem.bytes(a, 16).unwrap().to_vec())
            .collect();
        assert_eq!(
            capture(&mut mem, teb, sp, sp, base + 0x1050, &args(0, 4, out, 0)).unwrap(),
            3
        );
        assert_eq!(mem.load(out, 8).unwrap(), base + 0x1050);
        assert_eq!(mem.load(out + 8, 8).unwrap(), base + 0x1020);
        assert_eq!(mem.load(out + 16, 8).unwrap(), base + 0x100c);
        assert_eq!(mem.bytes(out + 24, 8).unwrap(), &[0xa5; 8]);
        for (a, expected) in [sp, sp + 64, top - 16].into_iter().zip(saved) {
            assert_eq!(mem.bytes(a, 16).unwrap(), expected);
        }
        mem.put(out, &[0x77; 32]).unwrap();
        assert_eq!(
            capture(&mut mem, teb, sp, sp, base + 0x1050, &args(1, 1, out, 0)).unwrap(),
            1
        );
        assert_eq!(mem.load(out, 8).unwrap(), base + 0x1020);
        assert_eq!(mem.bytes(out + 8, 24).unwrap(), &[0x77; 24]);
        let before = mem.bytes(out, 32).unwrap().to_vec();
        assert_eq!(
            capture(&mut mem, teb, sp, sp, base + 0x1050, &args(4, 1, out, 0)).unwrap(),
            0
        );
        assert_eq!(mem.bytes(out, 32).unwrap(), before);
        assert_eq!(
            capture(&mut mem, teb, sp, sp, base + 0x1050, &args(0, 0, 0, 0)).unwrap(),
            0
        );
    }

    #[test]
    fn invalid_stack_and_output_aliases_fail_before_writing_any_result() {
        let (mut mem, teb, sp, base, top) = setup();
        let out = sp + 16;
        mem.put(out, &[0xa5; 32]).unwrap();
        let saved = mem.bytes(sp, 16).unwrap().to_vec();
        let call = |mem: &mut Memory, fp, pc, params| capture(mem, teb, sp, fp, pc, &params);
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 1, sp, 0))
            .unwrap_err()
            .contains("aliases saved frame"));
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 1, top - 16, 0))
            .unwrap_err()
            .contains("aliases saved frame"));
        assert_eq!(mem.bytes(sp, 16).unwrap(), saved);
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 17, out, 0)).is_err());
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 1, out, out + 16)).is_err());
        assert!(call(&mut mem, sp + 16, base + 0x1050, args(0, 3, out, 0)).is_err());
        assert!(call(&mut mem, sp, base + 0x1004, args(0, 3, out, 0)).is_err());
        assert_eq!(mem.bytes(out, 32).unwrap(), &[0xa5; 32]);
        // Foreign stack pointer is not part of the caller's canonical
        // frame chain, even when it belongs to another guest thread.
        let (foreign_top, _) = mem.add_thread(1).unwrap();
        mem.store(sp, 8, foreign_top - 16).unwrap();
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 3, out, 0)).is_err());
        assert_eq!(mem.bytes(out, 32).unwrap(), &[0xa5; 32]);
        mem.store(sp, 8, sp + 64).unwrap();
        mem.store(sp + 8, 8, base + 0x1004).unwrap();
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 3, out, 0)).is_err());
        assert_eq!(mem.bytes(out, 32).unwrap(), &[0xa5; 32]);
        // A fake terminal sentinel cannot cut off an inner frame.
        mem.store(sp + 8, 8, RETURN).unwrap();
        assert!(call(&mut mem, sp, base + 0x1050, args(0, 3, out, 0))
            .unwrap_err()
            .contains("terminal sentinel"));
        assert_eq!(mem.bytes(out, 32).unwrap(), &[0xa5; 32]);
    }
}
