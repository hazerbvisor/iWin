//! Read-only ARM64 packed and narrow full-xdata unwind subset for original guest call frames.
//! This does not dispatch exceptions, apply unwind actions to a live CPU,
//! transfer control, interpret general xdata or authenticate/bypass PAC. Callers
//! provide already-bounded guest code and stack reads.
//!
//! Format reference: Microsoft, Arm64 exception handling, packed unwind
//! data and canonical prologs/epilogs:
//! https://learn.microsoft.com/cpp/build/arm64-exception-handling
//! LLVM full-record E3 padding emission:
//! https://github.com/llvm/llvm-project/blob/main/llvm/lib/MC/MCWin64EH.cpp

use std::collections::BTreeMap;

type Res<T> = Result<T, String>;
const MAX_RECORDS: usize = 4096;
const MAX_CODE_BYTES: usize = 64 << 20;
const MAX_STACK: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameKind {
    ChainedFpLr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameSource {
    Packed,
    FullXdata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    /// Function range: begin inclusive, end exclusive.
    pub begin: u32,
    pub end: u32,
    /// Only fully established body frames are supported. Both prolog and
    /// epilog PCs are excluded, including the final RET instruction.
    pub body_begin: u32,
    pub body_end: u32,
    pub frame_size: u64,
    pub kind: FrameKind,
    pub source: FrameSource,
}

#[derive(Debug)]
pub(crate) struct Table {
    frames: Vec<Frame>,
    metadata_extents: Vec<(u32, u32)>,
}
impl Table {
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    /// Sorted, nonoverlapping full xdata record ranges [begin,end).
    pub(crate) fn metadata_extents(&self) -> &[(u32, u32)] {
        &self.metadata_extents
    }

    pub(crate) fn frames(&self) -> &[Frame] {
        &self.frames
    }

    pub(crate) fn lookup(&self, pc: u32) -> Res<&Frame> {
        if pc & 3 != 0 {
            return Err("unaligned ARM64 unwind lookup PC".into());
        }
        let index = self.frames.partition_point(|f| f.begin <= pc);
        let frame = index
            .checked_sub(1)
            .and_then(|i| self.frames.get(i))
            .filter(|f| pc < f.end)
            .ok_or("no bounded packed unwind frame for PC")?;
        if pc < frame.body_begin || pc >= frame.body_end {
            return Err("packed unwind in prolog/epilog unsupported".into());
        }
        Ok(frame)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Caller {
    pub sp: u64,
    pub fp: u64,
    pub lr: u64,
    pub save_address: u64,
}

fn word(bytes: &[u8], offset: usize) -> Res<u32> {
    let data = bytes
        .get(offset..)
        .and_then(|s| s.get(..4))
        .ok_or("truncated ARM64 unwind record/code")?;
    Ok(u32::from_le_bytes(data.try_into().unwrap()))
}

/// STP first,LR,[SP,#-frame]! and matching LDP first,LR,[SP],#frame.
/// The signed imm7 scaled by eight cannot express positive 512 in an
/// LDP post-index instruction (max +504, largest aligned frame +496).
fn mirrored_pair(first: u32, size: u64) -> Res<(u32, u32)> {
    if !(16..=496).contains(&size) || size % 16 != 0 {
        return Err(
            "unsupported canonical small mirrored unwind frame size (16..496, aligned 16)".into(),
        );
    }
    let reg = (30 << 10) | (31 << 5) | first;
    let amount = (size / 8) as i32;
    let stp = 0xa980_0000 | (((-amount) as u32 & 0x7f) << 15) | reg;
    let ldp = 0xa8c0_0000 | ((amount as u32) << 15) | reg;
    Ok((stp, ldp))
}

// Supported canonical body/epilogue geometry before code verification.
struct Shape {
    length: u32,
    size: u64,
    epilog: u32,
    epilog_set_fp: bool,
    source: FrameSource,
}

fn packed_shape(data: u32) -> Res<Shape> {
    let length = ((data >> 2) & 0x7ff) * 4;
    let reg_f = (data >> 13) & 7;
    let reg_i = (data >> 16) & 15;
    let home = (data >> 20) & 1;
    let cr = (data >> 21) & 3;
    let size = u64::from(data >> 23) * 16;
    if cr == 2 {
        return Err("PAC-signed ARM64 packed unwind unsupported".into());
    }
    if reg_f != 0 || home != 0 {
        return Err("ARM64 packed unwind FP register saves or argument homes unsupported".into());
    }
    if cr == 1 {
        return Err("unchained CR1 ARM64 packed unwind unsupported".into());
    }
    if cr != 3 || reg_i != 0 {
        return Err("ARM64 packed unwind register/chain configuration unsupported".into());
    }
    if length < 20 {
        return Err("ARM64 packed unwind function has no complete body instruction".into());
    }
    Ok(Shape {
        length,
        size,
        epilog: length - 8,
        epilog_set_fp: false,
        source: FrameSource::Packed,
    })
}

/// Decode only the documented v0 no-handler single-epilogue full xdata
/// shape whose unwind sequences are [set_fp,save_fplr_x,end] for the
/// prologue and the identical sequence (or its save/end suffix) for the
/// epilogue. No other unwind instruction is interpreted.
fn full_shape<M>(rva: u32, metadata: &mut M, used: &mut BTreeMap<u32, Vec<u8>>) -> Res<Shape>
where
    M: FnMut(u32, usize) -> Res<Vec<u8>>,
{
    if rva == 0 || rva % 4 != 0 || rva.checked_add(4).is_none() {
        return Err("invalid ARM64 full xdata RVA".into());
    }
    let first = metadata(rva, 4)?;
    if first.len() != 4 {
        return Err("truncated ARM64 full xdata header".into());
    }
    let header = word(&first, 0)?;
    let length = (header & 0x3ffff) * 4;
    let version = (header >> 18) & 3;
    let handler = (header >> 20) & 1;
    let packed_epilog = (header >> 21) & 1 != 0;
    let scope_or_index = (header >> 22) & 0x1f;
    let code_words = ((header >> 27) & 0x1f) as usize;
    if version != 0 {
        return Err("unsupported ARM64 full xdata version".into());
    }
    if handler != 0 {
        return Err("ARM64 full xdata exception handler unsupported".into());
    }
    if (!packed_epilog && scope_or_index != 1) || !(1..=2).contains(&code_words) {
        return Err(
            "ARM64 full xdata requires a single epilog and bounded nonextended unwind codes".into(),
        );
    }
    let codes_offset = if packed_epilog { 4 } else { 8 };
    let extent = codes_offset + code_words * 4;
    let record_end = rva
        .checked_add(extent as u32)
        .ok_or("ARM64 full xdata extent overflow")?;
    let record = metadata(rva, extent)?;
    if record.len() != extent || record[..4] != first {
        return Err("ARM64 full xdata changed or truncated between reads".into());
    }
    if let Some(existing) = used.get(&rva) {
        if existing != &record {
            return Err("nonidentical shared ARM64 xdata record".into());
        }
    } else {
        if used
            .range(..rva)
            .next_back()
            .is_some_and(|(&start, v)| start + v.len() as u32 > rva)
            || used
                .range(rva..)
                .next()
                .is_some_and(|(&start, _)| start < record_end)
        {
            return Err("overlapping nonidentical ARM64 xdata records".into());
        }
        used.insert(rva, record.clone());
    }
    let (epilog_index, explicit_epilog) = if packed_epilog {
        (scope_or_index as usize, None)
    } else {
        let scope = word(&record, 4)?;
        if (scope >> 18) & 0xf != 0 {
            return Err("nonzero ARM64 xdata epilog scope reserved bits".into());
        }
        ((scope >> 22) as usize, Some((scope & 0x3ffff) * 4))
    };
    let codes = &record[codes_offset..];
    if codes.contains(&0xfc) {
        return Err("PAC-signed ARM64 full xdata unwind unsupported".into());
    }
    if codes.contains(&0xe5) {
        return Err("ARM64 full xdata chained fragments unsupported".into());
    }
    if codes[0] != 0xe1 || codes[1] & 0xc0 != 0x80 || codes[2] != 0xe4 {
        return Err("unsupported ARM64 xdata prolog unwind sequence".into());
    }
    let save = codes[1];
    let size = (u64::from(save & 0x3f) + 1) * 8;
    // Exactly a shared full sequence (index 0), a shared suffix (1),
    // or a separately emitted contiguous sequence (3). No hidden gaps.
    let (epilog_set_fp, used_codes) = match epilog_index {
        0 => (true, 3),
        1 => (false, 3),
        3 if codes.get(3..5) == Some(&[save, 0xe4][..]) => (false, 5),
        3 if codes.get(3..6) == Some(&[0xe1, save, 0xe4][..]) => (true, 6),
        _ => return Err("unsupported ARM64 xdata epilog index or sequence".into()),
    };
    // Microsoft defines final word-alignment padding but does not
    // prescribe its byte values. All allowed pro/epi indexes and exact
    // END-terminated sequences were proved above. Thus ONLY the final
    // 0..3 unreferenced bytes may be inert padding; they are never
    // decoded as operations, an epilogue index or a new sequence.
    // Additional words or referenced unknown/PAC operations still fail.
    if codes.len() != ((used_codes + 3) & !3) {
        return Err("unsupported ARM64 xdata unwind-code padding extent or extra words".into());
    }
    let epilog_len = if epilog_set_fp { 12 } else { 8 };
    let epilog = match explicit_epilog {
        Some(offset) => offset,
        None => length
            .checked_sub(epilog_len)
            .ok_or("ARM64 xdata packed epilog extent underflow")?,
    };
    if epilog < 12
        || epilog
            .checked_add(epilog_len)
            .is_none_or(|end| end > length)
    {
        return Err("ARM64 full xdata epilog outside established function body".into());
    }
    Ok(Shape {
        length,
        size,
        epilog,
        epilog_set_fp,
        source: FrameSource::FullXdata,
    })
}

fn verify_code<F>(begin: u32, shape: &Shape, code: &mut F) -> Res<()>
where
    F: FnMut(u32, usize) -> Res<Vec<u8>>,
{
    let (stp, ldp) = mirrored_pair(29, shape.size)?;
    let bytes = code(begin, shape.length as usize)?;
    if bytes.len() != shape.length as usize {
        return Err("ARM64 unwind code view has unexpected extent".into());
    }
    if word(&bytes, 0)? != stp || word(&bytes, 4)? != 0x910003fd {
        return Err("ARM64 unwind canonical prolog word mismatch".into());
    }
    let mut epilog = shape.epilog as usize;
    if shape.epilog_set_fp {
        // MOV SP,X29 is ADD SP,X29,#0.
        if word(&bytes, epilog)? != 0x910003bf {
            return Err("ARM64 unwind canonical epilog frame restore word mismatch".into());
        }
        epilog += 4;
    }
    if word(&bytes, epilog)? != ldp || word(&bytes, epilog + 4)? != 0xd65f03c0 {
        return Err("ARM64 unwind canonical epilog word mismatch".into());
    }
    Ok(())
}

/// Decode sorted 8-byte .pdata records, admitting only the original
/// confirmed packed chained profile and the tiny full-xdata profile above.
/// The code callback must validate immutable executable file-backed guest
/// ranges; metadata callback must separately validate immutable nonexecuting
/// file-backed guest metadata. No partial admission is returned. Full
/// references are range-checked and may share only exact immutable records.
pub(crate) fn parse_table<F, M>(table: &[u8], mut code: F, mut metadata: M) -> Res<Table>
where
    F: FnMut(u32, usize) -> Res<Vec<u8>>,
    M: FnMut(u32, usize) -> Res<Vec<u8>>,
{
    if table.is_empty() || table.len() % 8 != 0 || table.len() / 8 > MAX_RECORDS {
        return Err("invalid or excessive ARM64 unwind table extent".into());
    }
    let mut frames = Vec::with_capacity(table.len() / 8);
    let mut used = BTreeMap::new();
    let mut previous_end = 0;
    let mut code_bytes = 0usize;
    for record in table.chunks_exact(8) {
        let begin = word(record, 0)?;
        let data = word(record, 4)?;
        if begin == 0 || begin % 4 != 0 || begin < previous_end {
            return Err("invalid, overlapping or unsorted ARM64 unwind function ranges".into());
        }
        let shape = match data & 3 {
            0 => full_shape(data, &mut metadata, &mut used)?,
            1 => packed_shape(data)?,
            2 => return Err("ARM64 packed unwind fragments unsupported".into()),
            3 => return Err("ARM64 pdata link records unsupported".into()),
            _ => unreachable!(),
        };
        let end = begin
            .checked_add(shape.length)
            .ok_or("ARM64 unwind function range overflow")?;
        code_bytes = code_bytes
            .checked_add(shape.length as usize)
            .ok_or("ARM64 unwind code budget overflow")?;
        if code_bytes > MAX_CODE_BYTES {
            return Err("ARM64 unwind code budget exceeded".into());
        }
        verify_code(begin, &shape, &mut code)?;
        frames.push(Frame {
            begin,
            end,
            body_begin: begin + 8,
            body_end: begin + shape.epilog,
            frame_size: shape.size,
            kind: FrameKind::ChainedFpLr,
            source: shape.source,
        });
        previous_end = end;
    }
    let metadata_extents = used
        .into_iter()
        .map(|(rva, b)| (rva, rva + b.len() as u32))
        .collect();
    Ok(Table {
        frames,
        metadata_extents,
    })
}

/// Compatibility wrapper for packed-only tests.
#[cfg(test)]
pub(crate) fn parse_packed<F>(table: &[u8], code: F) -> Res<Table>
where
    F: FnMut(u32, usize) -> Res<Vec<u8>>,
{
    parse_table(table, code, |_, _| {
        Err("ARM64 xdata unwind unsupported by packed-only parser".into())
    })
}

/// Return only a reconstructed caller context. Stack bounds are canonical
/// allocator-owned guest limits (low inclusive, high exclusive); never
/// consult guest TEB data for bounds. The read callback is called only
/// after its exact pair and resulting caller SP have been range checked.
pub(crate) fn unwind_frame<F>(
    frame: &Frame,
    sp: u64,
    fp: u64,
    stack_bounds: (u64, u64),
    mut read_pair: F,
) -> Res<Caller>
where
    F: FnMut(u64) -> Res<(u64, u64)>,
{
    let (low, high) = stack_bounds;
    if low == 0 || low % 16 != 0 || high % 16 != 0 || high <= low || high - low > MAX_STACK {
        return Err("invalid canonical guest unwind stack bounds".into());
    }
    if sp % 16 != 0 || sp < low || sp >= high {
        return Err("invalid or unaligned ARM64 unwind SP".into());
    }
    if !(16..=496).contains(&frame.frame_size) || frame.frame_size % 16 != 0 {
        return Err("unsupported reconstructed frame size".into());
    }
    if fp != sp {
        return Err("ARM64 chained frame pointer does not match canonical fixed SP".into());
    }
    let caller_sp = sp
        .checked_add(frame.frame_size)
        .ok_or("ARM64 unwind caller SP overflow")?;
    let pair_end = sp
        .checked_add(16)
        .ok_or("ARM64 unwind pair extent overflow")?;
    if caller_sp <= sp || caller_sp > high || pair_end > caller_sp {
        return Err("ARM64 unwind frame outside canonical stack/progression".into());
    }
    let (caller_fp, lr) = read_pair(sp)?;
    // A nonzero FP must describe a strictly outer (or caller-current)
    // frame within this same canonical stack. A terminal root has FP=0.
    if caller_fp != 0
        && (caller_fp % 16 != 0
            || caller_fp < caller_sp
            || caller_fp.checked_add(16).is_none_or(|end| end > high))
    {
        return Err("ARM64 unwind caller FP outside canonical stack/progression".into());
    }
    if lr == 0 || lr % 4 != 0 {
        return Err("invalid or unaligned ARM64 unwind saved LR".into());
    }
    // The outer walker still has to confirm saved LR is executable guest
    // code (or its known termination sentinel), never a host address.
    Ok(Caller {
        sp: caller_sp,
        fp: caller_fp,
        lr,
        save_address: sp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        begin: u32,
        instructions: u32,
        flag: u32,
        reg_f: u32,
        reg_i: u32,
        home: u32,
        cr: u32,
        frame: u32,
    ) -> [u8; 8] {
        let packed = flag
            | (instructions << 2)
            | (reg_f << 13)
            | (reg_i << 16)
            | (home << 20)
            | (cr << 21)
            | (frame << 23);
        let mut record = [0; 8];
        record[..4].copy_from_slice(&begin.to_le_bytes());
        record[4..].copy_from_slice(&packed.to_le_bytes());
        record
    }
    fn words(instructions: &[u32]) -> Vec<u8> {
        instructions.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
    fn chained(size: u64) -> Vec<u8> {
        let (stp, ldp) = mirrored_pair(29, size).unwrap();
        words(&[stp, 0x910003fd, 0xd503201f, ldp, 0xd65f03c0])
    }
    fn table_one(size: u64) -> Table {
        let record = record(0x1000, 5, 1, 0, 0, 0, 3, (size / 16) as u32);
        parse_packed(&record, |rva, len| {
            assert_eq!((rva, len), (0x1000, 20));
            Ok(chained(size))
        })
        .unwrap()
    }

    #[test]
    fn canonical_pairs_and_packed_lookup() {
        // Published ARM64 instruction encodings, original synthetic sequence.
        assert_eq!(mirrored_pair(29, 16).unwrap(), (0xa9bf7bfd, 0xa8c17bfd));
        for size in [16, 32, 496] {
            let table = table_one(size);
            assert_eq!(table.len(), 1);
            assert_eq!(
                table.frames()[0],
                Frame {
                    begin: 0x1000,
                    end: 0x1014,
                    body_begin: 0x1008,
                    body_end: 0x100c,
                    frame_size: size,
                    kind: FrameKind::ChainedFpLr,
                    source: FrameSource::Packed,
                }
            );
            assert_eq!(table.lookup(0x1008).unwrap().frame_size, size);
            for pc in [0x0ffc, 0x1000, 0x1004, 0x1009, 0x100c, 0x1010, 0x1014] {
                assert!(table.lookup(pc).is_err(), "admitted nonbody RVA {pc:#x}");
            }
        }
    }

    #[test]
    fn chained_read_only_caller_context_and_unaligned_bounds_fail_before_read() {
        let table = table_one(32);
        let f = table.lookup(0x1008).unwrap();
        let bounds = (0x8000, 0x9000);
        let caller = unwind_frame(f, 0x8010, 0x8010, bounds, |address| {
            assert_eq!(address, 0x8010);
            Ok((0x8030, 0x1204))
        })
        .unwrap();
        assert_eq!(
            caller,
            Caller {
                sp: 0x8030,
                fp: 0x8030,
                lr: 0x1204,
                save_address: 0x8010
            }
        );
        for (sp, fp, bounds) in [
            (0x8011, 0x8011, bounds),
            (0x8010, 0x8020, bounds),
            (0x7ff0, 0x7ff0, bounds),
            (0x8ff0, 0x8ff0, bounds),
            (0x9000, 0x9000, bounds),
            (0x8010, 0x8010, (0x8001, 0x9000)),
            (0x8010, 0x8010, (0x8000, 0x9001)),
            (0x8010, 0x8010, (0x8000, 0x8000)),
        ] {
            assert!(unwind_frame(f, sp, fp, bounds, |_| panic!(
                "invalid range reached reader"
            ))
            .is_err());
        }
        for (saved_fp, lr) in [
            (0x8010, 0x1204),
            (0x8031, 0x1204),
            (0x9000, 0x1204),
            (0, 1),
            (0, 0),
        ] {
            assert!(unwind_frame(f, 0x8010, 0x8010, bounds, |_| Ok((saved_fp, lr))).is_err());
        }
        let root = unwind_frame(f, 0x8fe0, 0x8fe0, bounds, |_| Ok((0, 0x7200_0000_0000))).unwrap();
        assert_eq!(root.sp, bounds.1);
        assert_eq!(root.fp, 0);
    }

    #[test]
    fn unchained_cr1_is_explicitly_unsupported() {
        for size in [1, 2] {
            let rec = record(0x1100, 4, 1, 0, 1, 0, 1, size);
            let error = parse_packed(&rec, |_, _| {
                panic!("unverified CR1 must not reach code reader")
            })
            .unwrap_err();
            assert!(error.contains("CR1"));
        }
    }

    #[test]
    fn malformed_metadata_and_pac_xdata_fragments_links_rejected() {
        for rec in [
            record(0x1000, 5, 0, 0, 0, 0, 3, 1),
            record(0x1000, 5, 2, 0, 0, 0, 3, 1),
            record(0x1000, 5, 3, 0, 0, 0, 3, 1),
            record(0x1000, 5, 1, 0, 0, 0, 2, 1),
            record(0x1000, 5, 1, 1, 0, 0, 3, 1),
            record(0x1000, 5, 1, 0, 1, 0, 3, 1),
            record(0x1000, 5, 1, 0, 0, 1, 3, 1),
            record(0x1000, 5, 1, 0, 0, 0, 3, 0),
            record(0x1000, 5, 1, 0, 0, 0, 3, 32), // 512 not representable post-index
            record(0x1000, 4, 1, 0, 0, 0, 3, 1),  // no complete body
            record(0x1001, 5, 1, 0, 0, 0, 3, 1),
            record(0, 5, 1, 0, 0, 0, 3, 1),
            record(0xfffffffcu32, 5, 1, 0, 0, 0, 3, 1),
        ] {
            assert!(
                parse_packed(&rec, |_, _| panic!("invalid metadata reached code reader")).is_err()
            );
        }
        let good = record(0x1000, 5, 1, 0, 0, 0, 3, 1);
        for n in 0..8 {
            assert!(parse_packed(&good[..n], |_, _| panic!(
                "truncated table reached code reader"
            ))
            .is_err());
        }
        assert!(parse_packed(&vec![0; (MAX_RECORDS + 1) * 8], |_, _| panic!(
            "excess table reached code reader"
        ))
        .is_err());
    }

    #[test]
    fn code_words_and_ordered_ranges_are_required() {
        let rec = record(0x1000, 5, 1, 0, 0, 0, 3, 1);
        for offset in [0, 4, 12, 16] {
            let mut code = chained(16);
            code[offset] ^= 1;
            assert!(parse_packed(&rec, |_, _| Ok(code.clone())).is_err());
        }
        assert!(parse_packed(&rec, |_, _| Ok(vec![0; 19])).is_err());
        assert!(parse_packed(&rec, |_, _| Err(
            "not file-backed executable guest code".into()
        ))
        .is_err());
        for start in [0x0ffc, 0x1000, 0x1004, 0x1010] {
            let rec2 = record(start, 5, 1, 0, 0, 0, 3, 1);
            let both = [rec, rec2].concat();
            assert!(parse_packed(&both, |_, _| Ok(chained(16))).is_err());
        }
        let both = [rec, record(0x1014, 5, 1, 0, 0, 0, 3, 2)].concat();
        let table = parse_packed(&both, |rva, _| {
            Ok(chained(if rva == 0x1000 { 16 } else { 32 }))
        })
        .unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup(0x101c).unwrap().frame_size, 32);
        assert!(table.lookup(0x1014).is_err());
    }
    fn full_ref(begin: u32, xdata: u32) -> [u8; 8] {
        let mut record = [0; 8];
        record[..4].copy_from_slice(&begin.to_le_bytes());
        record[4..].copy_from_slice(&xdata.to_le_bytes());
        record
    }

    // Original synthetic full record(s). Scope start and length are given
    // in instruction units; code array bytes are independently specified.
    fn full_record(length: u32, scope: Option<u32>, index: u32, codes: &[u8]) -> Vec<u8> {
        assert_eq!(codes.len() % 4, 0);
        let e = if scope.is_none() { 1 << 21 } else { 0 };
        let count = if scope.is_none() { index } else { 1 };
        let header = length | e | (count << 22) | ((codes.len() as u32 / 4) << 27);
        let mut bytes = header.to_le_bytes().to_vec();
        if let Some(scope) = scope {
            bytes.extend_from_slice(&(scope | (index << 22)).to_le_bytes());
        }
        bytes.extend_from_slice(codes);
        bytes
    }

    fn full_code(length: usize, epi: usize, with_fp: bool, size: u64) -> Vec<u8> {
        let (stp, ldp) = mirrored_pair(29, size).unwrap();
        let mut code = vec![0xd503201f; length];
        code[0] = stp;
        code[1] = 0x910003fd;
        let ldp_index = if with_fp {
            code[epi] = 0x910003bf;
            epi + 1
        } else {
            epi
        };
        code[ldp_index] = ldp;
        code[ldp_index + 1] = 0xd65f03c0;
        words(&code)
    }

    fn full_one(xdata: &[u8], bytes: &[u8]) -> Res<Table> {
        parse_table(
            &full_ref(0x1000, 0x3000),
            |rva, len| {
                assert_eq!(rva, 0x1000);
                bytes
                    .get(..len)
                    .map(|b| b.to_vec())
                    .ok_or("fixture code range".into())
            },
            |rva, len| {
                assert_eq!(rva, 0x3000);
                xdata
                    .get(..len)
                    .map(|b| b.to_vec())
                    .ok_or("fixture xdata range".into())
            },
        )
    }

    #[test]
    fn full_explicit_single_scope_and_shared_suffix() {
        let data = full_record(7, Some(3), 1, &[0xe1, 0x81, 0xe4, 0xe3]);
        let code = full_code(7, 3, false, 16);
        let table = full_one(&data, &code).unwrap();
        assert_eq!(table.metadata_extents(), [(0x3000, 0x300c)]);
        let frame = table.lookup(0x1008).unwrap();
        assert_eq!(frame.source, FrameSource::FullXdata);
        assert_eq!(
            (
                frame.begin,
                frame.end,
                frame.body_begin,
                frame.body_end,
                frame.frame_size
            ),
            (0x1000, 0x101c, 0x1008, 0x100c, 16)
        );
        for pc in [0x1000, 0x1004, 0x100c, 0x1010, 0x1014, 0x1018] {
            assert!(
                table.lookup(pc).is_err(),
                "unwound nonbody full record PC {pc:#x}"
            );
        }
        let caller = unwind_frame(frame, 0x8000, 0x8000, (0x8000, 0x9000), |_| {
            Ok((0x8010, 0x2004))
        })
        .unwrap();
        assert_eq!(
            caller,
            Caller {
                sp: 0x8010,
                fp: 0x8010,
                lr: 0x2004,
                save_address: 0x8000
            }
        );
    }

    #[test]
    fn full_mirrored_explicit_and_compact_epilogue_indices() {
        for scope in [Some(3), None] {
            for (index, codes, with_fp) in [
                (0, &[0xe1, 0x83, 0xe4, 0xe3][..], true),
                (1, &[0xe1, 0x83, 0xe4, 0xe3][..], false),
                (
                    3,
                    &[0xe1, 0x83, 0xe4, 0x83, 0xe4, 0xe3, 0xe3, 0xe3][..],
                    false,
                ),
                (
                    3,
                    &[0xe1, 0x83, 0xe4, 0xe1, 0x83, 0xe4, 0xe3, 0xe3][..],
                    true,
                ),
            ] {
                let length = if with_fp { 6 } else { 5 };
                let data = full_record(length, scope, index, codes);
                let code = full_code(length as usize, 3, with_fp, 32);
                let table = full_one(&data, &code).unwrap();
                assert_eq!(table.frames()[0].body_end, 0x100c);
                assert_eq!(table.frames()[0].end, 0x1000 + length * 4);
                assert_eq!(table.frames()[0].frame_size, 32);
                assert_eq!(table.metadata_extents()[0].1, 0x3000 + data.len() as u32);
            }
        }
    }

    #[test]
    fn full_rejects_handlers_unknown_sequences_bad_scope_padding_and_code() {
        let valid = full_record(5, Some(3), 1, &[0xe1, 0x81, 0xe4, 0xe3]);
        let code = full_code(5, 3, false, 16);
        for bit in [18, 19, 20, 23, 27, 28] {
            let mut bad = valid.clone();
            let header = word(&bad, 0).unwrap() ^ (1 << bit);
            bad[..4].copy_from_slice(&header.to_le_bytes());
            assert!(
                full_one(&bad, &code).is_err(),
                "admitted xdata header bit {bit}"
            );
        }
        for bit in [18, 19, 20, 21] {
            let mut bad = valid.clone();
            let scope = word(&bad, 4).unwrap() | (1 << bit);
            bad[4..8].copy_from_slice(&scope.to_le_bytes());
            assert!(full_one(&bad, &code).is_err());
        }
        for bad in [
            full_record(5, Some(2), 1, &[0xe1, 0x81, 0xe4, 0xe3]),
            full_record(5, Some(4), 1, &[0xe1, 0x81, 0xe4, 0xe3]),
            full_record(5, Some(3), 2, &[0xe1, 0x81, 0xe4, 0xe3]),
            full_record(
                5,
                Some(3),
                3,
                &[0xe1, 0x81, 0xe4, 0x83, 0xe4, 0xe3, 0xe3, 0xe3],
            ),
            full_record(5, Some(3), 1, &[0xfc, 0x81, 0xe4, 0xe3]),
            full_record(5, Some(3), 1, &[0xe1, 0x81, 0xe5, 0xe3]),
            full_record(5, Some(3), 3, &[0xe1, 0x81, 0xe4, 0x55]), // epilog index into padding
            full_record(5, Some(3), 1, &[0xe1, 0x80, 0xe4, 0xe3]), // frame size 8
            full_record(5, Some(3), 1, &[0xe1, 0xbf, 0xe4, 0xe3]), // frame 512
            full_record(
                5,
                Some(3),
                1,
                &[0xe1, 0x81, 0xe4, 0xe3, 0xe3, 0xe3, 0xe3, 0xe3],
            ), // surplus word
        ] {
            assert!(full_one(&bad, &code).is_err(), "admitted xdata {bad:?}");
        }
        for n in 0..valid.len() {
            assert!(full_one(&valid[..n], &code).is_err());
        }
        for offset in [0, 4, 12, 16] {
            let mut bad_code = code.clone();
            bad_code[offset] ^= 1;
            assert!(full_one(&valid, &bad_code).is_err());
        }
        assert!(full_one(
            &full_record(6, Some(3), 0, &[0xe1, 0x81, 0xe4, 0xe3]),
            &full_code(6, 3, true, 16)
        )
        .is_ok());
        let mut bad = full_code(6, 3, true, 16);
        bad[12] ^= 1;
        assert!(full_one(&full_record(6, Some(3), 0, &[0xe1, 0x81, 0xe4, 0xe3]), &bad).is_err());
    }

    #[test]
    fn only_unreferenced_final_alignment_padding_is_inert() {
        let code = full_code(5, 3, false, 16);
        for pad in [0, 0xe3, 0xe4, 0x55] {
            let valid = full_record(5, Some(3), 1, &[0xe1, 0x81, 0xe4, pad]);
            let table = full_one(&valid, &code).unwrap();
            assert_eq!(table.frames()[0].frame_size, 16);
            let indexed_pad = full_record(5, Some(3), 3, &[0xe1, 0x81, 0xe4, pad]);
            assert!(full_one(&indexed_pad, &code).is_err());
        }
        let separate = full_record(
            5,
            Some(3),
            3,
            &[0xe1, 0x81, 0xe4, 0x81, 0xe4, 0, 0x55, 0xe4],
        );
        assert!(full_one(&separate, &code).is_ok());
        let referenced_pac = full_record(5, Some(3), 3, &[0xe1, 0x81, 0xe4, 0xfc, 0xe4, 0, 0, 0]);
        assert!(full_one(&referenced_pac, &code).is_err());
    }

    #[test]
    fn full_metadata_ranges_shared_exact_overlap_rejected_and_packed_mixed() {
        let data = full_record(5, Some(3), 1, &[0xe1, 0x81, 0xe4, 0xe3]);
        let code = full_code(5, 3, false, 16);
        let packed = record(0x1000, 5, 1, 0, 0, 0, 3, 1);
        let mixed = [packed, full_ref(0x1020, 0x3000), full_ref(0x1040, 0x3000)].concat();
        let table = parse_table(
            &mixed,
            |rva, _| {
                Ok(if rva == 0x1000 {
                    chained(16)
                } else {
                    code.clone()
                })
            },
            |_, n| Ok(data[..n].to_vec()),
        )
        .unwrap();
        assert_eq!(table.len(), 3);
        assert_eq!(table.frames()[0].source, FrameSource::Packed);
        assert_eq!(table.frames()[1].source, FrameSource::FullXdata);
        assert_eq!(table.metadata_extents(), [(0x3000, 0x300c)]);
        let overlap = [full_ref(0x1000, 0x3000), full_ref(0x1020, 0x3004)].concat();
        assert!(parse_table(
            &overlap,
            |_, _| Ok(code.clone()),
            |_, n| Ok(data[..n].to_vec())
        )
        .unwrap_err()
        .contains("overlapping"));
        // Even a same-RVA callback that changes between references fails.
        let shared = [full_ref(0x1000, 0x3000), full_ref(0x1020, 0x3000)].concat();
        let mut reads = 0;
        assert!(parse_table(
            &shared,
            |_, _| Ok(code.clone()),
            |_, n| {
                reads += 1;
                let mut bytes = data[..n].to_vec();
                if reads > 2 && n > 4 {
                    bytes[8] ^= 1;
                }
                Ok(bytes)
            }
        )
        .unwrap_err()
        .contains("nonidentical"));
    }
}
