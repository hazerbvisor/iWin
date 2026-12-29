//! Bounded ARM64X v1 kind-6 dynamic relocation *data* parser.
//! This module does not load PE images, map executable memory, change guard
//! metadata or transform real hybrid binaries. The application entry point
//! is intentionally module-private and restricted to an explicitly separated
//! original synthetic, non-executable data window.
//!
//! Format references:
//! - Microsoft Arm64X PE overview:
//!   https://learn.microsoft.com/windows/arm/arm64x-pe
//! - LLVM COFF structure declarations and Arm64XRelocRef accessors:
//!   https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Object/COFF.h
//! - LLVM COFF record validation:
//!   https://github.com/llvm/llvm-project/blob/main/llvm/lib/Object/COFFObjectFile.cpp

use std::collections::BTreeMap;

type Res<T> = Result<T, String>;
const MAX_PAYLOAD: usize = 8 << 20;
const MAX_SYNTHETIC: usize = 1 << 20;
const MAX_FIXUPS: usize = 65_536;
const MAX_BLOCKS: usize = 32_768;
const MAX_RECORDS: usize = 4096;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FixupSummary {
    pub blocks: usize,
    pub zero_fill: usize,
    pub value: usize,
    pub delta: usize,
    /// Number of fixups of each destination width (bytes).
    pub widths: BTreeMap<usize, usize>,
}

impl FixupSummary {
    fn add(&mut self, kind: &Kind, width: usize) {
        match kind {
            Kind::Zero => self.zero_fill += 1,
            Kind::Value(_) => self.value += 1,
            Kind::Delta(_) => self.delta += 1,
        }
        *self.widths.entry(width).or_default() += 1;
    }

    fn merge(&mut self, other: Self) {
        self.blocks += other.blocks;
        self.zero_fill += other.zero_fill;
        self.value += other.value;
        self.delta += other.delta;
        for (width, count) in other.widths {
            *self.widths.entry(width).or_default() += count;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ApplySummary {
    pub records: usize,
    pub fixups: FixupSummary,
    /// Count of bytes actually changed, not merely addressed by records.
    pub changed_bytes: usize,
}

enum Kind {
    Zero,
    Value([u8; 8]),
    Delta(i32),
}
struct Fixup {
    rva: u32,
    width: usize,
    kind: Kind,
}

fn read<const N: usize>(bytes: &[u8], at: usize) -> Res<[u8; N]> {
    bytes
        .get(at..)
        .and_then(|b| b.get(..N))
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "truncated ARM64X record".into())
}
fn u16_at(bytes: &[u8], at: usize) -> Res<u16> {
    Ok(u16::from_le_bytes(read(bytes, at)?))
}
fn u32_at(bytes: &[u8], at: usize) -> Res<u32> {
    Ok(u32::from_le_bytes(read(bytes, at)?))
}
fn u64_at(bytes: &[u8], at: usize) -> Res<u64> {
    Ok(u64::from_le_bytes(read(bytes, at)?))
}

fn check_conflicts(fixups: &mut [Fixup]) -> Res<()> {
    fixups.sort_unstable_by_key(|f| f.rva);
    if fixups
        .windows(2)
        .any(|f| u64::from(f[0].rva) + f[0].width as u64 > u64::from(f[1].rva))
    {
        return Err("conflicting ARM64X target ranges".into());
    }
    Ok(())
}

fn parse_payload(mut payload: &[u8]) -> Res<(FixupSummary, Vec<Fixup>)> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return Err("ARM64X payload outside inspection size bounds".into());
    }

    let mut summary = FixupSummary::default();
    let mut fixups = Vec::new();
    while !payload.is_empty() {
        if summary.blocks >= MAX_BLOCKS {
            return Err("too many ARM64X page blocks".into());
        }
        let page = u32_at(payload, 0)?;
        let block_size = u32_at(payload, 4)? as usize;
        if page & 0xfff != 0 || block_size < 12 || block_size % 4 != 0 || block_size > payload.len()
        {
            return Err("invalid ARM64X page block alignment or extent".into());
        }
        summary.blocks += 1;
        let mut block = &payload[8..block_size];
        let mut count = 0;
        while !block.is_empty() {
            let word = u16_at(block, 0)?;
            block = &block[2..];
            if word == 0 {
                // A zero word may only be the single DWORD alignment pad
                // after at least one real record, never an interior entry.
                if !block.is_empty() || count == 0 {
                    return Err("invalid ARM64X padding or empty page block".into());
                }
                break;
            }
            if fixups.len() >= MAX_FIXUPS {
                return Err("ARM64X fixup count exceeds inspection budget".into());
            }
            let offset = u32::from(word & 0xfff);
            let rva = page.checked_add(offset).ok_or("ARM64X RVA overflow")?;
            let kind = (word >> 12) & 3;
            let arg = (word >> 14) & 3;
            let (width, kind) = match kind {
                0 => (1usize << arg, Kind::Zero),
                1 if arg != 0 => {
                    let width = 1usize << arg;
                    let bytes = block.get(..width).ok_or("truncated ARM64X value")?;
                    let mut value = [0; 8];
                    value[..width].copy_from_slice(bytes);
                    block = &block[width..];
                    (width, Kind::Value(value))
                }
                1 => return Err("invalid ARM64X value width".into()),
                2 => {
                    let magnitude = i32::from(u16_at(block, 0)?);
                    block = &block[2..];
                    // Magnitude fits u16. Its largest scale is eight, and
                    // the low argument bit selects negative direction.
                    let delta = magnitude * if arg & 2 != 0 { 8 } else { 4 };
                    (4, Kind::Delta(if arg & 1 != 0 { -delta } else { delta }))
                }
                _ => return Err("unsupported ARM64X fixup kind".into()),
            };
            if rva as usize % width != 0
                || offset as usize + width > 4096
                || u64::from(rva) + width as u64 > u64::from(u32::MAX) + 1
            {
                return Err("invalid ARM64X target alignment or extent".into());
            }
            summary.add(&kind, width);
            fixups.push(Fixup { rva, width, kind });
            count += 1;
        }
        payload = &payload[block_size..];
    }
    // Potentially conflicting ranges are rejected rather than guessed,
    // even in read-only inspection. The actual targets are not returned.
    check_conflicts(&mut fixups)?;
    Ok((summary, fixups))
}

/// Read-only structural counts, including structurally valid page-zero
/// records. No target addresses, fixup values, or patch operations escape
/// this API. Header/guard/executable application is not implied.
pub fn summarize_arm64x_payload(payload: &[u8]) -> Res<FixupSummary> {
    parse_payload(payload).map(|(summary, _)| summary)
}

/// Apply only to an independently supplied, original synthetic data window.
/// Both views are bounded and logically disjoint. The caller must never pass
/// a PE image, executable section, metadata, or a real Windows binary. This
/// helper cannot alter permissions and is not connected to the guest loader.
/// No writes occur until every record, range and delta has been validated.
fn apply_synthetic_v1(
    table: &[u8],
    table_rva: u32,
    data: &mut [u8],
    data_rva: u32,
) -> Res<ApplySummary> {
    if table.len() > MAX_SYNTHETIC
        || data.is_empty()
        || data.len() > MAX_SYNTHETIC
        || table_rva < 0x1000
        || table_rva % 4 != 0
        || data_rva < 0x1000
        || data_rva % 4096 != 0
    {
        return Err("synthetic table/data view outside bounds or alignment".into());
    }
    let table_end = u64::from(table_rva) + table.len() as u64;
    let data_end = u64::from(data_rva) + data.len() as u64;
    let address_end = u64::from(u32::MAX) + 1;
    if table_end > address_end
        || data_end > address_end
        || (u64::from(table_rva) < data_end && u64::from(data_rva) < table_end)
    {
        return Err("synthetic metadata and data overlap or overflow".into());
    }

    if u32_at(table, 0)? != 1 {
        return Err("unsupported dynamic relocation table version".into());
    }
    let size = u32_at(table, 4)? as usize;
    if size == 0 || size != table.len().saturating_sub(8) {
        return Err("invalid dynamic relocation table payload extent".into());
    }
    let mut records = &table[8..];
    let mut count = 0;
    let mut summary = FixupSummary::default();
    let mut all = Vec::new();
    while !records.is_empty() {
        if count == MAX_RECORDS {
            return Err("too many dynamic relocation records".into());
        }
        if u64_at(records, 0)? != 6 {
            return Err("unsupported dynamic relocation symbol".into());
        }
        let size = u32_at(records, 8)? as usize;
        let payload = records
            .get(12..)
            .and_then(|d| d.get(..size))
            .ok_or("truncated dynamic relocation payload")?;
        let (partial, mut fixups) = parse_payload(payload)?;
        if fixups.len() > MAX_FIXUPS - all.len() || partial.blocks > MAX_BLOCKS - summary.blocks {
            return Err("synthetic aggregate relocation budget exceeded".into());
        }
        summary.merge(partial);
        all.append(&mut fixups);
        count += 1;
        records = &records[12 + size..];
    }
    check_conflicts(&mut all)?;

    // Stage every operation using the original bytes; no record can feed
    // another record because all target ranges must be disjoint.
    let mut patches = Vec::with_capacity(all.len());
    let mut changed_bytes = 0;
    for fixup in all {
        if fixup.rva < 0x1000 {
            return Err("header/page-zero fixups are not permitted on synthetic data".into());
        }
        let offset = fixup
            .rva
            .checked_sub(data_rva)
            .ok_or("fixup targets outside synthetic data")? as usize;
        let original = data
            .get(offset..)
            .and_then(|d| d.get(..fixup.width))
            .ok_or("fixup targets outside synthetic data")?;
        let value = match fixup.kind {
            Kind::Zero => [0; 8],
            Kind::Value(value) => value,
            Kind::Delta(delta) => {
                let original = u32_at(original, 0)?;
                let result = i64::from(original)
                    .checked_add(i64::from(delta))
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("ARM64X delta would overflow or underflow synthetic u32")?;
                let mut value = [0; 8];
                value[..4].copy_from_slice(&result.to_le_bytes());
                value
            }
        };
        changed_bytes += original
            .iter()
            .zip(value[..fixup.width].iter())
            .filter(|(a, b)| a != b)
            .count();
        patches.push((offset, fixup.width, value));
    }
    for (offset, width, value) in patches {
        data[offset..offset + width].copy_from_slice(&value[..width]);
    }
    Ok(ApplySummary {
        records: count,
        fixups: summary,
        changed_bytes,
    })
}

// Helpers below construct only original synthetic fixtures; no PE files.
fn synthetic_block(page: u32, words: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    for word in words {
        body.extend_from_slice(&word.to_le_bytes());
    }
    if body.len() % 4 != 0 {
        body.extend_from_slice(&0u16.to_le_bytes());
    }
    let mut out = page.to_le_bytes().to_vec();
    out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}
fn synthetic_table(records: &[(&[u8], u64)]) -> Vec<u8> {
    let mut contents = Vec::new();
    for (payload, symbol) in records {
        contents.extend_from_slice(&symbol.to_le_bytes());
        contents.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        contents.extend_from_slice(payload);
    }
    let mut out = 1u32.to_le_bytes().to_vec();
    out.extend_from_slice(&(contents.len() as u32).to_le_bytes());
    out.extend_from_slice(&contents);
    out
}
fn original_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // Two zero fills (1,4 bytes), value writes (2,8 bytes), positive
    // and negative 32-bit delta records; each target is a distinct plain
    // data location inside the same 64-byte nonexecuting synthetic window.
    let payload = synthetic_block(
        0x2000,
        &[
            0x0001, 0x8004, 0x5008, 0x1234, 0xd010, 0x1111, 0x2222, 0x3333, 0x4444, 0xa018, 2,
            0x601c, 3,
        ],
    );
    let table = synthetic_table(&[(&payload, 6)]);
    let mut data = vec![0xa5; 64];
    data[24..28].copy_from_slice(&100u32.to_le_bytes());
    data[28..32].copy_from_slice(&50u32.to_le_bytes());
    data[32..36].fill(0);
    let mut expected = data.clone();
    expected[1] = 0;
    expected[4..8].fill(0);
    expected[8..10].copy_from_slice(&0x1234u16.to_le_bytes());
    expected[16..24].copy_from_slice(&0x4444333322221111u64.to_le_bytes());
    expected[24..28].copy_from_slice(&116u32.to_le_bytes());
    expected[28..32].copy_from_slice(&38u32.to_le_bytes());
    (table, data, expected)
}

/// Fixed, embedded synthetic diagnostic. This accepts no external data and
/// reports aggregate verification counts only.
pub(crate) fn selftest() -> Res<String> {
    let (table, before, expected) = original_fixture();
    let mut data = before.clone();
    let applied = apply_synthetic_v1(&table, 0x9000, &mut data, 0x2000)?;
    if data != expected
        || applied.fixups.zero_fill != 2
        || applied.fixups.value != 2
        || applied.fixups.delta != 2
    {
        return Err("synthetic ARM64X expected-vector check failed".into());
    }

    // First record would pass; final record has a negative delta applied
    // to zero. Whole transaction (including the preceding record) must
    // remain byte-for-byte unchanged on checked underflow.
    let late = synthetic_block(0x2000, &[0x6020, 1]);
    let complete = synthetic_table(&[(&table[20..], 6), (&late, 6)]);
    let mut rollback = before.clone();
    if apply_synthetic_v1(&complete, 0x9000, &mut rollback, 0x2000).is_ok() || rollback != before {
        return Err("synthetic ARM64X rollback check failed".into());
    }
    Ok(format!(
        "Original synthetic data only (ARM64X v1): {} record(s), {} block(s), zero-fill={}, value={}, delta={}; {} bytes changed; expected vector and late rollback verified. No PE or executable image transformed.",
        applied.records,
        applied.fixups.blocks,
        applied.fixups.zero_fill,
        applied.fixups.value,
        applied.fixups.delta,
        applied.changed_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_vector_all_kinds_and_summary_match() {
        let (table, mut data, expected) = original_fixture();
        let read_only = summarize_arm64x_payload(&table[20..]).unwrap();
        assert_eq!(read_only.blocks, 1);
        assert_eq!(
            (read_only.zero_fill, read_only.value, read_only.delta),
            (2, 2, 2)
        );
        assert_eq!(
            read_only.widths,
            BTreeMap::from([(1, 1), (2, 1), (4, 3), (8, 1)])
        );
        let result = apply_synthetic_v1(&table, 0x9000, &mut data, 0x2000).unwrap();
        assert_eq!(result.fixups, read_only);
        assert_eq!(result.changed_bytes, 17);
        assert_eq!(data, expected);
        assert!(selftest().unwrap().contains("late rollback verified"));
    }

    fn rejects_without_writes(table: &[u8], table_rva: u32, data_rva: u32) {
        let mut bytes = (0..64).map(|n| 0x80u8 + n).collect::<Vec<_>>();
        let original = bytes.clone();
        assert!(apply_synthetic_v1(table, table_rva, &mut bytes, data_rva).is_err());
        assert_eq!(bytes, original);
    }

    #[test]
    fn validates_unknown_versions_symbols_and_bad_extents() {
        let block = synthetic_block(0x2000, &[0x0001]);
        let valid = synthetic_table(&[(&block, 6)]);
        for pos in [0, 4, 8, 16] {
            let mut malformed = valid.clone();
            malformed[pos] ^= 0x1f;
            rejects_without_writes(&malformed, 0x9000, 0x2000);
        }
        for n in 0..valid.len() {
            rejects_without_writes(&valid[..n], 0x9000, 0x2000);
        }
        let unknown = synthetic_table(&[(&block, 5)]);
        rejects_without_writes(&unknown, 0x9000, 0x2000);
        let invalid = synthetic_table(&[(&block, 6), (&block, 7)]);
        rejects_without_writes(&invalid, 0x9000, 0x2000);
    }

    #[test]
    fn validates_record_kinds_width_alignment_padding_and_overlap() {
        for words in [
            vec![0x3004],            // unknown kind
            vec![0x1004],            // value width one is invalid
            vec![0x5001, 31],        // unaligned value
            vec![0x8002],            // unaligned zero-fill
            vec![0x2001, 2],         // unaligned delta
            vec![0x0001, 0, 0x0002], // interior zero
            vec![0, 0],              // empty/padding-only
            vec![0xd008],            // truncated 8-byte value
            vec![0x8004, 0x4006],    // conflicting ranges
        ] {
            let block = synthetic_block(0x2000, &words);
            assert!(
                summarize_arm64x_payload(&block).is_err(),
                "bad words accepted: {words:?}"
            );
            rejects_without_writes(&synthetic_table(&[(&block, 6)]), 0x9000, 0x2000);
        }
        let valid = synthetic_block(0x2000, &[0x0001]);
        let mut bad = valid.clone();
        bad[4..8].copy_from_slice(&10u32.to_le_bytes());
        assert!(summarize_arm64x_payload(&bad).is_err());
        let unaligned = synthetic_block(0x2001, &[0x0001]);
        assert!(summarize_arm64x_payload(&unaligned).is_err());
    }

    #[test]
    fn read_only_can_count_header_records_but_never_apply_them() {
        let header = synthetic_block(0, &[0x4002]);
        assert_eq!(summarize_arm64x_payload(&header).unwrap().zero_fill, 1);
        let table = synthetic_table(&[(&header, 6)]);
        rejects_without_writes(&table, 0x9000, 0x2000);
        rejects_without_writes(&table, 0x9000, 0);
        let within = synthetic_block(0x2000, &[0x0001]);
        let table = synthetic_table(&[(&within, 6)]);
        rejects_without_writes(&table, 0x2000, 0x2000);
        let outside = synthetic_block(0x2000, &[0x0040]);
        let table = synthetic_table(&[(&outside, 6)]);
        rejects_without_writes(&table, 0x9000, 0x2000);
    }

    #[test]
    fn delta_bounds_and_cross_record_conflicts_transactional() {
        let block = synthetic_block(0x2000, &[0x0001]);
        let late_underflow = synthetic_block(0x2000, &[0x6004, 1]);
        let table = synthetic_table(&[(&block, 6), (&late_underflow, 6)]);
        let mut data = vec![0xff; 64];
        data[4..8].fill(0);
        let before = data.clone();
        assert!(apply_synthetic_v1(&table, 0x9000, &mut data, 0x2000).is_err());
        assert_eq!(data, before);
        let late_overflow = synthetic_block(0x2000, &[0x2004, 1]);
        let table = synthetic_table(&[(&block, 6), (&late_overflow, 6)]);
        let mut data = vec![0xff; 64];
        let before = data.clone();
        assert!(apply_synthetic_v1(&table, 0x9000, &mut data, 0x2000).is_err());
        assert_eq!(data, before);
        let repeated = synthetic_table(&[(&block, 6), (&block, 6)]);
        rejects_without_writes(&repeated, 0x9000, 0x2000);
    }
}
