//! Bounded, isolated guest default heap. Addresses are guest integers, not
//! host pointers or mappings. The backing is lazily allocated plain data;
//! no page or block exposes executable permission. Deterministic first-fit
//! and exact requested bounds intentionally do not emulate native heap
//! layout, fragmentation heuristics, allocator metadata or exceptions.
//!
//! Microsoft documentation:
//! https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapalloc
//! https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heaprealloc
//! https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapfree
//! https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapsize

use std::{collections::BTreeMap, fmt, ops::Range};

pub(crate) const BASE: u64 = 0x7080_0000_0000;
pub(crate) const END: u64 = BASE + (16 << 20);
pub(crate) const ALIGN: usize = 16;
pub(crate) const CAPACITY: usize = (END - BASE) as usize;
const MAX_BLOCKS: usize = 4096;

type Res<T> = Result<T, String>;
type HResult<T> = Result<T, HeapError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HeapError {
    InvalidAddress,
    NoMemory,
}
impl fmt::Display for HeapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => f.write_str("invalid guest heap block address"),
            Self::NoMemory => f.write_str("guest heap capacity or allocation bound exceeded"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    pub live_count: usize,
    /// Sum of requested sizes, excluding hidden allocator alignment padding.
    pub live_bytes: u64,
    pub peak_live_count: usize,
    pub peak_live_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
struct Block {
    requested: usize,
    extent: usize,
}

/// Includes unallocated and freed addresses, so the guest memory dispatcher
/// cannot fall through to some other mapping on an invalid heap access.
pub(crate) fn in_heap(address: u64) -> bool {
    (BASE..END).contains(&address)
}

fn block(size: u64) -> HResult<Block> {
    let requested = usize::try_from(size).map_err(|_| HeapError::NoMemory)?;
    if requested > CAPACITY {
        return Err(HeapError::NoMemory);
    }
    let extent = (requested.max(1) + ALIGN - 1) & !(ALIGN - 1);
    Ok(Block { requested, extent })
}

pub(crate) struct Heap {
    /// Keys and sizes in offsets from BASE (host-managed metadata only).
    free: BTreeMap<usize, usize>,
    live: BTreeMap<usize, Block>,
    backing: Vec<u8>,
    stats: HeapStats,
}
impl Default for Heap {
    fn default() -> Self {
        Self {
            free: BTreeMap::from([(0, CAPACITY)]),
            live: BTreeMap::new(),
            backing: Vec::new(),
            stats: HeapStats::default(),
        }
    }
}

impl Heap {
    pub(crate) fn stats(&self) -> HeapStats {
        self.stats
    }

    fn record_peaks(&mut self) {
        self.stats.peak_live_count = self.stats.peak_live_count.max(self.stats.live_count);
        self.stats.peak_live_bytes = self.stats.peak_live_bytes.max(self.stats.live_bytes);
    }

    fn exact(&self, address: u64) -> HResult<(usize, Block)> {
        if !in_heap(address) {
            return Err(HeapError::InvalidAddress);
        }
        let offset = (address - BASE) as usize;
        self.live
            .get(&offset)
            .copied()
            .map(|b| (offset, b))
            .ok_or(HeapError::InvalidAddress)
    }

    fn first_fit(&self, extent: usize) -> HResult<usize> {
        self.free
            .iter()
            .find_map(|(&offset, &size)| (size >= extent).then_some(offset))
            .ok_or(HeapError::NoMemory)
    }

    fn ensure_backing(&mut self) -> HResult<()> {
        if self.backing.is_empty() {
            // One fixed maximum data buffer, initialized before allocator state
            // changes. Logical access is controlled by live block membership.
            self.backing
                .try_reserve_exact(CAPACITY)
                .map_err(|_| HeapError::NoMemory)?;
            self.backing.resize(CAPACITY, 0);
        }
        Ok(())
    }

    fn consume(&mut self, offset: usize, extent: usize) {
        let size = self.free.remove(&offset).expect("preflighted free block");
        assert!(size >= extent);
        if size > extent {
            self.free.insert(offset + extent, size - extent);
        }
    }

    fn release(&mut self, offset: usize, extent: usize) {
        let mut start = offset;
        let mut end = offset + extent;
        // The released extent is guaranteed disjoint from the free list.
        // Coalesce both neighboring extents while preserving deterministic
        // lowest-address first-fit on the next allocation.
        if let Some((&previous, &size)) = self.free.range(..offset).next_back() {
            debug_assert!(previous + size <= offset);
            if previous + size == offset {
                self.free.remove(&previous);
                start = previous;
            }
        }
        if let Some((&next, &size)) = self.free.range(offset..).next() {
            debug_assert!(end <= next);
            if next == end {
                self.free.remove(&next);
                end = next + size;
            }
        }
        self.free.insert(start, end - start);
    }

    /// Native no-zero allocations have unspecified contents. This bounded
    /// profile intentionally provides deterministic zero bytes even without
    /// HEAP_ZERO_MEMORY (never expose data from a previous guest allocation).
    /// A zero-byte request receives a distinct minimum 16-byte extent but
    /// has requested size zero and no accessible positive-length bytes.
    pub(crate) fn allocate(&mut self, size: u64, _zero: bool) -> HResult<u64> {
        if self.live.len() >= MAX_BLOCKS {
            return Err(HeapError::NoMemory);
        }
        let b = block(size)?;
        let offset = self.first_fit(b.extent)?;
        self.ensure_backing()?;
        self.consume(offset, b.extent);
        self.backing[offset..offset + b.extent].fill(0);
        self.live.insert(offset, b);
        self.stats.live_count += 1;
        self.stats.live_bytes += size;
        self.record_peaks();
        Ok(BASE + offset as u64)
    }

    pub(crate) fn size(&self, address: u64) -> HResult<u64> {
        Ok(self.exact(address)?.1.requested as u64)
    }

    pub(crate) fn free(&mut self, address: u64) -> HResult<()> {
        let (offset, b) = self.exact(address)?;
        self.backing[offset..offset + b.extent].fill(0);
        self.live.remove(&offset);
        self.release(offset, b.extent);
        self.stats.live_count -= 1;
        self.stats.live_bytes -= b.requested as u64;
        Ok(())
    }

    fn resized_stats(&mut self, old: Block, new: Block) {
        self.stats.live_bytes -= old.requested as u64;
        self.stats.live_bytes += new.requested as u64;
        self.record_peaks();
    }

    /// Reallocate an existing exact-base block. The original contents and
    /// allocation remain unchanged on failure. Prefix bytes survive success;
    /// newly exposed bytes are deterministically zero even without the flag.
    pub(crate) fn reallocate(
        &mut self,
        address: u64,
        size: u64,
        _zero: bool,
        inplace_only: bool,
    ) -> HResult<u64> {
        let (offset, old) = self.exact(address)?;
        let new = block(size)?;

        if new.extent <= old.extent {
            // Includes both shrink and small growth within alignment padding.
            // Scrub the entire non-prefix portion, including removed bytes.
            let prefix = old.requested.min(new.requested);
            self.backing[offset + prefix..offset + old.extent].fill(0);
            if old.extent > new.extent {
                self.release(offset + new.extent, old.extent - new.extent);
            }
            self.live.insert(offset, new);
            self.resized_stats(old, new);
            return Ok(address);
        }

        let additional = new.extent - old.extent;
        let adjacent = offset + old.extent;
        if self
            .free
            .get(&adjacent)
            .is_some_and(|&size| size >= additional)
        {
            self.consume(adjacent, additional);
            self.backing[offset + old.requested..offset + new.extent].fill(0);
            self.live.insert(offset, new);
            self.resized_stats(old, new);
            return Ok(address);
        }

        if inplace_only {
            return Err(HeapError::NoMemory);
        }
        // The target must be entirely in a disjoint free extent. Preflight
        // before making any edits; a failed move never destroys the source.
        let target = self.first_fit(new.extent)?;
        self.consume(target, new.extent);
        self.backing[target..target + new.extent].fill(0);
        self.backing
            .copy_within(offset..offset + old.requested, target);
        self.backing[offset..offset + old.extent].fill(0);
        self.live.remove(&offset);
        self.live.insert(target, new);
        self.release(offset, old.extent);
        // A move replaces one logical allocation; peak live count does not
        // increase as a side effect of its internal copy.
        self.resized_stats(old, new);
        Ok(BASE + target as u64)
    }

    /// All bytes must lie in one active requested-size range, never in
    /// alignment padding, an adjacent block or a free extent. A zero-length
    /// range may be used at a live zero-sized block's exact base, but not at
    /// a nonzero block's one-past-end address. Raw guest addresses cannot
    /// distinguish a stale pointer after a new allocation reuses its value.
    fn access(&self, address: u64, n: usize, write: bool) -> Res<Range<usize>> {
        let fault = || {
            format!(
                "guest heap {} access fault at {address:#x} ({n} bytes)",
                if write { "write" } else { "read" }
            )
        };
        if !in_heap(address) {
            return Err(fault());
        }
        let offset = (address - BASE) as usize;
        let (&base, block) = self.live.range(..=offset).next_back().ok_or_else(fault)?;
        let relative = offset - base;
        let valid_start =
            relative < block.requested || (relative == 0 && block.requested == 0 && n == 0);
        if !valid_start || n > block.requested - relative {
            return Err(fault());
        }
        // 'n' is now bounded by a live allocation in the fixed backing.
        Ok(offset..offset + n)
    }

    pub(crate) fn bytes(&self, address: u64, n: usize) -> Res<&[u8]> {
        Ok(&self.backing[self.access(address, n, false)?])
    }

    pub(crate) fn validate_write(&self, address: u64, n: usize) -> Res<()> {
        self.access(address, n, true).map(|_| ())
    }

    pub(crate) fn put(&mut self, address: u64, data: &[u8]) -> Res<()> {
        let range = self.access(address, data.len(), true)?;
        self.backing[range].copy_from_slice(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_extents(heap: &Heap) {
        let mut segments = Vec::new();
        segments.extend(heap.free.iter().map(|(&offset, &extent)| (offset, extent)));
        segments.extend(heap.live.iter().map(|(&offset, b)| (offset, b.extent)));
        segments.sort_unstable();
        let mut offset = 0;
        for (start, extent) in segments {
            assert_eq!(start, offset);
            assert_eq!(start % ALIGN, 0);
            assert!(extent > 0 && extent % ALIGN == 0);
            offset += extent;
        }
        assert_eq!(offset, CAPACITY);
        assert_eq!(heap.stats.live_count, heap.live.len());
        assert_eq!(
            heap.stats.live_bytes,
            heap.live.values().map(|b| b.requested as u64).sum::<u64>()
        );
        for pair in heap.free.iter().collect::<Vec<_>>().windows(2) {
            assert!(
                pair[0].0 + pair[0].1 < *pair[1].0,
                "uncoalesced free extents"
            );
        }
    }

    #[test]
    fn alignment_exact_size_zero_and_access_boundaries() {
        let mut h = Heap::default();
        assert_eq!(h.stats(), HeapStats::default());
        assert!(h.backing.is_empty());
        assert!(!in_heap(BASE - 1));
        assert!(!in_heap(END));
        let a = h.allocate(3, false).unwrap();
        let b = h.allocate(17, true).unwrap();
        let z = h.allocate(0, false).unwrap();
        assert_eq!((a, b, z), (BASE, BASE + 16, BASE + 48));
        assert_eq!((h.size(a), h.size(b), h.size(z)), (Ok(3), Ok(17), Ok(0)));
        assert_eq!(h.bytes(a, 3).unwrap(), [0; 3]);
        assert_eq!(h.bytes(b, 17).unwrap(), [0; 17]);
        h.put(a, &[1, 2, 3]).unwrap();
        assert!(h.put(a + 2, &[9, 8]).is_err());
        assert_eq!(h.bytes(a, 3).unwrap(), [1, 2, 3]);
        assert!(h.bytes(a + 3, 1).is_err());
        assert!(h.bytes(a + 3, 0).is_err());
        assert!(h.bytes(a + 2, 15).is_err());
        assert!(h.validate_write(a, usize::MAX).is_err());
        assert!(h.bytes(a, usize::MAX).is_err());
        assert_eq!(h.bytes(z, 0).unwrap(), &[]);
        assert!(h.bytes(z, 1).is_err());
        assert!(h.put(z, &[1]).is_err());
        assert!(h.size(a + 1).is_err());
        assert!(h.free(a + 1).is_err());
        assert!(h.reallocate(b + 1, 32, true, false).is_err());
        assert_eq!(
            h.stats(),
            HeapStats {
                live_count: 3,
                live_bytes: 20,
                peak_live_count: 3,
                peak_live_bytes: 20
            }
        );
        check_extents(&h);
    }

    #[test]
    fn frees_scrub_coalesce_and_lowest_address_reuse() {
        let mut h = Heap::default();
        let a = h.allocate(32, false).unwrap();
        let b = h.allocate(32, false).unwrap();
        let c = h.allocate(32, false).unwrap();
        let d = h.allocate(32, false).unwrap();
        h.put(b, &[0xcc; 32]).unwrap();
        h.put(c, &[0xdd; 32]).unwrap();
        h.free(a).unwrap();
        h.free(c).unwrap();
        assert!(h.bytes(c, 1).is_err());
        assert!(h.put(c, &[1]).is_err());
        assert!(h.free(c).is_err());
        assert!(h.size(c).is_err());
        assert!(h.reallocate(c, 48, false, false).is_err());
        h.free(b).unwrap(); // joins both earlier free blocks
        check_extents(&h);
        let reused = h.allocate(96, false).unwrap();
        assert_eq!(reused, a);
        assert_eq!(h.bytes(reused, 96).unwrap(), vec![0; 96]);
        h.free(reused).unwrap();
        h.free(d).unwrap();
        check_extents(&h);
        assert_eq!(h.free, BTreeMap::from([(0, CAPACITY)]));
        assert_eq!(
            h.stats(),
            HeapStats {
                live_count: 0,
                live_bytes: 0,
                peak_live_count: 4,
                peak_live_bytes: 128
            }
        );
    }

    #[test]
    fn realloc_in_place_small_growth_shrink_and_zero_size() {
        let mut h = Heap::default();
        let a = h.allocate(3, true).unwrap();
        h.put(a, &[7, 8, 9]).unwrap();
        assert_eq!(h.reallocate(a, 15, false, true), Ok(a));
        assert_eq!(
            h.bytes(a, 15).unwrap(),
            [&[7, 8, 9][..], &[0; 12][..]].concat()
        );
        assert_eq!(h.reallocate(a, 31, true, true), Ok(a));
        assert_eq!(
            h.bytes(a, 31).unwrap(),
            [&[7, 8, 9][..], &[0; 28][..]].concat()
        );
        h.put(a + 16, &[0xfa; 15]).unwrap();
        assert_eq!(h.reallocate(a, 2, false, true), Ok(a));
        assert_eq!(h.size(a), Ok(2));
        assert!(h.bytes(a + 2, 1).is_err());
        assert_eq!(h.bytes(a, 2).unwrap(), [7, 8]);
        assert_eq!(h.reallocate(a, 31, false, true), Ok(a));
        assert_eq!(
            h.bytes(a, 31).unwrap(),
            [&[7, 8][..], &[0; 29][..]].concat()
        );
        assert_eq!(h.reallocate(a, 0, false, false), Ok(a));
        assert_eq!(h.size(a), Ok(0));
        assert!(h.bytes(a, 1).is_err());
        assert_eq!(h.reallocate(a, 15, false, true), Ok(a));
        assert_eq!(h.bytes(a, 15).unwrap(), [0; 15]);
        assert_eq!(
            h.stats(),
            HeapStats {
                live_count: 1,
                live_bytes: 15,
                peak_live_count: 1,
                peak_live_bytes: 31
            }
        );
        check_extents(&h);
    }

    #[test]
    fn moving_growth_preserves_prefix_and_releases_old_block() {
        let mut h = Heap::default();
        let source = h.allocate(16, false).unwrap();
        let blocker = h.allocate(16, false).unwrap();
        h.put(source, &[0x44; 16]).unwrap();
        h.put(blocker, &[0x55; 16]).unwrap();
        let before = h.stats();
        assert_eq!(
            h.reallocate(source, 32, true, true),
            Err(HeapError::NoMemory)
        );
        assert_eq!(h.stats(), before);
        assert_eq!(h.bytes(source, 16).unwrap(), [0x44; 16]);
        assert_eq!(h.bytes(blocker, 16).unwrap(), [0x55; 16]);
        let target = h.reallocate(source, 32, false, false).unwrap();
        assert_eq!(target, BASE + 32);
        assert_eq!(
            h.bytes(target, 32).unwrap(),
            [&[0x44; 16][..], &[0; 16][..]].concat()
        );
        assert!(h.bytes(source, 1).is_err());
        assert!(h.free(source).is_err());
        assert_eq!(h.bytes(blocker, 16).unwrap(), [0x55; 16]);
        assert_eq!(
            h.stats(),
            HeapStats {
                live_count: 2,
                live_bytes: 48,
                peak_live_count: 2,
                peak_live_bytes: 48
            }
        );
        let reused = h.allocate(16, false).unwrap();
        assert_eq!(reused, source);
        assert_eq!(h.bytes(reused, 16).unwrap(), [0; 16]);
        check_extents(&h);
    }

    #[test]
    fn capacity_and_failed_realloc_are_transactional() {
        let mut h = Heap::default();
        let a = h.allocate(16, true).unwrap();
        let blocker = h.allocate((CAPACITY - 16) as u64, false).unwrap();
        h.put(a, &[0xe1; 16]).unwrap();
        let before = h.stats();
        let free = h.free.clone();
        assert_eq!(h.reallocate(a, 32, false, false), Err(HeapError::NoMemory));
        assert_eq!(
            h.reallocate(a, u64::MAX, false, false),
            Err(HeapError::NoMemory)
        );
        assert_eq!(h.allocate(0, false), Err(HeapError::NoMemory));
        assert_eq!(h.allocate(1, false), Err(HeapError::NoMemory));
        assert_eq!(h.stats(), before);
        assert_eq!(h.free, free);
        assert_eq!(h.bytes(a, 16).unwrap(), [0xe1; 16]);
        assert_eq!(h.size(blocker), Ok((CAPACITY - 16) as u64));
        assert!(h.free(0).is_err());
        assert!(h.size(END).is_err());
        assert!(h.reallocate(END - 1, 1, false, false).is_err());
        h.free(blocker).unwrap();
        assert_eq!(h.reallocate(a, CAPACITY as u64, true, true), Ok(a));
        assert_eq!(h.bytes(a, 16).unwrap(), [0xe1; 16]);
        assert!(h.bytes(END - 1, 2).is_err());
        h.free(a).unwrap();
        assert_eq!(
            h.stats(),
            HeapStats {
                live_count: 0,
                live_bytes: 0,
                peak_live_count: 2,
                peak_live_bytes: CAPACITY as u64
            }
        );
        check_extents(&h);
    }

    #[test]
    fn simultaneous_block_cap_counts_zero_sized_allocations() {
        let mut h = Heap::default();
        let mut pointers = Vec::new();
        for i in 0..MAX_BLOCKS {
            let p = h.allocate(0, false).unwrap();
            assert_eq!(p, BASE + (i * ALIGN) as u64);
            pointers.push(p);
        }
        assert_eq!(h.stats().live_count, MAX_BLOCKS);
        assert_eq!(h.stats().live_bytes, 0);
        assert_eq!(h.allocate(0, false), Err(HeapError::NoMemory));
        h.free(pointers[100]).unwrap();
        assert_eq!(h.allocate(4, true), Ok(pointers[100]));
        // Reallocation of a live block does not charge an extra slot.
        let p = h.reallocate(pointers[100], 32, true, false).unwrap();
        assert_ne!(p, pointers[100]);
        assert_eq!(h.stats().live_count, MAX_BLOCKS);
        assert_eq!(h.stats().peak_live_count, MAX_BLOCKS);
        check_extents(&h);
    }
}
