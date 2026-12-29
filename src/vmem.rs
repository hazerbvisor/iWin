//! Bounded, guest-only private virtual memory. The arena is a range of
//! emulated addresses, never OS virtual memory mappings or host pointers.
//! Reservations use bounded dense host data backing (up to 64 MiB), with
//! logical per-page commitment capped at 16 MiB. All pages are non-executable.
//!
//! Microsoft documentation:
//! https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc
//! https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualfree
//! https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect
//! https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualquery
//! https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-memory_basic_information

use std::{collections::BTreeMap, fmt, ops::Range};

pub(crate) const BASE: u64 = 0x7000_0000_0000;
pub(crate) const END: u64 = BASE + (64 << 20);
pub(crate) const PAGE: u64 = 4096;
pub(crate) const GRANULARITY: u64 = 65536;
const MAX_COMMITTED: u64 = 16 << 20;
const MAX_RESERVED: u64 = END - BASE;
const MAX_ALLOCATIONS: usize = 128;

pub(crate) const MEM_COMMIT: u32 = 0x1000;
pub(crate) const MEM_RESERVE: u32 = 0x2000;
pub(crate) const MEM_DECOMMIT: u32 = 0x4000;
pub(crate) const MEM_RELEASE: u32 = 0x8000;
pub(crate) const MEM_FREE: u32 = 0x10000;
pub(crate) const MEM_PRIVATE: u32 = 0x20000;

pub(crate) const PAGE_NOACCESS: u32 = 0x01;
pub(crate) const PAGE_READONLY: u32 = 0x02;
pub(crate) const PAGE_READWRITE: u32 = 0x04;

type VResult<T> = Result<T, VmError>;
type Res<T> = Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum VmError {
    InvalidParameter,
    InvalidAddress,
    NoMemory,
    /// A deliberately unsupported mode, not a fabricated Win32 error.
    Unsupported(String),
}
impl VmError {
    pub(crate) fn win32_code(&self) -> Option<u32> {
        match self {
            Self::InvalidParameter => Some(87),
            Self::InvalidAddress => Some(487),
            Self::NoMemory => Some(8),
            Self::Unsupported(_) => None,
        }
    }
}
impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameter => f.write_str("invalid guest virtual memory parameter"),
            Self::InvalidAddress => f.write_str("invalid guest virtual memory address"),
            Self::NoMemory => f.write_str("guest virtual memory budget exceeded"),
            Self::Unsupported(s) => f.write_str(s),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub base: u64,
    pub size: u64,
}
impl Span {
    fn end(self) -> VResult<u64> {
        self.base
            .checked_add(self.size)
            .ok_or(VmError::InvalidAddress)
    }
    fn arena(self) -> VResult<Self> {
        if self.size == 0 || self.base < BASE || self.end()? > END {
            return Err(VmError::InvalidAddress);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Query {
    pub base: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmStats {
    pub reserved_bytes: u64,
    pub committed_bytes: u64,
    pub allocations: usize,
    pub peak_reserved_bytes: u64,
    pub peak_committed_bytes: u64,
}

pub(crate) fn in_arena(addr: u64) -> bool {
    (BASE..END).contains(&addr)
}

fn down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}
fn up(value: u64, align: u64) -> VResult<u64> {
    value
        .checked_add((align - (value & (align - 1))) & (align - 1))
        .ok_or(VmError::InvalidAddress)
}

/// Page-rounded extent with checked arithmetic. Deliberately independent of
/// arena containment so callers can also check an API output against a range.
pub(crate) fn page_span(address: u64, size: u64) -> VResult<Span> {
    if size == 0 {
        return Err(VmError::InvalidParameter);
    }
    let base = down(address, PAGE);
    let end = up(
        address.checked_add(size).ok_or(VmError::InvalidAddress)?,
        PAGE,
    )?;
    Ok(Span {
        base,
        size: end - base,
    })
}

fn supported_protect(protect: u32) -> VResult<()> {
    match protect {
        PAGE_NOACCESS | PAGE_READONLY | PAGE_READWRITE => Ok(()),
        0 => Err(VmError::InvalidParameter),
        _ => Err(VmError::Unsupported(
            "guest virtual memory supports only PAGE_NOACCESS, PAGE_READONLY and PAGE_READWRITE (non-executable)".into(),
        )),
    }
}

#[derive(Debug)]
struct Reservation {
    initial_protect: u32,
    // None = reserved/uncommitted; Some = committed with exact protection.
    pages: Vec<Option<u32>>,
    data: Vec<u8>,
}
impl Reservation {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }
    fn committed(&self) -> u64 {
        self.pages.iter().filter(|p| p.is_some()).count() as u64 * PAGE
    }
}

#[derive(Default)]
pub(crate) struct Arena {
    entries: BTreeMap<u64, Reservation>,
    stats: VmStats,
}

impl Arena {
    pub(crate) fn stats(&self) -> VmStats {
        self.stats
    }

    fn record_peaks(&mut self) {
        self.stats.peak_reserved_bytes = self
            .stats
            .peak_reserved_bytes
            .max(self.stats.reserved_bytes);
        self.stats.peak_committed_bytes = self
            .stats
            .peak_committed_bytes
            .max(self.stats.committed_bytes);
    }

    fn check_commit_budget(&self, additional: u64) -> VResult<()> {
        if additional > MAX_COMMITTED - self.stats.committed_bytes {
            return Err(VmError::NoMemory);
        }
        Ok(())
    }

    fn containing(&self, span: Span) -> VResult<u64> {
        let span = span.arena()?;
        let (&base, reservation) = self
            .entries
            .range(..=span.base)
            .next_back()
            .ok_or(VmError::InvalidAddress)?;
        if span.end()? > base + reservation.size() {
            return Err(VmError::InvalidAddress);
        }
        Ok(base)
    }

    fn overlap(&self, span: Span) -> VResult<bool> {
        let end = span.end()?;
        if let Some((&base, reservation)) = self.entries.range(..=span.base).next_back() {
            if base + reservation.size() > span.base {
                return Ok(true);
            }
        }
        Ok(self
            .entries
            .range(span.base..)
            .next()
            .is_some_and(|(&base, _)| base < end))
    }

    fn first_fit(&self, size: u64) -> VResult<Span> {
        let mut candidate = BASE;
        for (&base, reservation) in &self.entries {
            if candidate <= base && size <= base - candidate {
                return Ok(Span {
                    base: candidate,
                    size,
                });
            }
            candidate = up(candidate.max(base + reservation.size()), GRANULARITY)?;
        }
        if candidate <= END && size <= END - candidate {
            Ok(Span {
                base: candidate,
                size,
            })
        } else {
            Err(VmError::NoMemory)
        }
    }

    fn page_indices(base: u64, span: Span) -> Range<usize> {
        // The caller has verified alignment and containment in one reservation.
        let start = ((span.base - base) / PAGE) as usize;
        start..start + (span.size / PAGE) as usize
    }

    fn new_reservation(
        &mut self,
        address: u64,
        size: u64,
        commit: bool,
        protect: u32,
    ) -> VResult<Span> {
        if self.entries.len() >= MAX_ALLOCATIONS {
            return Err(VmError::NoMemory);
        }
        let span = if address == 0 {
            let size = page_span(0, size)?.size;
            if size > MAX_RESERVED {
                return Err(VmError::NoMemory);
            }
            self.first_fit(size)?
        } else {
            let pages = page_span(address, size)?;
            let base = down(address, GRANULARITY);
            Span {
                base,
                size: pages.end()? - base,
            }
            .arena()?
        };
        if span.size > MAX_RESERVED - self.stats.reserved_bytes {
            return Err(VmError::NoMemory);
        }
        if self.overlap(span)? {
            return Err(VmError::InvalidAddress);
        }
        let additional = if commit { span.size } else { 0 };
        self.check_commit_budget(additional)?;

        // Allocate before mutating the arena or stats. Dense backing is
        // intentionally bounded by the reserved budget; logical commitment
        // controls guest accessibility independently.
        let mut data = Vec::new();
        data.try_reserve_exact(span.size as usize)
            .map_err(|_| VmError::NoMemory)?;
        data.resize(span.size as usize, 0);
        let mut pages = Vec::new();
        let count = (span.size / PAGE) as usize;
        pages
            .try_reserve_exact(count)
            .map_err(|_| VmError::NoMemory)?;
        pages.resize(count, commit.then_some(protect));
        self.entries.insert(
            span.base,
            Reservation {
                initial_protect: protect,
                pages,
                data,
            },
        );
        self.stats.allocations = self.entries.len();
        self.stats.reserved_bytes += span.size;
        self.stats.committed_bytes += additional;
        self.record_peaks();
        Ok(span)
    }

    pub(crate) fn allocate(
        &mut self,
        address: u64,
        size: u64,
        flags: u32,
        protect: u32,
    ) -> VResult<Span> {
        if size == 0 || flags == 0 {
            return Err(VmError::InvalidParameter);
        }
        supported_protect(protect)?;
        if flags != MEM_COMMIT && flags != MEM_RESERVE && flags != (MEM_COMMIT | MEM_RESERVE) {
            return Err(VmError::Unsupported(
                "unsupported guest virtual allocation flags".into(),
            ));
        }
        // Null-address MEM_COMMIT is an explicitly supported reserve+commit
        // convenience. A non-null commit-only request never reserves memory.
        if flags & MEM_RESERVE != 0 || address == 0 {
            return self.new_reservation(address, size, flags & MEM_COMMIT != 0, protect);
        }
        let span = page_span(address, size)?.arena()?;
        let base = self.containing(span)?;
        let indices = Self::page_indices(base, span);
        let pages = &self.entries[&base].pages[indices.clone()];
        if pages.iter().flatten().any(|&p| p != protect) {
            return Err(VmError::Unsupported(
                "recommit of already-committed guest pages requires identical protection".into(),
            ));
        }
        let additional = pages.iter().filter(|p| p.is_none()).count() as u64 * PAGE;
        self.check_commit_budget(additional)?;
        let reservation = self.entries.get_mut(&base).expect("validated reservation");
        for page in indices {
            if reservation.pages[page].is_none() {
                let start = page * PAGE as usize;
                reservation.data[start..start + PAGE as usize].fill(0);
                reservation.pages[page] = Some(protect);
            }
        }
        self.stats.committed_bytes += additional;
        self.record_peaks();
        Ok(span)
    }

    /// Read-only preflight for the exact affected extent. No state or data
    /// change occurs until free() is called after output-pointer validation.
    pub(crate) fn free_extent(&self, address: u64, size: u64, flags: u32) -> VResult<Span> {
        match flags {
            MEM_RELEASE => {
                if size != 0 {
                    return Err(VmError::InvalidParameter);
                }
                let reservation = self.entries.get(&address).ok_or(VmError::InvalidAddress)?;
                Ok(Span {
                    base: address,
                    size: reservation.size(),
                })
            }
            MEM_DECOMMIT if size == 0 => {
                let reservation = self.entries.get(&address).ok_or(VmError::InvalidAddress)?;
                Ok(Span {
                    base: address,
                    size: reservation.size(),
                })
            }
            MEM_DECOMMIT => {
                let span = page_span(address, size)?.arena()?;
                self.containing(span)?;
                Ok(span)
            }
            0 => Err(VmError::InvalidParameter),
            _ => Err(VmError::Unsupported(
                "unsupported guest virtual free flags".into(),
            )),
        }
    }

    pub(crate) fn free(&mut self, address: u64, size: u64, flags: u32) -> VResult<Span> {
        let span = self.free_extent(address, size, flags)?;
        if flags == MEM_RELEASE {
            let reservation = self
                .entries
                .remove(&span.base)
                .expect("validated reservation");
            self.stats.reserved_bytes -= reservation.size();
            self.stats.committed_bytes -= reservation.committed();
            self.stats.allocations = self.entries.len();
            return Ok(span);
        }
        let base = self.containing(span)?;
        let indices = Self::page_indices(base, span);
        let reservation = self.entries.get_mut(&base).expect("validated reservation");
        let previous = reservation.pages[indices.clone()]
            .iter()
            .filter(|p| p.is_some())
            .count() as u64
            * PAGE;
        for page in indices {
            let start = page * PAGE as usize;
            reservation.data[start..start + PAGE as usize].fill(0);
            reservation.pages[page] = None;
        }
        self.stats.committed_bytes -= previous;
        Ok(span)
    }

    pub(crate) fn protect(&mut self, address: u64, size: u64, protection: u32) -> VResult<u32> {
        supported_protect(protection)?;
        let span = page_span(address, size)?.arena()?;
        let base = self.containing(span)?;
        let indices = Self::page_indices(base, span);
        let reservation = self.entries.get_mut(&base).expect("validated reservation");
        let pages = &mut reservation.pages[indices];
        if pages.iter().any(Option::is_none) {
            return Err(VmError::InvalidAddress);
        }
        let old = pages[0].expect("validated committed page");
        pages.fill(Some(protection));
        Ok(old)
    }

    pub(crate) fn query(&self, address: u64) -> VResult<Query> {
        if !in_arena(address) {
            return Err(VmError::InvalidAddress);
        }
        let page = down(address, PAGE);
        if let Some((&base, reservation)) = self.entries.range(..=page).next_back() {
            if page < base + reservation.size() {
                let index = ((page - base) / PAGE) as usize;
                let attribute = reservation.pages[index];
                let run = reservation.pages[index..]
                    .iter()
                    .take_while(|&&p| p == attribute)
                    .count();
                return Ok(Query {
                    base: page,
                    allocation_base: base,
                    allocation_protect: reservation.initial_protect,
                    region_size: run as u64 * PAGE,
                    state: if attribute.is_some() {
                        MEM_COMMIT
                    } else {
                        MEM_RESERVE
                    },
                    protect: attribute.unwrap_or(0),
                    kind: MEM_PRIVATE,
                });
            }
        }
        let next = self
            .entries
            .range(page..)
            .next()
            .map_or(END, |(&base, _)| base);
        // Native free-region allocation fields are undefined. The guest
        // profile returns deterministic zero instead of exposing any host data.
        Ok(Query {
            base: page,
            allocation_base: 0,
            allocation_protect: 0,
            region_size: next - page,
            state: MEM_FREE,
            protect: 0,
            kind: 0,
        })
    }

    /// Validate the entire byte range and every touched page, within a
    /// single reservation. A zero-length access still requires an address
    /// in an accessible committed page; we do not admit one-past-end pointers.
    fn access(&self, address: u64, n: usize, write: bool) -> Res<(u64, Range<usize>)> {
        let length = u64::try_from(n).map_err(|_| "guest virtual memory access length overflow")?;
        let span = page_span(address, length.max(1)).map_err(|e| e.to_string())?;
        let base = self.containing(span).map_err(|e| e.to_string())?;
        let indices = Self::page_indices(base, span);
        let allowed = |p: &Option<u32>| {
            if write {
                *p == Some(PAGE_READWRITE)
            } else {
                matches!(p, Some(PAGE_READONLY | PAGE_READWRITE))
            }
        };
        if !self.entries[&base].pages[indices].iter().all(allowed) {
            return Err(format!(
                "guest virtual memory {} access fault",
                if write { "write" } else { "read" }
            ));
        }
        let offset = (address - base) as usize;
        Ok((base, offset..offset + n))
    }

    pub(crate) fn bytes(&self, address: u64, n: usize) -> Res<&[u8]> {
        let (base, range) = self.access(address, n, false)?;
        Ok(&self.entries[&base].data[range])
    }

    pub(crate) fn validate_write(&self, address: u64, n: usize) -> Res<()> {
        self.access(address, n, true).map(|_| ())
    }

    pub(crate) fn put(&mut self, address: u64, data: &[u8]) -> Res<()> {
        let (base, range) = self.access(address, data.len(), true)?;
        self.entries
            .get_mut(&base)
            .expect("validated reservation")
            .data[range]
            .copy_from_slice(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allocate(arena: &mut Arena, address: u64, size: u64, flags: u32, protect: u32) -> Span {
        arena.allocate(address, size, flags, protect).unwrap()
    }

    #[test]
    fn reserve_commit_decommit_release_accounting_and_reuse() {
        let mut arena = Arena::default();
        assert_eq!(arena.stats(), VmStats::default());
        let allocation = allocate(&mut arena, 0, 3 * PAGE, MEM_RESERVE, PAGE_READWRITE);
        assert_eq!(
            allocation,
            Span {
                base: BASE,
                size: 3 * PAGE
            }
        );
        assert_eq!(
            arena.stats(),
            VmStats {
                reserved_bytes: 3 * PAGE,
                committed_bytes: 0,
                allocations: 1,
                peak_reserved_bytes: 3 * PAGE,
                peak_committed_bytes: 0,
            }
        );
        assert!(arena.bytes(BASE, 1).is_err());
        assert!(arena.put(BASE, &[1]).is_err());
        let committed = allocate(&mut arena, BASE + PAGE - 1, 2, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(
            committed,
            Span {
                base: BASE,
                size: 2 * PAGE
            }
        );
        assert_eq!(arena.stats().committed_bytes, 2 * PAGE);
        arena.put(BASE + PAGE - 1, &[0xab, 0xcd]).unwrap();
        assert_eq!(arena.bytes(BASE + PAGE - 1, 2).unwrap(), [0xab, 0xcd]);
        // Recommit preserves contents and does not charge again.
        assert_eq!(
            allocate(&mut arena, BASE + PAGE, 1, MEM_COMMIT, PAGE_READWRITE).base,
            BASE + PAGE
        );
        assert_eq!(arena.bytes(BASE + PAGE, 1).unwrap(), [0xcd]);
        assert_eq!(arena.stats().committed_bytes, 2 * PAGE);
        assert_eq!(
            arena
                .free_extent(BASE + PAGE + 17, 1, MEM_DECOMMIT)
                .unwrap(),
            Span {
                base: BASE + PAGE,
                size: PAGE
            }
        );
        assert_eq!(arena.stats().committed_bytes, 2 * PAGE);
        arena.free(BASE + PAGE + 17, 1, MEM_DECOMMIT).unwrap();
        assert_eq!(arena.stats().committed_bytes, PAGE);
        assert!(arena.bytes(BASE + PAGE, 1).is_err());
        assert!(arena.bytes(BASE + PAGE - 1, 2).is_err());
        allocate(&mut arena, BASE + PAGE, PAGE, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(
            arena.bytes(BASE + PAGE, PAGE as usize).unwrap(),
            vec![0; PAGE as usize]
        );
        assert_eq!(arena.bytes(BASE + PAGE - 1, 1).unwrap(), [0xab]);
        arena.free(BASE, 0, MEM_DECOMMIT).unwrap();
        assert_eq!(arena.stats().committed_bytes, 0);
        assert_eq!(arena.stats().reserved_bytes, 3 * PAGE);
        arena.free(BASE, 0, MEM_RELEASE).unwrap();
        assert_eq!(
            arena.stats(),
            VmStats {
                reserved_bytes: 0,
                committed_bytes: 0,
                allocations: 0,
                peak_reserved_bytes: 3 * PAGE,
                peak_committed_bytes: 2 * PAGE,
            }
        );
        assert_eq!(arena.query(BASE).unwrap().state, MEM_FREE);
        let reused = allocate(&mut arena, 0, PAGE, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(reused.base, BASE);
        assert_eq!(
            arena.bytes(BASE, PAGE as usize).unwrap(),
            vec![0; PAGE as usize]
        );
        arena.free(reused.base, 0, MEM_RELEASE).unwrap();
        assert_eq!(arena.stats().allocations, 0);
        assert_eq!(arena.stats().peak_committed_bytes, 2 * PAGE);
    }

    #[test]
    fn cross_page_permissions_and_failed_write_do_not_partially_mutate() {
        let mut arena = Arena::default();
        let a = allocate(
            &mut arena,
            0,
            3 * PAGE,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert_eq!(
            arena.protect(a.base + PAGE, PAGE, PAGE_READONLY),
            Ok(PAGE_READWRITE)
        );
        let crossing = a.base + PAGE - 1;
        arena.put(crossing, &[0x55]).unwrap();
        assert!(arena.put(crossing, &[0x33, 0x44]).is_err());
        assert_eq!(arena.bytes(crossing, 2).unwrap(), [0x55, 0]);
        assert!(arena.validate_write(crossing, 2).is_err());
        // Old protection is that of the first page even for mixed pages.
        assert_eq!(
            arena.protect(crossing, 2, PAGE_NOACCESS),
            Ok(PAGE_READWRITE)
        );
        assert!(arena.bytes(a.base, 1).is_err());
        assert!(arena.bytes(a.base + PAGE, 1).is_err());
        assert_eq!(
            arena.protect(a.base, 2 * PAGE, PAGE_READWRITE),
            Ok(PAGE_NOACCESS)
        );
        assert_eq!(arena.bytes(crossing, 2).unwrap(), [0x55, 0]);
        arena.put(crossing, &[3, 4]).unwrap();
        assert_eq!(arena.bytes(crossing, 2).unwrap(), [3, 4]);
        arena.free(a.base + 2 * PAGE, PAGE, MEM_DECOMMIT).unwrap();
        // Protect spanning committed and uncommitted cannot partially apply.
        assert_eq!(
            arena.protect(a.base + PAGE, 2 * PAGE, PAGE_NOACCESS),
            Err(VmError::InvalidAddress)
        );
        assert_eq!(arena.query(a.base + PAGE).unwrap().protect, PAGE_READWRITE);
    }

    #[test]
    fn requested_address_rounding_and_queries_match_profile() {
        let mut arena = Arena::default();
        let a = allocate(
            &mut arena,
            BASE + GRANULARITY + PAGE + 1,
            PAGE,
            MEM_RESERVE,
            PAGE_READONLY,
        );
        assert_eq!(
            a,
            Span {
                base: BASE + GRANULARITY,
                size: 3 * PAGE
            }
        );
        let free = arena.query(BASE + 123).unwrap();
        assert_eq!(free.base, BASE);
        assert_eq!(free.region_size, GRANULARITY);
        assert_eq!(free.state, MEM_FREE);
        let q = arena.query(a.base + PAGE + 9).unwrap();
        assert_eq!(
            q,
            Query {
                base: a.base + PAGE,
                allocation_base: a.base,
                allocation_protect: PAGE_READONLY,
                region_size: 2 * PAGE,
                state: MEM_RESERVE,
                protect: 0,
                kind: MEM_PRIVATE
            }
        );
        let b = allocate(&mut arena, a.base + PAGE + 1, 1, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(
            b,
            Span {
                base: a.base + PAGE,
                size: PAGE
            }
        );
        let q = arena.query(b.base + 2).unwrap();
        assert_eq!(
            q,
            Query {
                base: b.base,
                allocation_base: a.base,
                allocation_protect: PAGE_READONLY,
                region_size: PAGE,
                state: MEM_COMMIT,
                protect: PAGE_READWRITE,
                kind: MEM_PRIVATE
            }
        );
        let tail = arena.query(a.base + 3 * PAGE).unwrap();
        assert_eq!(tail.state, MEM_FREE);
        assert_eq!(tail.region_size, END - (a.base + 3 * PAGE));
        // First-fit places null requests into the earliest granularity gap.
        let first = allocate(&mut arena, 0, PAGE, MEM_RESERVE, PAGE_NOACCESS);
        assert_eq!(first.base, BASE);
        let next = allocate(&mut arena, 0, PAGE, MEM_RESERVE, PAGE_NOACCESS);
        assert_eq!(next.base, BASE + 2 * GRANULARITY);
    }

    #[test]
    fn adjacent_allocations_never_form_one_access_or_query_range() {
        let mut arena = Arena::default();
        let a = allocate(
            &mut arena,
            BASE,
            GRANULARITY,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
        let b = allocate(
            &mut arena,
            BASE + GRANULARITY,
            GRANULARITY,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
        assert_eq!(a.base + a.size, b.base);
        assert_eq!(arena.query(a.base).unwrap().region_size, GRANULARITY);
        let at = b.base - 1;
        assert!(arena.bytes(at, 2).is_err());
        assert!(arena.put(at, &[7, 8]).is_err());
        assert_eq!(arena.bytes(at, 1).unwrap(), [0]);
        assert_eq!(arena.bytes(b.base, 1).unwrap(), [0]);
        assert_eq!(
            arena.protect(at, 2, PAGE_READONLY),
            Err(VmError::InvalidAddress)
        );
        assert_eq!(
            arena.free(at, 2, MEM_DECOMMIT),
            Err(VmError::InvalidAddress)
        );
        assert_eq!(
            arena.allocate(at, 2, MEM_COMMIT, PAGE_READWRITE),
            Err(VmError::InvalidAddress)
        );
        assert_eq!(arena.stats().committed_bytes, 2 * GRANULARITY);
    }

    #[test]
    fn invalid_operations_transactional_and_executable_permissions_unsupported() {
        let mut arena = Arena::default();
        let a = allocate(
            &mut arena,
            0,
            2 * PAGE,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
        arena.put(a.base, &[0x11]).unwrap();
        let before = arena.stats();
        assert_eq!(
            arena.allocate(a.base, PAGE, MEM_RESERVE, PAGE_READWRITE),
            Err(VmError::InvalidAddress)
        );
        assert!(matches!(
            arena.allocate(a.base, 2 * PAGE, MEM_COMMIT, PAGE_READONLY),
            Err(VmError::Unsupported(_))
        ));
        assert_eq!(
            arena.free(a.base, 1, MEM_RELEASE),
            Err(VmError::InvalidParameter)
        );
        assert_eq!(
            arena.free(a.base + PAGE, 0, MEM_RELEASE),
            Err(VmError::InvalidAddress)
        );
        assert_eq!(
            arena.free(a.base + PAGE, 0, MEM_DECOMMIT),
            Err(VmError::InvalidAddress)
        );
        for protection in [0x10, 0x20, 0x40, 0x80, 0x104] {
            assert!(matches!(
                arena.protect(a.base, 1, protection),
                Err(VmError::Unsupported(_))
            ));
            assert!(matches!(
                arena.allocate(0, 1, MEM_RESERVE, protection),
                Err(VmError::Unsupported(_))
            ));
        }
        assert!(matches!(
            arena.allocate(0, 1, 0x80000, PAGE_READWRITE),
            Err(VmError::Unsupported(_))
        ));
        assert_eq!(arena.stats(), before);
        assert_eq!(arena.bytes(a.base, 1).unwrap(), [0x11]);
        assert_eq!(arena.query(a.base).unwrap().protect, PAGE_READWRITE);
        assert!(arena.bytes(a.base, usize::MAX).is_err());
        assert!(arena.validate_write(a.base, usize::MAX).is_err());
        assert_eq!(
            arena.allocate(0, 0, MEM_RESERVE, PAGE_READWRITE),
            Err(VmError::InvalidParameter)
        );
        assert!(page_span(u64::MAX - 3, 5).is_err());
        assert!(page_span(u64::MAX - 3, 1).is_err());
        assert!(!in_arena(BASE - 1));
        assert!(!in_arena(END));
        assert_eq!(arena.query(END), Err(VmError::InvalidAddress));
        assert_eq!(
            arena.allocate(END, PAGE, MEM_RESERVE, PAGE_READWRITE),
            Err(VmError::InvalidAddress)
        );
        assert_eq!(VmError::InvalidParameter.win32_code(), Some(87));
        assert_eq!(VmError::InvalidAddress.win32_code(), Some(487));
        assert_eq!(VmError::NoMemory.win32_code(), Some(8));
    }

    #[test]
    fn reservation_commit_and_count_budgets_are_simultaneous() {
        let mut arena = Arena::default();
        let whole = allocate(&mut arena, 0, MAX_RESERVED, MEM_RESERVE, PAGE_READWRITE);
        assert_eq!(whole.size, MAX_RESERVED);
        assert_eq!(
            arena.allocate(0, 1, MEM_RESERVE, PAGE_READWRITE),
            Err(VmError::NoMemory)
        );
        allocate(
            &mut arena,
            whole.base,
            MAX_COMMITTED,
            MEM_COMMIT,
            PAGE_READWRITE,
        );
        assert_eq!(arena.stats().committed_bytes, MAX_COMMITTED);
        let before = arena.stats();
        assert_eq!(
            arena.allocate(whole.base + MAX_COMMITTED, PAGE, MEM_COMMIT, PAGE_READWRITE),
            Err(VmError::NoMemory)
        );
        assert_eq!(arena.stats(), before);
        arena.free(whole.base, PAGE, MEM_DECOMMIT).unwrap();
        allocate(
            &mut arena,
            whole.base + MAX_COMMITTED,
            PAGE,
            MEM_COMMIT,
            PAGE_READWRITE,
        );
        assert_eq!(arena.stats().committed_bytes, MAX_COMMITTED);
        arena.free(whole.base, 0, MEM_RELEASE).unwrap();
        assert_eq!(
            arena.stats(),
            VmStats {
                reserved_bytes: 0,
                committed_bytes: 0,
                allocations: 0,
                peak_reserved_bytes: MAX_RESERVED,
                peak_committed_bytes: MAX_COMMITTED
            }
        );
        for i in 0..MAX_ALLOCATIONS {
            assert_eq!(
                allocate(&mut arena, 0, 1, MEM_RESERVE, PAGE_READWRITE).base,
                BASE + i as u64 * GRANULARITY
            );
        }
        assert_eq!(
            arena.allocate(0, 1, MEM_RESERVE, PAGE_READWRITE),
            Err(VmError::NoMemory)
        );
        arena.free(BASE, 0, MEM_RELEASE).unwrap();
        assert_eq!(
            allocate(&mut arena, 0, 1, MEM_RESERVE, PAGE_READWRITE).base,
            BASE
        );
        assert_eq!(arena.stats().allocations, MAX_ALLOCATIONS);
    }
}
