//! Bounded in-memory loader for classic Windows ARM64 executables.
//! File offsets and RVAs index separate byte slices. No host executable pages.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

type Result<T> = std::result::Result<T, String>;

const MAX_FILE: usize = 32 << 20;
const MAX_IMAGE: usize = 64 << 20;
const MAX_IMPORTS: usize = 4096;
const MAX_EXPORTS: usize = 16384;
const MAX_RELOCS: usize = 65536;
const LIMIT: u64 = 0x7000_0000_0000;

#[derive(Debug)]
pub struct Image {
    pub base: u64,
    /// Guest virtual address.
    pub entry: u64,
    pub bytes: Vec<u8>,
    /// Validated file-backed PE SizeOfHeaders; map read-only/NX.
    pub header_size: usize,
    pub imports: Vec<Import>,
    /// Validated but deliberately unbound delay descriptors.
    pub delay_imports: Vec<DelayDescriptor>,
    pub sections: Vec<Section>,
    pub exports: BTreeMap<String, Export>,
    pub tls: Option<Tls>,
    /// Optional bounded, read-only stack-capture table. Unsupported
    /// ancillary unwind metadata grants no runtime unwind capability.
    pub(crate) unwind: UnwindInfo,
}

#[derive(Debug)]
pub(crate) enum UnwindInfo {
    Absent,
    Canonical(crate::unwind::Table),
    Unsupported(String),
}
impl UnwindInfo {
    fn summary(&self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Canonical(table) => {
                let full = table
                    .frames()
                    .iter()
                    .filter(|f| f.source == crate::unwind::FrameSource::FullXdata)
                    .count();
                if full == 0 {
                    Some(format!("packed stack-capture profile: {} verified canonical records ({} chained, 0 unchained; diagnostic only)",table.len(),table.len()))
                } else {
                    Some(format!("canonical stack-capture profile: {} verified canonical records ({} packed, {} full xdata; {} distinct full records; diagnostic only)",table.len(),table.len()-full,full,table.metadata_extents().len()))
                }
            }
            Self::Unsupported(reason) => Some(format!("stack capture unsupported: {reason}")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DelayDescriptor {
    pub dll: String,
    /// Writable module-handle slot RVA, initially zero.
    pub hmod: usize,
    /// Optional all-zero reserved bound-IAT RVA; never used as a target.
    pub bound_iat: Option<usize>,
    pub imports: Vec<Import>,
    /// RVA of each initial immutable guest thunk, in IAT order.
    pub thunk_rvas: Vec<usize>,
}

/// Validated static TLS recipe. Guest VAs are never host pointers.
#[derive(Debug, Clone)]
pub struct Tls {
    pub template: Vec<u8>,
    pub zero_fill: usize,
    pub index: u64,
    pub callbacks: Vec<u64>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Export {
    /// Absolute guest address, possibly of data.
    Address(u64),
    /// Original module.symbol or module.#ordinal string.
    Forward(String),
}

/// Dependency inspection cannot supply an executable image to the interpreter.
#[derive(Debug)]
pub struct Metadata {
    pub process_attach: bool,
    /// Count before delay-load imports are appended to the metadata list.
    pub eager_imports: usize,
    pub machine: u16,
    pub dll: bool,
    pub imports: Vec<Import>,
    pub exports: BTreeMap<String, Export>,
    pub unsupported: Vec<String>,
    /// Read-only summary; never authorizes loading or applying records.
    pub load_config: Option<LoadConfigSummary>,
    /// Diagnostic of the delay-table layout at preferred base only.
    pub delay_layout: Option<DelayLayoutSummary>,
    /// Read-only diagnostic; does not authorize exception handling or
    /// executable admission of a protected/hybrid image.
    pub unwind_summary: Option<String>,
}

#[derive(Debug)]
pub enum DelayLayoutSummary {
    Accepted {
        descriptors: usize,
        imports: usize,
    },
    AcceptedReserved {
        descriptors: usize,
        imports: usize,
        reserved_tables: usize,
        shared_slots: usize,
    },
    Rejected(String),
}
impl DelayLayoutSummary {
    pub fn report_line(&self) -> String {
        match self {
            Self::Accepted { descriptors, imports } => format!(
                "delay layout: preferred-base bounded table profile accepted ({descriptors} DLL descriptors, {imports} imports); guest helper/runtime unverified"
            ),
            Self::AcceptedReserved { descriptors, imports, reserved_tables, shared_slots } => format!(
                "delay layout: preferred-base bounded table profile accepted ({descriptors} DLL descriptors, {imports} imports); reserved bound-IAT zero-table compatible ({reserved_tables} tables, {shared_slots} shared zero-slot references); guest helper/runtime unverified"
            ),
            Self::Rejected(reason) => format!("delay layout: unsupported by bounded execution profile ({reason})"),
        }
    }
}

#[derive(Debug, Default)]
pub struct LoadConfigSummary {
    pub directory_size: usize,
    pub declared_size: Option<usize>,
    pub inspected_size: usize,
    pub guard_flags: Option<u32>,
    pub security_cookie_present: bool,
    pub guard_cf_table_present: bool,
    pub guard_cf_count: Option<u64>,
    pub guard_iat_count: Option<u64>,
    pub guard_long_jump_count: Option<u64>,
    pub guard_eh_table_present: bool,
    pub guard_eh_count: Option<u64>,
    pub chpe_pointer_present: bool,
    pub dynamic_relocations_present: bool,
    pub chpe: Option<ChpeSummary>,
    pub dynamic_relocations: Option<DynamicRelocSummary>,
    /// Invalid, truncated or unrecognized nested metadata; the rest of the
    /// dependency inventory is still useful and remains non-executable.
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub struct ChpeSummary {
    pub version: usize,
    pub code_map_count: Option<usize>,
    pub entry_range_count: Option<usize>,
    pub redirection_count: Option<usize>,
}

#[derive(Debug)]
pub struct DynamicRelocSummary {
    pub version: usize,
    pub payload_size: usize,
    /// Number of structurally bounded records per numeric symbol kind.
    /// No fixup payload or target is interpreted.
    pub record_kinds: BTreeMap<u64, usize>,
    pub records_complete: bool,
    /// Structurally decoded ARM64X v1 symbol-6 payloads only. Other kinds
    /// remain opaque, and none of these summaries authorizes application.
    pub arm64x_v1_payloads: Vec<crate::dvrt::FixupSummary>,
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Executable,
    Dll,
    DllAttach,
    Inspect,
}

struct Parsed {
    image: Image,
    machine: u16,
    dll: bool,
    unsupported: Vec<String>,
    eager_imports: usize,
    load_config: Option<LoadConfigSummary>,
    delay_layout: Option<DelayLayoutSummary>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Import {
    pub dll: String,
    pub name: String,
    /// Index of an eight-byte slot in Image.bytes; eager imports are patched
    /// before execution, delay imports retain their original thunk VA.
    pub iat: usize,
}

#[derive(Debug, Clone)]
pub struct Section {
    pub rva: usize,
    pub size: usize,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

fn span(data: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    data.get(start..)
        .and_then(|s| s.get(..len))
        .ok_or_else(|| format!("PE range outside input at {start:#x} (length {len:#x})"))
}

fn u16_at(data: &[u8], start: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        span(data, start, 2)?.try_into().unwrap(),
    ))
}

fn u32_at(data: &[u8], start: usize) -> Result<usize> {
    Ok(u32::from_le_bytes(span(data, start, 4)?.try_into().unwrap()) as usize)
}

fn u64_at(data: &[u8], start: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        span(data, start, 8)?.try_into().unwrap(),
    ))
}

fn overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    !a.is_empty() && !b.is_empty() && a.start < b.end && b.start < a.end
}

// Only file-backed bytes of a single section may supply loader metadata.
// Never accept an implicit zero terminator from the gap between sections.
struct Mapping {
    section: Section,
    raw: Range<usize>,
}

impl Mapping {
    fn backed_end(&self) -> usize {
        self.section.rva + self.section.size.min(self.raw.len())
    }
}

fn containing(maps: &[Mapping], start: usize, len: usize) -> Result<&Mapping> {
    maps.iter()
        .find(|m| {
            let rva = m.section.rva;
            let end = m.backed_end();
            rva <= start && start <= end && len <= end - start
        })
        .ok_or_else(|| format!("unbacked PE range at RVA {start:#x} (length {len:#x})"))
}

fn check_base(addr: u64, len: usize) -> Result<()> {
    if addr < 0x10000 || addr & 0xffff != 0 || addr > LIMIT - len as u64 {
        return Err(format!("unsupported image base {addr:#x} or image extent"));
    }
    Ok(())
}

/// Map the executable at its preferred guest address or a supplied guest base.
pub fn load(file: &[u8], base: Option<u64>) -> Result<Image> {
    Ok(parse(file, base, Mode::Executable)?.image)
}

/// Map only DLLs which need no DllMain invocation. Entry is always zero.
pub fn load_dll(file: &[u8], base: Option<u64>) -> Result<Image> {
    Ok(parse(file, base, Mode::Dll)?.image)
}

/// Map a static dependency including a nonzero process-attach entry. No code is
/// called here. Bounded static TLS and standard unbound delay tables are supported;
/// hybrid/load-configuration features still fail closed.
pub(crate) fn load_dll_for_attach(file: &[u8], base: Option<u64>) -> Result<Image> {
    Ok(parse(file, base, Mode::DllAttach)?.image)
}

/// Return a non-executable dependency report for a structurally valid PE32+.
pub fn metadata(file: &[u8]) -> Result<Metadata> {
    let Parsed {
        image,
        machine,
        dll,
        unsupported,
        eager_imports,
        load_config,
        delay_layout,
    } = parse(file, None, Mode::Inspect)?;
    Ok(Metadata {
        process_attach: dll && image.entry != 0,
        eager_imports,
        machine,
        dll,
        imports: image.imports,
        exports: image.exports,
        unsupported,
        load_config,
        delay_layout,
        unwind_summary: image.unwind.summary(),
    })
}

fn parse(file: &[u8], base: Option<u64>, mode: Mode) -> Result<Parsed> {
    let inspect = mode == Mode::Inspect;
    let mut unsupported = Vec::new();
    let mut feature = |message: String| -> Result<()> {
        if !inspect {
            return Err(message);
        }
        unsupported.push(message);
        Ok(())
    };
    if file.len() > MAX_FILE {
        return Err("PE file exceeds 32 MiB".into());
    }
    if span(file, 0, 2)? != b"MZ" {
        return Err("missing MZ signature".into());
    }
    let pe = u32_at(file, 0x3c)?;
    if pe < 64 || span(file, pe, 4)? != b"PE\0\0" {
        return Err("invalid PE signature or offset".into());
    }
    let machine = u16_at(file, pe + 4)?;
    match machine {
        0xaa64 => (),
        0xa641 | 0xa64e => feature("ARM64EC and ARM64X are unsupported".into())?,
        machine => feature(format!("expected ARM64, got PE machine {machine:#06x}"))?,
    }
    let count = u16_at(file, pe + 6)? as usize;
    let opt_len = u16_at(file, pe + 20)? as usize;
    let flags = u16_at(file, pe + 22)?;
    if !(1..=96).contains(&count) {
        return Err("invalid PE section count".into());
    }
    let dll = flags & 0x2000 != 0;
    if flags & 2 == 0 {
        return Err("missing IMAGE_FILE_EXECUTABLE_IMAGE".into());
    }
    if flags & 0x1000 != 0 {
        feature("system images unsupported".into())?;
    }
    if !inspect && dll != matches!(mode, Mode::Dll | Mode::DllAttach) {
        return Err(if dll {
            "DLL cannot be used as the main executable"
        } else {
            "expected DLL image"
        }
        .into());
    }

    let opt = span(file, pe + 24, opt_len)?;
    if opt.len() < 112 || u16_at(opt, 0)? != 0x20b {
        return Err("expected a PE32+ optional header".into());
    }
    if !matches!(u16_at(opt, 68)?, 2 | 3) {
        feature("expected Windows GUI or console subsystem".into())?;
    }
    let entry = u32_at(opt, 16)?;
    if mode == Mode::Dll && entry != 0 {
        feature("unsupported DLL initializer (DllMain)".into())?;
    }
    let preferred = u64_at(opt, 24)?;
    let base = base.unwrap_or(preferred);
    let sa = u32_at(opt, 32)?;
    let fa = u32_at(opt, 36)?;
    if !sa.is_power_of_two()
        || sa < 4096
        || sa < fa
        || !fa.is_power_of_two()
        || !(512..=65536).contains(&fa)
    {
        return Err("unsupported PE section or file alignment".into());
    }
    let len = u32_at(opt, 56)?;
    let headers = u32_at(opt, 60)?;
    let table = pe + 24 + opt_len;
    if len > MAX_IMAGE
        || len % sa != 0
        || headers < table + count * 40
        || headers > len
        || headers > file.len()
        || headers % fa != 0
    {
        return Err("invalid PE headers or image size (limit 64 MiB)".into());
    }
    if let Err(e) = check_base(preferred, len) {
        feature(e)?;
    }
    if base != preferred {
        check_base(base, len)?;
    }
    base.checked_add(len as u64)
        .ok_or("PE image address overflow")?;

    let ndir = u32_at(opt, 108)?;
    if ndir > 16 || 112 + ndir * 8 > opt.len() {
        return Err("invalid PE data directory count".into());
    }
    let mut dirs: [Range<usize>; 16] = std::array::from_fn(|_| 0..0);
    for (i, directory) in dirs.iter_mut().take(ndir).enumerate() {
        let rva = u32_at(opt, 112 + i * 8)?;
        let size = u32_at(opt, 116 + i * 8)?;
        if (rva, size) == (0, 0) {
            continue;
        }
        // A hybrid PE can have a classic ARM64 header. Reject all load
        // configurations until dynamic relocations and CHPE are understood.
        let category = match i {
            7 | 8 | 15 => Some("reserved or global pointer directory"),
            9 if inspect || mode == Mode::Dll => Some("TLS"),
            10 => Some(if inspect {
                "load configuration"
            } else {
                "load configuration (including ARM64X/CHPE)"
            }),
            11 => Some("bound imports"),
            13 if inspect => Some("delay imports"),
            14 => Some("CLR"),
            _ => None,
        };
        if let Some(name) = category {
            feature(format!("unsupported PE feature: {name}"))?;
        }
        // The certificate table uses file offsets, unlike all other directories.
        let extent = if i == 4 { file.len() } else { len };
        if rva == 0 || size == 0 || rva > extent || size > extent - rva {
            return Err(format!("invalid PE data directory {i}"));
        }
        *directory = rva..rva + size;
    }

    // The constrained TLS startup path does not yet implement exception
    // dispatch or unwind during initialization. Do not admit an image that
    // declares an exception table into this new path.
    if !inspect && !dirs[9].is_empty() && !dirs[3].is_empty() {
        return Err("TLS with exception/unwind metadata unsupported".into());
    }

    let mut maps: Vec<Mapping> = Vec::with_capacity(count);
    let mut next = headers;
    for header in file[table..table + count * 40].chunks_exact(40) {
        let rva = u32_at(header, 12)?;
        let raw_size = u32_at(header, 16)?;
        let raw_start = u32_at(header, 20)?;
        let size = match u32_at(header, 8)? {
            0 => raw_size,
            v => v,
        };
        if rva < next || rva % sa != 0 || size == 0 || rva > len || size > len - rva {
            return Err(format!("invalid or overlapping PE section at RVA {rva:#x}"));
        }
        next = rva + size;
        if raw_size != 0 && (raw_start < headers || raw_start % fa != 0 || raw_size % fa != 0) {
            return Err("invalid PE raw section alignment or offset".into());
        }
        span(file, raw_start, raw_size)?;
        let raw = raw_start..raw_start + raw_size;
        if maps.iter().any(|m| overlap(&raw, &m.raw)) {
            return Err("overlapping PE raw sections".into());
        }
        let attrs = u32_at(header, 36)?;
        let section = Section {
            rva,
            size,
            read: attrs & 0x4000_0000 != 0,
            write: attrs & 0x8000_0000 != 0,
            execute: attrs & 0x2000_0000 != 0,
        };
        if section.write && section.execute {
            feature("writable executable PE sections are unsupported".into())?;
        }
        maps.push(Mapping { section, raw });
    }
    if !inspect
        && (!dll || entry != 0)
        && (entry & 3 != 0 || !containing(&maps, entry, 4)?.section.execute)
    {
        return Err("invalid ARM64 executable entry".into());
    }
    for (i, d) in dirs.iter().enumerate() {
        if i != 4 && !d.is_empty() {
            containing(&maps, d.start, d.len())?;
        }
    }
    let mut bytes = vec![0; len];
    bytes[..headers].copy_from_slice(&file[..headers]);
    for m in &maps {
        let size = m.section.size.min(m.raw.len());
        let start = m.section.rva;
        bytes[start..start + size].copy_from_slice(&file[m.raw.start..m.raw.start + size]);
    }
    if base != preferred && (flags & 1 != 0 || dirs[5].is_empty()) {
        return Err("image cannot move without base relocations".into());
    }
    let mut protected: Vec<Range<usize>> = if !inspect && !dirs[13].is_empty() {
        dirs.iter()
            .enumerate()
            .filter(|(i, d)| *i != 4 && *i != 13 && !d.is_empty())
            .map(|(_, d)| d.clone())
            .collect()
    } else {
        Vec::new()
    };
    let track_import_ranges = !inspect && !dirs[13].is_empty();
    let mut imports = read_imports(
        &bytes,
        &maps,
        &dirs[1],
        &dirs[12],
        if inspect {
            Binding::Inspect
        } else {
            Binding::Load
        },
        track_import_ranges.then_some(&mut protected),
    )?;
    let eager_imports = imports.len();
    let exports = read_exports(
        &bytes,
        &maps,
        &dirs[0],
        base,
        track_import_ranges.then_some(&mut protected),
    )?;
    let (delay_imports, delay_ranges) = if track_import_ranges {
        read_delay_imports(
            &bytes,
            &maps,
            &dirs[13],
            preferred,
            &protected,
            imports.len(),
        )?
    } else {
        (Vec::new(), Vec::new())
    };
    let delay_layout = if inspect && !dirs[13].is_empty() {
        let check = (|| -> Result<DelayLayoutSummary> {
            let mut ranges: Vec<_> = dirs
                .iter()
                .enumerate()
                .filter(|(i, range)| *i != 4 && *i != 13 && !range.is_empty())
                .map(|(_, range)| range.clone())
                .collect();
            read_imports(
                &bytes,
                &maps,
                &dirs[1],
                &dirs[12],
                Binding::Inspect,
                Some(&mut ranges),
            )?;
            read_exports(&bytes, &maps, &dirs[0], preferred, Some(&mut ranges))?;
            let (descriptors, delay_ranges) =
                read_delay_imports(&bytes, &maps, &dirs[13], preferred, &ranges, eager_imports)?;
            let reserved_tables = descriptors.iter().filter(|d| d.bound_iat.is_some()).count();
            let mut seen_bound_slots = BTreeSet::new();
            let mut shared_slots = 0;
            // Count only already-validated immutable reservation references.
            for d in &descriptors {
                if let Some(bound) = d.bound_iat {
                    for i in 0..=d.imports.len() {
                        if !seen_bound_slots.insert(bound + i * 8) {
                            shared_slots += 1;
                        }
                    }
                }
            }
            // A reserved table may not share TLS template/index/array
            // storage. Report this as a bounded-profile diagnostic, not a
            // claim that the complete image can execute.
            if reserved_tables != 0 && !dirs[9].is_empty() {
                read_tls(&bytes, &maps, &dirs[9], preferred, &imports, &delay_ranges).map_err(
                    |e| format!("reserved bound-IAT/TLS disjoint layout not verified: {e}"),
                )?;
            }
            let imports = descriptors.iter().map(|d| d.imports.len()).sum();
            let descriptors = descriptors.len();
            Ok(if reserved_tables == 0 {
                DelayLayoutSummary::Accepted {
                    imports,
                    descriptors,
                }
            } else {
                DelayLayoutSummary::AcceptedReserved {
                    imports,
                    descriptors,
                    reserved_tables,
                    shared_slots,
                }
            })
        })();
        Some(check.unwrap_or_else(DelayLayoutSummary::Rejected))
    } else {
        None
    };
    if inspect {
        describe_features(&bytes, &maps, &dirs, &mut imports, &mut unsupported)?;
    } else {
        relocate(&mut bytes, &maps, &dirs[5], base.wrapping_sub(preferred))?;
        if track_import_ranges {
            let (rebased, ranges) =
                read_delay_imports(&bytes, &maps, &dirs[13], base, &protected, imports.len())?;
            if rebased != delay_imports || ranges != delay_ranges {
                return Err(
                    "delay imports changed metadata or thunk RVAs during relocation".into(),
                );
            }
        }
    }
    let load_config = if inspect && !dirs[10].is_empty() {
        Some(summarize_load_config(&bytes, &maps, &dirs[10], base))
    } else {
        None
    };
    let tls = if inspect || dirs[9].is_empty() {
        None
    } else {
        Some(read_tls(
            &bytes,
            &maps,
            &dirs[9],
            base,
            &imports,
            &delay_ranges,
        )?)
    };
    let unwind = read_unwind_profile(file, &bytes, &maps, &dirs, machine, &imports, &delay_ranges);
    let image = Image {
        base,
        entry: if entry == 0 { 0 } else { base + entry as u64 },
        bytes,
        header_size: headers,
        imports,
        delay_imports,
        exports,
        tls,
        unwind,
        sections: maps.into_iter().map(|m| m.section).collect(),
    };
    Ok(Parsed {
        image,
        machine,
        dll,
        unsupported,
        eager_imports,
        load_config,
        delay_layout,
    })
}

/// Derive a read-only diagnostic table from immutable file-backed
/// metadata and code. Existing loader admission is unchanged: a
/// protected/hybrid execution request still fails earlier, and unsupported
/// ancillary .pdata cannot be used for stack capture. Never reinterpret
/// relocated/writable metadata, split records, or unknown xdata.
fn read_unwind_profile(
    file: &[u8],
    bytes: &[u8],
    maps: &[Mapping],
    dirs: &[Range<usize>; 16],
    machine: u16,
    imports: &[Import],
    delay_ranges: &[Range<usize>],
) -> UnwindInfo {
    let d = &dirs[3];
    if d.is_empty() {
        return UnwindInfo::Absent;
    }
    if machine != 0xaa64 {
        return UnwindInfo::Unsupported("non-classic ARM64 image".into());
    }
    // The PE IAT directory is optional. Eager binding can patch a
    // read-only section before mapping, so permission checks alone
    // do not prove unwind metadata remains immutable after binding.
    let read = |rva: usize, length: usize, execute: bool| -> Result<&[u8]> {
        let extent = rva..rva.checked_add(length).ok_or("unwind span overflow")?;
        if imports
            .iter()
            .any(|i| overlap(&extent, &(i.iat..i.iat + 8)))
            || delay_ranges.iter().any(|r| overlap(&extent, r))
        {
            return Err("unwind metadata/code overlaps an import slot or delay range".into());
        }
        let m = containing(maps, rva, length)?;
        if !m.section.read || m.section.write || m.section.execute != execute {
            return Err("unwind profile requires immutable file-backed metadata/code".into());
        }
        let raw = m
            .raw
            .start
            .checked_add(rva - m.section.rva)
            .ok_or("unwind file offset overflow")?;
        let mapped = span(bytes, rva, length)?;
        if span(file, raw, length)? != mapped {
            return Err("unwind metadata/code modified during relocation".into());
        }
        Ok(mapped)
    };
    let attempt = (|| -> Result<crate::unwind::Table> {
        if d.start % 4 != 0 || d.len() % 8 != 0 || d.len() > 4096 * 8 {
            return Err("invalid or excessive ARM64 exception directory length/alignment".into());
        }
        // Distinct read-only table, not aliased to imports or another
        // ancillary directory (the certificate range is file-relative).
        if dirs
            .iter()
            .enumerate()
            .any(|(i, r)| i != 3 && i != 4 && overlap(d, r))
        {
            return Err("ARM64 exception directory overlaps other metadata".into());
        }
        let table = read(d.start, d.len(), false)?;
        crate::unwind::parse_table(
            table,
            |rva, length| {
                let start = rva as usize;
                let end = start
                    .checked_add(length)
                    .ok_or("unwind code span overflow")?;
                if dirs
                    .iter()
                    .enumerate()
                    .any(|(i, r)| i != 4 && overlap(&(start..end), r))
                {
                    return Err("unwind code span overlaps directory metadata".into());
                }
                Ok(read(start, length, true)?.to_vec())
            },
            |rva, length| {
                let start = rva as usize;
                let end = start
                    .checked_add(length)
                    .ok_or("full xdata metadata span overflow")?;
                if dirs
                    .iter()
                    .enumerate()
                    .any(|(i, r)| i != 4 && overlap(&(start..end), r))
                {
                    return Err("full xdata overlaps directory metadata".into());
                }
                Ok(read(start, length, false)?.to_vec())
            },
        )
    })();
    match attempt {
        Ok(table) => UnwindInfo::Canonical(table),
        Err(reason) => UnwindInfo::Unsupported(reason),
    }
}

/// Parse after relocation so each TLS VA must refer back to its own guest image.
fn read_tls(
    bytes: &[u8],
    maps: &[Mapping],
    directory: &Range<usize>,
    base: u64,
    imports: &[Import],
    delay_ranges: &[Range<usize>],
) -> Result<Tls> {
    let fail = |s: &str| format!("invalid or unsupported TLS: {s}");
    if directory.len() != 40 {
        return Err(fail("directory size"));
    }
    let dm = containing(maps, directory.start, 40).map_err(|_| fail("directory range"))?;
    if !dm.section.read || dm.section.write || dm.section.execute {
        return Err(fail("directory permissions"));
    }
    let raw = &bytes[directory.clone()];
    let rva = |addr: u64| -> Result<usize> {
        let off = addr
            .checked_sub(base)
            .ok_or_else(|| fail("VA outside image"))?;
        if off > bytes.len() as u64 {
            return Err(fail("VA outside image"));
        }
        Ok(off as usize)
    };
    let start = u64_at(raw, 0)?;
    let end = u64_at(raw, 8)?;
    let index = u64_at(raw, 16)?;
    let table = u64_at(raw, 24)?;
    let zero_fill = u32_at(raw, 32)?;
    let characteristics = u32_at(raw, 36)?;
    // Only alignment bits are defined; 2^12 is the largest alignment
    // provided by the fixed-page guest TLS allocator.
    if characteristics & !0x00f0_0000 != 0 || (characteristics >> 20) > 13 {
        return Err(fail("characteristics/alignment"));
    }
    let template_range = match (start, end) {
        (0, 0) => 0..0,
        (a, b) if a != 0 && b >= a => rva(a)?..rva(b)?,
        _ => return Err(fail("template bounds")),
    };
    if template_range.len() > 4096 || zero_fill > 4096 - template_range.len() {
        return Err(fail("TLS block exceeds 4 KiB"));
    }
    if !template_range.is_empty() {
        let m = containing(maps, template_range.start, template_range.len())
            .map_err(|_| fail("template range"))?;
        if !m.section.read || m.section.execute {
            return Err(fail("template permissions"));
        }
    }
    let ix = rva(index)?;
    let ix_range = ix..ix.checked_add(4).ok_or_else(|| fail("index overflow"))?;
    if ix % 4 != 0
        || !maps.iter().any(|m| {
            m.section.read
                && m.section.write
                && !m.section.execute
                && m.section.rva <= ix
                && ix_range.end <= m.section.rva + m.section.size
        })
    {
        return Err(fail("index destination"));
    }
    let intersects_import = |r: &Range<usize>| {
        imports.iter().any(|i| overlap(r, &(i.iat..i.iat + 8)))
            || delay_ranges.iter().any(|d| overlap(r, d))
    };
    if overlap(&ix_range, &template_range)
        || overlap(&ix_range, directory)
        || intersects_import(&ix_range)
        || intersects_import(&template_range)
        || overlap(&template_range, directory)
    {
        return Err(fail("overlapping template/index/metadata"));
    }
    let mut callbacks = Vec::new();
    if table != 0 {
        let t = rva(table)?;
        let m = containing(maps, t, 8).map_err(|_| fail("callback table"))?;
        if t % 8 != 0 || !m.section.read || m.section.write || m.section.execute {
            return Err(fail("callback table permissions/alignment"));
        }
        for n in 0..=16 {
            let slot = t + n * 8;
            if slot + 8 > m.backed_end() {
                return Err(fail("unterminated callback table"));
            }
            let addr = u64_at(bytes, slot)?;
            if addr == 0 {
                let table_range = t..slot + 8;
                if overlap(&table_range, directory)
                    || overlap(&table_range, &template_range)
                    || overlap(&table_range, &ix_range)
                    || intersects_import(&table_range)
                {
                    return Err(fail("overlapping callback table"));
                }
                break;
            }
            if n == 16 {
                return Err(fail("callback count exceeds 16"));
            }
            let code = rva(addr)?;
            if code % 4 != 0
                || !containing(maps, code, 4).is_ok_and(|m| m.section.execute && !m.section.write)
            {
                return Err(fail("callback outside immutable code"));
            }
            callbacks.push(addr);
        }
    }
    Ok(Tls {
        template: bytes[template_range].to_vec(),
        zero_fill,
        index,
        callbacks,
    })
}

fn ascii_name(bytes: &[u8], maps: &[Mapping], start: usize, skip: usize) -> Result<String> {
    let m = containing(maps, start, skip + 1)?;
    let end = m.backed_end();
    let first = start + skip; // Skip the hint for IMAGE_IMPORT_BY_NAME.
    let buf = &bytes[first..end.min(first + 257)];
    let n = buf
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated or oversized PE symbol or module name")?;
    if n == 0 || !buf[..n].iter().all(u8::is_ascii_graphic) {
        return Err("invalid PE symbol or module name".into());
    }
    Ok(String::from_utf8(buf[..n].to_vec()).unwrap())
}

#[derive(PartialEq, Clone, Copy)]
enum Binding {
    Load,
    Inspect,
    Delay,
}

fn read_imports(
    bytes: &[u8],
    maps: &[Mapping],
    descriptors: &Range<usize>,
    iat_directory: &Range<usize>,
    binding: Binding,
    mut protected: Option<&mut Vec<Range<usize>>>,
) -> Result<Vec<Import>> {
    let mut result = Vec::new();
    let mut used = BTreeSet::new();
    if descriptors.is_empty() {
        return Ok(result);
    }
    let delay = binding == Binding::Delay;
    let stride = if delay { 32 } else { 20 };
    for (index, desc) in bytes[descriptors.clone()].chunks_exact(stride).enumerate() {
        if desc.iter().all(|&v| v == 0) {
            return Ok(result);
        }
        if index >= 256 || (binding == Binding::Load && u32_at(desc, 4)? != 0) {
            return Err("too many DLLs or bound import descriptor".into());
        }
        if delay && u32_at(desc, 0)? != 1 {
            return Err("legacy VA-based delay descriptors are unsupported".into());
        }
        let dll_rva = u32_at(desc, if delay { 4 } else { 12 })?;
        let dll = ascii_name(bytes, maps, dll_rva, 0)?;
        if let Some(ranges) = protected.as_mut() {
            ranges.push(dll_rva..dll_rva + dll.len() + 1);
        }
        if !dll
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err("unsupported import DLL name".into());
        }
        let iat = u32_at(desc, if delay { 12 } else { 16 })?;
        let lookup = match u32_at(desc, if delay { 16 } else { 0 })? {
            0 if delay => return Err("missing delay lookup table".into()),
            0 => iat,
            rva => rva,
        };
        let table = containing(maps, iat, 8)?;
        let names = containing(maps, lookup, 8)?;
        if iat % 8 != 0
            || lookup % 8 != 0
            || (binding == Binding::Load && (table.section.execute || !table.section.read))
        {
            return Err("invalid IAT permissions or thunk alignment".into());
        }
        let mut offset = 0;
        loop {
            let slot = iat + offset;
            let thunk = lookup + offset;
            // Both tables must remain in their initial section up to and
            // including the null entry. The IAT directory is optional.
            if slot + 8 > table.backed_end()
                || thunk + 8 > names.backed_end()
                || (!iat_directory.is_empty()
                    && (slot < iat_directory.start || slot + 8 > iat_directory.end))
                || !used.insert(slot)
            {
                return Err("invalid, repeated or unterminated PE import table".into());
            }
            if let Some(ranges) = protected.as_mut() {
                ranges.push(slot..slot + 8);
                ranges.push(thunk..thunk + 8);
            }
            let value = u64_at(bytes, thunk)?;
            if binding == Binding::Load && value != u64_at(bytes, slot)? {
                return Err("inconsistent PE import address table (name or ordinal)".into());
            }
            if value == 0 {
                break;
            }
            if result.len() >= MAX_IMPORTS {
                return Err("too many PE imports".into());
            }
            let name = if value & (1 << 63) != 0 {
                if value & 0x7fff_ffff_ffff_0000 != 0 {
                    return Err("invalid ordinal import".into());
                }
                format!("#{}", value as u16)
            } else {
                if value > 0x7fff_ffff {
                    return Err("invalid import RVA".into());
                }
                let label = ascii_name(bytes, maps, value as usize, 2)?;
                if let Some(ranges) = protected.as_mut() {
                    ranges.push(value as usize..value as usize + 2 + label.len() + 1);
                }
                if label.starts_with('#') {
                    return Err("ambiguous PE import name".into());
                }
                label
            };
            result.push(Import {
                dll: dll.clone(),
                name,
                iat: slot,
            });
            offset += 8;
        }
    }
    Err("unterminated PE import descriptors".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DelayRangeKind {
    Protected,
    Descriptors,
    DllName,
    ModuleHandle,
    Iat,
    Int,
    HintName,
    ReservedZeroSlot,
}
impl DelayRangeKind {
    fn label(self) -> &'static str {
        match self {
            Self::Protected => "ordinary import/export or protected directory",
            Self::Descriptors => "delay descriptors",
            Self::DllName => "delay DLL name",
            Self::ModuleHandle => "delay module handle",
            Self::Iat => "delay IAT",
            Self::Int => "delay INT",
            Self::HintName => "delay hint-name",
            Self::ReservedZeroSlot => "reserved bound slot",
        }
    }
}

/// Execution-mode delay descriptors. This validates a deliberately small
/// subset; the guest's own helper is responsible for importing the DLL and
/// patching the writable IAT. We never eagerly resolve these references.
fn read_delay_imports(
    bytes: &[u8],
    maps: &[Mapping],
    directory: &Range<usize>,
    base: u64,
    protected: &[Range<usize>],
    eager: usize,
) -> Result<(Vec<DelayDescriptor>, Vec<Range<usize>>)> {
    if directory.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let fail = |s: &str| format!("invalid or unsupported delay imports: {s}");
    if directory.start % 4 != 0
        || directory.len() % 32 != 0
        || !(64..=257 * 32).contains(&directory.len())
    {
        return Err(fail("descriptor table extent/alignment"));
    }
    let immutable = |rva: usize, len: usize| -> Result<&Mapping> {
        let m = containing(maps, rva, len).map_err(|_| fail("metadata not file-backed"))?;
        if !m.section.read || m.section.write || m.section.execute {
            return Err(fail("metadata must be read-only and non-executable"));
        }
        Ok(m)
    };
    immutable(directory.start, directory.len())?;
    // Coalesce overlapping protected ranges once. Each new claim is then
    // checked in logarithmic time, including cross-descriptor overlap.
    let mut existing = protected.to_vec();
    existing.retain(|r| !r.is_empty());
    existing.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for r in existing {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        merged.push(r);
    }
    // Keep the original conservative separation of protected metadata,
    // writable slots and delay tables. Report the competing table types
    // and whether the ranges coincide, rather than misleadingly implying
    // every rejected layout touches mutable storage.
    let mut used: BTreeMap<usize, (usize, DelayRangeKind)> = merged
        .into_iter()
        .map(|r| (r.start, (r.end, DelayRangeKind::Protected)))
        .collect();
    let mut ranges = Vec::new();
    let mut claim = |r: Range<usize>, kind: DelayRangeKind| -> Result<()> {
        if r.is_empty() {
            return Err(fail("empty table range"));
        }
        let conflict = used
            .range(..=r.start)
            .next_back()
            .filter(|(_, (end, _))| *end > r.start)
            .or_else(|| {
                used.range(r.start..)
                    .next()
                    .filter(|(start, _)| **start < r.end)
            });
        if let Some((&start, &(end, other))) = conflict {
            let exact = r.start == start && r.end == end;
            // The only allowed alias is the *same* immutable eight-byte
            // zero reservation slot, checked before every claim. Never
            // treat arbitrary overlapping metadata as equivalent.
            if exact && r.len() == 8 && kind == DelayRangeKind::ReservedZeroSlot && other == kind {
                return Ok(());
            }
            let relation = if exact { "exact" } else { "partial" };
            return Err(fail(&format!(
                "metadata or writable slot overlaps another table ({} vs {}; {relation} range)",
                kind.label(),
                other.label()
            )));
        }
        used.insert(r.start, (r.end, kind));
        ranges.push(r);
        Ok(())
    };
    claim(directory.clone(), DelayRangeKind::Descriptors)?;
    let mut descriptors = Vec::new();
    let mut count = eager;
    let mut dlls = BTreeSet::new();
    for (index, desc) in bytes[directory.clone()].chunks_exact(32).enumerate() {
        if desc.iter().all(|&v| v == 0) {
            if index + 1 != directory.len() / 32 {
                return Err(fail(
                    "descriptor table has trailing entries after terminator",
                ));
            }
            return Ok((descriptors, ranges));
        }
        if index >= 256 || u32_at(desc, 0)? != 1 || u32_at(desc, 24)? != 0 || u32_at(desc, 28)? != 0
        {
            return Err(fail(
                "descriptor attributes, unload IAT or nonzero timestamp",
            ));
        }
        let dll_rva = u32_at(desc, 4)?;
        let hmod = u32_at(desc, 8)?;
        let iat = u32_at(desc, 12)?;
        let int = u32_at(desc, 16)?;
        let bound = u32_at(desc, 20)?;
        if bound % 8 != 0 {
            return Err(fail("reserved bound IAT alignment"));
        }
        if dll_rva == 0
            || hmod == 0
            || iat == 0
            || int == 0
            || hmod % 8 != 0
            || iat % 8 != 0
            || int % 8 != 0
        {
            return Err(fail("missing or misaligned descriptor field"));
        }
        let dll = ascii_name(bytes, maps, dll_rva, 0).map_err(|_| fail("invalid module name"))?;
        immutable(dll_rva, dll.len() + 1)?;
        let lower = dll.to_ascii_lowercase();
        let stem = lower.split('.').next().unwrap_or("");
        let reserved = matches!(stem, "con" | "prn" | "aux" | "nul")
            || (stem.len() == 4
                && (stem.starts_with("com") || stem.starts_with("lpt"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if reserved
            || lower.len() > 255
            || !lower.ends_with(".dll")
            || lower.starts_with('.')
            || lower.contains("..")
            || !lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !dlls.insert(lower)
        {
            return Err(fail("invalid or repeated DLL name"));
        }
        claim(dll_rva..dll_rva + dll.len() + 1, DelayRangeKind::DllName)?;
        if !maps.iter().any(|m| {
            m.section.read
                && m.section.write
                && !m.section.execute
                && m.section.rva <= hmod
                && hmod + 8 <= m.section.rva + m.section.size
        }) || u64_at(bytes, hmod).map_err(|_| fail("module handle outside image"))? != 0
        {
            return Err(fail("module handle slot must be writable and zero"));
        }
        claim(hmod..hmod + 8, DelayRangeKind::ModuleHandle)?;
        let table = containing(maps, iat, 8).map_err(|_| fail("IAT not file-backed"))?;
        if !table.section.read || !table.section.write || table.section.execute {
            return Err(fail("IAT must be writable and non-executable"));
        }
        let lookup = immutable(int, 8)?;
        let mut imports = Vec::new();
        let mut thunk_rvas = Vec::new();
        for n in 0..=MAX_IMPORTS {
            let slot = iat + n * 8;
            let names = int + n * 8;
            if slot + 8 > table.backed_end() || names + 8 > lookup.backed_end() {
                return Err(fail("unterminated IAT/INT"));
            }
            let name = u64_at(bytes, names)?;
            let thunk = u64_at(bytes, slot)?;
            if name == 0 || thunk == 0 {
                if name != 0 || thunk != 0 || n == 0 {
                    return Err(fail("empty or inconsistent IAT/INT terminators"));
                }
                claim(iat..slot + 8, DelayRangeKind::Iat)?;
                claim(int..names + 8, DelayRangeKind::Int)?;
                if bound != 0 {
                    // Some unbound files reserve this table despite timestamp
                    // zero. Only a fully file-backed immutable zero-filled
                    // reservation of exactly the INT's required slots is
                    // admitted. Never accept or apply stored bound addresses.
                    // Indexed thunk items are eight bytes; observed unbound
                    // tables can reference the same immutable zero item.
                    // Validate the entire extent before claiming individual
                    // slots. This is a narrow WinPad profile, not a claim
                    // that arbitrary Windows table aliases are supported.
                    let len = (n + 1) * 8;
                    immutable(bound, len).map_err(|_| {
                        fail("reserved bound IAT outside immutable file-backed data")
                    })?;
                    if bytes[bound..bound + len].iter().any(|&b| b != 0) {
                        return Err(fail("reserved bound IAT contains nonzero stale data"));
                    }
                    for slot in (bound..bound + len).step_by(8) {
                        claim(slot..slot + 8, DelayRangeKind::ReservedZeroSlot)?;
                    }
                }
                break;
            }
            if count >= MAX_IMPORTS {
                return Err(fail("import budget exceeded"));
            }
            count += 1;
            let symbol = if name & (1 << 63) != 0 {
                if name & 0x7fff_ffff_ffff_0000 != 0 {
                    return Err(fail("invalid ordinal"));
                }
                format!("#{}", name as u16)
            } else {
                if name > 0x7fff_ffff || name % 2 != 0 {
                    return Err(fail("invalid name RVA"));
                }
                let at = name as usize;
                let symbol =
                    ascii_name(bytes, maps, at, 2).map_err(|_| fail("invalid symbol name"))?;
                if symbol.starts_with('#') {
                    return Err(fail("ambiguous symbol name"));
                }
                immutable(at, 2 + symbol.len() + 1)?;
                claim(at..at + 2 + symbol.len() + 1, DelayRangeKind::HintName)?;
                symbol
            };
            let code = thunk
                .checked_sub(base)
                .filter(|r| *r < bytes.len() as u64)
                .ok_or_else(|| fail("initial thunk VA outside image"))?
                as usize;
            if code % 4 != 0
                || !containing(maps, code, 4).is_ok_and(|m| m.section.execute && !m.section.write)
            {
                return Err(fail(
                    "initial thunk outside immutable executable file-backed code",
                ));
            }
            imports.push(Import {
                dll: dll.clone(),
                name: symbol,
                iat: slot,
            });
            thunk_rvas.push(code);
        }
        descriptors.push(DelayDescriptor {
            dll,
            hmod,
            bound_iat: (bound != 0).then_some(bound),
            imports,
            thunk_rvas,
        });
    }
    Err(fail("missing descriptor terminator"))
}

impl LoadConfigSummary {
    /// Compact, deterministic structural report. Pointer values and fixup
    /// targets are deliberately omitted.
    pub fn report_lines(&self) -> Vec<String> {
        let mut lines =
            vec![format!(
            "load config: declared size {:?}, directory size {}, inspected size {}; GuardFlags={}",
            self.declared_size, self.directory_size, self.inspected_size,
            self.guard_flags.map(|n| format!("{n:#010x}")).unwrap_or_else(|| "absent".into())
        )];
        lines.push(format!("load config field presence: SecurityCookie={}, GuardCFFunctionTable={}, CHPEMetadataPointer={}, DynamicValueRelocTable/Section={}",
            self.security_cookie_present, self.guard_cf_table_present, self.chpe_pointer_present, self.dynamic_relocations_present));
        lines.push(format!("declared guard counts: GuardCFFunctionCount={:?}, GuardAddressTakenIatEntryCount={:?}, GuardLongJumpTargetCount={:?}, GuardEHContinuationTable={}, GuardEHContinuationCount={:?}",
            self.guard_cf_count, self.guard_iat_count, self.guard_long_jump_count, self.guard_eh_table_present, self.guard_eh_count));
        if let Some(c) = &self.chpe {
            lines.push(format!("CHPE: version {}, CodeMapCount={:?}, CodeRangesToEntryPointsCount={:?}, RedirectionMetadataCount={:?}",
                c.version, c.code_map_count, c.entry_range_count, c.redirection_count));
        }
        if let Some(d) = &self.dynamic_relocations {
            lines.push(format!("dynamic relocation table: version {}, payload bytes {}, bounded record kinds {:?}, complete headers={}",
                d.version, d.payload_size, d.record_kinds, d.records_complete));
            if let Some(total) = d.record_kinds.get(&6) {
                if d.version == 1 {
                    let mut widths = BTreeMap::new();
                    let (mut blocks, mut zero, mut value, mut delta) = (0, 0, 0, 0);
                    for p in &d.arm64x_v1_payloads {
                        blocks += p.blocks;
                        zero += p.zero_fill;
                        value += p.value;
                        delta += p.delta;
                        for (&width, &n) in &p.widths {
                            *widths.entry(width).or_insert(0) += n;
                        }
                    }
                    lines.push(format!(
                        "ARM64X v1 symbol-6 payloads: {}/{} structurally decoded, blocks={}, zero-fill={}, value={}, delta={}, byte widths {:?}; no fixups applied",
                        d.arm64x_v1_payloads.len(), total, blocks, zero, value, delta, widths
                    ));
                } else {
                    lines.push(
                        "ARM64X payloads opaque for this table version; no fixups applied".into(),
                    );
                }
            }
        }
        lines.extend(
            self.warnings
                .iter()
                .map(|w| format!("load config metadata warning: {w}")),
        );
        lines
    }
}

fn summarize_load_config(
    bytes: &[u8],
    maps: &[Mapping],
    directory: &Range<usize>,
    base: u64,
) -> LoadConfigSummary {
    const MAX_CHPE_COUNT: usize = 65_536;
    const MAX_RELOC_PAYLOAD: usize = 8 << 20;
    const MAX_RELOC_RECORDS: usize = 4096;
    let mut result = LoadConfigSummary {
        directory_size: directory.len(),
        ..Default::default()
    };
    let raw = &bytes[directory.clone()];
    let Ok(declared) = u32_at(raw, 0) else {
        result
            .warnings
            .push("missing declared load configuration size".into());
        return result;
    };
    result.declared_size = Some(declared);
    if declared < 4 || declared > raw.len() {
        result
            .warnings
            .push("declared load configuration size outside directory".into());
    }
    result.inspected_size = declared.min(raw.len());
    let raw = &raw[..result.inspected_size];
    let present = |offset| u64_at(raw, offset).unwrap_or(0) != 0;
    let va_to_rva = |va: u64| -> Result<usize> {
        let rva = va.checked_sub(base).ok_or("metadata VA below image base")?;
        if rva >= bytes.len() as u64 {
            return Err("metadata VA outside image".into());
        }
        Ok(rva as usize)
    };
    let bounded = |rva: usize, size: usize| -> Result<&[u8]> {
        containing(maps, rva, size).map_err(|_| "metadata range outside file-backed section")?;
        span(bytes, rva, size).map_err(|_| "metadata range outside image".into())
    };
    result.guard_flags = u32_at(raw, 144).ok().map(|n| n as u32);
    result.security_cookie_present = present(88);
    result.guard_cf_table_present = present(128);
    result.guard_cf_count = u64_at(raw, 136).ok();
    result.guard_iat_count = u64_at(raw, 168).ok();
    result.guard_long_jump_count = u64_at(raw, 184).ok();
    result.guard_eh_table_present = present(264);
    result.guard_eh_count = u64_at(raw, 272).ok();
    let chpe_va = u64_at(raw, 200).unwrap_or(0);
    result.chpe_pointer_present = chpe_va != 0;
    if chpe_va != 0 {
        let chpe = (|| -> Result<ChpeSummary> {
            let rva = va_to_rva(chpe_va)?;
            let version = u32_at(bounded(rva, 4)?, 0)?;
            let mut summary = ChpeSummary {
                version,
                code_map_count: None,
                entry_range_count: None,
                redirection_count: None,
            };
            if !matches!(version, 1 | 2) {
                result.warnings.push(
                    "unrecognized CHPE metadata version; header counts not interpreted".into(),
                );
                return Ok(summary);
            }
            let header = match bounded(rva, if version == 1 { 80 } else { 92 }) {
                Ok(header) => header,
                Err(_) => {
                    result
                        .warnings
                        .push("truncated CHPE metadata header".into());
                    return Ok(summary);
                }
            };
            for (name, ptr, count, stride, dest) in [
                ("CodeMap", 4, 8, 8, &mut summary.code_map_count),
                (
                    "CodeRangesToEntryPoints",
                    12,
                    48,
                    12,
                    &mut summary.entry_range_count,
                ),
                (
                    "RedirectionMetadata",
                    16,
                    52,
                    8,
                    &mut summary.redirection_count,
                ),
            ] {
                let addr = u32_at(header, ptr)?;
                let n = u32_at(header, count)?;
                *dest = Some(n);
                if n > MAX_CHPE_COUNT
                    || n != 0
                        && (addr == 0
                            || addr % 4 != 0
                            || bounded(addr, n.checked_mul(stride).ok_or("CHPE count overflow")?)
                                .is_err())
                {
                    result
                        .warnings
                        .push(format!("CHPE {name} count/range exceeds inspection bounds"));
                }
            }
            Ok(summary)
        })();
        match chpe {
            Ok(c) => result.chpe = Some(c),
            Err(e) => result
                .warnings
                .push(format!("CHPE metadata unavailable: {e}")),
        }
    }
    let dyn_va = u64_at(raw, 192).unwrap_or(0);
    let dyn_offset = u32_at(raw, 224).unwrap_or(0);
    let dyn_section = u16_at(raw, 228).unwrap_or(0);
    result.dynamic_relocations_present = dyn_va != 0 || dyn_section != 0 || dyn_offset != 0;
    if result.dynamic_relocations_present {
        let dynamic = (|| -> Result<DynamicRelocSummary> {
            // Section index is 1-based. Require the header/table to stay in
            // that exact file-backed section. Retain legacy VA-only evidence
            // when the section form isn't present.
            let rva = if dyn_section != 0 {
                let m = maps
                    .get(dyn_section as usize - 1)
                    .ok_or("dynamic relocation section index out of range")?;
                let rva = m
                    .section
                    .rva
                    .checked_add(dyn_offset)
                    .ok_or("dynamic relocation section offset overflow")?;
                if rva > m.backed_end() || m.backed_end() - rva < 8 {
                    return Err("dynamic relocation header outside declared section".into());
                }
                if dyn_va != 0 && va_to_rva(dyn_va).ok() != Some(rva) {
                    result.warnings.push("dynamic relocation VA and section/offset disagree; inspected section form only".into());
                }
                rva
            } else if dyn_va != 0 {
                if dyn_offset != 0 {
                    result.warnings.push(
                        "dynamic relocation offset without section index; inspected VA form only"
                            .into(),
                    );
                }
                va_to_rva(dyn_va)?
            } else {
                return Err("dynamic relocation offset without section index or VA".into());
            };
            let header = bounded(rva, 8)?;
            let version = u32_at(header, 0)?;
            let size = u32_at(header, 4)?;
            let mut summary = DynamicRelocSummary {
                version,
                payload_size: size,
                record_kinds: BTreeMap::new(),
                records_complete: false,
                arm64x_v1_payloads: Vec::new(),
            };
            if !matches!(version, 1 | 2) {
                result
                    .warnings
                    .push("unrecognized dynamic relocation table version".into());
                return Ok(summary);
            }
            if size > MAX_RELOC_PAYLOAD {
                result
                    .warnings
                    .push("dynamic relocation payload exceeds 8 MiB inspection budget".into());
                return Ok(summary);
            }
            let table = match bounded(rva, 8 + size) {
                Ok(table) => table,
                Err(_) => {
                    result
                        .warnings
                        .push("dynamic relocation payload beyond file-backed section".into());
                    return Ok(summary);
                }
            };
            let mut records = &table[8..];
            let mut count = 0;
            while !records.is_empty() {
                if count == MAX_RELOC_RECORDS {
                    result
                        .warnings
                        .push("dynamic relocation record count exceeds inspection budget".into());
                    return Ok(summary);
                }
                let record = if version == 1 {
                    (|| -> Result<(usize, usize, u64)> {
                        Ok((12, u32_at(records, 8)?, u64_at(records, 0)?))
                    })()
                } else {
                    (|| -> Result<(usize, usize, u64)> {
                        Ok((
                            u32_at(records, 0)?,
                            u32_at(records, 4)?,
                            u64_at(records, 8)?,
                        ))
                    })()
                };
                let Ok((header_size, payload_size, symbol)) = record else {
                    result
                        .warnings
                        .push("truncated dynamic relocation record header".into());
                    return Ok(summary);
                };
                if header_size < if version == 1 { 12 } else { 24 }
                    || header_size > records.len()
                    || payload_size > records.len() - header_size
                {
                    result
                        .warnings
                        .push("invalid dynamic relocation record extent".into());
                    return Ok(summary);
                }
                *summary.record_kinds.entry(symbol).or_default() += 1;
                count += 1;
                // Decode only documented v1 symbol-6 record structure, as
                // count-only diagnostics. Do not pass image storage to the
                // synthetic-data apply path; all load-config execution
                // restrictions remain independent of these counts.
                if version == 1 && symbol == 6 {
                    match crate::dvrt::summarize_arm64x_payload(
                        &records[header_size..header_size + payload_size],
                    ) {
                        Ok(fixups) => summary.arm64x_v1_payloads.push(fixups),
                        Err(_) => result.warnings.push(
                            "ARM64X v1 symbol-6 payload outside bounded structural profile".into(),
                        ),
                    }
                }
                records = &records[header_size + payload_size..];
            }
            summary.records_complete = true;
            Ok(summary)
        })();
        match dynamic {
            Ok(d) => result.dynamic_relocations = Some(d),
            Err(e) => result
                .warnings
                .push(format!("dynamic relocation metadata unavailable: {e}")),
        }
    }
    result
}

fn describe_features(
    bytes: &[u8],
    maps: &[Mapping],
    dirs: &[Range<usize>; 16],
    imports: &mut Vec<Import>,
    unsupported: &mut Vec<String>,
) -> Result<()> {
    let tls = &bytes[dirs[9].clone()];
    if tls.len() >= 40 && u64_at(tls, 24)? != 0 {
        unsupported.push("TLS callback table present".into());
    }
    let config = &bytes[dirs[10].clone()];
    if config.len() >= 4 {
        // Only fields present in both the declared structure and directory
        // are meaningful. Do not follow any VA or invoke initialization code.
        let size = config.len().min(u32_at(config, 0)?);
        if size >= 208 && u64_at(config, 200)? != 0 {
            unsupported.push("CHPE metadata pointer present (possible ARM64X)".into());
        }
        if (size >= 200 && u64_at(config, 192)? != 0) || (size >= 230 && u16_at(config, 228)? != 0)
        {
            unsupported.push("dynamic value relocations present".into());
        }
    }
    if !dirs[13].is_empty() {
        // Delay IAT values initially point at thunks, unlike unbound imports.
        // Never merge these with the executable path.
        match read_imports(bytes, maps, &dirs[13], &(0..0), Binding::Delay, None) {
            Ok(delayed) => {
                if delayed.len() + imports.len() > MAX_IMPORTS {
                    return Err("too many PE imports".into());
                }
                let mut counts = BTreeMap::new();
                for item in &delayed {
                    *counts.entry(&item.dll).or_insert(0usize) += 1;
                }
                for (dll, count) in counts {
                    unsupported.push(format!("delay imports: {dll} ({count})"));
                }
                imports.extend(delayed);
            }
            Err(reason) => unsupported.push(format!("incomplete delay import details: {reason}")),
        }
    }
    Ok(())
}

fn read_exports(
    bytes: &[u8],
    maps: &[Mapping],
    dir: &Range<usize>,
    base: u64,
    mut protected: Option<&mut Vec<Range<usize>>>,
) -> Result<BTreeMap<String, Export>> {
    let mut exports = BTreeMap::new();
    if dir.is_empty() {
        return Ok(exports);
    }
    let header = span(&bytes[dir.clone()], 0, 40)?;
    let first = u32_at(header, 16)?;
    let slots = u32_at(header, 20)?;
    let count = u32_at(header, 24)?;
    if slots > MAX_EXPORTS || count > MAX_EXPORTS || first > 65535 || first + slots > 65536 {
        return Err("excessive PE exports or ordinal range".into());
    }
    let eat = u32_at(header, 28)?;
    let names = u32_at(header, 32)?;
    let indices = u32_at(header, 36)?;
    if slots > 0 {
        containing(maps, eat, 4 * slots)?;
        if let Some(ranges) = protected.as_mut() {
            ranges.push(eat..eat + 4 * slots);
        }
    }
    if count > 0 {
        containing(maps, names, 4 * count)?;
        containing(maps, indices, 2 * count)?;
        if let Some(ranges) = protected.as_mut() {
            ranges.push(names..names + 4 * count);
            ranges.push(indices..indices + 2 * count);
        }
    }
    if let Some(ranges) = protected.as_mut() {
        let name_rva = u32_at(header, 12)?;
        if name_rva != 0 {
            let name = ascii_name(bytes, maps, name_rva, 0)?;
            ranges.push(name_rva..name_rva + name.len() + 1);
        }
    }
    // Every nonempty address-table slot has a public ordinal. The parallel
    // name table indexes slots without adding the ordinal base.
    for i in 0..slots {
        let rva = u32_at(bytes, eat + 4 * i)?;
        if rva == 0 {
            continue;
        }
        let export = if dir.contains(&rva) {
            let text = ascii_name(bytes, maps, rva, 0)?;
            if text.len() >= dir.end - rva {
                return Err("forwarder extends past export directory".into());
            }
            let (dll, symbol) = text.rsplit_once('.').ok_or("invalid PE forwarder")?;
            if dll.is_empty()
                || dll.starts_with('.')
                || dll.ends_with('.')
                || !dll
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                || symbol.is_empty()
                || symbol
                    .strip_prefix('#')
                    .is_some_and(|s| s.parse::<u16>().is_err())
            {
                return Err("invalid PE forwarder target".into());
            }
            Export::Forward(text)
        } else {
            // A data export may point into zero-filled storage.
            if !maps
                .iter()
                .any(|m| m.section.rva <= rva && rva < m.section.rva + m.section.size)
            {
                return Err("PE export outside mapped sections".into());
            }
            Export::Address(base + rva as u64)
        };
        exports.insert(format!("#{}", first + i), export);
    }
    for i in 0..count {
        let index = u16_at(bytes, indices + 2 * i)? as usize;
        let label_rva = u32_at(bytes, names + 4 * i)?;
        let label = ascii_name(bytes, maps, label_rva, 0)?;
        if let Some(ranges) = protected.as_mut() {
            ranges.push(label_rva..label_rva + label.len() + 1);
        }
        let export = exports
            .get(&format!("#{}", first + index))
            .ok_or("export name refers to missing address")?
            .clone();
        if label.starts_with('#') || exports.insert(label, export).is_some() {
            return Err("duplicate or ambiguous PE export name".into());
        }
    }
    Ok(exports)
}

fn relocate(
    bytes: &mut [u8],
    maps: &[Mapping],
    directory: &Range<usize>,
    delta: u64,
) -> Result<()> {
    if directory.len() > 1 << 20 || directory.start % 4 != 0 {
        return Err("oversized or misaligned relocation directory".into());
    }
    let mut records = &bytes[directory.clone()];
    let mut targets = Vec::new();
    while !records.is_empty() {
        let page = u32_at(records, 0)?;
        let size = u32_at(records, 4)?;
        if page >= bytes.len()
            || page & 0xfff != 0
            || size < 8
            || size % 4 != 0
            || size > records.len()
        {
            return Err("invalid PE relocation block".into());
        }
        for item in records[8..size].chunks_exact(2) {
            let entry = u16::from_le_bytes([item[0], item[1]]);
            match entry >> 12 {
                0 => continue, // IMAGE_REL_BASED_ABSOLUTE padding
                10 => (),      // IMAGE_REL_BASED_DIR64
                ty => return Err(format!("unsupported PE relocation type {ty}")),
            }
            let rva = page + usize::from(entry & 0xfff);
            if targets.len() >= MAX_RELOCS || overlap(&(rva..rva + 8), directory) {
                return Err("excessive or self-referential PE relocations".into());
            }
            containing(maps, rva, 8)?;
            targets.push(rva);
        }
        records = &records[size..];
    }
    // Check the entire table before modifying the guest image. No record
    // can change another record's target, size, or source bytes.
    targets.sort_unstable();
    if targets.windows(2).any(|w| w[0] + 8 > w[1]) {
        return Err("overlapping PE relocation targets".into());
    }
    if delta != 0 {
        for target in targets {
            let value = u64_at(bytes, target)?.wrapping_add(delta);
            bytes[target..target + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
    const DRAW: &[u8] = include_bytes!("../fixtures/draw.exe");

    fn pe() -> usize {
        u32_at(HELLO, 0x3c).unwrap()
    }
    fn optional() -> usize {
        pe() + 24
    }
    fn dir(index: usize) -> usize {
        optional() + 112 + index * 8
    }
    fn section(index: usize) -> usize {
        optional() + u16_at(HELLO, pe() + 20).unwrap() as usize + index * 40
    }

    fn raw(index: usize, rva: usize) -> usize {
        let header = section(index);
        u32_at(HELLO, header + 20).unwrap() + rva - u32_at(HELLO, header + 12).unwrap()
    }

    fn set(file: &mut [u8], pos: usize, value: u32) {
        file[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn modified(pos: usize, value: u32) -> Vec<u8> {
        let mut file = HELLO.to_vec();
        set(&mut file, pos, value);
        file
    }

    #[test]
    fn load_linked_arm64_programs() {
        for file in [HELLO, DRAW, include_bytes!("../fixtures/services.exe")] {
            let image = load(file, None).unwrap();
            assert_eq!(&image.bytes[..2], b"MZ");
            assert!(image.imports.iter().any(
                |imp| imp.dll.eq_ignore_ascii_case("kernel32.dll") && imp.name == "ExitProcess"
            ));
            for imp in image.imports {
                assert!(u64_at(&image.bytes, imp.iat).unwrap() > 0);
            }
        }
    }

    #[test]
    fn relocate_greeting_in_both_directions() {
        let default = load(HELLO, None).unwrap();
        let pointer = default.sections.iter().find(|s| s.write).unwrap().rva;
        for base in [default.base - 0x10000, default.base + 0x20000] {
            let image = load(HELLO, Some(base)).unwrap();
            assert_eq!(image.base, base);
            assert_eq!(image.entry - base, default.entry - default.base);
            let text = (u64_at(&image.bytes, pointer).unwrap() - base) as usize;
            assert!(image.bytes[text..].starts_with(b"Hello from Windows ARM64!"));
        }
    }

    #[test]
    fn handles_bss_and_omitted_lookup_table() {
        let descriptor = raw(1, u32_at(HELLO, dir(1)).unwrap());
        let mut file = modified(descriptor, 0);
        // Extend the initialized data with zero-filled storage past the file bytes.
        set(&mut file, section(2) + 8, 1024);
        let image = load(&file, None).unwrap();
        let data = &image.sections[2];
        assert_eq!(data.size, 1024);
        assert!(image.bytes[data.rva + 512..data.rva + data.size]
            .iter()
            .all(|&b| b == 0));
        assert!(image.imports.iter().any(|imp| imp.name == "WriteFile"));
    }

    #[test]
    fn reject_every_truncated_prefix() {
        for n in 0..HELLO.len() {
            assert!(load(&HELLO[..n], None).is_err(), "accepted {n} bytes");
        }
    }

    #[test]
    fn reject_hybrid_and_unimplemented_loader_features() {
        for machine in [0xa641_u16, 0xa64e, 0x8664, 0x14c] {
            let mut file = HELLO.to_vec();
            file[pe() + 4..pe() + 6].copy_from_slice(&machine.to_le_bytes());
            assert!(load(&file, None).is_err());
        }
        for (index, feature) in [
            (9, "TLS"),
            (10, "ARM64X"),
            (11, "bound"),
            (13, "delay"),
            (14, "CLR"),
        ] {
            let mut file = modified(dir(index), 0x2000);
            set(&mut file, dir(index) + 4, 12);
            assert!(load(&file, None).unwrap_err().contains(feature));
        }
    }

    #[test]
    fn reject_bad_section_layout_entry_and_headers() {
        for (pos, value) in [
            (0x3c, u32::MAX),
            (optional() + 108, 17),
            (optional() + 32, 0),
            (optional() + 36, 3),
            (optional() + 56, (MAX_IMAGE + 4096) as u32),
            (optional() + 60, 0),
            (optional() + 16, 0x2000),
            (optional() + 16, 0x1001),
            (optional() + 16, 0x1100),
            (section(0) + 36, 0xe000_0020),
            (section(1) + 12, 0x1000),
            (section(1) + 8, u32::MAX),
            (
                section(1) + 20,
                u32_at(HELLO, section(0) + 20).unwrap() as u32,
            ),
            (section(1) + 20, 0xffff_fe00),
            (section(1) + 16, 0xffff_fe00),
            (dir(1), 0x1ff0),
            (dir(1) + 4, u32::MAX),
        ] {
            assert!(
                load(&modified(pos, value), None).is_err(),
                "accepted field at {pos:#x}"
            );
        }
    }

    #[test]
    fn reject_invalid_thunks_and_descriptors() {
        let desc = raw(1, u32_at(HELLO, dir(1)).unwrap());
        let lookup = raw(1, u32_at(HELLO, desc).unwrap());
        let slot = raw(1, u32_at(HELLO, desc + 16).unwrap());
        assert!(load(&modified(lookup + 4, 1 << 31), None)
            .unwrap_err()
            .contains("ordinal"));
        for (pos, value) in [
            (dir(1) + 4, 20),
            (dir(12) + 4, 8),
            (desc + 12, u32::MAX),
            (desc + 16, 0x1000),
            (desc, 0x2ff8),
            (slot, 0),
            (lookup, u32::MAX),
        ] {
            assert!(load(&modified(pos, value), None).is_err());
        }
        let mut file = modified(lookup, 0x2ff0);
        set(&mut file, slot, 0x2ff0);
        assert!(load(&file, None).is_err());
    }

    #[test]
    fn reject_bad_bases_and_missing_fixups() {
        for base in [0, 0x10001, LIMIT, u64::MAX] {
            assert!(load(HELLO, Some(base)).is_err());
        }
        let mut fixed = modified(dir(5), 0);
        set(&mut fixed, dir(5) + 4, 0);
        assert!(load(&fixed, None).is_ok());
        assert!(load(&fixed, Some(0x20000)).is_err());
    }

    #[test]
    fn validate_relocations_even_at_preferred_base() {
        let block = raw(3, u32_at(HELLO, dir(5)).unwrap());
        for (pos, value) in [
            (block, 0x4000),
            (block, 0xffff_f000),
            (block + 4, 0),
            (block + 4, 16),
            (block + 8, 0x3000),
            (block + 8, 0xafff),
            (block + 8, 0xa000_a000),
        ] {
            let file = modified(pos, value);
            assert!(load(&file, None).is_err());
            assert!(load(&file, Some(0x20000)).is_err());
        }
    }

    // Build additional tables in the unused .data padding of the test EXE.
    // No objects in the filesystem are changed.
    fn dll_fixture() -> Vec<u8> {
        let mut file = modified(optional() + 16, 0);
        file[pe() + 23] |= 0x20;
        set(&mut file, section(2) + 8, 512);
        set(&mut file, dir(0), 0x3020);
        set(&mut file, dir(0) + 4, 0xc0);
        let d = raw(2, 0x3020);
        file[d..d + 0x1e0].fill(0);
        for (i, v) in [
            (12, 0x30b0),
            (16, 7),
            (20, 4),
            (24, 2),
            (28, 0x3050),
            (32, 0x3060),
            (36, 0x3068),
        ] {
            set(&mut file, d + i, v);
        }
        // Ordinals 7, 8 (hole), 9 and 10 (ordinal-only data).
        for (rva, v) in [
            (0x3050, 0x1000),
            (0x3058, 0x3090),
            (0x305c, 0x3000),
            (0x3060, 0x3070),
            (0x3064, 0x3080),
            (0x3068, 2 << 16),
        ] {
            set(&mut file, raw(2, rva), v);
        }
        for (rva, name) in [
            (0x3070, "Action"),
            (0x3080, "Alias"),
            (0x3090, "helper.#27"),
            (0x30b0, "sample.dll"),
        ] {
            let pos = raw(2, rva);
            file[pos..pos + name.len()].copy_from_slice(name.as_bytes());
        }
        file
    }

    #[test]
    fn dll_exports_support_names_ordinals_forwarders_gaps_and_rebasing() {
        let file = dll_fixture();
        assert!(load(&file, None).is_err());
        assert!(load_dll(HELLO, None).is_err());
        let image = load_dll(&file, Some(0x250000)).unwrap();
        assert_eq!(image.entry, 0);
        assert_eq!(
            image.exports["Action"],
            Export::Address(image.base + 0x1000)
        );
        assert_eq!(image.exports["Action"], image.exports["#7"]);
        assert!(!image.exports.contains_key("#8"));
        assert_eq!(image.exports["Alias"], Export::Forward("helper.#27".into()));
        assert_eq!(image.exports["Alias"], image.exports["#9"]);
        assert_eq!(image.exports["#10"], Export::Address(image.base + 0x3000));
        let info = metadata(&file).unwrap();
        assert!(info.dll && info.unsupported.is_empty());
        assert_eq!(info.machine, 0xaa64);
        assert_eq!(info.exports["Alias"], image.exports["Alias"]);
        assert_eq!(info.imports.len(), image.imports.len());
    }

    #[test]
    fn ordinal_imports_are_distinct_and_reject_reserved_bits() {
        let desc = raw(1, u32_at(HELLO, dir(1)).unwrap());
        let lookup = raw(1, u32_at(HELLO, desc).unwrap());
        let iat = raw(1, u32_at(HELLO, desc + 16).unwrap());
        let mut file = dll_fixture();
        for slot in [lookup, iat] {
            file[slot..slot + 8].copy_from_slice(&((1u64 << 63) | 27).to_le_bytes());
        }
        assert_eq!(load_dll(&file, None).unwrap().imports[0].name, "#27");
        assert_eq!(metadata(&file).unwrap().imports[0].name, "#27");
        file[lookup + 2] = 1;
        file[iat + 2] = 1;
        assert!(load_dll(&file, None).is_err());
    }

    #[test]
    fn reject_invalid_export_tables_and_forwarders() {
        for (rva, v) in [
            (0x3030, 65535),
            (0x3034, u32::MAX),
            (0x3038, u32::MAX),
            (0x303c, 0x2fff),
            (0x3040, 0x400a),
            (0x3044, u32::MAX),
            (0x3050, 0x2fff),
            (0x3050, 0),
            (0x3068, 1),
            (0x3064, 0x3070),
            (0x3058, 0x3070),
            (0x3090, u32::MAX),
        ] {
            let mut file = dll_fixture();
            set(&mut file, raw(2, rva), v);
            assert!(load_dll(&file, None).is_err(), "accepted edit at {rva:#x}");
        }
        let mut no_terminator = dll_fixture();
        set(&mut no_terminator, dir(0) + 4, 0x7a);
        assert!(load_dll(&no_terminator, None).is_err());
    }

    #[test]
    fn metadata_only_reports_loader_features_and_delay_imports() {
        let mut f = dll_fixture();
        set(&mut f, optional() + 16, 0x1000);
        assert!(load_dll(&f, None).unwrap_err().contains("DllMain"));
        set(&mut f, section(1) + 8, 512);
        for (i, rva, n) in [(9, 0x3100, 40), (10, 0x2100, 232), (13, 0x3140, 64)] {
            set(&mut f, dir(i), rva);
            set(&mut f, dir(i) + 4, n);
        }
        // Presence indicators only. No callback or hybrid pointer is followed.
        set(&mut f, raw(2, 0x3118), 1);
        set(&mut f, raw(1, 0x2100), 232);
        set(&mut f, raw(1, 0x2100 + 200), 1);
        set(&mut f, raw(1, 0x2100 + 192), 1);
        let delay = raw(2, 0x3140);
        for (i, v) in [(0, 1), (4, 0x31a0), (12, 0x3190), (16, 0x3180)] {
            set(&mut f, delay + i, v);
        }
        let ident = raw(2, 0x31a0);
        f[ident..ident + 8].copy_from_slice(b"test.dll");
        set(&mut f, raw(2, 0x3180), 0x31c0);
        let symbol = raw(2, 0x31c2);
        f[symbol..symbol + 5].copy_from_slice(b"Probe");
        let info = metadata(&f).unwrap();
        let blocked = info.unsupported.join("\n");
        assert!(info.load_config.as_ref().unwrap().chpe_pointer_present);
        assert!(
            info.load_config
                .as_ref()
                .unwrap()
                .dynamic_relocations_present
        );
        assert!(info.load_config.as_ref().unwrap().warnings.len() >= 2);
        assert!(info.process_attach);
        assert_eq!(info.imports.len(), info.eager_imports + 1);
        assert!(matches!(
            info.delay_layout,
            Some(DelayLayoutSummary::Rejected(_))
        ));
        for message in [
            "TLS callback",
            "CHPE",
            "dynamic value",
            "delay imports: test.dll",
        ] {
            assert!(blocked.contains(message), "{blocked}");
        }
        assert!(info
            .imports
            .iter()
            .any(|item| item.dll == "test.dll" && item.name == "Probe" && item.iat == 0x3190));
        set(&mut f, delay, 0);
        let partial = metadata(&f).unwrap();
        assert!(partial
            .unsupported
            .iter()
            .any(|s| s.contains("incomplete delay")));
        assert!(!partial.imports.iter().any(|item| item.name == "Probe"));
        set(&mut f, optional() + 16, 0);
        f[pe() + 4..pe() + 6].copy_from_slice(&0xa64eu16.to_le_bytes());
        assert!(load_dll(&f, None).is_err());
        assert_eq!(metadata(&f).unwrap().machine, 0xa64e);
    }
    // Entirely original synthetic, file-backed metadata mapping. It has no
    // executable pages and is not a Windows module.
    fn config_fixture() -> (Vec<u8>, Vec<Mapping>, Range<usize>, u64) {
        let mut bytes = vec![0u8; 0x3000];
        let base = 0x1400_0000_0u64;
        let maps = vec![Mapping {
            section: Section {
                rva: 0x1000,
                size: 4096,
                read: true,
                write: false,
                execute: false,
            },
            raw: 0..4096,
        }];
        let range = 0x1000..0x1148;
        let c = range.start;
        let write64 = |b: &mut [u8], p, v: u64| b[p..p + 8].copy_from_slice(&v.to_le_bytes());
        set(&mut bytes, c, 328);
        set(&mut bytes, c + 144, 0x10400);
        for (off, v) in [
            (88, base + 0x1700),
            (128, base + 0x1740),
            (136, 17),
            (168, 3),
            (184, 4),
            (264, base + 0x1780),
            (272, 9),
            (200, base + 0x1200),
            (192, base + 0x1500),
        ] {
            write64(&mut bytes, c + off, v);
        }
        set(&mut bytes, c + 224, 0x500);
        bytes[c + 228..c + 230].copy_from_slice(&1u16.to_le_bytes());
        let h = 0x1200;
        for (off, v) in [
            (0, 2),
            (4, 0x1300),
            (8, 2),
            (12, 0x1340),
            (16, 0x1380),
            (48, 1),
            (52, 3),
        ] {
            set(&mut bytes, h + off, v);
        }
        let d = 0x1500;
        set(&mut bytes, d, 1);
        set(&mut bytes, d + 4, 36);
        write64(&mut bytes, d + 8, 6);
        set(&mut bytes, d + 16, 12);
        set(&mut bytes, d + 20, 0x1000); // original synthetic page
        set(&mut bytes, d + 24, 12); // block size including padding
        bytes[d + 28..d + 30].copy_from_slice(&0x8600u16.to_le_bytes()); // ZERO, width 4
        write64(&mut bytes, d + 32, 7);
        set(&mut bytes, d + 40, 0);
        (bytes, maps, range, base)
    }

    #[test]
    fn load_config_summary_bounded_counts_and_record_kinds() {
        let (bytes, maps, range, base) = config_fixture();
        let summary = summarize_load_config(&bytes, &maps, &range, base);
        assert_eq!(summary.declared_size, Some(328));
        assert_eq!(summary.inspected_size, 328);
        assert_eq!(summary.guard_flags, Some(0x10400));
        assert!(
            summary.security_cookie_present
                && summary.guard_cf_table_present
                && summary.guard_eh_table_present
        );
        assert_eq!(
            (
                summary.guard_cf_count,
                summary.guard_iat_count,
                summary.guard_long_jump_count,
                summary.guard_eh_count
            ),
            (Some(17), Some(3), Some(4), Some(9))
        );
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        let chpe = summary.chpe.as_ref().unwrap();
        assert_eq!(
            (
                chpe.version,
                chpe.code_map_count,
                chpe.entry_range_count,
                chpe.redirection_count
            ),
            (2, Some(2), Some(1), Some(3))
        );
        let dynamic = summary.dynamic_relocations.as_ref().unwrap();
        assert_eq!(
            (
                dynamic.version,
                dynamic.payload_size,
                dynamic.records_complete
            ),
            (1, 36, true)
        );
        assert_eq!(dynamic.record_kinds, BTreeMap::from([(6, 1), (7, 1)]));
        assert_eq!(dynamic.arm64x_v1_payloads.len(), 1);
        let fixups = &dynamic.arm64x_v1_payloads[0];
        assert_eq!(
            (fixups.blocks, fixups.zero_fill, fixups.value, fixups.delta),
            (1, 1, 0, 0)
        );
        assert_eq!(fixups.widths, BTreeMap::from([(4, 1)]));
        let report = summary.report_lines().join("\n");
        assert!(!report.contains("140001"));
        assert!(report.contains("GuardEHContinuationCount=Some(9)"));
        assert!(report.contains("1/1 structurally decoded"));
        assert!(report.contains("no fixups applied"));
    }

    #[test]
    fn arm64x_payload_failure_does_not_become_header_or_execution_success() {
        let (mut bytes, maps, range, base) = config_fixture();
        // A valid framing record with a malformed fixup block. The
        // overall header graph remains reportable without invoking any
        // mutation/application API.
        set(&mut bytes, 0x1500 + 24, 16);
        let before = bytes.clone();
        let summary = summarize_load_config(&bytes, &maps, &range, base);
        let d = summary.dynamic_relocations.as_ref().unwrap();
        assert!(d.records_complete);
        assert!(d.arm64x_v1_payloads.is_empty());
        assert_eq!(d.record_kinds, BTreeMap::from([(6, 1), (7, 1)]));
        assert!(summary
            .warnings
            .iter()
            .any(|s| s.contains("symbol-6 payload")));
        assert_eq!(bytes, before);
        // Original PE with nonempty load config must still be rejected
        // by every executable path, regardless of summary validity.
        let f = modified(dir(10), 0x2100);
        let mut f = f;
        set(&mut f, dir(10) + 4, 16);
        assert!(load(&f, None).unwrap_err().contains("load configuration"));
    }

    #[test]
    fn load_config_reports_partial_malformed_metadata() {
        let (mut bytes, maps, range, base) = config_fixture();
        set(&mut bytes, range.start, 1024);
        set(&mut bytes, 0x1200 + 8, u32::MAX);
        set(&mut bytes, 0x1200 + 12, 0x2ffc);
        set(&mut bytes, 0x1500 + 4, 1 << 30);
        let summary = summarize_load_config(&bytes, &maps, &range, base);
        assert_eq!(
            (summary.declared_size, summary.inspected_size),
            (Some(1024), 328)
        );
        assert_eq!(
            summary.chpe.as_ref().unwrap().code_map_count,
            Some(u32::MAX as usize)
        );
        assert!(
            !summary
                .dynamic_relocations
                .as_ref()
                .unwrap()
                .records_complete
        );
        let messages = summary.warnings.join("\n");
        for text in [
            "declared load configuration size",
            "CHPE CodeMap",
            "CHPE CodeRangesToEntryPoints",
            "payload exceeds",
        ] {
            assert!(messages.contains(text), "{messages}");
        }
        let short = summarize_load_config(&bytes, &maps, &(range.start..range.start + 3), base);
        assert_eq!(short.declared_size, None);
        assert!(!short.warnings.is_empty());
        set(&mut bytes, range.start, 96);
        let bounded = summarize_load_config(&bytes, &maps, &range, base);
        assert_eq!(bounded.guard_flags, None);
        assert!(!bounded.chpe_pointer_present && !bounded.dynamic_relocations_present);
    }

    #[test]
    fn dynamic_reloc_v2_headers_and_invalid_section_rejected() {
        let (mut bytes, maps, range, base) = config_fixture();
        let d = 0x1500;
        set(&mut bytes, d, 2);
        set(&mut bytes, d + 4, 28);
        set(&mut bytes, d + 8, 24);
        set(&mut bytes, d + 12, 4);
        bytes[d + 16..d + 24].copy_from_slice(&6u64.to_le_bytes());
        let summary = summarize_load_config(&bytes, &maps, &range, base);
        let dynrel = summary.dynamic_relocations.unwrap();
        assert!(dynrel.records_complete);
        assert_eq!(dynrel.record_kinds, BTreeMap::from([(6, 1)]));
        assert!(dynrel.arm64x_v1_payloads.is_empty());
        set(&mut bytes, d + 8, 0);
        assert!(
            !summarize_load_config(&bytes, &maps, &range, base)
                .dynamic_relocations
                .unwrap()
                .records_complete
        );
        set(&mut bytes, d, 99);
        let unknown = summarize_load_config(&bytes, &maps, &range, base);
        assert_eq!(unknown.dynamic_relocations.unwrap().version, 99);
        assert!(unknown.warnings.iter().any(|w| w.contains("unrecognized")));
        bytes[range.start + 228..range.start + 230].copy_from_slice(&2u16.to_le_bytes());
        let bad = summarize_load_config(&bytes, &maps, &range, base);
        assert!(bad.dynamic_relocations.is_none());
        assert!(bad.warnings.iter().any(|w| w.contains("section index")));
    }
    // Original HELLO fixture augmented in memory with a standard RVA-based
    // descriptor, independent names, an IAT with two original thunk VAs,
    // and two matching DIR64 records. No on-disk fixture modified.
    fn delay_fixture() -> Vec<u8> {
        let mut f = HELLO.to_vec();
        let base = u64_at(&f, optional() + 24).unwrap();
        set(&mut f, section(1) + 8, 512);
        set(&mut f, section(2) + 8, 512);
        set(&mut f, dir(13), 0x2100);
        set(&mut f, dir(13) + 4, 64);
        let d = raw(1, 0x2100);
        for (off, v) in [(0, 1), (4, 0x2140), (8, 0x3010), (12, 0x3020), (16, 0x2160)] {
            set(&mut f, d + off, v);
        }
        let p = raw(1, 0x2140);
        f[p..p + 12].copy_from_slice(b"fixture.dll\0");
        let p = raw(1, 0x2182);
        f[p..p + 7].copy_from_slice(b"Answer\0");
        let p = raw(1, 0x2160);
        f[p..p + 8].copy_from_slice(&0x2180u64.to_le_bytes());
        f[p + 8..p + 16].copy_from_slice(&((1u64 << 63) | 27).to_le_bytes());
        let p = raw(2, 0x3020);
        f[p..p + 8].copy_from_slice(&(base + 0x1000).to_le_bytes());
        f[p + 8..p + 16].copy_from_slice(&(base + 0x1004).to_le_bytes());
        set(&mut f, section(3) + 8, 16);
        set(&mut f, dir(5) + 4, 16);
        let r = raw(3, 0x4000);
        set(&mut f, r + 4, 16);
        f[r + 12..r + 14].copy_from_slice(&0xa020u16.to_le_bytes());
        f[r + 14..r + 16].copy_from_slice(&0xa028u16.to_le_bytes());
        f
    }

    #[test]
    fn execution_delay_imports_remain_unbound_and_relocate() {
        let f = delay_fixture();
        let base = u64_at(&f, optional() + 24).unwrap();
        for address in [base, 0x260000] {
            let image = load(&f, Some(address)).unwrap();
            assert_eq!(image.imports.len(), 3);
            let d = &image.delay_imports[0];
            assert_eq!(d.dll, "fixture.dll");
            assert_eq!(d.hmod, 0x3010);
            assert_eq!(
                d.imports
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>(),
                ["Answer", "#27"]
            );
            assert_eq!(d.thunk_rvas, [0x1000, 0x1004]);
            assert_eq!(u64_at(&image.bytes, 0x3010).unwrap(), 0);
            assert_eq!(u64_at(&image.bytes, 0x3020).unwrap(), address + 0x1000);
            assert_eq!(u64_at(&image.bytes, 0x3028).unwrap(), address + 0x1004);
        }
        let info = metadata(&f).unwrap();
        assert_eq!(info.eager_imports, 3);
        assert_eq!(info.imports.len(), 5);
        assert!(info
            .unsupported
            .iter()
            .any(|s| s.contains("delay imports: fixture.dll")));
    }

    #[test]
    fn execution_delay_rejects_bad_descriptors_and_overlapping_tables() {
        let f = delay_fixture();
        let d = raw(1, 0x2100);
        for (offset, value) in [
            (0, 0),
            (0, 3),
            (4, 0x214b),
            (8, 0x3011),
            (8, 0x3020),
            (8, 0x2160),
            (12, 0x2068),
            (12, 0x2160),
            (12, 0x3010),
            (16, 0x3020),
            (16, 0x2048),
            (20, 1),
            (24, 1),
            (28, 1),
            (32, 1),
        ] {
            let mut bad = f.clone();
            set(&mut bad, d + offset, value);
            assert!(
                load(&bad, None).is_err(),
                "accepted malformed descriptor at offset {offset}"
            );
        }
        let mut bad = f.clone();
        let name = raw(1, 0x2160);
        // Name overlaps its own INT.
        bad[name..name + 8].copy_from_slice(&0x2160u64.to_le_bytes());
        assert!(load(&bad, None).is_err());
        let mut bad = f.clone();
        set(&mut bad, dir(13) + 4, 96);
        assert!(load(&bad, None).is_err());
        let mut bad = f.clone();
        set(&mut bad, section(2) + 36, 0x40000040);
        assert!(load(&bad, None).is_err());
    }

    #[test]
    fn execution_delay_rejects_bad_initial_thunks_and_relocations() {
        let f = delay_fixture();
        let base = u64_at(&f, optional() + 24).unwrap();
        let p = raw(2, 0x3020);
        for value in [
            0,
            1,
            base + 0x1001,
            base + 0x2000,
            base + 0x3000,
            base + 0x1100,
        ] {
            let mut bad = f.clone();
            bad[p..p + 8].copy_from_slice(&value.to_le_bytes());
            assert!(
                load(&bad, None).is_err(),
                "accepted initial thunk {value:#x}"
            );
        }
        let mut bad = f.clone();
        let r = raw(3, 0x4000);
        bad[r + 12..r + 14].copy_from_slice(&0u16.to_le_bytes());
        assert!(load(&bad, None).is_ok());
        assert!(load(&bad, Some(0x260000)).is_err());
        let mut bad = f.clone();
        let slot = raw(2, 0x3030);
        bad[slot..slot + 8].copy_from_slice(&(base + 0x1000).to_le_bytes());
        assert!(load(&bad, None).is_err());
    }
    fn reserved_delay_fixture() -> Vec<u8> {
        let mut f = delay_fixture();
        let descriptor = raw(1, 0x2100);
        set(&mut f, descriptor + 20, 0x21a0);
        f
    }

    #[test]
    fn reserved_bound_iat_is_read_only_zero_and_relocates_as_reservation() {
        let f = reserved_delay_fixture();
        let base = u64_at(&f, optional() + 24).unwrap();
        let headers = u32_at(&f, optional() + 60).unwrap();
        for address in [base, 0x260000] {
            let im = load(&f, Some(address)).unwrap();
            assert_eq!(im.header_size, headers);
            assert_eq!(im.bytes[..headers], f[..headers]);
            assert_eq!(im.delay_imports[0].bound_iat, Some(0x21a0));
            assert_eq!(&im.bytes[0x21a0..0x21b8], &[0; 24]);
            assert_eq!(u64_at(&im.bytes, 0x3020).unwrap(), address + 0x1000);
            assert_eq!(u64_at(&im.bytes, 0x3028).unwrap(), address + 0x1004);
        }
        let info = metadata(&f).unwrap();
        let layout = info.delay_layout.unwrap();
        assert!(matches!(
            layout,
            DelayLayoutSummary::AcceptedReserved {
                descriptors: 1,
                imports: 2,
                reserved_tables: 1,
                shared_slots: 0
            }
        ));
        assert!(layout
            .report_line()
            .contains("reserved bound-IAT zero-table compatible"));
    }

    #[test]
    fn reserved_bound_iat_rejects_misaligned_writable_truncated_or_overlapping_table() {
        let f = reserved_delay_fixture();
        let descriptor = raw(1, 0x2100);
        // Misaligned, truncated, outside image, writable, executable,
        // descriptor/INT/name/ordinary IAT/DLL-name overlap.
        for pointer in [
            1, 0x21a1, 0x21f0, 0x5000, 0x3010, 0x1000, 0x2100, 0x2160, 0x2180, 0x2068, 0x2140,
        ] {
            let mut bad = f.clone();
            set(&mut bad, descriptor + 20, pointer);
            assert!(load(&bad, None).is_err(), "accepted table RVA {pointer:#x}");
        }
        let mut bad = f.clone();
        set(&mut bad, descriptor + 28, 1);
        assert!(load(&bad, None).unwrap_err().contains("timestamp"));
        assert!(matches!(
            metadata(&bad).unwrap().delay_layout,
            Some(DelayLayoutSummary::Rejected(_))
        ));
        // A zero reservation does not allow a TLS template to alias it.
        let mut bad = f.clone();
        set(&mut bad, dir(9), 0x21c0);
        set(&mut bad, dir(9) + 4, 40);
        let base = u64_at(&bad, optional() + 24).unwrap();
        let tls = raw(1, 0x21c0);
        for (off, va) in [(0, base + 0x21a0), (8, base + 0x21b8), (16, base + 0x3040)] {
            bad[tls + off..tls + off + 8].copy_from_slice(&va.to_le_bytes());
        }
        assert!(load(&bad, None).unwrap_err().contains("overlapping"));
        assert!(matches!(
            metadata(&bad).unwrap().delay_layout,
            Some(DelayLayoutSummary::Rejected(_))
        ));
    }

    // This original two-descriptor layout distinguishes collision kinds
    // without reading any external PE or trusting a bound address.
    fn paired_reservations(second_bound: usize) -> Vec<u8> {
        let mut f = delay_fixture();
        let base = u64_at(&f, optional() + 24).unwrap();
        let d = raw(1, 0x2100);
        f[d..d + 256].fill(0);
        set(&mut f, dir(13) + 4, 96);
        for (i, (dll, name, hmod, iat, int, bound)) in [
            (b"fixture.dll\0", 0x2160, 0x3010, 0x3020, 0x2180, 0x21b0),
            (
                b"another.dll\0",
                0x2170,
                0x3018,
                0x3040,
                0x2198,
                second_bound,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let row = d + i * 32;
            for (offset, value) in [
                (0, 1),
                (4, name),
                (8, hmod),
                (12, iat),
                (16, int),
                (20, bound),
            ] {
                set(&mut f, row + offset, value as u32);
            }
            let p = raw(1, name);
            f[p..p + dll.len()].copy_from_slice(dll);
            let v = raw(1, int);
            f[v..v + 8].copy_from_slice(&((1u64 << 63) | 27).to_le_bytes());
            f[v + 8..v + 16].copy_from_slice(&((1u64 << 63) | 28).to_le_bytes());
            let p = raw(2, iat);
            f[p..p + 8].copy_from_slice(&(base + 0x1000).to_le_bytes());
            f[p + 8..p + 16].copy_from_slice(&(base + 0x1004).to_le_bytes());
        }
        // Append ordinary relocations for the second original IAT.
        set(&mut f, section(3) + 8, 20);
        set(&mut f, dir(5) + 4, 20);
        let r = raw(3, 0x4000);
        set(&mut f, r + 4, 20);
        f[r + 16..r + 18].copy_from_slice(&0xa040u16.to_le_bytes());
        f[r + 18..r + 20].copy_from_slice(&0xa048u16.to_le_bytes());
        f
    }

    #[test]
    fn shared_identical_zero_reservation_slots_only() {
        for (rva, shared) in [(0x21d0, 0), (0x21b0, 3), (0x21b8, 2), (0x21c0, 1)] {
            let file = paired_reservations(rva);
            let base = u64_at(&file, optional() + 24).unwrap();
            for address in [base, 0x260000] {
                let image = load(&file, Some(address)).unwrap();
                assert_eq!(image.delay_imports.len(), 2);
                assert_eq!(image.delay_imports[1].bound_iat, Some(rva));
                assert_eq!(&image.bytes[rva..rva + 24], &[0; 24]);
                assert_eq!(u64_at(&image.bytes, 0x3040).unwrap(), address + 0x1000);
            }
            let layout = metadata(&file).unwrap().delay_layout.unwrap();
            assert!(matches!(layout, DelayLayoutSummary::AcceptedReserved {
                descriptors: 2, imports: 4, reserved_tables: 2,
                shared_slots: n,
            } if n == shared));
        }
        // Shared zero slots are not a permission to overlap another kind
        // of table. Use a protected zero section to verify the exact case,
        // plus ordinary INT/IAT/directory, nonzero and unaligned data.
        let mut bad = paired_reservations(0x21b8);
        set(&mut bad, dir(6), 0x21b8);
        set(&mut bad, dir(6) + 4, 8);
        assert!(load(&bad, None)
            .unwrap_err()
            .contains("protected directory"));
        assert!(metadata(&bad)
            .unwrap()
            .delay_layout
            .unwrap()
            .report_line()
            .contains("protected directory"));
        // A successful reservation layout is not authorization to execute
        // an image declaring load-configuration/security metadata.
        let mut bad = paired_reservations(0x21b8);
        set(&mut bad, dir(10), 0x21e8);
        set(&mut bad, dir(10) + 4, 16);
        assert!(load(&bad, None).unwrap_err().contains("load configuration"));
        for pointer in [0x2180, 0x2048, 0x3010, 0x21b4, 0x21f0] {
            let bad = paired_reservations(pointer);
            assert!(load(&bad, None).is_err(), "accepted unsafe reservation");
        }
        let mut bad = paired_reservations(0x21b8);
        bad[raw(1, 0x21b8)] = 1;
        assert!(load(&bad, None).unwrap_err().contains("nonzero stale data"));
        let mut bad = paired_reservations(0x21b8);
        set(&mut bad, raw(1, 0x2120) + 28, 1);
        assert!(load(&bad, None).unwrap_err().contains("timestamp"));
        // A relocation cannot turn a shared zero slot into stored address
        // data when the image is rebased.
        let mut bad = paired_reservations(0x21b8);
        set(&mut bad, section(3) + 8, 32);
        set(&mut bad, dir(5) + 4, 32);
        let r = raw(3, 0x4000) + 20;
        set(&mut bad, r, 0x2000);
        set(&mut bad, r + 4, 12);
        bad[r + 8..r + 10].copy_from_slice(&0xa1b8u16.to_le_bytes());
        assert!(load(&bad, None).is_ok());
        assert!(load(&bad, Some(0x260000))
            .unwrap_err()
            .contains("nonzero stale data"));
    }

    #[test]
    fn reserved_bound_iat_rejects_stale_entries_terminator_and_relocated_zero() {
        let f = reserved_delay_fixture();
        for rva in [0x21a0, 0x21a8, 0x21b0] {
            let mut bad = f.clone();
            let at = raw(1, rva);
            bad[at] = 1;
            assert!(load(&bad, None).unwrap_err().contains("nonzero stale data"));
            assert!(matches!(
                metadata(&bad).unwrap().delay_layout,
                Some(DelayLayoutSummary::Rejected(_))
            ));
        }
        // A bogus DIR64 fixup into the all-zero reservation must not make
        // the rebased image executable. Test the declared ordinary relocation
        // machinery, never the bound table contents.
        let mut bad = f.clone();
        set(&mut bad, section(3) + 8, 28);
        set(&mut bad, dir(5) + 4, 28);
        let r = raw(3, 0x4000) + 16;
        set(&mut bad, r, 0x2000);
        set(&mut bad, r + 4, 12);
        bad[r + 8..r + 10].copy_from_slice(&0xa1a0u16.to_le_bytes());
        assert!(load(&bad, None).is_ok());
        assert!(load(&bad, Some(0x260000))
            .unwrap_err()
            .contains("nonzero stale data"));
    }
}

#[cfg(test)]
mod unwind_profile_tests {
    use super::*;

    #[test]
    fn unwind_metadata_rejects_actual_iat_slots_even_without_iat_directory() {
        let mut bytes = vec![0u8; 0x2200];
        let map = Mapping {
            section: Section {
                rva: 0x2000,
                size: 0x200,
                read: true,
                write: false,
                execute: false,
            },
            raw: 0x2000..0x2200,
        };
        let maps = [map];
        let mut dirs: [Range<usize>; 16] = std::array::from_fn(|_| 0..0);
        dirs[3] = 0x2000..0x2008;
        // A full-record reference, but no IAT directory. Runtime eager
        // binding still has the actual slot list, so either an alias of
        // the table or nested .xdata must fail before any code is read.
        bytes[0x2000..0x2004].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[0x2004..0x2008].copy_from_slice(&0x2100u32.to_le_bytes());
        for slot in [0x2000, 0x2100] {
            let imports = [Import {
                dll: "ntdll.dll".into(),
                name: "OriginalFixture".into(),
                iat: slot,
            }];
            let report = read_unwind_profile(&bytes, &bytes, &maps, &dirs, 0xaa64, &imports, &[])
                .summary()
                .unwrap();
            assert!(report.contains("overlaps an import slot"), "{report}");
        }
        let report =
            read_unwind_profile(&bytes, &bytes, &maps, &dirs, 0xaa64, &[], &[0x2100..0x2108])
                .summary()
                .unwrap();
        assert!(
            report.contains("overlaps an import slot or delay range"),
            "{report}"
        );
    }
}
