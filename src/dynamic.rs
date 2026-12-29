//! Guest-local runtime LoadLibrary/GetProcAddress subset.
//! No native loader, host pointer, search path, or execution permissions.
use crate::{
    apiset::{host_name, Schema},
    linker::{MAX_IMPORTS, MAX_MAPPED, MAX_MODULES},
    memory::{Memory, TRAPS},
    pe::{self, Export, Image, Import},
    services, Backend, Res,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_LOAD_ATTEMPTS: usize = 128;
const VIRTUAL_MODULE_BASE: u64 = 0x7300_0000_0000;
const VIRTUAL_MODULES: &[&str] = &[
    "kernel32.dll",
    "advapi32.dll",
    "ole32.dll",
    "ntdll.dll",
    "user32.dll",
    "gdi32.dll",
];

const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_NAME: u32 = 123;

#[derive(Debug)]
pub(crate) enum LoadError {
    Windows(u32),
    Unsupported(String),
}
impl From<String> for LoadError {
    fn from(value: String) -> Self {
        Self::Unsupported(value)
    }
}
impl From<&str> for LoadError {
    fn from(value: &str) -> Self {
        value.to_owned().into()
    }
}
type DResult<T> = Result<T, LoadError>;

struct Module {
    base: u64,
    end: u64,
    exports: BTreeMap<String, Export>,
}

pub(crate) struct RuntimeModules<'a, F> {
    schema: Option<&'a Schema>,
    read: F,
    backend: Backend,
    loaded: BTreeMap<String, Module>,
    virtual_loaded: BTreeSet<String>,
    mapped_bytes: usize,
    bound_imports: usize,
    attempts: usize,
    main: u64,
}

fn virtual_handle(name: &str) -> Option<u64> {
    VIRTUAL_MODULES
        .iter()
        .position(|n| *n == name)
        .map(|id| VIRTUAL_MODULE_BASE + id as u64 * 0x10000)
}

fn virtual_name(handle: u64) -> Option<&'static str> {
    let delta = handle.checked_sub(VIRTUAL_MODULE_BASE)?;
    if delta & 0xffff != 0 {
        return None;
    }
    VIRTUAL_MODULES.get((delta >> 16) as usize).copied()
}

/// A bounded guest ANSI string. Only printable ASCII module/symbol names are
/// admitted. Access faults remain guest faults rather than probing host memory.
pub(crate) fn ascii_z(mem: &Memory, addr: u64) -> Res<String> {
    if addr == 0 {
        return Err("null guest ANSI name".into());
    }
    let mut bytes = Vec::new();
    for i in 0..=255u64 {
        let byte = mem.load(addr.checked_add(i).ok_or("guest name overflow")?, 1)? as u8;
        if byte == 0 {
            return String::from_utf8(bytes).map_err(|_| "invalid guest ANSI name".into());
        }
        if !(0x20..=0x7e).contains(&byte) || i == 255 {
            return Err("unsupported or overlong guest ANSI name".into());
        }
        bytes.push(byte);
    }
    Err("unterminated guest ANSI name".into())
}

impl<'a, F: FnMut(&str) -> Res<Vec<u8>>> RuntimeModules<'a, F> {
    pub(crate) fn new(
        schema: Option<&'a Schema>,
        read: F,
        backend: Backend,
        main: u64,
        bound_imports: usize,
    ) -> Self {
        Self {
            schema,
            read,
            backend,
            loaded: BTreeMap::new(),
            virtual_loaded: BTreeSet::new(),
            mapped_bytes: 0,
            bound_imports,
            attempts: 0,
            main,
        }
    }

    // Initial images are fully linked/validated before this registration.
    pub(crate) fn admit_initial(&mut self, name: String, image: &mut Image) {
        self.mapped_bytes += image.bytes.len();
        self.loaded.insert(
            name,
            Module {
                base: image.base,
                end: image.base + image.bytes.len() as u64,
                exports: std::mem::take(&mut image.exports),
            },
        );
    }

    pub(crate) fn note_traps(&mut self, traps: &[Import]) {
        for trap in traps {
            let name = trap.dll.to_ascii_lowercase();
            if virtual_handle(&name).is_some() {
                self.virtual_loaded.insert(name);
            }
        }
    }

    fn caller(&self, pc: u64) -> Option<String> {
        self.loaded
            .iter()
            .find(|(_, m)| m.base <= pc && pc < m.end)
            .map(|(name, _)| name.clone())
    }

    fn canonical(&self, name: &str, importer: Option<&str>) -> DResult<String> {
        let name = host_name(name).map_err(|_| LoadError::Windows(ERROR_INVALID_NAME))?;
        if name.starts_with("api-") || name.starts_with("ext-") {
            self.schema
                .ok_or(LoadError::Windows(ERROR_MOD_NOT_FOUND))?
                .resolve(
                    &name,
                    importer.ok_or(LoadError::Windows(ERROR_MOD_NOT_FOUND))?,
                )
                .map_err(|_| LoadError::Windows(ERROR_MOD_NOT_FOUND))
        } else {
            Ok(name)
        }
    }

    pub(crate) fn module_handle(&self, name: Option<&str>, pc: u64) -> DResult<u64> {
        let Some(name) = name else {
            return Ok(self.main);
        };
        // The already loaded main executable may be queried by its exact name.
        if let Some(m) = self.loaded.get(&name.to_ascii_lowercase()) {
            return Ok(m.base);
        }
        let name = self.canonical(name, self.caller(pc).as_deref())?;
        if let Some(m) = self.loaded.get(&name) {
            return Ok(m.base);
        }
        if self.virtual_loaded.contains(&name) {
            return virtual_handle(&name).ok_or(LoadError::Windows(ERROR_MOD_NOT_FOUND));
        }
        Err(LoadError::Windows(ERROR_MOD_NOT_FOUND))
    }

    /// Synthesize a guest-visible filename for an already admitted module.
    /// This is identity metadata, not a host pathname or loader operation.
    pub(crate) fn module_filename(&self, handle: u64) -> DResult<String> {
        let base = if handle == 0 { self.main } else { handle };
        if let Some((name, _)) = self.loaded.iter().find(|(_, m)| m.base == base) {
            let name = crate::apiset::checked_name(name)
                .map_err(|_| LoadError::Windows(ERROR_INVALID_HANDLE))?;
            return Ok(format!(r"C:\WinPad\{name}"));
        }
        if let Some(name) = virtual_name(base).filter(|name| self.virtual_loaded.contains(*name)) {
            return Ok(format!(r"C:\Windows\System32\{name}"));
        }
        Err(LoadError::Windows(ERROR_INVALID_HANDLE))
    }

    pub(crate) fn load_library(
        &mut self,
        name: &str,
        pc: u64,
        mem: &mut Memory,
        traps: &mut Vec<Import>,
    ) -> DResult<u64> {
        let name = self.canonical(name, self.caller(pc).as_deref())?;
        if let Some(m) = self.loaded.get(&name) {
            return Ok(m.base);
        }
        if let Some(handle) = virtual_handle(&name) {
            self.virtual_loaded.insert(name);
            return Ok(handle);
        }
        let mut tx = Transaction::new(self, traps);
        let handle = tx.ensure(&name)?;
        tx.bind_pending()?;
        tx.commit(mem, traps);
        Ok(handle)
    }

    pub(crate) fn get_proc_address(
        &mut self,
        handle: u64,
        symbol: &str,
        mem: &mut Memory,
        traps: &mut Vec<Import>,
    ) -> DResult<u64> {
        let name = self
            .loaded
            .iter()
            .find(|(_, module)| module.base == handle)
            .map(|(name, _)| name.clone())
            .or_else(|| {
                let name = virtual_name(handle)?;
                self.virtual_loaded.contains(name).then(|| name.to_owned())
            })
            .ok_or(LoadError::Windows(ERROR_INVALID_HANDLE))?;
        if symbol.is_empty() {
            return Err(LoadError::Windows(ERROR_PROC_NOT_FOUND));
        }
        let mut tx = Transaction::new(self, traps);
        let target = tx.resolve(name, symbol.to_owned())?;
        tx.bind_pending()?;
        tx.commit(mem, traps);
        Ok(target)
    }
}

/// Atomic admission of a new no-initializer dependency graph. Failed lookup,
/// parsing, relocation, import binding, or a limit leaves no live guest mapping
/// or import trap. Read attempts still count toward the process budget.
struct Transaction<'m, 'a, F> {
    owner: &'m mut RuntimeModules<'a, F>,
    pending: Vec<(String, Image)>,
    names: BTreeMap<String, usize>,
    mapped_bytes: usize,
    bound_imports: usize,
    trap_start: usize,
    previous_traps: BTreeMap<(String, String), usize>,
    added_traps: Vec<Import>,
    virtual_loaded: BTreeSet<String>,
}

impl<'m, 'a, F: FnMut(&str) -> Res<Vec<u8>>> Transaction<'m, 'a, F> {
    fn new(owner: &'m mut RuntimeModules<'a, F>, traps: &[Import]) -> Self {
        let mut previous_traps = BTreeMap::new();
        for (i, trap) in traps.iter().enumerate() {
            previous_traps
                .entry((trap.dll.to_ascii_lowercase(), trap.name.clone()))
                .or_insert(i);
        }
        Self {
            owner,
            pending: Vec::new(),
            names: BTreeMap::new(),
            mapped_bytes: 0,
            bound_imports: 0,
            trap_start: traps.len(),
            previous_traps,
            added_traps: Vec::new(),
            virtual_loaded: BTreeSet::new(),
        }
    }

    fn ensure(&mut self, name: &str) -> DResult<u64> {
        if let Some(module) = self.owner.loaded.get(name) {
            return Ok(module.base);
        }
        if let Some(&id) = self.names.get(name) {
            return Ok(self.pending[id].1.base);
        }
        if let Some(handle) = virtual_handle(name) {
            self.virtual_loaded.insert(name.to_owned());
            return Ok(handle);
        }
        if !matches!(self.owner.backend, Backend::Interpreter | Backend::Hybrid) {
            return Err("dynamic guest module loading requires interpreter or hybrid mode".into());
        }
        if self.owner.loaded.len() + self.pending.len() >= MAX_MODULES {
            return Err("dynamic guest DLL count limit reached".into());
        }
        if self.owner.attempts >= MAX_LOAD_ATTEMPTS {
            return Err("dynamic guest DLL lookup attempt limit reached".into());
        }
        self.owner.attempts += 1;
        let file = (self.owner.read)(name).map_err(|_| LoadError::Windows(ERROR_MOD_NOT_FOUND))?;
        // Unlike initial static linking, dynamic attach/TLS initialization
        // requires loader-lock and thread notification semantics not implemented.
        let mut image =
            pe::load_dll(&file, None).map_err(|e| format!("dynamic loading {name}: {e}"))?;
        if image.entry != 0 || image.tls.is_some() {
            return Err(format!("dynamic initializer/TLS unsupported for {name}").into());
        }
        let len = image.bytes.len();
        self.mapped_bytes = self
            .mapped_bytes
            .checked_add(len)
            .ok_or("dynamic size overflow")?;
        if self.owner.mapped_bytes + self.mapped_bytes > MAX_MAPPED {
            return Err("dynamic guest image memory budget exceeded".into());
        }
        let n = len as u64;
        let mut ranges: Vec<_> = self
            .owner
            .loaded
            .values()
            .map(|m| m.base..m.end)
            .chain(
                self.pending
                    .iter()
                    .map(|(_, m)| m.base..m.base + m.bytes.len() as u64),
            )
            .collect();
        if ranges
            .iter()
            .any(|r| image.base < r.end && r.start < image.base + n)
        {
            ranges.sort_by_key(|r| r.start);
            let mut base = 0x10000;
            for r in ranges {
                if base + n <= r.start {
                    break;
                }
                if base < r.end {
                    base = (r.end + 0xffff) & !0xffff;
                }
            }
            image = pe::load_dll(&file, Some(base))
                .map_err(|e| format!("dynamic rebasing {name}: {e}"))?;
        }
        let base = image.base;
        self.names.insert(name.to_owned(), self.pending.len());
        self.pending.push((name.to_owned(), image));
        Ok(base)
    }

    fn trap(&mut self, name: String, symbol: String) -> DResult<u64> {
        if virtual_handle(&name).is_some() {
            self.virtual_loaded.insert(name.clone());
        }
        let key = (name.clone(), symbol.clone());
        if let Some(&index) = self.previous_traps.get(&key) {
            return Ok(TRAPS + index as u64 * 8);
        }
        let index = self.trap_start + self.added_traps.len();
        if index >= MAX_IMPORTS {
            return Err("dynamic service trap budget exceeded".into());
        }
        self.previous_traps.insert(key, index);
        self.added_traps.push(Import {
            dll: name,
            name: symbol,
            iat: 0,
        });
        Ok(TRAPS + index as u64 * 8)
    }

    /// 'dll' is already canonical, except when following a forwarder.
    fn resolve(&mut self, mut dll: String, mut symbol: String) -> DResult<u64> {
        let mut visited = BTreeSet::new();
        for _ in 0..32 {
            if !visited.insert((dll.clone(), symbol.clone())) {
                return Err(format!("dynamic forwarder cycle at {dll}!{symbol}").into());
            }
            if services::supported(&dll, &symbol) {
                return self.trap(dll, symbol);
            }
            self.ensure(&dll)?;
            let export = if let Some(module) = self.owner.loaded.get(&dll) {
                module.exports.get(&symbol)
            } else if let Some(&id) = self.names.get(&dll) {
                self.pending[id].1.exports.get(&symbol)
            } else {
                // Virtual service namespace has no other exports.
                None
            }
            .cloned()
            .ok_or(LoadError::Windows(ERROR_PROC_NOT_FOUND))?;
            match export {
                Export::Address(addr) => return Ok(addr),
                Export::Forward(next) => {
                    let (d, s) = next
                        .rsplit_once('.')
                        .ok_or("invalid dynamic export forwarder")?;
                    dll = self.owner.canonical(d, Some(&dll))?;
                    symbol = s.to_owned();
                }
            }
        }
        Err("dynamic forwarder depth exceeded".into())
    }

    fn bind_pending(&mut self) -> DResult<()> {
        let mut n = 0;
        while n < self.pending.len() {
            let importer = self.pending[n].0.clone();
            for import in std::mem::take(&mut self.pending[n].1.imports) {
                self.bound_imports += 1;
                if self.owner.bound_imports + self.bound_imports > MAX_IMPORTS {
                    return Err("dynamic import budget exceeded".into());
                }
                let dll = self.owner.canonical(&import.dll, Some(&importer))?;
                let addr = self.resolve(dll, import.name)?;
                self.pending[n].1.bytes[import.iat..import.iat + 8]
                    .copy_from_slice(&addr.to_le_bytes());
            }
            n += 1;
        }
        Ok(())
    }

    fn commit(self, mem: &mut Memory, traps: &mut Vec<Import>) {
        for (name, mut image) in self.pending {
            self.owner.admit_initial(name, &mut image);
            mem.add_image(image);
        }
        self.owner.bound_imports += self.bound_imports;
        self.owner.virtual_loaded.extend(self.virtual_loaded);
        traps.extend(self.added_traps);
    }
}

/// Apply documented Win32-style failure codes for ordinary absence/invalid
/// names/handles. Unimplemented or malformed loader operations stop explicitly.
pub(crate) fn api_result(result: DResult<u64>, last_error: &mut u32) -> Res<u64> {
    match result {
        Ok(value) => Ok(value),
        Err(LoadError::Windows(code)) => {
            *last_error = code;
            Ok(0)
        }
        Err(LoadError::Unsupported(reason)) => Err(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const HELLO: &[u8] = include_bytes!("../fixtures/hello.exe");
    const CORE: &[u8] = include_bytes!("../fixtures/modules/wp-core.dll");
    const FORWARD: &[u8] = include_bytes!("../fixtures/modules/wp-forward.dll");
    const ATTACH: &[u8] = include_bytes!("../fixtures/attach/wp-attach-root.dll");

    fn setup<F: FnMut(&str) -> Res<Vec<u8>>>(
        read: F,
    ) -> (RuntimeModules<'static, F>, Memory, Vec<Import>, u64) {
        let mut root = pe::load(HELLO, None).unwrap();
        let mut store = RuntimeModules::new(None, read, Backend::Interpreter, root.base, 0);
        let pc = root.entry;
        store.admit_initial("hello.exe".into(), &mut root);
        (store, Memory::new(root), Vec::new(), pc)
    }

    #[test]
    fn filenames_use_only_registered_exact_main_or_module_bases() {
        let (store, _, _, pc) = setup(|_| panic!("unexpected module file read"));
        let main = store.module_handle(None, pc).unwrap();
        assert_eq!(store.module_filename(0).unwrap(), r"C:\WinPad\hello.exe");
        assert_eq!(store.module_filename(main).unwrap(), r"C:\WinPad\hello.exe");
        for handle in [main + 1, main + 0x1000, 1, u64::MAX] {
            assert!(matches!(
                store.module_filename(handle),
                Err(LoadError::Windows(ERROR_INVALID_HANDLE))
            ));
        }

        let mut root = pe::load(include_bytes!("../fixtures/modules/client.exe"), None).unwrap();
        let linked_main = root.base;
        let mut linked = RuntimeModules::new(
            None,
            |_: &str| -> Res<Vec<u8>> { panic!("unexpected linked module read") },
            Backend::Interpreter,
            linked_main,
            0,
        );
        linked.admit_initial("client.exe".into(), &mut root);
        let mut dll = pe::load_dll(CORE, None).unwrap();
        let dll_base = dll.base;
        assert_ne!(linked_main, dll_base);
        linked.admit_initial("wp-core.dll".into(), &mut dll);
        assert_eq!(linked.module_filename(0).unwrap(), r"C:\WinPad\client.exe");
        assert_eq!(
            linked.module_filename(linked_main).unwrap(),
            r"C:\WinPad\client.exe"
        );
        assert_eq!(
            linked.module_filename(dll_base).unwrap(),
            r"C:\WinPad\wp-core.dll"
        );
        assert!(matches!(
            linked.module_filename(dll_base + 1),
            Err(LoadError::Windows(ERROR_INVALID_HANDLE))
        ));
    }

    #[test]
    fn filenames_require_virtual_admission_and_do_not_load_modules() {
        let (mut store, mut mem, mut traps, pc) = setup(|_| panic!("unexpected module file read"));
        let kernel32 = virtual_handle("kernel32.dll").unwrap();
        let ole32 = virtual_handle("ole32.dll").unwrap();
        assert!(matches!(
            store.module_filename(kernel32),
            Err(LoadError::Windows(ERROR_INVALID_HANDLE))
        ));
        store.note_traps(&[Import {
            dll: "KERNEL32.DLL".into(),
            name: "GetLastError".into(),
            iat: 0,
        }]);
        assert_eq!(
            store.module_filename(kernel32).unwrap(),
            r"C:\Windows\System32\kernel32.dll"
        );
        assert!(matches!(
            store.module_filename(ole32),
            Err(LoadError::Windows(ERROR_INVALID_HANDLE))
        ));
        assert_eq!(
            store
                .load_library("OLE32", pc, &mut mem, &mut traps)
                .unwrap(),
            ole32
        );
        assert_eq!(
            store.module_filename(ole32).unwrap(),
            r"C:\Windows\System32\ole32.dll"
        );
        assert!(matches!(
            store.module_filename(ole32 + 1),
            Err(LoadError::Windows(ERROR_INVALID_HANDLE))
        ));
        assert!(traps.is_empty());
    }

    #[test]
    fn forwarded_dynamic_export_loads_dependency_transactionally() {
        let reads = RefCell::new(Vec::<String>::new());
        let allow_core = Cell::new(false);
        let (mut store, mut mem, mut traps, pc) = setup(|name| {
            reads.borrow_mut().push(name.to_owned());
            match name {
                "wp-forward.dll" => Ok(FORWARD.to_vec()),
                "wp-core.dll" if allow_core.get() => Ok(CORE.to_vec()),
                _ => Err("not supplied".into()),
            }
        });
        let handle = store
            .load_library("WP-FORWARD", pc, &mut mem, &mut traps)
            .unwrap();
        assert_eq!(mem.load(handle, 2).unwrap(), 0x5a4d);
        let pe = mem.load(handle + 0x3c, 4).unwrap();
        assert_eq!(mem.load(handle + pe, 4).unwrap(), 0x0000_4550);
        assert!(mem.store(handle, 2, 0).is_err());
        assert!(mem.fetch(handle).is_err());
        assert_eq!(
            store.module_handle(Some("wp-forward.dll"), pc).unwrap(),
            handle
        );
        assert_eq!(reads.borrow().as_slice(), ["wp-forward.dll"]);
        // Its export forwards to a DLL that remains absent until GetProcAddress.
        let missing = store
            .get_proc_address(handle, "Answer", &mut mem, &mut traps)
            .unwrap_err();
        assert!(matches!(missing, LoadError::Windows(ERROR_MOD_NOT_FOUND)));
        assert!(store.module_handle(Some("wp-core.dll"), pc).is_err());
        assert!(traps.is_empty());
        allow_core.set(true);
        let addr = store
            .get_proc_address(handle, "Answer", &mut mem, &mut traps)
            .unwrap();
        assert!(mem.fetch(addr).is_ok());
        let core = store.module_handle(Some("wp-core.dll"), pc).unwrap();
        assert_eq!(
            store
                .get_proc_address(core, "Compute", &mut mem, &mut traps)
                .unwrap(),
            addr
        );
        assert_eq!(
            store
                .get_proc_address(core, "#1", &mut mem, &mut traps)
                .unwrap(),
            addr
        );
        assert_eq!(
            store
                .load_library("wp-forward.dll", pc, &mut mem, &mut traps)
                .unwrap(),
            handle
        );
        assert_eq!(traps.len(), 1);
        assert_eq!(
            reads.borrow().as_slice(),
            ["wp-forward.dll", "wp-core.dll", "wp-core.dll"]
        );
    }

    #[test]
    fn unsupported_dynamic_initializers_leave_no_mapping() {
        let (mut store, mut mem, mut traps, pc) = setup(|_| Ok(ATTACH.to_vec()));
        let old = store.mapped_bytes;
        let error = store
            .load_library("wp-attach-root.dll", pc, &mut mem, &mut traps)
            .unwrap_err();
        assert!(matches!(error, LoadError::Unsupported(_)));
        assert!(store.module_handle(Some("wp-attach-root.dll"), pc).is_err());
        assert_eq!(store.mapped_bytes, old);
        assert!(traps.is_empty());
    }

    #[test]
    fn failed_import_binding_discards_new_image_and_traps() {
        let mut invalid_import = CORE.to_vec();
        let old = b"GetCurrentThreadId";
        let at = invalid_import
            .windows(old.len() + 1)
            .position(|s| s[..old.len()] == *old && s[old.len()] == 0)
            .unwrap();
        invalid_import[at..at + old.len()].fill(0);
        invalid_import[at..at + 12].copy_from_slice(b"MissingProbe");
        let (mut store, mut mem, mut traps, pc) = setup(|_| Ok(invalid_import.clone()));
        let before = store.mapped_bytes;
        let result = store.load_library("wp-core.dll", pc, &mut mem, &mut traps);
        assert!(matches!(
            result,
            Err(LoadError::Windows(ERROR_PROC_NOT_FOUND))
        ));
        assert!(store.module_handle(Some("wp-core.dll"), pc).is_err());
        assert_eq!(store.mapped_bytes, before);
        assert!(traps.is_empty());
    }

    #[test]
    fn local_names_and_virtual_handles_do_not_admit_other_files() {
        let (mut store, mut mem, mut traps, pc) = setup(|_| panic!("unexpected module file read"));
        let main = store.module_handle(None, pc).unwrap();
        assert_eq!(store.module_handle(Some("HELLO.EXE"), pc).unwrap(), main);
        for name in [
            "../wp-core.dll",
            "C:\\anything.dll",
            "aux.dll",
            "a/b.dll",
            "x.dll:stream",
        ] {
            assert!(matches!(
                store.load_library(name, pc, &mut mem, &mut traps),
                Err(LoadError::Windows(ERROR_INVALID_NAME))
            ));
        }
        let handle = store
            .load_library("KERNEL32", pc, &mut mem, &mut traps)
            .unwrap();
        assert_eq!(
            store.module_handle(Some("kernel32.dll"), pc).unwrap(),
            handle
        );
        let addr = store
            .get_proc_address(handle, "GetLastError", &mut mem, &mut traps)
            .unwrap();
        assert_eq!(addr, TRAPS);
        assert_eq!(
            store
                .get_proc_address(handle, "GetLastError", &mut mem, &mut traps)
                .unwrap(),
            addr
        );
        assert_eq!(traps.len(), 1);
        assert!(matches!(
            store.get_proc_address(handle, "NotImplemented", &mut mem, &mut traps),
            Err(LoadError::Windows(ERROR_PROC_NOT_FOUND))
        ));
        assert!(matches!(
            store.get_proc_address(handle + 1, "GetLastError", &mut mem, &mut traps),
            Err(LoadError::Windows(ERROR_INVALID_HANDLE))
        ));
    }
}
