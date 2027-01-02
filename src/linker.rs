//! Bounded, process-local guest DLL linker. No host dynamic loader is used.
use crate::{
    apiset::{checked_name, host_name, Schema},
    backend::Engine,
    drive,
    dynamic::RuntimeModules,
    initialize::Initializer,
    memory::{Memory, TRAPS},
    pe::{self, Export, Image, Import},
    services, Backend, Outcome, Res, FUEL,
};
use std::collections::{BTreeMap, BTreeSet};

enum Target {
    Address(u64),
    Trap(usize),
    Syscall(&'static str),
}

pub(crate) const MAX_MODULES: usize = 33; // includes main exe
pub(crate) const MAX_MAPPED: usize = 128 << 20;
pub(crate) const MAX_IMPORTS: usize = 32_768;

struct Linker<'a, F> {
    schema: Option<&'a Schema>,
    engine: Engine,
    read: F,
    names: BTreeMap<String, usize>,
    deps: Vec<Vec<usize>>,
    images: Vec<(String, Image)>,
    traps: Vec<Import>,
    syscalls: BTreeSet<&'static str>,
    bytes: usize,
}
impl<F: FnMut(&str) -> Res<Vec<u8>>> Linker<'_, F> {
    fn ensure(&mut self, name: &str) -> Res<usize> {
        if let Some(&n) = self.names.get(name) {
            return Ok(n);
        }
        if self.images.len() == MAX_MODULES {
            return Err("guest DLL count limit reached".into());
        }
        let file = (self.read)(name).map_err(|e| format!("reading {name}: {e}"))?;
        let mut image =
            pe::load_dll_for_attach(&file, None).map_err(|e| format!("loading {name}: {e}"))?;
        let n = image.bytes.len() as u64;
        self.bytes = self
            .bytes
            .checked_add(n as usize)
            .ok_or("guest image length overflow")?;
        if self.bytes > MAX_MAPPED {
            return Err("guest image memory budget exceeded".into());
        }
        let mut ranges: Vec<_> = self
            .images
            .iter()
            .map(|(_, im)| im.base..im.base + im.bytes.len() as u64)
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
            drop(image);
            image = pe::load_dll_for_attach(&file, Some(base))
                .map_err(|e| format!("rebasing {name}: {e}"))?;
        }
        self.engine.add_dll(&file, &image)?;
        let id = self.images.len();
        self.images.push((name.into(), image));
        self.deps.push(Vec::new());
        self.names.insert(name.into(), id);
        Ok(id)
    }
    fn resolve(&mut self, mut importer: String, mut dll: String, mut symbol: String) -> Res<Target> {
        let mut visited = std::collections::BTreeSet::new();
        for _ in 0..32 {
            dll = host_name(&dll)?;
            if dll.starts_with("api-") || dll.starts_with("ext-") {
                dll = self
                    .schema
                    .ok_or("API contract requires a v6 schema")?
                    .resolve(&dll, &importer)?;
            }
            if !visited.insert((dll.clone(), symbol.clone())) {
                return Err(format!("forwarder cycle at {dll}!{symbol}"));
            }
            if let Some(canonical) = services::syscall_name(&dll, &symbol) {
                self.syscalls.insert(canonical);
                return Ok(Target::Syscall(canonical));
            }
            if services::supported(&dll, &symbol) {
                if self.traps.len() == MAX_IMPORTS {
                    return Err("too many linked host calls".into());
                }
                let index = self.traps.len();
                self.traps.push(Import {
                    dll,
                    name: symbol,
                    iat: 0,
                });
                return Ok(Target::Trap(index));
            }
            let importer_index = *self
                .names
                .get(&importer)
                .ok_or("missing importing module")?;
            let id = self.ensure(&dll)?;
            if !self.deps[importer_index].contains(&id) {
                self.deps[importer_index].push(id);
            }
            match self.images[id]
                .1
                .exports
                .get(&symbol)
                .ok_or_else(|| format!("missing export {dll}!{symbol}"))?
            {
                Export::Address(address) => return Ok(Target::Address(*address)),
                Export::Forward(next) => {
                    let (d, s) = next.rsplit_once('.').ok_or("invalid export forwarder")?;
                    importer = dll;
                    dll = d.to_string();
                    symbol = s.to_string();
                }
            }
        }
        Err("guest DLL forwarder depth exceeded".into())
    }
}

/// Resolve only the supplied, simple-name guest modules. The caller supplies the
/// file store; input cannot select a host loader or executable page. Ordinary
/// ARM64 instructions use the interpreter here. Explicit hybrid launches via
/// run_linked_with may compile validated guest code on supported Linux hosts.
pub fn run_linked<F: FnMut(&str) -> Res<Vec<u8>>>(
    bytes: &[u8],
    executable_name: &str,
    schema: Option<&Schema>,
    read: F,
) -> Res<Outcome> {
    run_linked_with(bytes, executable_name, schema, Backend::Interpreter, read)
}

pub fn run_linked_with<F: FnMut(&str) -> Res<Vec<u8>>>(
    bytes: &[u8],
    executable_name: &str,
    schema: Option<&Schema>,
    backend: Backend,
    read: F,
) -> Res<Outcome> {
    let name = checked_name(executable_name)?;
    if !name.ends_with(".exe") {
        return Err("expected a guest .exe filename".into());
    }
    let main = pe::load(bytes, None)?;
    let module = main.base;
    let pc = main.entry;
    let main_len = main.bytes.len();
    let engine = Engine::new_linked(backend, bytes, &main)?;
    let mut linker = Linker {
        engine,
        schema,
        read,
        names: BTreeMap::from([(name.clone(), 0)]),
        deps: vec![Vec::new()],
        bytes: main_len,
        images: vec![(name, main)],
        traps: Vec::new(),
        syscalls: BTreeSet::new(),
    };
    let mut n = 0;
    let mut count = 0;
    let mut pending = Vec::new();
    while n < linker.images.len() {
        let importer = linker.images[n].0.clone();
        for i in std::mem::take(&mut linker.images[n].1.imports) {
            count += 1;
            if count > MAX_IMPORTS {
                return Err("guest import budget exceeded".into());
            }
            let target = linker.resolve(importer.clone(), i.dll, i.name)?;
            pending.push((n, i.iat, target));
        }
        n += 1;
    }
    let syscalls: Vec<String> = linker.syscalls.iter().map(|s| (*s).to_owned()).collect();
    for (image, iat, target) in pending {
        let addr = match target {
            Target::Address(address) => address,
            Target::Trap(index) => TRAPS + 8 * index as u64,
            Target::Syscall(name) => {
                let slot = syscalls
                    .binary_search_by(|n| n.as_str().cmp(name))
                    .map_err(|_| "syscall table entry missing")?;
                crate::memory::syscall_stub_address(slot)?
            }
        };
        linker.images[image].1.bytes[iat..iat + 8].copy_from_slice(&addr.to_le_bytes());
    }
    for name in &syscalls {
        linker.traps.push(Import {
            dll: "ntdll.dll".into(),
            name: name.clone(),
            iat: 0,
        });
    }
    linker.engine.finish_linked()?;
    let mut inits = Vec::new();
    let mut tls = Vec::new();
    if linker
        .images
        .iter()
        .enumerate()
        .any(|(i, (_, im))| im.tls.is_some() || i != 0 && im.entry != 0)
    {
        let mut states = vec![0u8; linker.images.len()];
        for n in init_order(0, &linker.deps, &mut states)? {
            let (name, im) = &linker.images[n];
            if let Some(recipe) = &im.tls {
                for &entry in &recipe.callbacks {
                    inits.push(Initializer {
                        name: name.clone(),
                        base: im.base,
                        entry,
                        tls_callback: true,
                    });
                }
                tls.push(recipe.clone());
            }
            if n != 0 && im.entry != 0 {
                inits.push(Initializer {
                    name: name.clone(),
                    base: im.base,
                    entry: im.entry,
                    tls_callback: false,
                });
            }
        }
    }
    let mut runtime = RuntimeModules::new(schema, linker.read, backend, module, count);
    let mut imgs = linker.images.into_iter();
    let (name, mut main) = imgs.next().unwrap();
    runtime.admit_initial(name, &mut main);
    let mut mem = Memory::new(main);
    for (name, mut im) in imgs {
        runtime.admit_initial(name, &mut im);
        mem.add_image(im);
    }
    mem.map_syscall_stubs(syscalls.len())?;
    drive(
        mem,
        linker.engine,
        linker.traps,
        syscalls,
        module,
        pc,
        FUEL,
        backend,
        inits,
        tls,
        runtime,
        crate::window::Window::default(),
    )
}

// Bounded by MAX_MODULES. Reject cycles for process-attach rather than
// guessing at Windows' behavior with partially initialized modules.
fn init_order(n: usize, deps: &[Vec<usize>], states: &mut [u8]) -> Res<Vec<usize>> {
    match states[n] {
        2 => return Ok(Vec::new()),
        1 => return Err("cyclic DLL process-attach dependencies unsupported".into()),
        _ => (),
    }
    states[n] = 1;
    let mut post = Vec::new();
    for &child in &deps[n] {
        post.extend(init_order(child, deps, states)?);
    }
    states[n] = 2;
    post.push(n);
    Ok(post)
}
