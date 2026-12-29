//! Static dependency inventory of an explicitly supplied module store.
//! This does not map executable guest memory, bind imports, or run code.
use crate::{
    apiset::{checked_name, host_name, Schema},
    pe::{self, Export, Metadata},
    services, Res,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_MODULES: usize = 128;
const MAX_FILE: usize = 32 << 20;
const MAX_BYTES: usize = 512 << 20;
const MAX_ITEMS: usize = 262_144;
const MAX_EDGES: usize = 131_072;
const MAX_FORWARD: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Service,
    Export,
    Forward(String),
    MissingModule,
    UnreadableModule,
    MissingSymbol,
    UnresolvedContract,
    InvalidTarget,
    ForwarderCycle,
    ForwarderDepth,
    Budget,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    All,
    Eager,
}

#[derive(Debug)]
pub struct Edge {
    pub importer: String,
    pub requested_module: String,
    pub resolved_module: Option<String>,
    pub symbol: String,
    pub resolution: Resolution,
}

#[derive(Debug)]
pub struct Module {
    pub machine: u16,
    pub dll: bool,
    pub process_attach: bool,
    pub imports: usize,
    pub eager_imports: usize,
    /// Counts metadata map entries, including named and ordinal aliases.
    pub export_keys: usize,
    pub unsupported: Vec<String>,
    pub load_config_lines: Vec<String>,
    pub delay_layout_line: Option<String>,
}

#[derive(Debug)]
pub struct Issue {
    pub module: String,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub scope: Scope,
    pub modules: BTreeMap<String, Module>,
    pub edges: Vec<Edge>,
    pub issues: Vec<Issue>,
    pub truncated: bool,
}
impl Inventory {
    /// Completeness of metadata resolution only, not proof of executable compatibility.
    pub fn complete(&self) -> bool {
        !self.truncated && self.issues.is_empty()
    }

    pub fn report(&self) -> String {
        use std::fmt::Write;
        let mut out = String::from("Static dependency inventory (no execution)\n");
        writeln!(
            out,
            "Modules inspected: {} | Dependency edges: {} | Issues: {} | Truncated: {}",
            self.modules.len(),
            self.edges.len(),
            self.issues.len(),
            self.truncated
        )
        .unwrap();
        writeln!(
            out,
            "Scope: {}",
            match self.scope {
                Scope::All => "eager and delay-loaded imports",
                Scope::Eager => "eager imports only (delay imports reported, not followed)",
            }
        )
        .unwrap();
        for (name, module) in &self.modules {
            writeln!(
                out,
                "module {name}: machine={:#06x}, {}, imports={}, export keys={}",
                module.machine,
                if module.dll { "DLL" } else { "EXE" },
                module.imports,
                module.export_keys
            )
            .unwrap();
            if module.imports != module.eager_imports {
                writeln!(
                    out,
                    "  imports at startup: {} ({} delay-loaded)",
                    module.eager_imports,
                    module.imports - module.eager_imports
                )
                .unwrap();
            }
            if module.process_attach {
                writeln!(out, "  requires DLL process attach initialization").unwrap();
            }
            if let Some(line) = &module.delay_layout_line {
                writeln!(out, "  metadata: {line}").unwrap();
            }
            for line in &module.load_config_lines {
                writeln!(out, "  metadata: {line}").unwrap();
            }
            for unsupported in &module.unsupported {
                writeln!(out, "  loader limitation: {unsupported:?}").unwrap();
            }
        }
        for edge in &self.edges {
            writeln!(
                out,
                "{} -> {}{}!{}: {:?}",
                edge.importer,
                edge.requested_module,
                edge.resolved_module
                    .as_ref()
                    .filter(|n| **n != edge.requested_module)
                    .map(|n| format!(" [{n}]"))
                    .unwrap_or_default(),
                edge.symbol,
                edge.resolution
            )
            .unwrap();
        }
        for issue in &self.issues {
            writeln!(out, "issue [{}]: {:?}", issue.module, issue.detail).unwrap();
        }
        out.push_str("This report is structural metadata only; resolved imports do not prove runtime compatibility.\n");
        out
    }
}

struct Scanner<'a, F> {
    schema: Option<&'a Schema>,
    read: F,
    result: Inventory,
    cache: BTreeMap<String, Result<Metadata, Resolution>>,
    pending: VecDeque<String>,
    bytes: usize,
    items: usize,
}
impl<F: FnMut(&str) -> Res<Vec<u8>>> Scanner<'_, F> {
    fn issue(&mut self, name: &str, detail: impl Into<String>) {
        self.result.issues.push(Issue {
            module: name.to_owned(),
            detail: detail.into(),
        });
    }

    fn budget(&mut self, name: &str, detail: &str) -> Resolution {
        if !self.result.truncated {
            self.issue(name, detail);
            self.result.truncated = true;
        }
        Resolution::Budget
    }

    fn admit(&mut self, name: &str, bytes: &[u8], root: bool) -> Result<(), Resolution> {
        if bytes.len() > MAX_FILE {
            self.issue(name, "module exceeds parser file-size limit");
            return Err(Resolution::UnreadableModule);
        }
        if bytes.len() > MAX_BYTES - self.bytes {
            return Err(self.budget(name, "cumulative module byte budget exceeded"));
        }
        self.bytes += bytes.len();
        let mut metadata = match pe::metadata(bytes) {
            Ok(m) => m,
            Err(e) => {
                self.issue(name, format!("cannot inspect PE metadata: {e}"));
                return Err(Resolution::UnreadableModule);
            }
        };
        let total = metadata.imports.len();
        if self.result.scope == Scope::Eager {
            metadata.imports.truncate(metadata.eager_imports);
        }
        let n = metadata.imports.len() + metadata.exports.len();
        if n > MAX_ITEMS - self.items {
            return Err(self.budget(name, "cumulative metadata item budget exceeded"));
        }
        self.items += n;
        let unsupported = metadata.unsupported.clone();
        if metadata.dll == root {
            self.issue(
                name,
                if root {
                    "root is a DLL rather than an executable"
                } else {
                    "dependency is not marked as a DLL"
                },
            );
        }
        for limitation in &unsupported {
            self.issue(name, format!("loader limitation: {limitation}"));
        }
        self.result.modules.insert(
            name.to_owned(),
            Module {
                machine: metadata.machine,
                dll: metadata.dll,
                process_attach: metadata.process_attach,
                imports: total,
                eager_imports: metadata.eager_imports,
                export_keys: metadata.exports.len(),
                unsupported,
                load_config_lines: metadata
                    .load_config
                    .as_ref()
                    .map(|config| config.report_lines())
                    .unwrap_or_default(),
                delay_layout_line: metadata.delay_layout.as_ref().map(|d| d.report_line()),
            },
        );
        self.cache.insert(name.to_owned(), Ok(metadata));
        self.pending.push_back(name.to_owned());
        Ok(())
    }

    fn ensure(&mut self, name: &str) -> Result<(), Resolution> {
        if let Some(cached) = self.cache.get(name) {
            return cached.as_ref().map(|_| ()).map_err(Clone::clone);
        }
        if self.cache.len() >= MAX_MODULES {
            return Err(self.budget(name, "module count budget exceeded"));
        }
        let result = match (self.read)(name) {
            Ok(bytes) => self.admit(name, &bytes, false),
            Err(e) => {
                self.issue(name, format!("module unavailable in supplied store: {e}"));
                Err(Resolution::MissingModule)
            }
        };
        if let Err(e) = &result {
            self.cache.insert(name.to_owned(), Err(e.clone()));
        }
        result
    }

    fn edge(
        &mut self,
        importer: String,
        dll: String,
        target: Option<String>,
        symbol: String,
        resolution: Resolution,
    ) {
        self.result.edges.push(Edge {
            importer,
            requested_module: dll,
            resolved_module: target,
            symbol,
            resolution,
        });
    }

    fn resolve(&mut self, mut importer: String, mut dll: String, mut symbol: String) {
        let mut visited = BTreeSet::new();
        for depth in 0..=MAX_FORWARD {
            if self.result.edges.len() >= MAX_EDGES {
                self.budget(&importer, "dependency edge budget exceeded");
                return;
            }
            let target = host_name(&dll).and_then(|n| {
                if n.starts_with("api-") || n.starts_with("ext-") {
                    self.schema
                        .ok_or_else(|| "API contract needs an API-set v6 schema".to_string())?
                        .resolve(&n, &importer)
                } else {
                    Ok(n)
                }
            });
            let target = match target {
                Ok(n) => n,
                Err(e) => {
                    self.issue(&importer, format!("cannot resolve {dll}!{symbol}: {e}"));
                    let status = if dll.to_ascii_lowercase().starts_with("api-")
                        || dll.to_ascii_lowercase().starts_with("ext-")
                    {
                        Resolution::UnresolvedContract
                    } else {
                        Resolution::InvalidTarget
                    };
                    self.edge(importer, dll, None, symbol, status);
                    return;
                }
            };
            if !visited.insert((target.clone(), symbol.clone())) {
                self.issue(&importer, format!("forwarder cycle at {target}!{symbol}"));
                self.edge(
                    importer,
                    dll,
                    Some(target),
                    symbol,
                    Resolution::ForwarderCycle,
                );
                return;
            }
            if depth == MAX_FORWARD {
                self.issue(
                    &importer,
                    format!("forwarder depth limit at {target}!{symbol}"),
                );
                self.edge(
                    importer,
                    dll,
                    Some(target),
                    symbol,
                    Resolution::ForwarderDepth,
                );
                return;
            }
            if services::supported(&target, &symbol) {
                self.edge(importer, dll, Some(target), symbol, Resolution::Service);
                return;
            }
            if let Err(e) = self.ensure(&target) {
                self.edge(importer, dll, Some(target), symbol, e);
                return;
            }
            let export = self
                .cache
                .get(&target)
                .unwrap()
                .as_ref()
                .unwrap()
                .exports
                .get(&symbol)
                .cloned();
            match export {
                Some(Export::Address(_)) => {
                    self.edge(importer, dll, Some(target), symbol, Resolution::Export);
                    return;
                }
                Some(Export::Forward(next)) => {
                    let next_target = match next.rsplit_once('.') {
                        Some((d, s)) => (d.to_owned(), s.to_owned()),
                        None => {
                            self.issue(&target, "invalid forwarded export");
                            self.edge(
                                importer,
                                dll,
                                Some(target),
                                symbol,
                                Resolution::InvalidTarget,
                            );
                            return;
                        }
                    };
                    self.edge(
                        importer,
                        dll,
                        Some(target.clone()),
                        symbol,
                        Resolution::Forward(next),
                    );
                    importer = target;
                    (dll, symbol) = next_target;
                }
                None => {
                    self.issue(&importer, format!("missing export {target}!{symbol}"));
                    self.edge(
                        importer,
                        dll,
                        Some(target),
                        symbol,
                        Resolution::MissingSymbol,
                    );
                    return;
                }
            }
        }
    }
}

/// Follow imports and the forwarded exports those imports reach, recording
/// missing dependencies without aborting unrelated paths. The caller owns
/// the authorized module store: `read` receives simple lowercase DLL names
/// only and should supply bounded file reads, never host search or networking.
pub fn inventory<F: FnMut(&str) -> Res<Vec<u8>>>(
    bytes: &[u8],
    executable_name: &str,
    schema: Option<&Schema>,
    read: F,
) -> Res<Inventory> {
    inventory_in_scope(bytes, executable_name, schema, Scope::All, read)
}

/// Eager scope follows dependencies required by the ordinary import table.
/// Delay-load requirements remain visible as loader limitations. No execution
/// semantics or optional import availability are asserted.
pub fn inventory_in_scope<F: FnMut(&str) -> Res<Vec<u8>>>(
    bytes: &[u8],
    executable_name: &str,
    schema: Option<&Schema>,
    scope: Scope,
    read: F,
) -> Res<Inventory> {
    let name = checked_name(executable_name)?;
    if !name.ends_with(".exe") {
        return Err("inventory root must have a .exe filename".into());
    }
    let mut scanner = Scanner {
        schema,
        read,
        result: Inventory {
            scope,
            ..Inventory::default()
        },
        cache: BTreeMap::new(),
        pending: VecDeque::new(),
        bytes: 0,
        items: 0,
    };
    if scanner.admit(&name, bytes, true).is_err() {
        return Err(scanner
            .result
            .issues
            .last()
            .map(|i| i.detail.clone())
            .unwrap_or_else(|| "cannot inspect root executable".into()));
    }
    while let Some(importer) = scanner.pending.pop_front() {
        let imports = std::mem::take(
            &mut scanner
                .cache
                .get_mut(&importer)
                .unwrap()
                .as_mut()
                .unwrap()
                .imports,
        );
        for import in imports {
            if scanner.result.truncated {
                break;
            }
            scanner.resolve(importer.clone(), import.dll, import.name);
        }
        if scanner.result.truncated {
            break;
        }
    }
    Ok(scanner.result)
}
