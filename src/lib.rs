
//! WinPad's interpreter and per-run compatibility environment.
pub mod apiset;
pub mod arm64_compile;
mod dvrt;
mod dynamic;
pub use dvrt::FixupSummary;

/// Exercise only the bundled original immutable-metadata/data transaction.
/// No imported PE, file or executable-memory input is accepted.
pub fn dvrt_selftest() -> Result<String, String> {
    dvrt::selftest()
}
mod initialize;
pub mod inventory;
mod linker;
pub use linker::{run_linked, run_linked_with};
#[cfg(any(target_os = "ios", all(test, target_os = "macos", target_arch = "aarch64")))]
mod apple_jit;
mod backend;
pub use backend::{Backend, BlockStats, NativeStats};
mod bridge;
#[cfg(native_jit)]
mod compiler;
mod cpu;
mod heap;
mod heap_api;
mod ir;
#[cfg(native_jit)]
mod jit;
pub mod media;
mod memory;
pub mod pe;
mod process_env;
mod process_env_api;
mod services;
mod sync;
mod unwind;
mod unwind_api;
pub use heap::HeapStats;
mod vmem;
mod vmem_api;
pub use vmem::VmStats;
mod window;
pub use window::GuestInput;

use cpu::{Cpu, Event};
use initialize::{Attach, Initializer, NotificationReason};
use memory::{Memory, TRAPS};
use services::{Services, THREAD_BASE};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use sync::{SyncError, SyncObjects, Wake};
type Res<T> = Result<T, String>;

const FUEL: u64 = 4_000_000;
const MAX_CALLS: u64 = 100_000;
const MAX_THREADS: usize = 8;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = u32::MAX;
const MAX_FINITE_WAIT_MS: u32 = 1_000;
const MAX_TOTAL_FINITE_WAIT_MS: u32 = 4_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitTarget {
    Thread(usize),
    Sync(u64),
}
#[derive(Clone, Copy, Debug)]
struct PendingWait {
    target: WaitTarget,
    deadline: Option<Instant>,
}

#[derive(Debug)]
pub struct Outcome {
    pub backend: Backend,
    /// Guest instructions completed by native JIT calls.
    pub jit_steps: u64,
    pub native: NativeStats,
    /// From process startup through guest exit, including JIT compilation.
    pub elapsed: Duration,
    pub blocks: BlockStats,
    pub exit: u32,
    pub steps: u64,
    pub threads: usize,
    pub calls: BTreeMap<String, u64>,
    pub output: Vec<u8>,
    pub frame: Option<Vec<u8>>,
    /// Guest data arena at process exit, before the runtime drops all
    /// live allocations. Peaks distinguish released storage from leaks.
    pub virtual_memory: VmStats,
    /// Default guest process heap before process disposal.
    pub heap: HeapStats,
}
impl Outcome {
    pub fn report(&self) -> String {
        let mode = match self.backend {
            Backend::Interpreter => "Interpreter",
            Backend::Jit => "LLVM JIT",
            Backend::Hybrid if cfg!(target_os = "ios") => match (self.native.aot_calls > 0, self.native.jit_calls > 0) {
                (true, true) => "Hybrid AOT + JIT",
                (true, false) => "Hybrid AOT (no JIT calls)",
                (false, true) => "Hybrid JIT",
                (false, false) => "Hybrid interpreter fallback",
            },
            Backend::Hybrid => "Hybrid AOT + JIT",
            Backend::Aot => "AOT",
            Backend::Block => "Portable blocks",
        };
        let mut s = format!(
            "Exit code {}\n{} {} steps, {} thread(s)",
            self.exit, self.steps, mode, self.threads
        );
        if matches!(self.backend, Backend::Aot | Backend::Jit | Backend::Hybrid) {
            // Keep the existing two-line Swift report header.
            let n = self.native;
            s.push_str(&format!(
                concat!(" | Native AOT {} calls / {} instructions, JIT {} calls / {} instructions, ",
                        "{} interpreted, cache {} hits / {} misses, {} JIT compilations ({:.3} ms), runtime {:.3} ms"),
                n.aot_calls, n.aot_steps, n.jit_calls, n.jit_steps, n.interpreted,
                n.cache_hits, n.cache_misses, n.compilations,
                n.compile_time.as_secs_f64()*1000., self.elapsed.as_secs_f64()*1000.
            ));
        }
        s.push('\n');
        if self.backend == Backend::Block {
            s.push_str(&format!(
                "Portable block dispatches {}, guest instructions {}, longest slice {} (no native JIT)\n",
                self.blocks.dispatches, self.blocks.instructions, self.blocks.max_slice
            ));
        }
        for (name, n) in &self.calls {
            s.push_str(&format!("{name} × {n}\n"));
        }
        let vm = self.virtual_memory;
        if vm.peak_reserved_bytes != 0 {
            s.push_str(&format!(
                "Guest virtual memory at exit: {} reserved bytes, {} committed bytes, {} allocations; peak {} reserved / {} committed bytes\n",
                vm.reserved_bytes, vm.committed_bytes, vm.allocations, vm.peak_reserved_bytes, vm.peak_committed_bytes
            ));
        }
        let heap = self.heap;
        if heap.peak_live_count != 0 {
            s.push_str(&format!("Guest heap at exit: {} live blocks, {} requested bytes; peak {} blocks / {} requested bytes\n", heap.live_count, heap.live_bytes, heap.peak_live_count, heap.peak_live_bytes));
        }
        if !self.output.is_empty() {
            s.push_str("\nGuest stdout\n");
            for ch in String::from_utf8_lossy(&self.output).chars() {
                if ch.is_control() && !matches!(ch, '\r' | '\n' | '\t') {
                    s.extend(ch.escape_default())
                } else {
                    s.push(ch)
                }
            }
        }
        s
    }
}
struct Thread {
    cpu: Cpu,
    // Canonical identity is host-owned; guest writes to x18 or TEB contents
    // must never redirect notification preparation or release another thread.
    teb: u64,
    waiting: Option<PendingWait>,
    exit: Option<u32>,
    pending_exit: Option<u32>,
    notification: Option<Attach>,
    closed: bool,
    error: u32,
    apartment: Option<(u32, u32)>,
}
impl Thread {
    fn new(mem: &mut Memory, id: usize, pc: u64, arg: u64, tls: &[pe::Tls]) -> Res<Self> {
        let cpu = Cpu::new(mem, id, pc, arg)?;
        let teb = cpu.x[18];
        mem.initialize_tls(teb, tls)?;
        Ok(Self {
            cpu,
            teb,
            waiting: None,
            exit: None,
            pending_exit: None,
            notification: None,
            closed: id == 0,
            error: 0,
            apartment: None,
        })
    }

    fn check_teb(&self) -> Res<()> {
        if self.cpu.x[18] != self.teb {
            return Err("guest thread did not preserve canonical x18/TEB".into());
        }
        Ok(())
    }

    fn install_notification(
        &mut self,
        mem: &mut Memory,
        inits: &[Initializer],
        reason: NotificationReason,
    ) -> Res<bool> {
        if self.notification.is_some() || self.exit.is_some() {
            return Err("invalid thread notification state".into());
        }
        self.check_teb()?;
        let attach = Attach::begin_thread(&mut self.cpu, mem, inits.to_vec(), reason)?;
        let active = attach.active().is_some();
        if active {
            self.notification = Some(attach);
        }
        Ok(active)
    }

    fn finish_exit(&mut self, mem: &mut Memory, status: u32) -> Res<()> {
        if self.notification.is_some() || self.exit.is_some() || self.waiting.is_some() {
            return Err("invalid thread exit state".into());
        }
        self.check_teb()?;
        mem.release_thread(self.teb)?;
        self.waiting = None;
        self.pending_exit = None;
        self.apartment = None;
        // Publishing exit after detach and memory release is the thread
        // object's signalled transition; waiters see no earlier completion.
        self.exit = Some(status);
        Ok(())
    }

    /// Return true while an exclusive detach sequence has to run.
    fn begin_exit(&mut self, mem: &mut Memory, status: u32, detach: &[Initializer]) -> Res<bool> {
        if self.pending_exit.is_some() {
            return Err("thread already exiting".into());
        }
        if self.install_notification(mem, detach, NotificationReason::ThreadDetach)? {
            self.pending_exit = Some(status);
            Ok(true)
        } else {
            self.finish_exit(mem, status)?;
            Ok(false)
        }
    }
}
/// Complete a guest wait exactly once, before that guest resumes execution.
/// Synchronization grants are reserved at the signaling/release operation,
/// not when a thread next obtains a scheduler quantum.
fn finish_wait(t: &mut Thread, target: WaitTarget, status: u32) -> Res<()> {
    if t.exit.is_some() || t.notification.is_some() || t.waiting.is_none_or(|w| w.target != target)
    {
        return Err("inconsistent guest wait completion".into());
    }
    t.waiting = None;
    t.cpu.x[0] = u64::from(status);
    Ok(())
}

fn deliver_wakes(threads: &mut [Thread], wakes: Vec<Wake>) -> Res<()> {
    for wake in wakes {
        let t = threads
            .get_mut(wake.thread)
            .ok_or("invalid synchronization waiter")?;
        finish_wait(t, WaitTarget::Sync(wake.handle), wake.status)?;
    }
    Ok(())
}

fn refresh_waits(threads: &mut [Thread], objects: &mut SyncObjects, now: Instant) -> Res<()> {
    for i in 0..threads.len() {
        let Some(w) = threads[i].waiting else {
            continue;
        };
        // A cleanly terminated thread has already finished TLS/DllMain
        // notifications and relinquished its owned mutexes.
        if let WaitTarget::Thread(target) = w.target {
            let target = threads
                .get(target)
                .ok_or("invalid guest thread wait target")?;
            if target.exit.is_some() {
                finish_wait(&mut threads[i], w.target, WAIT_OBJECT_0)?;
                continue;
            }
        }
        if w.deadline.is_some_and(|deadline| deadline <= now) {
            if let WaitTarget::Sync(handle) = w.target {
                objects.cancel_waiter(handle, i)?;
            }
            finish_wait(&mut threads[i], w.target, WAIT_TIMEOUT)?;
        }
    }
    Ok(())
}

/// Only charge blocking finite requests. Infinite waits must have another
/// runnable source of progress; a fully blocked cycle is rejected rather
/// than sleeping indefinitely on the host. Time is monotonic and bounded.
fn block_wait(
    threads: &mut [Thread],
    objects: &mut SyncObjects,
    id: usize,
    target: WaitTarget,
    timeout: u32,
    finite_budget: &mut u32,
) -> Res<u64> {
    if timeout == 0 {
        return Ok(u64::from(WAIT_TIMEOUT));
    }
    if threads[id].waiting.is_some()
        || threads[id].exit.is_some()
        || threads[id].notification.is_some()
    {
        return Err("invalid blocking wait context".into());
    }
    let deadline = if timeout == u32::MAX {
        None
    } else {
        if timeout > MAX_FINITE_WAIT_MS {
            return Err("finite blocking wait exceeds 1000 ms bound".into());
        }
        if timeout > MAX_TOTAL_FINITE_WAIT_MS - *finite_budget {
            return Err("finite blocking wait cumulative budget exhausted".into());
        }
        *finite_budget += timeout;
        Some(
            Instant::now()
                .checked_add(Duration::from_millis(u64::from(timeout)))
                .ok_or("wait deadline overflow")?,
        )
    };
    if let WaitTarget::Sync(handle) = target {
        objects.register_waiter(handle, id)?;
    }
    threads[id].waiting = Some(PendingWait { target, deadline });
    // Placeholder register value; finish_wait installs the actual result
    // before guest execution is allowed again.
    Ok(0)
}

fn sync_failure(error: SyncError, last_error: &mut u32, failure: u64) -> Res<u64> {
    if let Some(code) = error.win32_code() {
        *last_error = code;
        Ok(failure)
    } else {
        Err(error.to_string())
    }
}

pub fn run(bytes: &[u8]) -> Res<Outcome> {
    execute(bytes, None, FUEL)
}
pub fn execute(bytes: &[u8], base: Option<u64>, fuel: u64) -> Res<Outcome> {
    launch(
        bytes,
        base,
        fuel,
        Backend::Interpreter,
        window::Window::default(),
    )
}
pub fn run_with(bytes: &[u8], backend: Backend) -> Res<Outcome> {
    launch(bytes, None, FUEL, backend, window::Window::default())
}
/// Run an isolated guest with a finite host-supplied typed event script.
/// Events never interact with native windows, the host input system, or
/// other processes. All effects occur through actual guest WNDPROC code.
pub fn run_with_input(bytes: &[u8], backend: Backend, events: &[GuestInput]) -> Res<Outcome> {
    let window = window::Window::with_input(events)?;
    launch(bytes, None, FUEL, backend, window)
}
/// One bounded input demonstration using the bundled original ARM64 EXE.
/// Not a persistent Windows desktop or native user-input injection.
pub fn run_input_sample(backend: Backend, key: u8, x: u16, y: u16) -> Res<Outcome> {
    if !matches!(key, b'A' | b'B') {
        return Err("input sample expects virtual key A or B".into());
    }
    run_with_input(
        include_bytes!("../fixtures/input/input-root.exe"),
        backend,
        &[
            GuestInput::Focus(false),
            GuestInput::Focus(true),
            GuestInput::Key {
                virtual_key: key,
                down: true,
            },
            GuestInput::Key {
                virtual_key: key,
                down: false,
            },
            GuestInput::Pointer { x, y, down: true },
            GuestInput::Pointer { x, y, down: false },
            GuestInput::Close,
        ],
    )
}
fn launch(
    bytes: &[u8],
    base: Option<u64>,
    fuel: u64,
    backend: Backend,
    window: window::Window,
) -> Res<Outcome> {
    let mut image = pe::load(bytes, base)?;
    let engine = backend::Engine::new(backend, bytes, &image)?;
    let mut imports = Vec::new();
    let mut syscall_names = std::collections::BTreeSet::new();
    let mut bindings = Vec::new();
    for imp in std::mem::take(&mut image.imports) {
        let iat = imp.iat;
        if let Some(canonical) = services::syscall_name(&imp.dll, &imp.name) {
            syscall_names.insert(canonical);
            bindings.push((iat, None, Some(canonical)));
        } else if services::supported(&imp.dll, &imp.name) {
            let index = imports.len();
            imports.push(imp);
            bindings.push((iat, Some(index), None));
        } else {
            return Err(format!("unsupported import {}!{}", imp.dll, imp.name));
        }
    }
    let syscalls: Vec<String> = syscall_names.into_iter().map(str::to_owned).collect();
    for (iat, trap, syscall) in bindings {
        let target = match (trap, syscall) {
            (Some(index), None) => TRAPS + 8 * index as u64,
            (None, Some(name)) => {
                let slot = syscalls
                    .binary_search_by(|n| n.as_str().cmp(name))
                    .map_err(|_| "syscall table entry missing")?;
                memory::syscall_stub_address(slot)?
            }
            _ => return Err("invalid import binding".into()),
        };
        image.bytes[iat..iat + 8].copy_from_slice(&target.to_le_bytes());
    }
    for name in &syscalls {
        imports.push(pe::Import {
            dll: "ntdll.dll".into(),
            name: name.clone(),
            iat: 0,
        });
    }
    let module = image.base;
    let pc = image.entry;
    let mut inits = Vec::new();
    if let Some(tls) = &image.tls {
        for &entry in &tls.callbacks {
            inits.push(initialize::Initializer {
                name: "main.exe".into(),
                base: module,
                entry,
                tls_callback: true,
            });
        }
    }
    let tls = image.tls.take().into_iter().collect();
    let mut runtime = dynamic::RuntimeModules::new(
        None,
        |_: &str| Err("no linked guest module store".into()),
        backend,
        module,
        imports.len(),
    );
    runtime.admit_initial("main.exe".into(), &mut image);
    let mut mem = Memory::new(image);
    mem.map_syscall_stubs(syscalls.len())?;
    drive(
        mem,
        engine,
        imports,
        syscalls,
        module,
        pc,
        fuel,
        backend,
        inits,
        tls,
        runtime,
        window,
    )
}

fn drive<F: FnMut(&str) -> Res<Vec<u8>>>(
    mut mem: Memory,
    mut engine: backend::Engine,
    mut imports: Vec<pe::Import>,
    syscalls: Vec<String>,
    module: u64,
    pc: u64,
    fuel: u64,
    backend: Backend,
    initializers: Vec<initialize::Initializer>,
    tls: Vec<pe::Tls>,
    mut runtime: dynamic::RuntimeModules<'_, F>,
    window: window::Window,
) -> Res<Outcome> {
    let started = Instant::now();
    let trap_count = imports
        .len()
        .checked_sub(syscalls.len())
        .ok_or("invalid syscall table")?;
    runtime.note_traps(&imports);
    // Command line comes from validated guest identity, never the host
    // executable path or environment. It is immutable throughout this run.
    let executable = runtime
        .module_filename(0)
        .map_err(|e| format!("guest process identity: {e:?}"))?;
    mem.environment_mut().set_command_line(&executable)?;
    // Static index destinations are process-wide; the TLS vectors/blocks
    // belong to each thread independently, including the initial thread.
    mem.assign_tls_indices(&tls)?;
    let mut threads = vec![Thread::new(&mut mem, 0, pc, 0, &tls)?];
    let detach_initializers = initialize::thread_detach_order(&initializers, module, false);
    let initial_thread_detach = initialize::thread_detach_order(&initializers, module, true);
    let attach = Attach::begin(&mut threads[0].cpu, &mut mem, initializers.clone())?;
    let mut notification_owner = if attach.active().is_some() {
        threads[0].notification = Some(attach);
        Some(0)
    } else {
        None
    };
    let mut service = Services::default();
    service.window = window;
    let mut objects = SyncObjects::default();
    let mut finite_budget = 0;
    let mut remaining = fuel.min(FUEL);
    let mut calls = BTreeMap::new();
    let mut call_count = 0;
    let mut turn = 0;
    // Cooperative scheduling. Waits and child execution share one process budget.
    let exit = 'process: loop {
        refresh_waits(&mut threads, &mut objects, Instant::now())?;
        let count = threads.len();
        // A process/thread initializer sequence owns the CPU until its
        // sequence finishes, including across every quantum and service trap.
        // No simulated loader-lock concurrency or interleaving is allowed.
        let id = if let Some(owner) = notification_owner {
            let t = threads.get(owner).ok_or("invalid notification owner")?;
            if t.exit.is_some()
                || t.waiting.is_some()
                || !t
                    .notification
                    .as_ref()
                    .is_some_and(|n| n.active().is_some())
            {
                return Err("invalid active thread notification".into());
            }
            owner
        } else {
            if let Some(id) = (0..count)
                .map(|i| (i + turn) % count)
                .find(|&i| threads[i].exit.is_none() && threads[i].waiting.is_none())
            {
                id
            } else if let Some(deadline) = threads
                .iter()
                .filter_map(|t| t.waiting.and_then(|w| w.deadline))
                .min()
            {
                // Only sleep when there is no runnable guest. A bounded
                // monotonic deadline is the sole external source of progress.
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                continue;
            } else {
                return Err(
                    "no runnable threads (wait cycle or unsignaled synchronization object)".into(),
                );
            }
        };
        let event = threads[id].cpu.run(&mut mem, &mut remaining, &mut engine)?;
        // Deadlines can expire during a guest quantum. Retire expired
        // waiters before handling a signal/release/exit at this boundary.
        refresh_waits(&mut threads, &mut objects, Instant::now())?;
        let event = match event {
            Event::Syscall(slot) => {
                let index = trap_count
                    .checked_add(slot)
                    .ok_or("invalid syscall slot")?;
                let imp = imports.get(index).ok_or("invalid syscall slot")?;
                if syscalls.get(slot).map(String::as_str) != Some(imp.name.as_str()) {
                    return Err("syscall stub table mismatch".into());
                }
                mem.verify_syscall_stub(slot)?;
                Event::Import(index)
            }
            other => other,
        };
        match event {
            Event::Syscall(_) => unreachable!(),
            Event::Quantum => (),
            Event::Return(status) => {
                let t = &mut threads[id];
                if let Some(notification) = &mut t.notification {
                    if notification_owner != Some(id)
                        || !notification.returned(&mut t.cpu, &mut mem, status)?
                    {
                        return Err("unexpected thread notification return".into());
                    }
                    if notification.active().is_none() {
                        t.notification = None;
                        notification_owner = None;
                        t.check_teb()?;
                        if let Some(status) = t.pending_exit {
                            t.finish_exit(&mut mem, status)?;
                            deliver_wakes(&mut threads, objects.thread_exit(id)?)?;
                        }
                    }
                } else if id == 0 {
                    // Main's ordinary return is process exit, as before.
                    // Process-detach notifications are intentionally absent.
                    break status;
                } else if t.begin_exit(&mut mem, status, &detach_initializers)? {
                    notification_owner = Some(id);
                } else {
                    deliver_wakes(&mut threads, objects.thread_exit(id)?)?;
                }
            }
            Event::Import(index) => {
                if call_count >= MAX_CALLS {
                    return Err("API budget exhausted".into());
                }
                call_count += 1;
                let imp = imports.get(index).ok_or("invalid import target")?;
                let (imp_dll, imp_name) = (imp.dll.clone(), imp.name.clone());
                if let Some(notification) = &threads[id].notification {
                    let name = notification.active().ok_or("invalid initializer trap")?;
                    if notification_owner != Some(id) {
                        return Err("unexpected initializer trap without exclusive owner".into());
                    }
                    // Do not pretend loader-lock calls, waits, COM, or UI
                    // callbacks may run concurrently with initializers.
                    if !matches!(
                        imp_name.as_str(),
                        "GetCurrentThreadId"
                            | "GetModuleHandleW"
                            | "GetModuleHandleA"
                            | "GetLastError"
                            | "SetLastError"
                    ) {
                        return Err(format!(
                            "{name} initializer: {}!{} unsupported during {}",
                            imp_dll,
                            imp_name,
                            notification.reason_label()
                        ));
                    }
                }
                *calls.entry(imp_name.clone()).or_default() += 1;
                let args = threads[id].cpu.x;
                let [a, b, c, d, e, f, ..] = args;
                if imp_name == "ExitThread" {
                    // ExitThread does not return. In particular, do not
                    // assign a normal API result into x0 after constructing
                    // a detach callback CPU, where x0 is the module argument.
                    let detach = if id == 0 {
                        &initial_thread_detach
                    } else {
                        &detach_initializers
                    };
                    if threads[id].begin_exit(&mut mem, a as u32, detach)? {
                        notification_owner = Some(id);
                    } else {
                        deliver_wakes(&mut threads, objects.thread_exit(id)?)?;
                    }
                    if threads.iter().all(|t| t.exit.is_some()) {
                        break 'process a as u32;
                    }
                    turn = (id + 1) % threads.len();
                    continue;
                }
                let handle = a.wrapping_sub(THREAD_BASE) as usize;
                let thread = threads.get(handle).filter(|t| !t.closed);
                let result = match imp_name.as_str() {
                    "ExitProcess" => break 'process a as u32,
                    "RtlCaptureStackBackTrace" => {
                        let t = &threads[id];
                        unwind_api::capture(
                            &mut mem,
                            t.teb,
                            t.cpu.sp,
                            t.cpu.x[29],
                            t.cpu.pc,
                            &args,
                        )?
                    }
                    "GetModuleFileNameW" => match runtime.module_filename(a) {
                        Ok(path) => process_env_api::module_filename(
                            &path,
                            b,
                            c as u32,
                            &mut mem,
                            &mut threads[id].error,
                        )?,
                        Err(dynamic::LoadError::Windows(code)) => {
                            threads[id].error = code;
                            0
                        }
                        Err(dynamic::LoadError::Unsupported(reason)) => return Err(reason),
                    },
                    "GetModuleHandleA" | "GetModuleHandleW" => {
                        let name = if a == 0 {
                            None
                        } else if imp_name == "GetModuleHandleW" {
                            Some(mem.wide(a)?)
                        } else {
                            Some(dynamic::ascii_z(&mem, a)?)
                        };
                        let result = runtime.module_handle(name.as_deref(), threads[id].cpu.pc);
                        dynamic::api_result(result, &mut threads[id].error)?
                    }
                    "LoadLibraryA" | "LoadLibraryW" => {
                        if id != 0 || threads.len() != 1 {
                            return Err(
                                "dynamic loader supports only the initial guest thread".into()
                            );
                        }
                        let name = if imp_name == "LoadLibraryW" {
                            mem.wide(a)?
                        } else {
                            dynamic::ascii_z(&mem, a)?
                        };
                        let result =
                            runtime.load_library(&name, threads[id].cpu.pc, &mut mem, &mut imports);
                        dynamic::api_result(result, &mut threads[id].error)?
                    }
                    "GetProcAddress" => {
                        if id != 0 || threads.len() != 1 {
                            return Err(
                                "dynamic loader supports only the initial guest thread".into()
                            );
                        }
                        let symbol = if b > 0 && b <= 0xffff {
                            format!("#{b}")
                        } else if b == 0 {
                            String::new()
                        } else {
                            let name = dynamic::ascii_z(&mem, b)?;
                            if name.starts_with('#') {
                                String::new()
                            } else {
                                name
                            }
                        };
                        let result = runtime.get_proc_address(a, &symbol, &mut mem, &mut imports);
                        dynamic::api_result(result, &mut threads[id].error)?
                    }
                    "RegisterClassW" | "CreateWindowExW" | "DestroyWindow" | "PostMessageW"
                    | "GetMessageW" | "PostQuitMessage" | "DispatchMessageW" | "DefWindowProcW"
                    | "GetClientRect" | "GetFocus" | "InvalidateRect" | "ValidateRect"
                    | "BeginPaint" | "EndPaint"
                        if id == 0 =>
                    {
                        service
                            .window
                            .call(&imp_name, &mut threads[id].cpu, &mut mem, module)?
                    }
                    "CoInitializeEx" if a == 0 && matches!(b as u32, 0 | 2) => {
                        match &mut threads[id].apartment {
                            Some((model, _)) if *model != b as u32 => 0x80010106, // RPC_E_CHANGED_MODE
                            Some((_, depth)) => {
                                *depth += 1;
                                1
                            }
                            None => {
                                threads[id].apartment = Some((b as u32, 1));
                                0
                            }
                        }
                    }
                    "CoUninitialize" => {
                        let (_, depth) = threads[id]
                            .apartment
                            .as_mut()
                            .ok_or("COM apartment is not initialized")?;
                        *depth -= 1;
                        if *depth == 0 {
                            threads[id].apartment = None
                        }
                        0
                    }
                    "GetCurrentThreadId" => id as u64 + 1,
                    "CreateThread" => {
                        if a != 0 || b != 0 || e as u32 != 0 {
                            return Err("unsupported thread attributes".into());
                        }
                        if threads.len() == MAX_THREADS {
                            return Err("thread limit exceeded".into());
                        }
                        let next = threads.len();
                        let mut child = Thread::new(&mut mem, next, c, d, &tls)?;
                        if child.install_notification(
                            &mut mem,
                            &initializers,
                            NotificationReason::ThreadAttach,
                        )? {
                            notification_owner = Some(next);
                        }
                        threads.push(child);
                        if f != 0 {
                            mem.store(f, 4, next as u64 + 1)?
                        }
                        THREAD_BASE + next as u64
                    }
                    "CreateEventW" => {
                        if a != 0 || d != 0 {
                            return Err(
                                "named or attributed synchronization objects unsupported".into()
                            );
                        }
                        objects.create_event(b as u32 != 0, c as u32 != 0)?
                    }
                    "CreateMutexW" => {
                        if a != 0 || c != 0 {
                            return Err(
                                "named or attributed synchronization objects unsupported".into()
                            );
                        }
                        objects.create_mutex((b as u32 != 0).then_some(id))?
                    }
                    "SetEvent" | "ResetEvent" | "ReleaseMutex" => {
                        let action = match imp_name.as_str() {
                            "SetEvent" => objects.set_event(a),
                            "ResetEvent" => objects.reset_event(a).map(|()| Vec::new()),
                            "ReleaseMutex" => objects.release_mutex(a, id),
                            _ => unreachable!(),
                        };
                        match action {
                            Ok(wakes) => {
                                deliver_wakes(&mut threads, wakes)?;
                                1
                            }
                            Err(error) => sync_failure(error, &mut threads[id].error, 0)?,
                        }
                    }
                    "WaitForSingleObject" => {
                        let timeout = b as u32;
                        if let Some(t) = thread {
                            if t.exit.is_some() {
                                u64::from(WAIT_OBJECT_0)
                            } else {
                                block_wait(
                                    &mut threads,
                                    &mut objects,
                                    id,
                                    WaitTarget::Thread(handle),
                                    timeout,
                                    &mut finite_budget,
                                )?
                            }
                        } else if sync::is_sync_handle(a) {
                            match objects.try_wait(a, id) {
                                Ok(Some(status)) => u64::from(status),
                                Ok(None) => block_wait(
                                    &mut threads,
                                    &mut objects,
                                    id,
                                    WaitTarget::Sync(a),
                                    timeout,
                                    &mut finite_budget,
                                )?,
                                Err(error) => sync_failure(
                                    error,
                                    &mut threads[id].error,
                                    u64::from(WAIT_FAILED),
                                )?,
                            }
                        } else {
                            threads[id].error = 6;
                            u64::from(WAIT_FAILED)
                        }
                    }
                    "GetExitCodeThread" => {
                        if let Some(t) = thread {
                            mem.store(b, 4, t.exit.unwrap_or(259) as u64)?;
                            1
                        } else {
                            threads[id].error = 6;
                            0
                        }
                    }
                    "CloseHandle" if thread.is_some() => {
                        if threads.iter().any(|t| {
                            t.waiting
                                .is_some_and(|w| w.target == WaitTarget::Thread(handle))
                        }) {
                            return Err(
                                "closing thread handle with a pending wait is unsupported".into()
                            );
                        }
                        threads[handle].closed = true;
                        1
                    }
                    "CloseHandle" if sync::is_sync_handle(a) => match objects.close(a) {
                        Ok(()) => 1,
                        Err(error) => sync_failure(error, &mut threads[id].error, 0)?,
                    },
                    name => service
                        .call(name, &args, &mut mem, &mut threads[id].error, id)
                        .map_err(|e| format!("{}!{name}: {e}", imp_dll))?,
                };
                threads[id].cpu.x[0] = result;
            }
        }
        if threads.iter().all(|t| t.exit.is_some()) {
            break threads[id].exit.unwrap();
        }
        turn = (id + 1) % threads.len();
    };
    Ok(Outcome {
        backend,
        jit_steps: engine.native_stats().jit_steps,
        native: engine.native_stats(),
        elapsed: started.elapsed(),
        blocks: engine.block_stats(),
        exit,
        steps: fuel.min(FUEL) - remaining,
        threads: threads.len(),
        calls,
        output: service.output,
        frame: service.frame,
        virtual_memory: mem.arena().stats(),
        heap: mem.heap().stats(),
    })
}

#[cfg(test)]
mod thread_lifecycle_tests {
    use super::*;

    fn wait_test_threads() -> (Memory, Vec<Thread>) {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let entry = image.entry;
        let mut mem = Memory::new(image);
        mem.assign_tls_indices(&[]).unwrap();
        let first = Thread::new(&mut mem, 0, entry, 0, &[]).unwrap();
        let second = Thread::new(&mut mem, 1, entry, 0, &[]).unwrap();
        (mem, vec![first, second])
    }

    #[test]
    fn finite_timeout_cancels_object_queue_before_future_signal() {
        let (_mem, mut threads) = wait_test_threads();
        let mut objects = SyncObjects::default();
        let event = objects.create_event(false, false).unwrap();
        let mut budget = 0;
        assert_eq!(objects.try_wait(event, 0).unwrap(), None);
        block_wait(
            &mut threads,
            &mut objects,
            0,
            WaitTarget::Sync(event),
            5,
            &mut budget,
        )
        .unwrap();
        let deadline = threads[0].waiting.unwrap().deadline.unwrap();
        refresh_waits(
            &mut threads,
            &mut objects,
            deadline - Duration::from_millis(1),
        )
        .unwrap();
        assert!(threads[0].waiting.is_some());
        refresh_waits(&mut threads, &mut objects, deadline).unwrap();
        assert!(threads[0].waiting.is_none());
        assert_eq!(threads[0].cpu.x[0], u64::from(WAIT_TIMEOUT));
        assert_eq!(budget, 5);
        // Cancellation removed the queued waiter; a later signal stays
        // signaled and is consumed by a subsequent wait, not the old one.
        assert!(objects.set_event(event).unwrap().is_empty());
        assert_eq!(objects.try_wait(event, 1).unwrap(), Some(WAIT_OBJECT_0));
        assert_eq!(objects.try_wait(event, 1).unwrap(), None);
        let mut exhausted = MAX_TOTAL_FINITE_WAIT_MS - 1;
        assert!(block_wait(
            &mut threads,
            &mut objects,
            0,
            WaitTarget::Sync(event),
            2,
            &mut exhausted
        )
        .is_err());
        assert!(threads[0].waiting.is_none());
    }

    #[test]
    fn reserved_event_grant_is_not_revoked_by_reset_or_stolen() {
        let (_mem, mut threads) = wait_test_threads();
        let mut objects = SyncObjects::default();
        let event = objects.create_event(false, false).unwrap();
        let mut budget = 0;
        block_wait(
            &mut threads,
            &mut objects,
            1,
            WaitTarget::Sync(event),
            u32::MAX,
            &mut budget,
        )
        .unwrap();
        let wakes = objects.set_event(event).unwrap();
        // An auto event grants exactly one waiter immediately. Resetting
        // the object or polling from another thread cannot steal the grant.
        objects.reset_event(event).unwrap();
        assert_eq!(objects.try_wait(event, 0).unwrap(), None);
        deliver_wakes(&mut threads, wakes.clone()).unwrap();
        assert!(threads[1].waiting.is_none());
        assert_eq!(threads[1].cpu.x[0], u64::from(WAIT_OBJECT_0));
        assert!(deliver_wakes(&mut threads, wakes).is_err());
    }

    #[test]
    fn clean_thread_exit_releases_only_canonical_view_before_signal() {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let entry = image.entry;
        let mut mem = Memory::new(image);
        mem.assign_tls_indices(&[]).unwrap();
        let mut first = Thread::new(&mut mem, 0, entry, 0, &[]).unwrap();
        let mut second = Thread::new(&mut mem, 1, entry, 0, &[]).unwrap();
        let first_teb = first.teb;
        let second_teb = second.teb;
        second.cpu.x[18] = first_teb;
        assert!(second.begin_exit(&mut mem, 7, &[]).is_err());
        assert_eq!(second.exit, None);
        assert!(mem.bytes(first_teb, 1).is_ok());
        assert!(mem.bytes(second_teb, 1).is_ok());

        second.cpu.x[18] = second_teb;
        assert!(!second.begin_exit(&mut mem, 7, &[]).unwrap());
        assert_eq!(second.exit, Some(7));
        assert!(mem.bytes(second_teb, 1).is_err());
        assert!(mem.bytes(first_teb, 1).is_ok());
        assert!(!first.begin_exit(&mut mem, 8, &[]).unwrap());
        assert_eq!(first.exit, Some(8));
    }
}
