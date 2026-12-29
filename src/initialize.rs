//! Bounded static guest DLL/TLS notification sequencing. The normal process
//! driver runs all instructions/imports under its shared fuel/API budget.
use crate::{
    cpu::Cpu,
    memory::{Memory, RETURN},
    Res,
};
use std::collections::{BTreeSet, VecDeque};

const MAX_INITIALIZERS: usize = 32 + 33 * 16;
const MAX_STACK_SNAPSHOT: usize = 1 << 20;
/// Only successful static DLL startup and clean thread lifecycle are
/// implemented. Process detach, dynamic loader-lock APIs and exceptions
/// deliberately remain outside the bounded profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotificationReason {
    ProcessAttach,
    ThreadAttach,
    ThreadDetach,
}
impl NotificationReason {
    fn value(self) -> u64 {
        match self {
            Self::ProcessAttach => 1,
            Self::ThreadAttach => 2,
            Self::ThreadDetach => 3,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::ProcessAttach => "process attach",
            Self::ThreadAttach => "thread attach",
            Self::ThreadDetach => "thread detach",
        }
    }
}

/// Linker-owned module identity and validated executable guest entry point.
/// Order is determined by the linker, not by the guest.
#[derive(Clone)]
pub(crate) struct Initializer {
    pub name: String,
    pub base: u64,
    pub entry: u64,
    pub tls_callback: bool,
}

pub(crate) struct Attach {
    reason: NotificationReason,
    pending: VecDeque<Initializer>,
    current: Option<Initializer>,
    // Only CPU state is temporarily replaced; the original Thread record
    // (including last error and COM apartment) and TEB are never recreated.
    saved: Option<Cpu>,
    stack: Option<(u64, Vec<u8>)>,
}

impl Attach {
    pub fn begin(cpu: &mut Cpu, mem: &mut Memory, initializers: Vec<Initializer>) -> Res<Self> {
        Self::begin_reason(cpu, mem, initializers, NotificationReason::ProcessAttach)
    }
    pub fn begin_thread(
        cpu: &mut Cpu,
        mem: &mut Memory,
        initializers: Vec<Initializer>,
        reason: NotificationReason,
    ) -> Res<Self> {
        if reason == NotificationReason::ProcessAttach {
            return Err("thread notification cannot request process attach".into());
        }
        Self::begin_reason(cpu, mem, initializers, reason)
    }
    fn begin_reason(
        cpu: &mut Cpu,
        mem: &mut Memory,
        initializers: Vec<Initializer>,
        reason: NotificationReason,
    ) -> Res<Self> {
        let mut this = Self {
            reason,
            pending: initializers.into(),
            current: None,
            saved: None,
            stack: None,
        };
        if this.pending.is_empty() {
            return Ok(this);
        }
        if this.pending.len() > MAX_INITIALIZERS {
            return Err("DLL initializer count limit exceeded".into());
        }
        let mut modules = BTreeSet::new();
        for init in &this.pending {
            if init.base == 0
                || init.entry == 0
                || !modules.insert((init.base, init.entry, init.tls_callback))
            {
                return Err("invalid or duplicate DLL initializer".into());
            }
            mem.fetch(init.entry)
                .map_err(|e| format!("{} initializer: {e}", init.name))?;
        }
        // Use allocator-owned bounds, never guest-mutable TEB fields.
        // A thread can call ExitThread from a nonempty stack frame; scratch
        // below its current aligned SP is captured and restored.
        let (limit, top) = mem.thread_stack_bounds(cpu.x[18])?;
        let stack_size = cpu
            .sp
            .checked_sub(limit)
            .ok_or("invalid notification stack")?;
        if cpu.sp > top
            || stack_size == 0
            || stack_size > MAX_STACK_SNAPSHOT as u64
            || cpu.sp % 16 != 0
        {
            return Err("invalid notification stack bounds".into());
        }
        this.stack = Some((limit, mem.bytes(limit, stack_size as usize)?.to_vec()));
        this.saved = Some(std::mem::take(cpu));
        this.advance(cpu);
        Ok(this)
    }

    pub fn active(&self) -> Option<&str> {
        self.current.as_ref().map(|init| init.name.as_str())
    }

    pub fn reason_label(&self) -> &'static str {
        self.reason.label()
    }

    /// Consume Event::Return from the notification owner only. None active
    /// means the return belongs to ordinary guest execution. Only DLL
    /// process-attach interprets a nonzero BOOL; TLS callbacks return void
    /// and DllMain thread notification return values are ignored.
    pub fn returned(&mut self, cpu: &mut Cpu, mem: &mut Memory, status: u32) -> Res<bool> {
        let Some(init) = self.current.as_ref() else {
            return Ok(false);
        };
        if self.reason == NotificationReason::ProcessAttach && !init.tls_callback && status == 0 {
            return Err(format!("{} DllMain returned FALSE", init.name));
        }
        let saved = self.saved.as_ref().ok_or("missing startup CPU")?;
        if cpu.sp != saved.sp || cpu.x[18] != saved.x[18] {
            return Err(format!(
                "{} {} did not preserve SP/x18",
                init.name,
                if init.tls_callback {
                    "TLS callback"
                } else {
                    "DllMain"
                }
            ));
        }
        // Discard stack scratch between notifications and before restoring
        // the guest CPU. DLL globals, TLS, TEB and process state remain.
        let (limit, stack) = self.stack.as_ref().ok_or("missing startup stack")?;
        mem.put(*limit, stack)?;
        self.advance(cpu);
        Ok(true)
    }

    fn advance(&mut self, cpu: &mut Cpu) {
        self.current = self.pending.pop_front();
        if let Some(init) = self.current.as_ref() {
            let saved = self.saved.as_ref().expect("startup CPU");
            *cpu = Cpu::default();
            cpu.pc = init.entry;
            cpu.sp = saved.sp;
            cpu.x[0] = init.base;
            cpu.x[1] = self.reason.value();
            // TLS callback and thread-notification reserved parameters
            // are null. Static process startup DllMain retains our opaque
            // non-null guest address token, never a host pointer.
            cpu.x[2] = if self.reason == NotificationReason::ProcessAttach && !init.tls_callback {
                saved.x[18]
            } else {
                0
            };
            cpu.x[18] = saved.x[18];
            cpu.x[30] = RETURN;
        } else if let Some(saved) = self.saved.take() {
            *cpu = saved;
            self.stack = None;
        }
    }
}

/// Bounded worker detach follows reverse DLL initialization groups while
/// preserving callback-array order within each group. The EXE's TLS
/// callbacks follow DLLs, as in the public Wine loader reference. The
/// Windows PE specification excludes the initial thread from TLS thread
/// detach; a clean explicit initial-thread exit may still notify DLL
/// DllMain. Full process shutdown is not modeled here.
pub(crate) fn thread_detach_order(
    initializers: &[Initializer],
    main_base: u64,
    initial_thread: bool,
) -> Vec<Initializer> {
    let mut groups: Vec<Vec<Initializer>> = Vec::new();
    let mut main = Vec::new();
    for init in initializers {
        if init.base == main_base {
            if !initial_thread && init.tls_callback {
                main.push(init.clone());
            }
        } else if !initial_thread || !init.tls_callback {
            if let Some(group) = groups.last_mut() {
                if group[0].base == init.base {
                    group.push(init.clone());
                    continue;
                }
            }
            groups.push(vec![init.clone()]);
        }
    }
    let mut ordered = groups.into_iter().rev().flatten().collect::<Vec<_>>();
    ordered.extend(main);
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;

    fn setup() -> (Memory, Cpu, u64) {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let entry = image.entry;
        let mut mem = Memory::new(image);
        let cpu = Cpu::new(&mut mem, 0, entry, 0).unwrap();
        (mem, cpu, entry)
    }

    #[test]
    fn attach_restores_cpu_and_stack_not_teb() {
        let (mut mem, mut cpu, entry) = setup();
        let teb = cpu.x[18];
        let sp = cpu.sp;
        let mut attach = Attach::begin(
            &mut cpu,
            &mut mem,
            vec![
                Initializer {
                    name: "first.dll".into(),
                    base: 0x10000,
                    entry,
                    tls_callback: false,
                },
                Initializer {
                    name: "second.dll".into(),
                    base: 0x20000,
                    entry,
                    tls_callback: false,
                },
            ],
        )
        .unwrap();
        assert_eq!(attach.active(), Some("first.dll"));
        assert_eq!(&cpu.x[..3], &[0x10000, 1, teb]);
        assert_eq!(cpu.x[30], RETURN);
        mem.store(sp - 8, 8, 99).unwrap();
        mem.store(teb + 0x100, 8, 77).unwrap();
        cpu.x[19] = 99;
        assert!(attach.returned(&mut cpu, &mut mem, 1).unwrap());
        assert_eq!(attach.active(), Some("second.dll"));
        assert_eq!(&cpu.x[..3], &[0x20000, 1, teb]);
        assert_eq!(cpu.x[19], 0);
        assert_eq!(mem.load(sp - 8, 8).unwrap(), 0);
        assert_eq!(mem.load(teb + 0x100, 8).unwrap(), 77);
        assert!(attach.returned(&mut cpu, &mut mem, 2).unwrap());
        assert_eq!(attach.active(), None);
        assert_eq!(cpu.pc, entry);
        assert_eq!(cpu.sp, sp);
        assert_eq!(cpu.x[18], teb);
        assert_eq!(cpu.x[30], RETURN);
        assert_eq!(cpu.x[0], 0);
        assert_eq!(mem.load(teb + 0x100, 8).unwrap(), 77);
        assert!(!attach.returned(&mut cpu, &mut mem, 0).unwrap());
    }

    #[test]
    fn attach_rejects_false_and_corrupt_stack() {
        let (mut mem, mut cpu, entry) = setup();
        let mut attach = Attach::begin(
            &mut cpu,
            &mut mem,
            vec![Initializer {
                name: "one.dll".into(),
                base: 0x10000,
                entry,
                tls_callback: false,
            }],
        )
        .unwrap();
        assert_eq!(
            attach.returned(&mut cpu, &mut mem, 0).unwrap_err(),
            "one.dll DllMain returned FALSE"
        );
        cpu.sp -= 16;
        assert!(attach
            .returned(&mut cpu, &mut mem, 1)
            .unwrap_err()
            .contains("SP/x18"));
    }

    #[test]
    fn thread_notifications_preserve_worker_context_and_ignore_thread_dll_bool() {
        let (mut mem, mut cpu, entry) = setup();
        let teb = cpu.x[18];
        cpu.x[0] = 0x1234;
        cpu.sp -= 32; // explicit ExitThread may be called from a stack frame.
        let sp = cpu.sp;
        // Verify allocator bounds do not come from these guest fields.
        mem.store(teb + 16, 8, 1).unwrap();
        for (reason, why) in [
            (NotificationReason::ThreadAttach, 2),
            (NotificationReason::ThreadDetach, 3),
        ] {
            let mut seq = Attach::begin_thread(
                &mut cpu,
                &mut mem,
                vec![
                    Initializer {
                        name: "worker.dll".into(),
                        base: 0x10000,
                        entry,
                        tls_callback: true,
                    },
                    Initializer {
                        name: "worker.dll".into(),
                        base: 0x10000,
                        entry,
                        tls_callback: false,
                    },
                ],
                reason,
            )
            .unwrap();
            assert_eq!(&cpu.x[..3], &[0x10000, why, 0]);
            assert_eq!(cpu.sp, sp);
            mem.store(sp - 8, 8, 99).unwrap();
            assert!(seq.returned(&mut cpu, &mut mem, 0).unwrap());
            assert_eq!(&cpu.x[..3], &[0x10000, why, 0]);
            assert_eq!(mem.load(sp - 8, 8).unwrap(), 0);
            assert!(seq.returned(&mut cpu, &mut mem, 0).unwrap());
            assert_eq!(seq.active(), None);
            assert_eq!(cpu.x[0], 0x1234);
            assert_eq!(cpu.x[18], teb);
            assert_eq!(cpu.sp, sp);
        }
    }

    #[test]
    fn thread_detach_group_order_retains_callback_array_order() {
        let init = |base, entry, tls_callback| Initializer {
            name: format!("module-{base}"),
            base,
            entry,
            tls_callback,
        };
        let inits = vec![
            init(1, 10, true),
            init(1, 11, true),
            init(1, 12, false),
            init(2, 20, true),
            init(2, 21, false),
            init(3, 30, true),
            init(3, 31, true),
        ];
        let entries = |xs: Vec<Initializer>| xs.into_iter().map(|i| i.entry).collect::<Vec<_>>();
        assert_eq!(
            entries(thread_detach_order(&inits, 3, false)),
            [20, 21, 10, 11, 12, 30, 31]
        );
        assert_eq!(entries(thread_detach_order(&inits, 3, true)), [21, 12]);
    }

    #[test]
    fn empty_attach_is_noop() {
        let (mut mem, mut cpu, entry) = setup();
        let mut attach = Attach::begin(&mut cpu, &mut mem, Vec::new()).unwrap();
        assert_eq!(cpu.pc, entry);
        assert_eq!(attach.active(), None);
        assert!(!attach.returned(&mut cpu, &mut mem, 0).unwrap());
    }
}
