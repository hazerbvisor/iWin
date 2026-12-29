//! Bounded process-local, unnamed synchronization objects. No operating
//! system handles, host blocking calls, wall-clock scheduling or external
//! namespace participation. FIFO is WinPad's deterministic queue policy,
//! not a guarantee of native Windows scheduling.
//!
//! Microsoft documentation:
//! https://learn.microsoft.com/windows/win32/sync/event-objects
//! https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-setevent
//! https://learn.microsoft.com/windows/win32/sync/mutex-objects
//! https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-releasemutex
//! https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject

use std::{collections::VecDeque, fmt};

const BASE: u64 = 0x600;
const CAPACITY: usize = 64;
const MAX_THREADS: usize = 8;
const MAX_RECURSION: u32 = 1024;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED: u32 = 128;

type Res<T> = Result<T, String>;
type SResult<T> = Result<T, SyncError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SyncError {
    InvalidHandle,
    NotOwner,
    /// A runtime bound or invariant, not a fabricated Win32 error code.
    Bounded(String),
}

impl SyncError {
    pub(crate) fn win32_code(&self) -> Option<u32> {
        match self {
            Self::InvalidHandle => Some(6),
            Self::NotOwner => Some(288),
            Self::Bounded(_) => None,
        }
    }

    fn bounded(message: &str) -> Self {
        Self::Bounded(message.into())
    }
}
impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle => f.write_str("invalid synchronization handle"),
            Self::NotOwner => f.write_str("calling thread does not own mutex"),
            Self::Bounded(message) => f.write_str(message),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Wake {
    pub handle: u64,
    pub thread: usize,
    pub status: u32,
}

/// Includes closed and not-yet-allocated IDs so invalid sync handles
/// cannot accidentally fall through to another service's handle table.
pub(crate) fn is_sync_handle(handle: u64) -> bool {
    (BASE..BASE + CAPACITY as u64).contains(&handle)
}

#[derive(Debug)]
struct Owner {
    thread: usize,
    depth: u32,
}

#[derive(Debug)]
enum Kind {
    Event {
        manual: bool,
        signaled: bool,
    },
    Mutex {
        owner: Option<Owner>,
        abandoned: bool,
    },
}

#[derive(Debug)]
struct Object {
    kind: Kind,
    waiters: VecDeque<usize>,
}

/// Slot IDs are monotonic and never reused during this process, even after
/// close. This intentionally keeps stale guest handles invalid.
#[derive(Default)]
pub(crate) struct SyncObjects {
    slots: Vec<Option<Object>>,
}

impl SyncObjects {
    fn valid_thread(thread: usize) -> SResult<()> {
        if thread >= MAX_THREADS {
            return Err(SyncError::bounded(
                "synchronization thread ID outside process bound",
            ));
        }
        Ok(())
    }

    fn index(handle: u64) -> SResult<usize> {
        if !is_sync_handle(handle) {
            return Err(SyncError::InvalidHandle);
        }
        Ok((handle - BASE) as usize)
    }

    fn get(&self, handle: u64) -> SResult<&Object> {
        self.slots
            .get(Self::index(handle)?)
            .and_then(Option::as_ref)
            .ok_or(SyncError::InvalidHandle)
    }

    fn get_mut(&mut self, handle: u64) -> SResult<&mut Object> {
        self.slots
            .get_mut(Self::index(handle)?)
            .and_then(Option::as_mut)
            .ok_or(SyncError::InvalidHandle)
    }

    fn queued(&self, thread: usize) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|object| object.waiters.contains(&thread))
    }

    fn allocate(&mut self, kind: Kind) -> Res<u64> {
        if self.slots.len() == CAPACITY {
            return Err("synchronization object handle budget exceeded".into());
        }
        let handle = BASE + self.slots.len() as u64;
        self.slots.push(Some(Object {
            kind,
            waiters: VecDeque::new(),
        }));
        Ok(handle)
    }

    pub(crate) fn create_event(&mut self, manual: bool, signaled: bool) -> Res<u64> {
        self.allocate(Kind::Event { manual, signaled })
    }

    pub(crate) fn create_mutex(&mut self, owner: Option<usize>) -> Res<u64> {
        if let Some(thread) = owner {
            Self::valid_thread(thread).map_err(|e| e.to_string())?;
            if self.queued(thread) {
                return Err("initial mutex owner is already waiting".into());
            }
        }
        self.allocate(Kind::Mutex {
            owner: owner.map(|thread| Owner { thread, depth: 1 }),
            abandoned: false,
        })
    }

    /// Attempt a wait without queuing. A successful acquisition updates
    /// the object immediately; None means the scheduler may register a
    /// wait or return a zero-timeout result.
    pub(crate) fn try_wait(&mut self, handle: u64, thread: usize) -> SResult<Option<u32>> {
        Self::valid_thread(thread)?;
        self.get(handle)?;
        if self.queued(thread) {
            return Err(SyncError::bounded(
                "thread already has a pending synchronization wait",
            ));
        }
        let object = self.get_mut(handle)?;
        match &mut object.kind {
            Kind::Event { manual, signaled } => {
                if !*signaled {
                    return Ok(None);
                }
                if !object.waiters.is_empty() {
                    return Err(SyncError::bounded("signaled event has ungranted waiters"));
                }
                if !*manual {
                    *signaled = false;
                }
                Ok(Some(WAIT_OBJECT_0))
            }
            Kind::Mutex {
                owner: Some(owner),
                abandoned,
            } => {
                if *abandoned {
                    return Err(SyncError::bounded("owned mutex is marked abandoned"));
                }
                if owner.thread != thread {
                    return Ok(None);
                }
                if owner.depth >= MAX_RECURSION {
                    return Err(SyncError::bounded("mutex recursion bound exceeded"));
                }
                owner.depth += 1;
                Ok(Some(WAIT_OBJECT_0))
            }
            Kind::Mutex { owner, abandoned } => {
                if !object.waiters.is_empty() {
                    return Err(SyncError::bounded("unowned mutex has ungranted waiters"));
                }
                let status = if *abandoned {
                    WAIT_ABANDONED
                } else {
                    WAIT_OBJECT_0
                };
                *owner = Some(Owner { thread, depth: 1 });
                *abandoned = false;
                Ok(Some(status))
            }
        }
    }

    /// Register only on an object whose wait is still pending; do not
    /// consume a signal or acquire an object in this path. The scheduler
    /// calls this immediately after a Pending try_wait result.
    pub(crate) fn register_waiter(&mut self, handle: u64, thread: usize) -> Res<()> {
        Self::valid_thread(thread).map_err(|e| e.to_string())?;
        self.get(handle).map_err(|e| e.to_string())?;
        if self.queued(thread) {
            return Err("thread already has a queued synchronization wait".into());
        }
        let object = self.get_mut(handle).map_err(|e| e.to_string())?;
        let pending = match &object.kind {
            Kind::Event { signaled, .. } => !*signaled,
            Kind::Mutex {
                owner: Some(owner),
                abandoned,
            } => owner.thread != thread && !*abandoned,
            Kind::Mutex { owner: None, .. } => false,
        };
        if !pending || object.waiters.len() >= MAX_THREADS {
            return Err("synchronization object not pending or waiter bound exceeded".into());
        }
        object.waiters.push_back(thread);
        Ok(())
    }

    pub(crate) fn cancel_waiter(&mut self, handle: u64, thread: usize) -> Res<()> {
        Self::valid_thread(thread).map_err(|e| e.to_string())?;
        let object = self.get_mut(handle).map_err(|e| e.to_string())?;
        let index = object
            .waiters
            .iter()
            .position(|&id| id == thread)
            .ok_or("cancelled synchronization wait was not queued")?;
        object.waiters.remove(index);
        Ok(())
    }

    pub(crate) fn set_event(&mut self, handle: u64) -> SResult<Vec<Wake>> {
        let object = self.get_mut(handle)?;
        let Kind::Event { manual, signaled } = &mut object.kind else {
            return Err(SyncError::InvalidHandle);
        };
        if *signaled && !object.waiters.is_empty() {
            return Err(SyncError::bounded("signaled event has ungranted waiters"));
        }
        if *manual {
            *signaled = true;
            return Ok(object
                .waiters
                .drain(..)
                .map(|thread| Wake {
                    handle,
                    thread,
                    status: WAIT_OBJECT_0,
                })
                .collect());
        }
        if let Some(thread) = object.waiters.pop_front() {
            // Reserve and consume this signal for exactly one pending
            // wait. A newly running thread cannot steal the granted signal.
            *signaled = false;
            Ok(vec![Wake {
                handle,
                thread,
                status: WAIT_OBJECT_0,
            }])
        } else {
            // Signals do not count: Set on an already-signaled auto event
            // still stores a single signal for a subsequent waiter.
            *signaled = true;
            Ok(Vec::new())
        }
    }

    pub(crate) fn reset_event(&mut self, handle: u64) -> SResult<()> {
        let object = self.get_mut(handle)?;
        let Kind::Event { signaled, .. } = &mut object.kind else {
            return Err(SyncError::InvalidHandle);
        };
        *signaled = false;
        Ok(())
    }

    fn grant_next_mutex(handle: u64, object: &mut Object) -> SResult<Option<Wake>> {
        let Kind::Mutex { owner, abandoned } = &mut object.kind else {
            return Err(SyncError::bounded(
                "internal mutex grant on wrong object type",
            ));
        };
        if owner.is_some() {
            return Err(SyncError::bounded(
                "internal mutex grant while already owned",
            ));
        }
        if let Some(thread) = object.waiters.pop_front() {
            let status = if *abandoned {
                WAIT_ABANDONED
            } else {
                WAIT_OBJECT_0
            };
            *owner = Some(Owner { thread, depth: 1 });
            *abandoned = false;
            Ok(Some(Wake {
                handle,
                thread,
                status,
            }))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn release_mutex(&mut self, handle: u64, thread: usize) -> SResult<Vec<Wake>> {
        Self::valid_thread(thread)?;
        let object = self.get_mut(handle)?;
        let Kind::Mutex { owner, abandoned } = &mut object.kind else {
            return Err(SyncError::InvalidHandle);
        };
        let Some(current) = owner.as_mut() else {
            return Err(SyncError::NotOwner);
        };
        if current.thread != thread {
            return Err(SyncError::NotOwner);
        }
        if current.depth == 0 || *abandoned {
            return Err(SyncError::bounded("invalid mutex ownership state"));
        }
        current.depth -= 1;
        if current.depth != 0 {
            return Ok(Vec::new());
        }
        *owner = None;
        Ok(Self::grant_next_mutex(handle, object)?
            .into_iter()
            .collect())
    }

    /// Called only after the exiting thread's guest detach notifications
    /// finish. Its outstanding mutex ownership becomes abandoned, even
    /// when the original recursion depth was greater than one.
    pub(crate) fn thread_exit(&mut self, thread: usize) -> Res<Vec<Wake>> {
        Self::valid_thread(thread).map_err(|e| e.to_string())?;
        if self.queued(thread) {
            return Err("exiting thread still has a pending synchronization wait".into());
        }
        let mut wakes = Vec::new();
        // Handle order is deterministic for this bounded scheduler.
        for (index, object) in self.slots.iter_mut().enumerate() {
            let Some(object) = object else { continue };
            if let Kind::Mutex { owner, abandoned } = &mut object.kind {
                if owner.as_ref().is_some_and(|o| o.thread == thread) {
                    *owner = None;
                    *abandoned = true;
                    if let Some(wake) = Self::grant_next_mutex(BASE + index as u64, object)
                        .map_err(|e| e.to_string())?
                    {
                        wakes.push(wake);
                    }
                }
            }
        }
        Ok(wakes)
    }

    pub(crate) fn close(&mut self, handle: u64) -> SResult<()> {
        if !self.get(handle)?.waiters.is_empty() {
            // Native behavior is undefined if an object handle is closed
            // during a pending wait. Refuse rather than fabricate a wake.
            return Err(SyncError::bounded(
                "cannot close synchronization object with pending waiters",
            ));
        }
        let index = Self::index(handle)?;
        self.slots[index] = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue(sync: &mut SyncObjects, handle: u64, ids: &[usize]) {
        for &thread in ids {
            assert_eq!(sync.try_wait(handle, thread), Ok(None));
            sync.register_waiter(handle, thread).unwrap();
        }
    }

    fn wake(handle: u64, thread: usize, status: u32) -> Wake {
        Wake {
            handle,
            thread,
            status,
        }
    }

    #[test]
    fn manual_event_releases_all_and_stays_signaled_until_reset() {
        let mut sync = SyncObjects::default();
        let event = sync.create_event(true, false).unwrap();
        queue(&mut sync, event, &[3, 1, 2]);
        assert_eq!(
            sync.set_event(event).unwrap(),
            [wake(event, 3, 0), wake(event, 1, 0), wake(event, 2, 0)]
        );
        assert_eq!(sync.try_wait(event, 3), Ok(Some(0)));
        assert_eq!(sync.try_wait(event, 2), Ok(Some(0)));
        assert!(sync.set_event(event).unwrap().is_empty());
        sync.reset_event(event).unwrap();
        assert_eq!(sync.try_wait(event, 0), Ok(None));
        queue(&mut sync, event, &[0]);
        sync.reset_event(event).unwrap();
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 0, 0)]);
    }

    #[test]
    fn auto_event_consumes_one_and_repeated_set_does_not_count() {
        let mut sync = SyncObjects::default();
        let event = sync.create_event(false, false).unwrap();
        queue(&mut sync, event, &[2, 1, 3]);
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 2, 0)]);
        assert_eq!(sync.try_wait(event, 0), Ok(None));
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 1, 0)]);
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 3, 0)]);
        assert!(sync.set_event(event).unwrap().is_empty());
        assert!(sync.set_event(event).unwrap().is_empty());
        assert_eq!(sync.try_wait(event, 0), Ok(Some(0)));
        assert_eq!(sync.try_wait(event, 0), Ok(None));
        // A pending signal is cleared by ResetEvent before consumption.
        sync.set_event(event).unwrap();
        sync.reset_event(event).unwrap();
        assert_eq!(sync.try_wait(event, 0), Ok(None));
        let initially_ready = sync.create_event(false, true).unwrap();
        assert_eq!(sync.try_wait(initially_ready, 0), Ok(Some(0)));
        assert_eq!(sync.try_wait(initially_ready, 0), Ok(None));
    }

    #[test]
    fn queued_wait_is_unique_and_cancelled_waiter_never_wakes() {
        let mut sync = SyncObjects::default();
        let event = sync.create_event(false, false).unwrap();
        let other = sync.create_event(true, false).unwrap();
        queue(&mut sync, event, &[1, 2, 3]);
        assert!(sync.try_wait(other, 2).is_err());
        assert!(sync.register_waiter(other, 2).is_err());
        assert!(sync.register_waiter(event, 2).is_err());
        assert!(sync.cancel_waiter(other, 2).is_err());
        sync.cancel_waiter(event, 2).unwrap();
        assert!(sync.cancel_waiter(event, 2).is_err());
        queue(&mut sync, other, &[2]);
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 1, 0)]);
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 3, 0)]);
        assert_eq!(sync.set_event(other).unwrap(), [wake(other, 2, 0)]);
        assert!(sync.register_waiter(other, 4).is_err()); // already signaled
        assert!(sync.thread_exit(MAX_THREADS).is_err());
    }

    #[test]
    fn mutex_recursion_release_and_wait_grant() {
        let mut sync = SyncObjects::default();
        let mutex = sync.create_mutex(Some(0)).unwrap();
        assert_eq!(sync.try_wait(mutex, 0), Ok(Some(0))); // depth 2
        queue(&mut sync, mutex, &[2, 1]);
        assert_eq!(sync.release_mutex(mutex, 3), Err(SyncError::NotOwner));
        assert!(sync.release_mutex(mutex, 0).unwrap().is_empty());
        assert_eq!(sync.release_mutex(mutex, 0).unwrap(), [wake(mutex, 2, 0)]);
        assert_eq!(sync.try_wait(mutex, 3), Ok(None));
        assert_eq!(sync.release_mutex(mutex, 0), Err(SyncError::NotOwner));
        assert_eq!(sync.release_mutex(mutex, 2).unwrap(), [wake(mutex, 1, 0)]);
        assert!(sync.release_mutex(mutex, 1).unwrap().is_empty());
        assert_eq!(sync.try_wait(mutex, 3), Ok(Some(0)));
        assert!(sync.release_mutex(mutex, 3).unwrap().is_empty());
        assert_eq!(sync.release_mutex(mutex, 3), Err(SyncError::NotOwner));
    }

    #[test]
    fn abandoned_mutex_transfers_ownership_and_reports_once() {
        let mut sync = SyncObjects::default();
        let pending = sync.create_mutex(Some(0)).unwrap();
        let no_waiter = sync.create_mutex(Some(0)).unwrap();
        assert_eq!(sync.try_wait(pending, 0), Ok(Some(0))); // recursive abandon
        queue(&mut sync, pending, &[2, 1]);
        assert!(sync.thread_exit(1).is_err()); // not a clean exit while queued
        assert_eq!(sync.thread_exit(0).unwrap(), [wake(pending, 2, 128)]);
        // Thread 2 owns the mutex already without reacquiring it.
        assert_eq!(
            sync.release_mutex(pending, 2).unwrap(),
            [wake(pending, 1, 0)]
        );
        assert_eq!(sync.try_wait(no_waiter, 3), Ok(Some(128)));
        assert_eq!(sync.try_wait(no_waiter, 3), Ok(Some(0)));
        assert!(sync.release_mutex(no_waiter, 3).unwrap().is_empty());
        assert!(sync.release_mutex(no_waiter, 3).unwrap().is_empty());
        assert_eq!(sync.try_wait(no_waiter, 4), Ok(Some(0)));
        assert!(sync.release_mutex(no_waiter, 4).unwrap().is_empty());
        // A newly owning thread can itself terminate before release.
        assert!(sync.thread_exit(1).unwrap().is_empty());
        assert_eq!(sync.try_wait(pending, 5), Ok(Some(128)));
    }

    #[test]
    fn errors_closed_handles_pending_close_and_monotonic_limit() {
        let mut sync = SyncObjects::default();
        let event = sync.create_event(false, false).unwrap();
        let mutex = sync.create_mutex(None).unwrap();
        assert_eq!(event, 0x600);
        assert_eq!(mutex, 0x601);
        assert!(is_sync_handle(0x63f));
        assert!(!is_sync_handle(0x640));
        assert!(!is_sync_handle(0x5ff));
        assert_eq!(SyncError::InvalidHandle.win32_code(), Some(6));
        assert_eq!(SyncError::NotOwner.win32_code(), Some(288));
        assert_eq!(SyncError::bounded("bound").win32_code(), None);
        assert_eq!(sync.set_event(mutex), Err(SyncError::InvalidHandle));
        assert_eq!(sync.reset_event(mutex), Err(SyncError::InvalidHandle));
        assert_eq!(sync.release_mutex(event, 0), Err(SyncError::InvalidHandle));
        assert_eq!(sync.try_wait(0x63f, 0), Err(SyncError::InvalidHandle));
        queue(&mut sync, event, &[2]);
        assert!(matches!(sync.close(event), Err(SyncError::Bounded(_))));
        assert_eq!(sync.set_event(event).unwrap(), [wake(event, 2, 0)]);
        sync.close(event).unwrap();
        assert_eq!(sync.try_wait(event, 0), Err(SyncError::InvalidHandle));
        assert_eq!(sync.close(event), Err(SyncError::InvalidHandle));
        for i in 2..CAPACITY {
            let id = sync.create_event(true, true).unwrap();
            assert_eq!(id, BASE + i as u64);
            sync.close(id).unwrap();
        }
        assert!(sync.create_mutex(None).is_err());
    }

    #[test]
    fn recursion_cap_fails_without_losing_ownership() {
        let mut sync = SyncObjects::default();
        let mutex = sync.create_mutex(Some(0)).unwrap();
        for _ in 1..MAX_RECURSION {
            assert_eq!(sync.try_wait(mutex, 0), Ok(Some(0)));
        }
        assert!(matches!(
            sync.try_wait(mutex, 0),
            Err(SyncError::Bounded(_))
        ));
        queue(&mut sync, mutex, &[1]);
        for _ in 1..MAX_RECURSION {
            assert!(sync.release_mutex(mutex, 0).unwrap().is_empty());
        }
        assert_eq!(sync.release_mutex(mutex, 0).unwrap(), [wake(mutex, 1, 0)]);
    }
}
