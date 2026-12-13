use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{fence, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, RwLock};

const SYNC_SHARDS: usize = 64;
const SRW_EXCL: u64 = 1 << 0;
const SRW_WAITERS: u64 = 1 << 1;
const SRW_READER_INC: u64 = 1 << 2;
const CS_WAITERS: u64 = 1 << 0;
const CS_REC_INC: u64 = 1 << 1;

#[inline]
fn is_valid_guest_aligned8(ptr: u64) -> bool {
    ptr >= 0x10000 && (ptr & 7) == 0
}

#[inline]
fn shard_idx(addr: u64) -> usize {
    (((addr >> 3) ^ (addr >> 12)) as usize) & (SYNC_SHARDS - 1)
}

thread_local! {
    /// Zero-lock thread-local storage for `TlsGetValue`/`TlsSetValue`/`FlsGetValue`/`FlsSetValue`.
    static TLS_SLOTS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

pub struct EventState {
    pub manual_reset: bool,
    pub signaled: Mutex<bool>,
    pub cvar: Condvar,
}

pub struct SemaphoreState {
    pub count: Mutex<i32>,
    pub max_count: i32,
    pub cvar: Condvar,
}

pub struct RecursiveMutexState {
    /// `(owner_tid, recursion_count)`
    pub state: Mutex<(u64, u32)>,
    pub cvar: Condvar,
}

pub struct WaitableTimerState {
    pub manual_reset: bool,
    pub inner: Mutex<TimerInner>,
    pub cvar: Condvar,
}

pub struct TimerInner {
    pub signaled: bool,
    pub next_fire: Option<Instant>,
    pub period: Option<Duration>,
}

#[derive(Default)]
struct ConditionVariable {
    gate: Mutex<()>,
    waiters: Condvar,
}

struct AddrWaiterEntry {
    pair: Arc<(Mutex<u64>, Condvar)>,
    waiters: usize,
}

pub enum SyncObject {
    Event(Arc<EventState>),
    Semaphore(Arc<SemaphoreState>),
    Mutex(Arc<RecursiveMutexState>),
    Timer(Arc<WaitableTimerState>),
}

/// High-performance sharded Win32 synchronization, WaitOnAddress, recursive Mutex,
/// InitOnce, WaitableTimer, lock-free guest-memory SRWLOCK & CRITICAL_SECTION,
/// lock-free thread-local TLS/FLS, and hardware ARM64 cntvct_el0 QPC timing.
pub struct SyncSubsystem {
    start_instant: Instant,
    #[cfg(target_arch = "aarch64")]
    hw_qpc_freq: i64,
    #[cfg(target_arch = "aarch64")]
    hw_qpc_start: u64,
    next_handle: AtomicU64,
    objects: RwLock<HashMap<u64, SyncObject>>,
    /// Broadcast gate woken whenever any waitable handle becomes signaled (eliminates 1ms polling in WaitForMultipleObjects).
    multi_gate: (Mutex<u64>, Condvar),
    /// Number of threads currently blocked inside `wait_multiple_tid` (lets `notify_multi_waiters` skip lock/futex when 0!).
    multi_waiter_count: AtomicUsize,
    /// 64-way sharded `WaitOnAddress` table with automatic pruning when waiter count reaches 0.
    addr_waiters: [Mutex<HashMap<u64, AddrWaiterEntry>>; SYNC_SHARDS],
    /// 64-way sharded wait queues for contended guest-memory SRWLOCKs (zero HashMap/Arc overhead!).
    srw_waiters: [(Mutex<()>, Condvar); SYNC_SHARDS],
    /// Fallback map ONLY for unaligned or synthetic-address SRWLOCKs (e.g., unit tests passing 0x2000).
    srw_fallback: [Mutex<HashMap<u64, Arc<(Mutex<i32>, Condvar)>>>; SYNC_SHARDS],
    /// 64-way sharded wait queues for contended guest-memory CRITICAL_SECTIONs (zero HashMap/Arc overhead!).
    cs_waiters: [(Mutex<()>, Condvar); SYNC_SHARDS],
    /// Fallback map ONLY for unaligned or synthetic-address CRITICAL_SECTIONs.
    cs_fallback: [Mutex<HashMap<u64, Arc<(Mutex<(u64, u32)>, Condvar)>>>; SYNC_SHARDS],
    /// Dedicated 64-way sharded locks for Win64 SList operations (never mutates guest SLIST_HEADER!).
    slist_locks: [Mutex<()>; SYNC_SHARDS],
    /// 64-way sharded ConditionVariable table keyed by guest CONDITION_VARIABLE pointer.
    condition_variables: [Mutex<HashMap<u64, Arc<ConditionVariable>>>; SYNC_SHARDS],
    /// Thread-safe `InitOnceBeginInitialize` / `InitOnceComplete` coordinator.
    init_once_gate: (Mutex<()>, Condvar),
    next_tls_slot: AtomicU32,
}

impl SyncSubsystem {
    pub fn new() -> Self {
        #[cfg(target_arch = "aarch64")]
        let (hw_qpc_freq, hw_qpc_start) = unsafe {
            let freq: u64;
            let start: u64;
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) start, options(nomem, nostack, preserves_flags));
            ((freq as i64).max(1_000_000), start)
        };
        Self {
            start_instant: Instant::now(),
            #[cfg(target_arch = "aarch64")]
            hw_qpc_freq,
            #[cfg(target_arch = "aarch64")]
            hw_qpc_start,
            next_handle: AtomicU64::new(0x80000),
            objects: RwLock::new(HashMap::new()),
            multi_gate: (Mutex::new(0), Condvar::new()),
            multi_waiter_count: AtomicUsize::new(0),
            addr_waiters: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            srw_waiters: std::array::from_fn(|_| (Mutex::new(()), Condvar::new())),
            srw_fallback: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            cs_waiters: std::array::from_fn(|_| (Mutex::new(()), Condvar::new())),
            cs_fallback: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            slist_locks: std::array::from_fn(|_| Mutex::new(())),
            condition_variables: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            init_once_gate: (Mutex::new(()), Condvar::new()),
            next_tls_slot: AtomicU32::new(1),
        }
    }

    #[inline]
    pub fn slist_lock(&self, ptr: u64) -> parking_lot::MutexGuard<'_, ()> {
        self.slist_locks[shard_idx(ptr)].lock()
    }

    #[inline]
    pub fn qpc_frequency(&self) -> i64 {
        #[cfg(target_arch = "aarch64")]
        {
            self.hw_qpc_freq
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            10_000_000 // 10 MHz standard Windows QPC frequency
        }
    }

    #[inline]
    pub fn qpc_counter(&self) -> i64 {
        #[cfg(target_arch = "aarch64")]
        {
            let cnt: u64;
            unsafe {
                core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
            }
            cnt.wrapping_sub(self.hw_qpc_start) as i64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            (self.start_instant.elapsed().as_nanos() / 100) as i64
        }
    }

    #[inline]
    pub fn tick_count64(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    #[inline]
    fn alloc_handle(&self) -> u64 {
        self.next_handle.fetch_add(4, Ordering::Relaxed)
    }

    #[inline]
    fn notify_multi_waiters(&self) {
        fence(Ordering::SeqCst);
        if self.multi_waiter_count.load(Ordering::SeqCst) == 0 {
            return;
        }
        let mut g = self.multi_gate.0.lock();
        *g = g.wrapping_add(1);
        self.multi_gate.1.notify_all();
    }

    pub fn create_event(&self, manual_reset: bool, initial_state: bool) -> u64 {
        let h = self.alloc_handle();
        let ev = Arc::new(EventState {
            manual_reset,
            signaled: Mutex::new(initial_state),
            cvar: Condvar::new(),
        });
        self.objects.write().insert(h, SyncObject::Event(ev));
        h
    }

    pub fn set_event(&self, handle: u64) -> bool {
        fence(Ordering::SeqCst);
        let obj = self.objects.read().get(&handle).and_then(|o| match o {
            SyncObject::Event(e) => Some(e.clone()),
            _ => None,
        });
        if let Some(ev) = obj {
            let mut s = ev.signaled.lock();
            *s = true;
            if ev.manual_reset {
                ev.cvar.notify_all();
            } else {
                ev.cvar.notify_one();
            }
            drop(s);
            self.notify_multi_waiters();
            true
        } else {
            false
        }
    }

    pub fn reset_event(&self, handle: u64) -> bool {
        let obj = self.objects.read().get(&handle).and_then(|o| match o {
            SyncObject::Event(e) => Some(e.clone()),
            _ => None,
        });
        if let Some(ev) = obj {
            *ev.signaled.lock() = false;
            true
        } else {
            false
        }
    }

    pub fn create_mutex(&self, initial_owner: bool, owner_tid: u64) -> u64 {
        let h = self.alloc_handle();
        let init = if initial_owner { (owner_tid, 1) } else { (0, 0) };
        let m = Arc::new(RecursiveMutexState {
            state: Mutex::new(init),
            cvar: Condvar::new(),
        });
        self.objects.write().insert(h, SyncObject::Mutex(m));
        h
    }

    pub fn release_mutex(&self, handle: u64, tid: u64) -> bool {
        fence(Ordering::SeqCst);
        let obj = self.objects.read().get(&handle).and_then(|o| match o {
            SyncObject::Mutex(m) => Some(m.clone()),
            _ => None,
        });
        if let Some(m) = obj {
            let mut st = m.state.lock();
            if st.1 == 0 || (st.0 != tid && st.0 != 0) {
                return false;
            }
            st.1 -= 1;
            if st.1 == 0 {
                st.0 = 0;
                m.cvar.notify_one();
                drop(st);
                self.notify_multi_waiters();
            }
            true
        } else {
            false
        }
    }

    pub fn create_semaphore(&self, initial: i32, max_count: i32) -> u64 {
        let h = self.alloc_handle();
        let sem = Arc::new(SemaphoreState {
            count: Mutex::new(initial),
            max_count: max_count.max(1),
            cvar: Condvar::new(),
        });
        self.objects.write().insert(h, SyncObject::Semaphore(sem));
        h
    }

    pub fn release_semaphore(&self, handle: u64, release_count: i32) -> Option<i32> {
        fence(Ordering::SeqCst);
        let obj = self.objects.read().get(&handle).and_then(|o| match o {
            SyncObject::Semaphore(s) => Some(s.clone()),
            _ => None,
        })?;
        let mut c = obj.count.lock();
        let prev = *c;
        *c = (*c + release_count).min(obj.max_count);
        for _ in 0..release_count {
            obj.cvar.notify_one();
        }
        drop(c);
        self.notify_multi_waiters();
        Some(prev)
    }

    pub fn create_waitable_timer(&self, manual_reset: bool) -> u64 {
        let h = self.alloc_handle();
        let t = Arc::new(WaitableTimerState {
            manual_reset,
            inner: Mutex::new(TimerInner {
                signaled: false,
                next_fire: None,
                period: None,
            }),
            cvar: Condvar::new(),
        });
        self.objects.write().insert(h, SyncObject::Timer(t));
        h
    }

    pub fn set_waitable_timer(&self, handle: u64, due_time_100ns: i64, period_ms: i32) -> bool {
        let obj = self.objects.read().get(&handle).and_then(|o| match o {
            SyncObject::Timer(t) => Some(t.clone()),
            _ => None,
        });
        let Some(t) = obj else {
            return false;
        };
        let delay = if due_time_100ns < 0 {
            Duration::from_nanos(due_time_100ns.unsigned_abs().saturating_mul(100))
        } else {
            Duration::from_millis(0)
        };
        let mut inner = t.inner.lock();
        inner.signaled = delay.is_zero();
        inner.next_fire = Some(Instant::now() + delay);
        inner.period = if period_ms > 0 {
            Some(Duration::from_millis(period_ms as u64))
        } else {
            None
        };
        t.cvar.notify_all();
        drop(inner);
        self.notify_multi_waiters();
        true
    }

    pub fn cancel_waitable_timer(&self, handle: u64) -> bool {
        let obj = self.objects.read().get(&handle).and_then(|o| match o {
            SyncObject::Timer(t) => Some(t.clone()),
            _ => None,
        });
        if let Some(t) = obj {
            let mut inner = t.inner.lock();
            inner.next_fire = None;
            inner.period = None;
            true
        } else {
            false
        }
    }

    fn get_sync_obj(&self, handle: u64) -> Option<SyncObject> {
        let map = self.objects.read();
        match map.get(&handle) {
            Some(SyncObject::Event(e)) => Some(SyncObject::Event(e.clone())),
            Some(SyncObject::Semaphore(s)) => Some(SyncObject::Semaphore(s.clone())),
            Some(SyncObject::Mutex(m)) => Some(SyncObject::Mutex(m.clone())),
            Some(SyncObject::Timer(t)) => Some(SyncObject::Timer(t.clone())),
            None => None,
        }
    }

    pub fn wait_single(&self, handle: u64, timeout_ms: u32) -> u32 {
        self.wait_single_tid(handle, timeout_ms, 1)
    }

    pub fn wait_single_tid(&self, handle: u64, timeout_ms: u32, tid: u64) -> u32 {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT: u32 = 0x102;
        const WAIT_FAILED: u32 = 0xFFFF_FFFF;

        let obj = self.get_sync_obj(handle);
        let deadline = if timeout_ms == u32::MAX {
            None
        } else if timeout_ms == 0 {
            Some(Instant::now())
        } else {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        };

        match obj {
            Some(SyncObject::Event(ev)) => {
                let mut s = ev.signaled.lock();
                while !*s {
                    if timeout_ms == 0 {
                        return WAIT_TIMEOUT;
                    }
                    if let Some(dl) = deadline {
                        if ev.cvar.wait_until(&mut s, dl).timed_out() && !*s {
                            return WAIT_TIMEOUT;
                        }
                    } else {
                        ev.cvar.wait(&mut s);
                    }
                }
                if !ev.manual_reset {
                    *s = false;
                }
                WAIT_OBJECT_0
            }
            Some(SyncObject::Semaphore(sem)) => {
                let mut c = sem.count.lock();
                while *c <= 0 {
                    if timeout_ms == 0 {
                        return WAIT_TIMEOUT;
                    }
                    if let Some(dl) = deadline {
                        if sem.cvar.wait_until(&mut c, dl).timed_out() && *c <= 0 {
                            return WAIT_TIMEOUT;
                        }
                    } else {
                        sem.cvar.wait(&mut c);
                    }
                }
                *c -= 1;
                WAIT_OBJECT_0
            }
            Some(SyncObject::Mutex(mtx)) => {
                let mut st = mtx.state.lock();
                while st.1 > 0 && st.0 != tid {
                    if timeout_ms == 0 {
                        return WAIT_TIMEOUT;
                    }
                    if let Some(dl) = deadline {
                        if mtx.cvar.wait_until(&mut st, dl).timed_out() && st.1 > 0 && st.0 != tid {
                            return WAIT_TIMEOUT;
                        }
                    } else {
                        mtx.cvar.wait(&mut st);
                    }
                }
                st.0 = tid;
                st.1 += 1;
                WAIT_OBJECT_0
            }
            Some(SyncObject::Timer(tmr)) => {
                let mut inner = tmr.inner.lock();
                loop {
                    let now = Instant::now();
                    if inner.signaled || inner.next_fire.is_some_and(|f| now >= f) {
                        if !tmr.manual_reset {
                            inner.signaled = false;
                            inner.next_fire = inner.period.map(|p| now + p);
                        } else {
                            inner.signaled = true;
                        }
                        return WAIT_OBJECT_0;
                    }
                    if timeout_ms == 0 {
                        return WAIT_TIMEOUT;
                    }
                    let wake_at = match (inner.next_fire, deadline) {
                        (Some(f), Some(d)) => Some(f.min(d)),
                        (Some(f), None) => Some(f),
                        (None, Some(d)) => Some(d),
                        (None, None) => None,
                    };
                    if let Some(w) = wake_at {
                        let _ = tmr.cvar.wait_until(&mut inner, w);
                        if let Some(dl) = deadline {
                            if Instant::now() >= dl && !inner.signaled && !inner.next_fire.is_some_and(|f| Instant::now() >= f) {
                                return WAIT_TIMEOUT;
                            }
                        }
                    } else {
                        tmr.cvar.wait(&mut inner);
                    }
                }
            }
            None => WAIT_FAILED,
        }
    }

    pub fn wait_multiple(&self, handles: &[u64], wait_all: bool, timeout_ms: u32) -> u32 {
        self.wait_multiple_tid(handles, wait_all, timeout_ms, 1)
    }

    pub fn wait_multiple_tid(&self, handles: &[u64], wait_all: bool, timeout_ms: u32, tid: u64) -> u32 {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT: u32 = 0x102;
        const WAIT_FAILED: u32 = 0xFFFF_FFFF;

        if handles.is_empty() {
            return WAIT_FAILED;
        }
        if handles.len() == 1 {
            return self.wait_single_tid(handles[0], timeout_ms, tid);
        }
        if wait_all {
            let deadline = if timeout_ms == u32::MAX {
                None
            } else {
                Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
            };
            for &h in handles {
                let rem = match deadline {
                    None => u32::MAX,
                    Some(dl) => dl.saturating_duration_since(Instant::now()).as_millis().min(u32::MAX as u128) as u32,
                };
                let r = self.wait_single_tid(h, rem, tid);
                if r != WAIT_OBJECT_0 {
                    return r;
                }
            }
            return WAIT_OBJECT_0;
        }
        // Wait for any: event-driven wakeup via multi_gate (zero busy polling!)
        struct MultiWaiterGuard<'a>(&'a AtomicUsize);
        impl Drop for MultiWaiterGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _guard = if timeout_ms != 0 {
            self.multi_waiter_count.fetch_add(1, Ordering::SeqCst);
            Some(MultiWaiterGuard(&self.multi_waiter_count))
        } else {
            None
        };
        let deadline = if timeout_ms == u32::MAX {
            None
        } else {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        };
        loop {
            let gen_before = if timeout_ms != 0 {
                *self.multi_gate.0.lock()
            } else {
                0
            };
            for (i, &h) in handles.iter().enumerate() {
                if self.wait_single_tid(h, 0, tid) == WAIT_OBJECT_0 {
                    return WAIT_OBJECT_0 + i as u32;
                }
            }
            if timeout_ms == 0 {
                return WAIT_TIMEOUT;
            }
            let mut g = self.multi_gate.0.lock();
            if *g != gen_before {
                continue;
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return WAIT_TIMEOUT;
                }
                let wait_until = dl.min(Instant::now() + Duration::from_millis(16));
                let _ = self.multi_gate.1.wait_until(&mut g, wait_until);
            } else {
                let _ = self.multi_gate.1.wait_for(&mut g, Duration::from_millis(16));
            }
        }
    }

    #[inline]
    unsafe fn address_equals(addr: u64, compare_addr: u64, size: usize) -> bool {
        fence(Ordering::SeqCst);
        match size {
            1 => (*(addr as *const AtomicU8)).load(Ordering::SeqCst) == *(compare_addr as *const u8),
            2 if (addr & 1) == 0 => {
                (*(addr as *const AtomicU16)).load(Ordering::SeqCst) == core::ptr::read_unaligned(compare_addr as *const u16)
            }
            4 if (addr & 3) == 0 => {
                (*(addr as *const AtomicU32)).load(Ordering::SeqCst) == core::ptr::read_unaligned(compare_addr as *const u32)
            }
            8 if (addr & 7) == 0 => {
                (*(addr as *const AtomicU64)).load(Ordering::SeqCst) == core::ptr::read_unaligned(compare_addr as *const u64)
            }
            _ => {
                let a = core::slice::from_raw_parts(addr as *const u8, size);
                let b = core::slice::from_raw_parts(compare_addr as *const u8, size);
                a == b
            }
        }
    }

    pub fn wait_on_address(&self, addr: u64, compare_addr: u64, size: usize, timeout_ms: u32) -> bool {
        // Lock-free fast path: skip shard mutex, HashMap mutation, and Arc<(Mutex, Condvar)>
        // heap allocation whenever the target value already differs or timeout_ms == 0.
        if !unsafe { Self::address_equals(addr, compare_addr, size) } {
            return true;
        }
        if timeout_ms == 0 {
            return false;
        }

        let sidx = shard_idx(addr);
        let pair = {
            let mut map = self.addr_waiters[sidx].lock();
            let ent = map.entry(addr).or_insert_with(|| AddrWaiterEntry {
                pair: Arc::new((Mutex::new(0u64), Condvar::new())),
                waiters: 0,
            });
            ent.waiters += 1;
            ent.pair.clone()
        };

        let deadline = if timeout_ms == u32::MAX {
            None
        } else if timeout_ms == 0 {
            Some(Instant::now())
        } else {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        };

        let result = {
            let mut gen = pair.0.lock();
            let start_gen = *gen;
            loop {
                let matches = unsafe { Self::address_equals(addr, compare_addr, size) };
                if !matches {
                    break true;
                }
                if timeout_ms == 0 {
                    break false;
                }
                // Re-check periodically (100ms) so ARM64 weak memory ordering / TSO store-buffer
                // races in guest x86 code can never cause a permanent lost-wakeup deadlock,
                // while keeping idle futex kernel overhead 4x lower than 25ms.
                let slice = Duration::from_millis(100);
                if let Some(dl) = deadline {
                    let now = Instant::now();
                    if now >= dl {
                        break false;
                    }
                    let wait_until = dl.min(now + slice);
                    let _ = pair.1.wait_until(&mut gen, wait_until);
                } else {
                    let _ = pair.1.wait_for(&mut gen, slice);
                }
                if *gen != start_gen {
                    break true;
                }
            }
        };

        // Prune entry when no waiters remain to prevent unbounded map growth
        let mut map = self.addr_waiters[sidx].lock();
        if let Some(ent) = map.get_mut(&addr) {
            ent.waiters = ent.waiters.saturating_sub(1);
            if ent.waiters == 0 {
                map.remove(&addr);
            }
        }
        result
    }

    pub fn wake_by_address(&self, addr: u64, all: bool) {
        fence(Ordering::SeqCst);
        let sidx = shard_idx(addr);
        let pair = self.addr_waiters[sidx].lock().get(&addr).map(|e| e.pair.clone());
        if let Some(e) = pair {
            let mut gen = e.0.lock();
            *gen = gen.wrapping_add(1);
            if all {
                e.1.notify_all();
            } else {
                e.1.notify_one();
            }
        }
    }

    /// Thread-safe `InitOnceBeginInitialize` using a full 3-state machine (`0=uninit`, `1=in-progress`, `2=complete`).
    /// Returns `(ok, pending, context)`.
    pub fn init_once_begin(&self, ptr: u64, flags: u32) -> (bool, bool, u64) {
        if ptr == 0 {
            return (false, false, 0);
        }
        if ptr % 8 == 0 {
            let cur = unsafe { (&*(ptr as *const AtomicU64)).load(Ordering::Acquire) };
            if (cur & 3) == 2 {
                return (true, false, cur & !3);
            }
        }
        let check_only = (flags & 1) != 0; // INIT_ONCE_CHECK_ONLY
        let mut g = self.init_once_gate.0.lock();
        loop {
            let cur = unsafe { core::ptr::read_volatile(ptr as *const u64) };
            let state = cur & 3;
            if state == 2 {
                return (true, false, cur & !3);
            }
            if check_only {
                return (false, false, 0);
            }
            if state == 0 {
                unsafe { core::ptr::write_volatile(ptr as *mut u64, 1) }; // in-progress
                return (true, true, 0);
            }
            // Another thread is currently running the initializer; wait until it calls InitOnceComplete!
            self.init_once_gate.1.wait(&mut g);
        }
    }

    pub fn init_once_complete(&self, ptr: u64, flags: u32, context: u64) -> bool {
        if ptr == 0 {
            return false;
        }
        let failed = (flags & 4) != 0; // INIT_ONCE_INIT_FAILED
        let _g = self.init_once_gate.0.lock();
        let val = if failed { 0 } else { (context & !3) | 2 };
        if ptr % 8 == 0 {
            unsafe { (&*(ptr as *const AtomicU64)).store(val, Ordering::Release) };
        } else {
            unsafe { core::ptr::write_volatile(ptr as *mut u64, val) };
        }
        self.init_once_gate.1.notify_all();
        true
    }

    pub fn sleep_condition_variable_srw(
        &self,
        condition: u64,
        lock: u64,
        timeout_ms: u32,
        shared: bool,
    ) -> bool {
        self.sleep_condition_variable(
            condition,
            timeout_ms,
            || {
                if shared {
                    self.release_srw_shared(lock);
                } else {
                    self.release_srw_exclusive(lock);
                }
            },
            || {
                if shared {
                    self.acquire_srw_shared(lock);
                } else {
                    self.acquire_srw_exclusive(lock);
                }
            },
        )
    }

    pub fn sleep_condition_variable_cs(
        &self,
        condition: u64,
        lock: u64,
        timeout_ms: u32,
        tid: u64,
    ) -> bool {
        self.sleep_condition_variable(
            condition,
            timeout_ms,
            || self.leave_critical_section(lock, tid),
            || self.enter_critical_section(lock, tid),
        )
    }

    fn sleep_condition_variable(
        &self,
        condition: u64,
        timeout_ms: u32,
        release: impl FnOnce(),
        acquire: impl FnOnce(),
    ) -> bool {
        let sidx = shard_idx(condition);
        let cv = self.condition_variables[sidx]
            .lock()
            .entry(condition)
            .or_default()
            .clone();
        let mut gate = cv.gate.lock();
        release();
        let signaled = if timeout_ms == u32::MAX {
            cv.waiters.wait(&mut gate);
            true
        } else {
            !cv.waiters
                .wait_for(&mut gate, Duration::from_millis(timeout_ms.into()))
                .timed_out()
        };
        drop(gate);
        acquire();
        signaled
    }

    pub fn wake_condition_variable(&self, condition: u64, all: bool) {
        fence(Ordering::SeqCst);
        let sidx = shard_idx(condition);
        let cv = self.condition_variables[sidx].lock().get(&condition).cloned();
        if let Some(cv) = cv {
            let _gate = cv.gate.lock();
            if all {
                cv.waiters.notify_all();
            } else {
                cv.waiters.notify_one();
            }
        }
    }

    fn srw_fallback_entry(&self, ptr: u64) -> Arc<(Mutex<i32>, Condvar)> {
        let sidx = shard_idx(ptr);
        let mut map = self.srw_fallback[sidx].lock();
        map.entry(ptr)
            .or_insert_with(|| Arc::new((Mutex::new(0), Condvar::new())))
            .clone()
    }

    #[inline]
    pub fn initialize_srw_lock(&self, ptr: u64) {
        if is_valid_guest_aligned8(ptr) {
            unsafe { (*(ptr as *const AtomicU64)).store(0, Ordering::Release) };
        }
    }

    #[inline]
    pub fn acquire_srw_exclusive(&self, ptr: u64) {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*(ptr as *const AtomicU64) };
            // Lock-free ~3ns fast path (single ARMv8.1 CASAL, zero Rust mutexes!)
            if cell
                .compare_exchange(0, SRW_EXCL, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            self.acquire_srw_exclusive_slow(ptr, cell);
            return;
        }
        let lock = self.srw_fallback_entry(ptr);
        let mut state = lock.0.lock();
        while *state != 0 {
            lock.1.wait(&mut state);
        }
        *state = -1;
    }

    #[cold]
    fn acquire_srw_exclusive_slow(&self, ptr: u64, cell: &AtomicU64) {
        let (mtx, cvar) = &self.srw_waiters[shard_idx(ptr)];
        let mut guard = mtx.lock();
        loop {
            let cur = cell.load(Ordering::Acquire);
            if (cur & !SRW_WAITERS) == 0 {
                if cell
                    .compare_exchange(cur, cur | SRW_EXCL, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if (cur & SRW_WAITERS) == 0
                && cell
                    .compare_exchange(cur, cur | SRW_WAITERS, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            cvar.wait(&mut guard);
        }
    }

    #[inline]
    pub fn try_acquire_srw_exclusive(&self, ptr: u64) -> bool {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*(ptr as *const AtomicU64) };
            loop {
                let cur = cell.load(Ordering::Acquire);
                if (cur & !SRW_WAITERS) != 0 {
                    return false;
                }
                if cell
                    .compare_exchange(cur, cur | SRW_EXCL, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return true;
                }
            }
        }
        let lock = self.srw_fallback_entry(ptr);
        let mut state = lock.0.lock();
        if *state == 0 {
            *state = -1;
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn release_srw_exclusive(&self, ptr: u64) {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*(ptr as *const AtomicU64) };
            // Lock-free ~3ns fast path when no waiters are sleeping
            if cell
                .compare_exchange(SRW_EXCL, 0, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            self.release_srw_exclusive_slow(ptr, cell);
            return;
        }
        let lock = self.srw_fallback_entry(ptr);
        let mut state = lock.0.lock();
        *state = 0;
        lock.1.notify_all();
    }

    #[cold]
    fn release_srw_exclusive_slow(&self, ptr: u64, cell: &AtomicU64) {
        let (mtx, cvar) = &self.srw_waiters[shard_idx(ptr)];
        let _guard = mtx.lock();
        cell.fetch_and(!(SRW_EXCL | SRW_WAITERS), Ordering::Release);
        cvar.notify_all();
    }

    #[inline]
    pub fn acquire_srw_shared(&self, ptr: u64) {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*(ptr as *const AtomicU64) };
            loop {
                let cur = cell.load(Ordering::Acquire);
                if (cur & (SRW_EXCL | SRW_WAITERS)) == 0 {
                    if cell
                        .compare_exchange(
                            cur,
                            cur + SRW_READER_INC,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        return;
                    }
                    continue;
                }
                break;
            }
            self.acquire_srw_shared_slow(ptr, cell);
            return;
        }
        let lock = self.srw_fallback_entry(ptr);
        let mut state = lock.0.lock();
        while *state < 0 {
            lock.1.wait(&mut state);
        }
        *state += 1;
    }

    #[cold]
    fn acquire_srw_shared_slow(&self, ptr: u64, cell: &AtomicU64) {
        let (mtx, cvar) = &self.srw_waiters[shard_idx(ptr)];
        let mut guard = mtx.lock();
        loop {
            let cur = cell.load(Ordering::Acquire);
            if (cur & SRW_EXCL) == 0 {
                if cell
                    .compare_exchange(
                        cur,
                        cur + SRW_READER_INC,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if (cur & SRW_WAITERS) == 0
                && cell
                    .compare_exchange(cur, cur | SRW_WAITERS, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            cvar.wait(&mut guard);
        }
    }

    #[inline]
    pub fn try_acquire_srw_shared(&self, ptr: u64) -> bool {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*(ptr as *const AtomicU64) };
            loop {
                let cur = cell.load(Ordering::Acquire);
                if (cur & SRW_EXCL) != 0 {
                    return false;
                }
                if cell
                    .compare_exchange(
                        cur,
                        cur + SRW_READER_INC,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return true;
                }
            }
        }
        let lock = self.srw_fallback_entry(ptr);
        let mut state = lock.0.lock();
        if *state >= 0 {
            *state += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn release_srw_shared(&self, ptr: u64) {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*(ptr as *const AtomicU64) };
            loop {
                let cur = cell.load(Ordering::Relaxed);
                if (cur >> 2) == 0 {
                    return;
                }
                if (cur & SRW_WAITERS) == 0 {
                    if cell
                        .compare_exchange(
                            cur,
                            cur - SRW_READER_INC,
                            Ordering::Release,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        return;
                    }
                    continue;
                }
                break;
            }
            self.release_srw_shared_slow(ptr, cell);
            return;
        }
        let lock = self.srw_fallback_entry(ptr);
        let mut state = lock.0.lock();
        if *state > 0 {
            *state -= 1;
        }
        if *state == 0 {
            lock.1.notify_all();
        }
    }

    #[cold]
    fn release_srw_shared_slow(&self, ptr: u64, cell: &AtomicU64) {
        let (mtx, cvar) = &self.srw_waiters[shard_idx(ptr)];
        let _guard = mtx.lock();
        loop {
            let cur = cell.load(Ordering::Relaxed);
            let readers = cur >> 2;
            if readers == 0 {
                return;
            }
            let next = if readers == 1 {
                0 // last reader released -> also clear WAITERS and wake all under mutex
            } else {
                cur - SRW_READER_INC
            };
            if cell
                .compare_exchange(cur, next, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                if readers == 1 {
                    cvar.notify_all();
                }
                return;
            }
        }
    }

    fn cs_fallback_entry(&self, ptr: u64) -> Arc<(Mutex<(u64, u32)>, Condvar)> {
        let sidx = shard_idx(ptr);
        let mut map = self.cs_fallback[sidx].lock();
        map.entry(ptr)
            .or_insert_with(|| Arc::new((Mutex::new((0, 0)), Condvar::new())))
            .clone()
    }

    #[inline]
    pub fn initialize_critical_section(&self, ptr: u64) {
        if ptr >= 0x10000 {
            unsafe { core::ptr::write_bytes(ptr as *mut u8, 0, 40) };
        }
    }

    #[inline]
    pub fn enter_critical_section(&self, ptr: u64, tid: u64) {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*((ptr + 16) as *const AtomicU64) };
            let tid32 = (tid as u32).max(1) as u64;
            let locked_once = (tid32 << 32) | CS_REC_INC;
            // Lock-free ~3ns fast path: uncontended acquire
            if cell
                .compare_exchange(0, locked_once, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            // Lock-free ~3ns fast path: re-entrant acquire by current owner
            let cur = cell.load(Ordering::Relaxed);
            if (cur >> 32) == tid32 {
                cell.fetch_add(CS_REC_INC, Ordering::Relaxed);
                return;
            }
            self.enter_critical_section_slow(ptr, cell, tid32);
            return;
        }
        let cs = self.cs_fallback_entry(ptr);
        let mut st = cs.0.lock();
        while st.1 > 0 && st.0 != tid {
            cs.1.wait(&mut st);
        }
        st.0 = tid;
        st.1 += 1;
    }

    #[cold]
    fn enter_critical_section_slow(&self, ptr: u64, cell: &AtomicU64, tid32: u64) {
        let (mtx, cvar) = &self.cs_waiters[shard_idx(ptr)];
        let mut guard = mtx.lock();
        loop {
            let cur = cell.load(Ordering::Acquire);
            if (cur >> 32) == 0 {
                let desired = (tid32 << 32) | CS_REC_INC | (cur & CS_WAITERS);
                if cell
                    .compare_exchange(cur, desired, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if (cur & CS_WAITERS) == 0
                && cell
                    .compare_exchange(cur, cur | CS_WAITERS, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            cvar.wait(&mut guard);
        }
    }

    #[inline]
    pub fn try_enter_critical_section(&self, ptr: u64, tid: u64) -> bool {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*((ptr + 16) as *const AtomicU64) };
            let tid32 = (tid as u32).max(1) as u64;
            let locked_once = (tid32 << 32) | CS_REC_INC;
            if cell
                .compare_exchange(0, locked_once, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            loop {
                let cur = cell.load(Ordering::Acquire);
                let owner = cur >> 32;
                if owner == tid32 {
                    cell.fetch_add(CS_REC_INC, Ordering::Relaxed);
                    return true;
                }
                if owner != 0 {
                    return false;
                }
                let desired = (tid32 << 32) | CS_REC_INC | (cur & CS_WAITERS);
                if cell
                    .compare_exchange(cur, desired, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return true;
                }
            }
        }
        let cs = self.cs_fallback_entry(ptr);
        let mut st = cs.0.lock();
        if st.1 == 0 || st.0 == tid {
            st.0 = tid;
            st.1 += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn leave_critical_section(&self, ptr: u64, tid: u64) {
        if is_valid_guest_aligned8(ptr) {
            let cell = unsafe { &*((ptr + 16) as *const AtomicU64) };
            let tid32 = (tid as u32).max(1) as u64;
            let cur = cell.load(Ordering::Relaxed);
            if (cur >> 32) != tid32 {
                return;
            }
            let rec = (cur >> 1) & 0x7FFF_FFFF;
            if rec > 1 {
                cell.fetch_sub(CS_REC_INC, Ordering::Relaxed);
                return;
            }
            // Final unlock: lock-free fast path if no waiters
            let expected = (tid32 << 32) | CS_REC_INC;
            if cell
                .compare_exchange(expected, 0, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            self.leave_critical_section_slow(ptr, cell);
            return;
        }
        let cs = self.cs_fallback_entry(ptr);
        let mut st = cs.0.lock();
        if st.0 == tid && st.1 > 0 {
            st.1 -= 1;
            if st.1 == 0 {
                st.0 = 0;
                cs.1.notify_one();
            }
        }
    }

    #[cold]
    fn leave_critical_section_slow(&self, ptr: u64, cell: &AtomicU64) {
        let (mtx, cvar) = &self.cs_waiters[shard_idx(ptr)];
        let _guard = mtx.lock();
        cell.store(0, Ordering::Release);
        cvar.notify_all();
    }

    pub fn delete_critical_section(&self, ptr: u64) {
        if is_valid_guest_aligned8(ptr) {
            unsafe { (*((ptr + 16) as *const AtomicU64)).store(0, Ordering::Release) };
            return;
        }
        let sidx = shard_idx(ptr);
        self.cs_fallback[sidx].lock().remove(&ptr);
    }

    pub fn tls_alloc(&self) -> u32 {
        self.next_tls_slot.fetch_add(1, Ordering::Relaxed)
    }

    #[inline]
    pub fn tls_set(&self, _tid: u64, slot: u32, val: u64) {
        TLS_SLOTS.with(|cell| {
            let mut v = cell.borrow_mut();
            let idx = slot as usize;
            if idx >= v.len() {
                v.resize(idx + 1, 0);
            }
            v[idx] = val;
        });
    }

    #[inline]
    pub fn tls_get(&self, _tid: u64, slot: u32) -> u64 {
        TLS_SLOTS.with(|cell| {
            let v = cell.borrow();
            v.get(slot as usize).copied().unwrap_or(0)
        })
    }

    pub fn close_handle(&self, handle: u64) -> bool {
        self.objects.write().remove(&handle).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_on_address_fast_path_and_wakeup() {
        let sync = Arc::new(SyncSubsystem::new());
        let word = Arc::new(AtomicU32::new(7));
        let cmp_diff: u32 = 1;
        let cmp_same: u32 = 7;

        // Value already differs -> immediate true without touching shard map.
        assert!(sync.wait_on_address(
            word.as_ptr() as u64,
            &cmp_diff as *const u32 as u64,
            4,
            u32::MAX,
        ));
        assert!(sync.addr_waiters[shard_idx(word.as_ptr() as u64)]
            .lock()
            .is_empty());

        // Value matches + timeout 0 -> immediate false without touching shard map.
        assert!(!sync.wait_on_address(
            word.as_ptr() as u64,
            &cmp_same as *const u32 as u64,
            4,
            0,
        ));
        assert!(sync.addr_waiters[shard_idx(word.as_ptr() as u64)]
            .lock()
            .is_empty());

        // Blocking slow path woken by another thread.
        let sync2 = Arc::clone(&sync);
        let word2 = Arc::clone(&word);
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            word2.store(9, Ordering::SeqCst);
            sync2.wake_by_address(word2.as_ptr() as u64, true);
        });
        assert!(sync.wait_on_address(
            word.as_ptr() as u64,
            &cmp_same as *const u32 as u64,
            4,
            1000,
        ));
        h.join().unwrap();
        assert!(sync.addr_waiters[shard_idx(word.as_ptr() as u64)]
            .lock()
            .is_empty());
    }
}
