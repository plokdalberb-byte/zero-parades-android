//! Turbo hooks, exclusively for stream::verified_base. No deferred guest references.
use super::*;
use crate::pacing::{Pace, Pages};
use std::cell::Cell;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

const PAGES: u64 = 0x72f020;
const REQUESTS: u64 = 0x761c50;
const UPLOAD: u64 = 0x751b50;
const CTOR: u64 = 0x74f000;
const SLICE: u64 = 0x40ae9b0;
const PRIORITY: u64 = 0x408ab70;
const PLANE_AWAKE: u64 = 0xfb43a0;
const SCENE_AWAKE: u64 = 0xfb3f10;
const FRUSTUM: u64 = 0xabd250;
const LOAD: u64 = 0xad41b0;
const UNLOAD: u64 = 0xad3a20;
const COMPLETE: u64 = 0xad5060;
const UNLOADED: u64 = 0xad4fa0;
const DEQUEUE: u64 = 0x28d2d40;
const GO_ACTIVATE: u64 = 0xfb3500;
const GO_BUDGET_MOVING_US: u64 = 2500;
const GO_BUDGET_MOVING_40_US: u64 = 1800;
const GO_BUDGET_IDLE_US: u64 = 8000;

/// Per-frame shared activation budget across all concurrent `GOActivation.MoveNext` coroutines.
/// Always permits at least 1 activation per frame so no coroutine can ever starve, while
/// de-synchronizing lockstep district-seam activations across consecutive frames.
#[derive(Default)]
struct GoBudget {
    frame: u64,
    ran: u32,
    spent_us: u64,
    pub deferred: u64,
}

impl GoBudget {
    fn should_defer(&mut self, frame: u64, moving: bool, target_us: u64, shared_bg_us: u64) -> bool {
        if self.frame != frame {
            self.frame = frame;
            self.ran = 0;
            self.spent_us = 0;
        }
        let limit = if moving {
            if target_us <= 26_000 {
                GO_BUDGET_MOVING_40_US
            } else {
                GO_BUDGET_MOVING_US
            }
        } else {
            GO_BUDGET_IDLE_US
        };
        let total = self.spent_us.max(shared_bg_us);
        if self.ran > 0 && total >= limit {
            self.deferred += 1;
            true
        } else {
            false
        }
    }

    fn record(&mut self, frame: u64, elapsed_us: u64) {
        if self.frame != frame {
            self.frame = frame;
            self.ran = 0;
            self.spent_us = 0;
        }
        self.ran = self.ran.saturating_add(1);
        self.spent_us = self.spent_us.saturating_add(elapsed_us);
    }

    fn reset(&mut self) {
        self.ran = 0;
        self.spent_us = 0;
    }
}
pub const TARGETS: [u64; 17] = [
    district::CHECK,district::LATE,district::HANDLE,
    PAGES,
    REQUESTS,
    UPLOAD,
    CTOR,
    SLICE,
    PRIORITY,
    PLANE_AWAKE,
    SCENE_AWAKE,
    FRUSTUM,
    LOAD,
    UNLOAD,
    COMPLETE,
    UNLOADED,
    DEQUEUE,
];

#[derive(Copy, Clone, PartialEq, Eq)]
struct Key {
    frame: u64,
    matrix: [u32; 16],
    margin: u32,
}
thread_local! {
    static CPU_BASE:Cell<Option<(u64,u64,u64)>>=const{Cell::new(None)};
    static FRAME:Cell<u32>=const{Cell::new(0)};
    static PLANES:Cell<Option<(Key,[u32;24])>>=const{Cell::new(None)};
    static PENDING:Cell<Option<Key>>=const{Cell::new(None)};
}
// Compare wall time with CPU time for this thread only. No procfs or
// formatting on either frame-critical thread.
#[cfg(target_os = "android")]
fn sample_cpu() -> (u64, u64, u64) {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // Android NDK linux/resource.h. libc omits this constant for Android.
    const RUSAGE_THREAD: libc::c_int = 1;
    if unsafe { libc::getrusage(RUSAGE_THREAD, usage.as_mut_ptr()) } != 0 {
        return (0, 0, 0);
    }
    let r = unsafe { usage.assume_init() };
    let us = |t: libc::timeval| (t.tv_sec as u64) * 1_000_000 + t.tv_usec as u64;
    let curr = (
        us(r.ru_utime) + us(r.ru_stime),
        r.ru_majflt as u64,
        r.ru_nivcsw as u64,
    );
    let last = CPU_BASE.with(|p| p.replace(Some(curr))).unwrap_or(curr);
    (
        curr.0.saturating_sub(last.0),
        curr.1.saturating_sub(last.1),
        curr.2.saturating_sub(last.2),
    )
}
#[cfg(not(target_os = "android"))]
fn sample_cpu() -> (u64, u64, u64) {
    (0, 0, 0)
}

pub enum Action {
    Inspect(u64,bool),
    Frame(u32, Instant),
    Requested(u64, u64),
    Sent(Instant),
    Awake(u64, bool),
    Planes(u64),
    Cached,
    Ready(u64),
    Finish(bool),
    GoActivate(u64, Instant),
}
fn ptr(p: u64) -> bool {
    (65536..0x0001_0000_0000_0000).contains(&p) && p % 8 == 0
}
fn phase(old: u32, ordinal: u32) -> u32 {
    if old == 0 {
        ordinal % 5
    } else {
        old
    }
}

#[derive(Default)]
pub struct Adaptive {
    pub watch:watch::Watch,
    district:Mutex<district::District>,
    go_budget: Mutex<GoBudget>,
    nested:AtomicU64,
    object_us:AtomicU64,
    vk_wait_us: AtomicU64,
    set_active_max_us: AtomicU64,
    set_active_caller: AtomicU64,
    window:Mutex<watch::Window>,
    start: std::sync::OnceLock<Instant>,
    motion: AtomicU64,
    stick: AtomicBool,
    loading: AtomicBool,
    pace: Mutex<Pace>,
    pages: Mutex<Pages>,
    seq: AtomicU64,
    us: AtomicU64,
    target_frame_us: AtomicU64,
    frame_bg_us: AtomicU64,
    busy: AtomicU64,
    deadline: AtomicU64,
    scene: AtomicU64,
    inflight: AtomicU32,
    pub counters: [AtomicU64; 10],
    phases: [AtomicU32; 2],
    work: [AtomicU64; 8],
    main_sample: [AtomicU64; 3],
    slow: Mutex<std::collections::VecDeque<[u64; 27]>>,
}
#[cfg_attr(not(unix), allow(dead_code))]
impl Adaptive {
    // The title screen has scene triggers and a running PrePass too. Only
    // enable world budgets after the first real VT surface has initialized.
    pub fn in_world(&self) -> bool {
        self.phases[0].load(Relaxed) > 0 && !self.loading.load(Relaxed)
    }
    fn now(&self) -> u64 {
        self.start.get_or_init(Instant::now).elapsed().as_millis() as u64
    }
    pub fn touch(&self) {
        self.motion.store(self.now() + 420, Relaxed)
    }
    pub fn stick(&self, down: bool) {
        if self.stick.swap(down, Relaxed) && !down {
            self.touch()
        }
    }
    pub fn is_moving(&self) -> bool {
        self.moving()
    }
    fn moving(&self) -> bool {
        self.stick.load(Relaxed) || self.now() < self.motion.load(Relaxed)
    }
    fn chunk(&self) -> bool {
        let now = self.now();
        now < self.scene.load(Relaxed)
            || (self.inflight.load(Relaxed) > 0 && now < self.deadline.load(Relaxed))
    }
    pub fn idle(&self) -> bool {
        !self.moving()
            && !self.loading.load(Relaxed)
            && !self.chunk()
            && self.now() >= self.busy.load(Relaxed)
    }
    pub fn set_target_fps(&self, fps: i32) {
        let us = if fps > 0 {
            1_000_000u64 / (fps.clamp(24, 60) as u64)
        } else {
            // Unlimited mode aligns with ADPF 45 FPS target (22.22ms) instead of 30 FPS.
            22_222
        };
        self.target_frame_us.store(us, Relaxed);
    }
    #[inline]
    pub fn target_frame_us(&self) -> u64 {
        let v = self.target_frame_us.load(Relaxed);
        if v == 0 { 33_333 } else { v }
    }
    #[inline]
    pub fn add_bg_work_us(&self, us: u64) {
        self.frame_bg_us.fetch_add(us, Relaxed);
    }
    #[inline]
    pub fn bg_work_us(&self) -> u64 {
        self.frame_bg_us.load(Relaxed)
    }
    pub fn jit(&self, ns: u64) {
        self.work[2].fetch_add(ns / 1000, Relaxed);
    }
    pub fn cold(&self, ns: u64) {
        self.work[7].fetch_add(ns / 1000, Relaxed);
    }
    pub fn vk(&self, ns: u64) {
        self.work[3].fetch_add(ns / 1000, Relaxed);
    }
    pub fn vk_wait(&self, ns: u64) {
        self.vk_wait_us.fetch_add(ns / 1000, Relaxed);
    }
    pub fn pipeline(&self, us: u64) {
        self.work[4].fetch_add(us, Relaxed);
    }
    pub fn measure_guest(&self, rva: u64, us: u64, caller: u64) {
        if rva == crowd::ACTIVE {
            self.object_us.fetch_add(us, Relaxed);
            if caller != 0 && us > self.set_active_max_us.load(Relaxed) {
                self.set_active_max_us.store(us, Relaxed);
                self.set_active_caller.store(caller, Relaxed);
            }
        }
        self.nested.fetch_max((us.min(u32::MAX as u64) << 32) | rva, Relaxed);
    }
    pub fn present(&self, ns: i64, slept: i64) {
        let us = ns.max(0) as u64 / 1000;
        self.us.store(us, Relaxed);
        self.frame_bg_us.store(0, Relaxed);
        let seq = self.seq.fetch_add(1, Relaxed) + 1;
        let (render, faults, switches) = sample_cpu();
        let [main, main_faults, main_switches] =
            self.main_sample.each_ref().map(|n| n.swap(0, Relaxed));
        let [pages, upload, jit, vk, pipeline, events, stream, cold] =
            self.work.each_ref().map(|n| n.swap(0, Relaxed));
        let w=&self.watch;
        let ip=w.sample.swap(0,Relaxed);
        let caller_ip=w.sample_caller.swap(0,Relaxed);
        w.frame.store(seq,Relaxed);
        let gc=w.gc_us.swap(0,Relaxed);
        let gc_stw=w.gc_stw_us.swap(0,Relaxed);
        let save_thumb=w.save_thumb_us.swap(0,Relaxed);
        let nested=self.nested.swap(0,Relaxed);
        let objects=self.object_us.swap(0,Relaxed);
        let vk_wait=self.vk_wait_us.swap(0,Relaxed);
        self.set_active_max_us.store(0,Relaxed);
        let active_caller=self.set_active_caller.swap(0,Relaxed);
        let scene=w.activation_us.swap(0,Relaxed);
        let clips=w.clip_us.swap(0,Relaxed);
        if self.in_world() && seq>2{
            self.window.lock().add(us,self.moving(),w.swap_kib.load(Relaxed));
        }
        let slow_thresh_us = if self.target_frame_us() <= 26_000 { 50_000 } else { 80_000 };
        if us > slow_thresh_us && seq > 2 && self.in_world() {
            let mut q = self.slow.lock();
            if q.len() == 48 {
                q.pop_front();
            }
            q.push_back([
                seq,
                us,
                pages,
                upload,
                jit,
                vk,
                pipeline,
                events + self.chunk() as u64,
                stream,
                (slept / 1000) as u64,
                cold,
                main,
                render,
                main_faults + faults,
                main_switches + switches,ip,gc,scene,clips,w.refaults.load(Relaxed),nested,objects,gc_stw,caller_ip,save_thumb,vk_wait,active_caller,
            ]);
        }
    }
    pub fn report(&self,rt:&RuntimeState) {
        let q = std::mem::take(&mut *self.slow.lock());
        let mut lines=String::new();
        let summary=self.window.lock().summary.take();
        if summary.is_some() || !q.is_empty(){
            let (held,canceled)={let d=self.district.lock();(d.held,d.canceled)};
            let go_def = self.go_budget.lock().deferred;
            lines.push_str(&format!("held={} canceled={} go_deferred={} deferred={} restored={} crowd_us={} thumb_bypass={}\n",held,canceled,go_def,rt.crowd.delayed.load(Relaxed),rt.crowd.restored.load(Relaxed),rt.crowd.cost.swap(0,Relaxed),self.watch.save_thumb_bypassed.load(Relaxed)));
        }
        if let Some(summary)=summary{
            lines.push_str(&format!("{} fmod_total_bytes={}\n",summary.line(),self.watch.fmod_bytes.load(Relaxed)));
        }
        for v in q {
            let at=describe_va(rt,v[15]);
            let caller_at=if v[23]!=0{describe_va(rt,v[23])}else{"n/a".to_string()};
            let active_at=if v[26]!=0{describe_va(rt,v[26])}else{"n/a".to_string()};
            lines.push_str(&format!("nested_rva={:x} nested_us={} set_active_us={} set_active_caller={} ",v[20] as u32,v[20]>>32,v[21],active_at));
            let returns=if v[19]==u64::MAX{"n/a".to_string()}else{v[19].to_string()};
            lines.push_str(&format!("frame={} us={} main={} render={} faults={} preempt={} dispatched={} gc_us={} activation_us={} clip_block_io_us={} refaults_last_s={} stream={} jit={} code={} vk={} vk_wait_us={} sleep={} gc_stw_us={} save_thumb_us={} caller={}\n",v[0],v[1],v[11],v[12],v[13],v[14],at,v[16],v[17],v[18],returns,v[8],v[4],v[10],v[5],v[25],v[9],v[22],v[24],caller_at));
            android_log(&format!("[watch7] #{} {at} caller={caller_at} gc={} gc_stw={} saveThumb={} vkWait={} activation={} clipIO={} refaults={returns}",v[0],v[16],v[22],v[24],v[25],v[17],v[18]));
            let v=&v[..15];
            android_log(&format!(
                "[slow] frame us pages upload jit vk pso scene stream sleep aot main gfx faults preempt {v:?}"
            ));
        }
        if !lines.is_empty(){
            self.append_log_line(rt, &lines);
        }
    }
    pub fn append_log_line(&self, rt: &RuntimeState, text: &str) {
        use std::io::Write;
        let file=rt.save_dir.parent().unwrap_or(&rt.save_dir).join("slow-v8.log");
        if file.metadata().is_ok_and(|m|m.len()>1024*1024){let _=std::fs::rename(&file,file.with_extension("previous"));}
        if let Ok(mut f)=std::fs::OpenOptions::new().append(true).create(true).open(file){
            let _=f.write_all(text.as_bytes());
            if !text.ends_with('\n') { let _ = f.write_all(b"\n"); }
        }
    }
    fn transition(&self) {
        self.scene.store(self.now() + 500, Relaxed);
        self.work[5].fetch_add(1, Relaxed);
    }
    // Called immediately following GenerateRequests, before StreamPages uses the same
    // SZArray. Inspect only populated entries and the corresponding asset descriptors.
    unsafe fn requests(&self, pre: u64, n: u32, required: u32, budget: u32) -> Option<u32> {
        if n > 8192 || required > n || !ptr(pre) {
            return None;
        }
        let mut pages = self.pages.lock();
        if n == 0 {
            return pages.select(self.now(), &mut [], 0, &[], budget);
        }
        let arr = unsafe { ((pre + 0x98) as *const u64).read() };
        let tbl = unsafe { ((pre + 0xf0) as *const u64).read() };
        if !ptr(arr) || !ptr(tbl) || arr == tbl {
            return None;
        }
        let len = unsafe { ((arr + 24) as *const u64).read() };
        let count = unsafe { ((tbl + 24) as *const u64).read() };
        if len < n as u64 || len > 1048576 || count == 0 || count > 65536 {
            return None;
        }
        let mut mips = [0u32; 16];
        let count = count.min(16) as usize;
        for (i, m) in mips[..count].iter_mut().enumerate() {
            *m = unsafe { ((tbl + 40 + 16 * i as u64) as *const u32).read() };
        }
        let data = unsafe { std::slice::from_raw_parts_mut((arr + 32) as *mut u64, n as usize) };
        pages.select(self.now(), data, required, &mips[..count], budget)
    }
    /// Safely defers a `GOActivation.MoveNext` step by rewriting its frame wait counter to
    /// `wait - 2` so the guest's own `inc; cmp; jl` path executes the native yield & GC write barrier.
    /// Returns `Some(Action::GoActivate(..))` when the coroutine is allowed to perform an activation.
    unsafe fn try_budget_go_activate(&self, this: u64) -> Option<Action> {
        if !self.in_world() || !ptr(this) {
            return None;
        }
        let state = unsafe { ((this + 0x10) as *const i32).read() };
        if state != 0 && state != 1 {
            return None;
        }
        let owner = unsafe { ((this + 0x20) as *const u64).read() };
        if !ptr(owner) {
            return None;
        }
        let list = unsafe { ((owner + 0x20) as *const u64).read() };
        if !ptr(list) {
            return None;
        }
        let wait = unsafe { ((owner + 0x28) as *const i32).read() };
        if !(1..=1000).contains(&wait) {
            return None;
        }
        let list_len = unsafe { ((list + 0x18) as *const i32).read() };
        if !(1..=4096).contains(&list_len) {
            return None;
        }
        let index = unsafe { ((this + 0x28) as *const i32).read() };
        let cnt = unsafe { ((this + 0x2C) as *const i32).read() };
        let will_activate = if state == 0 {
            true
        } else {
            cnt.saturating_add(1) >= wait && index.saturating_add(1) < list_len
        };
        if !will_activate {
            return None;
        }
        let frame = self.seq.load(Relaxed);
        if self.go_budget.lock().should_defer(
            frame,
            self.moving(),
            self.target_frame_us(),
            self.bg_work_us(),
        ) {
            if state == 1 {
                unsafe { ((this + 0x2C) as *mut i32).write(wait - 2) };
            } else {
                // Convert first tick into a clean yielded tick with index=-1 so the next
                // permitted frame increments index -> 0 and activates item 0 normally.
                unsafe {
                    ((owner + 0x2C) as *mut u8).write(0);
                    ((this + 0x28) as *mut i32).write(-1);
                    ((this + 0x10) as *mut i32).write(1);
                    ((this + 0x2C) as *mut i32).write(wait - 2);
                }
            }
            return None;
        }
        Some(Action::GoActivate(frame, Instant::now()))
    }

    pub fn before(&self, base: u64, ip: u64, ctx: &mut GuestContext) -> Option<Action> {
        let id = ip.wrapping_sub(base);
        if !matches!(
            id,
            PAGES | district::CHECK
                | REQUESTS
                | UPLOAD
                | CTOR
                | SLICE
                | PRIORITY
                | PLANE_AWAKE
                | SCENE_AWAKE
                | FRUSTUM
                | LOAD
                | UNLOAD
                | COMPLETE
                | UNLOADED
                | DEQUEUE
                | GO_ACTIVATE
        ) {
            return None;
        }
        if !ptr(ctx.regs[4]) {
            return None;
        }
        let caller = unsafe { (ctx.regs[4] as *const u64).read() }.wrapping_sub(base);
        let this = ctx.regs[1];
        match (id, caller) {
            (PLANE_AWAKE | SCENE_AWAKE, _) if ptr(this) => {
                return Some(Action::Awake(this, id == SCENE_AWAKE))
            }
            (FRUSTUM, 0xabd1d9) if ptr(this) && ptr(ctx.regs[2]) && self.in_world() => {
                let dst = ctx.regs[2];
                if unsafe { ((dst + 24) as *const u64).read() } != 6 {
                    return None;
                }
                let key = Key {
                    frame: self.seq.load(Relaxed),
                    matrix: unsafe { (this as *const [u32; 16]).read_unaligned() },
                    margin: ctx.regs[8] as u32,
                };
                if let Some((_, out)) = PLANES
                    .with(Cell::get)
                    .filter(|(k, _)| *k == key && k.frame > 0)
                {
                    unsafe { ((dst + 32) as *mut [u32; 24]).write(out) }
                    self.counters[7].fetch_add(1, Relaxed);
                    return Some(Action::Cached);
                }
                PENDING.with(|p| p.set(Some(key)));
                return Some(Action::Planes(dst));
            }
            (district::CHECK, district::VISIBLE|district::HIDDEN) if self.in_world() => {
                return district::key(ctx.regs[2]).map(|k|Action::Inspect(k,caller==district::VISIBLE))
            }
            (LOAD, _) if ctx.regs[8] as u32 == 1 && !self.loading.load(Relaxed) => {
                if self.now() >= self.deadline.load(Relaxed) {
                    self.inflight.store(0, Relaxed)
                }
                self.inflight.fetch_add(1, Relaxed);
                self.deadline.store(self.now() + 5000, Relaxed);
                self.transition();
            }
            (UNLOAD, _) if !self.loading.load(Relaxed) => {
                self.transition();
            }
            (COMPLETE, _) if ptr(this) && unsafe { ((this + 0x2c) as *const u32).read() } == 1 => {
                self.transition();
                return Some(Action::Finish(true));
            }
            (UNLOADED, _) => {
                self.transition();
                return Some(Action::Finish(false));
            }
            (CTOR, 0x72c8b8) if ptr(ctx.regs[2]) => unsafe {
                let p = (ctx.regs[2] + 0x2c) as *mut u32;
                if (3..=4).contains(&p.read()) {
                    p.write(2);
                }
            },
            (GO_ACTIVATE, _) => {
                return unsafe { self.try_budget_go_activate(this) };
            }
            (SLICE, 0xaf3c80) | (PRIORITY, 0xaf3c9f) => {
                self.district.lock().reset();
                self.go_budget.lock().reset();
                self.loading.store(true, Relaxed);
                self.inflight.store(0, Relaxed);
                self.pages.lock().clear();
                *self.pace.lock() = Pace::default();
            }
            (SLICE, 0xaf406f) => {
                self.loading.store(false, Relaxed);
                if this as u32 == 6 {
                    ctx.regs[1] = 2;
                }
            }
            (PRIORITY, 0xaf408d) => {
                self.loading.store(false, Relaxed);
                ctx.regs[1] = 0;
            }
            (PAGES, _) => {
                let normal = caller == 0x72f505 && ctx.regs[2] as u8 == 0 && self.in_world();
                let limit = if normal {
                    let (cpu, faults, switches) = sample_cpu();
                    for (dst, v) in self.main_sample.iter().zip([cpu, faults, switches]) {
                        dst.fetch_add(v, Relaxed);
                    }
                    self.pace.lock().limit(
                        self.seq.load(Relaxed),
                        self.us.load(Relaxed),
                        self.target_frame_us(),
                        self.moving(),
                        self.chunk(),
                        self.bg_work_us(),
                    )
                } else {
                    0
                };
                self.counters[0].fetch_add(1, Relaxed);
                if limit != 0 {
                    self.counters[1].fetch_add(1, Relaxed);
                }
                return Some(Action::Frame(
                    FRAME.with(|f| f.replace(limit)),
                    Instant::now(),
                ));
            }
            (REQUESTS, 0x72f1f6) if FRAME.with(Cell::get) > 0 => {
                if ctx.regs[9] as u8 != 0 || ctx.regs[8] < 65536 {
                    FRAME.with(|f| f.set(0));
                    return None;
                }
                return Some(Action::Requested(this, ctx.regs[8]));
            }
            (UPLOAD, 0x72f379) => {
                let budget = FRAME.with(Cell::get);
                let n = ctx.regs[2] as u32;
                if budget != 0 && n <= 256 {
                    let cap = self.pages.lock().upload(self.now(), budget);
                    if n > cap {
                        ctx.regs[2] = cap as u64;
                        self.counters[3].fetch_add(1, Relaxed);
                    }
                }
                return Some(Action::Sent(Instant::now()));
            }
            (DEQUEUE, 0x751c4e) if ptr(ctx.regs[2]) && FRAME.with(Cell::get) > 0 => {
                return Some(Action::Ready(ctx.regs[2]))
            }
            _ => {}
        }
        None
    }

    pub fn after(&self, act: Action, ctx: &mut GuestContext,pressure:bool) {
        if let Action::Frame(prev, t) = act {
            FRAME.with(|f| f.set(prev));
            self.work[6].fetch_add(t.elapsed().as_micros() as u64, Relaxed);
            return;
        }
        if let Action::GoActivate(frame, t) = act {
            let elapsed = t.elapsed().as_micros() as u64;
            self.go_budget.lock().record(frame, elapsed);
            self.add_bg_work_us(elapsed);
            return;
        }
        if seh::is_unwind_pending()
            || is_thread_exited().is_some()
            || ctx.exit_reason != ExitReason::Return as u32
        {
            return;
        }
        let n = ctx.regs[0] as u32;
        match act {
            Action::Inspect(key,visible)=>{
                if visible || n as u8==1 {
                    let cadence=(self.us.load(Relaxed)/200).max(167);
                    if self.district.lock().defer(key,visible,self.now(),cadence,pressure){
                        ctx.regs[0]=0;
                    }
                }
            }
            Action::Awake(obj, scene) => {
                let field = (obj + if scene { 0x48 } else { 0x38 }) as *mut u32;
                let old = unsafe { field.read() };
                if old == 0 {
                    let ordinal = self.phases[scene as usize].fetch_add(1, Relaxed);
                    unsafe { field.write(phase(old, ordinal)) }
                    self.counters[5 + scene as usize].fetch_add(1, Relaxed);
                }
            }
            Action::Planes(dst) => {
                if let Some(key) = PENDING.with(Cell::take) {
                    let out = unsafe { ((dst + 32) as *const [u32; 24]).read() };
                    PLANES.with(|p| p.set(Some((key, out))));
                    self.counters[8].fetch_add(1, Relaxed);
                }
            }
            Action::Finish(load) => {
                if load {
                    let _ = self
                        .inflight
                        .fetch_update(Relaxed, Relaxed, |v| v.checked_sub(1));
                }
                self.transition();
            }
            Action::Requested(pre, p) => {
                let required = unsafe { (p as *const u32).read_unaligned() };
                let selected = unsafe { self.requests(pre, n, required, FRAME.with(Cell::get)) };
                match selected {
                    Some(m) if m < n => {
                        ctx.regs[0] = m as u64;
                        self.counters[2].fetch_add(1, Relaxed);
                    }
                    None => {
                        FRAME.with(|f| f.set(0));
                        self.pages.lock().clear();
                        self.counters[9].fetch_add(1, Relaxed);
                    }
                    _ => {}
                }
            }
            Action::Ready(p) if n as u8 != 0 => {
                let req = unsafe { (p as *const u64).read() };
                if ptr(req) {
                    self.pages
                        .lock()
                        .ready(unsafe { ((req + 16) as *const u32).read() });
                }
            }
            Action::Sent(t) if n <= 65535 => {
                let us = t.elapsed().as_micros() as u64;
                self.work[0].fetch_add(n as u64, Relaxed);
                self.work[1].fetch_add(us, Relaxed);
                self.counters[4].fetch_add(n as u64, Relaxed);
                if n > 0 {
                    if FRAME.with(Cell::get) > 0 {
                        self.pace.lock().uploaded(us, n);
                    }
                    self.add_bg_work_us(us);
                    self.busy.fetch_max(self.now() + 750, Relaxed);
                }
            }
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn phase_once() {
        let mut bins = [0; 5];
        for i in 0..119 {
            bins[phase(0, i) as usize] += 1;
        }
        assert_eq!(bins, [24, 24, 24, 24, 23]);
        assert_eq!(phase(3, 0), 3);
    }
    #[test]
    fn plane_key_is_exact() {
        let k = Key {
            frame: 5,
            matrix: [0; 16],
            margin: 4,
        };
        let mut m = k;
        m.matrix[9] = 1;
        assert!(m != k);
        assert!(Key { frame: 6, ..k } != k && Key { margin: 0, ..k } != k);
    }
    #[test]
    fn avoid_flush_while_busy() {
        let a = Adaptive::default();
        assert!(a.idle());
        a.stick(true);
        assert!(!a.idle());
        a.stick(false);
        assert!(!a.idle());
        a.motion.store(0, Relaxed);
        a.transition();
        assert!(!a.idle());
    }

    #[test]
    fn go_activation_budget_desynchronizes_without_starvation() {
        let mut b = GoBudget::default();
        // First activation on a frame is always allowed.
        assert!(!b.should_defer(10, true, 33_333, 0));
        b.record(10, 1200);
        // Under moving budget (2500us at 30 FPS), second fast activation still runs.
        assert!(!b.should_defer(10, true, 33_333, 1200));
        // Under 40 FPS target (1800us budget), shared bg work of 2000us defers immediately!
        assert!(b.should_defer(10, true, 25_000, 2000));
        b.record(10, 3000);
        // Now 4200us >= 2500us: third activation on frame 10 defers while moving.
        assert!(b.should_defer(10, true, 33_333, 4200));
        assert_eq!(b.deferred, 2);
        // Idle budget is 8000us, so 4200us still fits when standing still.
        assert!(!b.should_defer(10, false, 33_333, 4200));
        // Next frame resets budget so deferred coroutine runs immediately.
        assert!(!b.should_defer(11, true, 33_333, 0));
        b.record(11, 20000);
        // Even a 20ms item only defers subsequent items on frame 11, never frame 12.
        assert!(b.should_defer(11, false, 33_333, 20000));
        assert!(!b.should_defer(12, true, 33_333, 0));
    }

    #[test]
    fn go_activation_hook_rewrites_wait_counter_safely() {
        let a = Adaptive::default();
        a.phases[0].store(1, Relaxed);
        a.seq.store(5, Relaxed);
        a.stick(true); // moving -> 3500us budget
        a.go_budget.lock().record(5, 5000);

        #[repr(C, align(8))]
        struct FakeList { _hdr: [u64; 3], size: i32, _pad: u32 }
        #[repr(C, align(8))]
        struct FakeOwner { _hdr: [u64; 4], list: u64, wait: i32, done: u8, _pad: [u8; 3] }
        #[repr(C, align(8))]
        struct FakeEnum { _hdr: [u64; 2], state: i32, _pad: u32, current: u64, owner: u64, index: i32, cnt: i32 }

        let list = FakeList { _hdr: [0; 3], size: 12, _pad: 0 };
        let mut owner = FakeOwner { _hdr: [0; 4], list: &list as *const _ as u64, wait: 3, done: 1, _pad: [0; 3] };

        // Case 1: state == 1 ready to fire (cnt=2, wait=3 -> cnt+1 >= 3) -> deferred by setting cnt=1
        let mut en1 = FakeEnum { _hdr: [0; 2], state: 1, _pad: 0, current: 0, owner: &owner as *const _ as u64, index: 2, cnt: 2 };
        let act1 = unsafe { a.try_budget_go_activate(&mut en1 as *mut _ as u64) };
        assert!(act1.is_none());
        assert_eq!((en1.state, en1.index, en1.cnt), (1, 2, 1));

        // Case 2: state == 0 first tick -> converted to state=1, index=-1, cnt=1, owner.done=0
        let mut en0 = FakeEnum { _hdr: [0; 2], state: 0, _pad: 0, current: 0, owner: &mut owner as *mut _ as u64, index: 99, cnt: 99 };
        let act0 = unsafe { a.try_budget_go_activate(&mut en0 as *mut _ as u64) };
        assert!(act0.is_none());
        assert_eq!((en0.state, en0.index, en0.cnt, owner.done), (1, -1, 1, 0));

        // Case 3: finishing coroutine (index + 1 >= list.size) is NEVER deferred
        let mut en_end = FakeEnum { _hdr: [0; 2], state: 1, _pad: 0, current: 0, owner: &owner as *const _ as u64, index: 11, cnt: 2 };
        let act_end = unsafe { a.try_budget_go_activate(&mut en_end as *mut _ as u64) };
        assert!(act_end.is_none());
        assert_eq!(en_end.cnt, 2);
    }
}
