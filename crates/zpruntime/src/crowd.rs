//! Activation of a small subset of audited BZR skin subtrees. All Unity
//! operations happen on the same thread as the original GOActivation calls.
use super::*;
use std::cell::Cell;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

type Step = (&'static str, u32, u32);
const PATHS: &[&[Step]] = include!("crowd_paths.in");
pub const ACTIVE: u64 = 0x412ce20;
pub const PRE_RENDER: u64 = 0xba51a0;
const SET_FROM_ROUTINE: u64 = 0xfb36be;
const SELF: u64 = 0x412ced0;
const TRANSFORM: u64 = 0x412ca00;
const GAME_OBJECT: u64 = 0x41276e0;
const COUNT: u64 = 0x414e590;
const CHILD: u64 = 0x414f2c0;
const NAME: u64 = 0x99b640;
const MAIN: u64 = 0x4094f30;
const POSITION: u64 = 0x4147e60;
const PROJECT: u64 = 0x4093e40;
const MAX_PENDING: usize = 128;
const BUDGET: u128 = 1500;
const PREPARE_BUDGET: u128 = 4500;
const OVERDUE_BUDGET: u128 = 2000;
const URGENT_BUDGET: u128 = 3500;
thread_local! {static BUSY:Cell<bool>=const{Cell::new(false)};}
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        BUSY.with(|b| b.set(false));
    }
}

#[derive(Clone, Copy)]
struct Handles {
    new: u64,
    get: u64,
    free: u64,
}
struct Pending {
    handle: u64,
    start: Instant,
    due: u64,
}
#[derive(Default)]
pub struct Crowd {
    handles: Option<Handles>,
    queue: Mutex<Vec<Pending>>,
    last_pass: AtomicU64,
    pub delayed: AtomicU64,
    pub restored: AtomicU64,
    pub cost: AtomicU64,
    pub main: AtomicU64,
}
fn valid(x: u64) -> bool {
    x >= 65536 && x < 0x0001_0000_0000_0000 && x % 8 == 0
}
fn far([x, y, z]: [f32; 3]) -> bool {
    x.is_finite()
        && y.is_finite()
        && z.is_finite()
        && z > 12.0
        && (!(-0.25..=1.25).contains(&x) || !(-0.4..=1.4).contains(&y))
}
fn due(i: usize, total: usize) -> u64 {
    500 + 1500 * i as u64 / total.max(1) as u64
}
fn allow(elapsed: u64, due: u64, urgent: bool, flush_all: bool, done: usize, us: u128) -> bool {
    if flush_all {
        return true;
    }
    if urgent {
        // Skin entered view: always activate at least 1 per frame, up to 3 within 3.5 ms.
        return done == 0 || (done < 3 && us < URGENT_BUDGET);
    }
    if elapsed >= 1500 {
        // Overdue off-camera skins drip steadily (max 2 / 2.0 ms) — never flush a whole queue in 1 frame.
        return done < 2 && us < OVERDUE_BUDGET;
    }
    elapsed >= due && done < 2 && us < BUDGET
}
struct Calls<'a> {
    d: ZeroParadesDelegate,
    ctx: &'a mut GuestContext,
    base: u64,
}
impl Calls<'_> {
    fn run(&mut self, ip: u64, a: u64, b: u64, c: u64) -> u64 {
        if seh::is_unwind_pending() || is_thread_exited().is_some() {
            return 0;
        }
        self.d.call_guest_callback(self.ctx, ip, a, b, c, 0)
    }
    fn call(&mut self, id: u64, a: u64, b: u64) -> u64 {
        self.run(self.base + id, a, b, 0)
    }
    fn live(&self, g: u64) -> bool {
        valid(g) && unsafe { ((g + 16) as *const u64).read() != 0 }
    }
    fn read_name_u16(&mut self, obj: u64, buf: &mut [u16; 96]) -> Option<usize> {
        let p = self.call(NAME, obj, 0);
        if !valid(p) {
            return None;
        }
        let n = unsafe { ((p + 16) as *const u32).read() } as usize;
        if n > buf.len() {
            return None;
        }
        let src = unsafe { std::slice::from_raw_parts((p + 20) as *const u16, n) };
        buf[..n].copy_from_slice(src);
        Some(n)
    }
    fn matches(&mut self, obj: u64, name: &str) -> bool {
        let mut buf = [0u16; 96];
        self.read_name_u16(obj, &mut buf)
            .is_some_and(|n| buf[..n].iter().copied().eq(name.encode_utf16()))
    }
    fn distant(&mut self, camera: u64, tr: u64) -> bool {
        if !self.live(camera) || !self.live(tr) {
            return false;
        }
        #[repr(align(16))]
        struct Vec3([f32; 3]);
        let mut p = Vec3([f32::NAN; 3]);
        let mut v = Vec3([f32::NAN; 3]);
        let pos = p.0.as_mut_ptr() as u64;
        let dst = v.0.as_mut_ptr() as u64;
        if self.call(POSITION, pos, tr) != pos {
            return false;
        }
        self.run(self.base + PROJECT, dst, camera, pos) == dst && far(v.0)
    }
    fn skin(&mut self, mut tr: u64, path: &[Step]) -> Option<u64> {
        for (i, &(name, n, index)) in path.iter().enumerate() {
            if !self.live(tr) || self.call(COUNT, tr, 0) as u32 != n || !self.matches(tr, name) {
                return None;
            }
            let go = self.call(GAME_OBJECT, tr, 0);
            if !self.live(go) || self.call(SELF, go, 0) as u8 == 0 {
                return None;
            }
            if i + 1 == path.len() {
                return Some(go);
            }
            if index >= n {
                return None;
            }
            tr = self.call(CHILD, tr, index as u64);
        }
        None
    }
}
impl Crowd {
    pub fn bind(mods: &ModuleGraph, base: u64) -> Self {
        let handles = (|| {
            let m = mods.find_module_by_base(base)?;
            let addr = |s: &str| m.resolve_export(&ImportSymbol::Name(s.into()));
            Some(Handles {
                new: addr("il2cpp_gchandle_new")?,
                get: addr("il2cpp_gchandle_get_target")?,
                free: addr("il2cpp_gchandle_free")?,
            })
        })();
        Self {
            handles,
            ..Default::default()
        }
    }
    pub fn update(&self, rt: &RuntimeState, ctx: &mut GuestContext, id: u64) {
        let Some(h) = self.handles else { return };
        if self.main.load(Relaxed) != current_os_tid() || BUSY.with(Cell::get) {
            return;
        }
        let world = &rt.world;
        if id != ACTIVE
            && id != PRE_RENDER
            && (!valid(ctx.regs[4])
                || unsafe { (ctx.regs[4] as *const u64).read() } != world.base + 0xaf3c80)
        {
            return;
        }
        // Crowd deferral allocates zero asset memory (only toggles SetActive on already-loaded
        // SKM_* subtrees), so keep it active even under memory_pressure.
        let normal = matches!(id, ACTIVE | PRE_RENDER) && world.adaptive.in_world();
        let group = ctx.regs[1];
        let prepare = id == ACTIVE;
        if prepare {
            if !normal
                || ctx.regs[2] as u8 != 1
                || !valid(group)
                || !valid(ctx.regs[4])
                || unsafe { (ctx.regs[4] as *const u64).read() } != world.base + SET_FROM_ROUTINE
            {
                return;
            }
        } else if self.queue.lock().is_empty() {
            return;
        } else if normal {
            let frame = world.adaptive.watch.frame.load(Relaxed).wrapping_add(1);
            if self.last_pass.swap(frame, Relaxed) == frame {
                return;
            }
        }
        let Some(state) = RUNTIME.lock().clone() else {
            return;
        };
        BUSY.with(|b| b.set(true));
        let _guard = Guard;
        let start = Instant::now();
        let mut c = Calls {
            d: ZeroParadesDelegate { state },
            ctx,
            base: world.base,
        };
        let camera = if normal { c.call(MAIN, 0, 0) } else { 0 };
        let mut q = std::mem::take(&mut *self.queue.lock());
        if prepare {
            if c.live(camera) && c.live(group) && c.call(SELF, group, 0) as u8 == 0 {
                let root = c.call(TRANSFORM, group, 0);
                if c.live(root) {
                    let count = c.call(COUNT, root, 0) as u32;
                    let mut group_name_buf = [0u16; 96];
                    let mut group_name_len: Option<Option<usize>> = None;
                    for path in PATHS {
                        let (name, n, index) = path[0];
                        if n != count || index >= n {
                            continue;
                        }
                        // Read the group name at most once per activation; multiple audited roots
                        // (e.g. Pedestrians, NPCs, DramaticEncounters, RTOs) can share a child count.
                        let len = *group_name_len
                            .get_or_insert_with(|| c.read_name_u16(group, &mut group_name_buf));
                        let Some(len) = len else {
                            break;
                        };
                        if !group_name_buf[..len].iter().copied().eq(name.encode_utf16()) {
                            continue;
                        }
                        if q.len() >= MAX_PENDING || start.elapsed().as_micros() >= PREPARE_BUDGET {
                            break;
                        }
                        let tr = c.call(CHILD, root, index as u64);
                        let Some(go) = c.skin(tr, &path[1..]) else {
                            continue;
                        };
                        let model = c.call(TRANSFORM, go, 0);
                        if !c.distant(camera, model) {
                            continue;
                        }
                        let handle = c.run(h.new, go, 0, 0);
                        if handle == 0 {
                            continue;
                        }
                        c.call(ACTIVE, go, 0);
                        let delay = due(q.len(), MAX_PENDING);
                        q.push(Pending {
                            handle,
                            start,
                            due: delay,
                        });
                        self.delayed.fetch_add(1, Relaxed);
                    }
                }
            }
        } else {
            let flush_all = !normal;
            let mut done = 0;
            q.retain(|p| {
                // Once this frame's urgent cap is exhausted during normal gameplay, avoid
                // spending extra guest calls probing remaining queued items until next frame.
                if !flush_all && (done >= 3 || (done >= 1 && start.elapsed().as_micros() >= URGENT_BUDGET)) {
                    return true;
                }
                let obj = c.run(h.get, p.handle, 0, 0);
                if c.live(obj) {
                    let tr = c.call(TRANSFORM, obj, 0);
                    let urgent = !flush_all && !c.distant(camera, tr);
                    if !allow(
                        p.start.elapsed().as_millis() as u64,
                        p.due,
                        urgent,
                        flush_all,
                        done,
                        start.elapsed().as_micros(),
                    ) {
                        return true;
                    }
                    if c.call(SELF, obj, 0) as u8 == 0 {
                        c.call(ACTIVE, obj, 1);
                        done += 1;
                    }
                    self.restored.fetch_add(1, Relaxed);
                }
                c.run(h.free, p.handle, 0, 0);
                false
            });
        }
        *self.queue.lock() = q;
        self.cost
            .fetch_add(start.elapsed().as_micros() as u64, Relaxed);
    }
}
#[test]
fn visible_and_near_never_delayed() {
    assert!(!far([0.3, 0.8, 100.]));
    assert!(!far([1.3, 0.5, 9.]));
    assert!(!far([f32::NAN, 0., 20.]));
    assert!(far([-0.5, 0.5, 30.]));
    // Urgent visible skins always allow at least 1 per frame, up to 3 within 3.5 ms,
    // and never flush unlimited skins in a single frame unless flush_all == true.
    assert!(allow(1, 900, true, false, 0, 9999));
    assert!(allow(1, 900, true, false, 2, 2000));
    assert!(!allow(1, 900, true, false, 3, 2000));
    assert!(!allow(1, 900, true, false, 1, 3500));
    assert!(allow(1, 900, false, true, 6, 9999));
}
#[test]
fn background_quota() {
    assert!(!allow(490, 500, false, false, 0, 10));
    assert!(allow(600, 500, false, false, 1, 1400));
    assert!(!allow(600, 500, false, false, 2, 0));
    assert!(!allow(600, 500, false, false, 1, 1500));
    // Overdue off-camera skins remain strictly capped at 2 skins / 2.0 ms per frame.
    assert!(allow(1600, 900, false, false, 1, 1900));
    assert!(!allow(1600, 900, false, false, 2, 100));
    assert!(!allow(1600, 900, false, false, 1, 2000));
    assert_eq!(PATHS.len(), 303);
    const ALLOWED_ROOTS: &[&str] = &[
        "Pedestrians",
        "PedestriansDay",
        "PedestriansNight",
        "PedestrianNight",
        "GoatEyesPeds",
        "NPCs",
        "DramaticEncounters",
        "RTOs",
    ];
    for p in PATHS {
        assert!(p.last().unwrap().0.starts_with("SKM_"));
        assert!(
            ALLOWED_ROOTS.contains(&p[0].0),
            "unexpected crowd root: {}",
            p[0].0
        );
    }
}
