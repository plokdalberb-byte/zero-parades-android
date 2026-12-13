//! Activation of a small subset of audited BZR skin subtrees. All Unity
//! operations happen on the same thread as the original GOActivation calls.
use super::*;
use std::cell::Cell;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::OnceLock;
use std::time::Instant;

type Step = (&'static str, u32, u32);
const PATHS: &[&[Step]] = include!("crowd_paths.in");
pub const ACTIVE: u64 = 0x412ce20;
pub const PRE_RENDER: u64 = 0xba51a0;
const SET_FROM_ROUTINE: u64 = 0xfb36be;
const SET_FROM_SHOW_ALL: u64 = 0xfb3280;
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
const MAX_PROBES: usize = 16;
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
    cursor: AtomicUsize,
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
struct TrieNode {
    name: &'static str,
    count: u32,
    is_leaf: bool,
    /// Outgoing edges grouped by child transform index so each child node is queried once.
    edges: Vec<(u32, Vec<TrieNode>)>,
}

fn insert_path(nodes: &mut Vec<TrieNode>, path: &[Step]) {
    let Some(&(name, count, child_idx)) = path.first() else {
        return;
    };
    let pos = match nodes.iter().position(|n| n.name == name && n.count == count) {
        Some(i) => i,
        None => {
            nodes.push(TrieNode {
                name,
                count,
                is_leaf: false,
                edges: Vec::new(),
            });
            nodes.len() - 1
        }
    };
    let node = &mut nodes[pos];
    if path.len() == 1 {
        node.is_leaf = true;
    } else if child_idx < count {
        let edge_pos = match node.edges.iter().position(|(idx, _)| *idx == child_idx) {
            Some(i) => i,
            None => {
                node.edges.push((child_idx, Vec::new()));
                node.edges.len() - 1
            }
        };
        insert_path(&mut node.edges[edge_pos].1, &path[1..]);
    }
}

fn build_trie(paths: &[&[Step]]) -> Vec<TrieNode> {
    let mut roots = Vec::new();
    for path in paths {
        insert_path(&mut roots, path);
    }
    roots
}

fn crowd_trie() -> &'static [TrieNode] {
    static TRIE: OnceLock<Vec<TrieNode>> = OnceLock::new();
    TRIE.get_or_init(|| build_trie(PATHS))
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
    fn walk_trie(
        &mut self,
        parent_tr: u64,
        edges: &[(u32, Vec<TrieNode>)],
        camera: u64,
        h: Handles,
        q: &mut Vec<Pending>,
        start: Instant,
        delayed: &AtomicU64,
    ) {
        for (child_idx, candidates) in edges {
            if q.len() >= MAX_PENDING || start.elapsed().as_micros() >= PREPARE_BUDGET {
                break;
            }
            let tr = self.call(CHILD, parent_tr, *child_idx as u64);
            if !self.live(tr) {
                continue;
            }
            let cnt = self.call(COUNT, tr, 0) as u32;
            if !candidates.iter().any(|cand| cand.count == cnt) {
                continue;
            }
            let mut name_buf = [0u16; 96];
            let Some(name_len) = self.read_name_u16(tr, &mut name_buf) else {
                continue;
            };
            let Some(matched) = candidates.iter().find(|cand| {
                cand.count == cnt
                    && name_buf[..name_len]
                        .iter()
                        .copied()
                        .eq(cand.name.encode_utf16())
            }) else {
                continue;
            };
            let go = self.call(GAME_OBJECT, tr, 0);
            if !self.live(go) || self.call(SELF, go, 0) as u8 == 0 {
                continue;
            }
            if matched.is_leaf {
                let model = self.call(TRANSFORM, go, 0);
                if self.distant(camera, model) {
                    let handle = self.run(h.new, go, 0, 0);
                    if handle != 0 {
                        self.call(ACTIVE, go, 0);
                        let delay = due(q.len(), MAX_PENDING);
                        q.push(Pending {
                            handle,
                            start,
                            due: delay,
                        });
                        delayed.fetch_add(1, Relaxed);
                    }
                }
            }
            if !matched.edges.is_empty() {
                self.walk_trie(tr, &matched.edges, camera, h, q, start, delayed);
            }
        }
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
            if !normal || ctx.regs[2] as u8 != 1 || !valid(group) || !valid(ctx.regs[4]) {
                return;
            }
            let ret = unsafe { (ctx.regs[4] as *const u64).read() };
            if ret != world.base + SET_FROM_ROUTINE && ret != world.base + SET_FROM_SHOW_ALL {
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
                    let roots = crowd_trie();
                    if roots.iter().any(|r| r.count == count) {
                        let mut group_name_buf = [0u16; 96];
                        if let Some(len) = c.read_name_u16(group, &mut group_name_buf) {
                            if let Some(matched_root) = roots.iter().find(|r| {
                                r.count == count
                                    && group_name_buf[..len]
                                        .iter()
                                        .copied()
                                        .eq(r.name.encode_utf16())
                            }) {
                                c.walk_trie(
                                    root,
                                    &matched_root.edges,
                                    camera,
                                    h,
                                    &mut q,
                                    start,
                                    &self.delayed,
                                );
                            }
                        }
                    }
                }
            }
        } else {
            let flush_all = !normal;
            let mut done = 0usize;
            if flush_all {
                for p in q.drain(..) {
                    let obj = c.run(h.get, p.handle, 0, 0);
                    if c.live(obj) {
                        if c.call(SELF, obj, 0) as u8 == 0 {
                            c.call(ACTIVE, obj, 1);
                        }
                        self.restored.fetch_add(1, Relaxed);
                    }
                    c.run(h.free, p.handle, 0, 0);
                }
                self.cursor.store(0, Relaxed);
            } else if !q.is_empty() {
                // Bounded cyclic probe pass: inspect at most MAX_PROBES skins per frame and stop
                // on URGENT_BUDGET even when done == 0, preventing 128x4 guest calls/frame stalls.
                let len = q.len();
                let start_idx = self.cursor.load(Relaxed) % len;
                let mut probed = 0usize;
                let mut keep = vec![true; len];
                let mut next_cursor = start_idx;
                let prior_bg = world.adaptive.bg_work_us() as u128;
                let pass_cap = if world.adaptive.target_frame_us() <= 26_000 {
                    2500u128
                } else {
                    URGENT_BUDGET
                };
                for step in 0..len {
                    let elapsed = start.elapsed().as_micros();
                    if done >= 3
                        || probed >= MAX_PROBES
                        || elapsed >= pass_cap
                        || (done > 0 && prior_bg + elapsed >= pass_cap)
                    {
                        break;
                    }
                    let idx = (start_idx + step) % len;
                    next_cursor = (idx + 1) % len;
                    probed += 1;
                    let p = &q[idx];
                    let obj = c.run(h.get, p.handle, 0, 0);
                    if c.live(obj) {
                        let tr = c.call(TRANSFORM, obj, 0);
                        let urgent = !c.distant(camera, tr);
                        if !allow(
                            p.start.elapsed().as_millis() as u64,
                            p.due,
                            urgent,
                            false,
                            done,
                            start.elapsed().as_micros(),
                        ) {
                            continue;
                        }
                        if c.call(SELF, obj, 0) as u8 == 0 {
                            c.call(ACTIVE, obj, 1);
                            done += 1;
                        }
                        self.restored.fetch_add(1, Relaxed);
                    }
                    c.run(h.free, p.handle, 0, 0);
                    keep[idx] = false;
                }
                let mut k = 0usize;
                q.retain(|_| {
                    let v = keep[k];
                    k += 1;
                    v
                });
                self.cursor.store(if q.is_empty() { 0 } else { next_cursor % q.len() }, Relaxed);
            }
        }
        *self.queue.lock() = q;
        let spent = start.elapsed().as_micros() as u64;
        self.cost.fetch_add(spent, Relaxed);
        if normal {
            world.adaptive.add_bg_work_us(spent);
        }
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

    // Verify prefix tree preserves every single one of the 303 audited paths and shares prefixes.
    fn collect(nodes: &[TrieNode], prefix: &mut Vec<Step>, out: &mut Vec<Vec<Step>>) {
        for n in nodes {
            if n.is_leaf {
                let mut leaf = prefix.clone();
                leaf.push((n.name, n.count, 0));
                out.push(leaf);
            }
            for (idx, children) in &n.edges {
                prefix.push((n.name, n.count, *idx));
                collect(children, prefix, out);
                prefix.pop();
            }
        }
    }
    fn count_nodes(nodes: &[TrieNode]) -> usize {
        nodes
            .iter()
            .map(|n| 1 + n.edges.iter().map(|(_, c)| count_nodes(c)).sum::<usize>())
            .sum()
    }
    let trie = crowd_trie();
    let mut rebuilt = Vec::new();
    collect(trie, &mut Vec::new(), &mut rebuilt);
    let mut expected: Vec<Vec<Step>> = PATHS.iter().map(|p| p.to_vec()).collect();
    rebuilt.sort();
    expected.sort();
    assert_eq!(rebuilt, expected);
    let linear_steps: usize = PATHS.iter().map(|p| p.len()).sum();
    let trie_nodes = count_nodes(trie);
    assert!(
        trie_nodes < 700 && linear_steps - trie_nodes > 500,
        "expected trie ({trie_nodes} nodes) to eliminate >500 shared ancestor visits vs linear ({linear_steps} steps)"
    );
}
