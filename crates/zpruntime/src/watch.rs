//! Frame attribution: read only the atomic dispatcher slot, never live guest pointers.
use super::*;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
const BOEHM_TRY_COLLECT_INNER: u64 = 0x6E04B0;
const BOEHM_COLLECT_LITTLE_INNER: u64 = 0x6E0740;
const SAVE_THUMB_CAPTURE: u64 = 0x485C920;

#[derive(Default)]
pub struct Watch {
    gc: [AtomicU64; 2],
    gc_stw: AtomicU64,
    save_thumb: AtomicU64,
    banks: [AtomicU64; 2],
    stats: AtomicU64,
    count: AtomicU64,
    pub gc_us: AtomicU64,
    pub gc_stw_us: AtomicU64,
    pub save_thumb_us: AtomicU64,
    pub save_thumb_bypassed: AtomicU64,
    pub activation_us: AtomicU64,
    pub clip_us: AtomicU64,
    pub frame: AtomicU64,
    pub sample: AtomicU64,
    pub sample_caller: AtomicU64,
    pub refaults: AtomicU64,
    pub anon_refaults: AtomicU64,
    pub rss_kib: AtomicU64,
    pub swap_kib: AtomicU64,
    pub free_kib: AtomicU64,
    pub avail_kib: AtomicU64,
    pub fmod_bytes: AtomicU64,
}
fn cap_save_thumb_dims(w: u32, h: u32) -> (u32, u32) {
    const MAX_W: u32 = 384;
    if w > MAX_W && h > 0 && w <= 8192 && h <= 8192 {
        let new_h = (((h as u64 * MAX_W as u64) / w as u64) as u32).max(64) & !3;
        (MAX_W, new_h.max(64))
    } else {
        (w, h)
    }
}

impl Watch {
    #[inline]
    pub fn save_thumb_addr(&self) -> u64 {
        self.save_thumb.load(Relaxed)
    }
    pub fn bind(&self, m: &pe_loader::MappedImage, jit: &JitEngine) {
        let lookup = |s: &str| m.resolve_export(&ImportSymbol::Name(s.into())).unwrap_or(0);
        let bind_addr = |slot: &AtomicU64, v: u64| {
            if v != 0 {
                jit.exclude_from_l1(v);
                slot.store(v, Relaxed);
            }
        };
        let bind = |slot: &AtomicU64, s: &str| bind_addr(slot, lookup(s));
        if m.parsed
            .module_name
            .eq_ignore_ascii_case("GameAssembly.dll")
        {
            // For the verified build, hook Boehm GC's actual inner collection entrypoints
            // so allocation-triggered collections (which bypass il2cpp_gc_collect*) are measured
            // accurately without double-counting export wrappers.
            if m.parsed.content_hash == stream::VERIFIED_HASH {
                bind_addr(&self.gc_stw, m.loaded_base + BOEHM_TRY_COLLECT_INNER);
                bind_addr(&self.gc[1], m.loaded_base + BOEHM_COLLECT_LITTLE_INNER);
                bind_addr(&self.save_thumb, m.loaded_base + SAVE_THUMB_CAPTURE);
            } else {
                bind(&self.gc[0], "il2cpp_gc_collect");
                bind(&self.gc[1], "il2cpp_gc_collect_a_little");
            }
        }
        if m.parsed.module_name.eq_ignore_ascii_case("fmodstudio.dll") {
            self.stats.store(lookup("FMOD_Memory_GetStats"), Relaxed);
            bind(&self.banks[0], "FMOD_Studio_System_LoadBankFile");
            bind(&self.banks[1], "FMOD_Studio_System_LoadBankMemory");
        }
    }
    #[inline]
    pub fn begin(&self, ip: u64, activation: bool, ctx: &mut GuestContext) -> Option<(u8, Instant)> {
        if activation {
            return Some((1, Instant::now()));
        }
        if ip != 0 && ip == self.gc_stw.load(Relaxed) {
            return Some((3, Instant::now()));
        }
        if ip != 0 && ip == self.save_thumb.load(Relaxed) {
            // Proportionally cap synchronous save-thumbnail RenderTexture/PNG capture (edx=w, r8d=h)
            // to 384px wide (~16x fewer pixels for ReadPixels + EncodeToPNG, keeping crisp previews).
            let (nw, nh) = cap_save_thumb_dims(ctx.regs[2] as u32, ctx.regs[8] as u32);
            ctx.regs[2] = nw as u64;
            ctx.regs[8] = nh as u64;
            return Some((4, Instant::now()));
        }
        if ip != 0 && self.gc.iter().any(|a| ip == a.load(Relaxed)) {
            return Some((0, Instant::now()));
        }
        if ip != 0 && self.banks.iter().any(|a| ip == a.load(Relaxed)) {
            return Some((2, Instant::now()));
        }
        None
    }
    pub fn end(&self, rt: &RuntimeState, ctx: &mut GuestContext, (kind, start): (u8, Instant)) {
        if kind == 4 {
            self.save_thumb_us
                .fetch_add(start.elapsed().as_micros() as u64, Relaxed);
        } else if kind == 3 {
            let us = start.elapsed().as_micros() as u64;
            self.gc_stw_us.fetch_add(us, Relaxed);
            self.gc_us.fetch_add(us, Relaxed);
        } else if kind < 2 {
            let target = if kind == 0 {
                &self.gc_us
            } else {
                &self.activation_us
            };
            target.fetch_add(start.elapsed().as_micros() as u64, Relaxed);
        } else if ctx.regs[0] as u32 == 0
            && !seh::is_unwind_pending()
            && is_thread_exited().is_none()
        {
            let n = self.count.fetch_add(1, Relaxed) + 1;
            let f = self.stats.load(Relaxed);
            if f == 0 || (n > 1 && n % 64 != 0 && n != 374) {
                return;
            }
            let (mut current, mut peak) = (-1i32, -1i32);
            // Nonblocking FMOD allocator totals, not a sum of the .bank file sizes.
            let rc = rt
                .win32
                .measure_audio_memory(ctx, f, &mut current, &mut peak);
            if rc == 0 && current >= 0 {
                self.fmod_bytes.store(current as u64, Relaxed);
                android_log(&format!(
                    "[fmod7] loaded={n} total_bytes={current} peak={peak}"
                ));
            }
        }
    }
}
fn field(s: &str, k: &str) -> Option<u64> {
    s.lines().find_map(|l| {
        let mut fields = l.split_whitespace();
        if fields.next()? != k {
            return None;
        }
        fields.next()?.parse().ok()
    })
}
fn parse_stat_majflt(stat: &str) -> Option<u64> {
    // Field 2 is "(comm)" which may contain spaces/parens; fields after ") " start at #3 (state).
    // Field #12 (majflt) is therefore 0-based index 9 after the last ')'.
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(9)?.parse().ok()
}
fn process_majflt() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_stat_majflt(&stat)
}
fn cgroup_anon_refaults() -> Option<u64> {
    let cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    for l in cg.lines() {
        let mut p = l.splitn(3, ':');
        p.next()?;
        let root = match p.next()? {
            "memory" => "/dev/memcg",
            "" => "/sys/fs/cgroup",
            _ => continue,
        };
        let path = p.next()?;
        if path == "/" || path.contains("..") {
            continue;
        }
        if let Ok(s) = std::fs::read_to_string(format!("{root}{path}/memory.stat")) {
            if let Some(v) = field(&s, "workingset_refault_anon") {
                return Some(v);
            }
        }
    }
    None
}
fn decide(old: bool, free: u64, majflt_s: u64, bad: &mut u8, good: &mut u8) -> bool {
    // Immediate critical entry: < 384 MiB available or (< 550 MiB with severe >= 6000 majflt/s).
    if free < 384 * 1024 || (free < 550 * 1024 && majflt_s >= 6000) {
        *bad = 2;
        *good = 0;
        return true;
    }
    // Confirmed 2-second ZRAM thrashing entry: catches sustained 2500-5000+ majflt/s storms
    // observed at 600-850 MiB free RAM on 8 GiB HyperOS devices without reacting to 1s spikes.
    let thrashing = (free < 650 * 1024 && majflt_s >= 2500) || (free < 850 * 1024 && majflt_s >= 5000);
    if thrashing {
        *good = 0;
        *bad = bad.saturating_add(1);
        return old || *bad >= 2;
    }
    *bad = 0;
    if old && free >= 700 * 1024 && majflt_s < 1500 {
        *good = good.saturating_add(1);
        *good < 5
    } else {
        *good = 0;
        old
    }
}
pub fn start(rt: &Arc<RuntimeState>, slot: usize) {
    let weak = Arc::downgrade(rt);
    start_prefault(rt);
    let tid = current_os_tid();
    let _ = std::thread::Builder::new()
        .name("zp-frame".into())
        .spawn(move || {
            #[cfg(target_os = "android")]
            threads::apply_role(raw_os_tid(), 8, threads::Affinity::Little, "zp-frame");
            let mut last = Instant::now();
            let mut bad = 0u8;
            let mut good = 0u8;
            let mut prev_maj = process_majflt();
            let mut prev_anon = cgroup_anon_refaults();
            let mut frame = 0;
            let mut best = 0;
            let mut samples = [0u64; 64];
            let mut len = 0;
            loop {
                std::thread::sleep(Duration::from_millis(8));
                let Some(rt) = weak.upgrade() else { break };
                if rt.process_exited.load(Relaxed) {
                    break;
                }
                let w = &rt.world.adaptive.watch;
                let now = w.frame.load(Relaxed);
                if now != frame {
                    frame = now;
                    best = 0;
                    len = 0;
                }
                let ip = DIAG[slot].rip.load(Relaxed);
                let caller = DIAG[slot].caller.load(Relaxed);
                if DIAG[slot].tid.load(Relaxed) == tid && ip != 0 && len < samples.len() {
                    samples[len] = ip;
                    len += 1;
                    let n = samples[..len].iter().filter(|&&x| x == ip).count();
                    if n >= best {
                        w.sample.store(ip, Relaxed);
                        w.sample_caller.store(caller, Relaxed);
                        best = n;
                    }
                }
                if last.elapsed() < Duration::from_secs(1) {
                    continue;
                }
                last = Instant::now();
                if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                    w.rss_kib
                        .store(field(&status, "VmRSS:").unwrap_or(0), Relaxed);
                    w.swap_kib
                        .store(field(&status, "VmSwap:").unwrap_or(0), Relaxed);
                }
                let next_maj = process_majflt();
                let delta_maj = prev_maj.zip(next_maj).map(|(a, b)| b.saturating_sub(a));
                prev_maj = next_maj;
                let next_anon = cgroup_anon_refaults();
                let delta_anon = prev_anon.zip(next_anon).map(|(a, b)| b.saturating_sub(a));
                prev_anon = next_anon;
                w.refaults.store(delta_maj.unwrap_or(u64::MAX), Relaxed);
                w.anon_refaults.store(delta_anon.unwrap_or(u64::MAX), Relaxed);
                let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
                if let Some(ref s) = meminfo {
                    if let Some(fkb) = field(s, "MemFree:") {
                        w.free_kib.store(fkb, Relaxed);
                    }
                }
                let free = meminfo.as_deref().and_then(|s| field(s, "MemAvailable:"));
                let Some(kb) = free else { continue };
                w.avail_kib.store(kb, Relaxed);
                let old = rt.memory_pressure.load(Relaxed);
                let new = decide(old, kb, delta_maj.unwrap_or_default(), &mut bad, &mut good);
                if old != new
                    && rt
                        .memory_pressure
                        .compare_exchange(old, new, Relaxed, Relaxed)
                        .is_ok()
                {
                    rt.vt.pressure(new);
                    android_log(&format!(
                        "[memory7] low={new} available_kib={kb} majflt_s={delta_maj:?} anon_refaults={delta_anon:?}"
                    ));
                }
            }
        });
}

/// Ultra-gentle background worker on Little cores that keeps the hot prefix of `ExecArena`
/// resident using Linux 5.14+ `MADV_POPULATE_READ` (22) only when RAM is abundant
/// (`MemFree >= 400 MiB && MemAvailable >= 1200 MiB`). Uses tiny 32 KiB chunks with 2 ms
/// pacing so it never holds `mmap_read_lock` noticeably and never triggers Android `lmkd`.
fn start_prefault(rt: &Arc<RuntimeState>) {
    #[cfg(not(target_os = "android"))]
    {
        let _ = rt;
    }
    #[cfg(target_os = "android")]
    {
        const MADV_POPULATE_READ: libc::c_int = 22;
        const MIN_FREE_KIB: u64 = 400 * 1024;
        const MIN_AVAIL_KIB: u64 = 1200 * 1024;
        const CHUNK_BYTES: usize = 32 * 1024;
        const PASS_BUDGET_BYTES: usize = 8 * 1024 * 1024;
        const HOT_ARENA_WINDOW: usize = 32 * 1024 * 1024;

        let weak = Arc::downgrade(rt);
        let _ = std::thread::Builder::new()
            .name("zp-prefault".into())
            .spawn(move || {
                threads::apply_role(raw_os_tid(), 10, threads::Affinity::Little, "zp-prefault");
                let mut cursor = 0usize;
                let mut logged_active = false;
                loop {
                    std::thread::sleep(Duration::from_secs(15));
                    let Some(rt) = weak.upgrade() else { break };
                    if rt.process_exited.load(Relaxed) {
                        break;
                    }
                    let w = &rt.world.adaptive.watch;
                    let healthy = || {
                        !rt.process_exited.load(Relaxed)
                            && !rt.memory_pressure.load(Relaxed)
                            && w.free_kib.load(Relaxed) >= MIN_FREE_KIB
                            && w.avail_kib.load(Relaxed) >= MIN_AVAIL_KIB
                    };
                    if !healthy() {
                        continue;
                    }

                    let ranges = rt.jit.arena_used_ranges();
                    let total_hot: usize = ranges
                        .iter()
                        .map(|&(_, used)| used)
                        .sum::<usize>()
                        .min(HOT_ARENA_WINDOW);
                    if total_hot < CHUNK_BYTES {
                        continue;
                    }
                    let mut done = 0usize;
                    let mut unsupported = false;
                    while done < PASS_BUDGET_BYTES && healthy() {
                        let target = cursor % total_hot;
                        cursor = cursor.wrapping_add(CHUNK_BYTES) % total_hot;
                        let mut acc = 0usize;
                        for &(base, used) in &ranges {
                            if target < acc + used {
                                let off = (target - acc) & !0xFFF;
                                let len = (used - off).min(CHUNK_BYTES) & !0xFFF;
                                if len > 0 {
                                    let rc = unsafe {
                                        libc::madvise(
                                            (base + off as u64) as *mut libc::c_void,
                                            len,
                                            MADV_POPULATE_READ,
                                        )
                                    };
                                    if rc != 0 {
                                        let err = std::io::Error::last_os_error()
                                            .raw_os_error()
                                            .unwrap_or(0);
                                        if err == libc::EINVAL || err == libc::ENOSYS {
                                            unsupported = true;
                                        }
                                    } else if !logged_active {
                                        logged_active = true;
                                        android_log(
                                            "[prefault] MADV_POPULATE_READ gentle ExecArena keep-warm active",
                                        );
                                    }
                                    done += len;
                                }
                                break;
                            }
                            acc += used;
                        }
                        if unsupported {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    if unsupported {
                        android_log("[prefault] MADV_POPULATE_READ unsupported by kernel, disabling");
                        break;
                    }
                }
            });
    }
}
#[test]
fn pressure_hysteresis() {
    let mut bad = 0;
    let mut good = 0;
    // A single 1-second spike at 779 MiB must NOT trigger pressure immediately.
    assert!(!decide(false, 797_612, 6209, &mut bad, &mut good));
    // A second consecutive second of >= 5000 majflt/s at < 850 MiB DOES trigger pressure.
    assert!(decide(false, 797_612, 6209, &mut bad, &mut good));
    // Recovery requires 5 consecutive calm seconds (>= 700 MiB and < 1500 majflt/s).
    assert!(decide(true, 750_000, 2500, &mut bad, &mut good));
    for _ in 0..4 {
        assert!(decide(true, 750_000, 800, &mut bad, &mut good));
    }
    assert!(!decide(true, 750_000, 800, &mut bad, &mut good));
    // Very tight RAM (< 550 MiB) + heavy refaults (>= 6000) triggers immediately.
    assert!(decide(false, 500_000, 6500, &mut bad, &mut good));
    // Critically low RAM (< 384 MiB) triggers immediately even with 0 refaults.
    assert!(decide(false, 350_000, 0, &mut bad, &mut good));
    assert_eq!(
        field("MemAvailable: 10000 kB", "MemAvailable:"),
        Some(10000)
    );
    assert_eq!(
        parse_stat_majflt("1234 (zp guest (main)) R 1 2 3 4 5 6 100 0 4321 0 50 60"),
        Some(4321)
    );
    assert_eq!(cap_save_thumb_dims(1920, 1080), (384, 216));
    assert_eq!(cap_save_thumb_dims(1280, 720), (384, 216));
    assert_eq!(cap_save_thumb_dims(320, 180), (320, 180));
    assert_eq!(cap_save_thumb_dims(0, 0), (0, 0));
}

// Fixed storage on the render path. Formatting is done by the slow-frame reporter.
#[derive(Default)]
pub struct Window {
    active: Epoch,
    pub summary: Option<Epoch>,
}
pub struct Epoch {
    bins: [u32; 1001],
    frames: u64,
    moving: u64,
    micros: u64,
    peak: u64,
    long: u64,
    swap: u64,
}
impl Default for Epoch {
    fn default() -> Self {
        Self {
            bins: [0; 1001],
            frames: 0,
            moving: 0,
            micros: 0,
            peak: 0,
            long: 0,
            swap: 0,
        }
    }
}
impl Window {
    pub fn add(&mut self, us: u64, moving: bool, swap: u64) {
        if self.active.frames == 0 && !moving {
            return;
        }
        let a = &mut self.active;
        a.frames += 1;
        a.moving += moving as u64;
        a.micros += us;
        a.peak = a.peak.max(us);
        a.long += (us > 200000) as u64;
        a.swap = a.swap.max(swap);
        a.bins[us.div_ceil(1000).min(1000) as usize] += 1;
        if a.micros >= 60_000_000 {
            self.summary = Some(std::mem::take(a))
        }
    }
}
impl Epoch {
    fn percentile(&self, p: u64) -> usize {
        let mut n = 0;
        for (i, c) in self.bins.iter().enumerate() {
            n += *c as u64;
            if n * 100 >= p * self.frames {
                return i;
            }
        }
        1000
    }
    pub fn line(&self) -> String {
        format!("window_us={} frames={} moving_frames={} fps={:.2} p95_ms={} p99_ms={} max_us={} over200={} peak_swap_kib={}",self.micros,self.frames,self.moving,self.frames as f64*1e6/self.micros as f64,self.percentile(95),self.percentile(99),self.peak,self.long,self.swap)
    }
}
#[test]
fn gameplay_window() {
    let mut w = Window::default();
    w.add(800000, false, 0);
    for _ in 0..1494 {
        w.add(40000, true, 1024)
    }
    w.add(240000, true, 4096);
    let s = w.summary.unwrap();
    assert_eq!(
        (s.frames, s.long, s.percentile(99), s.swap),
        (1495, 1, 40, 4096)
    );
}
