use super::*;
use parking_lot::RwLock;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;
use vtcache::{key, Pack, MAX};
const VERIFIED: u32 = 8;
const FAILED: u32 = u32::MAX;

pub struct Textures {
    pub target: AtomicU64,
    pub mode: AtomicU32,
    pack: RwLock<Option<Pack>>,
    verified: [AtomicU32; 2],
    pub indexed: bool,
    predictions:AtomicBool,
    profile: bool,
    trace: Mutex<Vec<vtcache::Key>>,
    stats: [AtomicU64; 5],
}
impl Textures {
    pub fn new(
        save: &std::path::Path,
        cache: &std::path::Path,
        profile: bool,
        mut mode: u32,
        indexed_mode: bool,
    ) -> Arc<Self> {
        let path = save.parent().unwrap_or(save).join("vtcache/tiles.pack");
        let mut pack = if mode == 2 {
            Pack::open(&path).ok()
        } else {
            None
        };
        let indexed = indexed_mode
            && pack.as_ref().is_some_and(|p| {
                p.load_routes(&cache.join("tiles.routes"))
                    || p.load_routes(&path.with_extension("routes"))
            });
        if mode == 2 && (pack.is_none() || (indexed_mode && !indexed)) {
            pack = None;
            mode = 1;
        }
        android_log(&format!(
            "[vt] mode={mode} indexed={indexed} pack={}",
            pack.is_some()
        ));
        Arc::new(Self {
            target: AtomicU64::new(0),
            mode: AtomicU32::new(mode),
            pack: RwLock::new(pack),
            verified: Default::default(),
            predictions:true.into(),
            profile,
            indexed,
            trace: Mutex::new(Vec::new()),
            stats: Default::default(),
        })
    }
    pub fn bind(&self, name: &str, hash: u64, base: u64, jit: &JitEngine) {
        // Fixed export RVA for the exact tested plugin. Other releases stay entirely guest-side.
        if name.eq_ignore_ascii_case("AmplifyTextureNative.dll") && hash == vtcache::DLL_HASH {
            let addr = base + 0x72a0;
            jit.exclude_from_l1(addr);
            self.target.store(addr, Ordering::Release);
            android_log("[vt] matched TranscodeCrunchToBC");
        }
    }
    pub fn observe(&self, file: u32, off: u64, n: usize) {
        if self.mode.load(Relaxed) != 2 || self.target.load(Relaxed) == 0 {
            return;
        }
        if let Some(pack) = self.pack.try_read() {
            if let Some(p) = pack.as_ref() {
                p.observe(file, off, n)
            }
        }
    }
    pub fn pressure(&self,low:bool){
        if let Some(p)=self.pack.read().as_ref(){
            p.pressure(low,self.predictions.load(Relaxed));
            self.mode.store(if low{1}else{2},Relaxed);
        }
    }
    pub fn stop_predictions(&self) {
        self.predictions.store(false,Relaxed);
        if let Some(p) = self.pack.read().as_ref() {
            p.stop_predictions()
        }
    }
    pub fn trim(&self, level: i32) {
        self.stop_predictions();
        if level < 10 {
            return;
        }
        if self.mode.load(Relaxed) == 2 {
            self.mode.store(1, Relaxed);
        }
        if self.pack.write().take().is_some() {
            android_log("[vt] released pack under memory pressure");
        }
    }
    pub fn prefetch(&self, data: &[u8]) {
        if self.mode.load(Relaxed) != 2 || self.target.load(Relaxed) == 0 {
            return;
        }
        if let Some(lock) = self.pack.try_read() {
            if let Some(p) = lock.as_ref() {
                p.prefetch(data);
            }
        }
    }
    pub fn report(&self, save: &std::path::Path) {
        use std::io::Write;
        if !self.profile {
            return;
        }
        let data = std::mem::take(&mut *self.trace.lock());
        if !data.is_empty() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(save.join("vt.trace"))
            {
                let _ = f.write_all(data.as_flattened());
            }
        }
        if let Some(p) = self.pack.read().as_ref() {
            android_log(&format!(
                "[vt] queued [demand,predicted]={:?}",
                p.queued.each_ref().map(|n| n.swap(0, Relaxed))
            ))
        }
        let vals = self.stats.each_ref().map(|x| x.swap(0, Relaxed));
        android_log(&format!(
            "[vt] mode={} [original,native,hit,time_us,max_us]={vals:?}",
            self.mode.load(Relaxed)
        ));
    }
    // Return true for a completed host call (caller pops the guest return address).
    // For probes the guest has already performed RET, so pass its next IP back separately.
    pub fn transcode(
        &self,
        rt: &RuntimeState,
        ctx: &mut GuestContext,
        addr: u64,
    ) -> Result<bool, u64> {
        let mode = self.mode.load(Relaxed);
        let (handle, input, n, dest) = (
            ctx.regs[1],
            ctx.regs[2],
            ctx.regs[8] as u32 as usize,
            ctx.regs[9],
        );
        if handle == 0 || input == 0 || dest == 0 || !(74..=65535).contains(&n) {
            return Ok(false);
        }
        // Same ABI and live buffers as the guest call. Do not retain guest pointers.
        let src = unsafe { std::slice::from_raw_parts(input as *const u8, n) };
        let Some(len) = vtcache::size(src) else {
            return Ok(false);
        };
        if unsafe { std::ptr::read_unaligned((handle + 48) as *const u64) } == 0 {
            return Ok(false);
        }
        let state = &self.verified[(src[18] == 7) as usize];
        let count = state.load(Ordering::Acquire);
        if count == FAILED {
            return Ok(false);
        }
        let start = Instant::now();
        let k = if mode == 2 || self.profile {
            key(src)
        } else {
            [0; 16]
        };
        if self.profile {
            let mut trace = self.trace.lock();
            if trace.len() < 16384 {
                trace.push(k)
            }
        }
        let mut path = 0;
        thread_local! {static SCRATCH:std::cell::RefCell<[u8;MAX]>=const{std::cell::RefCell::new([0;MAX])};}
        SCRATCH.with(|cell| {
            let Ok(mut out) = cell.try_borrow_mut() else {
                return Ok(false);
            };
            let dst = &mut out[..len];
            if mode == 2
                && self
                    .pack
                    .try_read()
                    .is_some_and(|p| p.as_ref().is_some_and(|p| p.get(&k, dst)))
            {
                path = 2;
            } else if mode != 0 && vtcache::unpack(src, dst) {
                path = 1;
            }
            let result = if mode == 0 || count < VERIFIED || path == 0 {
                let next = execute_guest_loop(rt, ctx, addr, ctx.regs[4].wrapping_add(8), true);
                if path != 0
                    && ctx.regs[0] as u32 == 0
                    && ctx.exit_reason == ExitReason::Return as u32
                {
                    if unsafe { std::slice::from_raw_parts(dest as *const u8, len) } != dst {
                        state.store(FAILED, Ordering::Release);
                        android_log("[vt] byte mismatch, reverting format to guest");
                    } else if count < VERIFIED
                        && state
                            .compare_exchange(count, count + 1, Ordering::AcqRel, Relaxed)
                            .is_ok()
                        && count + 1 == VERIFIED
                    {
                        android_log(&format!("[vt] verified BC output bytes={len}"));
                    }
                }
                path = 0;
                Err(next)
            } else {
                unsafe {
                    std::ptr::copy_nonoverlapping(dst.as_ptr(), dest as *mut u8, len);
                }
                ctx.regs[0] = 0;
                Ok(true)
            };
            if self.profile {
                let us = start.elapsed().as_micros() as u64;
                self.stats[path].fetch_add(1, Relaxed);
                self.stats[3].fetch_add(us, Relaxed);
                self.stats[4].fetch_max(us, Relaxed);
            }
            result
        })
    }
}
