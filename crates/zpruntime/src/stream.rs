use super::*;
use std::time::Instant;
// Assembly-CSharp LoadChunk, UnloadChunk, LoadScene completion callback,
// AmplifyTexture StreamPages, UploadAvailablePages, and the CoreModule setter.
// Relative to this exact IL2CPP build only. OnSubsceneLoaded is an event,
// its generic Invoke thunk is shared and must not be hooked.
const METHODS: [u64; 6] = [0xad39c0, 0xad4760, 0xad5060, 0x72f020, 0x751b50, 0x408ab70];
pub const VERIFIED_HASH: u64 = 0x48e8bed5683ac33f;
const HASH: u64 = VERIFIED_HASH;
const QUALITY_CHANGED: u64 = 0xadfd40;
const SHADOW_MAP: u64 = 0xade120;
const SHADOW_KEYWORD: u64 = 0xadd000;
const WORLD_PRE_RENDER: u64 = 0xba51a0;

pub fn verified_base(modules: &ModuleGraph) -> u64 {
    modules
        .modules
        .iter()
        .find(|m| {
            m.parsed
                .module_name
                .eq_ignore_ascii_case("GameAssembly.dll")
                && m.parsed.content_hash == HASH
        })
        .map_or(0, |m| m.loaded_base)
}

fn limit_decorations(distances: &mut [f32; 32]) -> bool {
    let mut changed = false;
    for (layer, max) in [(26, 175.0), (31, 150.0)] {
        if distances[layer] == 0.0 || distances[layer] > max {
            distances[layer] = max;
            changed = true;
        }
    }
    changed
}

#[test]
fn decoration_limits_are_local_and_idempotent() {
    let mut d = [250.0; 32];
    d[26] = 0.0;
    d[31] = 135.0;
    assert!(limit_decorations(&mut d));
    let mut expected = [250.0; 32];
    expected[26] = 175.0;
    expected[31] = 135.0;
    assert_eq!(d, expected);
    assert!(!limit_decorations(&mut d));
}

pub struct Stream {
    pub adaptive: Arc<adaptive::Adaptive>,
    camera: AtomicU64,
    pub mode: u32,
    pub turbo_runtime: bool,
    profile: bool,
    pub(super) base: u64,
    low: bool,
    times: [[AtomicU64; 3]; 6],
}
impl Stream {
    pub fn bind(
        modules: &ModuleGraph,
        jit: &JitEngine,
        profile: bool,
        low: bool,
        mode: u32,
        turbo_runtime: bool,
    ) -> Self {
        let base = verified_base(modules);
        let active_turbo = base != 0 && (mode >= 3 || turbo_runtime);
        if base != 0 {
            if profile {
                for r in METHODS {
                    jit.exclude_from_l1(base + r)
                }
            }
            if mode != 0 || active_turbo {
                for r in [QUALITY_CHANGED, SHADOW_MAP, SHADOW_KEYWORD] {
                    jit.exclude_from_l1(base + r)
                }
                if active_turbo {
                    for addr in adaptive::TARGETS.into_iter().chain([crowd::ACTIVE,0xfb3500,0xfb2e80,0xfb30f0,0xad3d70]) {
                        jit.exclude_from_l1(base + addr);
                    }
                }
                if mode >= 2 || active_turbo {
                    jit.exclude_from_l1(base + WORLD_PRE_RENDER)
                }
            }
        }
        Self {
            base,
            low,
            mode: if base != 0 { mode } else { 0 },
            turbo_runtime: active_turbo,
            profile: profile && base != 0,
            adaptive: Default::default(),
            camera: AtomicU64::new(0),
            times: Default::default(),
        }
    }

    #[inline]
    pub fn graphics(&self, ip: u64, ctx: &mut GuestContext) {
        if self.mode == 0 {
            return;
        }
        match ip.wrapping_sub(self.base) {
            QUALITY_CHANGED if matches!(ctx.regs[2] as u32, 1 | 2) => ctx.regs[2] = 0,
            SHADOW_MAP | SHADOW_KEYWORD if ctx.regs[1] >= 65536 => {
                // IL2CPP C4SunShadowRenderer only. Resolution and filter enum
                // values are isolated from the saved graphics quality setting.
                for field in [0x28, 0x2c] {
                    let p = (ctx.regs[1] + field) as *mut i32;
                    unsafe {
                        if matches!(p.read_unaligned(), 2..=4) {
                            p.write_unaligned(1);
                        }
                    }
                }
            }
            WORLD_PRE_RENDER if self.mode >= 2 && ctx.regs[1] >= 65536 => self.decorations(ctx),
            _ => {}
        }
    }

    fn decorations(&self, ctx: &mut GuestContext) {
        // OnPreRender reads this.Camera at +0x20. Never touch the UI or portrait cameras.
        let camera = unsafe { ((ctx.regs[1] + 0x20) as *const u64).read_unaligned() };
        if camera < 65536 || self.camera.load(Ordering::Relaxed) == camera {
            return;
        }
        let Some(state) = RUNTIME.lock().clone() else {
            return;
        };
        let delegate = ZeroParadesDelegate { state };
        self.camera.store(camera, Ordering::Relaxed);
        let array = delegate.call_guest_callback(ctx, self.base + 0x4090270, camera, 0, 0, 0);
        if array < 65536 || array % 8 != 0 || unsafe { ((array + 0x18) as *const u64).read() != 32 }
        {
            return;
        }
        // Preserve the other 30 entries and any tighter in-game limits.
        let updated = unsafe {
            let distances = &mut *((array + 0x20) as *mut [f32; 32]);
            limit_decorations(distances)
        };
        if updated {
            delegate.call_guest_callback(ctx, self.base + 0x4090280, camera, array, 0, 0);
            android_log("[world] applied decoration distances");
        }
    }
    #[inline]
    pub fn start(&self, ip: u64, ctx: &mut GuestContext) -> Option<adaptive::Action> {
        if self.turbo_runtime {
            self.adaptive.before(self.base, ip, ctx)
        } else {
            None
        }
    }

    pub fn begin(&self, ip: u64, ctx: &mut GuestContext) -> Option<(usize, Instant)> {
        if !self.profile {
            return None;
        }
        let i = METHODS.iter().position(|&r| ip == self.base + r)?;
        if i == 5 {
            let ret = unsafe { std::ptr::read_unaligned(ctx.regs[4] as *const u64) };
            let caller = ret.wrapping_sub(self.base);
            let priority = ctx.regs[1] as i32;
            // Only the return to streaming following asyncUploadTimeSlice=6.
            // Startup and the 10ms loading/teleport path keep their own value.
            if self.low && caller == 0xaf408d {
                ctx.regs[1] = 0
            }
            android_log(&format!(
                "[world] caller={caller:x} background={priority} applied={}",
                ctx.regs[1] as i32
            ));
        }
        Some((i, Instant::now()))
    }
    pub fn finish(&self, (i, t): (usize, Instant)) {
        let us = t.elapsed().as_micros() as u64;
        let s = &self.times[i];
        s[0].fetch_add(1, Ordering::Relaxed);
        s[1].fetch_add(us, Ordering::Relaxed);
        s[2].fetch_max(us, Ordering::Relaxed);
    }
    pub fn report(&self) {
        if self.profile {
            let v = self
                .times
                .each_ref()
                .map(|r| r.each_ref().map(|x| x.swap(0, Ordering::Relaxed)));
            android_log(&format!(
                "[world] [calls,total_us,max_us] load unload complete stream upload priority {v:?}"
            ));
        }
    }
}
