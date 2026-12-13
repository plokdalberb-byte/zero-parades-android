//! One pacer for both display timestamps and legacy fallback. The render thread
//! owns submission, only the swapchain clock is shared with lifecycle callbacks.
use super::*;
const EXT: &[u8] = b"VK_GOOGLE_display_timing\0";
const STYPE: u32 = 1000092000;
#[repr(C)]
#[derive(Default, Copy, Clone)]
struct Past {
    id: u32,
    desired: u64,
    actual: u64,
    earliest: u64,
    margin: u64,
}
#[repr(C)]
#[derive(Default)]
struct Time {
    id: u32,
    desired: u64,
}
#[repr(C)]
#[derive(Default)]
struct Times {
    kind: u32,
    next: u64,
    count: u32,
    times: u64,
}
#[repr(C)]
#[derive(Default)]
pub(super) struct Submit {
    info: [u64; 8],
    times: Times,
    time: Time,
}
impl Submit {
    // All pointers are stack-local until vkQueuePresentKHR returns.
    pub unsafe fn wrap(&mut self, source: u64, sc: u64, id: u32, time: u64) -> Option<u64> {
        if source == 0 || sc == 0 {
            return None;
        }
        let info = (source as *const [u64; 8]).read_unaligned();
        if info[4] as u32 != 1 || info[5] == 0 || (info[5] as *const u64).read_unaligned() != sc {
            return None;
        }
        let mut next = info[1];
        for _ in 0..32 {
            if next == 0 {
                break;
            }
            if (next as *const u32).read_unaligned() == STYPE {
                return None;
            }
            next = ((next + 8) as *const u64).read_unaligned();
        }
        if next != 0 {
            return None;
        }
        self.time = Time { id, desired: time };
        self.times = Times {
            kind: STYPE,
            next: info[1],
            count: 1,
            times: &self.time as *const _ as u64,
        };
        self.info = info;
        self.info[1] = &self.times as *const _ as u64;
        Some(self.info.as_ptr() as u64)
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum RequestStatus {
    Unavailable,
    AlreadyEnabled,
    Added,
}

#[derive(Default)]
pub(super) struct Clock {
    device: u64,
    chain: u64,
    refresh: u64,
    phase: u64,
    id: u32,
    last: u64,
    actual: u64,
    missing: u32,
    failed: bool,
    count: u32,
    late: u32,
    max_delta: u64,
    refresh_fn: usize,
    past_fn: usize,
}
fn step_period(refresh: u64, target: u64, phase: &mut u64) -> Option<u64> {
    if !(3_000_000..=40_000_000).contains(&refresh) || target < refresh.saturating_mul(95) / 100 {
        return None;
    }
    let nearest = (target + refresh / 2) / refresh;
    let exact = nearest * refresh;
    if nearest != 0 && exact.abs_diff(target) < target / 100 {
        *phase = 0;
        return Some(exact);
    }
    // Fractional refresh cadence (e.g. 45 FPS @ 120 Hz -> 2,3,3 ticks averaging 22.22ms).
    let budget = target.saturating_add(*phase);
    let ticks = (budget / refresh).max(1);
    let step = ticks * refresh;
    *phase = budget.saturating_sub(step);
    Some(step)
}
fn deadline(last: u64, now: u64, actual: u64, tick: u64, p: u64) -> (u64, bool) {
    let lead = tick.min(8_000_000);
    let next = last.saturating_add(p);
    if last == 0 || now > next {
        return (now + lead, true);
    }
    if actual == 0 || actual > now || now - actual > 500_000_000 {
        return (next, false);
    }
    let locked = actual + ((next.saturating_sub(actual) + tick / 2) / tick) * tick;
    (locked.max(now), false)
}
#[cfg(unix)]
fn now_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
impl Clock {
    pub fn unbind_chain(&mut self) {
        self.chain = 0;
    }
    pub fn reset(&mut self) {
        *self = Default::default();
    }
    #[cfg(unix)]
    pub unsafe fn bind(&mut self, dev: u64, get: Option<PfnGetDeviceProcAddr>) {
        self.reset();
        if let Some(proc) = get {
            self.refresh_fn =
                proc(dev, b"vkGetRefreshCycleDurationGOOGLE\0".as_ptr().cast()) as usize;
            self.past_fn =
                proc(dev, b"vkGetPastPresentationTimingGOOGLE\0".as_ptr().cast()) as usize;
            if self.refresh_fn != 0 && self.past_fn != 0 {
                self.device = dev;
            }
        }
    }
    #[cfg(unix)]
    unsafe fn poll(&mut self, log: fn(&str)) -> bool {
        if self.device == 0 || self.failed {
            return false;
        }
        if self.id % 24 == 0 {
            let f: unsafe extern "C" fn(u64, u64, *mut u64) -> i32 =
                core::mem::transmute(self.refresh_fn);
            let mut tick = 0;
            if f(self.device, self.chain, &mut tick) != 0 || tick == 0 {
                self.failed = true;
                return false;
            }
            if self.refresh.abs_diff(tick) > 100_000 {
                self.last = 0;
                self.phase = 0;
                self.actual = 0;
                self.missing = 0;
                log(&format!("[display8] refresh_ns={tick}"));
            }
            self.refresh = tick;
        }
        if self.id != 0 && self.id % 8 == 0 {
            let f: unsafe extern "C" fn(u64, u64, *mut u32, *mut Past) -> i32 =
                core::mem::transmute(self.past_fn);
            let mut rows = [Past::default(); 32];
            let mut n = rows.len() as u32;
            let rc = f(self.device, self.chain, &mut n, rows.as_mut_ptr());
            if rc != 0 && rc != 5 {
                self.failed = true;
                return false;
            }
            self.missing += 8;
            for r in rows.iter().take(n as usize) {
                if r.actual <= self.actual || r.actual == 0 {
                    continue;
                }
                if self.actual != 0 {
                    self.max_delta = self.max_delta.max(r.actual - self.actual);
                }
                self.actual = r.actual;
                self.missing = 0;
                self.count += 1;
                if r.desired != 0 && r.actual > r.desired + self.refresh {
                    self.late += 1
                }
            }
            if self.missing >= 120 {
                self.failed = true;
                log("[display8] no feedback, timer fallback");
                return false;
            }
            if self.count >= 360 {
                log(&format!(
                    "[display8] displayed={} late={} worst_us={}",
                    self.count,
                    self.late,
                    self.max_delta / 1000
                ));
                self.count = 0;
                self.late = 0;
                self.max_delta = 0;
            }
        }
        true
    }
    #[cfg(unix)]
    pub unsafe fn schedule(
        &mut self,
        sc: u64,
        target: u64,
        source: u64,
        out: &mut Submit,
        log: fn(&str),
    ) -> Option<(u64, u64)> {
        if sc == 0 || self.device == 0 {
            return None;
        }
        if self.chain != sc {
            *self = Self {
                device: self.device,
                refresh_fn: self.refresh_fn,
                past_fn: self.past_fn,
                chain: sc,
                ..Default::default()
            };
        }
        if !self.poll(log) {
            return None;
        }
        self.id = self.id.wrapping_add(1).max(1);
        let Some(p) = step_period(self.refresh, target, &mut self.phase) else {
            // Retry refresh query without accumulating "missing" samples.
            self.missing = 0;
            self.last = 0;
            self.phase = 0;
            return None;
        };
        let now = now_ns();
        let (goal, reset_phase) = deadline(self.last, now, self.actual, self.refresh, p);
        if reset_phase {
            self.phase = 0;
        }
        let submit = goal.saturating_sub(self.refresh.min(8_000_000));
        let info = out.wrap(source, sc, self.id, goal.saturating_sub(self.refresh / 2))?;
        self.last = goal;
        Some((info, submit.saturating_sub(now)))
    }
}
// The guest's extension strings and array are read-only. Only append if supported.
#[cfg(unix)]
pub(super) unsafe fn request(
    v: &VulkanThunk,
    physical: u64,
    ci: &mut [u8; 72],
    names: &mut Vec<u64>,
) -> RequestStatus {
    let n = u32::from_ne_bytes(ci[48..52].try_into().unwrap()) as usize;
    let base = u64::from_ne_bytes(ci[56..64].try_into().unwrap());
    if n == 0 || n > 512 || base == 0 {
        return RequestStatus::Unavailable;
    }
    names.extend_from_slice(std::slice::from_raw_parts(base as *const u64, n));
    if names.iter().any(|&p| p == 0) {
        return RequestStatus::Unavailable;
    }
    if names
        .iter()
        .any(|&p| CStr::from_ptr(p as *const _).to_bytes_with_nul() == EXT)
    {
        return RequestStatus::AlreadyEnabled;
    }
    let mut count = 0u32;
    let mut a = [
        physical,
        0,
        &mut count as *mut _ as u64,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    if v.call_real("vkEnumerateDeviceExtensionProperties", &a) != Some(0)
        || count == 0
        || count > 2048
    {
        return RequestStatus::Unavailable;
    }
    let mut ext = vec![[0u32; 65]; count as usize];
    a[3] = ext.as_mut_ptr() as u64;
    if v.call_real("vkEnumerateDeviceExtensionProperties", &a) != Some(0) {
        return RequestStatus::Unavailable;
    }
    if !ext
        .iter()
        .take(count as usize)
        .any(|e| std::slice::from_raw_parts(e.as_ptr().cast::<u8>(), EXT.len()) == EXT)
    {
        return RequestStatus::Unavailable;
    }
    names.push(EXT.as_ptr() as u64);
    ci[48..52].copy_from_slice(&(names.len() as u32).to_ne_bytes());
    ci[56..64].copy_from_slice(&(names.as_ptr() as u64).to_ne_bytes());
    RequestStatus::Added
}
#[test]
fn refresh_and_late_frame() {
    let t120 = 8_333_333u64;
    let t90 = 11_111_111u64;
    let mut ph = 0u64;
    assert_eq!(step_period(t120, 41_666_667, &mut ph), Some(5 * t120));
    assert_eq!(step_period(t120, 33_333_333, &mut ph), Some(4 * t120));
    assert_eq!(step_period(t120, 25_000_000, &mut ph), Some(3 * t120));
    assert_eq!(step_period(t90, 22_222_222, &mut ph), Some(2 * t90));
    assert_eq!(step_period(0, 33_333_333, &mut ph), None);
    // 45 FPS @ 120 Hz -> smooth fractional 2,3,3 tick cadence totaling 8 ticks (~66.67ms) every 3 frames!
    ph = 0;
    let s1 = step_period(t120, 22_222_222, &mut ph).unwrap();
    let s2 = step_period(t120, 22_222_222, &mut ph).unwrap();
    let s3 = step_period(t120, 22_222_222, &mut ph).unwrap();
    assert_eq!([s1 / t120, s2 / t120, s3 / t120], [2, 3, 3]);
    let now = 500_000_000;
    assert_eq!(deadline(100_000_000, now, 0, t120, 4 * t120), (now + 8_000_000, true));
    assert_eq!(deadline(now, now + 1, now, t120, 5 * t120), (now + 5 * t120, false));
}
#[test]
fn present_copy_preserves_guest_chain() {
    assert_eq!(std::mem::size_of::<Past>(), 40);
    let sc = 123u64;
    let other = [44u64, 0];
    let mut info = [0u64; 8];
    info[4] = 1;
    info[5] = &sc as *const _ as u64;
    info[1] = other.as_ptr() as u64;
    let mut s = Submit::default();
    let src = info.as_ptr() as u64;
    assert!(unsafe { s.wrap(src, sc, 7, 44) }.is_some());
    assert_eq!(s.times.next, info[1]);
    assert_eq!(s.time.id, 7);
    let mut second = Submit::default();
    assert!(unsafe { second.wrap(s.info.as_ptr() as u64, sc, 8, 45) }.is_none());
}
