use super::*;
#[cfg(target_os = "android")]
use std::sync::OnceLock;

static PINNING_ENABLED: AtomicBool = AtomicBool::new(true);

pub fn set_pinning_enabled(enabled: bool) {
    PINNING_ENABLED.store(enabled, Ordering::Relaxed);
    android_log(&format!(
        "[threads] affinity policy: {}",
        if enabled { "pinned" } else { "unpinned (Android EAS / ADPF)" }
    ));
}

#[allow(dead_code)]
pub fn pinning_enabled() -> bool {
    PINNING_ENABLED.load(Ordering::Relaxed)
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Affinity {
    Any,
    All,
    Little,
    Workers,
    Big,
    BigPrime,
    NonPrime,
}

#[cfg(any(target_os = "android", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTiers {
    pub all: u64,
    pub little: u64,
    pub workers: u64,
    pub big: u64,
    pub render: u64,
    pub prime: u64,
    pub non_prime: u64,
    pub big_prime: u64,
}

#[cfg(any(target_os = "android", test))]
fn classify_freqs(freqs: &[(usize, u64)]) -> Option<CpuTiers> {
    let valid: Vec<(usize, u64)> = freqs
        .iter()
        .copied()
        .filter(|&(cpu, f)| cpu < 64 && f > 0)
        .collect();
    if valid.len() < 4 {
        return None;
    }
    let mut unique: Vec<u64> = valid.iter().map(|&(_, f)| f).collect();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() < 2 {
        return None;
    }
    let min_f = unique[0];
    let max_f = *unique.last().unwrap();
    let mut little = 0u64;
    let mut big = 0u64;
    let mut prime = 0u64;
    let mut all = 0u64;
    for &(cpu, f) in &valid {
        let bit = 1u64 << cpu;
        all |= bit;
        if f == min_f {
            little |= bit;
        } else if unique.len() >= 3 && f == max_f {
            prime |= bit;
        } else {
            big |= bit;
        }
    }
    if unique.len() == 2 {
        prime = big;
    }
    if little == 0 || (big | prime) == 0 {
        return None;
    }
    let big_eff = if big != 0 { big } else { prime };
    let prime_eff = if prime != 0 { prime } else { big_eff };
    // Split multi-core Big cluster (e.g. Dimensity 8500-Ultra: cpu4..6) so Job.Worker gets
    // Little + lowest Big core (cpu0..4) while GfxDeviceWorker gets dedicated upper Big cores
    // (cpu5..6) and main gets Prime + upper Big cores (cpu5..7) — zero overlap with Job.Worker!
    let (render, workers) = if big_eff.count_ones() >= 2 {
        let lowest_big = big_eff & big_eff.wrapping_neg();
        (big_eff & !lowest_big, little | lowest_big)
    } else {
        (big_eff, little)
    };
    let big_prime = prime_eff | render;
    let non_prime = if unique.len() >= 3 && (all & !prime_eff) != 0 {
        all & !prime_eff
    } else {
        all
    };
    Some(CpuTiers {
        all,
        little,
        workers,
        big: big_eff,
        render,
        prime: prime_eff,
        non_prime,
        big_prime,
    })
}

#[cfg(target_os = "android")]
fn detect_tiers() -> Option<CpuTiers> {
    static TIERS: OnceLock<Option<CpuTiers>> = OnceLock::new();
    *TIERS.get_or_init(|| {
        let mut freqs = Vec::new();
        for cpu in 0..16usize {
            let p = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq");
            if let Ok(s) = std::fs::read_to_string(&p) {
                if let Ok(khz) = s.trim().parse::<u64>() {
                    freqs.push((cpu, khz));
                }
            }
        }
        let tiers = classify_freqs(&freqs);
        if let Some(t) = tiers {
            android_log(&format!(
                "[threads] CPU tiers: little=0x{:x} workers=0x{:x} render=0x{:x} big_prime=0x{:x} prime=0x{:x}",
                t.little, t.workers, t.render, t.big_prime, t.prime
            ));
        }
        tiers
    })
}

#[cfg(target_os = "android")]
pub fn pin_affinity(tid: u64, affinity: Affinity) {
    if !PINNING_ENABLED.load(Ordering::Relaxed) || affinity == Affinity::Any {
        return;
    }
    let Some(t) = detect_tiers() else { return };
    let mask = match affinity {
        Affinity::Any => return,
        Affinity::All => t.all,
        Affinity::Little => t.little,
        Affinity::Workers => t.workers,
        Affinity::Big => t.render,
        Affinity::BigPrime => t.big_prime,
        Affinity::NonPrime => t.non_prime,
    };
    if mask == 0 {
        return;
    }
    unsafe {
        let mut set: libc::cpu_set_t = core::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for cpu in 0..64usize {
            if (mask & (1u64 << cpu)) != 0 {
                libc::CPU_SET(cpu, &mut set);
            }
        }
        let _ = libc::sched_setaffinity(
            tid as libc::pid_t,
            core::mem::size_of::<libc::cpu_set_t>(),
            &set,
        );
    }
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
pub fn pin_affinity(_tid: u64, _affinity: Affinity) {}

#[derive(Default)]
pub struct Thread {
    tid: u64,
    name: String,
    priority: i32,
}

fn target(name: &str, p: i32) -> Option<(i32, Affinity)> {
    let s = name.to_ascii_lowercase();
    if s.contains("fmod") || s.contains("audio") {
        // Unnamed guest threads start on Little; explicitly unpin audio threads to all cores.
        return Some((-4, Affinity::All));
    }
    if s.starts_with("gfxdeviceworker") || s.starts_with("unitygfx") {
        return Some((-6, Affinity::Big));
    }
    if s.starts_with("job.worker") || s.starts_with("jobworker") {
        return Some((1, Affinity::Workers));
    }
    if s.starts_with("amplifytexture")
        || s.starts_with("pagestreamer")
        || s.starts_with("texturestreaming")
    {
        let nice = if p < 0 {
            8
        } else if p > 0 {
            2
        } else {
            6
        };
        return Some((nice, Affinity::Little));
    }
    if s.starts_with("loading.")
        || s.starts_with("backgroundworker")
        || s.starts_with("gc-")
        || s.contains("preload")
        || s.contains("asyncread")
        || s.contains("assetbundle")
        || s.contains("enlighten")
    {
        return Some((8, Affinity::Little));
    }
    None
}

#[cfg(target_os = "android")]
pub fn checked(tid: u64, want: i32, role: &str) {
    unsafe {
        let tid = tid as libc::id_t;
        let old = libc::getpriority(libc::PRIO_PROCESS, tid);
        if old == want || (want < 0 && old < want) {
            return;
        }
        let rc = libc::setpriority(libc::PRIO_PROCESS, tid, want);
        let got = libc::getpriority(libc::PRIO_PROCESS, tid);
        android_log(&format!(
            "[threads] {role} tid={tid} old={old} requested={want} rc={rc} actual={got}"
        ));
    }
}

#[cfg(target_os = "android")]
pub fn apply_role(tid: u64, want: i32, affinity: Affinity, role: &str) {
    checked(tid, want, role);
    pin_affinity(tid, affinity);
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
pub fn apply_role(_tid: u64, _want: i32, _affinity: Affinity, _role: &str) {}

impl Thread {
    fn apply(&self) {
        if self.tid == 0 {
            return;
        }
        if let Some((_nice, _affinity)) = target(&self.name, self.priority) {
            #[cfg(target_os = "android")]
            apply_role(self.tid, _nice, _affinity, &self.name);
        }
    }
}
pub struct Threads {
    enabled: bool,
    map: Mutex<HashMap<u64, Thread>>,
}
impl Threads {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            map: Mutex::new(HashMap::new()),
        }
    }
    pub fn reserve(&self, h: u64) {
        if self.enabled {
            self.map.lock().insert(h, Thread::default());
        }
    }
    pub fn attach(&self, h: u64) {
        if !self.enabled {
            return;
        }
        let mut map = self.map.lock();
        let rec = map.entry(h).or_default();
        rec.tid = current_os_tid();
        rec.apply();
    }
    pub fn detach(&self, h: u64) {
        if self.enabled {
            self.map.lock().remove(&h);
        }
    }
    pub fn update(&self, h: u64, name: Option<String>, priority: Option<i32>) -> i32 {
        if !self.enabled {
            return 0;
        }
        let mut map = self.map.lock();
        let rec = if h == u64::MAX - 1 {
            let tid = current_os_tid();
            map.values_mut().find(|r| r.tid == tid)
        } else {
            map.get_mut(&h)
        };
        let Some(r) = rec else { return 0 };
        if name.is_some() || priority.is_some() {
            if let Some(n) = name {
                r.name = n
            }
            if let Some(p) = priority {
                r.priority = p
            }
            r.apply();
        }
        r.priority
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thread_policy() {
        assert_eq!(target("FMOD mixer", -2), Some((-4, Affinity::All)));
        assert_eq!(target("other", -2), None);
        assert_eq!(target("GfxDeviceWorker", 0), Some((-6, Affinity::Big)));
        assert_eq!(target("Job.Worker 1", -2), Some((1, Affinity::Workers)));
        assert_eq!(target("PageStreamer", 0), Some((6, Affinity::Little)));
        assert_eq!(target("Loading.PreloadManager", 0), Some((8, Affinity::Little)));
        assert_eq!(target("Loading.AsyncRead", 0), Some((8, Affinity::Little)));
        assert_eq!(target("BackgroundWorker", 0), Some((8, Affinity::Little)));
        assert_eq!(target("GC-0", 0), Some((8, Affinity::Little)));
        let t = Threads::new(true);
        t.reserve(42);
        t.update(42, None, Some(-2));
        t.attach(42);
        assert_eq!(t.update(u64::MAX - 1, None, None), -2);
        t.detach(42);
        assert_eq!(t.update(42, None, None), 0);
    }

    #[test]
    fn cpu_tier_classification() {
        // POCO X8 Pro (Dimensity 8500-Ultra): 4x2200 + 3x3200 + 1x3400
        let d8500 = [
            (0, 2200000), (1, 2200000), (2, 2200000), (3, 2200000),
            (4, 3200000), (5, 3200000), (6, 3200000), (7, 3400000),
        ];
        let t = classify_freqs(&d8500).unwrap();
        assert_eq!(t.little, 0b0000_1111);
        assert_eq!(t.workers, 0b0001_1111); // cpu0..4
        assert_eq!(t.render, 0b0110_0000);  // cpu5..6 (isolated from workers)
        assert_eq!(t.big, 0b0111_0000);
        assert_eq!(t.prime, 0b1000_0000);
        assert_eq!(t.non_prime, 0b0111_1111);
        assert_eq!(t.big_prime, 0b1110_0000); // cpu5..7 (isolated from workers)
        assert_eq!(t.workers & t.render, 0);
        assert_eq!(t.workers & t.big_prime, 0);

        // 2-tier SoC: 4 little + 4 big
        let two_tier = [
            (0, 1800000), (1, 1800000), (2, 1800000), (3, 1800000),
            (4, 2800000), (5, 2800000), (6, 2800000), (7, 2800000),
        ];
        let t2 = classify_freqs(&two_tier).unwrap();
        assert_eq!(t2.little, 0b0000_1111);
        assert_eq!(t2.workers, 0b0001_1111);
        assert_eq!(t2.render, 0b1110_0000);
        assert_eq!(t2.big, 0b1111_0000);
        assert_eq!(t2.non_prime, 0b1111_1111);

        // Homogeneous SoC returns None
        let flat = [(0, 2000), (1, 2000), (2, 2000), (3, 2000)];
        assert_eq!(classify_freqs(&flat), None);
    }
}
