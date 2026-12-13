//! Turbo frame controller. Times are monotonic, in ms except for upload costs.
use std::collections::HashMap;

fn quota(us: u64) -> u32 {
    match us {
        0..=34000 => 8,
        34001..=45000 => 6,
        45001..=60000 => 4,
        60001..=80000 => 2,
        _ => 1,
    }
}
#[derive(Default)]
pub(crate) struct Pace {
    last: u64,
    budget: u32,
    stable: u8,
    cost: u64,
}
impl Pace {
    pub fn uploaded(&mut self, us: u64, n: u32) {
        if n > 0 {
            let per = us.div_ceil(n as u64);
            // React immediately to a spike, then ease the estimate down.
            self.cost = per.max((self.cost * 3 + per) / 4).min(100_000);
        }
    }
    pub fn limit(&mut self, seq: u64, us: u64, moving: bool, chunk: bool) -> u32 {
        let mut target = if moving { quota(us) } else { 20 };
        if chunk {
            target = target.min(2)
        }
        if moving || chunk || us > 45000 {
            target = target.min((2000 / self.cost.max(1)).max(1) as u32);
            if us > 45000 {
                target = target.min(quota(us))
            }
        }
        if self.budget == 0 || target < self.budget {
            self.budget = target;
            self.stable = 0
        } else if seq != self.last {
            if target > self.budget {
                self.stable += 1;
                if self.stable >= 4 {
                    self.budget += 1;
                    self.stable = 0;
                }
            } else {
                self.stable = 0
            }
        }
        self.last = seq;
        self.budget
    }
}

// m_requests is a packed eight-byte Page value. Only its low 32 bits
// (virtualAddress) identify it. requestCount changes between frames.
#[derive(Default)]
pub(crate) struct Pages {
    age: HashMap<u32, (u64, u64)>,
    pass: u64,
    scratch: Vec<(u64, u8)>,
    // Admission deadline, followed by a bounded timeout for cancelled work.
    submitted: HashMap<u32, u64>,
}
impl Pages {
    pub fn clear(&mut self) {
        self.age.clear();
        self.submitted.clear();
        self.scratch.clear();
    }
    pub fn ready(&mut self, address: u32) {
        self.submitted.remove(&address);
    }
    pub fn upload(&mut self, now: u64, budget: u32) -> u32 {
        // Already submitted work is a FIFO. Drip at most 2 overdue pages per frame so an
        // expired backlog never floods a single frame with synchronous VT uploads.
        self.submitted.retain(|_, due| *due + 5000 > now);
        let overdue = self.submitted.values().filter(|&&due| due <= now).count() as u32;
        budget.saturating_add(overdue.min(2))
    }
    pub fn select(
        &mut self,
        now: u64,
        list: &mut [u64],
        required: u32,
        base: &[u32],
        budget: u32,
    ) -> Option<u32> {
        if required as usize > list.len() || list.len() > 8192 {
            return None;
        }
        self.pass += 1;
        let mut counts = [0u32; 4];
        self.scratch.clear();
        for &page in list.iter() {
            let id = page as u32;
            let mip = (id >> 24) & 15;
            let top = *base.get((id >> 28) as usize)?;
            if top > 15 || mip > top {
                return None;
            }
            let age = self.age.entry(id).or_insert((now, self.pass));
            if age.1 + 1 < self.pass {
                age.0 = now
            }
            age.1 = self.pass;
            let wait = now.saturating_sub(age.0);
            let priority = if mip == top {
                0
            } else if wait >= 5000 {
                1
            } else if wait >= 3000 {
                2
            } else {
                3
            };
            counts[priority] += 1;
            self.scratch.push((page, priority as u8));
        }
        // Verify against the exact count returned by the guest before writing.
        if counts[0] != required {
            self.clear();
            return None;
        }
        self.age.retain(|_, v| v.1 == self.pass);
        if counts[0] + counts[1] + counts[2] != 0 {
            let mut offsets = [
                0,
                counts[0],
                counts[0] + counts[1],
                counts[0] + counts[1] + counts[2],
            ];
            for &(page, priority) in &self.scratch {
                let i = &mut offsets[priority as usize];
                list[*i as usize] = page;
                *i += 1;
            }
        }
        let take = (required + counts[1].max(budget)).min(list.len() as u32);
        for (i, &page) in list.iter().take(take as usize).enumerate() {
            let id = page as u32;
            let due = if i < required as usize {
                now
            } else {
                self.age[&id].0 + 5000
            };
            self.submitted.insert(id, due);
        }
        Some(take)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fast_cut_slow_growth() {
        assert_eq!(
            [34000, 45000, 60000, 80000, 80001].map(quota),
            [8, 6, 4, 2, 1]
        );
        let mut p = Pace::default();
        assert_eq!(p.limit(1, 33000, true, false), 8);
        assert_eq!(p.limit(2, 81000, true, false), 1);
        for i in 3..6 {
            assert_eq!(p.limit(i, 33000, false, false), 1);
        }
        assert_eq!(p.limit(6, 33000, false, false), 2);
        for i in 7..20 {
            assert_eq!(p.limit(i, 33000, true, true), 2);
        }
        p.uploaded(4200, 2);
        assert_eq!(p.limit(20, 33000, true, false), 1);
    }
    #[test]
    fn age_only_visible_preserve_records() {
        let mut p = Pages::default();
        let b = &[2];
        let mandatory = 0x2000001;
        let a = 0x1000004;
        let c = 0x1000005;
        let mut l = [a, c];
        p.select(0, &mut l, 0, b, 1);
        let mut l = [8, mandatory, c, a | (7 << 48)];
        assert_eq!(p.select(3000, &mut l, 1, b, 1), Some(2));
        assert_eq!(l, [mandatory, c, a | (7 << 48), 8]);
        assert_eq!(p.select(5000, &mut l, 1, b, 1), Some(3));
        // 3 submitted pages are overdue, but overdue catch-up is capped at +2/frame -> 1 + 2 = 3.
        assert_eq!(p.upload(5000, 1), 3);
        p.ready(c as u32);
        assert_eq!(p.upload(5000, 1), 3);
        p.ready(mandatory as u32);
        assert_eq!(p.upload(5000, 1), 2);
        p.select(5100, &mut [], 0, b, 1);
        assert_eq!(p.select(5200, &mut l, 1, b, 1), Some(2));
        assert_eq!(l, [mandatory, c, a | (7 << 48), 8]);
    }
    #[test]
    fn invalid_layout_untouched() {
        let mut l = [1, 0x2000000];
        let mut p = Pages::default();
        assert_eq!(p.select(0, &mut l, 0, &[2], 1), None);
        assert_eq!(p.select(0, &mut l, 1, &[], 1), None);
        assert_eq!(l, [1, 0x2000000]);
    }
}
