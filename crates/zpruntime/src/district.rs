//! Suppress only the ordinary off-camera branch of SubSceneActivation.
//! Keep no Unity references. An actual unload is always performed by the game.
use std::cell::Cell;
pub const LATE: u64 = 0xfb40b0;
pub const HANDLE: u64 = 0xfb40f0;
pub const CHECK: u64 = 0xad6f20;
pub const HIDDEN: u64 = 0xfb42a9;
pub const VISIBLE: u64 = 0xfb434c;
thread_local! {static REGULAR:Cell<bool>=const{Cell::new(false)};}
pub struct Scope(bool);
impl Scope {
    pub fn enter(id: u64, force: bool) -> Option<Self> {
        if id != LATE && id != HANDLE {
            return None;
        }
        Some(Self(
            REGULAR.with(|s| s.replace(id == LATE || (!force && s.get()))),
        ))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        REGULAR.with(|s| s.set(self.0))
    }
}
const HOLD_MS: u64 = 2000;
const MAX_PENDING: usize = 8;

#[derive(Default)]
pub struct District {
    pending: Vec<(u64, u64)>,
    pub held: u64,
    pub canceled: u64,
}
impl District {
    pub fn reset(&mut self) {
        self.pending.clear();
    }
    pub fn defer(
        &mut self,
        key: u64,
        visible: bool,
        now: u64,
        cadence: u64,
        pressure: bool,
    ) -> bool {
        if pressure {
            self.reset();
            return false;
        }
        // Recover missing (destroyed) controllers only after a full grace period past their
        // deadline so an unrelated poll cannot cause an overdue region to be held a second time.
        self.pending.retain(|&(id, end)| id == key || now < end + HOLD_MS);
        if let Some(pos) = self.pending.iter().position(|&(id, _)| id == key) {
            let end = self.pending[pos].1;
            if visible || now + cadence >= end {
                if visible {
                    self.canceled += 1;
                }
                self.pending.swap_remove(pos);
                return false;
            }
            return true;
        }
        if visible || cadence >= HOLD_MS || self.pending.len() >= MAX_PENDING {
            return false;
        }
        self.pending.push((key, now + HOLD_MS));
        self.held += 1;
        true
    }
}
// The key is the managed string argument used for the scene dictionary lookup.
pub fn key(p: u64) -> Option<u64> {
    if !REGULAR.with(Cell::get) || p < 65536 || p >= 0x0001_0000_0000_0000 || p % 8 != 0 {
        return None;
    }
    let len = unsafe { ((p + 16) as *const u32).read() };
    if !(1..=128).contains(&len) {
        return None;
    }
    let input = unsafe { std::slice::from_raw_parts((p + 20) as *const u16, len as usize) };
    let mut h = 14695981039346656037u64;
    for &c in input {
        if c < 32 {
            return None;
        }
        h = (h ^ c as u64).wrapping_mul(1099511628211)
    }
    Some(h)
}
#[test]
fn multi_region_cancel_expire_pressure() {
    let mut d = District::default();
    assert!(d.defer(1, false, 0, 180, false));
    assert!(d.defer(2, false, 50, 180, false));
    assert!(!d.defer(1, true, 200, 180, false));
    assert_eq!(d.canceled, 1);
    assert!(d.defer(2, false, 1800, 180, false));
    assert!(!d.defer(2, false, 1900, 180, false));
    assert!(d.defer(3, false, 1910, 180, false));
    assert!(!d.defer(3, false, 1920, 180, true));
    assert!(d.pending.is_empty());
}
#[test]
fn region_cap_and_overdue_cannot_rehold() {
    let mut d = District::default();
    assert!(d.defer(1, false, 0, 180, false));
    assert!(d.defer(2, false, 2030, 180, false));
    assert!(!d.defer(1, false, 2035, 180, false));
    assert_eq!(d.held, 2);
    for k in 10..17 {
        assert!(d.defer(k, false, 2040, 180, false));
    }
    assert!(!d.defer(99, false, 2040, 180, false));
}
#[test]
fn forced_scene_check_bypasses_delay() {
    let _a = Scope::enter(LATE, false);
    {
        let _b = Scope::enter(HANDLE, true);
        assert!(!REGULAR.with(Cell::get));
    }
    assert!(REGULAR.with(Cell::get));
}
