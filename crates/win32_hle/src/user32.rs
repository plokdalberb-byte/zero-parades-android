use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::Duration;
use parking_lot::{Condvar, Mutex};

pub const WM_SIZE: u32 = 0x0005;
pub const WM_ACTIVATE: u32 = 0x0006;
pub const WM_SETFOCUS: u32 = 0x0007;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_ACTIVATEAPP: u32 = 0x001C;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_CHAR: u32 = 0x0102;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MBUTTONDOWN: u32 = 0x0207;
pub const WM_MBUTTONUP: u32 = 0x0208;
pub const WM_MOUSEWHEEL: u32 = 0x020A;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WinMsg {
    pub hwnd: u64,
    pub message: u32,
    pub _pad0: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
}

/// Manages the synthetic Win32 HWND, real registered guest WndProc callback,
/// screen dimensions, cursor/keyboard state, and event-driven message queue.
pub struct User32State {
    pub main_hwnd: u64,
    pub width: AtomicI32,
    pub height: AtomicI32,
    pub cursor_x: AtomicI32,
    pub cursor_y: AtomicI32,
    pub wndproc: AtomicU64,
    pub capture_hwnd: AtomicU64,
    pub class_wndprocs: Mutex<HashMap<String, u64>>,
    pub key_down: Mutex<[bool; 256]>,
    pub msg_queue: Mutex<VecDeque<WinMsg>>,
    pub msg_cvar: Condvar,
    pub window_longs: Mutex<HashMap<i32, u64>>,
}

impl User32State {
    pub fn new(width: i32, height: i32) -> Self {
        let mut wl = HashMap::new();
        wl.insert(-16, 0x9000_0000u64); // GWL_STYLE = WS_POPUP | WS_VISIBLE
        Self {
            main_hwnd: 0x0001_0001,
            width: AtomicI32::new(width.max(1)),
            height: AtomicI32::new(height.max(1)),
            cursor_x: AtomicI32::new(width / 2),
            cursor_y: AtomicI32::new(height / 2),
            wndproc: AtomicU64::new(0),
            capture_hwnd: AtomicU64::new(0),
            class_wndprocs: Mutex::new(HashMap::new()),
            key_down: Mutex::new([false; 256]),
            msg_queue: Mutex::new(VecDeque::with_capacity(256)),
            msg_cvar: Condvar::new(),
            window_longs: Mutex::new(wl),
        }
    }

    pub fn register_class(&self, class_name: &str, wndproc_va: u64) {
        if wndproc_va != 0 {
            if !class_name.is_empty() {
                self.class_wndprocs
                    .lock()
                    .insert(class_name.to_ascii_lowercase(), wndproc_va);
            }
            // Prefer the first real non-trivial window class (Unity's "UnityWndClass")
            // or overwrite when explicitly creating a window of that class.
            if class_name.eq_ignore_ascii_case("UnityWndClass")
                || self.wndproc.load(Ordering::Relaxed) == 0
            {
                self.set_wndproc(wndproc_va);
            }
        }
    }

    pub fn bind_class_for_window(&self, class_name: &str) -> u64 {
        let wp = self
            .class_wndprocs
            .lock()
            .get(&class_name.to_ascii_lowercase())
            .copied()
            .unwrap_or_else(|| self.wndproc.load(Ordering::Relaxed));
        if wp != 0 {
            self.set_wndproc(wp);
        }
        wp
    }

    pub fn set_wndproc(&self, va: u64) -> u64 {
        let prev = self.wndproc.swap(va, Ordering::Release);
        self.window_longs.lock().insert(-4, va); // GWLP_WNDPROC
        prev
    }

    #[inline]
    pub fn get_wndproc(&self) -> u64 {
        self.wndproc.load(Ordering::Acquire)
    }

    #[inline]
    pub fn size(&self) -> (i32, i32) {
        (
            self.width.load(Ordering::Relaxed),
            self.height.load(Ordering::Relaxed),
        )
    }

    pub fn get_window_long(&self, idx: i32) -> u64 {
        if idx == -4 {
            return self.get_wndproc();
        }
        self.window_longs.lock().get(&idx).copied().unwrap_or(0)
    }

    pub fn set_window_long(&self, idx: i32, val: u64) -> u64 {
        if idx == -4 {
            return self.set_wndproc(val);
        }
        self.window_longs.lock().insert(idx, val).unwrap_or(0)
    }

    pub fn set_size(&self, w: i32, h: i32) {
        let nw = w.max(1);
        let nh = h.max(1);
        let prev_w = self.width.swap(nw, Ordering::Relaxed);
        let prev_h = self.height.swap(nh, Ordering::Relaxed);
        if prev_w != nw || prev_h != nh {
            let lparam = ((nh as u64 & 0xFFFF) << 16) | (nw as u64 & 0xFFFF);
            self.push_msg(WM_SIZE, 0, lparam);
        }
    }

    pub fn set_cursor_pos(&self, x: i32, y: i32) {
        self.cursor_x.store(x, Ordering::Relaxed);
        self.cursor_y.store(y, Ordering::Relaxed);
    }

    pub fn push_focus_activation(&self) {
        self.push_msg(WM_ACTIVATEAPP, 1, 0);
        self.push_msg(WM_ACTIVATE, 1, 0); // WA_ACTIVE
        self.push_msg(WM_SETFOCUS, 0, 0);
    }

    pub fn inject_mouse_move(&self, x: i32, y: i32) {
        self.cursor_x.store(x, Ordering::Relaxed);
        self.cursor_y.store(y, Ordering::Relaxed);
        let kd = self.key_down.lock();
        let mut wparam = 0u64;
        if kd[0x01] {
            wparam |= 0x0001; // MK_LBUTTON
        }
        if kd[0x02] {
            wparam |= 0x0002; // MK_RBUTTON
        }
        drop(kd);
        let lparam = (((y as u32) as u64 & 0xFFFF) << 16) | ((x as u32) as u64 & 0xFFFF);
        self.push_msg(WM_MOUSEMOVE, wparam, lparam);
    }

    pub fn inject_mouse_button(&self, button: u32, down: bool, x: i32, y: i32) {
        self.cursor_x.store(x, Ordering::Relaxed);
        self.cursor_y.store(y, Ordering::Relaxed);
        let vk = match button {
            0 => 0x01, // VK_LBUTTON
            1 => 0x02, // VK_RBUTTON
            _ => 0x04, // VK_MBUTTON
        };
        self.key_down.lock()[vk] = down;
        let msg = match (button, down) {
            (0, true) => WM_LBUTTONDOWN,
            (0, false) => WM_LBUTTONUP,
            (1, true) => WM_RBUTTONDOWN,
            (1, false) => WM_RBUTTONUP,
            (_, true) => WM_MBUTTONDOWN,
            (_, false) => WM_MBUTTONUP,
        };
        let wparam = if down {
            match button {
                0 => 1,
                1 => 2,
                _ => 0x10,
            }
        } else {
            0
        };
        let lparam = (((y as u32) as u64 & 0xFFFF) << 16) | ((x as u32) as u64 & 0xFFFF);
        self.push_msg(msg, wparam, lparam);
    }

    pub fn inject_mouse_wheel(&self, delta: i32, x: i32, y: i32) {
        self.cursor_x.store(x, Ordering::Relaxed);
        self.cursor_y.store(y, Ordering::Relaxed);
        let wparam = ((delta as i16 as u16 as u64) << 16) & 0xFFFF_0000;
        let lparam = (((y as u32) as u64 & 0xFFFF) << 16) | ((x as u32) as u64 & 0xFFFF);
        self.push_msg(WM_MOUSEWHEEL, wparam, lparam);
    }

    pub fn inject_key(&self, vk: u8, down: bool) {
        self.key_down.lock()[vk as usize] = down;
        let msg = if down { WM_KEYDOWN } else { WM_KEYUP };
        let lparam = if down { 1u64 } else { 0xC000_0001u64 };
        self.push_msg(msg, vk as u64, lparam);
    }

    pub fn push_msg(&self, message: u32, wparam: u64, lparam: u64) {
        let mut q = self.msg_queue.lock();
        if q.len() >= 1024 {
            q.pop_front();
        }
        q.push_back(WinMsg {
            hwnd: self.main_hwnd,
            message,
            _pad0: 0,
            wparam,
            lparam,
            time: 0,
            pt_x: self.cursor_x.load(Ordering::Relaxed),
            pt_y: self.cursor_y.load(Ordering::Relaxed),
        });
        self.msg_cvar.notify_one();
    }

    pub fn peek_msg(&self, remove: bool) -> Option<WinMsg> {
        let mut q = self.msg_queue.lock();
        if remove {
            q.pop_front()
        } else {
            q.front().copied()
        }
    }

    pub fn get_msg_blocking(&self, timeout_ms: u32) -> Option<WinMsg> {
        let mut q = self.msg_queue.lock();
        if let Some(m) = q.pop_front() {
            return Some(m);
        }
        let _ = self.msg_cvar.wait_for(&mut q, Duration::from_millis(timeout_ms as u64));
        q.pop_front()
    }

    pub fn has_pending_msg(&self) -> bool {
        !self.msg_queue.lock().is_empty()
    }

    pub fn is_key_down(&self, vk: i32) -> i16 {
        if (0..256).contains(&vk) && self.key_down.lock()[vk as usize] {
            -32767 // 0x8001
        } else {
            0
        }
    }
}
