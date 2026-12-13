use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// XInput button bitmasks (identical to Windows `XInput.h`)
pub const XINPUT_GAMEPAD_DPAD_UP: u16 = 0x0001;
pub const XINPUT_GAMEPAD_DPAD_DOWN: u16 = 0x0002;
pub const XINPUT_GAMEPAD_DPAD_LEFT: u16 = 0x0004;
pub const XINPUT_GAMEPAD_DPAD_RIGHT: u16 = 0x0008;
pub const XINPUT_GAMEPAD_START: u16 = 0x0010;
pub const XINPUT_GAMEPAD_BACK: u16 = 0x0020;
pub const XINPUT_GAMEPAD_LEFT_THUMB: u16 = 0x0040;
pub const XINPUT_GAMEPAD_RIGHT_THUMB: u16 = 0x0080;
pub const XINPUT_GAMEPAD_LEFT_SHOULDER: u16 = 0x0100;
pub const XINPUT_GAMEPAD_RIGHT_SHOULDER: u16 = 0x0200;
pub const XINPUT_GAMEPAD_A: u16 = 0x1000;
pub const XINPUT_GAMEPAD_B: u16 = 0x2000;
pub const XINPUT_GAMEPAD_X: u16 = 0x4000;
pub const XINPUT_GAMEPAD_Y: u16 = 0x8000;

/// Lock-free atomic XInput controller #0 state driven by Android virtual Xbox gamepad + physical controllers.
pub struct XInputState {
    pub connected: AtomicBool,
    /// Packed: `buttons: u16 | (lt: u8 << 16) | (rt: u8 << 24) | (packet_num: u32 << 32)`
    packed_btn_trig_pkt: AtomicU64,
    /// Packed: `(lx: u16) | (ly: u16 << 16) | (rx: u16 << 32) | (ry: u16 << 48)`
    packed_sticks: AtomicU64,
    /// Last vibration motor speeds `(left_motor: u16) | (right_motor: u16 << 16)`
    pub vibration: AtomicU32,
}

impl XInputState {
    pub fn new() -> Self {
        Self {
            connected: AtomicBool::new(true),
            packed_btn_trig_pkt: AtomicU64::new(1u64 << 32),
            packed_sticks: AtomicU64::new(0),
            vibration: AtomicU32::new(0),
        }
    }

    /// Updates full gamepad snapshot from Android UI or physical controller.
    pub fn set_state(
        &self,
        buttons: u16,
        left_trigger: u8,
        right_trigger: u8,
        thumb_lx: i16,
        thumb_ly: i16,
        thumb_rx: i16,
        thumb_ry: i16,
    ) {
        let sticks = (thumb_lx as u16 as u64)
            | ((thumb_ly as u16 as u64) << 16)
            | ((thumb_rx as u16 as u64) << 32)
            | ((thumb_ry as u16 as u64) << 48);
        self.packed_sticks.store(sticks, Ordering::Release);

        let prev = self.packed_btn_trig_pkt.load(Ordering::Relaxed);
        let next_pkt = ((prev >> 32) as u32).wrapping_add(1).max(1);
        let word0 = (buttons as u64)
            | ((left_trigger as u64) << 16)
            | ((right_trigger as u64) << 24)
            | ((next_pkt as u64) << 32);
        self.packed_btn_trig_pkt.store(word0, Ordering::Release);
    }

    /// Writes a Windows 16-byte `XINPUT_STATE` struct to `out_ptr` for user index `user_idx`.
    /// Returns `0` (`ERROR_SUCCESS`) or `1167` (`ERROR_DEVICE_NOT_CONNECTED`).
    pub fn get_state(&self, user_idx: u32, out_ptr: u64) -> u64 {
        if user_idx != 0 || !self.connected.load(Ordering::Relaxed) {
            return 1167; // ERROR_DEVICE_NOT_CONNECTED
        }
        if out_ptr == 0 {
            return 87; // ERROR_INVALID_PARAMETER
        }
        let w0 = self.packed_btn_trig_pkt.load(Ordering::Acquire);
        let w1 = self.packed_sticks.load(Ordering::Acquire);
        let packet_num = (w0 >> 32) as u32;
        let buttons = (w0 & 0xFFFF) as u16;
        let lt = ((w0 >> 16) & 0xFF) as u8;
        let rt = ((w0 >> 24) & 0xFF) as u8;
        let lx = (w1 & 0xFFFF) as i16;
        let ly = ((w1 >> 16) & 0xFFFF) as i16;
        let rx = ((w1 >> 32) & 0xFFFF) as i16;
        let ry = ((w1 >> 48) & 0xFFFF) as i16;
        unsafe {
            *(out_ptr as *mut u32) = packet_num;
            *((out_ptr + 4) as *mut u16) = buttons;
            *((out_ptr + 6) as *mut u8) = lt;
            *((out_ptr + 7) as *mut u8) = rt;
            *((out_ptr + 8) as *mut i16) = lx;
            *((out_ptr + 10) as *mut i16) = ly;
            *((out_ptr + 12) as *mut i16) = rx;
            *((out_ptr + 14) as *mut i16) = ry;
        }
        0
    }

    /// Writes a Windows 20-byte `XINPUT_CAPABILITIES` struct for Xbox 360 gamepad #0.
    pub fn get_capabilities(&self, user_idx: u32, out_ptr: u64) -> u64 {
        if user_idx != 0 || !self.connected.load(Ordering::Relaxed) {
            return 1167;
        }
        if out_ptr == 0 {
            return 87;
        }
        unsafe {
            core::ptr::write_bytes(out_ptr as *mut u8, 0, 20);
            *(out_ptr as *mut u8) = 1; // XINPUT_DEVTYPE_GAMEPAD
            *((out_ptr + 1) as *mut u8) = 1; // XINPUT_DEVSUBTYPE_GAMEPAD
            *((out_ptr + 2) as *mut u16) = 0; // Flags
            // XINPUT_GAMEPAD supported mask at offset +4 (12 bytes)
            *((out_ptr + 4) as *mut u16) = 0xF3FF;
            *((out_ptr + 6) as *mut u8) = 0xFF;
            *((out_ptr + 7) as *mut u8) = 0xFF;
            *((out_ptr + 8) as *mut i16) = -32768;
            *((out_ptr + 10) as *mut i16) = -32768;
            *((out_ptr + 12) as *mut i16) = -32768;
            *((out_ptr + 14) as *mut i16) = -32768;
            // XINPUT_VIBRATION at offset +16 (4 bytes)
            *((out_ptr + 16) as *mut u16) = 0xFFFF;
            *((out_ptr + 18) as *mut u16) = 0xFFFF;
        }
        0
    }

    /// Writes a Windows 2-byte `XINPUT_BATTERY_INFORMATION` (wired, full).
    pub fn get_battery_info(&self, user_idx: u32, out_ptr: u64) -> u64 {
        if user_idx != 0 || !self.connected.load(Ordering::Relaxed) {
            return 1167;
        }
        if out_ptr != 0 {
            unsafe {
                *(out_ptr as *mut u8) = 1; // BATTERY_TYPE_WIRED
                *((out_ptr + 1) as *mut u8) = 3; // BATTERY_LEVEL_FULL
            }
        }
        0
    }

    /// Stores vibration motors from `XINPUT_VIBRATION*`.
    pub fn set_vibration(&self, user_idx: u32, vib_ptr: u64) -> u64 {
        if user_idx != 0 || !self.connected.load(Ordering::Relaxed) {
            return 1167;
        }
        if vib_ptr != 0 {
            let left = unsafe { *(vib_ptr as *const u16) } as u32;
            let right = unsafe { *((vib_ptr + 2) as *const u16) } as u32;
            self.vibration.store(left | (right << 16), Ordering::Relaxed);
        }
        0
    }
}
