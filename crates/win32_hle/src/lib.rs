pub mod audio;
pub mod steam;
pub mod sync;
pub mod user32;
pub mod vfs;
pub mod wasapi;
pub mod xinput;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use pe_loader::ImportSymbol;
use rejit_x64::GuestContext;

pub use audio::WasapiAudioBridge;
pub use steam::SteamHle;
pub use sync::SyncSubsystem;
pub use user32::User32State;
pub use vfs::{VirtualFs, INVALID_HANDLE_VALUE};
pub use xinput::XInputState;

/// Synthetic virtual address range reserved for host Win32 / Vulkan / Steam HLE trampolines.
pub const HOST_TRAMPOLINE_BASE: u64 = 0x7FFF_1000_0000;
pub const HOST_TRAMPOLINE_STRIDE: u64 = 16;

/// Synthetic HMODULE base for host-emulated DLLs (kernel32, vulkan-1, steam_api64, etc.)
pub const HOST_HMODULE_BASE: u64 = 0x7FFF_2000_0000;

const FAST_SLOT_CAP: usize = 8192;
const RECENT_RING_LEN: usize = 32;
const IN_FLIGHT_CAP: usize = 256;
const HEAP_MAGIC: u64 = 0x5A50_4845_4150_CAFE;
const HOST_CALL_BATCH: u64 = 256;

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

impl AlignedAtomicU64 {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

static NEXT_IN_FLIGHT_SLOT: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static TLS_IN_FLIGHT_SLOT: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    static TLS_HOST_CALL_BATCH: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn current_in_flight_idx() -> usize {
    TLS_IN_FLIGHT_SLOT.with(|c| {
        let idx = c.get();
        if idx != usize::MAX {
            idx
        } else {
            let n = NEXT_IN_FLIGHT_SLOT.fetch_add(1, Ordering::Relaxed) & (IN_FLIGHT_CAP - 1);
            c.set(n);
            n
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Vulkan,
    Wasapi,
    Win32,
}

/// Pre-decoded hot Win32/CRT opcode tag (eliminates `(&str, &str)` hashing/compare and enables
/// direct AArch64 L1 native stubs that bypass `runtime_call_guest` + `execute_guest_call_until`!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FastWin32Op {
    None = 0,
    TlsGetValue,
    TlsSetValue,
    QueryPerformanceCounter,
    QueryPerformanceFrequency,
    GetCurrentThreadId,
    GetLastError,
    SetLastError,
    GetTickCount,
    GetTickCount64,
    AcquireSrwExclusive,
    TryAcquireSrwExclusive,
    ReleaseSrwExclusive,
    AcquireSrwShared,
    TryAcquireSrwShared,
    ReleaseSrwShared,
    EnterCriticalSection,
    TryEnterCriticalSection,
    LeaveCriticalSection,
    SwitchToThread,
    PushSList,
    PopSList,
    FlushSList,
    HeapAlloc,
    HeapFree,
    HeapReAlloc,
    HeapSize,
    WaitOnAddress,
    WakeByAddressSingle,
    WakeByAddressAll,
    SetEvent,
    ResetEvent,
    ReleaseSemaphore,
    WaitForSingleObject,
    Sleep,
    Malloc,
    Calloc,
    Realloc,
    Free,
    Memcpy,
    Memmove,
    Memset,
    Strlen,
    GlobalAlloc,
    GlobalFree,
    IdentityArg0,
    ReturnOne,
    ReturnZero,
    Return50,
    MonitorFrom,
    GetKeyState,
    InitOnceBegin,
    XInputGetState,
    SetFilePointer,
    SetFilePointerEx,
    CoTaskMemAlloc,
    MapVirtualKey,
    BCryptGenRandom,
}

fn classify_fast_win32_op(eff_dll: &str, sym: &str) -> FastWin32Op {
    if eff_dll == "winmm.dll" && sym == "timeGetTime" {
        return FastWin32Op::GetTickCount;
    }
    if eff_dll == "ole32.dll" {
        return match sym {
            "CoTaskMemAlloc" => FastWin32Op::CoTaskMemAlloc,
            "CoTaskMemFree" => FastWin32Op::GlobalFree,
            _ => FastWin32Op::None,
        };
    }
    if eff_dll == "bcrypt.dll" {
        return if sym == "BCryptGenRandom" {
            FastWin32Op::BCryptGenRandom
        } else {
            FastWin32Op::None
        };
    }
    if eff_dll == "user32.dll" {
        return match sym {
            "GetDisplayConfigBufferSizes" | "QueryDisplayConfig" | "DisplayConfigGetDeviceInfo" => {
                FastWin32Op::Return50
            }
            "MonitorFromWindow" | "MonitorFromPoint" | "MonitorFromRect" => {
                FastWin32Op::MonitorFrom
            }
            "IsWindow" | "IsWindowVisible" => FastWin32Op::ReturnOne,
            "GetKeyState" | "GetAsyncKeyState" => FastWin32Op::GetKeyState,
            "GetMessageExtraInfo" => FastWin32Op::ReturnZero,
            "MapVirtualKeyW" | "MapVirtualKeyA" | "MapVirtualKeyExW" | "MapVirtualKeyExA" => {
                FastWin32Op::MapVirtualKey
            }
            _ => FastWin32Op::None,
        };
    }
    if matches!(eff_dll, "xinput1_3.dll" | "xinput1_4.dll" | "xinput9_1_0.dll") {
        if sym == "XInputGetState" || (eff_dll != "xinput9_1_0.dll" && sym == "#100") {
            return FastWin32Op::XInputGetState;
        }
        return FastWin32Op::None;
    }
    if eff_dll == "msvcrt.dll" {
        return match sym {
            "malloc" => FastWin32Op::Malloc,
            "calloc" => FastWin32Op::Calloc,
            "realloc" => FastWin32Op::Realloc,
            "free" => FastWin32Op::Free,
            "memcpy" => FastWin32Op::Memcpy,
            "memmove" => FastWin32Op::Memmove,
            "memset" => FastWin32Op::Memset,
            "strlen" => FastWin32Op::Strlen,
            _ => FastWin32Op::None,
        };
    }
    if eff_dll != "kernel32.dll" && eff_dll != "ntdll.dll" {
        return FastWin32Op::None;
    }
    match sym {
        "TlsGetValue" | "FlsGetValue" | "FlsGetValue2" => FastWin32Op::TlsGetValue,
        "TlsSetValue" | "FlsSetValue" => FastWin32Op::TlsSetValue,
        "QueryPerformanceCounter" => FastWin32Op::QueryPerformanceCounter,
        "QueryPerformanceFrequency" => FastWin32Op::QueryPerformanceFrequency,
        "GetCurrentThreadId" => FastWin32Op::GetCurrentThreadId,
        "GetLastError" => FastWin32Op::GetLastError,
        "SetLastError" => FastWin32Op::SetLastError,
        "GetTickCount" => FastWin32Op::GetTickCount,
        "GetTickCount64" => FastWin32Op::GetTickCount64,
        "AcquireSRWLockExclusive" | "RtlAcquireSRWLockExclusive" => FastWin32Op::AcquireSrwExclusive,
        "TryAcquireSRWLockExclusive" | "RtlTryAcquireSRWLockExclusive" => FastWin32Op::TryAcquireSrwExclusive,
        "ReleaseSRWLockExclusive" | "RtlReleaseSRWLockExclusive" => FastWin32Op::ReleaseSrwExclusive,
        "AcquireSRWLockShared" | "RtlAcquireSRWLockShared" => FastWin32Op::AcquireSrwShared,
        "TryAcquireSRWLockShared" | "RtlTryAcquireSRWLockShared" => FastWin32Op::TryAcquireSrwShared,
        "ReleaseSRWLockShared" | "RtlReleaseSRWLockShared" => FastWin32Op::ReleaseSrwShared,
        "EnterCriticalSection" | "RtlEnterCriticalSection" => FastWin32Op::EnterCriticalSection,
        "TryEnterCriticalSection" | "RtlTryEnterCriticalSection" => FastWin32Op::TryEnterCriticalSection,
        "LeaveCriticalSection" | "RtlLeaveCriticalSection" => FastWin32Op::LeaveCriticalSection,
        "InterlockedPushEntrySList" | "RtlInterlockedPushEntrySList" => FastWin32Op::PushSList,
        "InterlockedPopEntrySList" | "RtlInterlockedPopEntrySList" => FastWin32Op::PopSList,
        "InterlockedFlushSList" | "RtlInterlockedFlushSList" => FastWin32Op::FlushSList,
        "SwitchToThread" => FastWin32Op::SwitchToThread,
        "HeapAlloc" | "RtlAllocateHeap" => FastWin32Op::HeapAlloc,
        "HeapFree" | "RtlFreeHeap" => FastWin32Op::HeapFree,
        "HeapReAlloc" | "RtlReAllocateHeap" => FastWin32Op::HeapReAlloc,
        "HeapSize" | "RtlSizeHeap" => FastWin32Op::HeapSize,
        "GlobalAlloc" | "LocalAlloc" => FastWin32Op::GlobalAlloc,
        "GlobalFree" | "LocalFree" => FastWin32Op::GlobalFree,
        "GlobalLock" | "EncodePointer" | "DecodePointer" => FastWin32Op::IdentityArg0,
        "GlobalUnlock" => FastWin32Op::ReturnOne,
        "InitOnceBeginInitialize" => FastWin32Op::InitOnceBegin,
        "SetFilePointer" => FastWin32Op::SetFilePointer,
        "SetFilePointerEx" => FastWin32Op::SetFilePointerEx,
        "WaitOnAddress" => FastWin32Op::WaitOnAddress,
        "WakeByAddressSingle" => FastWin32Op::WakeByAddressSingle,
        "WakeByAddressAll" => FastWin32Op::WakeByAddressAll,
        "SetEvent" => FastWin32Op::SetEvent,
        "ResetEvent" => FastWin32Op::ResetEvent,
        "ReleaseSemaphore" => FastWin32Op::ReleaseSemaphore,
        "WaitForSingleObject" | "WaitForSingleObjectEx" => FastWin32Op::WaitForSingleObject,
        "Sleep" | "SleepEx" => FastWin32Op::Sleep,
        _ => FastWin32Op::None,
    }
}

/// Returns a direct `extern "C" fn(*const Win32Runtime, *mut GuestContext) -> u64` handler pointer
/// for any `FastWin32Op`, enabling direct AArch64 L1 BLR dispatch with zero Rust loop overhead.
pub fn fast_win32_handler_ptr(op: FastWin32Op) -> Option<u64> {
    macro_rules! fn_ptr {
        ($f:ident) => {
            Some($f as extern "C" fn(*const Win32Runtime, *mut GuestContext) -> u64 as usize as u64)
        };
    }
    extern "C" fn h_tls_get(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.tls_get(0, (*ctx).regs[1] as u32) }
    }
    extern "C" fn h_tls_set(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.tls_set(0, (*ctx).regs[1] as u32, (*ctx).regs[2]); }
        1
    }
    extern "C" fn h_qpc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let a0 = unsafe { (*ctx).regs[1] };
        if a0 != 0 {
            unsafe { *(a0 as *mut i64) = (*rt).sync.qpc_counter() };
        }
        1
    }
    extern "C" fn h_qpf(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let a0 = unsafe { (*ctx).regs[1] };
        if a0 != 0 {
            unsafe { *(a0 as *mut i64) = (*rt).sync.qpc_frequency() };
        }
        1
    }
    extern "C" fn h_get_tid(_rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        current_tid()
    }
    extern "C" fn h_get_err(rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).get_last_error() as u64 }
    }
    extern "C" fn h_set_err(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).set_last_error((*ctx).regs[1] as u32) };
        0
    }
    extern "C" fn h_tick32(rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.tick_count64() & 0xFFFF_FFFF }
    }
    extern "C" fn h_tick64(rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.tick_count64() }
    }
    extern "C" fn h_acq_srw_excl(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.acquire_srw_exclusive((*ctx).regs[1]) };
        0
    }
    extern "C" fn h_try_srw_excl(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        u64::from(unsafe { (*rt).sync.try_acquire_srw_exclusive((*ctx).regs[1]) })
    }
    extern "C" fn h_rel_srw_excl(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.release_srw_exclusive((*ctx).regs[1]) };
        0
    }
    extern "C" fn h_acq_srw_sh(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.acquire_srw_shared((*ctx).regs[1]) };
        0
    }
    extern "C" fn h_try_srw_sh(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        u64::from(unsafe { (*rt).sync.try_acquire_srw_shared((*ctx).regs[1]) })
    }
    extern "C" fn h_rel_srw_sh(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.release_srw_shared((*ctx).regs[1]) };
        0
    }
    extern "C" fn h_enter_cs(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.enter_critical_section((*ctx).regs[1], current_tid()) };
        0
    }
    extern "C" fn h_try_enter_cs(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        u64::from(unsafe { (*rt).sync.try_enter_critical_section((*ctx).regs[1], current_tid()) })
    }
    extern "C" fn h_leave_cs(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.leave_critical_section((*ctx).regs[1], current_tid()) };
        0
    }
    extern "C" fn h_switch_thread(_rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        std::thread::yield_now();
        1
    }
    extern "C" fn h_heap_alloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_alloc((*ctx).regs[8] as usize, ((*ctx).regs[2] & 8) != 0) }
    }
    extern "C" fn h_heap_free(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        u64::from(unsafe { (*rt).heap_free((*ctx).regs[8]) })
    }
    extern "C" fn h_heap_realloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_realloc((*ctx).regs[8], (*ctx).regs[9] as usize, ((*ctx).regs[2] & 8) != 0) }
    }
    extern "C" fn h_heap_size(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_size((*ctx).regs[8]) as u64 }
    }
    extern "C" fn h_wait_addr(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let c = unsafe { &*ctx };
        let ok = rt.sync.wait_on_address(c.regs[1], c.regs[2], c.regs[8] as usize, c.regs[9] as u32);
        rt.set_last_error(if ok { 0 } else { 1460 });
        u64::from(ok)
    }
    extern "C" fn h_wake_one(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.wake_by_address((*ctx).regs[1], false) };
        0
    }
    extern "C" fn h_wake_all(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).sync.wake_by_address((*ctx).regs[1], true) };
        0
    }
    extern "C" fn h_set_event(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        u64::from(unsafe { (*rt).sync.set_event((*ctx).regs[1]) })
    }
    extern "C" fn h_reset_event(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        u64::from(unsafe { (*rt).sync.reset_event((*ctx).regs[1]) })
    }
    extern "C" fn h_rel_sem(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        if let Some(prev) = unsafe { (*rt).sync.release_semaphore(c.regs[1], c.regs[2] as i32) } {
            if c.regs[8] != 0 {
                unsafe { *(c.regs[8] as *mut i32) = prev };
            }
            1
        } else {
            0
        }
    }
    extern "C" fn h_wait_single(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        unsafe { (*rt).sync.wait_single_tid(c.regs[1], c.regs[2] as u32, current_tid()) as u64 }
    }
    extern "C" fn h_push(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let a0 = unsafe { (*ctx).regs[1] };
        let a1 = unsafe { (*ctx).regs[2] };
        if a0 != 0 && a1 != 0 {
            let _g = rt.sync.slist_lock(a0);
            let old_head = unsafe { *(a0 as *const u64) };
            unsafe {
                *(a1 as *mut u64) = old_head;
                *(a0 as *mut u64) = a1;
                let depth = *((a0 + 8) as *const u16);
                *((a0 + 8) as *mut u16) = depth.wrapping_add(1);
            }
            old_head
        } else {
            0
        }
    }
    extern "C" fn h_pop(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let a0 = unsafe { (*ctx).regs[1] };
        if a0 != 0 {
            let _g = rt.sync.slist_lock(a0);
            let head = unsafe { *(a0 as *const u64) };
            if head != 0 {
                let next = unsafe { *(head as *const u64) };
                unsafe {
                    *(a0 as *mut u64) = next;
                    let depth = *((a0 + 8) as *const u16);
                    *((a0 + 8) as *mut u16) = depth.saturating_sub(1);
                }
            }
            head
        } else {
            0
        }
    }
    extern "C" fn h_flush(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let a0 = unsafe { (*ctx).regs[1] };
        if a0 != 0 {
            let _g = rt.sync.slist_lock(a0);
            let head = unsafe { *(a0 as *const u64) };
            unsafe {
                *(a0 as *mut u64) = 0;
                *((a0 + 8) as *mut u16) = 0;
            }
            head
        } else {
            0
        }
    }
    extern "C" fn h_sleep(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let ms = unsafe { (*ctx).regs[1] };
        if ms == 0 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(ms.min(5000)));
        }
        0
    }
    extern "C" fn h_malloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_alloc((*ctx).regs[1] as usize, false) }
    }
    extern "C" fn h_calloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        unsafe { (*rt).heap_alloc((c.regs[1] as usize).saturating_mul(c.regs[2] as usize), true) }
    }
    extern "C" fn h_realloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        unsafe { (*rt).heap_realloc(c.regs[1], c.regs[2] as usize, false) }
    }
    extern "C" fn h_free(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_free((*ctx).regs[1]) };
        0
    }
    extern "C" fn h_memcpy(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        let (dst, src, len) = (c.regs[1], c.regs[2], c.regs[8] as usize);
        if dst != 0 && src != 0 && len > 0 {
            unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, len) };
        }
        dst
    }
    extern "C" fn h_memmove(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        let (dst, src, len) = (c.regs[1], c.regs[2], c.regs[8] as usize);
        if dst != 0 && src != 0 && len > 0 {
            unsafe { core::ptr::copy(src as *const u8, dst as *mut u8, len) };
        }
        dst
    }
    extern "C" fn h_memset(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        let (dst, val, len) = (c.regs[1], c.regs[2] as u8, c.regs[8] as usize);
        if dst != 0 && len > 0 {
            unsafe { core::ptr::write_bytes(dst as *mut u8, val, len) };
        }
        dst
    }
    extern "C" fn h_strlen(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        read_cstr(unsafe { (*ctx).regs[1] }).len() as u64
    }
    extern "C" fn h_global_alloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        unsafe { (*rt).heap_alloc(c.regs[2] as usize, (c.regs[1] & 0x40) != 0) }
    }
    extern "C" fn h_global_free(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_free((*ctx).regs[1]) };
        0
    }
    extern "C" fn h_identity_arg0(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*ctx).regs[1] }
    }
    extern "C" fn h_ret_one(_rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        1
    }
    extern "C" fn h_ret_zero(_rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        0
    }
    extern "C" fn h_ret_50(_rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        50
    }
    extern "C" fn h_monitor_from(_rt: *const Win32Runtime, _ctx: *mut GuestContext) -> u64 {
        0x0001_0002
    }
    extern "C" fn h_get_key_state(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).user32.is_key_down((*ctx).regs[1] as i32) as u16 as u64 }
    }
    extern "C" fn h_init_once_begin(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let c = unsafe { &*ctx };
        let (ok, pending, ctx_val) = rt.sync.init_once_begin(c.regs[1], c.regs[2] as u32);
        if c.regs[8] != 0 {
            unsafe { *(c.regs[8] as *mut u32) = u32::from(pending) };
        }
        if c.regs[9] != 0 && ok && !pending {
            unsafe { *(c.regs[9] as *mut u64) = ctx_val };
        }
        u64::from(ok)
    }
    extern "C" fn h_xinput_get_state(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        unsafe { (*rt).xinput.get_state(c.regs[1] as u32, c.regs[2]) }
    }
    extern "C" fn h_set_file_ptr(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let c = unsafe { &*ctx };
        let (a0, a1, a2, a3) = (c.regs[1], c.regs[2], c.regs[8], c.regs[9]);
        let hi = if a2 != 0 { unsafe { *(a2 as *const i32) as i64 } } else { 0 };
        let dist = if a2 == 0 && a3 as u32 != 0 {
            a1 as i32 as i64
        } else {
            (hi << 32) | (a1 as u32 as i64)
        };
        match rt.vfs.seek_file(a0, dist, a3 as u32) {
            Ok(pos) => {
                if a2 != 0 {
                    unsafe { *(a2 as *mut i32) = (pos >> 32) as i32 };
                }
                if pos as u32 == u32::MAX {
                    rt.set_last_error(0);
                }
                pos & 0xFFFF_FFFF
            }
            Err(e) => {
                rt.set_last_error(e);
                u32::MAX as u64
            }
        }
    }
    extern "C" fn h_set_file_ptr_ex(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let rt = unsafe { &*rt };
        let c = unsafe { &*ctx };
        match rt.vfs.seek_file(c.regs[1], c.regs[2] as i64, c.regs[9] as u32) {
            Ok(pos) => {
                if c.regs[8] != 0 {
                    unsafe { *(c.regs[8] as *mut i64) = pos as i64 };
                }
                1
            }
            Err(e) => {
                rt.set_last_error(e);
                0
            }
        }
    }
    extern "C" fn h_cotask_alloc(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        unsafe { (*rt).heap_alloc((*ctx).regs[1] as usize, true) }
    }
    extern "C" fn h_map_vk(_rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        let code = c.regs[1] as u32;
        let map_type = c.regs[2] as u32;
        match map_type {
            2 => code as u64,
            0 => match code {
                0x1B => 0x01,
                0x0D => 0x1C,
                0x20 => 0x39,
                0x57 => 0x11,
                0x41 => 0x1E,
                0x53 => 0x1F,
                0x44 => 0x20,
                0x45 => 0x12,
                0x09 => 0x0F,
                0x10 => 0x2A,
                0x11 => 0x1D,
                _ => code as u64,
            },
            _ => code as u64,
        }
    }
    extern "C" fn h_bcrypt_gen_random(rt: *const Win32Runtime, ctx: *mut GuestContext) -> u64 {
        let c = unsafe { &*ctx };
        let dst_ptr = c.regs[2];
        let len = c.regs[8] as usize;
        if dst_ptr != 0 && len > 0 {
            let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr as *mut u8, len) };
            let mut seed = unsafe { (*rt).sync.qpc_counter() as u64 } ^ 0x9E37_79B9_7F4A_7C15;
            for b in dst.iter_mut() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = (seed & 0xFF) as u8;
            }
        }
        0
    }

    match op {
        FastWin32Op::None => None,
        FastWin32Op::TlsGetValue => fn_ptr!(h_tls_get),
        FastWin32Op::TlsSetValue => fn_ptr!(h_tls_set),
        FastWin32Op::QueryPerformanceCounter => fn_ptr!(h_qpc),
        FastWin32Op::QueryPerformanceFrequency => fn_ptr!(h_qpf),
        FastWin32Op::GetCurrentThreadId => fn_ptr!(h_get_tid),
        FastWin32Op::GetLastError => fn_ptr!(h_get_err),
        FastWin32Op::SetLastError => fn_ptr!(h_set_err),
        FastWin32Op::GetTickCount => fn_ptr!(h_tick32),
        FastWin32Op::GetTickCount64 => fn_ptr!(h_tick64),
        FastWin32Op::AcquireSrwExclusive => fn_ptr!(h_acq_srw_excl),
        FastWin32Op::TryAcquireSrwExclusive => fn_ptr!(h_try_srw_excl),
        FastWin32Op::ReleaseSrwExclusive => fn_ptr!(h_rel_srw_excl),
        FastWin32Op::AcquireSrwShared => fn_ptr!(h_acq_srw_sh),
        FastWin32Op::TryAcquireSrwShared => fn_ptr!(h_try_srw_sh),
        FastWin32Op::ReleaseSrwShared => fn_ptr!(h_rel_srw_sh),
        FastWin32Op::EnterCriticalSection => fn_ptr!(h_enter_cs),
        FastWin32Op::TryEnterCriticalSection => fn_ptr!(h_try_enter_cs),
        FastWin32Op::LeaveCriticalSection => fn_ptr!(h_leave_cs),
        FastWin32Op::SwitchToThread => fn_ptr!(h_switch_thread),
        FastWin32Op::HeapAlloc => fn_ptr!(h_heap_alloc),
        FastWin32Op::HeapFree => fn_ptr!(h_heap_free),
        FastWin32Op::HeapReAlloc => fn_ptr!(h_heap_realloc),
        FastWin32Op::HeapSize => fn_ptr!(h_heap_size),
        FastWin32Op::WaitOnAddress => fn_ptr!(h_wait_addr),
        FastWin32Op::WakeByAddressSingle => fn_ptr!(h_wake_one),
        FastWin32Op::WakeByAddressAll => fn_ptr!(h_wake_all),
        FastWin32Op::SetEvent => fn_ptr!(h_set_event),
        FastWin32Op::ResetEvent => fn_ptr!(h_reset_event),
        FastWin32Op::ReleaseSemaphore => fn_ptr!(h_rel_sem),
        FastWin32Op::WaitForSingleObject => fn_ptr!(h_wait_single),
        FastWin32Op::PushSList => fn_ptr!(h_push),
        FastWin32Op::PopSList => fn_ptr!(h_pop),
        FastWin32Op::FlushSList => fn_ptr!(h_flush),
        FastWin32Op::Sleep => fn_ptr!(h_sleep),
        FastWin32Op::Malloc => fn_ptr!(h_malloc),
        FastWin32Op::Calloc => fn_ptr!(h_calloc),
        FastWin32Op::Realloc => fn_ptr!(h_realloc),
        FastWin32Op::Free => fn_ptr!(h_free),
        FastWin32Op::Memcpy => fn_ptr!(h_memcpy),
        FastWin32Op::Memmove => fn_ptr!(h_memmove),
        FastWin32Op::Memset => fn_ptr!(h_memset),
        FastWin32Op::Strlen => fn_ptr!(h_strlen),
        FastWin32Op::GlobalAlloc => fn_ptr!(h_global_alloc),
        FastWin32Op::GlobalFree => fn_ptr!(h_global_free),
        FastWin32Op::IdentityArg0 => fn_ptr!(h_identity_arg0),
        FastWin32Op::ReturnOne => fn_ptr!(h_ret_one),
        FastWin32Op::ReturnZero => fn_ptr!(h_ret_zero),
        FastWin32Op::Return50 => fn_ptr!(h_ret_50),
        FastWin32Op::MonitorFrom => fn_ptr!(h_monitor_from),
        FastWin32Op::GetKeyState => fn_ptr!(h_get_key_state),
        FastWin32Op::InitOnceBegin => fn_ptr!(h_init_once_begin),
        FastWin32Op::XInputGetState => fn_ptr!(h_xinput_get_state),
        FastWin32Op::SetFilePointer => fn_ptr!(h_set_file_ptr),
        FastWin32Op::SetFilePointerEx => fn_ptr!(h_set_file_ptr_ex),
        FastWin32Op::CoTaskMemAlloc => fn_ptr!(h_cotask_alloc),
        FastWin32Op::MapVirtualKey => fn_ptr!(h_map_vk),
        FastWin32Op::BCryptGenRandom => fn_ptr!(h_bcrypt_gen_random),
    }
}

#[derive(Debug, Clone)]
pub struct HostImportSlot {
    pub id: u32,
    pub dll: String,
    pub eff_dll: String,
    pub symbol: String,
    pub synthetic_va: u64,
    pub kind: SlotKind,
    pub fast_op: FastWin32Op,
}

/// Callbacks supplied by `zpruntime` for dynamic PE loading, Vulkan dispatch, guest threads, and Android logging.
pub trait HostDelegate: Send + Sync {
    fn log_line(&self, msg: &str);
    fn main_exe_base(&self) -> u64;
    fn load_guest_dll(&self, dll_name: &str) -> Option<u64>;
    fn find_guest_dll(&self, dll_name: &str) -> Option<u64>;
    fn resolve_guest_export(&self, hmod: u64, sym: &ImportSymbol) -> Option<u64>;
    fn module_name_for_base(&self, hmod: u64) -> Option<String>;
    fn module_base_for_pc(&self, pc: u64) -> Option<u64>;
    fn lookup_runtime_function(&self, pc: u64) -> Option<(u64, pe_loader::RuntimeFunction, u64)>;
    fn raise_exception(&self, ctx: &mut GuestContext, code: u32, flags: u32, num_args: u32, args_ptr: u64);
    fn rtl_unwind_ex(
        &self,
        ctx: &mut GuestContext,
        target_frame: u64,
        target_ip: u64,
        ex_record: u64,
        ret_val: u64,
        orig_ctx: u64,
        hist_table: u64,
    );
    fn rtl_virtual_unwind(
        &self,
        handler_type: u32,
        image_base: u64,
        control_pc: u64,
        fn_entry: u64,
        context_rec: u64,
        handler_data_out: u64,
        establisher_out: u64,
    ) -> u64;
    fn spawn_guest_thread(&self, start_addr: u64, param: u64, stack_size: usize, suspended: bool) -> (u64, u32);
    fn resume_guest_thread(&self, handle: u64) -> u32;
    fn thread_settings(&self,_handle:u64,_name:Option<String>,_priority:Option<i32>)->i32{0}
    fn call_guest_callback(&self, ctx: &mut GuestContext, fn_va: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64;
    fn dispatch_vulkan(&self, slot_id: u32, fn_name: &str, ctx: &mut GuestContext) -> Option<u64>;
    fn on_fast_win32_slot(&self, _synthetic_va: u64, _handler_fn: u64) {}
    fn on_thread_exit(&self, ctx: &mut GuestContext, code: u32);
    fn on_process_exit(&self, code: u32);
}

thread_local! {
    static TLS_LAST_ERROR: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static CACHED_TID: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(not(target_os = "android"))]
static NEXT_FALLBACK_TID: AtomicU64 = AtomicU64::new(100);

#[cfg(unix)]
fn win_protect_to_posix(protect: u32) -> libc::c_int {
    let base = protect & 0xFF;
    if (protect & 0x100) != 0 {
        return libc::PROT_NONE; // PAGE_GUARD
    }
    match base {
        0x01 => libc::PROT_NONE,                              // PAGE_NOACCESS
        0x02 | 0x20 => libc::PROT_READ,                       // PAGE_READONLY | PAGE_EXECUTE_READ
        0x04 | 0x08 | 0x40 | 0x80 => libc::PROT_READ | libc::PROT_WRITE,
        _ => libc::PROT_READ | libc::PROT_WRITE,
    }
}

enum VmBacking {
    #[cfg(unix)]
    Mmap { ptr: *mut libc::c_void, len: usize },
    #[cfg(not(unix))]
    Vec(#[allow(dead_code)] Vec<u8>),
}

unsafe impl Send for VmBacking {}
unsafe impl Sync for VmBacking {}

impl Drop for VmBacking {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let VmBacking::Mmap { ptr, len } = *self;
            if !ptr.is_null() && len > 0 {
                unsafe { libc::munmap(ptr, len) };
            }
        }
    }
}

struct VirtualAllocRegion {
    base: u64,
    size: usize,
    committed_bytes: usize,
    protect: u32,
    caller_va: u64,
    runs: Vec<(usize, u32)>, // (offset, protection), zero means reserved
    _backing: VmBacking,
}

impl VirtualAllocRegion {
    fn range(&self, addr: u64, size: usize) -> Option<(usize, usize)> {
        let off = addr.checked_sub(self.base)? as usize;
        let end = off.checked_add(size.max(1))?.checked_add(4095)? & !4095;
        (end <= self.size).then_some((off & !4095, end))
    }

    fn run(&self, offset: usize) -> (u32, usize) {
        let i = self.runs.partition_point(|r| r.0 <= offset);
        (self.runs[i - 1].1, self.runs.get(i).map_or(self.size, |r| r.0))
    }

    // A logical Win32 page is always 4 KiB. Only complete host pages can be
    // discarded. Partial edges need the union of permissions of live siblings.
    #[cfg(any(unix,test))]
    fn host_ranges(&self, start: usize, end: usize, page: usize,
                   change: Option<u32>, mut apply: impl FnMut(usize, usize, usize, usize, u32) -> bool) -> bool {
        let mut pos = start;
        while pos < end {
            let lo = pos & !(page-1);
            let aligned_end = end & !(page-1);
            let hi = if lo==pos && aligned_end>lo {aligned_end} else {lo+page};
            let stop = end.min(hi);
            let mut merged = 0;
            let mut i = lo;
            while i < hi.min(self.size) {
                let (old, next) = self.run(i);
                let access = if i>=pos && i<stop {change.unwrap_or(old)} else {old};
                // Track Windows access bits by category, not by OR-ing PAGE_* values.
                if access & 0x100 == 0 {
                    merged |= match access & 255 {
                        0 | 1 => 0, 2 | 0x20 => 1, _ => 3,
                    };
                }
                i = if i < pos {next.min(pos)} else if i < stop {next.min(stop)} else {next};
            }
            if !apply(lo,hi,pos,stop,merged) { return false; }
            pos=stop;
        }
        true
    }

    #[cfg(unix)]
    fn host_change(&self, start: usize, end: usize, change: Option<u32>, discard: bool) -> bool {
        static PAGE: OnceLock<usize> = OnceLock::new();
        let page=*PAGE.get_or_init(|| unsafe {libc::sysconf(libc::_SC_PAGESIZE) as usize});
        if !page.is_power_of_two() || page<4096 { return false; }
        self.host_ranges(start,end,page,change,|lo,hi,first,last,access| unsafe {
            let ptr=(self.base+lo as u64) as *mut libc::c_void;
            let prot = match access {0=>libc::PROT_NONE,1=>libc::PROT_READ,_=>libc::PROT_READ|libc::PROT_WRITE};
            if discard {
                if first==lo && last==hi.min(self.size) {
                    if libc::madvise(ptr,hi-lo,libc::MADV_DONTNEED)!=0 {return false;}
                    if change.is_none() {return true;}
                } else {
                    if libc::mprotect(ptr,hi-lo,libc::PROT_READ|libc::PROT_WRITE)!=0 {return false;}
                    core::ptr::write_bytes(ptr.cast::<u8>().add(first-lo),0,last-first);
                }
            }
            libc::mprotect(ptr,hi-lo,prot)==0
        })
    }

    fn update(&mut self, start: usize, end: usize, prot: u32, total: &AtomicU64) -> isize {
        let (first, limit) = self.run(start);
        if first == prot && end <= limit { return 0; }
        let mut pos = start;
        let mut old = 0;
        while pos < end {
            let (p, next) = self.run(pos);
            if p != 0 { old += next.min(end) - pos; }
            pos = next;
        }
        let tail = (end < self.size).then(|| self.run(end).0);
        let i = self.runs.partition_point(|r| r.0 < start);
        let j = self.runs.partition_point(|r| r.0 <= end);
        self.runs.drain(i..j);
        if let Some(p) = tail.filter(|&p| p != prot) { self.runs.insert(i, (end, p)); }
        if i == 0 || self.runs[i - 1].1 != prot { self.runs.insert(i, (start, prot)); }
        if prot == 0 {
            self.committed_bytes -= old;
            total.fetch_sub(old as u64, Ordering::Relaxed);
            -(old as isize)
        } else {
            let added = end - start - old;
            self.committed_bytes += added;
            total.fetch_add(added as u64, Ordering::Relaxed);
            added as isize
        }
    }
}

struct ThreadpoolWork {
    callback: u64,
    context: u64,
}

struct ThreadpoolTimer {
    _callback: u64,
    _context: u64,
}

/// Complete Win32 HLE execution environment tailored to ZERO PARADES.
pub struct Win32Runtime {
    pub vfs: VirtualFs,
    pub sync: Arc<SyncSubsystem>,
    pub audio: WasapiAudioBridge,
    pub wasapi: wasapi::WasapiComHost,
    pub steam: Mutex<SteamHle>,
    pub user32: User32State,
    pub xinput: XInputState,
    pub command_line_a: Vec<u8>,
    pub command_line_w: Vec<u16>,
    pub env_block_w: Vec<u16>,
    delegate: OnceLock<Arc<dyn HostDelegate>>,
    last_error: AtomicU32,
    wsa_last_error: AtomicU32,
    next_slot_id: AtomicU64,
    next_host_hmod: AtomicU64,
    host_dll_handles: Mutex<HashMap<String, u64>>,
    host_dll_names: Mutex<HashMap<u64, String>>,
    slots_by_key: Mutex<HashMap<(String, String), u64>>,
    /// Lock-free O(1) slot dispatch table indexed by `(va - HOST_TRAMPOLINE_BASE) / STRIDE`.
    fast_slots: Box<[AtomicPtr<HostImportSlot>]>,
    /// Per-slot slow-path Win32 hit counters (only incremented on non-L1 Win32 calls for live profiling).
    slot_slow_hits: Box<[AtomicU64]>,
    pub profiling: bool,
    /// Owns all allocated `HostImportSlot` boxes (pointers remain stable for runtime lifetime).
    slot_storage: Mutex<Vec<Box<HostImportSlot>>>,
    /// Overflow slot map if > 8192 host imports are ever registered.
    overflow_slots: Mutex<HashMap<u64, HostImportSlot>>,
    vm_regions: Mutex<BTreeMap<u64, VirtualAllocRegion>>,
    /// Per-`caller_va` cumulative `(committed_bytes, commit_calls)` for diagnosing large pool owners.
    vm_commit_callers: Mutex<HashMap<u64, (u64, u32)>>,
    /// Held for read during background `MADV_POPULATE_READ` and for write right before `munmap` on `MEM_RELEASE`.
    vm_prefault_gate: RwLock<()>,
    heap_live_bytes: AtomicU64,
    heap_peak_bytes: AtomicU64,
    vm_committed_bytes: AtomicU64,
    vm_decommit_bytes: AtomicU64,
    vm_reset_bytes: AtomicU64,
    vm_release_bytes: AtomicU64,
    tp_works: Mutex<HashMap<u64, ThreadpoolWork>>,
    tp_timers: Mutex<HashMap<u64, ThreadpoolTimer>>,
    next_tp_handle: AtomicU64,
    unimpl_log_count: Mutex<HashMap<String, usize>>,
    /// Zero-allocation lock-free per-thread in-flight slot (64B padded against false sharing): `(tid << 24) | (slot_id + 1)`, 0 = idle.
    in_flight_slots: [AlignedAtomicU64; IN_FLIGHT_CAP],
    /// Count of BNK_VO_* voice bank opens logged (suppress spam after first 10).
    vo_bank_log_count: AtomicU32,
    /// Zero-allocation lock-free recent host call ring: `(slot_id << 32) | (call_num & 0xFFFF_FFFF)`.
    recent_ring_idx: AtomicU64,
    recent_ring: [AtomicU64; RECENT_RING_LEN],
    pub total_host_calls: AtomicU64,
}

impl Win32Runtime {
    pub fn new(game_dir: PathBuf, save_dir: PathBuf, temp_dir: PathBuf, width: i32, height: i32) -> Self {
        Self::with_unity_args(game_dir, save_dir, temp_dir, width, height, "")
    }

    pub fn with_unity_args(game_dir: PathBuf, save_dir: PathBuf, temp_dir: PathBuf,
        width: i32, height: i32, args: &str) -> Self {
        let steam = SteamHle::new(&save_dir, "english");
        let cmd = format!(
            "\"C:\\Game\\ZeroParades.exe\" -force-vulkan -screen-width {} -screen-height {} -screen-fullscreen 1{args}",
            width, height
        );
        let mut command_line_a = cmd.as_bytes().to_vec();
        command_line_a.push(0);
        let mut command_line_w: Vec<u16> = cmd.encode_utf16().collect();
        command_line_w.push(0);

        let env_str = "SYSTEMROOT=C:\\Windows\0USERPROFILE=C:\\Users\\Player\0LOCALAPPDATA=C:\\Users\\Player\\AppData\\Local\0APPDATA=C:\\Users\\Player\\AppData\\Roaming\0TEMP=C:\\Temp\0TMP=C:\\Temp\0";
        let mut env_block_w: Vec<u16> = env_str.encode_utf16().collect();
        env_block_w.push(0);

        let mut fast_vec = Vec::with_capacity(FAST_SLOT_CAP);
        fast_vec.resize_with(FAST_SLOT_CAP, || AtomicPtr::new(core::ptr::null_mut()));
        let mut slow_hits = Vec::with_capacity(FAST_SLOT_CAP);
        slow_hits.resize_with(FAST_SLOT_CAP, || AtomicU64::new(0));

        Self {
            vfs: VirtualFs::new(game_dir, save_dir, temp_dir),
            sync: Arc::new(SyncSubsystem::new()),
            audio: WasapiAudioBridge::new(48000, 2),
            wasapi: wasapi::WasapiComHost::new(),
            steam: Mutex::new(steam),
            user32: User32State::new(width, height),
            xinput: XInputState::new(),
            command_line_a,
            command_line_w,
            env_block_w,
            delegate: OnceLock::new(),
            last_error: AtomicU32::new(0),
            wsa_last_error: AtomicU32::new(0),
            next_slot_id: AtomicU64::new(0),
            next_host_hmod: AtomicU64::new(1),
            host_dll_handles: Mutex::new(HashMap::new()),
            host_dll_names: Mutex::new(HashMap::new()),
            slots_by_key: Mutex::new(HashMap::new()),
            fast_slots: fast_vec.into_boxed_slice(),
            slot_slow_hits: slow_hits.into_boxed_slice(),
            profiling: false,
            slot_storage: Mutex::new(Vec::with_capacity(1024)),
            overflow_slots: Mutex::new(HashMap::new()),
            vm_regions: Mutex::new(BTreeMap::new()),
            vm_commit_callers: Mutex::new(HashMap::new()),
            vm_prefault_gate: RwLock::new(()),
            heap_live_bytes: AtomicU64::new(0),
            heap_peak_bytes: AtomicU64::new(0),
            vm_committed_bytes: AtomicU64::new(0),
            vm_decommit_bytes: AtomicU64::new(0),
            vm_reset_bytes: AtomicU64::new(0),
            vm_release_bytes: AtomicU64::new(0),
            tp_works: Mutex::new(HashMap::new()),
            tp_timers: Mutex::new(HashMap::new()),
            next_tp_handle: AtomicU64::new(0x70000),
            unimpl_log_count: Mutex::new(HashMap::new()),
            in_flight_slots: [const { AlignedAtomicU64::new(0) }; IN_FLIGHT_CAP],
            vo_bank_log_count: AtomicU32::new(0),
            recent_ring_idx: AtomicU64::new(0),
            recent_ring: [const { AtomicU64::new(0) }; RECENT_RING_LEN],
            total_host_calls: AtomicU64::new(0),
        }
    }

    pub fn set_delegate(&self, del: Arc<dyn HostDelegate>) {
        let _ = self.delegate.set(del);
    }

    #[inline]
    fn get_delegate(&self) -> Option<&Arc<dyn HostDelegate>> {
        self.delegate.get()
    }

    pub fn measure_audio_memory(&self,ctx:&mut GuestContext,f:u64,current:&mut i32,peak:&mut i32)->u64{
        self.get_delegate().map_or(1,|d| d.call_guest_callback(ctx,f,current as *mut i32 as u64,peak as *mut i32 as u64,0,0))
    }
    fn log_msg(&self, msg: &str) {
        if let Some(d) = self.delegate.get() {
            d.log_line(msg);
        } else {
            log::info!("{}", msg);
        }
    }

    #[inline]
    pub fn is_host_trampoline(va: u64) -> bool {
        va >= HOST_TRAMPOLINE_BASE && va < HOST_TRAMPOLINE_BASE + 0x0100_0000
    }

    fn host_hmodule_for(&self, dll_name: &str) -> u64 {
        let lower = normalize_dll_name(dll_name);
        if let Some(&h) = self.host_dll_handles.lock().get(&lower) {
            return h;
        }
        let id = self.next_host_hmod.fetch_add(1, Ordering::Relaxed);
        let h = HOST_HMODULE_BASE + (id << 16);
        self.host_dll_handles.lock().insert(lower.clone(), h);
        self.host_dll_names.lock().insert(h, lower);
        h
    }

    /// Registers and returns a deterministic synthetic host VA for any imported Win32/Vulkan/Steam symbol.
    pub fn resolve_or_register(&self, dll_lower: &str, sym: &ImportSymbol) -> u64 {
        let key = (normalize_dll_name(dll_lower), sym.display_name());
        let mut by_key = self.slots_by_key.lock();
        if let Some(&va) = by_key.get(&key) {
            return va;
        }
        let id = self.next_slot_id.fetch_add(1, Ordering::Relaxed);
        let va = HOST_TRAMPOLINE_BASE + id * HOST_TRAMPOLINE_STRIDE;
        let kind = if key.0 == "vulkan-1.dll" {
            SlotKind::Vulkan
        } else if key.0 == "wasapi_com.dll" {
            SlotKind::Wasapi
        } else {
            SlotKind::Win32
        };
        let eff_dll = if key.0 == "kernelbase.dll"
            || (key.0.starts_with("api-ms-win-core-") && !key.0.starts_with("api-ms-win-core-winrt-"))
        {
            "kernel32.dll".to_string()
        } else if key.0.starts_with("api-ms-win-crt-") || key.0 == "ucrtbase.dll" {
            "msvcrt.dll".to_string()
        } else {
            key.0.clone()
        };
        let fast_op = if kind == SlotKind::Win32 {
            classify_fast_win32_op(&eff_dll, &key.1)
        } else {
            FastWin32Op::None
        };
        let slot = HostImportSlot {
            id: id as u32,
            dll: key.0.clone(),
            eff_dll,
            symbol: key.1.clone(),
            synthetic_va: va,
            kind,
            fast_op,
        };
        if (id as usize) < FAST_SLOT_CAP {
            let mut boxed = Box::new(slot);
            let raw_ptr: *mut HostImportSlot = &mut *boxed;
            self.slot_storage.lock().push(boxed);
            self.fast_slots[id as usize].store(raw_ptr, Ordering::Release);
        } else {
            self.overflow_slots.lock().insert(va, slot);
        }
        by_key.insert(key, va);
        drop(by_key);
        if fast_op != FastWin32Op::None {
            if let (Some(del), Some(handler)) = (self.delegate.get(), fast_win32_handler_ptr(fast_op)) {
                del.on_fast_win32_slot(va, handler);
            }
        }
        va
    }

    /// Returns all currently registered `(synthetic_va, handler_fn_ptr)` pairs eligible for L1 stubs.
    pub fn fast_win32_slots(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let n = (self.next_slot_id.load(Ordering::Acquire) as usize).min(FAST_SLOT_CAP);
        for i in 0..n {
            let ptr = self.fast_slots[i].load(Ordering::Acquire);
            if !ptr.is_null() {
                let slot = unsafe { &*ptr };
                if let Some(h) = fast_win32_handler_ptr(slot.fast_op) {
                    out.push((slot.synthetic_va, h));
                }
            }
        }
        out
    }

    /// Snapshots and resets per-slot slow-path Win32 hit counters, returning `(total_slow, top5_summary)`.
    pub fn take_slow_win32_profile(&self) -> (u64, String) {
        let n = (self.next_slot_id.load(Ordering::Acquire) as usize).min(FAST_SLOT_CAP);
        let mut total = 0u64;
        let mut top: Vec<(u64, String)> = Vec::new();
        for i in 0..n {
            let c = self.slot_slow_hits[i].swap(0, Ordering::Relaxed);
            if c > 0 {
                total += c;
                let ptr = self.fast_slots[i].load(Ordering::Acquire);
                if !ptr.is_null() {
                    let s = unsafe { &*ptr };
                    top.push((c, s.symbol.clone()));
                }
            }
        }
        top.sort_by(|a, b| b.0.cmp(&a.0));
        let summary = top
            .into_iter()
            .take(5)
            .map(|(c, name)| format!("{}={}", name, c))
            .collect::<Vec<_>>()
            .join(",");
        (total, summary)
    }

    /// Returns `(base, size)` ranges of all live `VirtualAlloc` regions (for `/proc/self/smaps` classification).
    pub fn vm_region_ranges(&self) -> Vec<(u64, usize)> {
        self.vm_regions
            .lock()
            .values()
            .map(|r| (r.base, r.size))
            .collect()
    }

    /// Returns `(base, size, caller_va)` of all live `VirtualAlloc` regions for VMA attribution.
    pub fn vm_region_info(&self) -> Vec<(u64, usize, u64)> {
        self.vm_regions
            .lock()
            .values()
            .map(|r| (r.base, r.size, r.caller_va))
            .collect()
    }

    #[inline]
    fn lookup_fast_slot(&self, va: u64) -> Option<&HostImportSlot> {
        if va < HOST_TRAMPOLINE_BASE {
            return None;
        }
        let off = va - HOST_TRAMPOLINE_BASE;
        if (off & (HOST_TRAMPOLINE_STRIDE - 1)) != 0 {
            return None;
        }
        let idx = (off / HOST_TRAMPOLINE_STRIDE) as usize;
        if idx < FAST_SLOT_CAP {
            let ptr = self.fast_slots[idx].load(Ordering::Acquire);
            if !ptr.is_null() {
                return Some(unsafe { &*ptr });
            }
        }
        None
    }

    pub fn lookup_slot(&self, va: u64) -> Option<HostImportSlot> {
        if let Some(s) = self.lookup_fast_slot(va) {
            return Some(s.clone());
        }
        self.overflow_slots.lock().get(&va).cloned()
    }

    pub fn registered_import_count(&self) -> usize {
        self.next_slot_id.load(Ordering::Relaxed) as usize
    }

    /// Formats currently active host calls (called only on crash/stall diagnostics, zero hot-path cost).
    pub fn format_in_flight_calls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for cell in self.in_flight_slots.iter() {
            let v = cell.0.load(Ordering::Relaxed);
            if v != 0 {
                let tid = v >> 24;
                let slot_id = ((v & 0xFF_FFFF) - 1) as usize;
                if slot_id < FAST_SLOT_CAP {
                    let p = self.fast_slots[slot_id].load(Ordering::Acquire);
                    if !p.is_null() {
                        let s = unsafe { &*p };
                        out.push(format!("[IN-FLIGHT tid={}] {}!{}", tid, s.dll, s.symbol));
                    }
                }
            }
        }
        out
    }

    /// Formats the last 32 Win32/Vulkan host calls from the lock-free ring buffer.
    pub fn format_recent_calls(&self) -> Vec<String> {
        let end = self.recent_ring_idx.load(Ordering::Relaxed);
        let start = end.saturating_sub(RECENT_RING_LEN as u64);
        let mut out = Vec::with_capacity(RECENT_RING_LEN);
        for i in start..end {
            let packed = self.recent_ring[(i as usize) & (RECENT_RING_LEN - 1)].load(Ordering::Relaxed);
            let slot_id = (packed >> 32) as usize;
            let call_num = (packed & 0xFFFF_FFFF) as u32;
            if slot_id < FAST_SLOT_CAP {
                let p = self.fast_slots[slot_id].load(Ordering::Acquire);
                if !p.is_null() {
                    let s = unsafe { &*p };
                    out.push(format!("[call #{:06}] {}!{}", call_num, s.dll, s.symbol));
                }
            }
        }
        out
    }

    #[inline]
    pub fn set_last_error(&self, err: u32) {
        self.last_error.store(err, Ordering::Relaxed);
        TLS_LAST_ERROR.with(|c| c.set(err));
    }

    #[inline]
    pub fn get_last_error(&self) -> u32 {
        TLS_LAST_ERROR.with(|c| c.get())
    }

    /// Returns `(win32_heap_live_mb, win32_vm_committed_mb)` for live memory diagnostics.
    #[inline]
    pub fn memory_stats_mb(&self) -> (f64, f64) {
        (
            self.heap_live_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0),
            self.vm_committed_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0),
        )
    }

    /// Returns cumulative reclaimed VirtualAlloc bytes `(decommit_mb, reset_mb, release_mb)`.
    #[inline]
    pub fn vm_reclaim_stats_mb(&self) -> (f64, f64, f64) {
        const MIB: f64 = 1024.0 * 1024.0;
        (
            self.vm_decommit_bytes.load(Ordering::Relaxed) as f64 / MIB,
            self.vm_reset_bytes.load(Ordering::Relaxed) as f64 / MIB,
            self.vm_release_bytes.load(Ordering::Relaxed) as f64 / MIB,
        )
    }

    #[inline]
    fn record_vm_commit_caller(&self, caller_va: u64, added_bytes: usize) {
        if added_bytes == 0 || caller_va == 0 {
            return;
        }
        let mut map = self.vm_commit_callers.lock();
        let entry = map.entry(caller_va).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(added_bytes as u64);
        entry.1 = entry.1.saturating_add(1);
    }

    /// Returns top `limit` `MEM_COMMIT` callers sorted by total newly committed bytes descending:
    /// `(caller_va, total_bytes, call_count)`.
    pub fn top_vm_commit_callers(&self, limit: usize) -> Vec<(u64, u64, u32)> {
        let mut rows: Vec<(u64, u64, u32)> = self
            .vm_commit_callers
            .lock()
            .iter()
            .map(|(&va, &(bytes, cnt))| (va, bytes, cnt))
            .collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1));
        rows.truncate(limit);
        rows
    }

    pub fn virtual_alloc(&self, req_addr: u64, size: usize, alloc_type: u32, protect: u32) -> u64 {
        self.virtual_alloc_with_caller(req_addr, size, alloc_type, protect, 0)
    }

    pub fn virtual_alloc_with_caller(
        &self,
        req_addr: u64,
        size: usize,
        alloc_type: u32,
        protect: u32,
        caller_va: u64,
    ) -> u64 {
        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_RESET: u32 = 0x80000;
        let is_commit = (alloc_type & MEM_COMMIT) != 0;
        let is_reserve = (alloc_type & MEM_RESERVE) != 0;
        let is_reset = (alloc_type & MEM_RESET) != 0;
        let Some(aligned) = size.max(1).checked_add(4095).map(|n| n & !4095) else { return 0 };
        if req_addr != 0 {
            let mut map = self.vm_regions.lock();
            if let Some(reg) = map.range_mut(..=req_addr).next_back()
                .map(|(_, r)| r).filter(|r| req_addr - r.base < r.size as u64) {
                let Some((start, end)) = reg.range(req_addr, size) else { return 0 };
                let page = reg.base + start as u64;
                #[cfg(unix)]
                if (is_reset || is_commit) && !reg.host_change(start,end,
                    (!is_reset).then_some(protect.max(1)),is_reset) {return 0;}
                if is_reset {
                    self.vm_reset_bytes
                        .fetch_add((end - start) as u64, Ordering::Relaxed);
                } else if is_commit {
                    let delta = reg.update(start, end, protect.max(1), &self.vm_committed_bytes);
                    drop(map);
                    if delta > 0 {
                        self.record_vm_commit_caller(caller_va, delta as usize);
                    }
                }
                return page;
            }
        }

        // Fresh virtual memory allocation: reserve with PROT_NONE + MAP_NORESERVE (0 physical RAM!)
        // or commit with OS demand-paged anonymous mmap (0 physical RAM until touched!).
        #[cfg(unix)]
        {
            let prot = if is_commit || !is_reserve {
                win_protect_to_posix(protect)
            } else {
                libc::PROT_NONE
            };
            let hint = if req_addr != 0 {
                (req_addr & !0xFFFu64) as *mut libc::c_void
            } else {
                core::ptr::null_mut()
            };
            let ptr = unsafe {
                libc::mmap(
                    hint,
                    aligned,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                self.set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
                return 0;
            }
            let base = ptr as u64;
            let committed = is_commit || !is_reserve;
            if committed {
                self.vm_committed_bytes.fetch_add(aligned as u64, Ordering::Relaxed);
                self.record_vm_commit_caller(caller_va, aligned);
            }
            self.vm_regions.lock().insert(
                base,
                VirtualAllocRegion {
                    base,
                    size: aligned,
                    committed_bytes: if committed { aligned } else { 0 },
                    protect,
                    caller_va,
                    runs: vec![(0, if committed { protect.max(1) } else { 0 })],
                    _backing: VmBacking::Mmap { ptr, len: aligned },
                },
            );
            return base;
        }

        #[cfg(not(unix))]
        {
            let backing = vec![0u8; aligned + 4095];
            let base = (backing.as_ptr() as u64 + 4095) & !4095;
            let committed = is_commit || !is_reserve;
            if committed {
                self.vm_committed_bytes.fetch_add(aligned as u64, Ordering::Relaxed);
                self.record_vm_commit_caller(caller_va, aligned);
            }
            self.vm_regions.lock().insert(
                base,
                VirtualAllocRegion {
                    base,
                    size: aligned,
                    committed_bytes: if committed { aligned } else { 0 },
                    protect,
                    caller_va,
                    runs: vec![(0, if committed { protect.max(1) } else { 0 })],
                    _backing: VmBacking::Vec(backing),
                },
            );
            base
        }
    }

    pub fn virtual_query(&self, addr: u64, out_buf: u64, buf_len: usize) -> usize {
        if out_buf == 0 || buf_len < 48 {
            return 0;
        }
        let map = self.vm_regions.lock();
        let (base, alloc_base, size, state, protect, initial) = map
            .range(..=addr).next_back()
            .map(|(_, r)| r).filter(|r| addr - r.base < r.size as u64)
            .map(|r| {
                let p = addr & !0xFFFu64;
                let offset = (p - r.base) as usize;
                let (prot, end) = r.run(offset);
                (p, r.base, end - offset, if prot == 0 { 0x2000 } else { 0x1000 }, prot, r.protect)
            })
            .unwrap_or((addr & !0xFFFu64, addr & !0xFFFu64, 0x10000, 0x1000, 0x04, 0x04));
        unsafe {
            core::ptr::write_bytes(out_buf as *mut u8, 0, 48);
            *(out_buf as *mut u64) = base;
            *((out_buf + 8) as *mut u64) = alloc_base;
            *((out_buf + 16) as *mut u32) = initial;
            *((out_buf + 24) as *mut u64) = size as u64;
            *((out_buf + 32) as *mut u32) = state;
            *((out_buf + 36) as *mut u32) = protect;
            *((out_buf + 40) as *mut u32) = 0x20000; // MEM_PRIVATE
        }
        48
    }

    pub fn virtual_free(&self, addr: u64, size: usize, free_type: u32) -> bool {
        const MEM_DECOMMIT: u32 = 0x4000;
        const MEM_RELEASE: u32 = 0x8000;
        if (free_type & MEM_RELEASE) != 0 {
            if size != 0 { return false; }
            let removed = {
                let mut map = self.vm_regions.lock();
                map.remove(&addr)
            };
            if let Some(reg) = removed {
                if reg.committed_bytes > 0 {
                    self.vm_release_bytes
                        .fetch_add(reg.committed_bytes as u64, Ordering::Relaxed);
                    let _ = self.vm_committed_bytes.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |cur| Some(cur.saturating_sub(reg.committed_bytes as u64)),
                    );
                }
                // Wait for any in-flight background `madvise(MADV_POPULATE_READ)` before `munmap`.
                let _gate = self.vm_prefault_gate.write();
                drop(reg);
                return true;
            }
            return false;
        }
        if (free_type & MEM_DECOMMIT) != 0 {
            let mut map = self.vm_regions.lock();
            if let Some(reg) = map.range_mut(..=addr).next_back()
                .map(|(_, r)| r).filter(|r| addr - r.base < r.size as u64) {
                let Some((start, end)) = reg.range(addr, if size == 0 { reg.size } else { size }) else { return false };
                #[cfg(unix)]
                if !reg.host_change(start,end,Some(0),true) {return false;}
                #[cfg(not(unix))]
                let ptr = (reg.base + start as u64) as *mut u8;
                #[cfg(not(unix))]
                unsafe { ptr.write_bytes(0, end - start) };
                reg.update(start, end, 0, &self.vm_committed_bytes);
                self.vm_decommit_bytes
                    .fetch_add((end - start) as u64, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Snapshots readable committed `(base, len)` runs inside `VirtualAlloc` regions whose
    /// committed footprint lies within `[min_region_bytes, max_region_bytes]`, ordered by region
    /// size descending. Excludes reserved (`PROT_NONE`), `PAGE_NOACCESS`, and `PAGE_GUARD` runs.
    pub fn snapshot_hot_committed_runs(
        &self,
        min_region_bytes: usize,
        max_region_bytes: usize,
    ) -> Vec<(u64, usize)> {
        let map = self.vm_regions.lock();
        let mut regions: Vec<&VirtualAllocRegion> = map
            .values()
            .filter(|r| {
                r.committed_bytes >= min_region_bytes && r.committed_bytes <= max_region_bytes
            })
            .collect();
        regions.sort_by(|a, b| b.committed_bytes.cmp(&a.committed_bytes));
        let mut out = Vec::new();
        for r in regions {
            for i in 0..r.runs.len() {
                let (start, prot) = r.runs[i];
                let end = r.runs.get(i + 1).map_or(r.size, |next| next.0);
                let readable = prot != 0 && (prot & 0x100) == 0 && (prot & 0xFF) != 1;
                if readable && end > start {
                    out.push((r.base + start as u64, end - start));
                }
            }
        }
        out
    }

    /// Safely pre-faults a readable committed sub-range of a `VirtualAlloc` region using Linux
    /// `MADV_POPULATE_READ` (22), synchronizing against concurrent `MEM_RELEASE` via `vm_prefault_gate`.
    pub fn prefault_committed_range(&self, addr: u64, len: usize) -> Result<usize, i32> {
        if len == 0 {
            return Ok(0);
        }
        let _gate = self.vm_prefault_gate.read();
        let clamped = {
            let map = self.vm_regions.lock();
            let Some((_, reg)) = map
                .range(..=addr)
                .next_back()
                .filter(|(_, r)| addr - r.base < r.size as u64)
            else {
                return Ok(0);
            };
            let off = (addr - reg.base) as usize;
            let (prot, run_end) = reg.run(off);
            let readable = prot != 0 && (prot & 0x100) == 0 && (prot & 0xFF) != 1;
            if !readable || run_end <= off {
                return Ok(0);
            }
            len.min(run_end - off)
        };
        #[cfg(target_os = "android")]
        {
            const MADV_POPULATE_READ: libc::c_int = 22;
            let aligned_addr = addr & !0xFFFu64;
            let end = (addr + clamped as u64) & !0xFFFu64;
            let aligned_len = end.saturating_sub(aligned_addr) as usize;
            if aligned_len == 0 {
                return Ok(0);
            }
            let rc = unsafe {
                libc::madvise(
                    aligned_addr as *mut libc::c_void,
                    aligned_len,
                    MADV_POPULATE_READ,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                return Err(err);
            }
            Ok(aligned_len)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(clamped)
        }
    }

    pub fn virtual_protect(&self, addr: u64, size: usize, new_protect: u32) -> Option<u32> {
        let mut map = self.vm_regions.lock();
        if let Some((_, reg)) = map.range_mut(..=addr).next_back() {
            if addr - reg.base < reg.size as u64 {
                let (start, end) = reg.range(addr, size)?;
                let mut pos = start;
                while pos < end {
                    let (p, next) = reg.run(pos);
                    if p == 0 { return None; }
                    pos = next;
                }
                let old = reg.run(start).0;
                #[cfg(unix)]
                if !reg.host_change(start,end,Some(new_protect.max(1)),false) {
                    return None;
                }
                reg.update(start, end, new_protect.max(1), &self.vm_committed_bytes);
                return Some(old);
            }
        }
        Some(0x04)
    }

    /// Lock-free 16-byte-aligned native heap allocator with `[magic, size]` header (zero global mutex!).
    #[inline]
    pub fn heap_alloc(&self, size: usize, zero: bool) -> u64 {
        let alloc_bytes = size.max(16);
        let total = 16usize.saturating_add(alloc_bytes);
        let raw = unsafe {
            if zero {
                libc::calloc(1, total) as *mut u8
            } else {
                libc::malloc(total) as *mut u8
            }
        };
        if raw.is_null() {
            return 0;
        }
        unsafe {
            *(raw as *mut u64) = HEAP_MAGIC;
            *((raw as *mut usize).add(1)) = alloc_bytes;
            let live = self.heap_live_bytes.fetch_add(alloc_bytes as u64, Ordering::Relaxed)
                + alloc_bytes as u64;
            self.heap_peak_bytes.fetch_max(live, Ordering::Relaxed);
            raw.add(16) as u64
        }
    }

    #[inline]
    pub fn heap_realloc(&self, old_ptr: u64, new_size: usize, zero: bool) -> u64 {
        if old_ptr < 0x10000 {
            return self.heap_alloc(new_size, zero);
        }
        let alloc_bytes = new_size.max(16);
        let old_hdr = (old_ptr - 16) as *mut u8;
        let magic = unsafe { *(old_hdr as *const u64) };
        if magic != HEAP_MAGIC {
            return self.heap_alloc(alloc_bytes, zero);
        }
        let old_size = unsafe { *((old_hdr as *const usize).add(1)) };
        let new_raw = unsafe { libc::realloc(old_hdr as *mut libc::c_void, 16 + alloc_bytes) as *mut u8 };
        if new_raw.is_null() {
            return 0;
        }
        if alloc_bytes >= old_size {
            let live = self
                .heap_live_bytes
                .fetch_add((alloc_bytes - old_size) as u64, Ordering::Relaxed)
                + (alloc_bytes - old_size) as u64;
            self.heap_peak_bytes.fetch_max(live, Ordering::Relaxed);
        } else {
            let _ = self.heap_live_bytes.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |cur| Some(cur.saturating_sub((old_size - alloc_bytes) as u64)),
            );
        }
        unsafe {
            *(new_raw as *mut u64) = HEAP_MAGIC;
            *((new_raw as *mut usize).add(1)) = alloc_bytes;
            let user_ptr = new_raw.add(16);
            if zero && alloc_bytes > old_size {
                core::ptr::write_bytes(user_ptr.add(old_size), 0, alloc_bytes - old_size);
            }
            user_ptr as u64
        }
    }

    #[inline]
    pub fn heap_size(&self, ptr: u64) -> usize {
        if ptr < 0x10000 {
            return 0;
        }
        let hdr = (ptr - 16) as *const u8;
        unsafe {
            if *(hdr as *const u64) == HEAP_MAGIC {
                *((hdr as *const usize).add(1))
            } else {
                0
            }
        }
    }

    #[inline]
    pub fn heap_free(&self, ptr: u64) -> bool {
        if ptr < 0x10000 {
            return true;
        }
        let hdr = (ptr - 16) as *mut u8;
        unsafe {
            if *(hdr as *const u64) == HEAP_MAGIC {
                let sz = *((hdr as *const usize).add(1)) as u64;
                *(hdr as *mut u64) = 0; // Guard against double-free
                let _ = self.heap_live_bytes.fetch_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |cur| Some(cur.saturating_sub(sz)),
                );
                libc::free(hdr as *mut libc::c_void);
                true
            } else {
                false
            }
        }
    }

    fn resolve_module_handle(&self, name: Option<&str>, allow_load: bool) -> u64 {
        let del = self.get_delegate().cloned();
        let Some(raw) = name else {
            return del.map(|d| d.main_exe_base()).unwrap_or(0x14000_0000);
        };
        if raw.is_empty() {
            return del.map(|d| d.main_exe_base()).unwrap_or(0x14000_0000);
        }
        let clean = normalize_dll_name(raw);
        if let Some(ref d) = del {
            if let Some(b) = d.find_guest_dll(&clean) {
                return b;
            }
            if allow_load {
                if let Some(b) = d.load_guest_dll(&clean) {
                    self.log_msg(&format!("[mod] LoadLibrary guest {} -> 0x{:X}", clean, b));
                    return b;
                }
            }
        }
        // Known host-emulated system/Vulkan/Steam DLLs
        if is_host_emulated_dll(&clean) {
            let h = self.host_hmodule_for(&clean);
            if allow_load {
                self.log_msg(&format!("[mod] LoadLibrary host-HLE {} -> 0x{:X}", clean, h));
            }
            return h;
        }
        self.log_msg(&format!("[mod] {}({}) -> not found", if allow_load { "LoadLibrary" } else { "GetModuleHandle" }, raw));
        self.set_last_error(126); // ERROR_MOD_NOT_FOUND
        0
    }

    fn resolve_proc_address(&self, hmod: u64, name_or_ord: u64) -> u64 {
        let sym = if name_or_ord < 0x10000 {
            ImportSymbol::Ordinal(name_or_ord as u16)
        } else {
            ImportSymbol::Name(read_cstr(name_or_ord))
        };
        // 1. Is it a host HLE DLL?
        if let Some(dll) = self.host_dll_names.lock().get(&hmod).cloned() {
            // Never claim system host DLLs export Unity native plugin hooks!
            if let ImportSymbol::Name(ref n) = sym {
                if dll != "vulkan-1.dll"
                    && dll != "steam_api64.dll"
                    && matches!(
                        n.as_str(),
                        "UnityPluginLoad"
                            | "UnityPluginUnload"
                            | "UnitySetGraphicsDevice"
                            | "UnityRenderEvent"
                            | "UnitySetEventQueue"
                            | "UnityShaderCompilerExtEvent"
                            | "UnityRenderingExtQuery"
                    )
                {
                    self.set_last_error(127);
                    return 0;
                }
            }
            let va = self.resolve_or_register(&dll, &sym);
            return va;
        }
        // 2. Otherwise look up export in guest PE64 module
        let del = self.get_delegate().cloned();
        if let Some(del) = del {
            if let Some(va) = del.resolve_guest_export(hmod, &sym) {
                return va;
            }
        }
        self.set_last_error(127); // ERROR_PROC_NOT_FOUND
        0
    }

    /// Dispatches a Win64 ABI host call (`rcx, rdx, r8, r9`, stack args at `[rsp+0x28..]`, return in `rax`).
    /// Lock-free O(1) slot lookup, integer-tag FastWin32Op dispatch (zero cross-core cacheline bouncing!),
    /// and direct Vulkan & WASAPI fast paths!
    pub fn dispatch_host_call(&self, host_va: u64, ctx: &mut GuestContext) -> bool {
        let owned_overflow: HostImportSlot;
        let slot: &HostImportSlot = if let Some(s) = self.lookup_fast_slot(host_va) {
            s
        } else if let Some(s) = self.overflow_slots.lock().get(&host_va).cloned() {
            owned_overflow = s;
            &owned_overflow
        } else {
            return false;
        };

        // Thread-local batched counter eliminates global atomic cacheline bouncing across 8 cores!
        let flushed = TLS_HOST_CALL_BATCH.with(|c| {
            let n = c.get() + 1;
            if n >= HOST_CALL_BATCH {
                c.set(0);
                true
            } else {
                c.set(n);
                false
            }
        });
        if flushed {
            self.total_host_calls.fetch_add(HOST_CALL_BATCH, Ordering::Relaxed);
        }

        let a0 = ctx.regs[1]; // RCX
        let a1 = ctx.regs[2]; // RDX
        let a2 = ctx.regs[8]; // R8
        let a3 = ctx.regs[9]; // R9

        // Ultra-hot O(1) integer dispatch for top Win32/CRT APIs (fallback when L1 stub isn't active)
        if let Some(handler_addr) = fast_win32_handler_ptr(slot.fast_op) {
            let handler: extern "C" fn(*const Win32Runtime, *mut GuestContext) -> u64 =
                unsafe { core::mem::transmute(handler_addr as usize) };
            let ret = handler(self as *const Win32Runtime, ctx as *mut GuestContext);
            ctx.regs[0] = ret;
            return true;
        }

        let rsp = ctx.regs[4];
        let stack_arg = |idx: usize| -> u64 {
            unsafe { core::ptr::read_unaligned((rsp as usize + 0x28 + idx * 8) as *const u64) }
        };

        let tid_key = current_tid();
        let tid_slot = current_in_flight_idx();
        let in_flight_tag = (tid_key << 24) | ((slot.id as u64 + 1) & 0xFF_FFFF);

        // Direct lock-free Vulkan bridge dispatch (`vulkan-1.dll`)
        if slot.kind == SlotKind::Vulkan {
            self.in_flight_slots[tid_slot].0.store(in_flight_tag, Ordering::Relaxed);
            if let Some(del) = self.get_delegate() {
                if let Some(vret) = del.dispatch_vulkan(slot.id, &slot.symbol, ctx) {
                    self.in_flight_slots[tid_slot].0.store(0, Ordering::Relaxed);
                    ctx.regs[0] = vret;
                    return true;
                }
            }
            self.in_flight_slots[tid_slot].0.store(0, Ordering::Relaxed);
        }

        if slot.kind == SlotKind::Wasapi {
            let s0 = stack_arg(0);
            let s1 = stack_arg(1);
            let s2 = stack_arg(2);
            let ret = self.dispatch_wasapi_com(&slot.symbol, a0, a1, a2, a3, s0, s1, s2);
            ctx.regs[0] = ret;
            return true;
        }

        if self.profiling && (slot.id as usize) < FAST_SLOT_CAP {
            self.slot_slow_hits[slot.id as usize].fetch_add(1, Ordering::Relaxed);
        }
        let eff_dll: &str = slot.eff_dll.as_str();
        self.in_flight_slots[tid_slot].0.store(in_flight_tag, Ordering::Relaxed);

        let ret: u64 = match (eff_dll, slot.symbol.as_str()) {
            // --- KERNEL32: Modules, Process, Startup, Command Line ---
            ("kernel32.dll", "GetCommandLineA") => self.command_line_a.as_ptr() as u64,
            ("kernel32.dll", "GetCommandLineW") => self.command_line_w.as_ptr() as u64,
            ("kernel32.dll", "GetEnvironmentStringsW") => self.env_block_w.as_ptr() as u64,
            ("kernel32.dll", "FreeEnvironmentStringsW") => 1,
            ("kernel32.dll", "GetEnvironmentVariableW") => {
                let name = read_utf16_str(a0).to_ascii_uppercase();
                let val = match name.as_str() {
                    "USERPROFILE" => Some("C:\\Users\\Player"),
                    "LOCALAPPDATA" => Some("C:\\Users\\Player\\AppData\\Local"),
                    "APPDATA" => Some("C:\\Users\\Player\\AppData\\Roaming"),
                    "TEMP" | "TMP" => Some("C:\\Temp"),
                    "SYSTEMROOT" | "WINDIR" => Some("C:\\Windows"),
                    _ => None,
                };
                if let Some(v) = val {
                    write_utf16_buf(a1, a2 as usize, v) as u64
                } else {
                    self.set_last_error(203); // ERROR_ENVVAR_NOT_FOUND
                    0
                }
            }
            ("kernel32.dll", "GetEnvironmentVariableA") => {
                let name = read_cstr(a0).to_ascii_uppercase();
                let val = match name.as_str() {
                    "USERPROFILE" => Some("C:\\Users\\Player"),
                    "LOCALAPPDATA" => Some("C:\\Users\\Player\\AppData\\Local"),
                    "APPDATA" => Some("C:\\Users\\Player\\AppData\\Roaming"),
                    "TEMP" | "TMP" => Some("C:\\Temp"),
                    "SYSTEMROOT" | "WINDIR" => Some("C:\\Windows"),
                    _ => None,
                };
                if let Some(v) = val {
                    write_ascii_buf(a1, a2 as usize, v) as u64
                } else {
                    self.set_last_error(203);
                    0
                }
            }
            ("kernel32.dll", "SetEnvironmentVariableW") => 1,
            ("kernel32.dll", "CreatePipe") => {
                if a0 != 0 { unsafe { *(a0 as *mut u64) = 0x50001 }; }
                if a1 != 0 { unsafe { *(a1 as *mut u64) = 0x50002 }; }
                1
            }
            ("kernel32.dll", "SetHandleInformation") => 1,
            ("kernel32.dll", "GetLocalTime") | ("kernel32.dll", "GetSystemTime") => {
                if a0 != 0 {
                    unsafe {
                        // SYSTEMTIME: 16 bytes (year=2026, month=12, dow=3, day=9, h=19, m=30, s=0, ms=0)
                        let p = a0 as *mut u16;
                        *p.add(0) = 2026;
                        *p.add(1) = 12;
                        *p.add(2) = 3;
                        *p.add(3) = 9;
                        *p.add(4) = 19;
                        *p.add(5) = 30;
                        *p.add(6) = 0;
                        *p.add(7) = 0;
                    }
                }
                0
            }
            ("kernel32.dll", "SystemTimeToFileTime") => {
                if a1 != 0 {
                    let unix_100ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| (d.as_nanos() / 100) as u64)
                        .unwrap_or(0);
                    let ft = unix_100ns.wrapping_add(116_444_736_000_000_000);
                    unsafe { *(a1 as *mut u64) = ft };
                }
                1
            }
            ("kernel32.dll", "FileTimeToSystemTime") => {
                if a1 != 0 {
                    unsafe {
                        let p = a1 as *mut u16;
                        *p.add(0) = 2026; *p.add(1) = 12; *p.add(2) = 3; *p.add(3) = 9;
                        *p.add(4) = 19; *p.add(5) = 30; *p.add(6) = 0; *p.add(7) = 0;
                    }
                }
                1
            }
            ("kernel32.dll", "GetVersion") => 0x4A61_000A, // Win10 build 19041 (low word 0x000A = 10.0)
            ("kernel32.dll", "SetHandleCount") => a0,
            ("kernel32.dll", "GetComputerNameW") => {
                if a0 != 0 && a1 != 0 {
                    let cap = unsafe { *(a1 as *const u32) } as usize;
                    let name = "POCO-X8-PRO";
                    if cap > name.len() {
                        let written = write_utf16_buf(a0, cap, name);
                        unsafe { *(a1 as *mut u32) = written as u32 };
                        1
                    } else {
                        unsafe { *(a1 as *mut u32) = (name.len() + 1) as u32 };
                        self.set_last_error(111); // ERROR_BUFFER_OVERFLOW
                        0
                    }
                } else {
                    0
                }
            }
            ("kernel32.dll", "GetSystemTimes") => {
                let now_ft = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| (d.as_nanos() / 100) as u64)
                    .unwrap_or(0)
                    .wrapping_add(116_444_736_000_000_000);
                if a0 != 0 { unsafe { *(a0 as *mut u64) = now_ft / 2 }; }
                if a1 != 0 { unsafe { *(a1 as *mut u64) = now_ft / 4 }; }
                if a2 != 0 { unsafe { *(a2 as *mut u64) = now_ft / 4 }; }
                1
            }
            ("kernel32.dll", "RtlCaptureStackBackTrace") => 0,
            ("kernel32.dll", "GetStringTypeW") => {
                // BOOL GetStringTypeW(DWORD dwInfoType, LPCWSTR lpSrcStr, int cchSrc, LPWORD lpCharType)
                let cch = a2 as i32;
                let char_type_out = a3 as *mut u16;
                if a1 != 0 && !char_type_out.is_null() && (a0 as u32) == 1 {
                    let len = if cch < 0 {
                        read_utf16_str(a1).encode_utf16().count() + 1
                    } else {
                        cch as usize
                    };
                    let src = unsafe { core::slice::from_raw_parts(a1 as *const u16, len) };
                    for (i, &ch) in src.iter().enumerate() {
                        let c = ch as u32;
                        let mask: u16 = if c <= 0x1F || c == 0x7F {
                            0x0020 // C1_CNTRL
                        } else if c == 0x20 || c == 0x09 {
                            0x0040 | 0x0008 // C1_BLANK | C1_SPACE
                        } else if c >= 0x30 && c <= 0x39 {
                            0x0004 | 0x0080 // C1_DIGIT | C1_XDIGIT
                        } else if c >= 0x41 && c <= 0x5A {
                            0x0001 | 0x0100 | if c <= 0x46 { 0x0080 } else { 0 } // C1_UPPER | C1_ALPHA
                        } else if c >= 0x61 && c <= 0x7A {
                            0x0002 | 0x0100 | if c <= 0x66 { 0x0080 } else { 0 } // C1_LOWER | C1_ALPHA
                        } else if c < 0x7F {
                            0x0010 // C1_PUNCT
                        } else {
                            0x0100 // C1_ALPHA fallback for non-ASCII
                        };
                        unsafe { *char_type_out.add(i) = mask };
                    }
                    1
                } else {
                    0
                }
            }
            ("kernel32.dll", "GetVersionExW") => {
                if a0 != 0 {
                    unsafe {
                        *((a0 + 4) as *mut u32) = 10;    // dwMajorVersion
                        *((a0 + 8) as *mut u32) = 0;     // dwMinorVersion
                        *((a0 + 12) as *mut u32) = 19045;// dwBuildNumber
                        *((a0 + 16) as *mut u32) = 2;    // VER_PLATFORM_WIN32_NT
                    }
                }
                1
            }
            ("kernel32.dll", "VerifyVersionInfoW") => 1,
            ("kernel32.dll", "VerSetConditionMask") => a0,
            ("kernel32.dll", "GetLongPathNameW") => {
                let s = read_utf16_str(a0);
                write_utf16_buf(a1, a2 as usize, &s) as u64
            }
            ("kernel32.dll", "GetTempFileNameW") | ("kernel32.dll", "GetTempFileNameA") => {
                let dir_win = if slot.symbol == "GetTempFileNameW" {
                    read_utf16_str(a0)
                } else {
                    read_cstr(a0)
                };
                let prefix = if a1 != 0 {
                    if slot.symbol == "GetTempFileNameW" {
                        read_utf16_str(a1)
                    } else {
                        read_cstr(a1)
                    }
                } else {
                    "TMP".to_string()
                };
                let unique = a2 as u32;
                let id = if unique != 0 {
                    unique
                } else {
                    static NEXT_TMP: AtomicU32 = AtomicU32::new(1);
                    NEXT_TMP.fetch_add(1, Ordering::Relaxed)
                };
                let short_pfx: String = prefix.chars().take(3).collect();
                let sep = if dir_win.ends_with('\\') || dir_win.ends_with('/') { "" } else { "\\" };
                let full_win = format!("{}{}{}{:X}.tmp", dir_win, sep, short_pfx, id);
                let host_dir = self.vfs.resolve_win_path(&dir_win);
                let _ = std::fs::create_dir_all(&host_dir);
                if unique == 0 {
                    let host_file = self.vfs.resolve_win_path(&full_win);
                    let _ = std::fs::File::create(&host_file);
                }
                if a3 != 0 {
                    if slot.symbol == "GetTempFileNameW" {
                        write_utf16_buf(a3, 260, &full_win);
                    } else {
                        write_ascii_buf(a3, 260, &full_win);
                    }
                }
                id as u64
            }
            ("kernel32.dll", "FormatMessageW") | ("kernel32.dll", "FormatMessageA") => {
                // BOOL/DWORD FormatMessage(dwFlags=a0, lpSource=a1, dwMessageId=a2, dwLangId=a3, lpBuffer=stack(0), nSize=stack(1), Args=stack(2))
                let flags = a0 as u32;
                let msg_id = a2 as u32;
                let lp_buf = stack_arg(0);
                let n_size = stack_arg(1) as usize;
                let msg = format!("Win32 error 0x{:X} ({})", msg_id, msg_id);
                if (flags & 0x0100) != 0 {
                    // FORMAT_MESSAGE_ALLOCATE_BUFFER
                    if slot.symbol == "FormatMessageW" {
                        let units: Vec<u16> = msg.encode_utf16().chain(core::iter::once(0)).collect();
                        let p = self.heap_alloc(units.len() * 2, true);
                        unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len()) };
                        if lp_buf != 0 { unsafe { *(lp_buf as *mut u64) = p }; }
                        (units.len() - 1) as u64
                    } else {
                        let mut bs = msg.as_bytes().to_vec();
                        bs.push(0);
                        let p = self.heap_alloc(bs.len(), true);
                        unsafe { core::ptr::copy_nonoverlapping(bs.as_ptr(), p as *mut u8, bs.len()) };
                        if lp_buf != 0 { unsafe { *(lp_buf as *mut u64) = p }; }
                        (bs.len() - 1) as u64
                    }
                } else if lp_buf != 0 && n_size > 0 {
                    if slot.symbol == "FormatMessageW" {
                        write_utf16_buf(lp_buf, n_size, &msg) as u64
                    } else {
                        write_ascii_buf(lp_buf, n_size, &msg) as u64
                    }
                } else {
                    0
                }
            }
            ("kernel32.dll", "CreateDirectoryW") => {
                let p = self.vfs.resolve_win_path(&read_utf16_str(a0));
                if std::fs::create_dir_all(&p).is_ok() { 1 } else { 0 }
            }
            ("kernel32.dll", "DeleteFileW") => {
                let p = self.vfs.resolve_win_path(&read_utf16_str(a0));
                if std::fs::remove_file(&p).is_ok() { 1 } else { 0 }
            }
            ("kernel32.dll", "SetFileAttributesW") | ("kernel32.dll", "SetFileAttributesA") => 1,
            ("kernel32.dll", "SetDllDirectoryW") | ("kernel32.dll", "SetDllDirectoryA") => 1,
            ("kernel32.dll", "FlushFileBuffers") => {
                let _ = self.vfs.flush_file(a0);
                1
            }
            ("kernel32.dll", "GetFileSize") => {
                match self.vfs.file_size(a0) {
                    Ok(sz) => {
                        if a1 != 0 { unsafe { *(a1 as *mut u32) = (sz >> 32) as u32 }; }
                        sz & 0xFFFF_FFFF
                    }
                    Err(e) => { self.set_last_error(e); u32::MAX as u64 }
                }
            }
            ("kernel32.dll", "SetFilePointer") => {
                let hi = if a2 != 0 { unsafe { *(a2 as *const i32) as i64 } } else { 0 };
                let dist = if a2 == 0 && a3 as u32 != 0 {
                    a1 as i32 as i64
                } else {
                    (hi << 32) | (a1 as u32 as i64)
                };
                match self.vfs.seek_file(a0, dist, a3 as u32) {
                    Ok(pos) => {
                        if a2 != 0 { unsafe { *(a2 as *mut i32) = (pos >> 32) as i32 }; }
                        if pos as u32 == u32::MAX { self.set_last_error(0); }
                        pos & 0xFFFF_FFFF
                    }
                    Err(e) => { self.set_last_error(e); u32::MAX as u64 }
                }
            }
            ("kernel32.dll", "GetFileAttributesExW") => {
                let p = self.vfs.resolve_win_path(&read_utf16_str(a0));
                match std::fs::metadata(&p) {
                    Ok(m) => {
                        if a2 != 0 {
                            unsafe {
                                core::ptr::write_bytes(a2 as *mut u8, 0, 36);
                                *(a2 as *mut u32) = if m.is_dir() { 0x10 } else { 0x80 };
                                let len = m.len();
                                *((a2 + 28) as *mut u32) = (len >> 32) as u32;
                                *((a2 + 32) as *mut u32) = (len & 0xFFFF_FFFF) as u32;
                            }
                        }
                        1
                    }
                    Err(_) => { self.set_last_error(2); 0 }
                }
            }
            ("kernel32.dll", "FindFirstFileW") | ("kernel32.dll", "FindFirstFileExW") => {
                let pat = read_utf16_str(a0);
                let out_data = if slot.symbol == "FindFirstFileExW" { a2 } else { a1 };
                match self.vfs.find_first(&pat) {
                    Ok((h, first_path)) => {
                        write_win32_find_data_w(out_data, &first_path);
                        h
                    }
                    Err(e) => { self.set_last_error(e); INVALID_HANDLE_VALUE }
                }
            }
            ("kernel32.dll", "FindNextFileW") => {
                if let Some(next_path) = self.vfs.find_next(a0) {
                    write_win32_find_data_w(a1, &next_path);
                    1
                } else {
                    self.set_last_error(18); // ERROR_NO_MORE_FILES
                    0
                }
            }
            ("kernel32.dll", "FindClose") => {
                self.vfs.close_handle(a0);
                1
            }
            ("kernel32.dll", "GetDiskFreeSpaceExW") => {
                let free: u64 = 64u64 * 1024 * 1024 * 1024;
                if a1 != 0 { unsafe { *(a1 as *mut u64) = free }; }
                if a2 != 0 { unsafe { *(a2 as *mut u64) = free * 2 }; }
                if a3 != 0 { unsafe { *(a3 as *mut u64) = free }; }
                1
            }
            // --- SHELL32 ---
            ("shell32.dll", "CommandLineToArgvW") => {
                let cmd = read_utf16_str(a0);
                let args = parse_win_cmdline(&cmd);
                let argc = args.len();
                if a1 != 0 {
                    unsafe { *(a1 as *mut i32) = argc as i32 };
                }
                // Pack: [argc * 8 bytes of ptrs][utf16 strings with NULs]
                let ptr_table_bytes = (argc + 1) * 8;
                let total_u16: usize = args.iter().map(|s| s.encode_utf16().count() + 1).sum();
                let total_bytes = ptr_table_bytes + total_u16 * 2;
                let base = self.heap_alloc(total_bytes, true);
                let mut str_off = ptr_table_bytes;
                for (i, arg) in args.iter().enumerate() {
                    let s_ptr = base + str_off as u64;
                    unsafe { *((base + (i * 8) as u64) as *mut u64) = s_ptr };
                    let mut u16s: Vec<u16> = arg.encode_utf16().collect();
                    u16s.push(0);
                    unsafe { core::ptr::copy_nonoverlapping(u16s.as_ptr(), s_ptr as *mut u16, u16s.len()) };
                    str_off += u16s.len() * 2;
                }
                self.log_msg(&format!("[shell32] CommandLineToArgvW -> argc={} ({:?})", argc, args));
                base
            }
            ("shell32.dll", "SHGetKnownFolderPath") => {
                let path = "C:\\Users\\Player\\AppData\\LocalLow";
                let mut u16s: Vec<u16> = path.encode_utf16().collect();
                u16s.push(0);
                let ptr = self.heap_alloc(u16s.len() * 2, true);
                unsafe { core::ptr::copy_nonoverlapping(u16s.as_ptr(), ptr as *mut u16, u16s.len()) };
                if a3 != 0 {
                    unsafe { *(a3 as *mut u64) = ptr };
                }
                0 // S_OK
            }
            ("shell32.dll", "SHGetFolderPathW") | ("shell32.dll", "SHGetFolderPathA") => {
                let csidl = (a1 as u32) & 0xFF;
                let psz_path = stack_arg(0);
                let folder = match csidl {
                    0x05 | 0x2E => "C:\\Users\\Player\\Documents",
                    0x1A => "C:\\Users\\Player\\AppData\\Roaming",
                    0x1C => "C:\\Users\\Player\\AppData\\Local",
                    0x23 => "C:\\Users\\Player\\AppData\\LocalLow",
                    _ => "C:\\Users\\Player\\AppData\\LocalLow",
                };
                if psz_path != 0 {
                    if slot.symbol == "SHGetFolderPathW" {
                        write_utf16_buf(psz_path, 260, folder);
                    } else {
                        write_ascii_buf(psz_path, 260, folder);
                    }
                }
                0 // S_OK
            }

            // --- SHLWAPI ---
            ("shlwapi.dll", "PathFindFileNameW") => {
                if a0 == 0 {
                    0
                } else {
                    let mut last_after_sep = a0;
                    let mut p = a0 as *const u16;
                    for _ in 0..4096 {
                        let ch = unsafe { *p };
                        if ch == 0 {
                            break;
                        }
                        p = unsafe { p.add(1) };
                        if ch == b'\\' as u16 || ch == b'/' as u16 || ch == b':' as u16 {
                            last_after_sep = p as u64;
                        }
                    }
                    last_after_sep
                }
            }
            ("shlwapi.dll", "PathFindFileNameA") => {
                if a0 == 0 {
                    0
                } else {
                    let mut last_after_sep = a0;
                    let mut p = a0 as *const u8;
                    for _ in 0..4096 {
                        let ch = unsafe { *p };
                        if ch == 0 {
                            break;
                        }
                        p = unsafe { p.add(1) };
                        if ch == b'\\' || ch == b'/' || ch == b':' {
                            last_after_sep = p as u64;
                        }
                    }
                    last_after_sep
                }
            }
            ("shlwapi.dll", "PathFindExtensionW") => {
                if a0 == 0 {
                    0
                } else {
                    let mut last_dot: Option<u64> = None;
                    let mut p = a0 as *const u16;
                    for _ in 0..4096 {
                        let ch = unsafe { *p };
                        if ch == 0 {
                            break;
                        }
                        if ch == b'.' as u16 {
                            last_dot = Some(p as u64);
                        } else if ch == b'\\' as u16 || ch == b'/' as u16 {
                            last_dot = None;
                        }
                        p = unsafe { p.add(1) };
                    }
                    last_dot.unwrap_or(p as u64)
                }
            }
            ("shlwapi.dll", "PathFindExtensionA") => {
                if a0 == 0 {
                    0
                } else {
                    let mut last_dot: Option<u64> = None;
                    let mut p = a0 as *const u8;
                    for _ in 0..4096 {
                        let ch = unsafe { *p };
                        if ch == 0 {
                            break;
                        }
                        if ch == b'.' {
                            last_dot = Some(p as u64);
                        } else if ch == b'\\' || ch == b'/' {
                            last_dot = None;
                        }
                        p = unsafe { p.add(1) };
                    }
                    last_dot.unwrap_or(p as u64)
                }
            }
            ("shlwapi.dll", "PathRemoveFileSpecW") => {
                if a0 == 0 {
                    0
                } else {
                    let mut last_sep: Option<*mut u16> = None;
                    let mut p = a0 as *mut u16;
                    for _ in 0..4096 {
                        let ch = unsafe { *p };
                        if ch == 0 {
                            break;
                        }
                        if ch == b'\\' as u16 || ch == b'/' as u16 {
                            last_sep = Some(p);
                        }
                        p = unsafe { p.add(1) };
                    }
                    if let Some(sep) = last_sep {
                        unsafe { *sep = 0 };
                        1
                    } else {
                        0
                    }
                }
            }
            ("shlwapi.dll", "PathRemoveFileSpecA") => {
                if a0 == 0 {
                    0
                } else {
                    let mut last_sep: Option<*mut u8> = None;
                    let mut p = a0 as *mut u8;
                    for _ in 0..4096 {
                        let ch = unsafe { *p };
                        if ch == 0 {
                            break;
                        }
                        if ch == b'\\' || ch == b'/' {
                            last_sep = Some(p);
                        }
                        p = unsafe { p.add(1) };
                    }
                    if let Some(sep) = last_sep {
                        unsafe { *sep = 0 };
                        1
                    } else {
                        0
                    }
                }
            }
            ("shlwapi.dll", "PathFileExistsW") => {
                let p = read_utf16_str(a0);
                u64::from(self.vfs.file_attributes(&p) != u32::MAX)
            }
            ("shlwapi.dll", "PathFileExistsA") => {
                let p = read_cstr(a0);
                u64::from(self.vfs.file_attributes(&p) != u32::MAX)
            }
            ("shlwapi.dll", "PathIsDirectoryW") => {
                let p = read_utf16_str(a0);
                let attr = self.vfs.file_attributes(&p);
                u64::from(attr != u32::MAX && (attr & 0x10) != 0)
            }
            ("shlwapi.dll", "PathIsDirectoryA") => {
                let p = read_cstr(a0);
                let attr = self.vfs.file_attributes(&p);
                u64::from(attr != u32::MAX && (attr & 0x10) != 0)
            }
            ("kernel32.dll", "DisableThreadLibraryCalls") => 1,
            ("kernel32.dll", "CreateDirectoryA") => {
                let p = read_cstr(a0);
                let host = self.vfs.resolve_win_path(&p);
                u64::from(std::fs::create_dir_all(host).is_ok())
            }
            ("kernel32.dll", "DeleteFileA") => {
                let p = read_cstr(a0);
                let host = self.vfs.resolve_win_path(&p);
                u64::from(std::fs::remove_file(host).is_ok())
            }
            ("kernel32.dll", "GetPrivateProfileStringA") | ("kernel32.dll", "GetPrivateProfileStringW") => {
                let is_w = slot.symbol == "GetPrivateProfileStringW";
                let section = if is_w { read_utf16_str(a0) } else { read_cstr(a0) };
                let key = if is_w { read_utf16_str(a1) } else { read_cstr(a1) };
                let default_val = if is_w { read_utf16_str(a2) } else { read_cstr(a2) };
                let ret_buf = a3;
                let buf_size = stack_arg(0) as usize;
                let file_name = if is_w { read_utf16_str(stack_arg(1)) } else { read_cstr(stack_arg(1)) };
                let val = read_ini_value(&self.vfs.resolve_win_path(&file_name), &section, &key)
                    .unwrap_or(default_val);
                if ret_buf != 0 && buf_size > 0 {
                    if is_w {
                        write_utf16_buf(ret_buf, buf_size, &val) as u64
                    } else {
                        write_ascii_buf(ret_buf, buf_size, &val) as u64
                    }
                } else {
                    0
                }
            }
            ("kernel32.dll", "GetPrivateProfileIntA") | ("kernel32.dll", "GetPrivateProfileIntW") => {
                let is_w = slot.symbol == "GetPrivateProfileIntW";
                let section = if is_w { read_utf16_str(a0) } else { read_cstr(a0) };
                let key = if is_w { read_utf16_str(a1) } else { read_cstr(a1) };
                let default_int = a2 as i32;
                let file_name = if is_w { read_utf16_str(a3) } else { read_cstr(a3) };
                let res = read_ini_value(&self.vfs.resolve_win_path(&file_name), &section, &key)
                    .and_then(|s| s.trim().parse::<i32>().ok())
                    .unwrap_or(default_int);
                res as u32 as u64
            }
            ("kernel32.dll", "GetStartupInfoW") | ("kernel32.dll", "GetStartupInfoA") => {
                if a0 != 0 {
                    unsafe {
                        core::ptr::write_bytes(a0 as *mut u8, 0, 104);
                        *(a0 as *mut u32) = 104;
                    }
                }
                0
            }
            ("kernel32.dll", "GetModuleHandleW") => {
                let s = if a0 == 0 { None } else { Some(read_utf16_str(a0)) };
                self.resolve_module_handle(s.as_deref(), false)
            }
            ("kernel32.dll", "GetModuleHandleA") => {
                let s = if a0 == 0 { None } else { Some(read_cstr(a0)) };
                self.resolve_module_handle(s.as_deref(), false)
            }
            ("kernel32.dll", "GetModuleHandleExW") => {
                let flags = a0 as u32;
                let h = if (flags & 4) != 0 {
                    // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    self.get_delegate().map(|d| d.main_exe_base()).unwrap_or(0)
                } else {
                    let s = if a1 == 0 { None } else { Some(read_utf16_str(a1)) };
                    self.resolve_module_handle(s.as_deref(), false)
                };
                if a2 != 0 {
                    unsafe { *(a2 as *mut u64) = h };
                }
                u64::from(h != 0)
            }
            ("kernel32.dll", "LoadLibraryW") | ("kernel32.dll", "LoadLibraryExW") => {
                let s = read_utf16_str(a0);
                self.resolve_module_handle(Some(&s), true)
            }
            ("kernel32.dll", "LoadLibraryA") | ("kernel32.dll", "LoadLibraryExA") => {
                let s = read_cstr(a0);
                self.resolve_module_handle(Some(&s), true)
            }
            ("kernel32.dll", "FreeLibrary") => 1,
            ("kernel32.dll", "GetProcAddress") => self.resolve_proc_address(a0, a1),
            ("kernel32.dll", sym @ ("GetModuleFileNameW" | "GetModuleFileNameA")) => {
                let name = self
                    .get_delegate()
                    .and_then(|d| d.module_name_for_base(a0))
                    .unwrap_or_else(|| "ZeroParades.exe".to_string());
                let plugin_candidate = format!("C:\\Game\\ZeroParades_Data\\Plugins\\x86_64\\{}", name);
                let full = if self.vfs.resolve_win_path(&plugin_candidate).is_file() {
                    plugin_candidate
                } else {
                    format!("C:\\Game\\{}", name)
                };
                if sym == "GetModuleFileNameW" {
                    write_utf16_buf(a1, a2 as usize, &full) as u64
                } else {
                    write_ascii_buf(a1, a2 as usize, &full) as u64
                }
            }
            ("kernel32.dll", "GetCurrentDirectoryW") => write_utf16_buf(a1, a0 as usize, "C:\\Game") as u64,
            ("kernel32.dll", "GetCurrentDirectoryA") => write_ascii_buf(a1, a0 as usize, "C:\\Game") as u64,
            ("kernel32.dll", "GetTempPathW") => write_utf16_buf(a1, a0 as usize, "C:\\Temp\\") as u64,
            ("kernel32.dll", "GetWindowsDirectoryW") => write_utf16_buf(a0, a1 as usize, "C:\\Windows") as u64,
            ("kernel32.dll", "GetSystemDirectoryW") => write_utf16_buf(a0, a1 as usize, "C:\\Windows\\System32") as u64,
            ("kernel32.dll", "GetSystemDirectoryA") => write_ascii_buf(a0, a1 as usize, "C:\\Windows\\System32") as u64,
            ("kernel32.dll", "GetFullPathNameW") => {
                let src = read_utf16_str(a0);
                let out = if src.contains(':') { src } else { format!("C:\\Game\\{}", src.trim_start_matches('\\')) };
                write_utf16_buf(a2, a1 as usize, &out) as u64
            }
            ("kernel32.dll", "OutputDebugStringA") => {
                let s = read_cstr(a0);
                self.log_msg(&format!("[guest-dbg] {}", s.trim_end()));
                0
            }
            ("kernel32.dll", "OutputDebugStringW") => {
                let s = read_utf16_str(a0);
                self.log_msg(&format!("[guest-dbg] {}", s.trim_end()));
                0
            }
            ("kernel32.dll", "ExitProcess") | ("kernel32.dll", "TerminateProcess") => {
                let code = if slot.symbol == "ExitProcess" { a0 as u32 } else { a1 as u32 };
                self.log_msg(&format!("[proc] {}({})", slot.symbol, code));
                let del = self.get_delegate().cloned();
                if let Some(del) = del {
                    del.on_process_exit(code);
                }
                0
            }
            ("kernel32.dll", "ExitThread")
            | ("kernel32.dll", "RtlExitUserThread")
            | ("ntdll.dll", "RtlExitUserThread")
            | ("msvcrt.dll", "_endthread")
            | ("msvcrt.dll", "_endthreadex") => {
                let code = if slot.symbol == "_endthread" { 0 } else { a0 as u32 };
                let del = self.get_delegate().cloned();
                if let Some(del) = del {
                    del.on_thread_exit(ctx, code);
                }
                code as u64
            }
            ("kernel32.dll", "FreeLibraryAndExitThread") => {
                let code = a1 as u32;
                let del = self.get_delegate().cloned();
                if let Some(del) = del {
                    del.on_thread_exit(ctx, code);
                }
                code as u64
            }
            ("kernel32.dll", "TerminateThread") => 1,
            (_, "AppPolicyGetThreadInitializationType") => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 0 }; } // AppPolicyThreadInitializationType_None
                0
            }
            (_, "AppPolicyGetProcessTerminationMethod") => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 0 }; } // ExitProcess
                0
            }
            ("kernel32.dll", "GetStdHandle") => match a0 as i32 {
                -10 => 0x10,
                -11 => 0x14,
                -12 => 0x18,
                _ => INVALID_HANDLE_VALUE,
            },
            ("kernel32.dll", "GetFileType") => match a0 {
                0x10 | 0x14 | 0x18 => 2, // FILE_TYPE_CHAR
                _ => 1,                  // FILE_TYPE_DISK
            },
            ("kernel32.dll", "AreFileApisANSI") => 1,
            ("kernel32.dll", "InitializeSListHead") => {
                if a0 != 0 {
                    unsafe { core::ptr::write_bytes(a0 as *mut u8, 0, 16) };
                }
                0
            }
            ("kernel32.dll", "GetACP")
            | ("kernel32.dll", "GetOEMCP")
            | ("kernel32.dll", "GetConsoleCP")
            | ("kernel32.dll", "GetConsoleOutputCP") => 65001,
            ("kernel32.dll", "GetThreadLocale") | ("kernel32.dll", "GetUserDefaultLCID") => 0x0409,
            ("kernel32.dll", "GetLocaleInfoW") => {
                // a0=Locale, a1=LCType, a2=lpLCData, a3=cchData
                let lctype = (a1 as u32) & 0x0FFF_FFFF;
                let s = match lctype {
                    0x5C => "en-US",
                    0x59 => "en",
                    0x5A => "US",
                    0x0E => ".",
                    0x0F => ",",
                    0x1004 => "UTF-8",
                    _ => "en-US",
                };
                if a3 == 0 || a2 == 0 {
                    (s.encode_utf16().count() + 1) as u64
                } else {
                    (write_utf16_buf(a2, a3 as usize, s) + 1) as u64
                }
            }
            ("kernel32.dll", "SetThreadErrorMode") => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 0 }; }
                1
            }
            ("kernel32.dll", "IsValidCodePage") => 1,
            ("kernel32.dll", "GetCPInfo") => {
                if a1 != 0 {
                    unsafe {
                        core::ptr::write_bytes(a1 as *mut u8, 0, 20);
                        *(a1 as *mut u32) = 1; // MaxCharSize
                        *((a1 + 4) as *mut u8) = b'?';
                    }
                }
                1
            }
            ("kernel32.dll", "MultiByteToWideChar") => {
                let src_len = a3 as i32;
                let dst_ptr = stack_arg(0);
                let dst_cap = stack_arg(1) as i32;
                let src = if src_len < 0 {
                    let mut s = read_cstr(a2);
                    s.push('\0');
                    s
                } else {
                    let bytes = unsafe { core::slice::from_raw_parts(a2 as *const u8, src_len as usize) };
                    String::from_utf8_lossy(bytes).into_owned()
                };
                let utf16: Vec<u16> = src.encode_utf16().collect();
                if dst_cap == 0 || dst_ptr == 0 {
                    utf16.len() as u64
                } else {
                    let n = utf16.len().min(dst_cap as usize);
                    unsafe { core::ptr::copy_nonoverlapping(utf16.as_ptr(), dst_ptr as *mut u16, n) };
                    n as u64
                }
            }
            ("kernel32.dll", "WideCharToMultiByte") => {
                let src_len = a3 as i32;
                let dst_ptr = stack_arg(0);
                let dst_cap = stack_arg(1) as i32;
                let src = if src_len < 0 {
                    let mut s = read_utf16_str(a2);
                    s.push('\0');
                    s
                } else {
                    let units = unsafe { core::slice::from_raw_parts(a2 as *const u16, src_len as usize) };
                    String::from_utf16_lossy(units)
                };
                let bytes = src.as_bytes();
                if dst_cap == 0 || dst_ptr == 0 {
                    bytes.len() as u64
                } else {
                    let n = bytes.len().min(dst_cap as usize);
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst_ptr as *mut u8, n) };
                    n as u64
                }
            }

            // --- KERNEL32: Timing & System Info ---
            ("kernel32.dll", "QueryPerformanceFrequency") => {
                if a0 != 0 {
                    unsafe { *(a0 as *mut i64) = self.sync.qpc_frequency() };
                }
                1
            }
            ("kernel32.dll", "QueryPerformanceCounter") => {
                if a0 != 0 {
                    unsafe { *(a0 as *mut i64) = self.sync.qpc_counter() };
                }
                1
            }
            ("kernel32.dll", "GetSystemTimeAsFileTime") | ("kernel32.dll", "GetSystemTimePreciseAsFileTime") => {
                if a0 != 0 {
                    let unix_100ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| (d.as_nanos() / 100) as u64)
                        .unwrap_or(0);
                    let ft = unix_100ns.wrapping_add(116_444_736_000_000_000);
                    unsafe { *(a0 as *mut u64) = ft };
                }
                0
            }
            ("kernel32.dll", "GetTickCount") => self.sync.tick_count64() & 0xFFFF_FFFF,
            ("kernel32.dll", "GetTickCount64") => self.sync.tick_count64(),
            ("kernel32.dll", "GetLastError") => self.get_last_error() as u64,
            ("kernel32.dll", "SetLastError") => {
                self.set_last_error(a0 as u32);
                0
            }
            ("kernel32.dll", "GetCurrentProcessId") => 1001,
            ("kernel32.dll", "GetCurrentProcess") => u64::MAX,
            ("kernel32.dll", "GetCurrentThread") => u64::MAX - 1,
            ("kernel32.dll", "GetCurrentThreadId") => current_tid(),
            ("kernel32.dll", "GetCurrentProcessorNumber") => 0,
            ("kernel32.dll", "IsDebuggerPresent") => 0,
            ("kernel32.dll", "SetUnhandledExceptionFilter") => 0,
            ("kernel32.dll", "SetErrorMode") | ("kernel32.dll", "GetErrorMode") => 0,
            ("kernel32.dll", "SwitchToThread") => {
                std::thread::yield_now();
                1
            }
            ("kernel32.dll", "IsProcessorFeaturePresent") => match a0 as u32 {
                6 | 10 | 12 | 13 | 14 | 17 | 23 | 36 | 37 | 38 => 1,
                _ => 0,
            },
            ("kernel32.dll", "GetSystemInfo") | ("kernel32.dll", "GetNativeSystemInfo") => {
                if a0 != 0 {
                    unsafe {
                        core::ptr::write_bytes(a0 as *mut u8, 0, 48);
                        *(a0 as *mut u16) = 9;
                        *((a0 + 4) as *mut u32) = 4096;
                        *((a0 + 8) as *mut u64) = 0x10000;
                        *((a0 + 16) as *mut u64) = 0x7FFF_FFFE_FFFF;
                        *((a0 + 24) as *mut u64) = 0x3F; // 6 cores
                        *((a0 + 32) as *mut u32) = 6;
                        *((a0 + 36) as *mut u32) = 8664;
                        *((a0 + 40) as *mut u32) = 65536;
                    }
                }
                0
            }
            ("kernel32.dll", "GetLogicalProcessorInformationEx") => {
                let rel = a0 as u32;
                let buf = a1;
                let ret_len_ptr = a2;
                let cap = if ret_len_ptr != 0 {
                    unsafe { *(ret_len_ptr as *const u32) as usize }
                } else {
                    0
                };
                // Build a clean 6-core topology response (optimal for 8-core Dimensity 8500-Ultra)
                let mut data: Vec<u8> = Vec::new();
                let mut push_core = |mask: u64| {
                    let mut rec = [0u8; 48];
                    rec[0..4].copy_from_slice(&0u32.to_le_bytes()); // RelationProcessorCore
                    rec[4..8].copy_from_slice(&48u32.to_le_bytes());
                    rec[30..32].copy_from_slice(&1u16.to_le_bytes()); // GroupCount = 1
                    rec[32..40].copy_from_slice(&mask.to_le_bytes()); // GroupMask.Mask
                    data.extend_from_slice(&rec);
                };
                match rel {
                    0 => {
                        for i in 0..6u64 { push_core(1u64 << i); }
                    }
                    2 => {
                        let mut rec = [0u8; 56];
                        rec[0..4].copy_from_slice(&2u32.to_le_bytes());
                        rec[4..8].copy_from_slice(&56u32.to_le_bytes());
                        rec[8] = 1; // L1
                        rec[9] = 8;
                        rec[10..12].copy_from_slice(&64u16.to_le_bytes());
                        rec[12..16].copy_from_slice(&(65536u32).to_le_bytes());
                        rec[16..20].copy_from_slice(&2u32.to_le_bytes()); // CacheData
                        rec[38..40].copy_from_slice(&1u16.to_le_bytes()); // GroupCount
                        rec[40..48].copy_from_slice(&0x3Fu64.to_le_bytes());
                        data.extend_from_slice(&rec);
                    }
                    3 => {
                        let mut rec = [0u8; 48];
                        rec[0..4].copy_from_slice(&3u32.to_le_bytes()); // RelationProcessorPackage
                        rec[4..8].copy_from_slice(&48u32.to_le_bytes());
                        rec[30..32].copy_from_slice(&1u16.to_le_bytes());
                        rec[32..40].copy_from_slice(&0x3Fu64.to_le_bytes());
                        data.extend_from_slice(&rec);
                    }
                    4 => {
                        let mut rec = [0u8; 80];
                        rec[0..4].copy_from_slice(&4u32.to_le_bytes()); // RelationGroup
                        rec[4..8].copy_from_slice(&80u32.to_le_bytes());
                        rec[8..10].copy_from_slice(&1u16.to_le_bytes()); // MaximumGroupCount
                        rec[10..12].copy_from_slice(&1u16.to_le_bytes()); // ActiveGroupCount
                        rec[32] = 6; // MaximumProcessorCount
                        rec[33] = 6; // ActiveProcessorCount
                        rec[72..80].copy_from_slice(&0x3Fu64.to_le_bytes()); // ActiveProcessorMask
                        data.extend_from_slice(&rec);
                    }
                    _ => {
                        for i in 0..6u64 { push_core(1u64 << i); }
                    }
                }
                if ret_len_ptr != 0 {
                    unsafe { *(ret_len_ptr as *mut u32) = data.len() as u32 };
                }
                if buf == 0 || cap < data.len() {
                    self.set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
                    0
                } else {
                    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), buf as *mut u8, data.len()) };
                    self.set_last_error(0);
                    1
                }
            }
            ("kernel32.dll", "GetProcessAffinityMask") => {
                if a1 != 0 { unsafe { *(a1 as *mut u64) = 0x3F }; }
                if a2 != 0 { unsafe { *(a2 as *mut u64) = 0x3F }; }
                1
            }
            ("kernel32.dll", "GetActiveProcessorCount") | ("kernel32.dll", "GetMaximumProcessorCount") => 6,
            ("kernel32.dll", "GetActiveProcessorGroupCount") | ("kernel32.dll", "GetMaximumProcessorGroupCount") => 1,
            ("kernel32.dll", "SetProcessAffinityMask") => 1,
            ("kernel32.dll", "CreateThread") => {
                let stack_size = a1 as usize;
                let start_addr = a2;
                let param = a3;
                let flags = stack_arg(0) as u32;
                let tid_ptr = stack_arg(1);
                let suspended = (flags & 0x4) != 0;
                let del = self.get_delegate().cloned();
                if let Some(del) = del {
                    let (h, tid) = del.spawn_guest_thread(start_addr, param, stack_size, suspended);
                    if tid_ptr != 0 {
                        unsafe { *(tid_ptr as *mut u32) = tid };
                    }
                    self.log_msg(&format!(
                        "[thread] CreateThread(start=0x{:X}, param=0x{:X}, susp={}) -> handle=0x{:X}, tid={}",
                        start_addr, param, suspended, h, tid
                    ));
                    h
                } else {
                    0
                }
            }
            ("kernel32.dll", "ResumeThread") => {
                let del = self.get_delegate().cloned();
                if let Some(del) = del {
                    del.resume_guest_thread(a0) as u64
                } else {
                    0
                }
            }
            ("kernel32.dll", "SuspendThread") => 0,
            ("kernel32.dll", "SetThreadPriority") => {
                if let Some(d)=self.get_delegate(){ d.thread_settings(a0,None,Some(a1 as i32)); }
                1
            },
            ("kernel32.dll", "GetThreadPriority") => self.get_delegate().map_or(0,|d|d.thread_settings(a0,None,None) as u32 as u64),
            ("kernel32.dll", "SetThreadAffinityMask") => 0x3F,
            ("kernel32.dll", "SetThreadIdealProcessor") => 0,
            ("kernel32.dll", "SetThreadDescription") => {
                if a1!=0 { if let Some(d)=self.get_delegate(){d.thread_settings(a0,Some(read_utf16_str(a1)),None);} }
                0
            },
            ("kernel32.dll", "GetThreadId") => (a0 & 0xFFFF_FFFF) as u64,
            ("kernel32.dll", "GetExitCodeThread") => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 0 }; }
                1
            }
            ("kernel32.dll", "GlobalMemoryStatusEx") => {
                if a0 != 0 {
                    // Report real live memory pressure against a tight 2.0 GiB mobile process budget
                    // so Unity Asset GC, Boehm GC, and FMOD actively trim caches before ZRAM thrashing!
                    let total_phys: u64 = 2048 * 1024 * 1024;
                    let used = self
                        .heap_live_bytes
                        .load(Ordering::Relaxed)
                        .saturating_add(self.vm_committed_bytes.load(Ordering::Relaxed));
                    let avail = total_phys.saturating_sub(used).max(128 * 1024 * 1024);
                    let load_pct = (((total_phys - avail) * 100) / total_phys).clamp(55, 95) as u32;
                    unsafe {
                        *((a0 + 4) as *mut u32) = load_pct;
                        *((a0 + 8) as *mut u64) = total_phys;
                        *((a0 + 16) as *mut u64) = avail;
                        *((a0 + 24) as *mut u64) = total_phys + 512 * 1024 * 1024;
                        *((a0 + 32) as *mut u64) = avail + 256 * 1024 * 1024;
                        *((a0 + 40) as *mut u64) = 128u64 * 1024 * 1024 * 1024;
                        *((a0 + 48) as *mut u64) = 120u64 * 1024 * 1024 * 1024;
                    }
                }
                1
            }

            // --- KERNEL32: Memory & Heaps ---
            ("kernel32.dll", "VirtualAlloc") => {
                let caller = if ctx.regs[4] >= 0x10000 {
                    unsafe { core::ptr::read_unaligned(ctx.regs[4] as *const u64) }
                } else {
                    0
                };
                self.virtual_alloc_with_caller(a0, a1 as usize, a2 as u32, a3 as u32, caller)
            }
            ("kernel32.dll", "VirtualQuery") => self.virtual_query(a0, a1, a2 as usize) as u64,
            ("kernel32.dll", "VirtualFree") => {
                u64::from(self.virtual_free(a0, a1 as usize, a2 as u32))
            }
            ("kernel32.dll", "VirtualProtect") => {
                if let Some(old) = self.virtual_protect(a0, a1 as usize, a2 as u32) {
                    if a3 != 0 { unsafe { *(a3 as *mut u32) = old }; }
                    1
                } else {
                    self.set_last_error(487);
                    0
                }
            }
            ("kernel32.dll", "GetProcessHeap") => 0xDEAD_0001,
            ("kernel32.dll", "HeapCreate") => 0xDEAD_0002,
            ("kernel32.dll", "HeapAlloc") => self.heap_alloc(a2 as usize, (a1 & 0x8) != 0),
            ("kernel32.dll", "HeapReAlloc") => self.heap_realloc(a2, a3 as usize, (a1 & 0x8) != 0),
            ("kernel32.dll", "HeapSize") => self.heap_size(a2) as u64,
            ("kernel32.dll", "HeapFree") => {
                self.heap_free(a2);
                1
            }
            ("kernel32.dll", "HeapSetInformation") | ("kernel32.dll", "HeapQueryInformation") => 1,
            ("kernel32.dll", "LocalAlloc") | ("kernel32.dll", "GlobalAlloc") => {
                self.heap_alloc(a1 as usize, (a0 & 0x40) != 0)
            }
            ("kernel32.dll", "LocalReAlloc") | ("kernel32.dll", "GlobalReAlloc") => {
                self.heap_realloc(a0, a1 as usize, (a2 & 0x40) != 0)
            }
            ("kernel32.dll", "LocalFree") | ("kernel32.dll", "GlobalFree") => {
                self.heap_free(a0);
                0
            }
            ("kernel32.dll", "GlobalLock") => a0,
            ("kernel32.dll", "GlobalUnlock") => 1,
            ("kernel32.dll", "K32GetProcessMemoryInfo") | ("psapi.dll", "GetProcessMemoryInfo") => {
                if a1 != 0 && a2 >= 72 {
                    let used = self
                        .heap_live_bytes
                        .load(Ordering::Relaxed)
                        .saturating_add(self.vm_committed_bytes.load(Ordering::Relaxed))
                        .max(256 * 1024 * 1024);
                    let peak = self
                        .heap_peak_bytes
                        .load(Ordering::Relaxed)
                        .saturating_add(self.vm_committed_bytes.load(Ordering::Relaxed))
                        .max(used);
                    unsafe {
                        core::ptr::write_bytes(a1 as *mut u8, 0, a2 as usize);
                        *(a1 as *mut u32) = a2 as u32;
                        *((a1 + 8) as *mut u64) = peak;  // PeakWorkingSetSize
                        *((a1 + 16) as *mut u64) = used; // WorkingSetSize
                        *((a1 + 56) as *mut u64) = used; // PagefileUsage
                        *((a1 + 64) as *mut u64) = peak; // PeakPagefileUsage
                    }
                }
                1
            }
            ("kernel32.dll", "EncodePointer") | ("kernel32.dll", "DecodePointer") => a0,

            // --- KERNEL32 + synch: Synchronization, CriticalSection, InitOnce, SList, Threadpool, TLS ---
            ("kernel32.dll", "InitializeCriticalSection")
            | ("kernel32.dll", "InitializeCriticalSectionAndSpinCount")
            | ("kernel32.dll", "InitializeCriticalSectionEx")
            | ("ntdll.dll", "RtlInitializeCriticalSection")
            | ("ntdll.dll", "RtlInitializeCriticalSectionAndSpinCount")
            | ("ntdll.dll", "RtlInitializeCriticalSectionEx") => {
                self.sync.initialize_critical_section(a0);
                if eff_dll == "ntdll.dll" { 0 } else { 1 }
            }
            ("kernel32.dll", "EnterCriticalSection") | ("ntdll.dll", "RtlEnterCriticalSection") => {
                self.sync.enter_critical_section(a0, tid_key);
                0
            }
            ("kernel32.dll", "TryEnterCriticalSection") | ("ntdll.dll", "RtlTryEnterCriticalSection") => {
                u64::from(self.sync.try_enter_critical_section(a0, tid_key))
            }
            ("kernel32.dll", "LeaveCriticalSection") | ("ntdll.dll", "RtlLeaveCriticalSection") => {
                self.sync.leave_critical_section(a0, tid_key);
                0
            }
            ("kernel32.dll", "DeleteCriticalSection") | ("ntdll.dll", "RtlDeleteCriticalSection") => {
                self.sync.delete_critical_section(a0);
                0
            }
            ("kernel32.dll", "InitOnceBeginInitialize") => {
                let (ok, pending, ctx_val) = self.sync.init_once_begin(a0, a1 as u32);
                if a2 != 0 {
                    unsafe { *(a2 as *mut u32) = u32::from(pending) };
                }
                if a3 != 0 && ok && !pending {
                    unsafe { *(a3 as *mut u64) = ctx_val };
                }
                u64::from(ok)
            }
            ("kernel32.dll", "InitOnceComplete") => {
                u64::from(self.sync.init_once_complete(a0, a1 as u32, a2))
            }
            ("kernel32.dll", "InitOnceExecuteOnce") => {
                // BOOL InitOnceExecuteOnce(PINIT_ONCE a0, PINIT_ONCE_FN a1, PVOID a2, LPVOID* a3)
                let (ok, pending, ctx_val) = self.sync.init_once_begin(a0, 0);
                if !ok {
                    0
                } else if pending {
                    let cb_ok = if a1 != 0 {
                        if let Some(del) = self.get_delegate() {
                            del.call_guest_callback(ctx, a1, a0, a2, a3, 0) != 0
                        } else {
                            false
                        }
                    } else {
                        true
                    };
                    if cb_ok {
                        let out_ctx = if a3 != 0 { unsafe { *(a3 as *const u64) } } else { 0 };
                        self.sync.init_once_complete(a0, 0, out_ctx);
                        1
                    } else {
                        self.sync.init_once_complete(a0, 4, 0); // INIT_ONCE_INIT_FAILED
                        0
                    }
                } else {
                    if a3 != 0 {
                        unsafe { *(a3 as *mut u64) = ctx_val };
                    }
                    1
                }
            }
            ("kernel32.dll", "CreateEventW") | ("kernel32.dll", "CreateEventA") => {
                self.sync.create_event(a1 != 0, a2 != 0)
            }
            ("kernel32.dll", "CreateEventExW") => {
                let flags = a2 as u32;
                self.sync.create_event((flags & 1) != 0, (flags & 2) != 0)
            }
            ("kernel32.dll", "SetEvent") => u64::from(self.sync.set_event(a0)),
            ("kernel32.dll", "ResetEvent") => u64::from(self.sync.reset_event(a0)),
            ("kernel32.dll", "CreateWaitableTimerA")
            | ("kernel32.dll", "CreateWaitableTimerW") => self.sync.create_waitable_timer(a1 != 0),
            ("kernel32.dll", "CreateWaitableTimerExW") => {
                self.sync.create_waitable_timer((a2 & 1) != 0)
            }
            ("kernel32.dll", "SetWaitableTimer") | ("kernel32.dll", "SetWaitableTimerEx") => {
                let due = if a1 != 0 { unsafe { *(a1 as *const i64) } } else { 0 };
                u64::from(self.sync.set_waitable_timer(a0, due, a2 as i32))
            }
            ("kernel32.dll", "CancelWaitableTimer") => {
                u64::from(self.sync.cancel_waitable_timer(a0))
            }
            ("kernel32.dll", "CreateSemaphoreA")
            | ("kernel32.dll", "CreateSemaphoreW")
            | ("kernel32.dll", "CreateSemaphoreExW") => {
                self.sync.create_semaphore(a1 as i32, a2 as i32)
            }
            ("kernel32.dll", "ReleaseSemaphore") => {
                if let Some(prev) = self.sync.release_semaphore(a0, a1 as i32) {
                    if a2 != 0 {
                        unsafe { *(a2 as *mut i32) = prev };
                    }
                    1
                } else {
                    0
                }
            }
            ("kernel32.dll", "SignalObjectAndWait") => {
                if !self.sync.set_event(a0) && !self.sync.release_mutex(a0, tid_key) {
                    let _ = self.sync.release_semaphore(a0, 1);
                }
                self.sync.wait_single_tid(a1, a2 as u32, tid_key) as u64
            }
            ("kernel32.dll", "WaitForSingleObject") | ("kernel32.dll", "WaitForSingleObjectEx") => {
                self.sync.wait_single_tid(a0, a1 as u32, tid_key) as u64
            }
            ("kernel32.dll", "WaitForMultipleObjects") | ("kernel32.dll", "WaitForMultipleObjectsEx") => {
                let count = (a0 as usize).min(64);
                let handles = if a1 != 0 && count > 0 {
                    unsafe { core::slice::from_raw_parts(a1 as *const u64, count) }
                } else {
                    &[]
                };
                self.sync.wait_multiple_tid(handles, a2 != 0, a3 as u32, tid_key) as u64
            }
            ("kernel32.dll", "WaitOnAddress") => {
                let ok = self.sync.wait_on_address(a0, a1, a2 as usize, a3 as u32);
                self.set_last_error(if ok { 0 } else { 1460 }); // ERROR_TIMEOUT
                u64::from(ok)
            }
            ("kernel32.dll", "WakeByAddressSingle") => {
                self.sync.wake_by_address(a0, false);
                0
            }
            ("kernel32.dll", "WakeByAddressAll") => {
                self.sync.wake_by_address(a0, true);
                0
            }
            ("kernel32.dll", "InitializeConditionVariable") => {
                if a0 != 0 {
                    unsafe { core::ptr::write_unaligned(a0 as *mut u64, 0) };
                }
                0
            }
            ("kernel32.dll", "WakeConditionVariable" | "WakeAllConditionVariable") => {
                self.sync.wake_condition_variable(a0, slot.symbol == "WakeAllConditionVariable");
                0
            }
            ("kernel32.dll", "SleepConditionVariableSRW" | "SleepConditionVariableCS") => {
                let signaled = if slot.symbol == "SleepConditionVariableSRW" {
                    let shared = a3 as u32 == 1; // CONDITION_VARIABLE_LOCKMODE_SHARED
                    self.sync.sleep_condition_variable_srw(a0, a1, a2 as u32, shared)
                } else {
                    self.sync.sleep_condition_variable_cs(a0, a1, a2 as u32, tid_key)
                };
                if !signaled {
                    self.set_last_error(1460); // ERROR_TIMEOUT
                }
                u64::from(signaled)
            }
            ("kernel32.dll", "InitializeSRWLock") | ("ntdll.dll", "RtlInitializeSRWLock") => {
                self.sync.initialize_srw_lock(a0);
                0
            }
            ("kernel32.dll", "AcquireSRWLockExclusive") | ("ntdll.dll", "RtlAcquireSRWLockExclusive") => {
                self.sync.acquire_srw_exclusive(a0);
                0
            }
            ("kernel32.dll", "TryAcquireSRWLockExclusive") | ("ntdll.dll", "RtlTryAcquireSRWLockExclusive") => {
                u64::from(self.sync.try_acquire_srw_exclusive(a0))
            }
            ("kernel32.dll", "ReleaseSRWLockExclusive") | ("ntdll.dll", "RtlReleaseSRWLockExclusive") => {
                self.sync.release_srw_exclusive(a0);
                0
            }
            ("kernel32.dll", "AcquireSRWLockShared") | ("ntdll.dll", "RtlAcquireSRWLockShared") => {
                self.sync.acquire_srw_shared(a0);
                0
            }
            ("kernel32.dll", "TryAcquireSRWLockShared") | ("ntdll.dll", "RtlTryAcquireSRWLockShared") => {
                u64::from(self.sync.try_acquire_srw_shared(a0))
            }
            ("kernel32.dll", "ReleaseSRWLockShared") | ("ntdll.dll", "RtlReleaseSRWLockShared") => {
                self.sync.release_srw_shared(a0);
                0
            }
            // Win64 SList (16-byte SLIST_HEADER: [0..8] next_ptr, [8..16] depth/seq)
            // Uses dedicated host `slist_lock` so guest SLIST_HEADER->Next is NEVER mutated by SRWLOCK state!
            ("ntdll.dll", "RtlInitializeSListHead") => {
                if a0 != 0 {
                    unsafe { core::ptr::write_bytes(a0 as *mut u8, 0, 16) };
                }
                0
            }
            ("kernel32.dll", "QueryDepthSList") | ("ntdll.dll", "RtlQueryDepthSList") => {
                if a0 != 0 {
                    unsafe { *((a0 + 8) as *const u16) as u64 }
                } else {
                    0
                }
            }
            // Threadpool Work & Timer APIs
            ("kernel32.dll", "CreateThreadpoolWork") => {
                let h = self.next_tp_handle.fetch_add(4, Ordering::Relaxed);
                self.tp_works.lock().insert(h, ThreadpoolWork { callback: a0, context: a1 });
                h
            }
            ("kernel32.dll", "SubmitThreadpoolWork") => {
                let work = self.tp_works.lock().get(&a0).map(|w| (w.callback, w.context));
                if let Some((cb, param)) = work {
                    if cb != 0 {
                        if let Some(del) = self.get_delegate() {
                            let _ = del.call_guest_callback(ctx, cb, 0, param, a0, 0);
                        }
                    }
                }
                0
            }
            ("kernel32.dll", "WaitForThreadpoolWorkCallbacks") => 0,
            ("kernel32.dll", "CloseThreadpoolWork") => {
                self.tp_works.lock().remove(&a0);
                0
            }
            ("kernel32.dll", "CreateThreadpoolTimer") => {
                let h = self.next_tp_handle.fetch_add(4, Ordering::Relaxed);
                self.tp_timers.lock().insert(h, ThreadpoolTimer { _callback: a0, _context: a1 });
                h
            }
            ("kernel32.dll", "SetThreadpoolTimer") | ("kernel32.dll", "WaitForThreadpoolTimerCallbacks") => 0,
            ("kernel32.dll", "CloseThreadpoolTimer") => {
                self.tp_timers.lock().remove(&a0);
                0
            }
            ("kernel32.dll", "TlsAlloc") | ("kernel32.dll", "FlsAlloc") => self.sync.tls_alloc() as u64,
            ("kernel32.dll", "TlsGetValue") | ("kernel32.dll", "FlsGetValue") | ("kernel32.dll", "FlsGetValue2") => {
                self.sync.tls_get(tid_key, a0 as u32)
            }
            ("kernel32.dll", "TlsSetValue") | ("kernel32.dll", "FlsSetValue") => {
                self.sync.tls_set(tid_key, a0 as u32, a1);
                1
            }
            ("kernel32.dll", "TlsFree") | ("kernel32.dll", "FlsFree") => 1,
            ("kernel32.dll", "RtlPcToFileHeader") | ("ntdll.dll", "RtlPcToFileHeader") => {
                let del = self.get_delegate().cloned();
                let base = del.and_then(|d| d.module_base_for_pc(a0)).unwrap_or(0);
                if a1 != 0 {
                    unsafe { *(a1 as *mut u64) = base };
                }
                base
            }

            // --- KERNEL32: Virtual File System ---
            ("kernel32.dll", "CreateFileW") => {
                let path = read_utf16_str(a0);
                let disp = stack_arg(0) as u32;
                match self.vfs.open_file(&path, a1 as u32, disp) {
                    Ok(h) => {
                        let is_bank = path.contains("BNK_VO_")
                            || path.len() >= 5 && path[path.len() - 5..].eq_ignore_ascii_case(".bank");
                        if !path.ends_with(".bundle") && (!is_bank || self.vo_bank_log_count.fetch_add(1, Ordering::Relaxed) < 20) {
                            self.log_msg(&format!("[vfs] CreateFileW('{}') -> 0x{:X}", path, h));
                        }
                        h
                    }
                    Err(e) => {
                        self.set_last_error(e);
                        INVALID_HANDLE_VALUE
                    }
                }
            }
            ("kernel32.dll", "CreateFileA") => {
                let path = read_cstr(a0);
                let disp = stack_arg(0) as u32;
                match self.vfs.open_file(&path, a1 as u32, disp) {
                    Ok(h) => h,
                    Err(e) => {
                        self.set_last_error(e);
                        INVALID_HANDLE_VALUE
                    }
                }
            }
            ("ntdll.dll", "NtQueryDirectoryFile" | "ZwQueryDirectoryFile") => {
                let io_status = stack_arg(0);
                let output = stack_arg(1);
                let output_len = stack_arg(2) as u32 as usize;
                let info_class = stack_arg(3) as u32;
                let filter_ptr = stack_arg(5);
                let result = if io_status == 0 || output == 0 {
                    Err(0xC000_000D) // STATUS_INVALID_PARAMETER
                } else if info_class != 2 {
                    Err(0xC000_0003) // STATUS_INVALID_INFO_CLASS
                } else if a1 != 0 || a2 != 0 {
                    Err(0xC000_00BB) // STATUS_NOT_SUPPORTED for asynchronous requests
                } else {
                    read_counted_unicode_string(filter_ptr).and_then(|filter| {
                        let output = unsafe { core::slice::from_raw_parts_mut(output as *mut u8, output_len) };
                        self.vfs.query_full_directory_information(
                            a0,
                            output,
                            filter.as_deref(),
                            stack_arg(4) as u8 != 0,
                            stack_arg(6) as u8 != 0,
                        )
                    })
                };
                let (status, written) = match result {
                    Ok(written) => (0, written),
                    Err(status) => (status, 0),
                };
                if io_status != 0 {
                    unsafe {
                        core::ptr::write_unaligned(io_status as *mut u64, u64::from(status));
                        core::ptr::write_unaligned((io_status + 8) as *mut u64, written as u64);
                    }
                }
                u64::from(status)
            }
            ("kernel32.dll", "ReadFile") => {
                if a3 != 0 { unsafe { *(a3 as *mut u32) = 0 }; }
                let buf = if a2 as u32 == 0 { &mut [][..] } else {
                    unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, a2 as u32 as usize) }
                };
                match self.vfs.read_file(a0, buf) {
                    Ok(n) => {
                        if a3 != 0 {
                            unsafe { *(a3 as *mut u32) = n as u32 };
                        }
                        1
                    }
                    Err(e) => {
                        self.set_last_error(e);
                        0
                    }
                }
            }
            ("kernel32.dll", "WriteFile") => {
                if a0 == 0x14 || a0 == 0x18 {
                    let bytes = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
                    let s = String::from_utf8_lossy(bytes);
                    self.log_msg(&format!("[stdout] {}", s.trim_end()));
                    if a3 != 0 {
                        unsafe { *(a3 as *mut u32) = a2 as u32 };
                    }
                    1
                } else {
                    let buf = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
                    match self.vfs.write_file(a0, buf) {
                        Ok(n) => {
                            if a3 != 0 {
                                unsafe { *(a3 as *mut u32) = n as u32 };
                            }
                            1
                        }
                        Err(e) => {
                            self.set_last_error(e);
                            0
                        }
                    }
                }
            }
            ("kernel32.dll", "SetFilePointerEx") => match self.vfs.seek_file(a0, a1 as i64, a3 as u32) {
                Ok(pos) => {
                    if a2 != 0 {
                        unsafe { *(a2 as *mut i64) = pos as i64 };
                    }
                    1
                }
                Err(e) => {
                    self.set_last_error(e);
                    0
                }
            },
            ("kernel32.dll", "GetFileSizeEx") => match self.vfs.file_size(a0) {
                Ok(sz) => {
                    if a1 != 0 {
                        unsafe { *(a1 as *mut i64) = sz as i64 };
                    }
                    1
                }
                Err(e) => {
                    self.set_last_error(e);
                    0
                }
            },
            ("kernel32.dll", "GetFileInformationByHandleEx") => {
                let info_class = a1 as u32;
                let buf = a2;
                let buf_len = a3 as usize;
                match self.vfs.file_size(a0) {
                    Ok(sz) => {
                        if buf != 0 && buf_len > 0 {
                            unsafe { core::ptr::write_bytes(buf as *mut u8, 0, buf_len) };
                        }
                        match info_class {
                            0 => {
                                // FileBasicInfo (40 bytes)
                                if buf != 0 && buf_len >= 40 {
                                    unsafe { *((buf + 32) as *mut u32) = 0x80 }; // FILE_ATTRIBUTE_NORMAL
                                }
                                1
                            }
                            1 => {
                                // FileStandardInfo (24 bytes)
                                if buf != 0 && buf_len >= 24 {
                                    unsafe {
                                        *(buf as *mut i64) = ((sz + 4095) & !4095) as i64; // AllocationSize
                                        *((buf + 8) as *mut i64) = sz as i64; // EndOfFile
                                        *((buf + 16) as *mut u32) = 1; // NumberOfLinks
                                        *((buf + 20) as *mut u8) = 0; // DeletePending
                                        *((buf + 21) as *mut u8) = 0; // Directory
                                    }
                                }
                                1
                            }
                            _ => 1,
                        }
                    }
                    Err(e) => {
                        self.set_last_error(e);
                        0
                    }
                }
            }
            ("kernel32.dll", "GetFileInformationByHandle") => {
                match self.vfs.file_size(a0) {
                    Ok(sz) => {
                        if a1 != 0 {
                            unsafe {
                                core::ptr::write_bytes(a1 as *mut u8, 0, 52);
                                *(a1 as *mut u32) = 0x80; // dwFileAttributes
                                *((a1 + 32) as *mut u32) = (sz >> 32) as u32;
                                *((a1 + 36) as *mut u32) = (sz & 0xFFFF_FFFF) as u32;
                                *((a1 + 40) as *mut u32) = 1; // nNumberOfLinks
                            }
                        }
                        1
                    }
                    Err(e) => {
                        self.set_last_error(e);
                        0
                    }
                }
            }
            ("kernel32.dll", "CreateMutexA") | ("kernel32.dll", "CreateMutexW") => {
                self.sync.create_mutex(a1 != 0, tid_key)
            }
            ("kernel32.dll", "CreateMutexExW") => {
                self.sync.create_mutex((a2 & 1) != 0, tid_key)
            }
            ("kernel32.dll", "ReleaseMutex") => u64::from(self.sync.release_mutex(a0, tid_key)),
            ("kernel32.dll", "SetEndOfFile") => match self.vfs.set_end_of_file(a0) {
                Ok(()) => 1,
                Err(e) => { self.set_last_error(e); 0 }
            },
            ("kernel32.dll", "SetFileTime") => 1,
            ("kernel32.dll", "SetFileInformationByHandle") => {
                let info_class = a1 as u32;
                if info_class == 2 && a2 != 0 && a3 >= 8 {
                    // FileEndOfFileInfo
                    let eof = unsafe { *(a2 as *const u64) };
                    let _ = self.vfs.set_file_len(a0, eof);
                }
                1
            }
            ("kernel32.dll", "MoveFileW") | ("kernel32.dll", "MoveFileExW") => {
                let src = read_utf16_str(a0);
                let dst = read_utf16_str(a1);
                let replace = slot.symbol == "MoveFileW" || (a2 & 1) != 0;
                match self.vfs.move_file(&src, &dst, replace) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "MoveFileA") | ("kernel32.dll", "MoveFileExA") => {
                let src = read_cstr(a0);
                let dst = read_cstr(a1);
                let replace = slot.symbol == "MoveFileA" || (a2 & 1) != 0;
                match self.vfs.move_file(&src, &dst, replace) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "ReplaceFileW") => {
                let dst = read_utf16_str(a0);
                let src = read_utf16_str(a1);
                match self.vfs.move_file(&src, &dst, true) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "CopyFileW") | ("kernel32.dll", "CopyFileExW") => {
                let src = read_utf16_str(a0);
                let dst = read_utf16_str(a1);
                let fail_if_exists = if slot.symbol == "CopyFileW" { a2 != 0 } else { (stack_arg(1) & 1) != 0 };
                match self.vfs.copy_file(&src, &dst, fail_if_exists) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "CopyFileA") => {
                let src = read_cstr(a0);
                let dst = read_cstr(a1);
                match self.vfs.copy_file(&src, &dst, a2 != 0) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "CopyFile2") => {
                let src = read_utf16_str(a0);
                let dst = read_utf16_str(a1);
                match self.vfs.copy_file(&src, &dst, false) {
                    Ok(()) => 0, // S_OK
                    Err(_) => 0x8007_0005, // E_ACCESSDENIED
                }
            }
            ("kernel32.dll", "RemoveDirectoryW") => {
                let p = read_utf16_str(a0);
                match self.vfs.remove_dir(&p) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "RemoveDirectoryA") => {
                let p = read_cstr(a0);
                match self.vfs.remove_dir(&p) {
                    Ok(()) => 1,
                    Err(e) => { self.set_last_error(e); 0 }
                }
            }
            ("kernel32.dll", "DuplicateHandle") => {
                if a3 != 0 {
                    unsafe { *(a3 as *mut u64) = a1 };
                }
                1
            }
            ("kernel32.dll", "GetUserDefaultLocaleName") | ("kernel32.dll", "GetSystemDefaultLocaleName") => {
                (write_utf16_buf(a0, a1 as usize, "en-US") + 1) as u64
            }
            ("kernel32.dll", "IsValidLocaleName") => 1,
            ("kernel32.dll", "GetLocaleInfoEx") => {
                // a0=lpLocaleName, a1=LCType, a2=lpLCData, a3=cchData
                let lctype = (a1 as u32) & 0x0FFF_FFFF;
                let s = match lctype {
                    0x5C => "en-US", // LOCALE_SNAME
                    0x59 => "en",    // LOCALE_SISO639LANGNAME
                    0x5A => "US",    // LOCALE_SISO3166CTRYNAME
                    0x0E => ".",     // LOCALE_SDECIMAL
                    0x0F => ",",     // LOCALE_STHOUSAND
                    _ => "en-US",
                };
                if a3 == 0 || a2 == 0 {
                    (s.encode_utf16().count() + 1) as u64
                } else {
                    (write_utf16_buf(a2, a3 as usize, s) + 1) as u64
                }
            }
            ("kernel32.dll", "LCMapStringEx") | ("kernel32.dll", "CompareStringEx") | ("kernel32.dll", "CompareStringOrdinal") => {
                // CompareStringOrdinal(s1, n1, s2, n2, ignoreCase) -> 1(<), 2(==), 3(>)
                if slot.symbol == "CompareStringOrdinal" {
                    let s1 = if (a1 as i32) < 0 { read_utf16_str(a0) } else {
                        String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(a0 as *const u16, a1 as usize) })
                    };
                    let s2 = if (a3 as i32) < 0 { read_utf16_str(a2) } else {
                        String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(a2 as *const u16, a3 as usize) })
                    };
                    let ign = stack_arg(0) != 0;
                    let ord = if ign { s1.to_ascii_lowercase().cmp(&s2.to_ascii_lowercase()) } else { s1.cmp(&s2) };
                    match ord {
                        std::cmp::Ordering::Less => 1,
                        std::cmp::Ordering::Equal => 2,
                        std::cmp::Ordering::Greater => 3,
                    }
                } else {
                    2 // CSTR_EQUAL fallback
                }
            }
            ("kernel32.dll", "GetFileAttributesW") => {
                let p = read_utf16_str(a0);
                self.vfs.file_attributes(&p) as u64
            }
            ("kernel32.dll", "GetFileAttributesA") => {
                let p = read_cstr(a0);
                self.vfs.file_attributes(&p) as u64
            }
            ("kernel32.dll", "CreateFileMappingW") => {
                let hi = a3;
                let lo = stack_arg(0);
                let sz = ((hi << 32) | (lo & 0xFFFF_FFFF)) as usize;
                self.vfs.create_file_mapping(a0, sz).unwrap_or(0)
            }
            ("kernel32.dll", "MapViewOfFile") => {
                let off = ((a2 << 32) | (a3 & 0xFFFF_FFFF)) as usize;
                let len = stack_arg(0) as usize;
                self.vfs.map_view_of_file(a0, off, len).unwrap_or(0)
            }
            ("kernel32.dll", "UnmapViewOfFile") => u64::from(self.vfs.unmap_view_of_file(a0)),
            ("kernel32.dll", "CloseHandle") => {
                if !self.vfs.close_handle(a0) {
                    self.sync.close_handle(a0);
                }
                1
            }

            // --- MSVCRT core ---
            ("msvcrt.dll", "malloc") => self.heap_alloc(a0 as usize, false),
            ("msvcrt.dll", "calloc") => self.heap_alloc((a0 as usize).saturating_mul(a1 as usize), true),
            ("msvcrt.dll", "realloc") => self.heap_realloc(a0, a1 as usize, false),
            ("msvcrt.dll", "free") => {
                self.heap_free(a0);
                0
            }
            ("msvcrt.dll", "memcpy") => {
                if a0 != 0 && a1 != 0 && a2 > 0 {
                    unsafe { core::ptr::copy_nonoverlapping(a1 as *const u8, a0 as *mut u8, a2 as usize) };
                }
                a0
            }
            ("msvcrt.dll", "memmove") => {
                if a0 != 0 && a1 != 0 && a2 > 0 {
                    unsafe { core::ptr::copy(a1 as *const u8, a0 as *mut u8, a2 as usize) };
                }
                a0
            }
            ("msvcrt.dll", "memset") => {
                if a0 != 0 && a2 > 0 {
                    unsafe { core::ptr::write_bytes(a0 as *mut u8, a1 as u8, a2 as usize) };
                }
                a0
            }
            ("msvcrt.dll", "strlen") => read_cstr(a0).len() as u64,
            ("msvcrt.dll", "wcslen") => read_utf16_str(a0).encode_utf16().count() as u64,

            // --- USER32: Window, Real WndProc Dispatch, Screen, Input ---
            ("user32.dll", "RegisterClassW") | ("user32.dll", "RegisterClassExW") => {
                if a0 != 0 {
                    // Both WNDCLASSW and WNDCLASSEXW have lpfnWndProc at +8 and lpszClassName at +64 on Win64!
                    let wndproc = unsafe { *((a0 + 8) as *const u64) };
                    let cname_ptr = unsafe { *((a0 + 64) as *const u64) };
                    let cname = if cname_ptr > 0xFFFF { read_utf16_str(cname_ptr) } else { String::new() };
                    self.user32.register_class(&cname, wndproc);
                    self.log_msg(&format!("[user32] {}(class='{}', wndproc=0x{:X})", slot.symbol, cname, wndproc));
                }
                0xC001
            }
            ("user32.dll", "RegisterClassA") | ("user32.dll", "RegisterClassExA") => {
                if a0 != 0 {
                    let wndproc = unsafe { *((a0 + 8) as *const u64) };
                    let cname_ptr = unsafe { *((a0 + 64) as *const u64) };
                    let cname = if cname_ptr > 0xFFFF { read_cstr(cname_ptr) } else { String::new() };
                    self.user32.register_class(&cname, wndproc);
                    self.log_msg(&format!("[user32] {}(class='{}', wndproc=0x{:X})", slot.symbol, cname, wndproc));
                }
                0xC001
            }
            ("user32.dll", "RegisterWindowMessageA") | ("user32.dll", "RegisterWindowMessageW") => 0xC100,
            ("user32.dll", "SystemParametersInfoA") | ("user32.dll", "SystemParametersInfoW") => 1,
            ("user32.dll", "GetThreadDesktop") => 0xD001,
            ("user32.dll", "GetUserObjectInformationA") => {
                let name = b"Default\0";
                let need_ptr = stack_arg(0);
                if need_ptr != 0 {
                    unsafe { *(need_ptr as *mut u32) = name.len() as u32 };
                }
                if a2 == 0 || (a3 as usize) < name.len() {
                    self.set_last_error(122);
                    0
                } else {
                    unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), a2 as *mut u8, name.len()) };
                    self.set_last_error(0);
                    1
                }
            }
            ("user32.dll", "GetUserObjectInformationW") => {
                let name: [u16; 8] = [b'D' as u16, b'e' as u16, b'f' as u16, b'a' as u16, b'u' as u16, b'l' as u16, b't' as u16, 0];
                let bytes = name.len() * 2;
                let need_ptr = stack_arg(0);
                if need_ptr != 0 {
                    unsafe { *(need_ptr as *mut u32) = bytes as u32 };
                }
                if a2 == 0 || (a3 as usize) < bytes {
                    self.set_last_error(122);
                    0
                } else {
                    unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), a2 as *mut u16, name.len()) };
                    self.set_last_error(0);
                    1
                }
            }
            ("user32.dll", "CreateWindowExW") | ("user32.dll", "CreateWindowExA") => {
                let cname = if a1 > 0xFFFF {
                    if slot.symbol == "CreateWindowExW" { read_utf16_str(a1) } else { read_cstr(a1) }
                } else {
                    String::new()
                };
                let wp = self.user32.bind_class_for_window(&cname);
                self.user32.push_focus_activation();
                self.log_msg(&format!(
                    "[user32] {}(class='{}') -> HWND 0x10001 (wndproc=0x{:X})",
                    slot.symbol, cname, wp
                ));
                self.user32.main_hwnd
            }
            ("user32.dll", "ShowWindow") => {
                self.user32.push_focus_activation();
                1
            }
            ("user32.dll", "DispatchMessageW") | ("user32.dll", "DispatchMessageA") => {
                if a0 != 0 {
                    let msg = unsafe { core::ptr::read_unaligned(a0 as *const user32::WinMsg) };
                    let wp = self.user32.get_wndproc();
                    if wp != 0 && !Self::is_host_trampoline(wp) {
                        if let Some(del) = self.get_delegate() {
                            del.call_guest_callback(ctx, wp, msg.hwnd, msg.message as u64, msg.wparam, msg.lparam)
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            ("user32.dll", "SendMessageW") | ("user32.dll", "SendMessageA") => {
                let wp = self.user32.get_wndproc();
                if wp != 0 && !Self::is_host_trampoline(wp) {
                    if let Some(del) = self.get_delegate() {
                        del.call_guest_callback(ctx, wp, a0, a1, a2, a3)
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            ("user32.dll", "PostMessageW") | ("user32.dll", "PostMessageA") => {
                self.user32.push_msg(a1 as u32, a2, a3);
                1
            }
            ("user32.dll", "CallWindowProcW") | ("user32.dll", "CallWindowProcA") => {
                let wp = a0;
                if wp != 0 && !Self::is_host_trampoline(wp) {
                    if let Some(del) = self.get_delegate() {
                        del.call_guest_callback(ctx, wp, a1, a2, a3, stack_arg(0))
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            ("user32.dll", "DefWindowProcW") | ("user32.dll", "DefWindowProcA") => {
                match a1 as u32 {
                    0x0081 | 0x0014 | 0x0020 | 0x0084 => 1, // WM_NCCREATE | WM_ERASEBKGND | WM_SETCURSOR | WM_NCHITTEST
                    _ => 0,
                }
            }
            ("user32.dll", "TranslateMessage") => {
                if a0 != 0 {
                    let msg = unsafe { core::ptr::read_unaligned(a0 as *const user32::WinMsg) };
                    if msg.message == user32::WM_KEYDOWN {
                        let vk = (msg.wparam & 0xFF) as u8;
                        let ch = match vk {
                            0x08 | 0x09 | 0x0D | 0x1B | 0x20 | 0x30..=0x39 => Some(vk as u64),
                            0x41..=0x5A => Some((vk + 32) as u64),
                            _ => None,
                        };
                        if let Some(c) = ch {
                            self.user32.push_msg(user32::WM_CHAR, c, msg.lparam);
                            1
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            ("user32.dll", "GetMessageW") | ("user32.dll", "GetMessageA") => {
                let msg = self.user32.get_msg_blocking(50).unwrap_or(user32::WinMsg {
                    hwnd: self.user32.main_hwnd,
                    message: 0,
                    ..Default::default()
                });
                if a0 != 0 {
                    unsafe { core::ptr::write_unaligned(a0 as *mut user32::WinMsg, msg) };
                }
                u64::from(msg.message != user32::WM_QUIT)
            }
            ("user32.dll", "MsgWaitForMultipleObjects") | ("user32.dll", "MsgWaitForMultipleObjectsEx") => {
                let count = (a0 as usize).min(64);
                let timeout = a3 as u32;
                if self.user32.has_pending_msg() {
                    count as u64 // WAIT_OBJECT_0 + nCount (message ready!)
                } else if count > 0 && a1 != 0 {
                    let handles = unsafe { core::slice::from_raw_parts(a1 as *const u64, count) };
                    self.sync.wait_multiple_tid(handles, a2 != 0, timeout.min(16), tid_key) as u64
                } else {
                    if timeout > 0 {
                        let _ = self.user32.get_msg_blocking(timeout.min(16));
                    }
                    if self.user32.has_pending_msg() {
                        count as u64
                    } else {
                        0x102 // WAIT_TIMEOUT
                    }
                }
            }
            ("user32.dll", "SetCursorPos") => {
                self.user32.set_cursor_pos(a0 as i32, a1 as i32);
                1
            }
            ("user32.dll", "ClipCursor") => 1,
            ("user32.dll", "GetClipCursor") => {
                if a0 != 0 {
                    let (w, h) = self.user32.size();
                    unsafe {
                        *(a0 as *mut i32) = 0;
                        *((a0 + 4) as *mut i32) = 0;
                        *((a0 + 8) as *mut i32) = w;
                        *((a0 + 12) as *mut i32) = h;
                    }
                }
                1
            }
            ("user32.dll", "SetCapture") => {
                self.user32.capture_hwnd.swap(a0, Ordering::Relaxed)
            }
            ("user32.dll", "GetCapture") => {
                self.user32.capture_hwnd.load(Ordering::Relaxed)
            }
            ("user32.dll", "ReleaseCapture") => {
                self.user32.capture_hwnd.store(0, Ordering::Relaxed);
                1
            }
            ("user32.dll", "MapVirtualKeyW") | ("user32.dll", "MapVirtualKeyA")
            | ("user32.dll", "MapVirtualKeyExW") | ("user32.dll", "MapVirtualKeyExA") => {
                // Basic VK <-> scan code / char mapping
                let code = a0 as u32;
                let map_type = a1 as u32;
                match map_type {
                    2 => code as u64, // MAPVK_VK_TO_CHAR
                    0 => match code {
                        0x1B => 0x01, // ESC
                        0x0D => 0x1C, // ENTER
                        0x20 => 0x39, // SPACE
                        0x57 => 0x11, // W
                        0x41 => 0x1E, // A
                        0x53 => 0x1F, // S
                        0x44 => 0x20, // D
                        0x45 => 0x12, // E
                        0x09 => 0x0F, // TAB
                        0x10 => 0x2A, // SHIFT
                        0x11 => 0x1D, // CTRL
                        _ => code as u64,
                    },
                    _ => code as u64,
                }
            }
            ("user32.dll", "GetDoubleClickTime") => 500,
            ("user32.dll", "IsWindowUnicode") => 1,
            ("user32.dll", "GetWindowThreadProcessId") => {
                if a1 != 0 {
                    unsafe { *(a1 as *mut u32) = 1001 };
                }
                1
            }
            ("user32.dll", "SetTimer") => a1.max(1),
            ("user32.dll", "KillTimer") => 1,
            ("user32.dll", "UpdateWindow")
            | ("user32.dll", "SetWindowPos")
            | ("user32.dll", "MoveWindow")
            | ("user32.dll", "SetFocus")
            | ("user32.dll", "SetForegroundWindow")
            | ("user32.dll", "AllowSetForegroundWindow")
            | ("user32.dll", "SetWindowTextW")
            | ("user32.dll", "ValidateRect")
            | ("user32.dll", "AdjustWindowRectEx")
            | ("user32.dll", "AdjustWindowRectExForDpi")
            | ("user32.dll", "ClientToScreen")
            | ("user32.dll", "ScreenToClient")
            | ("user32.dll", "DestroyWindow") => 1,
            ("user32.dll", "ShowCursor") => 0,
            ("user32.dll", "LoadCursorA")
            | ("user32.dll", "LoadCursorW")
            | ("user32.dll", "LoadIconA")
            | ("user32.dll", "LoadIconW")
            | ("user32.dll", "LoadImageA")
            | ("user32.dll", "LoadImageW")
            | ("user32.dll", "LoadCursorFromFileA")
            | ("user32.dll", "LoadCursorFromFileW") => 0xC001,
            ("user32.dll", "SetCursor") => 0xC001,
            ("user32.dll", "DestroyCursor") => 1,
            ("user32.dll", "GetDC") => 0xDC01,
            ("user32.dll", "ReleaseDC") => 1,
            ("user32.dll", "MonitorFromWindow")
            | ("user32.dll", "MonitorFromPoint")
            | ("user32.dll", "MonitorFromRect") => 0x0001_0002,
            ("user32.dll", "EnumDisplayMonitors") => {
                // EnumDisplayMonitors(hdc=a0, lprcClip=a1, lpfnEnum=a2, dwData=a3)
                let cb = a2;
                if cb != 0 {
                    let (w, h) = self.user32.size();
                    let rect_ptr = self.heap_alloc(16, true);
                    unsafe {
                        *(rect_ptr as *mut i32) = 0;
                        *((rect_ptr + 4) as *mut i32) = 0;
                        *((rect_ptr + 8) as *mut i32) = w;
                        *((rect_ptr + 12) as *mut i32) = h;
                    }
                    let del = self.get_delegate().cloned();
                    if let Some(del) = del {
                        self.log_msg(&format!("[user32] EnumDisplayMonitors invoking cb=0x{:X} ({}x{})", cb, w, h));
                        let _ = del.call_guest_callback(ctx, cb, 0x0001_0002, 0, rect_ptr, a3);
                    }
                    self.heap_free(rect_ptr);
                }
                1
            }
            ("user32.dll", "GetMonitorInfoW") | ("user32.dll", "GetMonitorInfoA") => {
                if a1 != 0 {
                    let (w, h) = self.user32.size();
                    let cb_size = unsafe { *(a1 as *const u32) };
                    unsafe {
                        // rcMonitor [4..20], rcWork [20..36], dwFlags [36..40]
                        *((a1 + 4) as *mut i32) = 0;
                        *((a1 + 8) as *mut i32) = 0;
                        *((a1 + 12) as *mut i32) = w;
                        *((a1 + 16) as *mut i32) = h;
                        *((a1 + 20) as *mut i32) = 0;
                        *((a1 + 24) as *mut i32) = 0;
                        *((a1 + 28) as *mut i32) = w;
                        *((a1 + 32) as *mut i32) = h;
                        *((a1 + 36) as *mut u32) = 1; // MONITORINFOF_PRIMARY
                    }
                    if slot.symbol == "GetMonitorInfoW" && cb_size >= 104 {
                        write_utf16_buf(a1 + 40, 32, r"\\.\DISPLAY1");
                    } else if slot.symbol == "GetMonitorInfoA" && cb_size >= 72 {
                        write_ascii_buf(a1 + 40, 32, r"\\.\DISPLAY1");
                    }
                }
                1
            }
            ("user32.dll", "EnumDisplayDevicesW") => {
                let dev_num = a1 as u32;
                if dev_num == 0 && a2 != 0 {
                    unsafe {
                        let cb = *(a2 as *const u32);
                        if cb > 4 {
                            core::ptr::write_bytes((a2 + 4) as *mut u8, 0, (cb - 4) as usize);
                        }
                        write_utf16_buf(a2 + 4, 32, r"\\.\DISPLAY1");
                        write_utf16_buf(a2 + 68, 128, "ARM Mali-G720 MC8");
                        *((a2 + 324) as *mut u32) = 5; // ATTACHED_TO_DESKTOP | PRIMARY_DEVICE
                    }
                    1
                } else {
                    0
                }
            }
            ("user32.dll", "EnumDisplayDevicesA") => {
                let dev_num = a1 as u32;
                if dev_num == 0 && a2 != 0 {
                    unsafe {
                        let cb = *(a2 as *const u32);
                        if cb > 4 {
                            core::ptr::write_bytes((a2 + 4) as *mut u8, 0, (cb - 4) as usize);
                        }
                        write_ascii_buf(a2 + 4, 32, r"\\.\DISPLAY1");
                        write_ascii_buf(a2 + 36, 128, "ARM Mali-G720 MC8");
                        *((a2 + 164) as *mut u32) = 5; // ATTACHED_TO_DESKTOP | PRIMARY_DEVICE
                    }
                    1
                } else {
                    0
                }
            }
            ("user32.dll", "EnumDisplaySettingsW") | ("user32.dll", "EnumDisplaySettingsExW") => {
                let mode = a1 as i32;
                if (mode == -1 || mode == -2 || mode == 0) && a2 != 0 {
                    let (wi, hi) = self.user32.size();
                    let w = wi as u32;
                    let h = hi as u32;
                    unsafe {
                        *((a2 + 68) as *mut u16) = 220; // dmSize (DEVMODEW)
                        *((a2 + 72) as *mut u32) = 0x005C_0000; // BITSPERPEL | PELSWIDTH | PELSHEIGHT | DISPLAYFREQUENCY
                        *((a2 + 168) as *mut u32) = 32; // dmBitsPerPel
                        *((a2 + 172) as *mut u32) = w;  // dmPelsWidth
                        *((a2 + 176) as *mut u32) = h;  // dmPelsHeight
                        *((a2 + 184) as *mut u32) = 60; // dmDisplayFrequency
                    }
                    1
                } else {
                    0
                }
            }
            ("user32.dll", "EnumDisplaySettingsA") | ("user32.dll", "EnumDisplaySettingsExA") => {
                let mode = a1 as i32;
                if (mode == -1 || mode == -2 || mode == 0) && a2 != 0 {
                    let (wi, hi) = self.user32.size();
                    let w = wi as u32;
                    let h = hi as u32;
                    unsafe {
                        *((a2 + 36) as *mut u16) = 156; // dmSize (DEVMODEA)
                        *((a2 + 40) as *mut u32) = 0x005C_0000;
                        *((a2 + 104) as *mut u32) = 32; // dmBitsPerPel
                        *((a2 + 108) as *mut u32) = w;  // dmPelsWidth
                        *((a2 + 112) as *mut u32) = h;  // dmPelsHeight
                        *((a2 + 120) as *mut u32) = 60; // dmDisplayFrequency
                    }
                    1
                } else {
                    0
                }
            }
            ("user32.dll", "GetWindowLongA") | ("user32.dll", "GetWindowLongW") | ("user32.dll", "GetWindowLongPtrA") | ("user32.dll", "GetWindowLongPtrW") => {
                self.user32.get_window_long(a1 as i32)
            }
            ("user32.dll", "SetWindowLongA") | ("user32.dll", "SetWindowLongW") | ("user32.dll", "SetWindowLongPtrA") | ("user32.dll", "SetWindowLongPtrW") => {
                self.user32.set_window_long(a1 as i32, a2)
            }
            ("user32.dll", "GetDisplayConfigBufferSizes")
            | ("user32.dll", "QueryDisplayConfig")
            | ("user32.dll", "DisplayConfigGetDeviceInfo") => 50, // ERROR_NOT_SUPPORTED (0 = ERROR_SUCCESS!)
            ("user32.dll", "RegisterRawInputDevices") => 1,
            ("user32.dll", "GetRawInputDeviceList") => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 0 }; }
                0
            }
            ("user32.dll", "GetWindowPlacement") => {
                if a1 != 0 {
                    let (w, h) = self.user32.size();
                    unsafe {
                        core::ptr::write_bytes(a1 as *mut u8, 0, 44);
                        *(a1 as *mut u32) = 44;
                        *((a1 + 8) as *mut u32) = 1; // SW_SHOWNORMAL
                        *((a1 + 36) as *mut i32) = w;
                        *((a1 + 40) as *mut i32) = h;
                    }
                }
                1
            }
            ("gdi32.dll", "GetDeviceCaps") => {
                let (wi, hi) = self.user32.size();
                let w = wi as u64;
                let h = hi as u64;
                match a1 as i32 {
                    8 => w,     // HORZRES
                    10 => h,    // VERTRES
                    12 => 32,   // BITSPIXEL
                    88 | 90 => 96, // LOGPIXELSX / LOGPIXELSY
                    116 => 60,  // VREFRESH
                    _ => 0,
                }
            }
            ("dxgi.dll", _) | ("d3d11.dll", _) => 0x8000_4001, // E_NOTIMPL -> force pure Vulkan path
            ("user32.dll", "GetForegroundWindow")
            | ("user32.dll", "GetActiveWindow")
            | ("user32.dll", "GetFocus")
            | ("user32.dll", "GetDesktopWindow") => self.user32.main_hwnd,
            ("user32.dll", "IsWindow") | ("user32.dll", "IsWindowVisible") => 1,
            ("user32.dll", "IsIconic") => 0,
            ("user32.dll", "GetSystemMetrics") => {
                let (w, h) = self.user32.size();
                match a0 as i32 {
                    0 | 78 => w as u64,
                    1 | 79 => h as u64,
                    80 => 1,
                    _ => 0,
                }
            }
            ("user32.dll", "GetClientRect") | ("user32.dll", "GetWindowRect") => {
                if a1 != 0 {
                    let (w, h) = self.user32.size();
                    unsafe {
                        *(a1 as *mut i32) = 0;
                        *((a1 + 4) as *mut i32) = 0;
                        *((a1 + 8) as *mut i32) = w;
                        *((a1 + 12) as *mut i32) = h;
                    }
                }
                1
            }
            ("user32.dll", "GetCursorPos") => {
                if a0 != 0 {
                    unsafe {
                        *(a0 as *mut i32) = self.user32.cursor_x.load(Ordering::Relaxed);
                        *((a0 + 4) as *mut i32) = self.user32.cursor_y.load(Ordering::Relaxed);
                    }
                }
                1
            }
            ("user32.dll", "GetAsyncKeyState") | ("user32.dll", "GetKeyState") => {
                self.user32.is_key_down(a0 as i32) as u16 as u64
            }
            ("user32.dll", "PeekMessageW") | ("user32.dll", "PeekMessageA") => {
                let remove = (stack_arg(0) & 1) != 0;
                if let Some(msg) = self.user32.peek_msg(remove) {
                    if a0 != 0 {
                        unsafe { core::ptr::write_unaligned(a0 as *mut user32::WinMsg, msg) };
                    }
                    1
                } else {
                    0
                }
            }
            ("user32.dll", "MessageBoxW") => {
                let text = read_utf16_str(a1);
                let cap = read_utf16_str(a2);
                self.log_msg(&format!("[user32] MessageBoxW('{}'): {}", cap, text));
                1
            }
            ("user32.dll", "MessageBoxA") => {
                let text = read_cstr(a1);
                let cap = read_cstr(a2);
                self.log_msg(&format!("[user32] MessageBoxA('{}'): {}", cap, text));
                1
            }

            // --- WinSock2 & Schannel (for Unity libcurl + FMOD init) ---
            ("ws2_32.dll", "#115") | ("ws2_32.dll", "WSAStartup") => {
                // WSAStartup(wVersionRequested=a0, lpWSAData=a1)
                if a1 != 0 {
                    unsafe {
                        core::ptr::write_bytes(a1 as *mut u8, 0, 408);
                        *(a1 as *mut u16) = (a0 & 0xFFFF) as u16; // wVersion (0x0202)
                        *((a1 + 2) as *mut u16) = 0x0202;         // wHighVersion
                    }
                }
                self.wsa_last_error.store(0, Ordering::Relaxed);
                0 // success
            }
            ("ws2_32.dll", "#116") | ("ws2_32.dll", "WSACleanup") => 0,
            ("ws2_32.dll", "#111") | ("ws2_32.dll", "WSAGetLastError") => {
                self.wsa_last_error.load(Ordering::Relaxed) as u64
            }
            ("ws2_32.dll", "#112") | ("ws2_32.dll", "WSASetLastError") => {
                self.wsa_last_error.store(a0 as u32, Ordering::Relaxed);
                0
            }
            ("ws2_32.dll", "#23") | ("ws2_32.dll", "socket") => 0x5000,
            ("ws2_32.dll", "#2") | ("ws2_32.dll", "bind")
            | ("ws2_32.dll", "#13") | ("ws2_32.dll", "listen")
            | ("ws2_32.dll", "#10") | ("ws2_32.dll", "ioctlsocket")
            | ("ws2_32.dll", "#21") | ("ws2_32.dll", "setsockopt")
            | ("ws2_32.dll", "#22") | ("ws2_32.dll", "shutdown")
            | ("ws2_32.dll", "#3") | ("ws2_32.dll", "closesocket")
            | ("ws2_32.dll", "WSAIoctl") => 0,
            ("ws2_32.dll", "#8") | ("ws2_32.dll", "htonl")
            | ("ws2_32.dll", "#14") | ("ws2_32.dll", "ntohl") => {
                (a0 as u32).swap_bytes() as u64
            }
            ("ws2_32.dll", "#9") | ("ws2_32.dll", "htons")
            | ("ws2_32.dll", "#15") | ("ws2_32.dll", "ntohs") => {
                (a0 as u16).swap_bytes() as u64
            }
            ("ws2_32.dll", "#1") | ("ws2_32.dll", "accept") => {
                std::thread::sleep(std::time::Duration::from_millis(50));
                self.wsa_last_error.store(10035, Ordering::Relaxed); // WSAEWOULDBLOCK
                u64::MAX // INVALID_SOCKET
            }
            ("ws2_32.dll", "#4") | ("ws2_32.dll", "connect")
            | ("ws2_32.dll", "#19") | ("ws2_32.dll", "send")
            | ("ws2_32.dll", "#20") | ("ws2_32.dll", "sendto") => {
                self.wsa_last_error.store(10061, Ordering::Relaxed); // WSAECONNREFUSED
                u64::MAX // SOCKET_ERROR
            }
            ("ws2_32.dll", "#16") | ("ws2_32.dll", "recv")
            | ("ws2_32.dll", "#17") | ("ws2_32.dll", "recvfrom") => {
                self.wsa_last_error.store(10035, Ordering::Relaxed); // WSAEWOULDBLOCK
                u64::MAX // SOCKET_ERROR
            }
            ("ws2_32.dll", "#18") | ("ws2_32.dll", "select") => {
                for ptr in [a1, a2, a3] {
                    if ptr != 0 {
                        unsafe { *(ptr as *mut u32) = 0 };
                    }
                }
                let to = stack_arg(0);
                if to != 0 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                0
            }
            ("ws2_32.dll", "getaddrinfo") | ("ws2_32.dll", "GetAddrInfoW") => {
                let res_ptr = a3;
                if res_ptr != 0 { unsafe { *(res_ptr as *mut u64) = 0 }; }
                11001 // WSAHOST_NOT_FOUND
            }
            ("ws2_32.dll", "freeaddrinfo") | ("ws2_32.dll", "FreeAddrInfoW") => 0,
            ("ntdll.dll", "RtlVerifyVersionInfo") => 0, // STATUS_SUCCESS
            ("ntdll.dll", "RtlGetVersion") => {
                if a0 != 0 {
                    unsafe {
                        *((a0 + 4) as *mut u32) = 10;
                        *((a0 + 8) as *mut u32) = 0;
                        *((a0 + 12) as *mut u32) = 19045;
                        *((a0 + 16) as *mut u32) = 2;
                    }
                }
                0 // STATUS_SUCCESS
            }
            ("ntdll.dll", "RtlGetDeviceFamilyInfoEnum") => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 3 }; } // DEVICEFAMILYINFOENUM_DESKTOP
                if a2 != 0 { unsafe { *(a2 as *mut u32) = 0 }; }
                0
            }
            ("security.dll", "InitSecurityInterfaceW")
            | ("security.dll", "InitSecurityInterfaceA")
            | ("secur32.dll", "InitSecurityInterfaceW")
            | ("secur32.dll", "InitSecurityInterfaceA") => {
                let tbl = self.heap_alloc(256, true);
                let stub_fn = self.resolve_or_register("security.dll", &ImportSymbol::Name("SspiStub".into()));
                unsafe {
                    *(tbl as *mut u32) = 0x0001_0000; // SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION
                    for i in 1..30 {
                        *((tbl + (i * 8) as u64) as *mut u64) = stub_fn;
                    }
                }
                tbl
            }

            // --- Steamworks HLE ---
            ("steam_api64.dll", "SteamAPI_Init") | ("steam_api64.dll", "SteamAPI_InitSafe") => {
                self.log_msg("[steam] SteamAPI_Init -> OK (AppId 2863680)");
                u64::from(self.steam.lock().init())
            }
            ("steam_api64.dll", "SteamAPI_RestartAppIfNecessary") => 0,
            ("steam_api64.dll", "SteamAPI_IsSteamRunning") => 1,
            ("steam_api64.dll", "SteamAPI_RunCallbacks") => 0,

            // --- BCrypt random ---
            ("bcrypt.dll", "BCryptGenRandom") => {
                if a1 != 0 && a2 > 0 {
                    let dst = unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, a2 as usize) };
                    let mut seed = self.sync.qpc_counter() as u64 ^ 0x9E37_79B9_7F4A_7C15;
                    for b in dst.iter_mut() {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        *b = (seed & 0xFF) as u8;
                    }
                }
                0
            }

            // --- WinMM timing ---
            ("winmm.dll", "timeGetTime") => self.sync.tick_count64() & 0xFFFF_FFFF,
            ("winmm.dll", "timeBeginPeriod") | ("winmm.dll", "timeEndPeriod") => 0,

            // --- OLE / COM / OLEAUT32 / ADVAPI32 Registry / WinRT ---
            ("advapi32.dll", "RegOpenKeyExW")
            | ("advapi32.dll", "RegOpenKeyExA")
            | ("advapi32.dll", "RegQueryValueExW")
            | ("advapi32.dll", "RegQueryValueExA")
            | ("advapi32.dll", "RegEnumKeyExA")
            | ("advapi32.dll", "RegEnumKeyExW")
            | ("advapi32.dll", "RegQueryInfoKeyA") => 2, // ERROR_FILE_NOT_FOUND (0 means ERROR_SUCCESS!)
            ("advapi32.dll", "RegCloseKey")
            | ("advapi32.dll", "RegCreateKeyW")
            | ("advapi32.dll", "RegCreateKeyExW")
            | ("advapi32.dll", "RegSetValueExA")
            | ("advapi32.dll", "RegSetValueExW")
            | ("advapi32.dll", "RegDeleteValueA") => 0, // ERROR_SUCCESS
            ("ole32.dll", "CoInitialize") | ("ole32.dll", "CoInitializeEx") => 0,
            ("ole32.dll", "CoUninitialize") => 0,
            ("ole32.dll", "CoCreateInstance") => {
                self.handle_cocreateinstance(a0, a3, stack_arg(0))
            }
            // --- Win64 Structured Exception Handling (SEH / C++ _CxxThrowException / IL2CPP) ---
            ("kernel32.dll", "RaiseException") => {
                let del = self.get_delegate().cloned();
                if let Some(d) = del {
                    d.raise_exception(ctx, a0 as u32, a1 as u32, a2 as u32, a3);
                }
                0
            }
            ("kernel32.dll", "RtlLookupFunctionEntry") | ("ntdll.dll", "RtlLookupFunctionEntry") => {
                let del = self.get_delegate().cloned();
                if let Some((base, _rf, rf_va)) = del.and_then(|d| d.lookup_runtime_function(a0)) {
                    if a1 != 0 {
                        unsafe { *(a1 as *mut u64) = base };
                    }
                    rf_va
                } else {
                    if a1 != 0 {
                        unsafe { *(a1 as *mut u64) = 0 };
                    }
                    0
                }
            }
            ("kernel32.dll", "RtlCaptureContext") | ("ntdll.dll", "RtlCaptureContext") => {
                if a0 != 0 {
                    let caller_rip = unsafe { core::ptr::read_unaligned(ctx.regs[4] as *const u64) };
                    let caller_rsp = ctx.regs[4].wrapping_add(8);
                    unsafe {
                        core::ptr::write_bytes(a0 as *mut u8, 0, 1232);
                        *((a0 + 0x30) as *mut u32) = 0x10_000F;
                        *((a0 + 0x34) as *mut u32) = ctx.mxcsr;
                        *((a0 + 0x44) as *mut u32) = ctx.pack_rflags() as u32;
                        for r in 0..16 {
                            let val = if r == 4 { caller_rsp } else { ctx.regs[r] };
                            *((a0 + 0x78 + (r * 8) as u64) as *mut u64) = val;
                        }
                        *((a0 + 0xF8) as *mut u64) = caller_rip;
                        for x in 0..16 {
                            let base_x = a0 + 0x1A0 + (x * 16) as u64;
                            *(base_x as *mut u64) = ctx.xmm[x][0];
                            *((base_x + 8) as *mut u64) = ctx.xmm[x][1];
                        }
                    }
                }
                0
            }
            ("kernel32.dll", "RtlVirtualUnwind") | ("ntdll.dll", "RtlVirtualUnwind") => {
                let del = self.get_delegate().cloned();
                if let Some(d) = del {
                    d.rtl_virtual_unwind(
                        a0 as u32,
                        a1,
                        a2,
                        a3,
                        stack_arg(0),
                        stack_arg(1),
                        stack_arg(2),
                    )
                } else {
                    0
                }
            }
            ("kernel32.dll", "RtlUnwindEx") | ("ntdll.dll", "RtlUnwindEx") => {
                let del = self.get_delegate().cloned();
                if let Some(d) = del {
                    d.rtl_unwind_ex(ctx, a0, a1, a2, a3, stack_arg(0), stack_arg(1));
                }
                0
            }
            ("kernel32.dll", "RtlUnwind") | ("ntdll.dll", "RtlUnwind") => {
                let del = self.get_delegate().cloned();
                if let Some(d) = del {
                    let orig = self.heap_alloc(1232, true);
                    d.rtl_unwind_ex(ctx, a0, a1, a2, a3, orig, 0);
                }
                0
            }
            ("kernel32.dll", "UnhandledExceptionFilter") => 1, // EXCEPTION_EXECUTE_HANDLER
            ("ole32.dll", "CoCreateFreeThreadedMarshaler") => 0x8000_4001, // E_NOTIMPL
            ("ole32.dll", "CoCreateGuid") => {
                if a0 != 0 {
                    let mut seed = self.sync.qpc_counter() as u64 ^ 0x517C_C1B7_2722_0A95;
                    let dst = unsafe { core::slice::from_raw_parts_mut(a0 as *mut u8, 16) };
                    for b in dst.iter_mut() {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        *b = (seed & 0xFF) as u8;
                    }
                    dst[6] = (dst[6] & 0x0F) | 0x40; // UUID v4
                    dst[8] = (dst[8] & 0x3F) | 0x80;
                }
                0 // S_OK
            }
            ("ole32.dll", "CoGetApartmentType") => {
                if a0 != 0 { unsafe { *(a0 as *mut u32) = 1 }; } // APTTYPE_MTA
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 0 }; }
                0
            }
            ("ole32.dll", "CoTaskMemAlloc") => self.heap_alloc(a0 as usize, true),
            ("ole32.dll", "CoTaskMemFree") => { self.heap_free(a0); 0 }
            ("ole32.dll", "PropVariantClear") => {
                if a0 != 0 {
                    let vt = unsafe { *(a0 as *const u16) };
                    if vt == 31 {
                        let p = unsafe { *((a0 + 8) as *const u64) };
                        self.heap_free(p);
                    }
                    unsafe { core::ptr::write_bytes(a0 as *mut u8, 0, 24) };
                }
                0 // S_OK
            }
            ("oleaut32.dll", "#2") | ("oleaut32.dll", "SysAllocString") => {
                if a0 == 0 {
                    0
                } else {
                    let s = read_utf16_str(a0);
                    let units: Vec<u16> = s.encode_utf16().collect();
                    let byte_len = (units.len() * 2) as u32;
                    let base = self.heap_alloc(4 + byte_len as usize + 2, true);
                    unsafe {
                        *(base as *mut u32) = byte_len;
                        core::ptr::copy_nonoverlapping(units.as_ptr(), (base + 4) as *mut u16, units.len());
                    }
                    base + 4
                }
            }
            ("oleaut32.dll", "#4") | ("oleaut32.dll", "SysAllocStringLen") => {
                let ui = a1 as usize;
                let byte_len = (ui * 2) as u32;
                let base = self.heap_alloc(4 + byte_len as usize + 2, true);
                unsafe {
                    *(base as *mut u32) = byte_len;
                    if a0 != 0 && ui > 0 {
                        core::ptr::copy_nonoverlapping(a0 as *const u16, (base + 4) as *mut u16, ui);
                    }
                }
                base + 4
            }
            ("oleaut32.dll", "#6") | ("oleaut32.dll", "SysFreeString") => {
                if a0 >= 4 {
                    self.heap_free(a0 - 4);
                }
                0
            }
            ("oleaut32.dll", "#7") | ("oleaut32.dll", "SysStringLen") => {
                if a0 >= 4 {
                    unsafe { (*((a0 - 4) as *const u32) / 2) as u64 }
                } else {
                    0
                }
            }
            ("oleaut32.dll", "#8") | ("oleaut32.dll", "VariantInit") | ("oleaut32.dll", "#9") | ("oleaut32.dll", "VariantClear") => {
                if a0 != 0 {
                    unsafe { core::ptr::write_bytes(a0 as *mut u8, 0, 24) };
                }
                0
            }
            ("api-ms-win-core-winrt-l1-1-0.dll", "RoInitialize") => 0,
            ("api-ms-win-core-winrt-l1-1-0.dll", "RoGetActivationFactory") => 0x8004_0111, // CLASS_E_CLASSNOTAVAILABLE
            ("api-ms-win-core-winrt-error-l1-1-0.dll", "RoSetErrorReportingFlags") => 0,

            ("gameinput.dll", "GameInputCreate" | "#1") => {
                if a0 != 0 {
                    unsafe { core::ptr::write_unaligned(a0 as *mut u64, 0) };
                }
                self.log_msg("[gameinput] GameInputCreate -> E_NOINTERFACE");
                0x8000_4002 // E_NOINTERFACE
            }

            // --- XInput HLE (Xbox 360 Virtual Gamepad #0 + Physical Android Controllers) ---
            ("xinput1_3.dll", "XInputEnable") | ("xinput1_4.dll", "XInputEnable") => 0,
            ("xinput1_3.dll", "XInputGetState")
            | ("xinput1_3.dll", "#100")
            | ("xinput1_4.dll", "XInputGetState")
            | ("xinput1_4.dll", "#100")
            | ("xinput9_1_0.dll", "XInputGetState") => self.xinput.get_state(a0 as u32, a1),
            ("xinput1_3.dll", "XInputGetCapabilities")
            | ("xinput1_4.dll", "XInputGetCapabilities")
            | ("xinput9_1_0.dll", "XInputGetCapabilities") => {
                self.xinput.get_capabilities(a0 as u32, a2)
            }
            ("xinput1_3.dll", "XInputGetBatteryInformation")
            | ("xinput1_4.dll", "XInputGetBatteryInformation") => {
                self.xinput.get_battery_info(a0 as u32, a2)
            }
            ("xinput1_3.dll", "XInputSetState")
            | ("xinput1_4.dll", "XInputSetState")
            | ("xinput9_1_0.dll", "XInputSetState") => self.xinput.set_vibration(a0 as u32, a1),
            ("xinput1_3.dll", "XInputGetKeystroke") | ("xinput1_4.dll", "XInputGetKeystroke") => {
                0x10D2 // ERROR_EMPTY
            }

            // --- Additional lightweight Win32 APIs used by Unity/InputSystem/FMOD ---
            ("kernel32.dll", "GetThreadTimes") | ("kernel32.dll", "GetProcessTimes") => {
                // (hThread/hProc, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime)
                let now_ft = 134_100_000_000_000_000u64 + self.sync.qpc_counter() as u64;
                let user_ft = self.sync.qpc_counter() as u64;
                let s0 = stack_arg(0);
                unsafe {
                    if a1 != 0 { core::ptr::write_unaligned(a1 as *mut u64, now_ft); }
                    if a2 != 0 { core::ptr::write_unaligned(a2 as *mut u64, 0); }
                    if a3 != 0 { core::ptr::write_unaligned(a3 as *mut u64, user_ft / 4); }
                    if s0 != 0 { core::ptr::write_unaligned(s0 as *mut u64, user_ft); }
                }
                1
            }
            ("kernel32.dll", "GetTimeZoneInformation") => {
                if a0 != 0 {
                    unsafe {
                        core::ptr::write_bytes(a0 as *mut u8, 0, 172);
                        // StandardName = "UTC" at offset 4
                        let name = a0 as *mut u16;
                        *name.add(2) = b'U' as u16;
                        *name.add(3) = b'T' as u16;
                        *name.add(4) = b'C' as u16;
                    }
                }
                1 // TIME_ZONE_ID_STANDARD
            }
            ("kernel32.dll", "GetDynamicTimeZoneInformation") => {
                if a0 != 0 {
                    unsafe {
                        core::ptr::write_bytes(a0 as *mut u8, 0, 432);
                        let name = a0 as *mut u16;
                        *name.add(2) = b'U' as u16;
                        *name.add(3) = b'T' as u16;
                        *name.add(4) = b'C' as u16;
                    }
                }
                1 // TIME_ZONE_ID_STANDARD
            }
            ("user32.dll", "TrackMouseEvent") => 1,
            ("user32.dll", "GetMessageExtraInfo") => 0,
            ("user32.dll", "GetParent") => 0,
            ("user32.dll", "RegisterDeviceNotificationW")
            | ("user32.dll", "RegisterDeviceNotificationA") => 0x5555_1234,
            ("user32.dll", "UnregisterDeviceNotification") => 1,
            ("user32.dll", "GetKeyNameTextW") => {
                // lParam = a0 (scancode in bits 16..23), lpString = a1, cchSize = a2
                let sc = ((a0 >> 16) & 0xFF) as u32;
                let max_cch = a2 as usize;
                let label = format!("Key{}", sc);
                if a1 != 0 && max_cch > 1 {
                    let utf16: Vec<u16> = label.encode_utf16().take(max_cch - 1).collect();
                    unsafe {
                        let dst = a1 as *mut u16;
                        for (i, &ch) in utf16.iter().enumerate() {
                            *dst.add(i) = ch;
                        }
                        *dst.add(utf16.len()) = 0;
                    }
                    utf16.len() as u64
                } else {
                    0
                }
            }
            ("user32.dll", "ToUnicodeW") | ("user32.dll", "ToUnicode") => {
                // (wVirtKey=a0, wScanCode=a1, lpKeyState=a2, pwszBuff=a3, cchBuff=stack(0), wFlags=stack(1))
                let vk = a0 as u32;
                let cch = stack_arg(0) as usize;
                let ch_opt = match vk {
                    0x30..=0x39 => Some(vk as u16),
                    0x41..=0x5A => Some((vk + 32) as u16),
                    0x20 => Some(b' ' as u16),
                    _ => None,
                };
                if let Some(ch) = ch_opt {
                    if a3 != 0 && cch >= 1 {
                        unsafe {
                            *(a3 as *mut u16) = ch;
                            if cch >= 2 {
                                *((a3 + 2) as *mut u16) = 0;
                            }
                        }
                        1
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            ("imm32.dll", "ImmGetCompositionStringW") | ("imm32.dll", "ImmGetCompositionStringA") => 0,
            ("dwmapi.dll", "DwmGetWindowAttribute") | ("dwmapi.dll", "DwmSetWindowAttribute") => {
                0x8000_4001u32 as u64 // E_NOTIMPL
            }

            // --- Safe logged stub fallback ---
            _ => {
                let tag = format!("{}!{}", slot.dll, slot.symbol);
                let mut map = self.unimpl_log_count.lock();
                let cnt = map.entry(tag.clone()).or_insert(0);
                let first = *cnt == 0;
                *cnt += 1;
                drop(map);
                if first {
                    self.log_msg(&format!("[win32-stub] {}", tag));
                }
                self.set_last_error(120); // ERROR_CALL_NOT_IMPLEMENTED (avoid stale ERROR_INSUFFICIENT_BUFFER)
                0
            }
        };

        self.in_flight_slots[tid_slot].0.store(0, Ordering::Relaxed);
        if self.profiling {
            let ridx = self.recent_ring_idx.fetch_add(1, Ordering::Relaxed);
            self.recent_ring[(ridx as usize) & (RECENT_RING_LEN - 1)].store(
                ((slot.id as u64) << 32) | ((ridx + 1) & 0xFFFF_FFFF),
                Ordering::Relaxed,
            );
        }

        ctx.regs[0] = ret;
        true
    }
}

fn normalize_dll_name(raw: &str) -> String {
    let base = raw.rsplit(|c| c == '\\' || c == '/').next().unwrap_or(raw);
    let mut lower = base.to_ascii_lowercase();
    if !lower.ends_with(".dll") && !lower.ends_with(".exe") {
        lower.push_str(".dll");
    }
    lower
}

fn is_host_emulated_dll(lower: &str) -> bool {
    matches!(
        lower,
        "kernel32.dll"
            | "kernelbase.dll"
            | "ntdll.dll"
            | "user32.dll"
            | "gdi32.dll"
            | "advapi32.dll"
            | "shell32.dll"
            | "shlwapi.dll"
            | "ole32.dll"
            | "oleaut32.dll"
            | "ws2_32.dll"
            | "security.dll"
            | "secur32.dll"
            | "winmm.dll"
            | "version.dll"
            | "bcrypt.dll"
            | "crypt32.dll"
            | "imm32.dll"
            | "dwmapi.dll"
            | "hid.dll"
            | "setupapi.dll"
            | "iphlpapi.dll"
            | "winhttp.dll"
            | "dbghelp.dll"
            | "dinput8.dll"
            | "gameinput.dll"
            | "vulkan-1.dll"
            | "steam_api64.dll"
            | "msvcrt.dll"
            | "ucrtbase.dll"
            | "vcruntime140.dll"
            | "vcruntime140_1.dll"
            | "msvcp140.dll"
            | "uiautomationcore.dll"
            | "cfgmgr32.dll"
            | "userenv.dll"
            | "netapi32.dll"
            | "psapi.dll"
            | "wtsapi32.dll"
            | "powrprof.dll"
            | "uxtheme.dll"
            | "comctl32.dll"
            | "comdlg32.dll"
            | "wininet.dll"
            | "cryptbase.dll"
            | "rpcrt4.dll"
            | "mswsock.dll"
            | "dnsapi.dll"
            | "avrt.dll"
            | "mmdevapi.dll"
            | "dsound.dll"
            | "propsys.dll"
            | "oleacc.dll"
            | "usp10.dll"
            | "msimg32.dll"
            | "winspool.drv"
            | "mpr.dll"
            | "ntmarta.dll"
            | "wintrust.dll"
            | "ncrypt.dll"
            | "cabinet.dll"
            | "urlmon.dll"
            | "imagehlp.dll"
            | "sensapi.dll"
            | "dhcpcsvc.dll"
            | "pdh.dll"
            | "kernel32"
            | "user32"
            | "advapi32"
    ) || lower.starts_with("api-ms-win-")
        || lower.starts_with("xinput")
        || lower.starts_with("xaudio2")
}

#[inline]
fn current_tid() -> u64 {
    CACHED_TID.with(|c| {
        let v = c.get();
        if v != 0 {
            v
        } else {
            #[cfg(target_os = "android")]
            let tid = unsafe { (libc::gettid() as u64).max(1) };
            #[cfg(not(target_os = "android"))]
            let tid = NEXT_FALLBACK_TID.fetch_add(1, Ordering::Relaxed);
            c.set(tid);
            tid
        }
    })
}

fn read_ini_value(path: &std::path::Path, section: &str, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let sec_lower = section.trim().to_ascii_lowercase();
    let key_lower = key.trim().to_ascii_lowercase();
    let mut in_sec = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let cur = line[1..line.len() - 1].trim().to_ascii_lowercase();
            in_sec = cur == sec_lower;
            continue;
        }
        if in_sec {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().to_ascii_lowercase() == key_lower {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn read_cstr(ptr: u64) -> String {
    if ptr == 0 {
        return String::new();
    }
    let mut bytes = Vec::new();
    let p = ptr as *const u8;
    for i in 0..4096 {
        let b = unsafe { *p.add(i) };
        if b == 0 {
            break;
        }
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn read_utf16_str(ptr: u64) -> String {
    if ptr == 0 {
        return String::new();
    }
    let mut units = Vec::new();
    let p = ptr as *const u16;
    for i in 0..4096 {
        let u = unsafe { core::ptr::read_unaligned(p.add(i)) };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn read_counted_unicode_string(ptr: u64) -> Result<Option<String>, u32> {
    if ptr == 0 {
        return Ok(None);
    }
    let len = unsafe { core::ptr::read_unaligned(ptr as *const u16) } as usize;
    if len == 0 {
        return Ok(None);
    }
    let buffer = unsafe { core::ptr::read_unaligned((ptr + 8) as *const u64) };
    if buffer == 0 || len % 2 != 0 {
        return Err(0xC000_000D); // STATUS_INVALID_PARAMETER
    }
    let units: Vec<_> = (0..len / 2)
        .map(|index| unsafe { core::ptr::read_unaligned((buffer as *const u16).add(index)) })
        .collect();
    Ok(Some(String::from_utf16_lossy(&units)))
}

fn write_utf16_buf(dst: u64, cap_units: usize, s: &str) -> usize {
    if dst == 0 || cap_units == 0 {
        return s.encode_utf16().count();
    }
    let mut units: Vec<u16> = s.encode_utf16().collect();
    let copy_n = units.len().min(cap_units.saturating_sub(1));
    units.truncate(copy_n);
    units.push(0);
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), dst as *mut u16, units.len()) };
    copy_n
}

fn parse_win_cmdline(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in cmd.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    out.push(core::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        out.push("C:\\Game\\ZeroParades.exe".to_string());
    }
    out
}

fn write_win32_find_data_w(dst: u64, path: &std::path::Path) {
    if dst == 0 {
        return;
    }
    unsafe {
        core::ptr::write_bytes(dst as *mut u8, 0, 592);
        if let Ok(m) = std::fs::metadata(path) {
            *(dst as *mut u32) = if m.is_dir() { 0x10 } else { 0x80 };
            let len = m.len();
            *((dst + 28) as *mut u32) = (len >> 32) as u32;
            *((dst + 32) as *mut u32) = (len & 0xFFFF_FFFF) as u32;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            write_utf16_buf(dst + 44, 260, name);
        }
    }
}

fn write_ascii_buf(dst: u64, cap_bytes: usize, s: &str) -> usize {
    if dst == 0 || cap_bytes == 0 {
        return s.len();
    }
    let b = s.as_bytes();
    let copy_n = b.len().min(cap_bytes.saturating_sub(1));
    unsafe {
        core::ptr::copy_nonoverlapping(b.as_ptr(), dst as *mut u8, copy_n);
        *((dst as *mut u8).add(copy_n)) = 0;
    }
    copy_n
}

#[cfg(test)]
mod tests {
    use super::*;
    use rejit_x64::DEFAULT_CALLBACKS;

    #[test]
    fn host_16k_preserves_adjacent_guest_pages() {
        let dir = std::env::temp_dir();
        let rt = Win32Runtime::new(dir.clone(),dir.clone(),dir,640,480);
        let base=rt.virtual_alloc(0,49152,0x2000,4);
        assert_ne!(base,0);
        assert_eq!(rt.virtual_alloc(base,4096,0x1000,4),base);
        assert_eq!(rt.virtual_alloc(base+40960,4096,0x1000,2),base+40960);
        let map=rt.vm_regions.lock();
        let region=&map[&base];
        let mut spans=Vec::new();
        region.host_ranges(4096,36864,16384,Some(0),|a,b,c,d,p|{
            spans.push((a,b,c,d,p)); true
        });
        assert_eq!(spans,[(0,16384,4096,16384,3),(16384,32768,16384,32768,0),(32768,49152,32768,36864,1)]);
        region.host_ranges(4096,8192,16384,Some(2),|a,b,c,d,p|{
            assert_eq!((a,b,c,d,p),(0,16384,4096,8192,3)); true
        });
    }

    #[test]
    fn test_vm_overlaps_and_fast_list() {
        let tmp = std::env::temp_dir();
        let rt = Win32Runtime::new(tmp.clone(), tmp.clone(), tmp, 640, 480);
        let base = rt.virtual_alloc(0, 16384, 0x2000, 4);
        assert_ne!(base, 0);
        for _ in 0..2 {
            assert_eq!(rt.virtual_alloc(base + 8191, 2, 0x1000, 4), base + 4096);
        }
        assert_eq!(rt.vm_committed_bytes.load(Ordering::Relaxed), 8192);
        let mut info = [0u64; 6];
        rt.virtual_query(base + 4096, info.as_mut_ptr() as u64, 48);
        assert_eq!(info[3], 8192);
        assert_eq!(info[4] as u32, 0x1000);
        assert_eq!(rt.virtual_protect(base + 4096, 4096, 2), Some(4));
        rt.virtual_query(base + 4096, info.as_mut_ptr() as u64, 48);
        assert_eq!(info[3], 4096);
        for _ in 0..2 { assert!(rt.virtual_free(base + 4096, 4096, 0x4000)); }
        assert_eq!(rt.vm_committed_bytes.load(Ordering::Relaxed), 4096);
        assert!(rt.vm_decommit_bytes.load(Ordering::Relaxed) >= 4096);
        assert_eq!(rt.virtual_alloc(base + 8192, 4096, 0x80000, 4), base + 8192);
        assert_eq!(rt.vm_reset_bytes.load(Ordering::Relaxed), 4096);
        rt.virtual_query(base, info.as_mut_ptr() as u64, 48);
        assert_eq!(info[3], 8192);
        assert_eq!(info[4] as u32, 0x2000);
        assert!(!rt.virtual_free(base + 1, 0, 0x8000));
        assert!(!rt.virtual_free(base, 4096, 0x8000));
        assert!(rt.virtual_free(base, 0, 0x8000));
        assert_eq!(rt.vm_committed_bytes.load(Ordering::Relaxed), 0);
        let mut ctx = GuestContext::new(&rejit_x64::DEFAULT_CALLBACKS);
        let mut list = [0u64; 2];
        let mut entry = 0u64;
        ctx.regs[1] = list.as_mut_ptr() as u64;
        ctx.regs[2] = &mut entry as *mut _ as u64;
        for (name, expected) in [("InterlockedPushEntrySList", 0), ("InterlockedPopEntrySList", ctx.regs[2]),
            ("InterlockedPushEntrySList", 0), ("InterlockedFlushSList", ctx.regs[2])] {
            let addr = fast_win32_handler_ptr(classify_fast_win32_op("kernel32.dll", name)).unwrap();
            let f: extern "C" fn(*const Win32Runtime, *mut GuestContext) -> u64 =
                unsafe { core::mem::transmute(addr as usize) };
            assert_eq!(f(&rt, &mut ctx), expected);
        }
        assert_eq!(list, [0, 0]);
        assert_eq!(classify_fast_win32_op("winmm.dll", "timeGetTime"), FastWin32Op::GetTickCount);
    }

    #[test]
    fn test_game_input_create_reports_unavailable() {
        let tmp = std::env::temp_dir();
        let rt = Win32Runtime::new(tmp.clone(), tmp.clone(), tmp, 2400, 1080);
        let by_ordinal = rt.resolve_or_register("GameInput.dll", &ImportSymbol::Ordinal(1));
        let module = rt.resolve_module_handle(Some("GameInput.dll"), true);
        let by_name = rt.resolve_proc_address(module, b"GameInputCreate\0".as_ptr() as u64);

        for (symbol, trampoline) in [("#1", by_ordinal), ("GameInputCreate", by_name)] {
            let mut game_input = u64::MAX;
            let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
            ctx.regs[1] = &mut game_input as *mut u64 as u64;
            assert!(rt.dispatch_host_call(trampoline, &mut ctx), "{symbol}");
            assert_eq!(ctx.regs[0], 0x8000_4002, "{symbol}");
            assert_eq!(game_input, 0, "{symbol}");

            ctx.regs[1] = 0;
            assert!(rt.dispatch_host_call(trampoline, &mut ctx), "{symbol}");
            assert_eq!(ctx.regs[0], 0x8000_4002, "{symbol}");
        }
    }

    #[test]
    fn test_sleep_condition_variable_srw_wake_and_timeout() {
        let tmp = std::env::temp_dir();
        let rt = Win32Runtime::new(tmp.clone(), tmp.clone(), tmp, 2400, 1080);
        let sleep = rt.resolve_or_register(
            "kernel32.dll",
            &ImportSymbol::Name("SleepConditionVariableSRW".into()),
        );
        let wake = rt.resolve_or_register(
            "kernel32.dll",
            &ImportSymbol::Name("WakeConditionVariable".into()),
        );
        let condition = 0x1000;
        let lock = 0x2000;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[1] = condition;
        ctx.regs[2] = lock;
        ctx.regs[8] = 3000;

        rt.sync.acquire_srw_exclusive(lock);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                rt.sync.acquire_srw_exclusive(lock);
                let mut wake_ctx = GuestContext::new(&DEFAULT_CALLBACKS);
                wake_ctx.regs[1] = condition;
                rt.dispatch_host_call(wake, &mut wake_ctx);
                rt.sync.release_srw_exclusive(lock);
            });
            let dispatched = rt.dispatch_host_call(sleep, &mut ctx);
            rt.sync.release_srw_exclusive(lock);
            assert!(dispatched);
            assert_eq!(ctx.regs[0], 1);
        });

        rt.sync.acquire_srw_exclusive(lock);
        ctx.regs[8] = 0;
        assert!(rt.dispatch_host_call(sleep, &mut ctx));
        rt.sync.release_srw_exclusive(lock);
        assert_eq!(ctx.regs[0], 0);
        assert_eq!(rt.get_last_error(), 1460);
    }

    #[test]
    fn test_vfs_path_mapping_and_file_io() {
        let tmp = std::env::temp_dir().join("zp_hle_test");
        let game = tmp.join("game");
        let save = tmp.join("save");
        let tdir = tmp.join("tmp");
        let _ = std::fs::create_dir_all(&game);
        std::fs::write(game.join("boot.config"), b"gfx-enable-gfx-jobs=1").unwrap();

        let rt = Win32Runtime::new(game.clone(), save, tdir, 2400, 1080);
        let h = rt.vfs.open_file(r"C:\Game\BOOT.CONFIG", 0x8000_0000, 3).unwrap();
        let mut buf = [0u8; 32];
        let n = rt.vfs.read_file(h, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"gfx-enable-gfx-jobs=1");
        assert!(rt.vfs.close_handle(h));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_nt_query_directory_file_lists_entries_and_reports_end() {
        let tmp = std::env::temp_dir().join("zp_hle_nt_query_dir_test");
        let game = tmp.join("game");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("alpha.bank"), b"a").unwrap();
        std::fs::write(game.join("бета.bank"), b"b").unwrap();
        let rt = Win32Runtime::new(game, tmp.join("saves"), tmp.join("temp"), 2400, 1080);
        let dir = rt.vfs.open_file(r"C:\Game", 0x8000_0000, 3).unwrap();
        let query = rt.resolve_or_register("ntdll.dll", &ImportSymbol::Name("NtQueryDirectoryFile".into()));

        let mut status = [0u64; 2];
        let mut buffer = [0u8; 512];
        let mut stack = [0u64; 12];
        stack[5] = status.as_mut_ptr() as u64;
        stack[6] = buffer.as_mut_ptr() as u64;
        stack[7] = buffer.len() as u64;
        stack[8] = 2; // FileFullDirectoryInformation
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[1] = dir;
        ctx.regs[4] = stack.as_ptr() as u64;

        assert!(rt.dispatch_host_call(query, &mut ctx));
        assert_eq!(ctx.regs[0], 0);
        assert_ne!(status[1], 0);
        let next = u32::from_le_bytes(buffer[..4].try_into().unwrap()) as usize;
        assert!(next >= 68 && next % 8 == 0);
        let mut names = [0, next].map(|at| {
            let len = u32::from_le_bytes(buffer[at + 60..at + 64].try_into().unwrap()) as usize;
            let units: Vec<_> = buffer[at + 68..at + 68 + len]
                .chunks_exact(2)
                .map(|bytes| u16::from_le_bytes(bytes.try_into().unwrap()))
                .collect();
            String::from_utf16(&units).unwrap()
        });
        names.sort();
        assert_eq!(names, ["alpha.bank", "бета.bank"]);
        assert_eq!(&buffer[next..next + 4], &[0; 4]);
        assert!(rt.dispatch_host_call(query, &mut ctx));
        assert_eq!(ctx.regs[0], 0x8000_0006);
        assert_eq!(status, [0x8000_0006, 0]);

        stack[9] = 1; // ReturnSingleEntry
        stack[11] = 1; // RestartScan
        ctx.regs[4] = stack.as_ptr() as u64;
        assert!(rt.dispatch_host_call(query, &mut ctx));
        assert_eq!(ctx.regs[0], 0);
        assert_ne!(status[1], 0);
        assert_eq!(&buffer[..4], &[0; 4]);

        assert!(rt.vfs.close_handle(dir));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_wait_on_address_and_audio_ring() {
        let tmp = std::env::temp_dir().join("zp_hle_sync_test");
        let rt = Win32Runtime::new(tmp.clone(), tmp.clone(), tmp.clone(), 2400, 1080);

        let val: u32 = 42;
        let cmp: u32 = 99;
        assert!(rt.sync.wait_on_address(&val as *const u32 as u64, &cmp as *const u32 as u64, 4, 100));

        rt.audio.push_f32_frames(&[0.5, -0.5, 1.0, -1.0]);
        let mut out = [0i16; 4];
        let n = rt.audio.pull_i16_frames(&mut out);
        assert_eq!(n, 4);
        assert!(out[0] > 16000 && out[1] < -16000);

        let qpc_va = rt.resolve_or_register("kernel32.dll", &ImportSymbol::Name("QueryPerformanceCounter".into()));
        let mut counter: i64 = 0;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[1] = &mut counter as *mut i64 as u64;
        assert!(rt.dispatch_host_call(qpc_va, &mut ctx));
        assert_eq!(ctx.regs[0], 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_xinput_gamepad_heap_recursive_mutex_and_init_once() {
        let tmp = std::env::temp_dir().join("zp_hle_xinput_test");
        let rt = Win32Runtime::new(tmp.clone(), tmp.clone(), tmp.clone(), 1600, 720);

        // 1. XInput virtual gamepad #0 returns live buttons & sticks, index 1 returns ERROR_DEVICE_NOT_CONNECTED
        rt.xinput.set_state(
            xinput::XINPUT_GAMEPAD_A | xinput::XINPUT_GAMEPAD_START,
            200,
            128,
            16000,
            -12000,
            500,
            -500,
        );
        let xget = rt.resolve_or_register("xinput1_4.dll", &ImportSymbol::Name("XInputGetState".into()));
        let mut xbuf = [0u8; 16];
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[1] = 0; // user 0
        ctx.regs[2] = xbuf.as_mut_ptr() as u64;
        assert!(rt.dispatch_host_call(xget, &mut ctx));
        assert_eq!(ctx.regs[0], 0);
        let buttons = u16::from_le_bytes(xbuf[4..6].try_into().unwrap());
        assert_eq!(buttons, xinput::XINPUT_GAMEPAD_A | xinput::XINPUT_GAMEPAD_START);
        assert_eq!(xbuf[6], 200);
        assert_eq!(xbuf[7], 128);
        assert_eq!(i16::from_le_bytes(xbuf[8..10].try_into().unwrap()), 16000);
        assert_eq!(i16::from_le_bytes(xbuf[10..12].try_into().unwrap()), -12000);

        ctx.regs[1] = 1; // user 1 -> disconnected
        assert!(rt.dispatch_host_call(xget, &mut ctx));
        assert_eq!(ctx.regs[0], 1167);

        // 2. Lock-free HeapAlloc / HeapReAlloc / HeapSize / HeapFree
        let p = rt.heap_alloc(128, true);
        assert_ne!(p, 0);
        assert_eq!(rt.heap_size(p), 128);
        unsafe { *(p as *mut u64) = 0x1122_3344_5566_7788 };
        let p2 = rt.heap_realloc(p, 512, true);
        assert_eq!(rt.heap_size(p2), 512);
        assert_eq!(unsafe { *(p2 as *const u64) }, 0x1122_3344_5566_7788);
        assert!(rt.heap_free(p2));

        // 3. Recursive Win32 Mutex must not deadlock same thread!
        let mtx = rt.sync.create_mutex(true, 42);
        assert_eq!(rt.sync.wait_single_tid(mtx, 0, 42), 0); // re-entrant acquire succeeds
        assert_eq!(rt.sync.wait_single_tid(mtx, 0, 99), 0x102); // other thread times out
        assert!(rt.sync.release_mutex(mtx, 42));
        assert_eq!(rt.sync.wait_single_tid(mtx, 0, 99), 0x102); // still held (count=1)
        assert!(rt.sync.release_mutex(mtx, 42));
        assert_eq!(rt.sync.wait_single_tid(mtx, 0, 99), 0); // now free!

        // 4. Thread-safe InitOnce
        let mut once_cell: u64 = 0;
        let ptr = &mut once_cell as *mut u64 as u64;
        let (ok, pending, _) = rt.sync.init_once_begin(ptr, 0);
        assert!(ok && pending);
        assert!(rt.sync.init_once_complete(ptr, 0, 0x1234_5670));
        let (ok2, pending2, ctx_out) = rt.sync.init_once_begin(ptr, 0);
        assert!(ok2 && !pending2 && ctx_out == 0x1234_5670);

        // 5. Thread-local TLS
        let slot = rt.sync.tls_alloc();
        rt.sync.tls_set(1, slot, 0xABCD_EF01);
        assert_eq!(rt.sync.tls_get(1, slot), 0xABCD_EF01);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_lockfree_srwlock_and_recursive_critical_section_multithreaded() {
        let sync = Arc::new(SyncSubsystem::new());
        // Real 8-byte aligned guest SRWLOCK + 40-byte aligned CRITICAL_SECTION
        let srw_box = Box::new(0u64);
        let srw_ptr = &*srw_box as *const u64 as u64;
        sync.initialize_srw_lock(srw_ptr);

        let cs_box = Box::new([0u64; 5]);
        let cs_ptr = cs_box.as_ptr() as u64;
        sync.initialize_critical_section(cs_ptr);

        // Verify exclusive + shared exclusion and re-entrant CS under 4-thread contention
        let srw_counter = Arc::new(AtomicU64::new(0));
        let cs_counter = Arc::new(AtomicU64::new(0));

        std::thread::scope(|s| {
            for tid in 1u64..=4 {
                let sync = sync.clone();
                let srw_c = srw_counter.clone();
                let cs_c = cs_counter.clone();
                s.spawn(move || {
                    for i in 0..500 {
                        if i % 3 == 0 {
                            sync.acquire_srw_shared(srw_ptr);
                            let _ = srw_c.load(Ordering::Relaxed);
                            sync.release_srw_shared(srw_ptr);
                        } else {
                            sync.acquire_srw_exclusive(srw_ptr);
                            let v = srw_c.load(Ordering::Relaxed);
                            srw_c.store(v + 1, Ordering::Relaxed);
                            sync.release_srw_exclusive(srw_ptr);
                        }

                        sync.enter_critical_section(cs_ptr, tid);
                        sync.enter_critical_section(cs_ptr, tid); // re-entrant!
                        let v2 = cs_c.load(Ordering::Relaxed);
                        cs_c.store(v2 + 1, Ordering::Relaxed);
                        sync.leave_critical_section(cs_ptr, tid);
                        sync.leave_critical_section(cs_ptr, tid);
                    }
                });
            }
        });

        // 4 threads * (500 - 167 shared = 333 exclusive) = 1332
        assert_eq!(srw_counter.load(Ordering::SeqCst), 4 * 333);
        assert_eq!(cs_counter.load(Ordering::SeqCst), 4 * 500);
        // Both locks must be completely unlocked after all threads finish
        assert!(sync.try_acquire_srw_exclusive(srw_ptr));
        sync.release_srw_exclusive(srw_ptr);
        assert!(sync.try_enter_critical_section(cs_ptr, 99));
        sync.leave_critical_section(cs_ptr, 99);
        assert!(sync.qpc_frequency() > 0);
        let q1 = sync.qpc_counter();
        let q2 = sync.qpc_counter();
        assert!(q2 >= q1);
    }

    #[test]
    fn test_extended_fast_win32_l1_ops() {
        assert_eq!(classify_fast_win32_op("kernel32.dll", "GlobalAlloc"), FastWin32Op::GlobalAlloc);
        assert_eq!(classify_fast_win32_op("kernel32.dll", "LocalFree"), FastWin32Op::GlobalFree);
        assert_eq!(classify_fast_win32_op("kernel32.dll", "GlobalLock"), FastWin32Op::IdentityArg0);
        assert_eq!(classify_fast_win32_op("kernel32.dll", "GlobalUnlock"), FastWin32Op::ReturnOne);
        assert_eq!(classify_fast_win32_op("kernel32.dll", "InitOnceBeginInitialize"), FastWin32Op::InitOnceBegin);
        assert_eq!(classify_fast_win32_op("kernel32.dll", "SetFilePointerEx"), FastWin32Op::SetFilePointerEx);
        assert_eq!(classify_fast_win32_op("user32.dll", "GetDisplayConfigBufferSizes"), FastWin32Op::Return50);
        assert_eq!(classify_fast_win32_op("user32.dll", "MonitorFromWindow"), FastWin32Op::MonitorFrom);
        assert_eq!(classify_fast_win32_op("user32.dll", "IsWindowVisible"), FastWin32Op::ReturnOne);
        assert_eq!(classify_fast_win32_op("user32.dll", "GetAsyncKeyState"), FastWin32Op::GetKeyState);
        assert_eq!(classify_fast_win32_op("user32.dll", "GetMessageExtraInfo"), FastWin32Op::ReturnZero);
        assert_eq!(classify_fast_win32_op("xinput1_4.dll", "#100"), FastWin32Op::XInputGetState);
        assert_eq!(classify_fast_win32_op("xinput9_1_0.dll", "XInputGetState"), FastWin32Op::XInputGetState);
        assert_eq!(classify_fast_win32_op("xinput9_1_0.dll", "#100"), FastWin32Op::None);
        assert_eq!(classify_fast_win32_op("ole32.dll", "CoTaskMemAlloc"), FastWin32Op::CoTaskMemAlloc);
        assert_eq!(classify_fast_win32_op("ole32.dll", "CoTaskMemFree"), FastWin32Op::GlobalFree);
        assert_eq!(classify_fast_win32_op("user32.dll", "MapVirtualKeyW"), FastWin32Op::MapVirtualKey);
        assert_eq!(classify_fast_win32_op("bcrypt.dll", "BCryptGenRandom"), FastWin32Op::BCryptGenRandom);

        let tmp = std::env::temp_dir().join(format!("zp_fast_ops_{}", std::process::id()));
        let rt = Win32Runtime::new(tmp.clone(), tmp.join("s"), tmp.join("t"), 1280, 720);
        let va_alloc = rt.resolve_or_register("kernel32.dll", &ImportSymbol::Name("GlobalAlloc".into()));
        let va_free = rt.resolve_or_register("kernel32.dll", &ImportSymbol::Name("GlobalFree".into()));
        let va_disp = rt.resolve_or_register("user32.dll", &ImportSymbol::Name("GetDisplayConfigBufferSizes".into()));
        let va_once = rt.resolve_or_register("kernel32.dll", &ImportSymbol::Name("InitOnceBeginInitialize".into()));
        let mut ctx = GuestContext::new(&rejit_x64::DEFAULT_CALLBACKS);

        // GlobalAlloc(GMEM_ZEROINIT=0x40, 64) -> GlobalFree
        ctx.regs[1] = 0x40;
        ctx.regs[2] = 64;
        assert!(rt.dispatch_host_call(va_alloc, &mut ctx));
        let ptr = ctx.regs[0];
        assert!(ptr > 0x10000);
        ctx.regs[1] = ptr;
        assert!(rt.dispatch_host_call(va_free, &mut ctx));
        assert_eq!(ctx.regs[0], 0);

        // GetDisplayConfigBufferSizes -> 50
        assert!(rt.dispatch_host_call(va_disp, &mut ctx));
        assert_eq!(ctx.regs[0], 50);

        // Lock-free InitOnceBeginInitialize fast path after completion
        let mut cell: u64 = 0;
        let mut pending: u32 = 9;
        let mut out_ctx: u64 = 0;
        rt.sync.init_once_begin(&mut cell as *mut u64 as u64, 0);
        rt.sync.init_once_complete(&mut cell as *mut u64 as u64, 0, 0xABCD_0000);
        ctx.regs[1] = &mut cell as *mut u64 as u64;
        ctx.regs[2] = 0;
        ctx.regs[8] = &mut pending as *mut u32 as u64;
        ctx.regs[9] = &mut out_ctx as *mut u64 as u64;
        assert!(rt.dispatch_host_call(va_once, &mut ctx));
        assert_eq!((ctx.regs[0], pending, out_ctx), (1, 0, 0xABCD_0000));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_snapshot_hot_committed_runs_excludes_uncommitted_and_released() {
        let tmp = std::env::temp_dir().join(format!("zp_prefault_snap_{}", std::process::id()));
        let rt = Win32Runtime::new(tmp.clone(), tmp.join("s"), tmp.join("t"), 1280, 720);
        // Reserve-only 64 KiB region: must NOT appear.
        let r_res = rt.virtual_alloc(0, 65536, 0x2000, 0x04);
        assert!(r_res != 0);
        // Committed RW 64 KiB region: must appear.
        let r_rw = rt.virtual_alloc(0, 65536, 0x3000, 0x04);
        assert!(r_rw != 0);
        // Committed PAGE_NOACCESS 64 KiB region: must NOT appear.
        let r_na = rt.virtual_alloc(0, 65536, 0x3000, 0x01);
        assert!(r_na != 0);

        let snap = rt.snapshot_hot_committed_runs(32768, 131072);
        assert_eq!(snap, vec![(r_rw, 65536)]);
        assert_eq!(rt.prefault_committed_range(r_rw, 4096), Ok(4096));
        assert_eq!(rt.prefault_committed_range(r_na, 4096), Ok(0));

        // Decommit second half -> only first 32 KiB remains readable.
        assert!(rt.virtual_free(r_rw + 32768, 32768, 0x4000));
        assert_eq!(rt.snapshot_hot_committed_runs(16384, 131072), vec![(r_rw, 32768)]);

        // Release -> completely excluded.
        assert!(rt.virtual_free(r_rw, 0, 0x8000));
        assert!(rt.snapshot_hot_committed_runs(16384, 131072).is_empty());
        assert_eq!(rt.prefault_committed_range(r_rw, 4096), Ok(0));
        let _ = rt.virtual_free(r_res, 0, 0x8000);
        let _ = rt.virtual_free(r_na, 0, 0x8000);
    }

    #[test]
    fn test_vm_commit_caller_attribution_distinguishes_commit_from_reserve() {
        let tmp = std::env::temp_dir().join(format!("zp_vm_commit_attr_{}", std::process::id()));
        let rt = Win32Runtime::new(tmp.clone(), tmp.join("s"), tmp.join("t"), 1280, 720);
        let reserve_va = 0x18000_1111u64;
        let commit_a = 0x18000_2222u64;
        let commit_b = 0x18000_3333u64;

        let base = rt.virtual_alloc_with_caller(0, 262_144, 0x2000, 0x04, reserve_va);
        assert!(base != 0);
        assert!(rt.top_vm_commit_callers(5).is_empty(), "MEM_RESERVE must not count as commit");

        // Commit 64 KiB from caller A and 128 KiB from caller B inside the reserved pool.
        assert_eq!(rt.virtual_alloc_with_caller(base, 65_536, 0x1000, 0x04, commit_a), base);
        assert_eq!(
            rt.virtual_alloc_with_caller(base + 65_536, 131_072, 0x1000, 0x04, commit_b),
            base + 65_536
        );
        // Re-committing already committed pages must add 0 bytes!
        assert_eq!(rt.virtual_alloc_with_caller(base, 65_536, 0x1000, 0x04, commit_a), base);

        let top = rt.top_vm_commit_callers(5);
        assert_eq!(top, vec![(commit_b, 131_072, 1), (commit_a, 65_536, 1)]);
        let _ = rt.virtual_free(base, 0, 0x8000);
    }
}
