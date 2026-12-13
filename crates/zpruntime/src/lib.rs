mod seh;
mod vk_thunk;
mod vt;
mod threads;
mod stream;
mod adaptive;
mod pacing;
mod world_code;
mod profile;
mod disk;
mod watch;
mod district;
mod crowd;
mod hot_so;
pub mod turbo_builder;

use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

use parking_lot::{Condvar, Mutex};
use pe_loader::{ImportSymbol, ModuleGraph};
use rejit_x64::{
    aot::index::ModuleIndex, ExitReason, GuestContext, HostCallbacks, JitEngine, TargetArch,
    DEFAULT_CALLBACKS,
};
use vk_bcn_bridge::VulkanMaliBridge;
use vk_thunk::VulkanThunk;
use win32_hle::{HostDelegate, Win32Runtime};

const SENTINEL_RET: u64 = 0xDEAD_C0DE_CAFE_0001;

thread_local! {
    static THREAD_EXIT_CODE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    static CACHED_OS_TID: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static CACHED_DIAG_SLOT: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    static MISS_BATCH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static TAIL_BATCH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static LOCAL_CALL_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn clear_thread_exit() {
    THREAD_EXIT_CODE.with(|c| c.set(None));
}

#[inline]
fn is_thread_exited() -> Option<u32> {
    THREAD_EXIT_CODE.with(|c| c.get())
}

/// Demand-paged guest thread stack: on Android/Unix uses anonymous `mmap(MAP_NORESERVE)`
/// so untouched pages across 65+ guest worker threads consume 0 KB of physical RAM/ZRAM
/// (vs ~130+ MB of eagerly zero-dirtied heap with `vec![0u8; 2..8 MB]`).
struct GuestStack {
    #[cfg(unix)]
    ptr: *mut u8,
    #[cfg(unix)]
    len: usize,
    #[cfg(not(unix))]
    buf: Vec<u8>,
}

impl GuestStack {
    fn new(size: usize) -> Self {
        let len = (size + 4095) & !4095;
        #[cfg(unix)]
        {
            let ptr = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            assert!(
                ptr != libc::MAP_FAILED && !ptr.is_null(),
                "GuestStack mmap({}) failed",
                len
            );
            Self {
                ptr: ptr as *mut u8,
                len,
            }
        }
        #[cfg(not(unix))]
        {
            Self { buf: vec![0u8; len] }
        }
    }

    #[inline]
    fn bottom(&self) -> u64 {
        #[cfg(unix)]
        {
            self.ptr as u64
        }
        #[cfg(not(unix))]
        {
            self.buf.as_ptr() as u64
        }
    }

    #[inline]
    fn len(&self) -> usize {
        #[cfg(unix)]
        {
            self.len
        }
        #[cfg(not(unix))]
        {
            self.buf.len()
        }
    }

    #[inline]
    fn top(&self) -> u64 {
        (self.bottom() + self.len() as u64 - 0x1000) & !0xF
    }
}

#[cfg(unix)]
impl Drop for GuestStack {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut c_void, self.len);
            }
        }
    }
}

struct ThreadTebAlloc {
    _teb_mem: Vec<u8>,
    _tls_mem: Vec<u8>,
    _tls_blocks: Vec<Vec<u8>>,
    teb_base: u64,
    tls_base: u64,
    rt_weak: Weak<RuntimeState>,
}

impl Drop for ThreadTebAlloc {
    fn drop(&mut self) {
        if let Some(rt) = self.rt_weak.upgrade() {
            rt.live_tls_arrays.lock().remove(&self.tls_base);
        }
    }
}

struct UnityScreen {
    add_internal_call: u64,
    set_resolution: AtomicU64,
    move_main_window: AtomicU64,
    fallback_applied: AtomicBool,
    skipped_res_logs: AtomicU32,
    move_win_logs: AtomicU32,
    width: i32,
    height: i32,
}

impl UnityScreen {
    /// Returns true when a redundant `Screen.SetResolution_Injected` request should be skipped
    /// (preventing Unity's `SetResolutionImmediate` from unconditionally destroying & recreating
    /// the Vulkan swapchain ~5.5x/sec while `SurfaceView.setFixedSize` already locks our extent).
    #[inline]
    fn prepare_guest_call(
        &self,
        guest_va: u64,
        ctx: &mut GuestContext,
        jit: &JitEngine,
        swapchain_extent: (u32, u32),
    ) -> bool {
        if guest_va == self.add_internal_call && ctx.regs[1] != 0 {
            let name = unsafe { CStr::from_ptr(ctx.regs[1] as *const c_char) }.to_bytes();
            if name == b"UnityEngine.Screen::SetResolution_Injected" {
                let target_va = ctx.regs[2];
                self.set_resolution.store(target_va, Ordering::Relaxed);
                jit.exclude_from_l1(target_va);
                self.fallback_applied.store(false, Ordering::Relaxed);
                android_log("[unity] Registered Screen.SetResolution (excluded from L1)");
            } else if name == b"UnityEngine.Screen::MoveMainWindowImpl_Injected" {
                let target_va = ctx.regs[2];
                self.move_main_window.store(target_va, Ordering::Relaxed);
                jit.exclude_from_l1(target_va);
                android_log("[unity] Registered Screen.MoveMainWindowImpl (excluded from L1)");
            }
        } else if guest_va != 0 && guest_va == self.set_resolution.load(Ordering::Relaxed) {
            let width = ctx.regs[1] as i32;
            let height = ctx.regs[2] as i32;
            let mode = ctx.regs[8] as u32;
            // On Android, SurfaceView.setFixedSize(self.width, self.height) fixes the swapchain extent.
            // Once a Vulkan swapchain is already active at (self.width, self.height), any subsequent
            // SetResolution call (e.g. ZAUM.C4.GameSettings.Display retrying every ~4 frames) can only
            // tear down & recreate the exact same swapchain, causing ~5.5 Hz flicker and ~30ms GPU stalls!
            if swapchain_extent.0 == self.width as u32 && swapchain_extent.1 == self.height as u32 {
                let n = self.skipped_res_logs.fetch_add(1, Ordering::Relaxed);
                if n < 5 {
                    android_log(&format!(
                        "[unity] Skipping redundant Screen.SetResolution {}x{} (mode={}) — swapchain already active at {}x{}",
                        width, height, mode, swapchain_extent.0, swapchain_extent.1
                    ));
                }
                return true;
            }
            if width > 1 && height > 1 {
                self.fallback_applied.store(false, Ordering::Relaxed);
                // Vulkan does not support ExclusiveFullScreen (0); normalize to FullScreenWindow (1)
                if mode == 0 {
                    ctx.regs[8] = 1;
                }
            } else {
                if self.fallback_applied.swap(true, Ordering::Relaxed) {
                    return true;
                }
                // The game's default settings can request a degenerate render size on Android.
                ctx.regs[1] = self.width as u64;
                ctx.regs[2] = self.height as u64;
                if mode == 0 {
                    ctx.regs[8] = 1; // FullScreenMode.FullScreenWindow
                }
                android_log(&format!(
                    "[unity] Screen.SetResolution {}x{} -> {}x{}",
                    width, height, self.width, self.height,
                ));
            }
        } else if guest_va != 0 && guest_va == self.move_main_window.load(Ordering::Relaxed) {
            let n = self.move_win_logs.fetch_add(1, Ordering::Relaxed);
            if n < 5 {
                android_log(&format!(
                    "[unity] Screen.MoveMainWindowImpl called (#{}, x={}, y={})",
                    n + 1,
                    ctx.regs[2] as i32,
                    ctx.regs[8] as i32
                ));
            }
        }
        false
    }
}

pub struct RuntimeState {
    world:stream::Stream,
    crowd:crowd::Crowd,
    hot_so: Option<hot_so::HotCodeSo>,
    lazy_aot: Option<disk::LazyAot>,
    aot_hot_path: PathBuf,
    disk: Option<disk::Disk>,
    world_code:Option<world_code::WorldCode>,
    memory_pressure: AtomicBool,
    aot_profile: Mutex<Option<profile::Profile>>,
    threads: threads::Threads,
    vt: Arc<vt::Textures>,
    pub game_dir: PathBuf,
    pub save_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub modules: Mutex<ModuleGraph>,
    pub jit: Arc<JitEngine>,
    pub win32: Arc<Win32Runtime>,
    pub vk_bridge: Arc<VulkanMaliBridge>,
    pub vk_thunk: Arc<VulkanThunk>,
    pub status_line: Mutex<String>,
    pub loaded_aot_funcs: Mutex<usize>,
    pub bound_host_imports: Mutex<usize>,
    pub bound_inter_module: Mutex<usize>,
    pub main_exe_base: AtomicU64,
    pub guest_calls_executed: AtomicU64,
    jit_ns: AtomicU64,
    jit_max_ns: AtomicU64,
    pub l1_miss_guest_calls: AtomicU64,
    pub l1_miss_tail_calls: AtomicU64,
    pub win32_l1_stubs_count: AtomicUsize,
    pub process_exited: AtomicBool,
    pub exit_code: Mutex<Option<u32>>,
    unity_screen: UnityScreen,
    /// Kept alive for the entire process lifetime
    _peb_mem: Mutex<Vec<u8>>,
    pub peb_base: AtomicU64,
    /// Per-module (slot_idx, raw_tls_init_bytes) used to clone fresh `.tls` per spawned guest thread
    tls_templates: Mutex<Vec<(usize, Vec<u8>)>>,
    /// Live threads' `[gs:0x58]` TLS pointer arrays + dynamically backfilled per-thread TLS blocks
    live_tls_arrays: Mutex<HashMap<u64, Vec<Vec<u8>>>>,
    /// Preloaded AOT v5 module bundles waiting for dynamically loaded plugin DLLs
    deferred_aot_bundles: Mutex<HashMap<String, ModuleIndex>>,
    disk_cache_path: PathBuf,
    disk_cache_sig: u64,
    next_guest_tid: AtomicU32,
    thread_gates: Mutex<HashMap<u64, Arc<(Mutex<bool>, Condvar)>>>,
}

static RUNTIME: Mutex<Option<Arc<RuntimeState>>> = Mutex::new(None);
static PENDING_SURFACE: AtomicU64 = AtomicU64::new(0);
// Per-OS-thread crash/stall diagnostic slots (async-signal-safe, 256 cacheline-aligned collision-free slots)
const DIAG_SLOTS: usize = 256;
static NEXT_DIAG_SLOT: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(64))]
struct DiagSlot {
    tid: AtomicU64,
    rip: AtomicU64,
    ctx: AtomicU64,
    caller: AtomicU64,
}

impl DiagSlot {
    const fn new() -> Self {
        Self {
            tid: AtomicU64::new(0),
            rip: AtomicU64::new(0),
            ctx: AtomicU64::new(0),
            caller: AtomicU64::new(0),
        }
    }
}

static DIAG: [DiagSlot; DIAG_SLOTS] = [const { DiagSlot::new() }; DIAG_SLOTS];

#[inline]
fn raw_os_tid() -> u64 {
    #[cfg(target_os = "android")]
    {
        unsafe { libc::gettid() as u64 }
    }
    #[cfg(not(target_os = "android"))]
    {
        1
    }
}

#[inline]
fn current_os_tid() -> u64 {
    CACHED_OS_TID.with(|c| {
        let v = c.get();
        if v != 0 {
            v
        } else {
            let tid = raw_os_tid();
            c.set(tid);
            tid
        }
    })
}

#[inline]
fn current_diag_slot() -> usize {
    CACHED_DIAG_SLOT.with(|c| {
        let idx = c.get();
        if idx != usize::MAX {
            idx
        } else {
            let n = NEXT_DIAG_SLOT.fetch_add(1, Ordering::Relaxed) & (DIAG_SLOTS - 1);
            c.set(n);
            n
        }
    })
}

#[cfg(target_os = "android")]
extern "C" fn segv_handler(sig: i32, info: *mut libc::siginfo_t, _ucontext: *mut c_void) {
    let fault_addr = if !info.is_null() {
        unsafe { (*info).si_addr() as u64 }
    } else {
        0
    };
    let tid = raw_os_tid();
    let mut rip = 0u64;
    let mut ctx_ptr = core::ptr::null::<GuestContext>();
    for slot in &DIAG {
        if slot.tid.load(Ordering::Relaxed) == tid {
            rip = slot.rip.load(Ordering::Relaxed);
            ctx_ptr = slot.ctx.load(Ordering::Relaxed) as *const GuestContext;
            break;
        }
    }
    let rt_opt = RUNTIME.try_lock().and_then(|g| g.as_ref().cloned());
    let loc = rt_opt
        .as_ref()
        .map(|rt| describe_va(rt, rip))
        .unwrap_or_else(|| format!("0x{:X}", rip));
    if !ctx_ptr.is_null() {
        let c = unsafe { &*ctx_ptr };
        let caller_va = if c.regs[4] > 0x10000 {
            unsafe { core::ptr::read_unaligned(c.regs[4] as *const u64) }
        } else {
            0
        };
        let caller_loc = rt_opt
            .as_ref()
            .map(|rt| describe_va(rt, caller_va))
            .unwrap_or_else(|| format!("0x{:X}", caller_va));
        android_log(&format!(
            "[CRASH-DIAG] tid={} sig={} fault=0x{:X} fn={} caller={} RAX=0x{:X} RCX=0x{:X} RDX=0x{:X} RBX=0x{:X} RSP=0x{:X} RSI=0x{:X} RDI=0x{:X}",
            tid, sig, fault_addr, loc, caller_loc, c.regs[0], c.regs[1], c.regs[2], c.regs[3], c.regs[4], c.regs[6], c.regs[7]
        ));
    } else {
        android_log(&format!("[CRASH-DIAG] tid={} sig={} fault=0x{:X} last_guest_fn={}", tid, sig, fault_addr, loc));
    }
    if let Some(rt) = rt_opt {
        for line in rt.win32.format_in_flight_calls() {
            android_log(&format!("[CRASH-DIAG] {}", line));
        }
        android_log("[CRASH-DIAG] Last Win32/Vulkan calls:");
        for line in rt.win32.format_recent_calls() {
            android_log(&line);
        }
    }
    unsafe { libc::_exit(128 + sig) };
}

#[cfg(target_os = "android")]
fn install_crash_handler() {
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = segv_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESETHAND;
        libc::sigaction(libc::SIGSEGV, &sa, core::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &sa, core::ptr::null_mut());
        libc::sigaction(libc::SIGILL, &sa, core::ptr::null_mut());
    }
}

struct ZeroParadesDelegate {
    state: Arc<RuntimeState>,
}

impl HostDelegate for ZeroParadesDelegate {
    fn log_line(&self, msg: &str) {
        android_log(msg);
    }

    fn main_exe_base(&self) -> u64 {
        self.state.main_exe_base.load(Ordering::Relaxed)
    }

    fn load_guest_dll(&self, dll_name: &str) -> Option<u64> {
        let existing = self.state.modules.lock().module_base_by_name(dll_name);
        if let Some(base) = existing {
            return Some(base);
        }
        let loaded_info = {
            let mut mods = self.state.modules.lock();
            match mods.try_load_by_name(dll_name) {
                Ok(Some(idx)) => {
                    let win32 = self.state.win32.clone();
                    let _ = mods.bind_imports(|dll, sym| Some(win32.resolve_or_register(dll, sym)));
                    let m = &mods.modules[idx];
                    if self.state.world.turbo_runtime {self.state.world.adaptive.watch.bind(m,&self.state.jit);}
                    let base = m.loaded_base;
                    let entry = if m.parsed.is_dll && m.parsed.entry_point_rva != 0 {
                        Some(m.entry_va())
                    } else {
                        None
                    };
                    let name = m.parsed.module_name.clone();
                    let content_hash = m.parsed.content_hash;
                    // Setup TLS template if present
                    if let Some(tls) = m.parsed.tls {
                        let slot_idx = idx + 1;
                        let delta = m.loaded_base.wrapping_sub(m.parsed.image_base);
                        let raw_start = tls.start_address_of_raw_data.wrapping_add(delta);
                        let raw_end = tls.end_address_of_raw_data.wrapping_add(delta);
                        let raw_len = raw_end.saturating_sub(raw_start) as usize;
                        let total_len = (raw_len + tls.size_of_zero_fill as usize + 4096).max(65536);
                        let mut blk = vec![0u8; total_len];
                        if raw_len > 0 && raw_start >= m.loaded_base && raw_end <= m.loaded_base + m.memory.len() as u64 {
                            let off = (raw_start - m.loaded_base) as usize;
                            blk[..raw_len].copy_from_slice(&m.memory[off..off + raw_len]);
                        }
                        if tls.address_of_index != 0 {
                            let idx_va = tls.address_of_index.wrapping_add(delta);
                            if idx_va >= m.loaded_base && idx_va + 4 <= m.loaded_base + m.memory.len() as u64 {
                                unsafe { core::ptr::write_unaligned(idx_va as *mut u32, slot_idx as u32) };
                            }
                        }
                        self.state.tls_templates.lock().push((slot_idx, blk.clone()));
                        let mut live = self.state.live_tls_arrays.lock();
                        let count = live.len();
                        for (&tls_base, extra_blocks) in live.iter_mut() {
                            if (slot_idx + 1) * 8 <= 4096 {
                                let tblk = blk.clone();
                                let tptr = tblk.as_ptr() as u64;
                                unsafe {
                                    (&*((tls_base + (slot_idx * 8) as u64) as *const AtomicU64))
                                        .store(tptr, Ordering::Release);
                                }
                                extra_blocks.push(tblk);
                            }
                        }
                        android_log(&format!(
                            "[tls] {} -> dynamic slot {} backfilled into {} live threads (len={}B)",
                            name, slot_idx, count, total_len
                        ));
                    }
                    self.state.vt.bind(&name, content_hash, base, &self.state.jit);
                    Some((base, entry, name, content_hash))
                }
                _ => None,
            }
        };
        if let Some((base, entry_opt, name, content_hash)) = loaded_info {
            if let Some(ref hs) = self.state.hot_so {
                let n = hs.activate_module(&name, content_hash, base);
                if n > 0 {
                    android_log(&format!(
                        "[hot-so] Activated {} RO funcs for dynamic {} @ 0x{:X}",
                        n, name, base
                    ));
                }
            }
            let deferred = self
                .state
                .deferred_aot_bundles
                .lock()
                .remove(&name.to_ascii_lowercase());
            if let Some(aot_mod) = deferred {
                if aot_mod.content_hash == content_hash && aot_mod.expected_base == base {
                    if let Some(ref lazy) = self.state.lazy_aot {
                        match lazy.load_module(&aot_mod, &self.state.jit, 256) {
                            Ok((n, lazy_n)) => {
                                *self.state.loaded_aot_funcs.lock() += n;
                                android_log(&format!(
                                    "[aot7] Dynamic {} @ 0x{:X}: preloaded={} lazy={}",
                                    name, base, n, lazy_n
                                ));
                            }
                            Err(e) => android_log(&format!("[aot] Failed loading {}: {}", name, e)),
                        }
                    } else {
                        match self.state.jit.stream_module(&aot_mod) {
                            Ok(n) => {
                                *self.state.loaded_aot_funcs.lock() += n;
                                android_log(&format!(
                                    "[aot] Loaded {} precompiled funcs for dynamic {} @ 0x{:X}",
                                    n, name, base
                                ));
                            }
                            Err(e) => android_log(&format!("[aot] Failed loading {}: {}", name, e)),
                        }
                    }
                }
            }
            if let Some(entry) = entry_opt {
                android_log(&format!("[exec] Dynamic DllMain({}, PROCESS_ATTACH) at 0x{:X}", name, entry));
                let stack = GuestStack::new(2 * 1024 * 1024);
                let stack_bottom = stack.bottom();
                let stack_top = stack.top();
                let teb = allocate_thread_teb(&self.state, stack_bottom, stack_top, current_os_tid());
                let mut ctx = GuestContext::new(&RUNTIME_CALLBACKS);
                ctx.gs_base = teb.teb_base;
                ctx.runtime_ptr = Arc::as_ptr(&self.state) as *mut c_void;
                ctx.l1_code_cache = self.state.jit.l1_ptr();
                let sp = stack_top - 0x48;
                unsafe { core::ptr::write_unaligned(sp as *mut u64, SENTINEL_RET) };
                ctx.regs[4] = sp;
                ctx.regs[1] = base;
                ctx.regs[2] = 1; // DLL_PROCESS_ATTACH
                ctx.regs[8] = 0;
                let _ = execute_guest_call(&self.state, &mut ctx, entry);
                android_log(&format!("[exec] Dynamic DllMain({}) returned RAX=0x{:X}", name, ctx.regs[0]));
            }
            Some(base)
        } else {
            None
        }
    }

    fn find_guest_dll(&self, dll_name: &str) -> Option<u64> {
        self.state.modules.lock().module_base_by_name(dll_name)
    }

    fn resolve_guest_export(&self, hmod: u64, sym: &ImportSymbol) -> Option<u64> {
        let mods = self.state.modules.lock();
        let m = mods.find_module_by_base(hmod)?;
        m.resolve_export(sym)
    }

    fn module_name_for_base(&self, hmod: u64) -> Option<String> {
        let mods = self.state.modules.lock();
        if hmod == 0 {
            return mods.modules.first().map(|m| m.parsed.module_name.clone());
        }
        mods.find_module_by_base(hmod)
            .map(|m| m.parsed.module_name.clone())
    }

    fn module_base_for_pc(&self, pc: u64) -> Option<u64> {
        let mods = self.state.modules.lock();
        mods.lookup_module_for_va(pc)
            .map(|(idx, _)| mods.modules[idx].loaded_base)
    }

    fn lookup_runtime_function(&self, pc: u64) -> Option<(u64, pe_loader::RuntimeFunction, u64)> {
        self.state.modules.lock().lookup_runtime_function(pc)
    }

    fn raise_exception(&self, ctx: &mut GuestContext, code: u32, flags: u32, num_args: u32, args_ptr: u64) {
        seh::handle_raise_exception(&self.state, ctx, code, flags, num_args, args_ptr, &|c, va, a0, a1, a2, a3| {
            self.call_guest_callback(c, va, a0, a1, a2, a3)
        });
    }

    fn rtl_unwind_ex(
        &self,
        ctx: &mut GuestContext,
        target_frame: u64,
        target_ip: u64,
        ex_record: u64,
        ret_val: u64,
        orig_ctx: u64,
        hist_table: u64,
    ) {
        seh::handle_rtl_unwind_ex(
            &self.state,
            ctx,
            target_frame,
            target_ip,
            ex_record,
            ret_val,
            orig_ctx,
            hist_table,
            &|c, va, a0, a1, a2, a3| self.call_guest_callback(c, va, a0, a1, a2, a3),
        );
    }

    fn rtl_virtual_unwind(
        &self,
        handler_type: u32,
        image_base: u64,
        control_pc: u64,
        fn_entry: u64,
        context_rec: u64,
        handler_data_out: u64,
        establisher_out: u64,
    ) -> u64 {
        seh::handle_rtl_virtual_unwind(
            &self.state,
            handler_type,
            image_base,
            control_pc,
            fn_entry,
            context_rec,
            handler_data_out,
            establisher_out,
        )
    }

    fn spawn_guest_thread(&self, start_addr: u64, param: u64, stack_size: usize, suspended: bool) -> (u64, u32) {
        let rt = self.state.clone();
        let tid = rt.next_guest_tid.fetch_add(1, Ordering::Relaxed);
        // Thread handle is backed by a manual-reset Event that signals when the thread exits
        let handle = rt.win32.sync.create_event(true, false);
        let gate = Arc::new((Mutex::new(!suspended), Condvar::new()));
        if suspended {
            rt.thread_gates.lock().insert(handle, gate.clone());
        }
        rt.threads.reserve(handle);
        let guest_stack_bytes = stack_size.clamp(2 * 1024 * 1024, 8 * 1024 * 1024);

        let _ = std::thread::Builder::new()
            .name(format!("zp-guest-{}", tid))
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                // Keep generic/unnamed child workers on Little cores until Unity assigns their
                // thread name (GfxDeviceWorker upgrades to isolated Big cores, Job.Worker to
                // Little+1 Big, FMOD/audio to All cores).
                #[cfg(target_os = "android")]
                threads::apply_role(raw_os_tid(), 2, threads::Affinity::Little, "guest-worker");
                rt.threads.attach(handle);
                if suspended {
                    let mut started = gate.0.lock();
                    while !*started {
                        gate.1.wait(&mut started);
                    }
                }
                if rt.process_exited.load(Ordering::Relaxed) {
                    rt.threads.detach(handle);
                    rt.win32.sync.set_event(handle);
                    return;
                }
                let stack = GuestStack::new(guest_stack_bytes);
                let stack_bottom = stack.bottom();
                let stack_top = stack.top();
                let teb = allocate_thread_teb(&rt, stack_bottom, stack_top, tid as u64);

                let mut ctx = GuestContext::new(&RUNTIME_CALLBACKS);
                ctx.gs_base = teb.teb_base;
                ctx.runtime_ptr = Arc::as_ptr(&rt) as *mut c_void;
                ctx.l1_code_cache = rt.jit.l1_ptr();
                let sp = stack_top - 0x48;
                unsafe { core::ptr::write_unaligned(sp as *mut u64, SENTINEL_RET) };
                ctx.regs[4] = sp;
                ctx.regs[1] = param; // RCX = lpParameter

                clear_thread_exit();
                android_log(&format!(
                    "[thread] Guest tid={} started at {} (param=0x{:X})",
                    tid,
                    describe_va(&rt, start_addr),
                    param
                ));
                let _ = execute_guest_call(&rt, &mut ctx, start_addr);
                clear_thread_exit();
                android_log(&format!("[thread] Guest tid={} exited (RAX=0x{:X})", tid, ctx.regs[0]));
                rt.threads.detach(handle);
                rt.win32.sync.set_event(handle);
            });

        (handle, tid)
    }

    fn thread_settings(&self,h:u64,name:Option<String>,priority:Option<i32>)->i32{
        self.state.threads.update(h,name,priority)
    }
    fn resume_guest_thread(&self, handle: u64) -> u32 {
        if let Some(gate) = self.state.thread_gates.lock().remove(&handle) {
            let mut started = gate.0.lock();
            *started = true;
            gate.1.notify_all();
            1
        } else {
            0
        }
    }

    fn call_guest_callback(&self, ctx: &mut GuestContext, fn_va: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
        let saved_regs = ctx.regs;
        let saved_xmm = ctx.xmm;
        let saved_rip = ctx.rip;
        let saved_exit_reason = ctx.exit_reason;
        let saved_exit_target = ctx.exit_target;

        // Allocate aligned nested Win64 stack frame (RSP % 16 == 8 at callee entry!)
        let new_rsp = ((ctx.regs[4].wrapping_sub(0x80)) & !0xFu64).wrapping_sub(8);
        unsafe { core::ptr::write_unaligned(new_rsp as *mut u64, SENTINEL_RET) };
        ctx.regs[4] = new_rsp;
        ctx.regs[1] = a0;
        ctx.regs[2] = a1;
        ctx.regs[8] = a2;
        ctx.regs[9] = a3;

        let idx = current_diag_slot();
        let prev_rip = DIAG[idx].rip.load(Ordering::Relaxed);
        let prev_caller = DIAG[idx].caller.load(Ordering::Relaxed);
        DIAG[idx].caller.store(0, Ordering::Relaxed);
        let _ = execute_guest_call(&self.state, ctx, fn_va);
        DIAG[idx].rip.store(prev_rip, Ordering::Relaxed);
        DIAG[idx].caller.store(prev_caller, Ordering::Relaxed);

        if seh::is_unwind_pending() || is_thread_exited().is_some() {
            return 0;
        }
        let ret = ctx.regs[0];
        ctx.regs = saved_regs;
        ctx.xmm = saved_xmm;
        ctx.rip = saved_rip;
        ctx.exit_reason = saved_exit_reason;
        ctx.exit_target = saved_exit_target;
        ret
    }

    fn dispatch_vulkan(&self, slot_id: u32, fn_name: &str, ctx: &mut GuestContext) -> Option<u64> {
        self.state.vk_thunk.dispatch(slot_id, fn_name, ctx)
    }

    fn on_fast_win32_slot(&self, synthetic_va: u64, handler_fn: u64) {
        publish_win32_l1_stub(&self.state, synthetic_va, handler_fn);
    }

    fn on_thread_exit(&self, ctx: &mut GuestContext, code: u32) {
        THREAD_EXIT_CODE.with(|c| c.set(Some(code)));
        ctx.regs[0] = code as u64;
    }

    fn on_process_exit(&self, code: u32) {
        *self.state.exit_code.lock() = Some(code);
        self.state.process_exited.store(true, Ordering::SeqCst);
    }
}

fn allocate_thread_teb(rt: &Arc<RuntimeState>, stack_bottom: u64, stack_top: u64, tid: u64) -> ThreadTebAlloc {
    let mut teb_mem = vec![0u8; 4096];
    let mut tls_mem = vec![0u8; 4096];
    let mut tls_blocks: Vec<Vec<u8>> = Vec::new();

    // Always seed slot 0 with a valid 64 KB zeroed TLS block as safe fallback
    let fallback_tls = vec![0u8; 65536];
    let fallback_ptr = fallback_tls.as_ptr() as u64;
    tls_mem[0..8].copy_from_slice(&fallback_ptr.to_le_bytes());
    tls_blocks.push(fallback_tls);

    for (slot_idx, template) in rt.tls_templates.lock().iter() {
        let blk = template.clone();
        let blk_ptr = blk.as_ptr() as u64;
        if (*slot_idx + 1) * 8 <= tls_mem.len() {
            tls_mem[*slot_idx * 8..(*slot_idx + 1) * 8].copy_from_slice(&blk_ptr.to_le_bytes());
        }
        tls_blocks.push(blk);
    }

    let teb_base = teb_mem.as_ptr() as u64;
    let tls_base = tls_mem.as_ptr() as u64;
    let peb_base = rt.peb_base.load(Ordering::Relaxed);

    teb_mem[0x08..0x10].copy_from_slice(&stack_top.to_le_bytes()); // StackBase
    teb_mem[0x10..0x18].copy_from_slice(&stack_bottom.to_le_bytes()); // StackLimit
    teb_mem[0x30..0x38].copy_from_slice(&teb_base.to_le_bytes()); // Self
    teb_mem[0x40..0x48].copy_from_slice(&1001u64.to_le_bytes()); // UniqueProcess
    teb_mem[0x48..0x50].copy_from_slice(&tid.to_le_bytes()); // UniqueThread
    teb_mem[0x58..0x60].copy_from_slice(&tls_base.to_le_bytes()); // ThreadLocalStoragePointer
    teb_mem[0x60..0x68].copy_from_slice(&peb_base.to_le_bytes()); // ProcessEnvironmentBlock

    rt.live_tls_arrays.lock().insert(tls_base, Vec::new());

    ThreadTebAlloc {
        _teb_mem: teb_mem,
        _tls_mem: tls_mem,
        _tls_blocks: tls_blocks,
        teb_base,
        tls_base,
        rt_weak: Arc::downgrade(rt),
    }
}

/// Executes a guest function call (`entry_rip`) until its matching `RET` reaches `stop_rsp`.
#[inline]
fn execute_guest_call(rt: &RuntimeState, ctx: &mut GuestContext, entry_rip: u64) -> u64 {
    let stop_rsp = ctx.regs[4].wrapping_add(8);
    execute_guest_call_until(rt, ctx, entry_rip, stop_rsp)
}

/// Fast-paths `GameAssembly.dll+0x485C920` (save-thumbnail capture) while the player is actively
/// walking: avoids re-rendering the entire 3D scene (`Camera::Render`) and stalling the Mali GPU
/// pipeline (`Texture2D::ReadPixels`, 47-52 ms) by returning a valid managed `16x16` `Texture2D`.
/// Stationary/manual/quick saves run the full `384x216` capture; `vfs.rs` preserves the existing
/// real `autosave-*.png` preview on disk when a tiny placeholder PNG is written.
fn try_bypass_walking_save_thumb(rt: &RuntimeState, ctx: &mut GuestContext) -> Option<u64> {
    const INIT_FLAG_A: u64 = 0x5F77444;
    const INIT_FLAG_B: u64 = 0x5F6F733;
    const TEX2D_TYPEINFO: u64 = 0x5CA94C0;
    const IL2CPP_OBJECT_NEW: u64 = 0x6ADF30;
    const TEX2D_CTOR: u64 = 0x40F8E20;

    let base = rt.world.base;
    if base == 0 {
        return None;
    }
    let ready = unsafe {
        *((base + INIT_FLAG_A) as *const u8) != 0 && *((base + INIT_FLAG_B) as *const u8) != 0
    };
    if !ready {
        return None;
    }
    let tex_cls = unsafe { *((base + TEX2D_TYPEINFO) as *const u64) };
    if !(0x10000..0x0001_0000_0000_0000).contains(&tex_cls) || tex_cls % 8 != 0 {
        return None;
    }
    let orig_rsp = ctx.regs[4];
    if !(0x20000..0x0001_0000_0000_0000).contains(&orig_rsp) {
        return None;
    }
    let orig_format = ctx.regs[9] as u32;
    let saved_regs = ctx.regs;
    let saved_xmm = ctx.xmm;
    let saved_rip = ctx.rip;
    let saved_exit_reason = ctx.exit_reason;
    let saved_exit_target = ctx.exit_target;

    // 1. Allocate managed Texture2D via `il2cpp_object_new(Texture2D_TypeInfo)`.
    let sp_new = ((orig_rsp - 0x40) & !0xFu64) + 8;
    unsafe { core::ptr::write_unaligned(sp_new as *mut u64, SENTINEL_RET) };
    ctx.regs[4] = sp_new;
    ctx.regs[1] = tex_cls;
    ctx.regs[2] = 0;
    ctx.regs[8] = 0;
    ctx.regs[9] = 0;
    let _ = execute_guest_call_until(rt, ctx, base + IL2CPP_OBJECT_NEW, sp_new + 8);
    let tex = ctx.regs[0];
    if seh::is_unwind_pending()
        || is_thread_exited().is_some()
        || !(0x10000..0x0001_0000_0000_0000).contains(&tex)
    {
        ctx.regs = saved_regs;
        ctx.xmm = saved_xmm;
        ctx.rip = saved_rip;
        ctx.exit_reason = saved_exit_reason;
        ctx.exit_target = saved_exit_target;
        return None;
    }

    // 2. Construct valid 16x16 Texture2D using exact Win64 stack args observed in `0x485C920`.
    let sp = ((orig_rsp - 0xA0) & !0xFu64) + 8; // sp % 16 == 8 at callee entry
    let zero16 = sp + 0x60;
    unsafe {
        core::ptr::write_bytes(zero16 as *mut u8, 0, 16);
        core::ptr::write_unaligned(sp as *mut u64, SENTINEL_RET);
        core::ptr::write_unaligned((sp + 0x28) as *mut u64, 1); // arg4: mipCount = 1
        core::ptr::write_unaligned((sp + 0x30) as *mut u64, 0); // arg5: linear = false
        core::ptr::write_unaligned((sp + 0x38) as *mut u64, 0); // arg6: nativeTex = 0
        core::ptr::write_unaligned((sp + 0x40) as *mut u64, 0); // arg7: createUninitialized = false
        core::ptr::write_unaligned((sp + 0x48) as *mut u64, zero16); // arg8: Nullable<bool> = null
        core::ptr::write_unaligned((sp + 0x50) as *mut u64, 0); // arg9: MethodInfo* = null
    }
    ctx.regs[4] = sp;
    ctx.regs[1] = tex;
    ctx.regs[2] = 16;
    ctx.regs[8] = 16;
    ctx.regs[9] = orig_format as u64;
    let _ = execute_guest_call_until(rt, ctx, base + TEX2D_CTOR, sp + 8);
    ctx.regs = saved_regs;
    ctx.xmm = saved_xmm;
    ctx.rip = saved_rip;
    ctx.exit_reason = saved_exit_reason;
    ctx.exit_target = saved_exit_target;
    if seh::is_unwind_pending() || is_thread_exited().is_some() {
        return None;
    }
    Some(tex)
}

fn execute_guest_call_until(
    rt: &RuntimeState,
    ctx: &mut GuestContext,
    entry_rip: u64,
    stop_rsp: u64,
) -> u64 {
    let relative=entry_rip.wrapping_sub(rt.world.base);
    let turbo_rt = rt.world.turbo_runtime;
    let _scope=if turbo_rt {district::Scope::enter(relative,ctx.regs[2] as u8!=0)}else{None};
    if turbo_rt && matches!(relative,crowd::ACTIVE|crowd::PRE_RENDER|0x40ae9b0){
        rt.crowd.update(rt,ctx,relative);
    }
    let active_caller = if turbo_rt && relative == crowd::ACTIVE {
        guest_return_addr(ctx)
    } else {
        0
    };
    let nested=if turbo_rt && matches!(relative,crowd::ACTIVE|0xfb3500|0xfb2e80|0xfb30f0|0xad41b0|0xad3a20|0xad3d70|0xad5060|0xad4fa0){
        Some(std::time::Instant::now())
    }else{None};
    let action=rt.world.start(entry_rip,ctx);
    if matches!(action,Some(adaptive::Action::Cached)) {
        // Matrix overload returns void. Match the guest RET, including nested tail calls.
        let ret=unsafe{(ctx.regs[4] as *const u64).read()};
        ctx.regs[4]+=8;
        ctx.rip=ret;
        ctx.exit_reason=ExitReason::Return as u32;
        if ctx.regs[4]>=stop_rsp || ret==SENTINEL_RET {return ret}
        return execute_guest_loop(rt,ctx,ret,stop_rsp,false)
    }
    let sample=rt.world.begin(entry_rip,ctx);
    if turbo_rt
        && entry_rip != 0
        && entry_rip == rt.world.adaptive.watch.save_thumb_addr()
        && rt.world.adaptive.in_world()
        && rt.world.adaptive.is_moving()
    {
        let t0 = std::time::Instant::now();
        if let Some(tex) = try_bypass_walking_save_thumb(rt, ctx) {
            let us = t0.elapsed().as_micros() as u64;
            let n = rt
                .world
                .adaptive
                .watch
                .save_thumb_bypassed
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            rt.world
                .adaptive
                .watch
                .save_thumb_us
                .fetch_add(us, Ordering::Relaxed);
            if n <= 5 {
                android_log(&format!("[save-thumb] walking bypass #{} ({}us)", n, us));
            }
            let ret = unsafe { (ctx.regs[4] as *const u64).read() };
            ctx.regs[4] += 8;
            ctx.regs[0] = tex;
            ctx.rip = ret;
            ctx.exit_reason = ExitReason::Return as u32;
            if let Some(t) = sample {
                rt.world.finish(t);
            }
            if ctx.regs[4] >= stop_rsp || ret == SENTINEL_RET {
                return ret;
            }
            return execute_guest_loop(rt, ctx, ret, stop_rsp, false);
        }
    }
    let timed=if turbo_rt {rt.world.adaptive.watch.begin(entry_rip,matches!(action,Some(adaptive::Action::Finish(_))),ctx)}else{None};
    let next=execute_guest_loop(rt, ctx, entry_rip, stop_rsp, false);
    if let Some(t)=nested {rt.world.adaptive.measure_guest(relative,t.elapsed().as_micros() as u64,active_caller);}
    if let Some(t)=timed {rt.world.adaptive.watch.end(rt,ctx,t)}
    if let Some(a)=action {rt.world.adaptive.after(a,ctx,rt.memory_pressure.load(Ordering::Relaxed));}
    if let Some(t)=sample{rt.world.finish(t)}
    next
}

fn execute_guest_loop(rt:&RuntimeState, ctx:&mut GuestContext, entry_rip:u64, stop_rsp:u64, bypass_vt:bool) -> u64 {
    let mut cur_rip = entry_rip;
    let diag_slot = &DIAG[current_diag_slot()];
    diag_slot.tid.store(current_os_tid(), Ordering::Relaxed);
    diag_slot.ctx.store(ctx as *mut GuestContext as u64, Ordering::Relaxed);

    loop {
        if rt.process_exited.load(Ordering::Relaxed) {
            return SENTINEL_RET;
        }
        LOCAL_CALL_COUNT.with(|c| {
            let n = c.get() + 1;
            if (n & 0xFFFF) == 0 {
                rt.guest_calls_executed.fetch_add(0x10000, Ordering::Relaxed);
            }
            c.set(n);
        });

        // Host calls and repeated invalid/redundant Unity display requests return directly to the guest.
        rt.world.graphics(cur_rip, ctx);
        let host_call = Win32Runtime::is_host_trampoline(cur_rip);
        let vt_call = if !bypass_vt && cur_rip != 0 && cur_rip == rt.vt.target.load(Ordering::Acquire) {
            match rt.vt.transcode(rt, ctx, cur_rip) {
                Ok(done) => done,
                Err(next) => {
                    if ctx.regs[4] >= stop_rsp || next == SENTINEL_RET { return next; }
                    cur_rip = next;
                    continue;
                }
            }
        } else { false };
        if host_call || vt_call
            || rt
                .unity_screen
                .prepare_guest_call(cur_rip, ctx, &rt.jit, rt.vk_thunk.swapchain_extent())
        {
            if host_call {
                rt.win32.dispatch_host_call(cur_rip, ctx);
            }
            if let Some(code) = is_thread_exited() {
                ctx.regs[0] = code as u64;
                return SENTINEL_RET;
            }
            if seh::is_unwind_pending() {
                if let Some(target_ip) = seh::try_consume_unwind_for_frame(stop_rsp, ctx) {
                    cur_rip = target_ip;
                    continue;
                }
                return SENTINEL_RET;
            }
            let rsp = ctx.regs[4];
            let ret_addr = unsafe { core::ptr::read_unaligned(rsp as *const u64) };
            ctx.regs[4] = rsp.wrapping_add(8);
            ctx.rip = ret_addr;
            if ctx.regs[4] >= stop_rsp || ret_addr == SENTINEL_RET {
                return ret_addr;
            }
            cur_rip = ret_addr;
            continue;
        }

        // 2. Lock-free L1 + FxHash L2 lookup, then zero-copy clean RO `libzphot.so`, then AOT/disk/Lazy JIT
        let fn_ptr = if let Some(p) = rt.jit.lookup(cur_rip) {
            p
        } else if let Some(ro_ptr) = rt.hot_so.as_ref().and_then(|hs| hs.lookup(cur_rip)) {
            rt.jit.register_readonly_fn_ptr(cur_rip, ro_ptr)
        } else {
            let start = std::time::Instant::now();
            let from_pc = std::cell::Cell::new(false);
            let mut promoted: Option<Vec<u8>> = None;
            let result = rt.jit.resolve_cold_lazy(
                cur_rip,
                || {
                    if let Some(code) = rt.lazy_aot.as_ref().and_then(|a| a.fetch(cur_rip)) {
                        from_pc.set(true);
                        return Some(code);
                    }
                    if let Some(code) = rt.disk.as_ref().and_then(|d| d.fetch(cur_rip)) {
                        from_pc.set(true);
                        return Some(code);
                    }
                    None
                },
                || rt.modules.lock().code_slice_for_va(cur_rip),
                |span| {
                    let code = rt.world_code.as_ref()?.fetch(cur_rip, span)?;
                    from_pc.set(true);
                    promoted = Some(code.clone());
                    Some(code)
                },
                |callee_va| {
                    rt.modules
                        .lock()
                        .code_slice_for_va(callee_va)
                        .map(std::borrow::Cow::Owned)
                },
            );
            if matches!(result, Ok(Some(_))) {
                if let Some(code) = promoted {
                    rt.jit.queue_disk_cache_promotion(cur_rip, code);
                }
            }
            let ns = start.elapsed().as_nanos() as u64;
            if from_pc.get() {
                rt.world.adaptive.cold(ns);
            } else {
                rt.jit_ns.fetch_add(ns, Ordering::Relaxed);
                if rt.world.turbo_runtime { rt.world.adaptive.jit(ns); }
                rt.jit_max_ns.fetch_max(ns, Ordering::Relaxed);
            }
            match result {
                Ok(Some(p)) => p,
                Ok(None) => {
                    android_log(&format!(
                        "[exec] UNMAPPED guest RIP=0x{:X} (RSP=0x{:X}, RAX=0x{:X}, RCX=0x{:X})",
                        cur_rip, ctx.regs[4], ctx.regs[0], ctx.regs[1]
                    ));
                    *rt.status_line.lock() = format!("Fault: unmapped RIP 0x{:X}", cur_rip);
                    rt.process_exited.store(true, Ordering::SeqCst);
                    return SENTINEL_RET;
                }
                Err(e) => {
                    android_log(&format!("[jit] compile error at 0x{:X}: {}", cur_rip, e));
                    rt.process_exited.store(true, Ordering::SeqCst);
                    return SENTINEL_RET;
                }
            }
        };

        ctx.exit_reason = ExitReason::Running as u32;
        diag_slot.rip.store(cur_rip, Ordering::Relaxed);
        let next_rip = fn_ptr(ctx);
        if let Some(code) = is_thread_exited() {
            ctx.regs[0] = code as u64;
            return SENTINEL_RET;
        }
        if seh::is_unwind_pending() {
            if let Some(target_ip) = seh::try_consume_unwind_for_frame(stop_rsp, ctx) {
                cur_rip = target_ip;
                continue;
            }
            return SENTINEL_RET;
        }
        match ctx.exit_reason {
            r if r == ExitReason::Return as u32 => {
                if ctx.regs[4] >= stop_rsp || next_rip == SENTINEL_RET {
                    return next_rip;
                }
                cur_rip = next_rip;
            }
            r if r == ExitReason::JumpExternal as u32 => {
                cur_rip = next_rip;
            }
            r if r == ExitReason::UnsupportedOpcode as u32 => {
                let loc = describe_va(rt, ctx.rip);
                android_log(&format!(
                    "[jit] UNSUPPORTED opcode id={} at {} (0x{:X})",
                    ctx.exit_target, loc, ctx.rip
                ));
                *rt.status_line.lock() = format!("Unsupported opcode {} at {}", ctx.exit_target, loc);
                rt.process_exited.store(true, Ordering::SeqCst);
                return SENTINEL_RET;
            }
            r if r == ExitReason::TrapOrException as u32 => {
                let loc = describe_va(rt, ctx.rip);
                let ret_caller = unsafe { core::ptr::read_unaligned(ctx.regs[4] as *const u64) };
                android_log(&format!(
                    "[exec] TRAP/INT3/UD2 at {} (0x{:X}) RSP=0x{:X} ret={} RAX=0x{:X} RCX=0x{:X} RDX=0x{:X}",
                    loc,
                    ctx.rip,
                    ctx.regs[4],
                    describe_va(rt, ret_caller),
                    ctx.regs[0],
                    ctx.regs[1],
                    ctx.regs[2],
                ));
                *rt.status_line.lock() = format!("Trap at {}", loc);
                rt.process_exited.store(true, Ordering::SeqCst);
                return SENTINEL_RET;
            }
            _ => {
                cur_rip = next_rip;
            }
        }
    }
}

fn describe_va(rt: &RuntimeState, va: u64) -> String {
    let mods = rt.modules.lock();
    if let Some((idx, rva)) = mods.lookup_module_for_va(va) {
        format!("{}+0x{:X}", mods.modules[idx].parsed.module_name, rva)
    } else {
        format!("0x{:X}", va)
    }
}

/// Generates a compact 100-byte AArch64 (`CompiledFnPtr`: `fn(*mut GuestContext) -> u64`) stub
/// that invokes a direct `extern "C" fn(*const Win32Runtime, *mut GuestContext) -> u64` handler,
/// bypassing `runtime_call_guest`, `execute_guest_call_until`, and `dispatch_host_call` completely!
#[allow(dead_code)]
pub(crate) fn emit_aarch64_win32_l1_stub(win32_ptr: u64, handler_fn: u64) -> Vec<u8> {
    let mut insns: Vec<u32> = Vec::with_capacity(25);
    let ldr64 = |rt: u32, rn: u32, off: u32| -> u32 {
        assert!(off % 8 == 0 && (off / 8) < 4096);
        0xF940_0000 | ((off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
    };
    let str64 = |rt: u32, rn: u32, off: u32| -> u32 {
        assert!(off % 8 == 0 && (off / 8) < 4096);
        0xF900_0000 | ((off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
    };
    let str32 = |rt: u32, rn: u32, off: u32| -> u32 {
        assert!(off % 4 == 0 && (off / 4) < 4096);
        0xB900_0000 | ((off / 4) << 10) | ((rn & 31) << 5) | (rt & 31)
    };
    let emit_mov64 = |out: &mut Vec<u32>, rd: u32, val: u64| {
        let w0 = (val & 0xFFFF) as u32;
        let w1 = ((val >> 16) & 0xFFFF) as u32;
        let w2 = ((val >> 32) & 0xFFFF) as u32;
        let w3 = ((val >> 48) & 0xFFFF) as u32;
        out.push(0xD280_0000 | (w0 << 5) | (rd & 31)); // movz xd, #w0
        out.push(0xF2A0_0000 | (w1 << 5) | (rd & 31)); // movk xd, #w1, lsl #16
        out.push(0xF2C0_0000 | (w2 << 5) | (rd & 31)); // movk xd, #w2, lsl #32
        out.push(0xF2E0_0000 | (w3 << 5) | (rd & 31)); // movk xd, #w3, lsl #48
    };
    let reg_off = |i: u32| -> u32 { (GuestContext::OFF_REGS as u32) + i * 8 };

    insns.push(0xD100_43FF); // sub sp, sp, #16
    insns.push(0xA900_7BF3); // stp x19, x30, [sp, #0]
    insns.push(0xAA00_03F3); // mov x19, x0  (save ctx)
    insns.push(0xAA00_03E1); // mov x1, x0   (arg1 = ctx)
    emit_mov64(&mut insns, 0, win32_ptr);
    emit_mov64(&mut insns, 16, handler_fn);
    insns.push(0xD63F_0200); // blr x16

    insns.push(str64(0, 19, reg_off(0)));                           // ctx.regs[0] = x0
    insns.push(ldr64(11, 19, reg_off(4)));                          // x11 = guest RSP
    insns.push(ldr64(0, 11, 0));                                    // x0 = ret_ip
    insns.push(0x9100_216B);                                        // add x11, x11, #8
    insns.push(str64(11, 19, reg_off(4)));                          // ctx.regs[4] = guest RSP + 8
    insns.push(str64(0, 19, GuestContext::OFF_RIP as u32));         // ctx.rip = ret_ip
    insns.push(0x5280_0029);                                        // movz w9, #1 (ExitReason::Return)
    insns.push(str32(9, 19, GuestContext::OFF_EXIT_REASON as u32)); // ctx.exit_reason = Return
    insns.push(str64(0, 19, GuestContext::OFF_EXIT_TARGET as u32)); // ctx.exit_target = ret_ip
    insns.push(0xA940_7BF3);                                        // ldp x19, x30, [sp, #0]
    insns.push(0x9100_43FF);                                        // add sp, sp, #16
    insns.push(0xD65F_03C0);                                        // ret

    let mut bytes = Vec::with_capacity(insns.len() * 4);
    for w in insns {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes
}

fn publish_win32_l1_stub(rt: &RuntimeState, synthetic_va: u64, handler_fn: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        if synthetic_va == 0 || handler_fn == 0 {
            return;
        }
        let win32_ptr = Arc::as_ptr(&rt.win32) as usize as u64;
        let stub = emit_aarch64_win32_l1_stub(win32_ptr, handler_fn);
        if rt.jit.register_native_stub(synthetic_va, &stub).is_ok() {
            rt.win32_l1_stubs_count.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (rt, synthetic_va, handler_fn);
    }
}

/// Parses `/proc/self/smaps` in the background thread to pinpoint exact physical RSS + ZRAM Swap
/// ownership across PE images, ExecArena, Win32 VirtualAlloc, Android Scudo heap, and other anon VMAs.
#[cfg(target_os = "android")]
fn log_self_smaps_profile(rt: &RuntimeState) -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/smaps").ok()?;
    let pe_ranges: Vec<(u64, u64, String)> = {
        let mods = rt.modules.lock();
        mods.modules
            .iter()
            .map(|m| (m.loaded_base, m.loaded_base + m.memory.len() as u64, m.parsed.module_name.clone()))
            .collect()
    };
    let (arena_used, arena_chunks) = rt.jit.arena_stats();
    let vm_info = rt.win32.vm_region_info();

    let (mut pe_rss, mut pe_sw) = (0u64, 0u64);
    let (mut ar_rss, mut ar_sw) = (0u64, 0u64);
    let (mut va_rss, mut va_sw, mut va_cnt) = (0u64, 0u64, 0usize);
    let (mut sc_rss, mut sc_sw) = (0u64, 0u64);
    let (mut oa_rss, mut oa_sw) = (0u64, 0u64);
    let (mut fi_rss, mut fi_sw) = (0u64, 0u64);
    let mut top_va: Vec<(u64, u64, u64, u64, u64)> = Vec::new(); // (tot_kb, rss_kb, sw_kb, size_kb, caller_va)
    let mut va_by_caller: HashMap<u64, (u64, u64, u32)> = HashMap::new(); // caller_va -> (rss_kb, sw_kb, vma_count)
    let mut top_oa: Vec<(u64, u64, u64, String)> = Vec::new();

    let mut cur_start = 0u64;
    let mut cur_end = 0u64;
    let mut cur_perm = "";
    let mut cur_name = "";
    let mut cur_rss = 0u64;
    let mut cur_sw = 0u64;
    let mut has_vma = false;

    let mut flush = |start: u64, end: u64, perm: &str, name: &str, rss: u64, sw: u64| {
        if rss == 0 && sw == 0 {
            return;
        }
        let in_pe = pe_ranges.iter().any(|&(b, e, _)| start < e && end > b);
        let in_ar = arena_chunks.iter().any(|&(b, s)| start < b + s as u64 && end > b) || perm.contains('x') && (name.is_empty() || name.starts_with("[anon"));
        let va_match = vm_info.iter().find(|&&(b, s, _)| start < b + s as u64 && end > b);
        if in_pe {
            pe_rss += rss;
            pe_sw += sw;
        } else if in_ar {
            ar_rss += rss;
            ar_sw += sw;
        } else if let Some(&(_, _, caller_va)) = va_match {
            va_rss += rss;
            va_sw += sw;
            va_cnt += 1;
            let entry = va_by_caller.entry(caller_va).or_insert((0, 0, 0));
            entry.0 += rss;
            entry.1 += sw;
            entry.2 += 1;
            if rss + sw >= 16384 {
                top_va.push((rss + sw, rss, sw, (end - start) / 1024, caller_va));
            }
        } else if name.contains("scudo") || name == "[heap]" || name.contains("malloc") {
            sc_rss += rss;
            sc_sw += sw;
        } else if name.is_empty() || name.starts_with('[') {
            oa_rss += rss;
            oa_sw += sw;
            if rss + sw >= 16384 {
                let tag = if name.is_empty() { format!("anon({}M)", (end - start) / 1048576) } else { name.to_string() };
                top_oa.push((rss + sw, rss, sw, tag));
            }
        } else {
            fi_rss += rss;
            fi_sw += sw;
        }
    };

    for line in text.lines() {
        if let Some(dash) = line.find('-') {
            if dash <= 16 && line.as_bytes()[0].is_ascii_hexdigit() {
                if has_vma {
                    flush(cur_start, cur_end, cur_perm, cur_name, cur_rss, cur_sw);
                }
                let mut parts = line.split_whitespace();
                let range = parts.next().unwrap_or("");
                cur_perm = parts.next().unwrap_or("");
                let _off = parts.next();
                let _dev = parts.next();
                let _ino = parts.next();
                cur_name = parts.next().unwrap_or("");
                if let Some((a, b)) = range.split_once('-') {
                    cur_start = u64::from_str_radix(a, 16).unwrap_or(0);
                    cur_end = u64::from_str_radix(b, 16).unwrap_or(0);
                    cur_rss = 0;
                    cur_sw = 0;
                    has_vma = true;
                }
                continue;
            }
        }
        if has_vma {
            if let Some(rest) = line.strip_prefix("Rss:") {
                cur_rss = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Swap:") {
                cur_sw = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            }
        }
    }
    if has_vma {
        flush(cur_start, cur_end, cur_perm, cur_name, cur_rss, cur_sw);
    }

    top_va.sort_by(|a, b| b.0.cmp(&a.0));
    let va_top_str = top_va
        .into_iter()
        .take(5)
        .map(|(_, r, s, sz, caller)| {
            if caller != 0 {
                format!("{}M({}+{}sw@{})", sz / 1024, r / 1024, s / 1024, describe_va(rt, caller))
            } else {
                format!("{}M({}+{}sw)", sz / 1024, r / 1024, s / 1024)
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    top_oa.sort_by(|a, b| b.0.cmp(&a.0));
    let oa_top_str = top_oa
        .into_iter()
        .take(5)
        .map(|(_, r, s, tag)| format!("{}:{}M+{}sw", tag, r / 1024, s / 1024))
        .collect::<Vec<_>>()
        .join(",");

    let mut caller_totals: Vec<(u64, u64, u64, u32, u64)> = va_by_caller
        .into_iter()
        .map(|(caller, (r, s, cnt))| (r + s, r, s, cnt, caller))
        .collect();
    caller_totals.sort_by(|a, b| b.0.cmp(&a.0));
    let va_callers_str = caller_totals
        .into_iter()
        .take(5)
        .map(|(_, r, s, cnt, caller)| {
            let who = if caller != 0 {
                describe_va(rt, caller)
            } else {
                "unknown".to_string()
            };
            format!("{}={}+{}sw({})", who, r / 1024, s / 1024, cnt)
        })
        .collect::<Vec<_>>()
        .join(",");
    let vk_alloc_mb = rt.vk_thunk.vk_mem_total_bytes.load(Ordering::Relaxed) / (1024 * 1024);
    let (win32_heap_mb, win32_vm_mb) = rt.win32.memory_stats_mb();
    let (vm_dec_mb, vm_rst_mb, vm_rel_mb) = rt.win32.vm_reclaim_stats_mb();
    let va_commits_str = rt
        .win32
        .top_vm_commit_callers(5)
        .into_iter()
        .map(|(caller, bytes, cnt)| format!("{}={}M({})", describe_va(rt, caller), bytes / (1024 * 1024), cnt))
        .collect::<Vec<_>>()
        .join(",");
    let msg = format!(
        "[mem-prof] smaps(RSS+Swap MB): PE={}+{} | Arena={}+{} (used={}M) | VirtAlloc={}+{} ({} VMAs [{}] byCaller=[{}] byCommit=[{}] reclaim={:.0}/{:.0}/{:.0}M) | Scudo={}+{} | OtherAnon={}+{} [{}] | File={}+{} | vkAlloc={}M win32Heap={:.0}M win32Vm={:.0}M",
        pe_rss / 1024, pe_sw / 1024,
        ar_rss / 1024, ar_sw / 1024, arena_used / (1024 * 1024),
        va_rss / 1024, va_sw / 1024, va_cnt, va_top_str, va_callers_str, va_commits_str, vm_dec_mb, vm_rst_mb, vm_rel_mb,
        sc_rss / 1024, sc_sw / 1024,
        oa_rss / 1024, oa_sw / 1024, oa_top_str,
        fi_rss / 1024, fi_sw / 1024,
        vk_alloc_mb, win32_heap_mb, win32_vm_mb,
    );
    android_log(&msg);
    Some(msg)
}

#[cfg(not(target_os = "android"))]
fn log_self_smaps_profile(_rt: &RuntimeState) -> Option<String> {
    None
}

#[inline]
fn guest_return_addr(ctx: &GuestContext) -> u64 {
    let rsp = ctx.regs[4];
    if (0x10000..0x0001_0000_0000_0000).contains(&rsp) {
        unsafe { core::ptr::read_unaligned(rsp as *const u64) }
    } else {
        0
    }
}

/// Zero-lock callback invoked on L1 cache miss or Win32/Vulkan host call.
extern "C" fn runtime_call_guest(ctx: *mut GuestContext, target_rip: u64) -> u64 {
    let ctx_ref = unsafe { &mut *ctx };
    let rt_ptr = ctx_ref.runtime_ptr as *const RuntimeState;
    if rt_ptr.is_null() {
        let rt_arc = match RUNTIME.lock().as_ref().cloned() {
            Some(r) => r,
            None => return SENTINEL_RET,
        };
        return execute_guest_call(&rt_arc, ctx_ref, target_rip);
    }
    let rt = unsafe { &*rt_ptr };
    MISS_BATCH.with(|c| {
        let n = c.get().wrapping_add(1);
        c.set(n);
        if n == 0 { rt.l1_miss_guest_calls.fetch_add(256, Ordering::Relaxed); }
    });
    let idx = current_diag_slot();
    let prev_rip = DIAG[idx].rip.load(Ordering::Relaxed);
    let prev_caller = DIAG[idx].caller.load(Ordering::Relaxed);
    DIAG[idx].caller.store(guest_return_addr(ctx_ref), Ordering::Relaxed);
    let ret = execute_guest_call(rt, ctx_ref, target_rip);
    DIAG[idx].rip.store(prev_rip, Ordering::Relaxed);
    DIAG[idx].caller.store(prev_caller, Ordering::Relaxed);
    ret
}

/// Zero-lock callback invoked when an L1-chained callee tail-jumped (`ExitReason::JumpExternal`).
extern "C" fn runtime_call_tail(ctx: *mut GuestContext, target_rip: u64, stop_rsp: u64) -> u64 {
    let ctx_ref = unsafe { &mut *ctx };
    let rt_ptr = ctx_ref.runtime_ptr as *const RuntimeState;
    if rt_ptr.is_null() {
        let rt_arc = match RUNTIME.lock().as_ref().cloned() {
            Some(r) => r,
            None => return SENTINEL_RET,
        };
        return execute_guest_call_until(&rt_arc, ctx_ref, target_rip, stop_rsp);
    }
    let rt = unsafe { &*rt_ptr };
    TAIL_BATCH.with(|c| {
        let n = c.get().wrapping_add(1);
        c.set(n);
        if n == 0 { rt.l1_miss_tail_calls.fetch_add(256, Ordering::Relaxed); }
    });
    let idx = current_diag_slot();
    let prev_rip = DIAG[idx].rip.load(Ordering::Relaxed);
    let prev_caller = DIAG[idx].caller.load(Ordering::Relaxed);
    DIAG[idx].caller.store(guest_return_addr(ctx_ref), Ordering::Relaxed);
    let ret = execute_guest_call_until(rt, ctx_ref, target_rip, stop_rsp);
    DIAG[idx].rip.store(prev_rip, Ordering::Relaxed);
    DIAG[idx].caller.store(prev_caller, Ordering::Relaxed);
    ret
}

extern "C" fn runtime_unsupported(_ctx: *mut GuestContext, rip: u64, mnemonic_id: u32) {
    // Lock-free 256-slot fast seen filter so repeated hits never contend on a global Mutex.
    static FAST_SEEN: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
    let slot = (((rip >> 2) ^ (rip >> 11)) as usize) & 255;
    if FAST_SEEN[slot].load(Ordering::Relaxed) == rip {
        return;
    }
    FAST_SEEN[slot].store(rip, Ordering::Relaxed);

    static SEEN: Mutex<Option<std::collections::HashSet<u64>>> = Mutex::new(None);
    let mut g = SEEN.lock();
    let set = g.get_or_insert_with(std::collections::HashSet::new);
    if set.insert(rip) {
        let mname = rejit_x64::mnemonic_name(mnemonic_id);
        let loc = if let Some(rt) = RUNTIME.lock().as_ref() {
            describe_va(rt, rip)
        } else {
            format!("0x{:X}", rip)
        };
        android_log(&format!("[jit] UNSUPPORTED op={} at {} (0x{:X})", mname, loc, rip));
    }
}

pub const RUNTIME_CALLBACKS: HostCallbacks = HostCallbacks {
    call_guest: runtime_call_guest,
    call_tail: runtime_call_tail,
    unsupported: runtime_unsupported,
    ..DEFAULT_CALLBACKS
};

/// Initializes the full ZERO PARADES runtime: loads PE64 modules, binds all imports, sets up TEB/PEB,
/// loads precompiled AOT v5 (`ZPAOT005`) and persistent on-device disk JIT cache (`ZPJIT005`).
pub fn initialize_runtime(
    game_dir: PathBuf,
    save_dir: PathBuf,
    cache_dir: PathBuf,
    aot_bundle_path: Option<PathBuf>,
    width: i32,
    height: i32,
) -> Result<Arc<RuntimeState>, String> {
    initialize_runtime_with_options(
        game_dir,
        save_dir,
        cache_dir,
        aot_bundle_path,
        width,
        height,
        true,
        false,
    )
}

/// Initializes the full ZERO PARADES runtime with explicit mobile VRAM & Vulkan present-mode presets.
pub fn initialize_runtime_with_options(
    game_dir: PathBuf,
    save_dir: PathBuf,
    cache_dir: PathBuf,
    aot_bundle_path: Option<PathBuf>,
    width: i32,
    height: i32,
    low_vram: bool,
    prefer_fifo: bool,
) -> Result<Arc<RuntimeState>, String> {
    initialize_tuned(game_dir, save_dir, cache_dir, aot_bundle_path, width, height, low_vram, if prefer_fifo {2} else {1}, 0, 0, false, false, 2,9,0,None)
}

#[cfg(target_os = "android")]
fn scudo_tune_startup() {
    extern "C" {
        fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
    }
    const M_DECAY_TIME: libc::c_int = -100;
    unsafe {
        let rc = mallopt(M_DECAY_TIME, 1);
        android_log(&format!("[mem] Scudo M_DECAY_TIME=1 rc={rc}"));
    }
}

#[cfg(not(target_os = "android"))]
fn scudo_tune_startup() {}

#[cfg(target_os = "android")]
fn scudo_purge() {
    extern "C" {
        fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
    }
    const M_PURGE: libc::c_int = -101;
    const M_PURGE_ALL: libc::c_int = -104;
    unsafe {
        let _ = mallopt(M_PURGE, 0);
        let _ = mallopt(M_PURGE_ALL, 0);
    }
}

#[cfg(not(target_os = "android"))]
fn scudo_purge() {}

fn initialize_tuned(
    game_dir: PathBuf, save_dir: PathBuf, cache_dir: PathBuf, aot_bundle_path: Option<PathBuf>,
    width: i32, height: i32, low_vram: bool, present_mode: i32, fps_limit: i32, workers: i32,
    compact: bool, profile: bool, vt_mode: u32, flags:u32, driver: usize, pipeline_dir: Option<PathBuf>,
) -> Result<Arc<RuntimeState>, String> {
    scudo_tune_startup();
    let mut args = String::new();
    if matches!(workers, 2..=4) { args.push_str(&format!(" -job-worker-count {workers}")); }
    android_log(&format!("[tuning] fps={fps_limit} workers={workers} compact={compact} profile={profile}"));
    let mut win32 = Win32Runtime::with_unity_args(
        game_dir.clone(),
        save_dir.clone(),
        cache_dir.join("tmp"),
        width,
        height,
        &args,
    );
    if compact {
        if let Err(e) = win32.vfs.compact_boot_config() {
            android_log(&format!("[tuning] falling back to stock boot.config: {e}"));
        }
    }
    let vt = vt::Textures::new(&save_dir, &cache_dir,profile, vt_mode,flags&1!=0);
    if flags & 16 == 0 { vt.stop_predictions(); }
    let stream = vt.clone();
    if stream.indexed {
        win32.vfs.on_vtc_range=Some(Arc::new(move |file,off,n|stream.observe(file,off,n)));
    }else if flags&1==0 {
        win32.vfs.on_vtc = Some(Arc::new(move |buf|stream.prefetch(buf)));
    }
    win32.profiling = profile;
    let vk_bridge = Arc::new(VulkanMaliBridge::new(Vec::new()));
    vk_bridge.set_low_vram_mode(low_vram);

    let target = if cfg!(target_arch = "aarch64") {
        TargetArch::AArch64Android
    } else {
        TargetArch::HostNative
    };
    let jit = JitEngine::new_growable(target, 32 * 1024 * 1024, 512 * 1024 * 1024)?;

    let plugins_dir = game_dir.join("ZeroParades_Data").join("Plugins").join("x86_64");
    let mut modules = ModuleGraph::new(vec![game_dir.clone(), plugins_dir]);

    let core_mods = [
        "ZeroParades.exe",
        "baselib.dll",
        "UnityPlayer.dll",
        "GameAssembly.dll",
    ];
    let root7=save_dir.parent().unwrap_or(&save_dir).join("world-v7");
    let turbo7=matches!((flags>>8)&7,3|4);
    for name in core_mods {
        let p = game_dir.join(name);
        if p.is_file() {
            android_log(&format!("[loader] Loading {} ...", name));
            let paths=(turbo7&&flags&64!=0).then_some((root7.as_path(),cache_dir.as_path()));
            let (_,mapped)=modules.load_prepared(&p,paths).map_err(|e|e.to_string())?;
            if mapped {android_log(&format!("[pe7] private {name}"));}
        }
    }

    for m in &modules.modules {
        vt.bind(&m.parsed.module_name, m.parsed.content_hash, m.loaded_base, &jit);
    }
    let add_internal_call = modules
        .modules
        .iter()
        .find(|module| module.parsed.module_name.eq_ignore_ascii_case("GameAssembly.dll"))
        .and_then(|module| module.resolve_export(&ImportSymbol::Name("il2cpp_add_internal_call".into())))
        .unwrap_or(0);
    if add_internal_call != 0 {
        jit.exclude_from_l1(add_internal_call);
    }
    let files_root = save_dir.parent().unwrap_or(&save_dir);
    let requested = (flags >> 8) & 7;
    let verified = stream::verified_base(&modules) != 0;
    let (mode, animations, scenes, unified_used) = if verified && requested >= 3 {
        let (m, a, s) = win32.vfs.mount_turbo_unified(&files_root.join("world-turbo"), requested);
        if m {
            (requested, a && flags & 32 != 0, s && flags & 32 != 0, true)
        } else {
            let m_leg = if win32.vfs.mount_world(&files_root.join("world-v6"), requested) {
                requested
            } else if win32.vfs.mount_world(&cache_dir.join("world-v5"), 2) {
                2
            } else {
                0
            };
            let a_leg = m_leg >= 3 && flags & 32 != 0 && win32.vfs.mount_animations(&root7);
            let s_leg = a_leg && win32.vfs.mount_scenes(&root7.with_file_name("world-v8"));
            (m_leg, a_leg, s_leg, false)
        }
    } else if verified && (requested == 1 || requested == 2) {
        let m = if win32.vfs.mount_world(&cache_dir.join("world-v5"), requested) {
            requested
        } else {
            0
        };
        (m, false, false, false)
    } else {
        (0, false, false, false)
    };
    let turbo_runtime = verified && (mode >= 3 || requested >= 2);
    android_log(&format!("[world] requested={requested} active={mode} turbo_rt={turbo_runtime} unified={unified_used} clips7={animations} scenes8={scenes}"));
    let world=stream::Stream::bind(&modules,&jit,profile,flags&4!=0,mode,turbo_runtime);
    world.adaptive.set_target_fps(fps_limit);
    if world.turbo_runtime {for m in &modules.modules {world.adaptive.watch.bind(m,&jit);}}
    if animations {
        let w=world.adaptive.clone();
        let dyn_blocks: Option<Vec<(u32, u64, u64)>> = if unified_used && scenes {
            let r = turbo_builder::build_or_load_v9_clip_ranges(&files_root.join("world-turbo"));
            if let Some(ref v) = r {
                android_log(&format!("[turbo-v9] loaded {} dynamic AnimationClip block ranges", v.len()));
            }
            r
        } else {
            None
        };
        win32.vfs.on_bundle=Some(Arc::new(move|id,off,n,ns|{
            let blocks:&[(u32,u64,u64)]=if let Some(ref v)=dyn_blocks {v.as_slice()} else if scenes {include!("clip_ranges8.in")} else {include!("clip_ranges.in")};
            let i=blocks.partition_point(|&(f,_,end)|f<id || (f==id && end<=off));
            if let Some(&(f,start,_))=blocks.get(i){if f==id && start<off+n{w.watch.clip_us.fetch_add(ns/1000,Ordering::Relaxed);}}
        }));
    }
    let win32=Arc::new(win32);
    let main_base = modules.modules.first().map(|m| m.loaded_base).unwrap_or(0);
    let bind = modules
        .bind_imports(|dll, sym| Some(win32.resolve_or_register(dll, sym)))
        .map_err(|e| e.to_string())?;

    // Compute deterministic signature from loaded core modules + exact bases so disk cache auto-invalidates on changes
    let mut disk_cache_sig: u64 = 0x5A50_4A49_5437_0002;
    for m in &modules.modules {
        disk_cache_sig = disk_cache_sig
            .wrapping_mul(0x0000_0100_0000_01B3)
            ^ m.parsed.content_hash
            ^ m.loaded_base;
        android_log(&format!(
            "[loader] Mapped {} @ 0x{:X} (expected=0x{:X}, size=0x{:X})",
            m.parsed.module_name,
            m.loaded_base,
            pe_loader::deterministic_base_for_module(&m.parsed.module_name),
            m.memory.len()
        ));
    }

    let hot_so = hot_so::HotCodeSo::open();
    if let Some(ref hs) = hot_so {
        for m in &modules.modules {
            let n = hs.activate_module(&m.parsed.module_name, m.parsed.content_hash, m.loaded_base);
            if n > 0 {
                android_log(&format!(
                    "[hot-so] Activated {} RO funcs for {} @ 0x{:X}",
                    n, m.parsed.module_name, m.loaded_base
                ));
            }
        }
        hs.advise_hot_prefix(24 * 1024 * 1024);
    }

    // Load AOT v5 bundle (ZPAOT005) for matching fixed-VA modules and stash plugin bundles for lazy DLL loads.
    // In Turbo/lazy mode (mode >= 3 && bit 128), preload only tiny boot modules + the hot/priority prefix
    // and demand-page cold AOT functions from F2FS to save ~60-75 MiB of anonymous RWX ExecArena RAM/swap.
    let _ = std::fs::create_dir_all(&cache_dir);
    let aot_hot_path = cache_dir.join("aot.hot7");
    let mut loaded_aot_total = 0usize;
    let mut deferred_aot_bundles: HashMap<String, ModuleIndex> = HashMap::new();
    let mut lazy_aot: Option<disk::LazyAot> = None;
    if let Some(ref aot_path) = aot_bundle_path {
        if aot_path.is_file() {
            match ModuleIndex::open(aot_path, &jit.arch_name()) {
                Ok(index) => {
                    if world.turbo_runtime && flags & 128 != 0 {
                        lazy_aot = disk::LazyAot::open(aot_path, &aot_hot_path, disk_cache_sig);
                    }
                    for mod_bundle in index {
                        let lower = mod_bundle.module_name.to_ascii_lowercase();
                        let matched = modules
                            .modules
                            .iter()
                            .find(|m| m.parsed.module_name.eq_ignore_ascii_case(&lower));
                        if let Some(m) = matched {
                            if m.parsed.content_hash == mod_bundle.content_hash
                                && m.loaded_base == mod_bundle.expected_base
                            {
                                if let Some(ref lazy) = lazy_aot {
                                    let eager_prefix = if lower == "zeroparades.exe" || lower == "baselib.dll" {
                                        usize::MAX
                                    } else if lower == "unityplayer.dll" || lower == "gameassembly.dll" {
                                        2048
                                    } else {
                                        256
                                    };
                                    match lazy.load_module(&mod_bundle, &jit, eager_prefix) {
                                        Ok((n, lazy_n)) => {
                                            loaded_aot_total += n;
                                            android_log(&format!(
                                                "[aot7] {} @ 0x{:X}: preloaded={} lazy={}",
                                                m.parsed.module_name, m.loaded_base, n, lazy_n
                                            ));
                                        }
                                        Err(e) => android_log(&format!(
                                            "[aot] Error loading {}: {}",
                                            m.parsed.module_name, e
                                        )),
                                    }
                                } else {
                                    match jit.stream_module(&mod_bundle) {
                                        Ok(n) => {
                                            loaded_aot_total += n;
                                            android_log(&format!(
                                                "[aot] Loaded {} funcs for {} @ 0x{:X}",
                                                n, m.parsed.module_name, m.loaded_base
                                            ));
                                        }
                                        Err(e) => android_log(&format!(
                                            "[aot] Error loading {}: {}",
                                            m.parsed.module_name, e
                                        )),
                                    }
                                }
                            } else {
                                android_log(&format!(
                                    "[aot] Skipping {} (hash/base mismatch: got 0x{:X}, want 0x{:X})",
                                    mod_bundle.module_name, m.loaded_base, mod_bundle.expected_base
                                ));
                            }
                        } else {
                            deferred_aot_bundles.insert(lower, mod_bundle);
                        }
                    }
                }
                Err(e) => android_log(&format!("[aot] Skipping bundle {:?}: {}", aot_path, e)),
            }
        }
    }

    // Load persistent on-device disk JIT cache (ZPJIT005)
    let disk_cache_path = cache_dir.join("jit_cache_v5.bin");
    let mut aot_profile = profile::Profile::create(&save_dir, &modules);
    let disk = if mode >= 3 && flags & 128 != 0 {
        disk::Disk::open(&disk_cache_path, disk_cache_sig, &jit, lazy_aot.as_ref(), hot_so.as_ref())
    } else {
        None
    };
    if disk.is_none() {
        match jit.stream_disk_cache_filtered(
            &disk_cache_path,
            disk_cache_sig,
            |va| hot_so.as_ref().is_some_and(|h| h.contains(va)),
            |va| {
                if let Some(p) = &mut aot_profile {
                    p.record(va);
                }
            },
        ) {
            Ok(n) => android_log(&format!("[jit-disk] Loaded {n} cached ARM64 funcs")),
            Err(e) => android_log(&format!("[jit-disk] Failed loading disk cache: {e}")),
        }
    }
    if let Some(p) = &mut aot_profile {p.flush();}
    let world_code=if world.turbo_runtime && matches!(target,TargetArch::AArch64Android) {
        let started=std::time::Instant::now();
        let pack=save_dir.parent().and_then(|p|world_code::WorldCode::open(p,&modules));
        android_log(&format!("[world-code] active={} open_ms={}",pack.is_some(),started.elapsed().as_millis()));
        pack
    }else{None};
    // Allocate Win64 PEB + PEB_LDR_DATA + RTL_USER_PROCESS_PARAMETERS (8 KB)
    let mut peb_mem = vec![0u8; 8192];
    let mut tls_templates: Vec<(usize, Vec<u8>)> = Vec::new();

    for (idx, m) in modules.modules.iter().enumerate() {
        let slot_idx = idx + 1;
        if let Some(tls) = m.parsed.tls {
            let delta = m.loaded_base.wrapping_sub(m.parsed.image_base);
            let raw_start = tls.start_address_of_raw_data.wrapping_add(delta);
            let raw_end = tls.end_address_of_raw_data.wrapping_add(delta);
            let raw_len = raw_end.saturating_sub(raw_start) as usize;
            let total_len = (raw_len + tls.size_of_zero_fill as usize + 4096).max(65536);
            let mut blk = vec![0u8; total_len];
            if raw_len > 0 && raw_start >= m.loaded_base && raw_end <= m.loaded_base + m.memory.len() as u64 {
                let off = (raw_start - m.loaded_base) as usize;
                blk[..raw_len].copy_from_slice(&m.memory[off..off + raw_len]);
            }
            if tls.address_of_index != 0 {
                let idx_va = tls.address_of_index.wrapping_add(delta);
                if idx_va >= m.loaded_base && idx_va + 4 <= m.loaded_base + m.memory.len() as u64 {
                    unsafe { core::ptr::write_unaligned(idx_va as *mut u32, slot_idx as u32) };
                }
            }
            android_log(&format!(
                "[tls] {} -> slot {} (raw={}B, zero={}B)",
                m.parsed.module_name, slot_idx, raw_len, tls.size_of_zero_fill
            ));
            tls_templates.push((slot_idx, blk));
        }
    }

    let peb_base = peb_mem.as_ptr() as u64;
    let ldr_base = peb_base + 0x400;
    let params_base = peb_base + 0x800;

    // Populate Win64 PEB
    peb_mem[0x10..0x18].copy_from_slice(&main_base.to_le_bytes()); // ImageBaseAddress
    peb_mem[0x18..0x20].copy_from_slice(&ldr_base.to_le_bytes()); // Ldr (PEB_LDR_DATA*)
    peb_mem[0x20..0x28].copy_from_slice(&params_base.to_le_bytes()); // ProcessParameters (RTL_USER_PROCESS_PARAMETERS*)
    peb_mem[0x30..0x38].copy_from_slice(&0xDEAD_0001u64.to_le_bytes()); // ProcessHeap
    peb_mem[0xB8..0xBC].copy_from_slice(&6u32.to_le_bytes()); // NumberOfProcessors = 6 (optimal for 8-core mobile)
    peb_mem[0x118..0x11C].copy_from_slice(&10u32.to_le_bytes()); // OSMajorVersion = 10
    peb_mem[0x120..0x122].copy_from_slice(&19045u16.to_le_bytes()); // OSBuildNumber

    // Populate minimal valid PEB_LDR_DATA at +0x400 with self-looping list heads
    peb_mem[0x400..0x404].copy_from_slice(&0x58u32.to_le_bytes());
    peb_mem[0x404] = 1; // Initialized
    for list_off in [0x410usize, 0x420usize, 0x430usize] {
        let head = peb_base + list_off as u64;
        peb_mem[list_off..list_off + 8].copy_from_slice(&head.to_le_bytes());
        peb_mem[list_off + 8..list_off + 16].copy_from_slice(&head.to_le_bytes());
    }

    // Populate RTL_USER_PROCESS_PARAMETERS at +0x800
    peb_mem[0x800..0x804].copy_from_slice(&0x1000u32.to_le_bytes()); // MaximumLength
    peb_mem[0x804..0x808].copy_from_slice(&0x1000u32.to_le_bytes()); // Length
    peb_mem[0x808..0x80C].copy_from_slice(&1u32.to_le_bytes()); // Flags = NORMALIZED (>= 0!)
    peb_mem[0x820..0x828].copy_from_slice(&0x10u64.to_le_bytes()); // StandardInput
    peb_mem[0x828..0x830].copy_from_slice(&0x14u64.to_le_bytes()); // StandardOutput
    peb_mem[0x830..0x838].copy_from_slice(&0x18u64.to_le_bytes()); // StandardError

    let write_unicode_str = |buf: &mut [u8], us_off: usize, text_off: usize, s: &str| {
        let units: Vec<u16> = s.encode_utf16().collect();
        let byte_len = (units.len() * 2) as u16;
        let max_len = byte_len + 2;
        buf[us_off..us_off + 2].copy_from_slice(&byte_len.to_le_bytes());
        buf[us_off + 2..us_off + 4].copy_from_slice(&max_len.to_le_bytes());
        let va = peb_base + text_off as u64;
        buf[us_off + 8..us_off + 16].copy_from_slice(&va.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            let p = text_off + i * 2;
            if p + 2 <= buf.len() {
                buf[p..p + 2].copy_from_slice(&u.to_le_bytes());
            }
        }
    };
    write_unicode_str(&mut peb_mem, 0x838, 0xC00, "C:\\Game\\");
    write_unicode_str(&mut peb_mem, 0x860, 0xD00, "C:\\Game\\ZeroParades.exe");
    // Keep the PEB and GetCommandLineW consistent, including long tuning arguments.
    let bytes = (win32.command_line_w.len() * 2) as u16;
    peb_mem[0x870..0x872].copy_from_slice(&(bytes - 2).to_le_bytes());
    peb_mem[0x872..0x874].copy_from_slice(&bytes.to_le_bytes());
    peb_mem[0x878..0x880].copy_from_slice(&(win32.command_line_w.as_ptr() as u64).to_le_bytes());

    let jit = Arc::new(jit);
    let vk_thunk = Arc::new(VulkanThunk::new(
        vk_bridge.clone(),
        win32.clone(),
        jit.clone(),
        android_log, driver,
    ));
    vk_thunk.configure_perf(fps_limit, profile, present_mode);
    if world.turbo_runtime {let _=vk_thunk.turbo.set(world.adaptive.clone());}
    if flags&8!=0 {vk_thunk.enable_cache(pipeline_dir.unwrap_or_else(||cache_dir.clone()),disk_cache_sig);}

    let status = format!(
        "Loaded {} PE64 modules | {} host + {} inter-mod imports | PEB=0x{:X} | Vulkan ({}, {})",
        modules.modules.len(),
        bind.host_bound,
        bind.inter_module_bound,
        peb_base,
        if low_vram { "BalancedVRAM" } else { "HighTex" },
        match present_mode {2=>"FIFO",1=>"MAILBOX",_=>"Auto"}
    );
    android_log(&status);

    let crowd=if scenes || world.turbo_runtime {crowd::Crowd::bind(&modules,world.base)}else{Default::default()};
    let state = Arc::new(RuntimeState {
        crowd,
        hot_so,
        vt,
        lazy_aot,
        aot_hot_path,
        world_code,
        disk,
        memory_pressure: AtomicBool::new(false),
        aot_profile: Mutex::new(aot_profile),
        game_dir,
        save_dir,
        cache_dir,
        modules: Mutex::new(modules),
        jit,
        win32: win32.clone(),
        vk_bridge,
        vk_thunk,
        status_line: Mutex::new(status),
        loaded_aot_funcs: Mutex::new(loaded_aot_total),
        bound_host_imports: Mutex::new(bind.host_bound),
        bound_inter_module: Mutex::new(bind.inter_module_bound),
        main_exe_base: AtomicU64::new(main_base),
        guest_calls_executed: AtomicU64::new(0),
        jit_ns: AtomicU64::new(0),
        jit_max_ns: AtomicU64::new(0),
        l1_miss_guest_calls: AtomicU64::new(0),
        l1_miss_tail_calls: AtomicU64::new(0),
        win32_l1_stubs_count: AtomicUsize::new(0),
        process_exited: AtomicBool::new(false),
        exit_code: Mutex::new(None),
        unity_screen: UnityScreen {
            add_internal_call,
            set_resolution: AtomicU64::new(0),
            move_main_window: AtomicU64::new(0),
            fallback_applied: AtomicBool::new(false),
            skipped_res_logs: AtomicU32::new(0),
            move_win_logs: AtomicU32::new(0),
            width: width.max(1),
            height: height.max(1),
        },
        _peb_mem: Mutex::new(peb_mem),
        peb_base: AtomicU64::new(peb_base),
        tls_templates: Mutex::new(tls_templates),
        live_tls_arrays: Mutex::new(HashMap::new()),
        deferred_aot_bundles: Mutex::new(deferred_aot_bundles),
        disk_cache_path,
        disk_cache_sig,
        world,
        threads: {
            threads::set_pinning_enabled(flags & 2 != 0);
            threads::Threads::new(true)
        },
        next_guest_tid: AtomicU32::new(2),
        thread_gates: Mutex::new(HashMap::new()),
    });

    win32.set_delegate(Arc::new(ZeroParadesDelegate {
        state: state.clone(),
    }));
    for (va, handler_fn) in state.win32.fast_win32_slots() {
        publish_win32_l1_stub(&state, va, handler_fn);
    }
    android_log(&format!(
        "[win32-l1] Published {} direct AArch64 L1 stubs for hot Win32/CRT APIs",
        state.win32_l1_stubs_count.load(Ordering::Relaxed)
    ));
    {
        let mut rt_guard = RUNTIME.lock();
        let pending_win = PENDING_SURFACE.load(Ordering::SeqCst);
        if pending_win != 0 {
            state.vk_bridge.set_android_native_window(pending_win);
            android_log(&format!("[vk-bridge] Bound pending ANativeWindow=0x{:x}", pending_win));
        }
        *rt_guard = Some(state.clone());
    }
    Ok(state)
}

/// Launches the loaded `ZeroParades.exe` entry point (after `DllMain(PROCESS_ATTACH)` for loaded DLLs).
pub fn start_guest_game(rt: &Arc<RuntimeState>) -> String {
    #[cfg(target_os = "android")]
    {
        install_crash_handler();
        // Register the Unity game loop with Android ADPF
        // so Dimensity 8500-Ultra EAS + PowerHAL boosts `cpu7` up to 3.4 GHz!
        threads::apply_role(raw_os_tid(), -8, threads::Affinity::BigPrime, "main");
        vk_thunk::register_adpf_main_tid(raw_os_tid() as i32);
    }
    rt.threads.attach(0);
    rt.crowd.main.store(current_os_tid(),Ordering::Relaxed);
    if rt.world.turbo_runtime{watch::start(rt,current_diag_slot());}
    let (exe_entry, dll_entries) = {
        let mods = rt.modules.lock();
        if mods.modules.is_empty() {
            return "ERROR: ZeroParades.exe not loaded (game folder missing)".to_string();
        }
        let exe_entry = mods.modules[0].entry_va();
        let mut dlls = Vec::new();
        for m in mods.modules.iter().skip(1) {
            if m.parsed.is_dll && m.parsed.entry_point_rva != 0 {
                dlls.push((m.parsed.module_name.clone(), m.loaded_base, m.entry_va()));
            }
        }
        (exe_entry, dlls)
    };

    // Allocate 8 MiB demand-paged guest stack and fresh main-thread TEB + `.tls`
    let stack = GuestStack::new(8 * 1024 * 1024);
    let stack_bottom = stack.bottom();
    let stack_top = stack.top();
    let main_teb = allocate_thread_teb(rt, stack_bottom, stack_top, 1);

    let mut ctx = GuestContext::new(&RUNTIME_CALLBACKS);
    ctx.gs_base = main_teb.teb_base;
    ctx.runtime_ptr = Arc::as_ptr(rt) as *mut c_void;
    ctx.l1_code_cache = rt.jit.l1_ptr();

    // Housekeeping + stall-detector thread: persists newly JIT'd functions to disk cache,
    // updates HUD status cleanly (zero hot-path logcat spam), and detects stalls.
    {
        let rt_diag = rt.clone();
        std::thread::spawn(move || {
            #[cfg(target_os = "android")]
            threads::apply_role(raw_os_tid(), 10, threads::Affinity::Little, "housekeeping");
            let mut prev_calls = rt_diag.guest_calls_executed.load(Ordering::Relaxed);
            let mut prev_host = rt_diag.win32.total_host_calls.load(Ordering::Relaxed);
            let mut prev_presents = rt_diag.vk_thunk.present_count();
            let mut stale_present_ticks = 0u32;
            let mut last_dumped = u64::MAX;
            let mut tick = 0u64;
            let mut last_smaps_tick = 0u64;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3));
                if rt_diag.process_exited.load(Ordering::Relaxed) {
                    break;
                }
                tick += 1;
                #[cfg(unix)]
                if tick%4==0 && !rt_diag.memory_pressure.load(Ordering::Relaxed)
                    && (!rt_diag.world.turbo_runtime || rt_diag.world.adaptive.idle()) {rt_diag.vk_thunk.flush_cache(None);}
                if rt_diag.world.turbo_runtime {rt_diag.world.adaptive.report(&rt_diag);}

                if let Some(a) = &rt_diag.lazy_aot {
                    if tick % 4 == 0 {
                        android_log(&format!(
                            "[aot7] reads={} us={}",
                            a.reads.load(Ordering::Relaxed),
                            a.micros.load(Ordering::Relaxed)
                        ));
                    }
                    if rt_diag.world.adaptive.idle() {
                        a.flush(&rt_diag.aot_hot_path);
                        if tick % 20 == 0 {
                            a.drop_page_cache();
                        }
                    }
                }
                if let Some(d)=&rt_diag.disk {
                    if tick%4==0 { android_log(&format!("[disk7] reads={} us={}",d.reads.load(Ordering::Relaxed),d.micros.load(Ordering::Relaxed))); }
                    if rt_diag.world.adaptive.idle() {
                        d.flush(&rt_diag.disk_cache_path);
                        if tick % 20 == 0 {
                            d.drop_page_cache();
                        }
                    }
                }
                if tick % 10 == 0
                    && (rt_diag.memory_pressure.load(Ordering::Relaxed)
                        || rt_diag.world.adaptive.watch.swap_kib.load(Ordering::Relaxed) > 256 * 1024)
                    && (!rt_diag.world.turbo_runtime || rt_diag.world.adaptive.idle())
                {
                    scudo_purge();
                }
                // Persist newly lazy-compiled functions to on-device disk cache
                let pending = rt_diag.jit.drain_pending_disk_cache();
                if !pending.is_empty() {
                    if !rt_diag.memory_pressure.load(Ordering::Relaxed) {
                        if let Some(p) = rt_diag.aot_profile.lock().as_mut() {
                            for (va, _) in &pending { p.record(*va); }
                            p.flush();
                        }
                    }
                    let n = pending.len();
                    if let Err(e) = rejit_x64::append_disk_jit_cache(
                        &rt_diag.disk_cache_path,
                        rt_diag.disk_cache_sig,
                        &pending,
                    ) {
                        android_log(&format!("[jit-disk] Flush error: {}", e));
                    } else if tick <= 10 || n >= 64 {
                        android_log(&format!("[jit-disk] Persisted +{} funcs", n));
                    }
                }

                if tick % 4 == 0 && rt_diag.world.turbo_runtime {
                    if let Some(p)=&rt_diag.world_code {
                        let counts=p.stats.each_ref().map(|n|n.swap(0,Ordering::Relaxed));
                        android_log(&format!("[world-code] hits us max rejected {counts:?}"));
                    }
                    let stats=rt_diag.world.adaptive.counters.each_ref().map(|n|n.swap(0,Ordering::Relaxed));
                    android_log(&format!("[turbo] frames limited requests uploads pages planes zones hits misses fallback {stats:?}"));
                }
                let cur_calls = rt_diag.guest_calls_executed.load(Ordering::Relaxed);
                let cur_host = rt_diag.win32.total_host_calls.load(Ordering::Relaxed);
                let (fps, ms, cur_presents) = rt_diag.vk_thunk.perf_stats();
                let lazy_cnt = rt_diag.jit.lazy_compiled_count.load(Ordering::Relaxed);
                let aot_cnt = rt_diag.jit.aot_loaded_count.load(Ordering::Relaxed);
                let disk_cnt = rt_diag.jit.disk_loaded_count.load(Ordering::Relaxed);
                let status = format!(
                    "FPS: {:.1} ({:.1}ms) | Frames {} | JIT {} (AOT {} + Disk {})",
                    fps, ms, cur_presents, lazy_cnt, aot_cnt, disk_cnt
                );
                *rt_diag.status_line.lock() = status;

                // Collect detailed diagnostics only in explicit benchmark runs.
                if tick % 4 == 0 && cur_presents >= 60 && rt_diag.vk_thunk.profiling() {
                    android_log(&format!("[pipeline] count,total_us,max_us={:?}",rt_diag.vk_thunk.pipeline_stats.each_ref().map(|n|n.swap(0,Ordering::Relaxed))));
                    rt_diag.world.report();
                    rt_diag.vt.report(&rt_diag.save_dir);
                    let (pf, fence_ns, fence_c, acq_ns, sub_ns, sub_c, pres_ns, bcn_ns, bcn_c, adpf_on) =
                        rt_diag.vk_thunk.take_vk_perf_snapshot();
                    let l1_miss = rt_diag.l1_miss_guest_calls.swap(0, Ordering::Relaxed);
                    let tail_miss = rt_diag.l1_miss_tail_calls.swap(0, Ordering::Relaxed);
                    let (slow_win32, top_slow) = rt_diag.win32.take_slow_win32_profile();
                    let f_div = pf.max(1) as f64;
                    let cpu7_mhz: u32 = std::fs::read_to_string("/sys/devices/system/cpu/cpu7/cpufreq/scaling_cur_freq")
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                        .map(|khz| khz / 1000)
                        .unwrap_or(0);
                    android_log(&format!(
                        "[perf-prof] {}f ({:.1}fps/{:.1}ms) | GPUwait: fence={:.2}ms({:.1}/f) acq={:.2}ms | vkSub={:.1}/f({:.2}ms) pres={:.2}ms bcn={:.1}/f({:.2}ms) | L1miss={:.0}/f tail={:.0}/f | slowWin32={:.0}/f [{}] | win32L1={} cpu7={}MHz adpf={}",
                        pf,
                        fps,
                        ms,
                        (fence_ns as f64 / 1e6) / f_div,
                        fence_c as f64 / f_div,
                        (acq_ns as f64 / 1e6) / f_div,
                        sub_c as f64 / f_div,
                        (sub_ns as f64 / 1e6) / f_div,
                        (pres_ns as f64 / 1e6) / f_div,
                        bcn_c as f64 / f_div,
                        (bcn_ns as f64 / 1e6) / f_div,
                        l1_miss as f64 / f_div,
                        tail_miss as f64 / f_div,
                        slow_win32 as f64 / f_div,
                        top_slow,
                        rt_diag.win32_l1_stubs_count.load(Ordering::Relaxed),
                        cpu7_mhz,
                        adpf_on
                    ));
                    android_log(&format!(
                        "[stream] (reads,bytes,repeat,total_us,max_us) vtc={:?} bundle={:?} jit_us={} max_us={} tile(count,cpu_us,hits)={:?}",
                        rt_diag.win32.vfs.reads[0].snapshot(), rt_diag.win32.vfs.reads[1].snapshot(),
                        rt_diag.jit_ns.swap(0, Ordering::Relaxed) / 1000,
                        rt_diag.jit_max_ns.swap(0, Ordering::Relaxed) / 1000,
                        rt_diag.vk_thunk.tile_stats()));
                    if (tick % 8 == 0 || tick == 4) && rt_diag.world.adaptive.idle() {
                        let _ = log_self_smaps_profile(&rt_diag);
                    }
                }
                // Lightweight lock-free memory heartbeat every 30s (even while walking) so we can see
                // RSS/Swap/Vulkan/Win32 allocation growth without touching /proc/self/smaps.
                if tick % 10 == 0
                    && rt_diag.world.turbo_runtime
                    && rt_diag.world.adaptive.in_world()
                {
                    let w = &rt_diag.world.adaptive.watch;
                    let rss_mb = w.rss_kib.load(Ordering::Relaxed) / 1024;
                    let swap_mb = w.swap_kib.load(Ordering::Relaxed) / 1024;
                    let free_mb = w.free_kib.load(Ordering::Relaxed) / 1024;
                    let avail_mb = w.avail_kib.load(Ordering::Relaxed) / 1024;
                    let arena_mb = rt_diag.jit.arena_stats().0 / (1024 * 1024);
                    let vk_alloc_mb =
                        rt_diag.vk_thunk.vk_mem_total_bytes.load(Ordering::Relaxed) / (1024 * 1024);
                    let (win32_heap_mb, win32_vm_mb) = rt_diag.win32.memory_stats_mb();
                    let fmod_mb = w.fmod_bytes.load(Ordering::Relaxed) / (1024 * 1024);
                    let msg = format!(
                        "[mem-fast] rss={}M swap={}M free={}M avail={}M | arena={}M vkAlloc={}M win32Heap={:.0}M win32Vm={:.0}M fmod={}M",
                        rss_mb, swap_mb, free_mb, avail_mb, arena_mb, vk_alloc_mb, win32_heap_mb, win32_vm_mb, fmod_mb
                    );
                    android_log(&msg);
                    rt_diag.world.adaptive.append_log_line(&rt_diag, &msg);
                    if avail_mb >= 900
                        && !rt_diag.memory_pressure.load(Ordering::Relaxed)
                        && rt_diag.world.adaptive.idle()
                    {
                        if let Some(ref hs) = rt_diag.hot_so {
                            hs.advise_hot_prefix(20 * 1024 * 1024);
                        }
                    }
                }
                // Only parse /proc/self/smaps while standing still (idle) and at most once every 2 minutes:
                // walking all VMA PTEs holds kernel mmap_read_lock for ~150-200ms and causes preempt spikes if run mid-walk.
                if tick.saturating_sub(last_smaps_tick) >= 40
                    && rt_diag.world.turbo_runtime
                    && rt_diag.world.adaptive.in_world()
                    && rt_diag.world.adaptive.idle()
                {
                    last_smaps_tick = tick;
                    if let Some(mem_line) = log_self_smaps_profile(&rt_diag) {
                        rt_diag.world.adaptive.append_log_line(&rt_diag, &mem_line);
                    }
                }

                if cur_presents > 0 && cur_presents == prev_presents {
                    stale_present_ticks += 1;
                } else {
                    stale_present_ticks = 0;
                }

                let call_stalled = cur_calls == prev_calls
                    && cur_host == prev_host
                    && cur_presents == prev_presents
                    && cur_calls != last_dumped;
                let render_stalled = stale_present_ticks == 5; // 15 seconds with 0 new presented frames
                if call_stalled || render_stalled {
                    if call_stalled {
                        last_dumped = cur_calls;
                    }
                    android_log(&format!(
                        "[STALL-DIAG] {} calls={} host={} frames={} jit={}",
                        if render_stalled { "RENDER-FREEZE" } else { "CALL-STALL" },
                        cur_calls, cur_host, cur_presents, lazy_cnt
                    ));
                    for i in 0..DIAG_SLOTS {
                        let tid = DIAG[i].tid.load(Ordering::Relaxed);
                        if tid != 0 {
                            let rip = DIAG[i].rip.load(Ordering::Relaxed);
                            android_log(&format!("  [STALL-DIAG] tid={} at {}", tid, describe_va(&rt_diag, rip)));
                        }
                    }
                    for line in rt_diag.win32.format_in_flight_calls() {
                        android_log(&format!("  [STALL-DIAG] {}", line));
                    }
                    for line in rt_diag.win32.format_recent_calls() {
                        android_log(&format!("  [STALL-DIAG] {}", line));
                    }
                }
                prev_calls = cur_calls;
                prev_host = cur_host;
                prev_presents = cur_presents;
            }
        });
    }

    // Run DllMain(hinstDLL, DLL_PROCESS_ATTACH=1, NULL) for baselib.dll, UnityPlayer.dll, and GameAssembly.dll
    for (name, hmod, entry) in dll_entries {
        if rt.process_exited.load(Ordering::Relaxed) {
            break;
        }
        android_log(&format!("[exec] Calling DllMain({}, PROCESS_ATTACH) at 0x{:X}", name, entry));
        let sp = stack_top - 0x40;
        unsafe { core::ptr::write_unaligned(sp as *mut u64, SENTINEL_RET) };
        ctx.regs[4] = sp;
        ctx.regs[1] = hmod; // RCX = hinstDLL
        ctx.regs[2] = 1;    // RDX = DLL_PROCESS_ATTACH
        ctx.regs[8] = 0;    // R8  = lpvReserved
        let _ = execute_guest_call(rt, &mut ctx, entry);
        android_log(&format!(
            "[exec] DllMain({}) returned RAX=0x{:X} (calls={}, host_calls={})",
            name,
            ctx.regs[0],
            rt.guest_calls_executed.load(Ordering::Relaxed),
            rt.win32.total_host_calls.load(Ordering::Relaxed)
        ));
    }

    if !rt.process_exited.load(Ordering::Relaxed) {
        android_log(&format!("[exec] Entering ZeroParades.exe EntryPoint at 0x{:X}", exe_entry));
        let sp = stack_top - 0x40;
        unsafe { core::ptr::write_unaligned(sp as *mut u64, SENTINEL_RET) };
        ctx.regs[4] = sp;
        ctx.regs[1] = rt.main_exe_base.load(Ordering::Relaxed);
        let _ = execute_guest_call(rt, &mut ctx, exe_entry);
    }

    #[cfg(unix)]
    if rt.world.turbo_runtime {rt.vk_thunk.flush_cache(None);}
    if let Some(a) = &rt.lazy_aot { a.flush(&rt.aot_hot_path); }
    if let Some(d)=&rt.disk {d.flush(&rt.disk_cache_path);}
    let summary = format!(
        "Guest finished | exit={:?} | calls={} | host_win32={} | jit_funcs={} | last_status={}",
        *rt.exit_code.lock(),
        rt.guest_calls_executed.load(Ordering::Relaxed),
        rt.win32.total_host_calls.load(Ordering::Relaxed),
        rt.jit.lazy_compiled_count.load(Ordering::Relaxed),
        rt.status_line.lock().clone()
    );
    android_log(&summary);
    *rt.status_line.lock() = summary.clone();
    summary
}

#[cfg(target_os = "android")]
fn android_log(msg: &str) {
    extern "C" {
        fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;
    }
    if let (Ok(tag), Ok(text)) = (CString::new("ZeroParadesPort"), CString::new(msg)) {
        unsafe {
            __android_log_write(4, tag.as_ptr(), text.as_ptr());
        }
    }
}

#[cfg(not(target_os = "android"))]
fn android_log(msg: &str) {
    log::info!("[ZeroParadesPort] {}", msg);
}

// ============================================================================
// Raw JNI C-ABI exports for Android `ch.zp.port.GameActivity`
// ============================================================================

#[repr(C)]
pub struct JNINativeInterface {
    _reserved: [*const c_void; 4],
    _pad1: [*const c_void; 163],
    new_string_utf: unsafe extern "C" fn(env: *mut *const JNINativeInterface, bytes: *const c_char) -> *mut c_void,
    _pad2: [*const c_void; 1],
    get_string_utf_chars: unsafe extern "C" fn(env: *mut *const JNINativeInterface, jstr: *mut c_void, is_copy: *mut u8) -> *const c_char,
    release_string_utf_chars: unsafe extern "C" fn(env: *mut *const JNINativeInterface, jstr: *mut c_void, utf: *const c_char),
    get_array_length: unsafe extern "C" fn(env: *mut *const JNINativeInterface, array: *mut c_void) -> i32,
    _pad3: [*const c_void; 14],
    get_short_array_elements: unsafe extern "C" fn(env: *mut *const JNINativeInterface, array: *mut c_void, is_copy: *mut u8) -> *mut i16,
    _pad4: [*const c_void; 7],
    release_short_array_elements: unsafe extern "C" fn(env: *mut *const JNINativeInterface, array: *mut c_void, elems: *mut i16, mode: i32),
}

type JniEnv = *mut *const JNINativeInterface;

unsafe fn jstring_to_rust(env: JniEnv, s: *mut c_void) -> String {
    if env.is_null() || s.is_null() {
        return String::new();
    }
    let funcs = &**env;
    let cptr = (funcs.get_string_utf_chars)(env, s, core::ptr::null_mut());
    if cptr.is_null() {
        return String::new();
    }
    let res = CStr::from_ptr(cptr).to_string_lossy().into_owned();
    (funcs.release_string_utf_chars)(env, s, cptr);
    res
}

unsafe fn rust_to_jstring(env: JniEnv, s: &str) -> *mut c_void {
    if env.is_null() {
        return core::ptr::null_mut();
    }
    let funcs = &**env;
    let cstr = CString::new(s).unwrap_or_else(|_| CString::new("err").unwrap());
    (funcs.new_string_utf)(env, cstr.as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeInit(
    env: JniEnv,
    _cls: *mut c_void,
    game_dir_j: *mut c_void,
    save_dir_j: *mut c_void,
    cache_dir_j: *mut c_void,
    aot_path_j: *mut c_void,
    width: i32,
    height: i32,
    low_vram: u8,
    present_mode: i32,
    fps_limit: i32,
    workers: i32,
    compact: u8,
    profile: u8,
    vt_mode: i32, flags:i32, driver: i64, pipeline_dir: *mut c_void,
) -> *mut c_void {
    let game_dir = PathBuf::from(jstring_to_rust(env, game_dir_j));
    let save_dir = PathBuf::from(jstring_to_rust(env, save_dir_j));
    let cache_dir = PathBuf::from(jstring_to_rust(env, cache_dir_j));
    let aot_str = jstring_to_rust(env, aot_path_j);
    let aot_opt = if aot_str.is_empty() { None } else { Some(PathBuf::from(aot_str)) };

    match initialize_tuned(
        game_dir,
        save_dir,
        cache_dir,
        aot_opt,
        width,
        height,
        low_vram != 0,
        present_mode, fps_limit, workers, compact != 0, profile != 0, vt_mode.clamp(0, 2) as u32, flags as u32,
        driver as usize, Some(PathBuf::from(jstring_to_rust(env,pipeline_dir))),
    ) {
        Ok(rt) => {
            let s = rt.status_line.lock().clone();
            rust_to_jstring(env, &s)
        }
        Err(e) => {
            android_log(&format!("nativeInit error: {}", e));
            rust_to_jstring(env, &format!("ERROR: {}", e))
        }
    }
}


#[no_mangle]
pub extern "C" fn Java_ch_zp_port_NativeBridge_nativeTrimTextures(_: JniEnv, _: *mut c_void,level:i32) {
    if let Some(rt) = RUNTIME.lock().as_ref() {
        // Only enter emergency memory_pressure on TRIM_MEMORY_RUNNING_LOW (>= 10), not mild RUNNING_MODERATE (5),
        // so HyperOS background hints don't disable crowd deferral, district hysteresis, or vtcache.
        if level >= 10 {
            rt.memory_pressure.store(true, Ordering::Relaxed);
            if rt.world.turbo_runtime {
                rt.vt.pressure(true);
            } else {
                rt.vt.trim(level);
            }
        } else if !rt.world.turbo_runtime {
            rt.vt.trim(level);
        }
    }
    scudo_purge();
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeStartGame(
    env: JniEnv,
    _cls: *mut c_void,
) -> *mut c_void {
    let rt = match RUNTIME.lock().as_ref().cloned() {
        Some(r) => r,
        None => return rust_to_jstring(env, "ERROR: runtime not initialized"),
    };
    let summary = start_guest_game(&rt);
    rust_to_jstring(env, &summary)
}

#[cfg(target_os = "android")]
#[link(name = "android")]
extern "C" {
    fn ANativeWindow_fromSurface(env: JniEnv, surface: *mut c_void) -> *mut c_void;
    fn ANativeWindow_release(window: *mut c_void);
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeSetSurface(
    env: JniEnv,
    _cls: *mut c_void,
    surface_obj: *mut c_void,
    width: i32,
    height: i32,
) {
    #[cfg(target_os = "android")]
    let win = if !surface_obj.is_null() {
        ANativeWindow_fromSurface(env, surface_obj) as u64
    } else {
        0
    };
    #[cfg(not(target_os = "android"))]
    let win = {
        let _ = (env, surface_obj);
        0u64
    };
    let rt_guard = RUNTIME.lock();
    let prev_pending = PENDING_SURFACE.swap(win, Ordering::SeqCst);
    #[cfg(target_os = "android")]
    if prev_pending != 0 && prev_pending != win {
        ANativeWindow_release(prev_pending as *mut c_void);
    }
    #[cfg(not(target_os = "android"))]
    let _ = prev_pending;

    if let Some(rt) = rt_guard.as_ref() {
        rt.vk_bridge.set_android_native_window(win);
        android_log(&format!("Surface updated {}x{} (ANativeWindow=0x{:x})", width, height, win));
        if width > 0 && height > 0 {
            rt.win32.user32.set_size(width, height);
        }
    } else {
        android_log(&format!("Surface staged early {}x{} (ANativeWindow=0x{:x})", width, height, win));
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeTouchMouse(
    _env: JniEnv,
    _cls: *mut c_void,
    action: i32,
    button: i32,
    x: i32,
    y: i32,
) {
    if let Some(rt) = RUNTIME.lock().as_ref() {
        if action!=1 {rt.world.adaptive.touch();}
        match action {
            0 => rt.win32.user32.inject_mouse_button(button as u32, true, x, y),
            1 => rt.win32.user32.inject_mouse_button(button as u32, false, x, y),
            _ => rt.win32.user32.inject_mouse_move(x, y),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeMouseWheel(
    _env: JniEnv,
    _cls: *mut c_void,
    delta: i32,
    x: i32,
    y: i32,
) {
    if let Some(rt) = RUNTIME.lock().as_ref() {
        rt.win32.user32.inject_mouse_wheel(delta, x, y);
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeGamepadState(
    _env: JniEnv,
    _cls: *mut c_void,
    buttons: i32,
    left_trigger: i32,
    right_trigger: i32,
    thumb_lx: i32,
    thumb_ly: i32,
    thumb_rx: i32,
    thumb_ry: i32,
) {
    if let Some(rt) = RUNTIME.lock().as_ref() {
        rt.world.adaptive.stick([thumb_lx,thumb_ly,thumb_rx,thumb_ry].iter().any(|v|v.unsigned_abs()>4500));
        rt.win32.xinput.set_state(
            (buttons & 0xFFFF) as u16,
            left_trigger.clamp(0, 255) as u8,
            right_trigger.clamp(0, 255) as u8,
            thumb_lx.clamp(-32768, 32767) as i16,
            thumb_ly.clamp(-32768, 32767) as i16,
            thumb_rx.clamp(-32768, 32767) as i16,
            thumb_ry.clamp(-32768, 32767) as i16,
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeKeyEvent(
    _env: JniEnv,
    _cls: *mut c_void,
    vk: i32,
    down: i32,
) {
    if let Some(rt) = RUNTIME.lock().as_ref() {
        if down!=0 {rt.world.adaptive.touch();}
        rt.win32.user32.inject_key((vk & 0xFF) as u8, down != 0);
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativePullAudioPcm(
    env: JniEnv,
    _cls: *mut c_void,
    dst_array: *mut c_void,
) -> i32 {
    if env.is_null() || dst_array.is_null() {
        return 0;
    }
    let rt = match RUNTIME.lock().as_ref().cloned() {
        Some(r) => r,
        None => return 0,
    };
    let funcs = &**env;
    let len = (funcs.get_array_length)(env, dst_array);
    if len <= 0 {
        return 0;
    }
    let ptr = (funcs.get_short_array_elements)(env, dst_array, core::ptr::null_mut());
    if ptr.is_null() {
        return 0;
    }
    let slice = core::slice::from_raw_parts_mut(ptr, len as usize);
    let pulled = rt.win32.audio.pull_i16_frames(slice);
    (funcs.release_short_array_elements)(env, dst_array, ptr, 0);
    pulled as i32
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeGetStatus(
    env: JniEnv,
    _cls: *mut c_void,
) -> *mut c_void {
    let msg = if let Some(rt) = RUNTIME.lock().as_ref() {
        rt.status_line.lock().clone()
    } else {
        "Not initialized".to_string()
    };
    rust_to_jstring(env, &msg)
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativePresentMode(
    env: JniEnv, _: *mut c_void,
) -> *mut c_void {
    let rt = RUNTIME.lock();
    let mode = rt.as_ref().filter(|r| r.vk_thunk.present_count() >= 5)
        .map_or("", |r| r.vk_thunk.active_mode());
    rust_to_jstring(env, mode)
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeCheckWorldReady(
    env: JniEnv,
    _cls: *mut c_void,
    game_dir_j: *mut c_void,
    files_dir_j: *mut c_void,
    cache_dir_j: *mut c_void,
    mode: i32,
) -> u8 {
    let game = PathBuf::from(jstring_to_rust(env, game_dir_j));
    let files = PathBuf::from(jstring_to_rust(env, files_dir_j));
    let cache = PathBuf::from(jstring_to_rust(env, cache_dir_j));
    if turbo_builder::check_world_ready(&game, &files, &cache, mode.max(0) as u32) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativePrepareWorld(
    env: JniEnv,
    _cls: *mut c_void,
    game_dir_j: *mut c_void,
    files_dir_j: *mut c_void,
    cache_dir_j: *mut c_void,
    mode: i32,
) -> *mut c_void {
    let game = PathBuf::from(jstring_to_rust(env, game_dir_j));
    let files = PathBuf::from(jstring_to_rust(env, files_dir_j));
    let cache = PathBuf::from(jstring_to_rust(env, cache_dir_j));
    match turbo_builder::prepare_world_on_device(&game, &files, &cache, mode.max(0) as u32) {
        Ok(()) => rust_to_jstring(env, ""),
        Err(e) => {
            android_log(&format!("[turbo-builder] error: {e}"));
            rust_to_jstring(env, &e)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeGetPrepareProgress(
    env: JniEnv,
    _cls: *mut c_void,
) -> *mut c_void {
    let (pct, label) = turbo_builder::get_prepare_progress();
    rust_to_jstring(env, &format!("{pct}|{label}"))
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeClearWorldCache(
    env: JniEnv,
    _cls: *mut c_void,
    files_dir_j: *mut c_void,
    cache_dir_j: *mut c_void,
) -> *mut c_void {
    let files = PathBuf::from(jstring_to_rust(env, files_dir_j));
    let cache = PathBuf::from(jstring_to_rust(env, cache_dir_j));
    match turbo_builder::clear_turbo_cache(&files, &cache) {
        Ok(()) => rust_to_jstring(env, ""),
        Err(e) => rust_to_jstring(env, &e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeWorldCacheBytes(
    env: JniEnv,
    _cls: *mut c_void,
    files_dir_j: *mut c_void,
    cache_dir_j: *mut c_void,
) -> i64 {
    let files = PathBuf::from(jstring_to_rust(env, files_dir_j));
    let cache = PathBuf::from(jstring_to_rust(env, cache_dir_j));
    let bytes = turbo_builder::dir_size_bytes(&files.join("world-turbo"))
        .saturating_add(turbo_builder::dir_size_bytes(&cache.join("world-v5")));
    bytes as i64
}

#[no_mangle]
pub unsafe extern "C" fn Java_ch_zp_port_NativeBridge_nativeGetPerfStats(
    env: JniEnv,
    _cls: *mut c_void,
) -> *mut c_void {
    let msg = if let Some(rt) = RUNTIME.lock().as_ref() {
        let (fps, ms, frames) = rt.vk_thunk.perf_stats();
        let lazy = rt.jit.lazy_compiled_count.load(Ordering::Relaxed);
        let aot = rt.jit.aot_loaded_count.load(Ordering::Relaxed);
        let disk = rt.jit.disk_loaded_count.load(Ordering::Relaxed);
        let world = ["Original","Mobile","Performance","Turbo Contact","Turbo Characters"][rt.world.mode as usize];
        if frames > 0 {
            format!("0.9.1 {world} | {:.1} FPS ({:.0}ms) {} | JIT {} AOT {}", fps, ms, rt.vk_thunk.active_mode(), lazy + disk, aot)
        } else {
            format!("0.9.1 {world} | Loading... | JIT {} AOT {}", lazy + disk, aot)
        }
    } else {
        "Starting...".to_string()
    };
    rust_to_jstring(env, &msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unity_screen_uses_launcher_size_for_degenerate_resolution() {
        let jit = JitEngine::new(TargetArch::HostNative, 65536).unwrap();
        let screen = UnityScreen {
            add_internal_call: 0x1000,
            set_resolution: AtomicU64::new(0),
            move_main_window: AtomicU64::new(0),
            fallback_applied: AtomicBool::new(false),
            skipped_res_logs: AtomicU32::new(0),
            move_win_logs: AtomicU32::new(0),
            width: 2000,
            height: 900,
        };
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[1] = b"UnityEngine.Screen::SetResolution_Injected\0".as_ptr() as u64;
        ctx.regs[2] = 0x2000;
        assert!(!screen.prepare_guest_call(0x1000, &mut ctx, &jit, (0, 0)));

        // Before swapchain exists: degenerate 1x0 is normalized to launcher size once, then skipped.
        ctx.regs[1] = 1;
        ctx.regs[2] = 0;
        ctx.regs[8] = 0;
        assert!(!screen.prepare_guest_call(0x2000, &mut ctx, &jit, (0, 0)));
        assert_eq!((ctx.regs[1], ctx.regs[2], ctx.regs[8]), (2000, 900, 1));

        ctx.regs[1] = 0;
        ctx.regs[2] = 0;
        assert!(screen.prepare_guest_call(0x2000, &mut ctx, &jit, (0, 0)));

        // Valid size before swapchain exists is allowed (with ExclusiveFullScreen normalized to 1).
        ctx.regs[1] = 1600;
        ctx.regs[2] = 720;
        ctx.regs[8] = 3;
        assert!(!screen.prepare_guest_call(0x2000, &mut ctx, &jit, (0, 0)));
        assert_eq!((ctx.regs[1], ctx.regs[2], ctx.regs[8]), (1600, 720, 3));

        // Once active swapchain matches launcher size (2000x900), ALL redundant SetResolution calls
        // (including valid sizes like 2000x900 or 1280x720) are skipped to eliminate swapchain resets!
        ctx.regs[1] = 2000;
        ctx.regs[2] = 900;
        ctx.regs[8] = 0;
        assert!(screen.prepare_guest_call(0x2000, &mut ctx, &jit, (2000, 900)));

        ctx.regs[1] = 1280;
        ctx.regs[2] = 720;
        ctx.regs[8] = 1;
        assert!(screen.prepare_guest_call(0x2000, &mut ctx, &jit, (2000, 900)));
    }

    #[test]
    fn test_win32_l1_aarch64_stub_encoding() {
        let stub = emit_aarch64_win32_l1_stub(0x0000_007A_1122_3344, 0x0000_007B_5566_7788);
        assert_eq!(stub.len(), 25 * 4, "Expected 25 AArch64 instructions (100 bytes)");
        let words: Vec<u32> = stub
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(words[0], 0xD100_43FF); // sub sp, sp, #16
        assert_eq!(words[1], 0xA900_7BF3); // stp x19, x30, [sp, #0]
        assert_eq!(words[2], 0xAA00_03F3); // mov x19, x0
        assert_eq!(words[3], 0xAA00_03E1); // mov x1, x0
        assert_eq!(words[4], 0xD280_0000 | (0x3344 << 5) | 0); // movz x0, #0x3344
        assert_eq!(words[8], 0xD280_0000 | (0x7788 << 5) | 16); // movz x16, #0x7788
        assert_eq!(words[12], 0xD63F_0200); // blr x16
        assert_eq!(words[22], 0xA940_7BF3); // ldp x19, x30, [sp, #0]
        assert_eq!(words[23], 0x9100_43FF); // add sp, sp, #16
        assert_eq!(words[24], 0xD65F_03C0); // ret
    }

    #[test]
    fn test_runtime_binds_all_real_zero_parades_core_modules_if_present() {
        let game_dir = std::env::var_os("ZP_GAME_DIR").map(PathBuf::from).unwrap_or_default();
        if !game_dir.join("ZeroParades.exe").is_file() {
            return;
        }
        let tmp = std::env::temp_dir().join("zp_runtime_bind_test");
        let rt = initialize_runtime(
            game_dir,
            tmp.join("saves"),
            tmp.join("cache"),
            None,
            2400,
            1080,
        )
        .expect("Runtime should load and bind ZERO PARADES core PE64 modules");
        assert_eq!(rt.modules.lock().modules.len(), 4);
        assert!(*rt.bound_inter_module.lock() >= 13);
        assert!(*rt.bound_host_imports.lock() >= 800);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
