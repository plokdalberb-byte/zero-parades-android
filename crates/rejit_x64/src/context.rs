use std::mem::offset_of;
use std::sync::atomic::{AtomicI16, AtomicI32, AtomicI64, AtomicI8, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// Exit reasons returned by compiled AArch64 guest functions back to the dispatcher loop.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Running = 0,
    Return = 1,
    CallDirect = 2,
    CallIndirect = 3,
    JumpExternal = 4,
    HostImport = 5,
    UnsupportedOpcode = 6,
    TrapOrException = 7,
    Syscall = 8,
}

/// Number of sets in the lock-free write-once 2-way set-associative L1 code cache.
/// 524,288 sets x 2 ways x 16 bytes = 16 MiB (32 bytes per set — both ways share one 64-byte ARM64 cacheline!).
pub const L1_CACHE_BITS: u32 = 19;
pub const L1_CACHE_SIZE: usize = 1 << L1_CACHE_BITS;
pub const L1_CACHE_MASK: u64 = (L1_CACHE_SIZE as u64) - 1;
pub const L1_WAYS: usize = 2;
pub const L1_SET_U64S: usize = L1_WAYS * 2; // [tag0, ptr0, tag1, ptr1]
pub const L1_SET_BYTES_SHIFT: i64 = 5;      // 32 bytes per set
pub const L1_MAX_TAIL_DEPTH: i64 = 16;

/// Fast hash for 2-way L1 set index (must match dynamic IR in `lower.rs`).
#[inline]
pub const fn l1_index(va: u64) -> usize {
    ((va ^ (va >> 4) ^ (va >> 21)) & L1_CACHE_MASK) as usize
}

/// Host helper function pointers invoked directly from generated AArch64 machine code.
#[repr(C)]
pub struct HostCallbacks {
    pub cpuid: extern "C" fn(ctx: *mut GuestContext),
    pub rdtsc: extern "C" fn(ctx: *mut GuestContext),
    pub xgetbv: extern "C" fn(ctx: *mut GuestContext),
    pub call_guest: extern "C" fn(ctx: *mut GuestContext, target_rip: u64) -> u64,
    pub call_tail: extern "C" fn(ctx: *mut GuestContext, target_rip: u64, stop_rsp: u64) -> u64,
    pub lock_cmpxchg: extern "C" fn(ctx: *mut GuestContext, addr: u64, expected: u64, desired: u64, width: u32) -> u64,
    pub lock_xadd: extern "C" fn(ctx: *mut GuestContext, addr: u64, addend: u64, width: u32) -> u64,
    pub lock_cmpxchg16b: extern "C" fn(ctx: *mut GuestContext, addr: u64),
    pub rep_movs: extern "C" fn(ctx: *mut GuestContext, elem_size: u32, rep: u32),
    pub rep_stos: extern "C" fn(ctx: *mut GuestContext, elem_size: u32, rep: u32),
    pub rep_scas: extern "C" fn(ctx: *mut GuestContext, elem_size: u32, rep_kind: u32),
    pub rep_cmps: extern "C" fn(ctx: *mut GuestContext, elem_size: u32, rep_kind: u32),
    pub idiv128: extern "C" fn(ctx: *mut GuestContext, divisor: u64, width: u32),
    pub div128: extern "C" fn(ctx: *mut GuestContext, divisor: u64, width: u32),
    pub pause: extern "C" fn(*mut GuestContext, u64, u32),
    pub unsupported: extern "C" fn(ctx: *mut GuestContext, rip: u64, code_id: u32),
}

/// Complete architectural state of one Win64 x86-64 guest thread.
/// Passed in x0 (AAPCS64) / rcx (Win64) / rdi (SysV) to every compiled function.
#[repr(C, align(16))]
pub struct GuestContext {
    /// 0:RAX 1:RCX 2:RDX 3:RBX 4:RSP 5:RBP 6:RSI 7:RDI 8..15:R8..R15
    pub regs: [u64; 16],
    /// XMM0..XMM15 (each 128-bit little-endian: [lo_u64, hi_u64])
    pub xmm: [[u64; 2]; 16],
    /// Current instruction pointer
    pub rip: u64,
    /// Explicit materialised x86 status flags (0 or 1 each)
    pub cf: u64,
    pub zf: u64,
    pub sf: u64,
    pub of: u64,
    pub pf: u64,
    pub df: u64,
    /// Segment bases (GS points to Win64 TEB)
    pub gs_base: u64,
    pub fs_base: u64,
    /// Host callbacks table pointer
    pub callbacks: *const HostCallbacks,
    /// Exit reason & target set before returning to dispatcher
    pub exit_reason: u32,
    pub mxcsr: u32,
    pub exit_target: u64,
    /// User-defined opaque runtime pointer (points to RuntimeState without Mutex)
    pub runtime_ptr: *mut core::ffi::c_void,
    /// Pointer to lock-free write-once 2-way L1 code cache `[L1_CACHE_SIZE * 4]` u64s (null disables inline BLR)
    pub l1_code_cache: *const u64,
    /// Bounded recursion depth counter for inline L1 tail-call chaining (prevents host stack overflow)
    pub tail_depth: u32,
    pub _pad_tail: u32,
}

impl GuestContext {
    pub const OFF_REGS: i32 = offset_of!(GuestContext, regs) as i32;
    pub const OFF_XMM: i32 = offset_of!(GuestContext, xmm) as i32;
    pub const OFF_RIP: i32 = offset_of!(GuestContext, rip) as i32;
    pub const OFF_CF: i32 = offset_of!(GuestContext, cf) as i32;
    pub const OFF_ZF: i32 = offset_of!(GuestContext, zf) as i32;
    pub const OFF_SF: i32 = offset_of!(GuestContext, sf) as i32;
    pub const OFF_OF: i32 = offset_of!(GuestContext, of) as i32;
    pub const OFF_PF: i32 = offset_of!(GuestContext, pf) as i32;
    pub const OFF_DF: i32 = offset_of!(GuestContext, df) as i32;
    pub const OFF_GS_BASE: i32 = offset_of!(GuestContext, gs_base) as i32;
    pub const OFF_FS_BASE: i32 = offset_of!(GuestContext, fs_base) as i32;
    pub const OFF_CALLBACKS: i32 = offset_of!(GuestContext, callbacks) as i32;
    pub const OFF_EXIT_REASON: i32 = offset_of!(GuestContext, exit_reason) as i32;
    pub const OFF_MXCSR: i32 = offset_of!(GuestContext, mxcsr) as i32;
    pub const OFF_EXIT_TARGET: i32 = offset_of!(GuestContext, exit_target) as i32;
    pub const OFF_RUNTIME_PTR: i32 = offset_of!(GuestContext, runtime_ptr) as i32;
    pub const OFF_L1_CODE_CACHE: i32 = offset_of!(GuestContext, l1_code_cache) as i32;
    pub const OFF_TAIL_DEPTH: i32 = offset_of!(GuestContext, tail_depth) as i32;

    pub const CB_OFF_CPUID: i32 = offset_of!(HostCallbacks, cpuid) as i32;
    pub const CB_OFF_RDTSC: i32 = offset_of!(HostCallbacks, rdtsc) as i32;
    pub const CB_OFF_XGETBV: i32 = offset_of!(HostCallbacks, xgetbv) as i32;
    pub const CB_OFF_CALL_GUEST: i32 = offset_of!(HostCallbacks, call_guest) as i32;
    pub const CB_OFF_CALL_TAIL: i32 = offset_of!(HostCallbacks, call_tail) as i32;
    pub const CB_OFF_LOCK_CMPXCHG: i32 = offset_of!(HostCallbacks, lock_cmpxchg) as i32;
    pub const CB_OFF_LOCK_XADD: i32 = offset_of!(HostCallbacks, lock_xadd) as i32;
    pub const CB_OFF_LOCK_CMPXCHG16B: i32 = offset_of!(HostCallbacks, lock_cmpxchg16b) as i32;
    pub const CB_OFF_REP_MOVS: i32 = offset_of!(HostCallbacks, rep_movs) as i32;
    pub const CB_OFF_REP_STOS: i32 = offset_of!(HostCallbacks, rep_stos) as i32;
    pub const CB_OFF_REP_SCAS: i32 = offset_of!(HostCallbacks, rep_scas) as i32;
    pub const CB_OFF_REP_CMPS: i32 = offset_of!(HostCallbacks, rep_cmps) as i32;
    pub const CB_OFF_IDIV128: i32 = offset_of!(HostCallbacks, idiv128) as i32;
    pub const CB_OFF_DIV128: i32 = offset_of!(HostCallbacks, div128) as i32;
    pub const CB_OFF_PAUSE: i32 = offset_of!(HostCallbacks, pause) as i32;
    pub const CB_OFF_UNSUPPORTED: i32 = offset_of!(HostCallbacks, unsupported) as i32;

    pub fn new(callbacks: *const HostCallbacks) -> Self {
        Self {
            regs: [0; 16],
            xmm: [[0; 2]; 16],
            rip: 0,
            cf: 0,
            zf: 0,
            sf: 0,
            of: 0,
            pf: 0,
            df: 0,
            gs_base: 0,
            fs_base: 0,
            callbacks,
            exit_reason: ExitReason::Running as u32,
            mxcsr: 0x1F80,
            exit_target: 0,
            runtime_ptr: core::ptr::null_mut(),
            l1_code_cache: core::ptr::null(),
            tail_depth: 0,
            _pad_tail: 0,
        }
    }

    pub fn pack_rflags(&self) -> u64 {
        let mut f = 0x202u64; // bit 1 always 1, IF=1
        if self.cf != 0 { f |= 1 << 0; }
        if self.pf != 0 { f |= 1 << 2; }
        if self.zf != 0 { f |= 1 << 6; }
        if self.sf != 0 { f |= 1 << 7; }
        if self.df != 0 { f |= 1 << 10; }
        if self.of != 0 { f |= 1 << 11; }
        f
    }

    pub fn unpack_rflags(&mut self, f: u64) {
        self.cf = (f >> 0) & 1;
        self.pf = (f >> 2) & 1;
        self.zf = (f >> 6) & 1;
        self.sf = (f >> 7) & 1;
        self.df = (f >> 10) & 1;
        self.of = (f >> 11) & 1;
    }
}

extern "C" fn guest_pause(_: *mut GuestContext, ip: u64, _: u32) {
    // Back off rapidly on sustained spin-waits so idle Unity workers stop burning
    // CPU heat and stealing scheduler bandwidth from main/render threads.
    thread_local! {
        static SPIN: std::cell::Cell<(u64, u16, Option<std::time::Instant>)> =
            const { std::cell::Cell::new((0, 0, None)) };
    }
    #[cfg(target_arch="aarch64")]
    unsafe { core::arch::asm!("yield", options(nomem, nostack, preserves_flags)); }
    #[cfg(not(target_arch="aarch64"))]
    core::hint::spin_loop();
    SPIN.with(|state| {
        let (last, count, start) = state.get();
        if last != ip || count == 0 {
            state.set((ip, 1, None));
        } else if count < 16 {
            state.set((ip, count + 1, start));
        } else if count == 16 {
            std::thread::yield_now();
            state.set((ip, 17, Some(std::time::Instant::now())));
        } else if (count & 15) == 0 {
            if let Some(t) = start {
                let elapsed = t.elapsed().as_micros();
                if elapsed > 4000 {
                    state.set((ip, 1, None));
                    return;
                }
                if count >= 64 && elapsed >= 150 {
                    std::thread::sleep(std::time::Duration::from_micros(50));
                } else {
                    std::thread::yield_now();
                }
            } else {
                std::thread::yield_now();
            }
            state.set((ip, if count >= 256 { 64 } else { count + 1 }, start));
        } else {
            state.set((ip, count + 1, start));
        }
    });
}

pub const DEFAULT_CALLBACKS: HostCallbacks = HostCallbacks {
    cpuid: default_cpuid,
    rdtsc: default_rdtsc,
    xgetbv: default_xgetbv,
    call_guest: default_call_guest,
    call_tail: default_call_tail,
    lock_cmpxchg: default_lock_cmpxchg,
    lock_xadd: default_lock_xadd,
    lock_cmpxchg16b: default_lock_cmpxchg16b,
    rep_movs: default_rep_movs,
    rep_stos: default_rep_stos,
    rep_scas: default_rep_scas,
    rep_cmps: default_rep_cmps,
    idiv128: default_idiv128,
    div128: default_div128,
    pause: guest_pause,
    unsupported: default_unsupported,
};

/// Reports a clean x86-64 CPU with SSE2/SSE3/SSSE3/SSE4.1/SSE4.2/POPCNT/CMPXCHG16B,
/// and intentionally omits AVX/AVX2 so Unity Burst (`lib_burst_generated.dll`) selects `_x64_sse2`.
pub extern "C" fn default_cpuid(ctx: *mut GuestContext) {
    let ctx = unsafe { &mut *ctx };
    let leaf = ctx.regs[0] as u32;
    let _subleaf = ctx.regs[1] as u32;
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32) = match leaf {
        0 => (0x0D, 0x756E_6547, 0x6C65_746E, 0x4965_6E69), // "GenuineIntel"
        1 => {
            // SSE3(0) | SSSE3(9) | CMPXCHG16B(13) | SSE4.1(19) | POPCNT(23)
            // Note: SSE4.2(20), AVX(28), and OSXSAVE(27) deliberately cleared so MSVC CRT
            // selects clean SSE2 string ops (no pcmpistri) and Unity Burst selects `_x64_sse2`.
            let ecx = (1 << 0) | (1 << 9) | (1 << 13) | (1 << 19) | (1 << 23);
            // FPU(0) | TSC(4) | CX8(8) | CMOV(15) | CLFSH(19) | MMX(23) | FXSR(24) | SSE(25) | SSE2(26)
            let edx = (1 << 0) | (1 << 4) | (1 << 8) | (1 << 15) | (1 << 19) | (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26);
            (0x0009_06E9, 0x0008_0800, ecx, edx)
        }
        7 => (0, 0, 0, 0), // No AVX2 / AVX-512
        0x8000_0000 => (0x8000_0008, 0, 0, 0),
        0x8000_0001 => (0, 0, (1 << 0) | (1 << 5), (1 << 29) | (1 << 20) | (1 << 11)), // LAHF, LZCNT, LM, NX, SYSCALL
        0x8000_0008 => (0x0000_3030, 0, 0, 0),
        _ => (0, 0, 0, 0),
    };
    ctx.regs[0] = eax as u64;
    ctx.regs[3] = ebx as u64;
    ctx.regs[1] = ecx as u64;
    ctx.regs[2] = edx as u64;
}

pub extern "C" fn default_rdtsc(ctx: *mut GuestContext) {
    let ctx = unsafe { &mut *ctx };
    #[cfg(target_arch = "aarch64")]
    let ticks = {
        let cnt: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
        }
        // MediaTek cntvct_el0 ticks at ~13–26 MHz; scale to ~3 GHz monotonic synthetic TSC with zero syscalls.
        cnt.wrapping_mul(128)
    };
    #[cfg(not(target_arch = "aarch64"))]
    let ticks = {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        nanos.wrapping_mul(3)
    };
    ctx.regs[0] = ticks & 0xFFFF_FFFF;
    ctx.regs[2] = ticks >> 32;
}

pub extern "C" fn default_xgetbv(ctx: *mut GuestContext) {
    let ctx = unsafe { &mut *ctx };
    // XCR0: x87 + SSE only (no YMM/AVX)
    ctx.regs[0] = 0x3;
    ctx.regs[2] = 0;
}

pub extern "C" fn default_call_guest(ctx: *mut GuestContext, target_rip: u64) -> u64 {
    let ctx = unsafe { &mut *ctx };
    ctx.exit_reason = ExitReason::CallIndirect as u32;
    ctx.exit_target = target_rip;
    target_rip
}

pub extern "C" fn default_call_tail(ctx: *mut GuestContext, target_rip: u64, _stop_rsp: u64) -> u64 {
    default_call_guest(ctx, target_rip)
}

pub extern "C" fn default_lock_cmpxchg(
    ctx: *mut GuestContext,
    addr: u64,
    expected: u64,
    desired: u64,
    width: u32,
) -> u64 {
    let ctx = unsafe { &mut *ctx };
    let (prev, ok) = unsafe {
        match width {
            1 => {
                let a = &*(addr as *const AtomicU8);
                match a.compare_exchange(expected as u8, desired as u8, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(v) => (v as u64, true),
                    Err(v) => (v as u64, false),
                }
            }
            2 => {
                let a = &*(addr as *const AtomicU16);
                match a.compare_exchange(expected as u16, desired as u16, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(v) => (v as u64, true),
                    Err(v) => (v as u64, false),
                }
            }
            4 => {
                let a = &*(addr as *const AtomicU32);
                match a.compare_exchange(expected as u32, desired as u32, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(v) => (v as u64, true),
                    Err(v) => (v as u64, false),
                }
            }
            _ => {
                let a = &*(addr as *const AtomicU64);
                match a.compare_exchange(expected, desired, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(v) => (v, true),
                    Err(v) => (v, false),
                }
            }
        }
    };
    ctx.zf = if ok { 1 } else { 0 };
    if !ok {
        match width {
            1 => ctx.regs[0] = (ctx.regs[0] & !0xFF) | (prev & 0xFF),
            2 => ctx.regs[0] = (ctx.regs[0] & !0xFFFF) | (prev & 0xFFFF),
            4 => ctx.regs[0] = prev & 0xFFFF_FFFF,
            _ => ctx.regs[0] = prev,
        }
    }
    prev
}

pub extern "C" fn default_lock_xadd(
    _ctx: *mut GuestContext,
    addr: u64,
    addend: u64,
    width: u32,
) -> u64 {
    unsafe {
        match width {
            1 => (&*(addr as *const AtomicI8)).fetch_add(addend as i8, Ordering::SeqCst) as u8 as u64,
            2 => (&*(addr as *const AtomicI16)).fetch_add(addend as i16, Ordering::SeqCst) as u16 as u64,
            4 => (&*(addr as *const AtomicI32)).fetch_add(addend as i32, Ordering::SeqCst) as u32 as u64,
            _ => (&*(addr as *const AtomicI64)).fetch_add(addend as i64, Ordering::SeqCst) as u64,
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn aarch64_hw_cmpxchg16b(
    addr: *mut u64,
    exp_lo: &mut u64,
    exp_hi: &mut u64,
    des_lo: u64,
    des_hi: u64,
) -> bool {
    let e_lo = *exp_lo;
    let e_hi = *exp_hi;
    let cur_lo: u64;
    let cur_hi: u64;
    let ok: u32;
    // Native ARMv8 128-bit hardware exclusive pair CAS (`ldaxp`/`stlxp`).
    // Hardware cache-coherency monitor automatically invalidates if ANY other thread
    // performs a 64-bit `casal` (`lock cmpxchg`), plain `str`, or 128-bit CAS on the same address
    // (critical for Unity's lock-free BucketAllocator which mixes 128-bit and 64-bit CAS!).
    core::arch::asm!(
        "2:",
        "ldaxp {cur_lo}, {cur_hi}, [{addr}]",
        "cmp {cur_lo}, {e_lo}",
        "ccmp {cur_hi}, {e_hi}, #0, eq",
        "b.ne 3f",
        "stlxp {status:w}, {des_lo}, {des_hi}, [{addr}]",
        "cbnz {status:w}, 2b",
        "mov {ok:w}, #1",
        "b 4f",
        "3:",
        "clrex",
        "mov {ok:w}, #0",
        "4:",
        addr = in(reg) addr,
        e_lo = in(reg) e_lo,
        e_hi = in(reg) e_hi,
        des_lo = in(reg) des_lo,
        des_hi = in(reg) des_hi,
        cur_lo = out(reg) cur_lo,
        cur_hi = out(reg) cur_hi,
        status = out(reg) _,
        ok = out(reg) ok,
        options(nostack),
    );
    if ok != 0 {
        true
    } else {
        *exp_lo = cur_lo;
        *exp_hi = cur_hi;
        false
    }
}

pub extern "C" fn default_lock_cmpxchg16b(ctx: *mut GuestContext, addr: u64) {
    let ctx = unsafe { &mut *ctx };
    #[cfg(target_arch = "aarch64")]
    if (addr & 15) == 0 {
        let mut exp_lo = ctx.regs[0]; // RAX
        let mut exp_hi = ctx.regs[2]; // RDX
        let des_lo = ctx.regs[3];     // RBX
        let des_hi = ctx.regs[1];     // RCX
        let ok = unsafe { aarch64_hw_cmpxchg16b(addr as *mut u64, &mut exp_lo, &mut exp_hi, des_lo, des_hi) };
        if ok {
            ctx.zf = 1;
        } else {
            ctx.regs[0] = exp_lo;
            ctx.regs[2] = exp_hi;
            ctx.zf = 0;
        }
        return;
    }

    // Fallback for non-AArch64 hosts or unaligned test addresses
    static LOCK16: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let _g = LOCK16.lock();
    let ptr = addr as *mut u64;
    let cur_lo = unsafe { core::ptr::read_volatile(ptr) };
    let cur_hi = unsafe { core::ptr::read_volatile(ptr.add(1)) };
    if cur_lo == ctx.regs[0] && cur_hi == ctx.regs[2] {
        unsafe {
            core::ptr::write_volatile(ptr, ctx.regs[3]); // RBX
            core::ptr::write_volatile(ptr.add(1), ctx.regs[1]); // RCX
        }
        ctx.zf = 1;
    } else {
        ctx.regs[0] = cur_lo;
        ctx.regs[2] = cur_hi;
        ctx.zf = 0;
    }
}

pub extern "C" fn default_rep_movs(ctx: *mut GuestContext, elem_size: u32, rep: u32) {
    let ctx = unsafe { &mut *ctx };
    let count = if rep != 0 { ctx.regs[1] } else { 1 };
    if count == 0 {
        return;
    }
    let step = elem_size as isize * if ctx.df != 0 { -1 } else { 1 };
    let mut rsi = ctx.regs[6] as isize;
    let mut rdi = ctx.regs[7] as isize;
    if ctx.df == 0 {
        let total = (count as usize).saturating_mul(elem_size as usize);
        unsafe { core::ptr::copy(rsi as *const u8, rdi as *mut u8, total) };
        rsi = rsi.wrapping_add(total as isize);
        rdi = rdi.wrapping_add(total as isize);
    } else {
        for _ in 0..count {
            unsafe { core::ptr::copy_nonoverlapping(rsi as *const u8, rdi as *mut u8, elem_size as usize) };
            rsi = rsi.wrapping_add(step);
            rdi = rdi.wrapping_add(step);
        }
    }
    ctx.regs[6] = rsi as u64;
    ctx.regs[7] = rdi as u64;
    if rep != 0 {
        ctx.regs[1] = 0;
    }
}

pub extern "C" fn default_rep_stos(ctx: *mut GuestContext, elem_size: u32, rep: u32) {
    let ctx = unsafe { &mut *ctx };
    let count = if rep != 0 { ctx.regs[1] } else { 1 };
    if count == 0 {
        return;
    }
    let val = ctx.regs[0];
    let step = elem_size as isize * if ctx.df != 0 { -1 } else { 1 };
    let mut rdi = ctx.regs[7] as isize;
    if ctx.df == 0 && elem_size == 1 {
        unsafe { core::ptr::write_bytes(rdi as *mut u8, val as u8, count as usize) };
        rdi = rdi.wrapping_add(count as isize);
    } else {
        for _ in 0..count {
            unsafe {
                match elem_size {
                    1 => core::ptr::write(rdi as *mut u8, val as u8),
                    2 => core::ptr::write_unaligned(rdi as *mut u16, val as u16),
                    4 => core::ptr::write_unaligned(rdi as *mut u32, val as u32),
                    _ => core::ptr::write_unaligned(rdi as *mut u64, val),
                }
            }
            rdi = rdi.wrapping_add(step);
        }
    }
    ctx.regs[7] = rdi as u64;
    if rep != 0 {
        ctx.regs[1] = 0;
    }
}

pub extern "C" fn default_rep_scas(ctx: *mut GuestContext, elem_size: u32, rep_kind: u32) {
    let ctx = unsafe { &mut *ctx };
    let mut count = if rep_kind != 0 { ctx.regs[1] } else { 1 };
    let step = elem_size as isize * if ctx.df != 0 { -1 } else { 1 };
    let mut rdi = ctx.regs[7] as isize;
    while count > 0 {
        let mem = unsafe {
            match elem_size {
                1 => core::ptr::read(rdi as *const u8) as u64,
                2 => core::ptr::read_unaligned(rdi as *const u16) as u64,
                4 => core::ptr::read_unaligned(rdi as *const u32) as u64,
                _ => core::ptr::read_unaligned(rdi as *const u64),
            }
        };
        let mask = match elem_size {
            1 => 0xFF,
            2 => 0xFFFF,
            4 => 0xFFFF_FFFF,
            _ => u64::MAX,
        };
        let lhs = ctx.regs[0] & mask;
        let diff = lhs.wrapping_sub(mem) & mask;
        ctx.zf = if diff == 0 { 1 } else { 0 };
        ctx.cf = if lhs < mem { 1 } else { 0 };
        ctx.sf = (diff >> (elem_size * 8 - 1)) & 1;
        rdi = rdi.wrapping_add(step);
        count -= 1;
        // rep_kind: 1 = REPE, 2 = REPNE
        if rep_kind == 1 && ctx.zf == 0 { break; }
        if rep_kind == 2 && ctx.zf != 0 { break; }
    }
    ctx.regs[7] = rdi as u64;
    if rep_kind != 0 {
        ctx.regs[1] = count;
    }
}

pub extern "C" fn default_rep_cmps(ctx: *mut GuestContext, elem_size: u32, rep_kind: u32) {
    let ctx = unsafe { &mut *ctx };
    let mut count = if rep_kind != 0 { ctx.regs[1] } else { 1 };
    let step = elem_size as isize * if ctx.df != 0 { -1 } else { 1 };
    let mut rsi = ctx.regs[6] as isize;
    let mut rdi = ctx.regs[7] as isize;
    while count > 0 {
        let (a, b) = unsafe {
            match elem_size {
                1 => (core::ptr::read(rsi as *const u8) as u64, core::ptr::read(rdi as *const u8) as u64),
                2 => (core::ptr::read_unaligned(rsi as *const u16) as u64, core::ptr::read_unaligned(rdi as *const u16) as u64),
                4 => (core::ptr::read_unaligned(rsi as *const u32) as u64, core::ptr::read_unaligned(rdi as *const u32) as u64),
                _ => (core::ptr::read_unaligned(rsi as *const u64), core::ptr::read_unaligned(rdi as *const u64)),
            }
        };
        let mask = match elem_size {
            1 => 0xFF,
            2 => 0xFFFF,
            4 => 0xFFFF_FFFF,
            _ => u64::MAX,
        };
        let diff = a.wrapping_sub(b) & mask;
        ctx.zf = if diff == 0 { 1 } else { 0 };
        ctx.cf = if a < b { 1 } else { 0 };
        ctx.sf = (diff >> (elem_size * 8 - 1)) & 1;
        rsi = rsi.wrapping_add(step);
        rdi = rdi.wrapping_add(step);
        count -= 1;
        if rep_kind == 1 && ctx.zf == 0 { break; }
        if rep_kind == 2 && ctx.zf != 0 { break; }
    }
    ctx.regs[6] = rsi as u64;
    ctx.regs[7] = rdi as u64;
    if rep_kind != 0 {
        ctx.regs[1] = count;
    }
}

pub extern "C" fn default_idiv128(ctx: *mut GuestContext, divisor: u64, width: u32) {
    let ctx = unsafe { &mut *ctx };
    match width {
        1 => {
            let num = (ctx.regs[0] as u16) as i16;
            let den = (divisor as u8) as i8 as i16;
            if den != 0 {
                let q = (num / den) as u8 as u64;
                let r = (num % den) as u8 as u64;
                ctx.regs[0] = (ctx.regs[0] & !0xFFFF) | q | (r << 8);
            }
        }
        2 => {
            let num = (((ctx.regs[2] as u16) as u32) << 16 | (ctx.regs[0] as u16) as u32) as i32;
            let den = (divisor as u16) as i16 as i32;
            if den != 0 {
                let q = (num / den) as u16 as u64;
                let r = (num % den) as u16 as u64;
                ctx.regs[0] = (ctx.regs[0] & !0xFFFF) | q;
                ctx.regs[2] = (ctx.regs[2] & !0xFFFF) | r;
            }
        }
        4 => {
            let num = (((ctx.regs[2] as u32) as u64) << 32 | (ctx.regs[0] as u32) as u64) as i64;
            let den = (divisor as u32) as i32 as i64;
            if den != 0 {
                ctx.regs[0] = ((num / den) as u32) as u64;
                ctx.regs[2] = ((num % den) as u32) as u64;
            }
        }
        _ => {
            let num = ((ctx.regs[2] as i128) << 64) | (ctx.regs[0] as u128 as i128);
            let den = (divisor as i64) as i128;
            if den != 0 {
                ctx.regs[0] = (num / den) as i64 as u64;
                ctx.regs[2] = (num % den) as i64 as u64;
            }
        }
    }
}

pub extern "C" fn default_div128(ctx: *mut GuestContext, divisor: u64, width: u32) {
    let ctx = unsafe { &mut *ctx };
    match width {
        1 => {
            let num = ctx.regs[0] as u16;
            let den = (divisor as u8) as u16;
            if den != 0 {
                let q = (num / den) as u8 as u64;
                let r = (num % den) as u8 as u64;
                ctx.regs[0] = (ctx.regs[0] & !0xFFFF) | q | (r << 8);
            }
        }
        2 => {
            let num = ((ctx.regs[2] as u16 as u32) << 16) | (ctx.regs[0] as u16 as u32);
            let den = (divisor as u16) as u32;
            if den != 0 {
                ctx.regs[0] = (ctx.regs[0] & !0xFFFF) | ((num / den) as u16 as u64);
                ctx.regs[2] = (ctx.regs[2] & !0xFFFF) | ((num % den) as u16 as u64);
            }
        }
        4 => {
            let num = ((ctx.regs[2] as u32 as u64) << 32) | (ctx.regs[0] as u32 as u64);
            let den = (divisor as u32) as u64;
            if den != 0 {
                ctx.regs[0] = ((num / den) as u32) as u64;
                ctx.regs[2] = ((num % den) as u32) as u64;
            }
        }
        _ => {
            let num = ((ctx.regs[2] as u128) << 64) | (ctx.regs[0] as u128);
            let den = divisor as u128;
            if den != 0 {
                ctx.regs[0] = (num / den) as u64;
                ctx.regs[2] = (num % den) as u64;
            }
        }
    }
}

pub extern "C" fn default_unsupported(ctx: *mut GuestContext, rip: u64, code_id: u32) {
    let ctx = unsafe { &mut *ctx };
    ctx.rip = rip;
    ctx.exit_reason = ExitReason::UnsupportedOpcode as u32;
    ctx.exit_target = code_id as u64;
}
