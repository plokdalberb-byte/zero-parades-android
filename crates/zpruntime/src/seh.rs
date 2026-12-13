use std::cell::RefCell;
use std::sync::Arc;

use pe_loader::RuntimeFunction;
use rejit_x64::GuestContext;

use crate::{android_log, describe_va, RuntimeState, SENTINEL_RET};

const EXCEPTION_NONCONTINUABLE: u32 = 0x1;
const EXCEPTION_UNWINDING: u32 = 0x2;
const EXCEPTION_TARGET_UNWIND: u32 = 0x20;
const STATUS_CXX_EXCEPTION: u32 = 0xE06D_7363;

#[derive(Clone)]
pub struct UnwindRedirect {
    pub target_ip: u64,
    pub target_rsp: u64,
    pub regs: [u64; 16],
    pub xmm: [[u64; 2]; 16],
    pub rflags: u64,
}

#[derive(Clone)]
struct WinContext {
    regs: [u64; 16],
    xmm: [[u64; 2]; 16],
    rip: u64,
    rflags: u64,
    mxcsr: u32,
}

impl WinContext {
    fn from_guest_raise(ctx: &GuestContext) -> Self {
        let caller_rip = unsafe { core::ptr::read_unaligned(ctx.regs[4] as *const u64) };
        let caller_rsp = ctx.regs[4].wrapping_add(8);
        let mut regs = ctx.regs;
        regs[4] = caller_rsp;
        Self {
            regs,
            xmm: ctx.xmm,
            rip: caller_rip,
            rflags: ctx.pack_rflags(),
            mxcsr: ctx.mxcsr,
        }
    }

    fn read_from_guest(ptr: u64) -> Self {
        let mut regs = [0u64; 16];
        let mut xmm = [[0u64; 2]; 16];
        unsafe {
            for r in 0..16 {
                regs[r] = *((ptr + 0x78 + (r * 8) as u64) as *const u64);
            }
            for x in 0..16 {
                let bx = ptr + 0x1A0 + (x * 16) as u64;
                xmm[x][0] = *(bx as *const u64);
                xmm[x][1] = *((bx + 8) as *const u64);
            }
            Self {
                regs,
                xmm,
                rip: *((ptr + 0xF8) as *const u64),
                rflags: *((ptr + 0x44) as *const u32) as u64,
                mxcsr: *((ptr + 0x34) as *const u32),
            }
        }
    }

    fn write_to_guest(&self, ptr: u64) {
        unsafe {
            core::ptr::write_bytes(ptr as *mut u8, 0, 1232);
            *((ptr + 0x30) as *mut u32) = 0x10_000F; // CONTEXT_AMD64 | CONTROL | INTEGER | FP
            *((ptr + 0x34) as *mut u32) = self.mxcsr;
            *((ptr + 0x44) as *mut u32) = self.rflags as u32;
            for r in 0..16 {
                *((ptr + 0x78 + (r * 8) as u64) as *mut u64) = self.regs[r];
            }
            *((ptr + 0xF8) as *mut u64) = self.rip;
            for x in 0..16 {
                let bx = ptr + 0x1A0 + (x * 16) as u64;
                *(bx as *mut u64) = self.xmm[x][0];
                *((bx + 8) as *mut u64) = self.xmm[x][1];
            }
        }
    }
}

thread_local! {
    static UNWIND_REDIRECT: RefCell<Option<UnwindRedirect>> = const { RefCell::new(None) };
    static ACTIVE_RAISE_CTX: RefCell<Option<WinContext>> = const { RefCell::new(None) };
}

pub fn is_unwind_pending() -> bool {
    UNWIND_REDIRECT.with(|c| c.borrow().is_some())
}

pub fn try_consume_unwind_for_frame(stop_rsp: u64, ctx: &mut GuestContext) -> Option<u64> {
    UNWIND_REDIRECT.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if let Some(ref redir) = *borrow {
            if redir.target_rsp < stop_rsp {
                let redir = borrow.take().unwrap();
                ctx.regs = redir.regs;
                ctx.xmm = redir.xmm;
                ctx.rip = redir.target_ip;
                ctx.unpack_rflags(redir.rflags);
                return Some(redir.target_ip);
            }
        }
        None
    })
}

#[repr(C, align(16))]
struct AlignedContextBuf([u8; 1232]);

#[repr(C, align(16))]
struct AlignedExRecBuf([u8; 152]);

#[repr(C, align(16))]
struct AlignedDispBuf([u8; 64]);

/// Unwinds one stack frame using Win64 PE .pdata `RUNTIME_FUNCTION` + `UNWIND_INFO`.
/// Returns `(establisher_frame, flags, language_handler_va, handler_data_va)`.
fn virtual_unwind_step(
    _rt: &RuntimeState,
    image_base: u64,
    control_pc: u64,
    rf: RuntimeFunction,
    win_ctx: &mut WinContext,
) -> (u64, u8, u64, u64) {
    let mut cur_rf = rf;
    let mut cur_pc = control_pc;
    let mut establisher = 0u64;
    let mut first = true;
    let mut top_flags = 0u8;
    let mut top_handler = 0u64;
    let mut top_handler_data = 0u64;
    let mut popped_mach_frame = false;

    for _chain in 0..8 {
        let ui_va = image_base.wrapping_add(cur_rf.unwind_info_rva as u64);
        if ui_va < 0x10000 {
            break;
        }
        let ver_flags = unsafe { *(ui_va as *const u8) };
        let flags = ver_flags >> 3;
        let code_count = unsafe { *((ui_va + 2) as *const u8) } as usize;
        let fbyte = unsafe { *((ui_va + 3) as *const u8) };
        let frame_reg = (fbyte & 0x0F) as usize;
        let frame_off = ((fbyte >> 4) as u64) * 16;

        let prolog_offset = cur_pc.saturating_sub(image_base.wrapping_add(cur_rf.begin_rva as u64));

        if first {
            establisher = if frame_reg == 0 {
                win_ctx.regs[4]
            } else {
                win_ctx.regs[frame_reg].wrapping_sub(frame_off)
            };
            top_flags = flags;
        }

        let codes_base = ui_va + 4;
        let mut i = 0usize;
        while i < code_count {
            let slot = unsafe { *((codes_base + (i * 2) as u64) as *const u16) };
            let off_in_prolog = (slot & 0xFF) as u64;
            let op = ((slot >> 8) & 0x0F) as u8;
            let info = ((slot >> 12) & 0x0F) as usize;

            let extra_slots = match op {
                1 => if info == 0 { 1 } else { 2 }, // UWOP_ALLOC_LARGE
                4 | 8 => 1,                         // UWOP_SAVE_NONVOL / UWOP_SAVE_XMM128
                5 | 9 => 2,                         // UWOP_SAVE_*_FAR
                _ => 0,
            };

            let execute = !first || off_in_prolog <= prolog_offset;
            if execute {
                match op {
                    0 => {
                        // UWOP_PUSH_NONVOL
                        let val = unsafe { core::ptr::read_unaligned(win_ctx.regs[4] as *const u64) };
                        win_ctx.regs[info] = val;
                        win_ctx.regs[4] = win_ctx.regs[4].wrapping_add(8);
                    }
                    1 => {
                        // UWOP_ALLOC_LARGE
                        let sz = if info == 0 {
                            let s1 = unsafe { *((codes_base + ((i + 1) * 2) as u64) as *const u16) };
                            (s1 as u64) * 8
                        } else {
                            let s1 = unsafe { *((codes_base + ((i + 1) * 2) as u64) as *const u16) } as u32;
                            let s2 = unsafe { *((codes_base + ((i + 2) * 2) as u64) as *const u16) } as u32;
                            ((s2 << 16) | s1) as u64
                        };
                        win_ctx.regs[4] = win_ctx.regs[4].wrapping_add(sz);
                    }
                    2 => {
                        // UWOP_ALLOC_SMALL
                        win_ctx.regs[4] = win_ctx.regs[4].wrapping_add(((info as u64) + 1) * 8);
                    }
                    3 => {
                        // UWOP_SET_FPREG
                        if frame_reg != 0 {
                            win_ctx.regs[4] = win_ctx.regs[frame_reg].wrapping_sub(frame_off);
                        }
                    }
                    4 => {
                        // UWOP_SAVE_NONVOL
                        let s1 = unsafe { *((codes_base + ((i + 1) * 2) as u64) as *const u16) } as u64;
                        let addr = establisher.wrapping_add(s1 * 8);
                        win_ctx.regs[info] = unsafe { core::ptr::read_unaligned(addr as *const u64) };
                    }
                    5 => {
                        // UWOP_SAVE_NONVOL_FAR
                        let s1 = unsafe { *((codes_base + ((i + 1) * 2) as u64) as *const u16) } as u32;
                        let s2 = unsafe { *((codes_base + ((i + 2) * 2) as u64) as *const u16) } as u32;
                        let addr = establisher.wrapping_add(((s2 << 16) | s1) as u64);
                        win_ctx.regs[info] = unsafe { core::ptr::read_unaligned(addr as *const u64) };
                    }
                    8 => {
                        // UWOP_SAVE_XMM128
                        let s1 = unsafe { *((codes_base + ((i + 1) * 2) as u64) as *const u16) } as u64;
                        let addr = establisher.wrapping_add(s1 * 16);
                        win_ctx.xmm[info][0] = unsafe { core::ptr::read_unaligned(addr as *const u64) };
                        win_ctx.xmm[info][1] = unsafe { core::ptr::read_unaligned((addr + 8) as *const u64) };
                    }
                    9 => {
                        // UWOP_SAVE_XMM128_FAR
                        let s1 = unsafe { *((codes_base + ((i + 1) * 2) as u64) as *const u16) } as u32;
                        let s2 = unsafe { *((codes_base + ((i + 2) * 2) as u64) as *const u16) } as u32;
                        let addr = establisher.wrapping_add(((s2 << 16) | s1) as u64);
                        win_ctx.xmm[info][0] = unsafe { core::ptr::read_unaligned(addr as *const u64) };
                        win_ctx.xmm[info][1] = unsafe { core::ptr::read_unaligned((addr + 8) as *const u64) };
                    }
                    10 => {
                        // UWOP_PUSH_MACHFRAME
                        let mut sp = win_ctx.regs[4];
                        if info != 0 {
                            sp = sp.wrapping_add(8);
                        }
                        win_ctx.rip = unsafe { core::ptr::read_unaligned(sp as *const u64) };
                        win_ctx.rflags = unsafe { core::ptr::read_unaligned((sp + 16) as *const u64) };
                        win_ctx.regs[4] = unsafe { core::ptr::read_unaligned((sp + 24) as *const u64) };
                        popped_mach_frame = true;
                    }
                    _ => {}
                }
            }
            i += 1 + extra_slots;
        }

        let padded_codes = (code_count + 1) & !1;
        let tail_va = codes_base + (padded_codes * 2) as u64;

        if (flags & 4) != 0 {
            // UNW_FLAG_CHAININFO: tail holds parent RUNTIME_FUNCTION
            let b = unsafe { *(tail_va as *const u32) };
            let e = unsafe { *((tail_va + 4) as *const u32) };
            let u = unsafe { *((tail_va + 8) as *const u32) };
            cur_rf = RuntimeFunction {
                begin_rva: b,
                end_rva: e,
                unwind_info_rva: u,
                is_chained: false,
            };
            cur_pc = image_base.wrapping_add(cur_rf.end_rva as u64);
            first = false;
            continue;
        } else {
            if (flags & 3) != 0 {
                let h_rva = unsafe { *(tail_va as *const u32) };
                if h_rva != 0 {
                    top_handler = image_base.wrapping_add(h_rva as u64);
                    top_handler_data = tail_va + 4;
                }
            }
            break;
        }
    }

    if !popped_mach_frame {
        if win_ctx.regs[4] >= 0x10000 {
            win_ctx.rip = unsafe { core::ptr::read_unaligned(win_ctx.regs[4] as *const u64) };
            win_ctx.regs[4] = win_ctx.regs[4].wrapping_add(8);
        } else {
            win_ctx.rip = 0;
        }
    }

    (establisher, top_flags, top_handler, top_handler_data)
}

pub fn handle_rtl_virtual_unwind(
    rt: &Arc<RuntimeState>,
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    fn_entry: u64,
    context_rec: u64,
    handler_data_out: u64,
    establisher_out: u64,
) -> u64 {
    if fn_entry < 0x10000 || context_rec < 0x10000 {
        return 0;
    }
    let rf = RuntimeFunction {
        begin_rva: unsafe { *(fn_entry as *const u32) },
        end_rva: unsafe { *((fn_entry + 4) as *const u32) },
        unwind_info_rva: unsafe { *((fn_entry + 8) as *const u32) },
        is_chained: false,
    };
    let mut wctx = WinContext::read_from_guest(context_rec);
    let (est, flags, handler, hdata) = virtual_unwind_step(rt, image_base, control_pc, rf, &mut wctx);
    wctx.write_to_guest(context_rec);
    if establisher_out != 0 {
        unsafe { *(establisher_out as *mut u64) = est };
    }
    if handler_data_out != 0 {
        unsafe { *(handler_data_out as *mut u64) = hdata };
    }
    if (flags & (handler_type as u8)) != 0 {
        handler
    } else {
        0
    }
}

fn describe_cxx_or_il2cpp_exception(rt: &RuntimeState, code: u32, num_args: u32, args: &[u64; 15]) -> String {
    if code == STATUS_CXX_EXCEPTION && num_args >= 2 && args[1] >= 0x10000 {
        let p_wrapper = args[1];
        let ex_obj = unsafe { *(p_wrapper as *const u64) };
        if ex_obj >= 0x10000 && ex_obj < 0x8000_0000_0000 {
            let klass = unsafe { *(ex_obj as *const u64) };
            if klass >= 0x10000 && klass < 0x8000_0000_0000 {
                let name_ptr = unsafe { *((klass + 0x10) as *const u64) };
                let ns_ptr = unsafe { *((klass + 0x18) as *const u64) };
                let cname = read_safe_cstr(name_ptr);
                let ns = read_safe_cstr(ns_ptr);
                // Check standard Il2CppException message string fields (+0x18, +0x20, +0x28)
                let mut msg = String::new();
                for off in [0x18u64, 0x20, 0x28, 0x30] {
                    let sp = unsafe { *((ex_obj + off) as *const u64) };
                    if let Some(s) = read_safe_il2cpp_string(sp) {
                        if !s.is_empty() {
                            msg = s;
                            break;
                        }
                    }
                }
                if !cname.is_empty() {
                    return format!("{}.{} ('{}')", ns, cname, msg);
                }
            }
        }
        return format!("C++ exception (obj=0x{:X}, info=0x{:X})", p_wrapper, args[2]);
    }
    let _ = rt;
    format!("Win32 SEH 0x{:08X} (args={})", code, num_args)
}

fn read_safe_cstr(ptr: u64) -> String {
    if ptr < 0x10000 || ptr >= 0x8000_0000_0000 {
        return String::new();
    }
    let mut out = Vec::new();
    for i in 0..128 {
        let b = unsafe { *((ptr + i) as *const u8) };
        if b == 0 {
            break;
        }
        if b < 0x20 || b >= 0x7F {
            return String::new();
        }
        out.push(b);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_safe_il2cpp_string(ptr: u64) -> Option<String> {
    if ptr < 0x10000 || ptr >= 0x8000_0000_0000 {
        return None;
    }
    let len = unsafe { *((ptr + 0x10) as *const i32) };
    if len <= 0 || len > 512 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts((ptr + 0x14) as *const u16, len as usize) };
    Some(String::from_utf16_lossy(slice))
}

pub fn handle_raise_exception(
    rt: &Arc<RuntimeState>,
    ctx: &mut GuestContext,
    code: u32,
    flags: u32,
    num_args: u32,
    args_ptr: u64,
    call_guest: &dyn Fn(&mut GuestContext, u64, u64, u64, u64, u64) -> u64,
) {
    let n = (num_args as usize).min(15);
    let mut args = [0u64; 15];
    if args_ptr >= 0x10000 && n > 0 {
        for i in 0..n {
            args[i] = unsafe { *((args_ptr + (i * 8) as u64) as *const u64) };
        }
    }

    let raise_ctx = WinContext::from_guest_raise(ctx);
    let desc = describe_cxx_or_il2cpp_exception(rt, code, num_args, &args);
    android_log(&format!(
        "[seh] RaiseException at {}: {}",
        describe_va(rt, raise_ctx.rip),
        desc
    ));

    // Preserve raise context on thread-local stack in case handler invokes RtlUnwindEx
    ACTIVE_RAISE_CTX.with(|c| *c.borrow_mut() = Some(raise_ctx.clone()));

    let mut ex_rec_buf = AlignedExRecBuf([0u8; 152]);
    let ex_rec = ex_rec_buf.0.as_mut_ptr() as u64;
    unsafe {
        *(ex_rec as *mut u32) = code;
        *((ex_rec + 4) as *mut u32) = flags | EXCEPTION_NONCONTINUABLE;
        *((ex_rec + 8) as *mut u64) = 0; // ExceptionRecord
        *((ex_rec + 16) as *mut u64) = raise_ctx.rip; // ExceptionAddress
        *((ex_rec + 24) as *mut u32) = n as u32;
        for i in 0..n {
            *((ex_rec + 32 + (i * 8) as u64) as *mut u64) = args[i];
        }
    }

    let mut walk_ctx_buf = AlignedContextBuf([0u8; 1232]);
    let walk_ctx_ptr = walk_ctx_buf.0.as_mut_ptr() as u64;
    let mut disp_ctx_buf = AlignedDispBuf([0u8; 64]);
    let disp_ctx_ptr = disp_ctx_buf.0.as_mut_ptr() as u64;
    let mut walk_ctx = raise_ctx;

    for _depth in 0..64 {
        let cur_pc = walk_ctx.rip;
        if cur_pc == 0 || cur_pc == SENTINEL_RET {
            break;
        }
        let rf_opt = rt.modules.lock().lookup_runtime_function(cur_pc);
        let Some((image_base, rf, rf_va)) = rf_opt else {
            // Leaf function fallback (pops return address directly)
            if walk_ctx.regs[4] < 0x10000 {
                break;
            }
            walk_ctx.rip = unsafe { core::ptr::read_unaligned(walk_ctx.regs[4] as *const u64) };
            walk_ctx.regs[4] = walk_ctx.regs[4].wrapping_add(8);
            continue;
        };

        let (est, hflags, handler_va, hdata_va) = virtual_unwind_step(rt, image_base, cur_pc, rf, &mut walk_ctx);

        if (hflags & 1) != 0 && handler_va != 0 {
            walk_ctx.write_to_guest(walk_ctx_ptr);
            unsafe {
                *(disp_ctx_ptr as *mut u64) = cur_pc;                  // ControlPc
                *((disp_ctx_ptr + 8) as *mut u64) = image_base;        // ImageBase
                *((disp_ctx_ptr + 16) as *mut u64) = rf_va;            // FunctionEntry
                *((disp_ctx_ptr + 24) as *mut u64) = est;              // EstablisherFrame
                *((disp_ctx_ptr + 32) as *mut u64) = cur_pc;           // TargetIp
                *((disp_ctx_ptr + 40) as *mut u64) = walk_ctx_ptr;     // ContextRecord
                *((disp_ctx_ptr + 48) as *mut u64) = handler_va;       // LanguageHandler
                *((disp_ctx_ptr + 56) as *mut u64) = hdata_va;         // HandlerData
            }
            android_log(&format!(
                "[seh]   calling EHANDLER {} at {} (est=0x{:X})",
                describe_va(rt, handler_va),
                describe_va(rt, cur_pc),
                est
            ));
            let disp = call_guest(ctx, handler_va, ex_rec, est, walk_ctx_ptr, disp_ctx_ptr);
            if is_unwind_pending() {
                ACTIVE_RAISE_CTX.with(|c| *c.borrow_mut() = None);
                return;
            }
            if disp == 0 {
                // ExceptionContinueExecution
                let cont = WinContext::read_from_guest(walk_ctx_ptr);
                UNWIND_REDIRECT.with(|cell| {
                    *cell.borrow_mut() = Some(UnwindRedirect {
                        target_ip: cont.rip,
                        target_rsp: cont.regs[4].saturating_sub(8),
                        regs: cont.regs,
                        xmm: cont.xmm,
                        rflags: cont.rflags,
                    });
                });
                ACTIVE_RAISE_CTX.with(|c| *c.borrow_mut() = None);
                return;
            }
        }
    }

    ACTIVE_RAISE_CTX.with(|c| *c.borrow_mut() = None);
    if !is_unwind_pending() {
        android_log(&format!("[seh] UNHANDLED exception: {} (process terminating)", desc));
        *rt.status_line.lock() = format!("Unhandled exception: {}", desc);
        rt.process_exited.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn handle_rtl_unwind_ex(
    rt: &Arc<RuntimeState>,
    ctx: &mut GuestContext,
    target_frame: u64,
    target_ip: u64,
    ex_record: u64,
    ret_val: u64,
    orig_ctx_ptr: u64,
    _hist_table: u64,
    call_guest: &dyn Fn(&mut GuestContext, u64, u64, u64, u64, u64) -> u64,
) {
    let mut walk_ctx = ACTIVE_RAISE_CTX.with(|c| c.borrow().clone()).unwrap_or_else(|| {
        let caller_rip = unsafe { core::ptr::read_unaligned(ctx.regs[4] as *const u64) };
        let caller_rsp = ctx.regs[4].wrapping_add(8);
        let mut regs = ctx.regs;
        regs[4] = caller_rsp;
        WinContext {
            regs,
            xmm: ctx.xmm,
            rip: caller_rip,
            rflags: ctx.pack_rflags(),
            mxcsr: ctx.mxcsr,
        }
    });

    android_log(&format!(
        "[seh] RtlUnwindEx(target_frame=0x{:X}, target_ip={})",
        target_frame,
        describe_va(rt, target_ip)
    ));

    let mut walk_ctx_buf = AlignedContextBuf([0u8; 1232]);
    let walk_ctx_ptr = if orig_ctx_ptr >= 0x10000 {
        orig_ctx_ptr
    } else {
        walk_ctx_buf.0.as_mut_ptr() as u64
    };
    let mut disp_ctx_buf = AlignedDispBuf([0u8; 64]);
    let disp_ctx_ptr = disp_ctx_buf.0.as_mut_ptr() as u64;

    for _depth in 0..64 {
        let cur_pc = walk_ctx.rip;
        if cur_pc == 0 || cur_pc == SENTINEL_RET {
            break;
        }
        let rf_opt = rt.modules.lock().lookup_runtime_function(cur_pc);
        let Some((image_base, rf, rf_va)) = rf_opt else {
            if walk_ctx.regs[4] < 0x10000 {
                break;
            }
            walk_ctx.rip = unsafe { core::ptr::read_unaligned(walk_ctx.regs[4] as *const u64) };
            walk_ctx.regs[4] = walk_ctx.regs[4].wrapping_add(8);
            continue;
        };

        let pre_unwind = walk_ctx.clone();
        let (est, hflags, handler_va, hdata_va) = virtual_unwind_step(rt, image_base, cur_pc, rf, &mut walk_ctx);

        let is_target = target_frame != 0 && est >= target_frame;
        if is_target {
            if (hflags & 2) != 0 && handler_va != 0 && ex_record >= 0x10000 {
                unsafe {
                    let old_f = *((ex_record + 4) as *const u32);
                    *((ex_record + 4) as *mut u32) = old_f | EXCEPTION_UNWINDING | EXCEPTION_TARGET_UNWIND;
                }
                walk_ctx.write_to_guest(walk_ctx_ptr);
                unsafe {
                    *(disp_ctx_ptr as *mut u64) = cur_pc;
                    *((disp_ctx_ptr + 8) as *mut u64) = image_base;
                    *((disp_ctx_ptr + 16) as *mut u64) = rf_va;
                    *((disp_ctx_ptr + 24) as *mut u64) = est;
                    *((disp_ctx_ptr + 32) as *mut u64) = target_ip;
                    *((disp_ctx_ptr + 40) as *mut u64) = walk_ctx_ptr;
                    *((disp_ctx_ptr + 48) as *mut u64) = handler_va;
                    *((disp_ctx_ptr + 56) as *mut u64) = hdata_va;
                }
                let _ = call_guest(ctx, handler_va, ex_record, est, walk_ctx_ptr, disp_ctx_ptr);
            }

            let mut final_regs = pre_unwind.regs;
            final_regs[0] = ret_val; // RAX = ReturnValue
            let resume_rip = if target_ip != 0 { target_ip } else { cur_pc };
            let target_rsp = pre_unwind.regs[4];
            let mut target_ctx = pre_unwind.clone();
            target_ctx.regs = final_regs;
            target_ctx.rip = resume_rip;
            target_ctx.write_to_guest(walk_ctx_ptr);

            UNWIND_REDIRECT.with(|cell| {
                *cell.borrow_mut() = Some(UnwindRedirect {
                    target_ip: resume_rip,
                    target_rsp,
                    regs: final_regs,
                    xmm: pre_unwind.xmm,
                    rflags: pre_unwind.rflags,
                });
            });
            return;
        }

        if (hflags & 2) != 0 && handler_va != 0 && ex_record >= 0x10000 {
            unsafe {
                let old_f = *((ex_record + 4) as *const u32);
                *((ex_record + 4) as *mut u32) = (old_f & !EXCEPTION_TARGET_UNWIND) | EXCEPTION_UNWINDING;
            }
            walk_ctx.write_to_guest(walk_ctx_ptr);
            unsafe {
                *(disp_ctx_ptr as *mut u64) = cur_pc;
                *((disp_ctx_ptr + 8) as *mut u64) = image_base;
                *((disp_ctx_ptr + 16) as *mut u64) = rf_va;
                *((disp_ctx_ptr + 24) as *mut u64) = est;
                *((disp_ctx_ptr + 32) as *mut u64) = cur_pc;
                *((disp_ctx_ptr + 40) as *mut u64) = walk_ctx_ptr;
                *((disp_ctx_ptr + 48) as *mut u64) = handler_va;
                *((disp_ctx_ptr + 56) as *mut u64) = hdata_va;
            }
            let _ = call_guest(ctx, handler_va, ex_record, est, walk_ctx_ptr, disp_ctx_ptr);
        }
    }

    // Fallback direct jump if frame walk terminated before est == target_frame
    if target_ip != 0 {
        let mut final_regs = walk_ctx.regs;
        final_regs[0] = ret_val;
        if target_frame != 0 {
            final_regs[4] = target_frame;
        }
        UNWIND_REDIRECT.with(|cell| {
            *cell.borrow_mut() = Some(UnwindRedirect {
                target_ip,
                target_rsp: final_regs[4],
                regs: final_regs,
                xmm: walk_ctx.xmm,
                rflags: walk_ctx.rflags,
            });
        });
    }
}
