#![allow(dead_code, unused_imports)]
#[path="display.rs"] mod display;
#[path="pipeline.rs"] mod pipeline;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use parking_lot::{Mutex, RwLock};
use pe_loader::ImportSymbol;
use rejit_x64::{GuestContext, JitEngine};
use vk_bcn_bridge::{
    compute_vram_scale_shift_for_kind_mode, remap_bcn_format_ex, BcnKind, RemappedImageState,
    VulkanMaliBridge,
};
use win32_hle::{Win32Runtime, HOST_TRAMPOLINE_BASE, HOST_TRAMPOLINE_STRIDE};

#[cfg(target_os = "android")]
const BCN_DECOMPRESS_SPV: &[u8] =
    include_bytes!("../../../android/build/stage/assets/shaders/bcn_decompress.spv");
#[cfg(target_os = "android")]
const BCN_R8_SPV: &[u8] =
    include_bytes!("../../../android/build/stage/assets/shaders/bcn_r8.spv");
#[cfg(target_os = "android")]
const BCN_RG8_SPV: &[u8] =
    include_bytes!("../../../android/build/stage/assets/shaders/bcn_rg8.spv");
#[cfg(target_os = "android")]
const BCN_BC6H_SPV: &[u8] =
    include_bytes!("../../../android/build/stage/assets/shaders/bcn_bc6h.spv");

fn frame_period(fps: i32) -> Option<u64> {
    match fps {
        0 => None,
        24|30|40|45|60 => Some((1_000_000_000 + fps as u64/2)/fps as u64),
        _ => Some(FRAME_30_NS),
    }
}
fn choose_present(preference: u32, requested: u32, supported: &[u32]) -> u32 {
    if preference==0 && supported.contains(&requested) { requested }
    else if preference==1 && supported.contains(&1) { 1 } else { 2 }
}
const FRAME_30_NS: u64 = 33_333_333;
fn frame_wait(last: Option<Instant>, now: Instant, period:u64) -> std::time::Duration {
    last.map(|t| std::time::Duration::from_nanos(period)
        .saturating_sub(now.saturating_duration_since(t))).unwrap_or_default()
}

// Keep a stable phase across small timer overruns. A slow frame
// re-anchors the clock, so a stall cannot trigger a burst of short frames.
fn phase_anchor(prev:Option<Instant>,now:Instant,period:u64)->Instant {
    let Some(last)=prev else{return now};
    let scheduled=last+std::time::Duration::from_nanos(period);
    if now>=scheduled && now-scheduled<=std::time::Duration::from_millis(2){scheduled}else{now}
}

// The immutable prefix is never rewritten, including after resource destruction.
// The rest stays exclusively in the existing rotating descriptor pool.
#[derive(Default)]
struct TileDescriptors {
    used: usize,
    entries: HashMap<(u64, u64, u64), u64>,
}

const BCN_DESC_RING: usize = 32768;
const VK_SLOT_CAP: usize = 8192;
/// Cap reported Vulkan DEVICE_LOCAL heap size to 256 MiB in Balanced Mobile mode (512 MiB in High)
/// so Unity VulkanMemoryAllocator + AmplifyTexture keep physical caches & staging pools compact!
const MAX_REPORTED_VRAM_LOW_BYTES: u64 = 256 * 1024 * 1024;
const MAX_REPORTED_VRAM_HIGH_BYTES: u64 = 512 * 1024 * 1024;

/// Rough bytes-per-pixel estimate for non-BCn VkFormat values (for live VRAM telemetry).
#[inline]
fn non_bcn_format_bpp(fmt: i32) -> u64 {
    match fmt {
        9..=15 => 1,               // R8
        16..=22 | 70..=76 | 124 => 2, // RG8, R16, D16_UNORM
        37..=57 | 64..=69 | 77..=83 | 98..=100 | 122..=123 | 125..=129 => 4, // RGBA8, BGRA8, RG16, R32, D24S8, D32
        84..=97 | 101..=103 | 130 => 8, // RGBA16, RG32, D32_SFLOAT_S8_UINT
        104..=109 => 16,           // RGBA32
        _ => 4,
    }
}

/// Returns true when a Vulkan function can execute via a direct 128-byte AArch64 L1 passthrough stub
/// (pure integer/pointer args <= 10, no bridge interception or float-by-value ABI conversion).
pub(crate) fn is_passthrough_vulkan_fn(name: &str) -> bool {
    !matches!(
        name,
        "vkGetInstanceProcAddr"
            | "vkGetDeviceProcAddr"
            | "vkEnumerateInstanceExtensionProperties"
            | "vkCreateInstance"
            | "vkCreateWin32SurfaceKHR"
            | "vkGetPhysicalDeviceWin32PresentationSupportKHR"
            | "vkGetPhysicalDeviceFeatures"
            | "vkGetPhysicalDeviceFeatures2"
            | "vkGetPhysicalDeviceFeatures2KHR"
            | "vkGetPhysicalDeviceFormatProperties"
            | "vkGetPhysicalDeviceFormatProperties2"
            | "vkGetPhysicalDeviceFormatProperties2KHR"
            | "vkGetPhysicalDeviceMemoryProperties"
            | "vkGetPhysicalDeviceMemoryProperties2"
            | "vkGetPhysicalDeviceMemoryProperties2KHR"
            | "vkGetPhysicalDeviceImageFormatProperties"
            | "vkGetPhysicalDeviceImageFormatProperties2"
            | "vkGetPhysicalDeviceImageFormatProperties2KHR"
            | "vkCreateDevice" | "vkDestroyDevice" | "vkCreateGraphicsPipelines" | "vkCreateComputePipelines"
            | "vkCreatePipelineCache" | "vkDestroyPipelineCache" | "vkMergePipelineCaches"
            | "vkAllocateMemory"
            | "vkFreeMemory"
            | "vkCreateBuffer"
            | "vkDestroyBuffer"
            | "vkCreateImage"
            | "vkCreateImageView"
            | "vkDestroyImage"
            | "vkCmdBindPipeline"
            | "vkBeginCommandBuffer"
            | "vkResetCommandBuffer"
            | "vkFreeCommandBuffers"
            | "vkCmdCopyImage"
            | "vkCmdCopyBufferToImage"
            | "vkCmdSetLineWidth"
            | "vkCmdSetDepthBias"
            | "vkCmdSetDepthBounds"
            | "vkCmdWaitEvents"
            | "vkWaitForFences"
            | "vkQueueWaitIdle"
            | "vkDeviceWaitIdle"
            | "vkWaitSemaphores"
            | "vkWaitSemaphoresKHR"
            | "vkQueueSubmit"
            | "vkCreateSwapchainKHR"
            | "vkDestroySwapchainKHR"
            | "vkQueuePresentKHR"
            | "vkAcquireNextImageKHR"
            | "vkAcquireNextImage2KHR"
    )
}

/// Generates a compact 128-byte AArch64 (`CompiledFnPtr`: `fn(*mut GuestContext) -> u64`) stub
/// that forwards Win64 Vulkan calls (up to 10 integer/pointer args) directly to the resolved Mali
/// function pointer stored in `*slot_addr`, bypassing Rust dispatch, `RwLock`, and string matching!
pub(crate) fn emit_aarch64_vk_passthrough_stub(slot_addr: u64) -> Vec<u8> {
    let mut insns: Vec<u32> = Vec::with_capacity(32);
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

    // 1. AAPCS64 frame: [sp+0..16] = stack args 8..9, [sp+16..32] = saved x19, x30
    insns.push(0xD100_83FF); // sub sp, sp, #32
    insns.push(0xA901_7BF3); // stp x19, x30, [sp, #16]
    insns.push(0xAA00_03F3); // mov x19, x0

    // 2. Load Win64 args 0..9 -> AAPCS64 x0..x7 + [sp+0], [sp+8]
    let reg_off = |i: u32| -> u32 { (GuestContext::OFF_REGS as u32) + i * 8 };
    insns.push(ldr64(11, 19, reg_off(4))); // x11 = ctx.regs[4] (guest RSP)
    insns.push(ldr64(0, 19, reg_off(1)));  // x0  = RCX
    insns.push(ldr64(1, 19, reg_off(2)));  // x1  = RDX
    insns.push(ldr64(2, 19, reg_off(8)));  // x2  = R8
    insns.push(ldr64(3, 19, reg_off(9)));  // x3  = R9
    insns.push(ldr64(4, 11, 0x28));        // x4  = [guest_rsp + 0x28]
    insns.push(ldr64(5, 11, 0x30));        // x5  = [guest_rsp + 0x30]
    insns.push(ldr64(6, 11, 0x38));        // x6  = [guest_rsp + 0x38]
    insns.push(ldr64(7, 11, 0x40));        // x7  = [guest_rsp + 0x40]
    insns.push(ldr64(9, 11, 0x48));        // x9  = [guest_rsp + 0x48]
    insns.push(ldr64(10, 11, 0x50));       // x10 = [guest_rsp + 0x50]
    insns.push(0xA900_2BE9);               // stp x9, x10, [sp, #0]

    // 3. Load real Vulkan fn pointer from *slot_addr into x16 and call it
    let w0 = (slot_addr & 0xFFFF) as u32;
    let w1 = ((slot_addr >> 16) & 0xFFFF) as u32;
    let w2 = ((slot_addr >> 32) & 0xFFFF) as u32;
    let w3 = ((slot_addr >> 48) & 0xFFFF) as u32;
    insns.push(0xD280_0000 | (w0 << 5) | 16); // movz x16, #w0
    insns.push(0xF2A0_0000 | (w1 << 5) | 16); // movk x16, #w1, lsl #16
    insns.push(0xF2C0_0000 | (w2 << 5) | 16); // movk x16, #w2, lsl #32
    insns.push(0xF2E0_0000 | (w3 << 5) | 16); // movk x16, #w3, lsl #48
    insns.push(ldr64(16, 16, 0));             // ldr  x16, [x16]
    insns.push(0xD63F_0200);                  // blr  x16

    // 4. Write RAX = x0, pop guest ret_ip, set ExitReason::Return (1), return ret_ip in x0
    insns.push(str64(0, 19, reg_off(0)));                          // ctx.regs[0] = x0
    insns.push(ldr64(11, 19, reg_off(4)));                         // x11 = guest RSP
    insns.push(ldr64(0, 11, 0));                                   // x0 = ret_ip
    insns.push(0x9100_216B);                                       // add x11, x11, #8
    insns.push(str64(11, 19, reg_off(4)));                         // ctx.regs[4] = guest RSP + 8
    insns.push(str64(0, 19, GuestContext::OFF_RIP as u32));        // ctx.rip = ret_ip
    insns.push(0x5280_0029);                                       // movz w9, #1 (ExitReason::Return)
    insns.push(str32(9, 19, GuestContext::OFF_EXIT_REASON as u32)); // ctx.exit_reason = Return
    insns.push(str64(0, 19, GuestContext::OFF_EXIT_TARGET as u32)); // ctx.exit_target = ret_ip
    insns.push(0xA941_7BF3);                                       // ldp x19, x30, [sp, #16]
    insns.push(0x9100_83FF);                                       // add sp, sp, #32
    insns.push(0xD65F_03C0);                                       // ret

    let mut bytes = Vec::with_capacity(insns.len() * 4);
    for w in insns {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes
}

#[inline]
fn smooth_adpf_duration(prev_ema: i64, actual_ns: i64, target_ns: i64) -> i64 {
    let cap_hi = target_ns.saturating_mul(3) / 2;
    let sample = actual_ns.clamp(1_000_000, cap_hi.max(25_000_000));
    if prev_ema <= 0 {
        sample
    } else {
        (prev_ema * 3 + sample) / 4
    }
}

#[cfg(target_os = "android")]
mod adpf {
    use std::ffi::{c_char, c_void};
    use std::sync::atomic::{AtomicI32, Ordering};
    use parking_lot::Mutex;

    type FnGetManager = unsafe extern "C" fn() -> *mut c_void;
    type FnCreateSession = unsafe extern "C" fn(*mut c_void, *const i32, usize, i64) -> *mut c_void;
    type FnReportDuration = unsafe extern "C" fn(*mut c_void, i64) -> i32;
    type FnSetThreads = unsafe extern "C" fn(*mut c_void, *const i32, usize) -> i32;

    static MAIN_TID: AtomicI32 = AtomicI32::new(0);
    static GFX_TID: AtomicI32 = AtomicI32::new(0);
    static GFX_AUTHORITATIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static ADPF_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub fn is_active() -> bool {
        ADPF_ACTIVE.load(Ordering::Relaxed)
    }

    pub fn register_main_tid(tid: i32) {
        MAIN_TID.store(tid, Ordering::Release);
    }

    pub fn register_gfx_tid(tid: i32, authoritative: bool) {
        if tid <= 0 {
            return;
        }
        let cur = GFX_TID.load(Ordering::Relaxed);
        if cur == tid {
            if authoritative {
                GFX_AUTHORITATIVE.store(true, Ordering::Release);
            }
            return;
        }
        if cur != 0 && (!authoritative || GFX_AUTHORITATIVE.load(Ordering::Acquire)) {
            return;
        }
        GFX_TID.store(tid, Ordering::Release);
        if authoritative {
            GFX_AUTHORITATIVE.store(true, Ordering::Release);
        }
        // Elevate Unity Vulkan Render Thread and pin to Big cores so it never fights Main on Prime!
        crate::threads::apply_role(tid as u64, -6, crate::threads::Affinity::Big, "render");
        // If an ADPF session already exists with an earlier non-present submitter TID, refresh it.
        if authoritative {
            let mut st = STATE.lock();
            if !st.session.is_null() {
                st.included_gfx = false;
            }
        }
    }

    struct SessionState {
        attempted: bool,
        session: *mut c_void,
        report_fn: Option<FnReportDuration>,
        set_threads_fn: Option<FnSetThreads>,
        included_gfx: bool,
        ema_ns: i64,
    }
    unsafe impl Send for SessionState {}

    static STATE: Mutex<SessionState> = Mutex::new(SessionState {
        attempted: false,
        session: core::ptr::null_mut(),
        report_fn: None,
        set_threads_fn: None,
        included_gfx: false,
        ema_ns: 0,
    });

    /// Creates/feeds an Android ADPF `APerformanceHintSession` (API 31+) targeting 60 FPS (16.67ms)
    /// so MediaTek PowerHAL boosts Dimensity 8500-Ultra's prime Cortex-A725 core up to 3.4 GHz!
    pub fn report_frame_duration_ns(actual_ns: i64, present_tid: i32, target_ns: i64, log_fn: fn(&str)) {
        let mut st = STATE.lock();
        if !st.attempted {
            st.attempted = true;
            unsafe {
                let lib = libc::dlopen(b"libandroid.so\0".as_ptr() as *const c_char, libc::RTLD_NOW | libc::RTLD_LOCAL);
                if !lib.is_null() {
                    let p_mgr = libc::dlsym(lib, b"APerformanceHint_getManager\0".as_ptr() as *const c_char);
                    let p_create = libc::dlsym(lib, b"APerformanceHint_createSession\0".as_ptr() as *const c_char);
                    let p_report = libc::dlsym(lib, b"APerformanceHint_reportActualWorkDuration\0".as_ptr() as *const c_char);
                    let p_set_t = libc::dlsym(lib, b"APerformanceHint_setThreads\0".as_ptr() as *const c_char);
                    if !p_mgr.is_null() && !p_create.is_null() && !p_report.is_null() {
                        let get_mgr: FnGetManager = core::mem::transmute(p_mgr);
                        let create: FnCreateSession = core::mem::transmute(p_create);
                        let report: FnReportDuration = core::mem::transmute(p_report);
                        let mgr = get_mgr();
                        if !mgr.is_null() {
                            let mut tids = Vec::with_capacity(3);
                            let mt = MAIN_TID.load(Ordering::Acquire);
                            if mt > 0 { tids.push(mt); }
                            if present_tid > 0 && !tids.contains(&present_tid) { tids.push(present_tid); }
                            let gt = GFX_TID.load(Ordering::Acquire);
                            if gt > 0 && !tids.contains(&gt) {
                                tids.push(gt);
                                st.included_gfx = true;
                            }
                            if !tids.is_empty() {
                                let sess = create(mgr, tids.as_ptr(), tids.len(), target_ns);
                                if !sess.is_null() {
                                    st.session = sess;
                                    st.report_fn = Some(report);
                                    if !p_set_t.is_null() {
                                        st.set_threads_fn = Some(core::mem::transmute(p_set_t));
                                    }
                                    ADPF_ACTIVE.store(true, Ordering::Relaxed);
                                    log_fn(&format!(
                                        "[adpf] Active APerformanceHintSession tids={:?} target={target_ns}ns",
                                        tids
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        if !st.session.is_null() {
            if !st.included_gfx {
                let gt = GFX_TID.load(Ordering::Acquire);
                if gt > 0 {
                    if let Some(set_t) = st.set_threads_fn {
                        let mut tids = Vec::with_capacity(3);
                        let mt = MAIN_TID.load(Ordering::Acquire);
                        if mt > 0 { tids.push(mt); }
                        if present_tid > 0 && !tids.contains(&present_tid) { tids.push(present_tid); }
                        if !tids.contains(&gt) { tids.push(gt); }
                        unsafe { set_t(st.session, tids.as_ptr(), tids.len()) };
                        st.included_gfx = true;
                    }
                }
            }
            if let Some(report) = st.report_fn {
                let smoothed = super::smooth_adpf_duration(st.ema_ns, actual_ns, target_ns);
                st.ema_ns = smoothed;
                unsafe { report(st.session, smoothed) };
            }
        }
    }
}

#[cfg(target_os = "android")]
pub fn register_adpf_main_tid(tid: i32) {
    adpf::register_main_tid(tid);
}

#[cfg(not(target_os = "android"))]
pub fn register_adpf_main_tid(_tid: i32) {}

struct BcnComputeState {
    device: u64,
    ds_layout: u64,
    pipe_layout: u64,
    pipeline_rgba8: u64,
    pipeline_r8: u64,
    pipeline_rg8: u64,
    pipeline_bc6h: u64,
    desc_pool: u64,
    desc_sets: Vec<u64>,
    next_set: AtomicUsize,
    // Pre-resolved Mali driver function pointers so BCn uploads never touch RwLock<HashMap>!
    fn_update_desc: PfnGeneric10,
    fn_pipeline_barrier: PfnGeneric10,
    fn_bind_pipeline: PfnGeneric10,
    fn_bind_desc_sets: PfnGeneric10,
    fn_push_constants: PfnGeneric10,
    fn_dispatch: PfnGeneric10,
}

#[repr(C)]
struct BcnPushConstants {
    src_word_offset: u32,
    dst_offset_x: u32,
    dst_offset_y: u32,
    copy_width: u32,
    copy_height: u32,
    row_blocks: u32,
    scale_shift: u32,
    mode: u32,
    src_width: u32,
    src_height: u32,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    _pad1: u32,
    code_size: usize,
    p_code: *const u32,
}

#[repr(C)]
struct VkDescriptorSetLayoutBinding {
    binding: u32,
    descriptor_type: u32,
    descriptor_count: u32,
    stage_flags: u32,
    p_immutable_samplers: u64,
}

#[repr(C)]
struct VkDescriptorSetLayoutCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    binding_count: u32,
    p_bindings: *const VkDescriptorSetLayoutBinding,
}

#[repr(C)]
struct VkPushConstantRange {
    stage_flags: u32,
    offset: u32,
    size: u32,
}

#[repr(C)]
struct VkPipelineLayoutCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    set_layout_count: u32,
    p_set_layouts: *const u64,
    push_constant_range_count: u32,
    _pad1: u32,
    p_push_constant_ranges: *const VkPushConstantRange,
}

#[repr(C)]
struct VkPipelineShaderStageCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    stage: u32,
    module: u64,
    p_name: *const c_char,
    p_specialization_info: u64,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    _pad1: u32,
    stage: VkPipelineShaderStageCreateInfo,
    layout: u64,
    base_pipeline_handle: u64,
    base_pipeline_index: i32,
    _pad2: u32,
}

#[repr(C)]
struct VkDescriptorPoolSize {
    ty: u32,
    descriptor_count: u32,
}

#[repr(C)]
struct VkDescriptorPoolCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    max_sets: u32,
    pool_size_count: u32,
    _pad1: u32,
    p_pool_sizes: *const VkDescriptorPoolSize,
}

#[repr(C)]
struct VkDescriptorSetAllocateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    descriptor_pool: u64,
    descriptor_set_count: u32,
    _pad1: u32,
    p_set_layouts: *const u64,
}

#[repr(C)]
struct VkDescriptorBufferInfo {
    buffer: u64,
    offset: u64,
    range: u64,
}

#[repr(C)]
struct VkDescriptorImageInfo {
    sampler: u64,
    image_view: u64,
    image_layout: u32,
    _pad0: u32,
}

#[repr(C)]
struct VkWriteDescriptorSet {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    dst_set: u64,
    dst_binding: u32,
    dst_array_element: u32,
    descriptor_count: u32,
    descriptor_type: u32,
    p_image_info: *const VkDescriptorImageInfo,
    p_buffer_info: *const VkDescriptorBufferInfo,
    p_texel_buffer_view: u64,
}

#[repr(C)]
struct VkMemoryBarrier {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    src_access_mask: u32,
    dst_access_mask: u32,
}

#[repr(C)]
struct VkImageMemoryBarrier {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    src_access_mask: u32,
    dst_access_mask: u32,
    old_layout: u32,
    new_layout: u32,
    src_queue_family_index: u32,
    dst_queue_family_index: u32,
    image: u64,
    aspect_mask: u32,
    base_mip_level: u32,
    level_count: u32,
    base_array_layer: u32,
    layer_count: u32,
    _pad1: u32,
}

#[repr(C)]
struct VkImageViewCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    _pad1: u32,
    image: u64,
    view_type: u32,
    format: i32,
    components: [u32; 4],
    aspect_mask: u32,
    base_mip_level: u32,
    level_count: u32,
    base_array_layer: u32,
    layer_count: u32,
    _pad2: u32,
}

type PfnGeneric10 = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) -> u64;
type PfnGetInstanceProcAddr = unsafe extern "C" fn(u64, *const c_char) -> *const c_void;
type PfnGetDeviceProcAddr = unsafe extern "C" fn(u64, *const c_char) -> *const c_void;

#[repr(C)]
struct VkAndroidSurfaceCreateInfoKHR {
    s_type: u32,
    _pad0: u32,
    p_next: u64,
    flags: u32,
    _pad1: u32,
    window: u64,
}

#[repr(C)]
struct VkExtensionProperties {
    extension_name: [u8; 256],
    spec_version: u32,
}

struct FpsTracker {
    window_start: Instant,
    last_present: Instant,
    window_frames: u32,
}

pub struct VulkanThunk {
    #[cfg(unix)]
    lib_handle: *mut c_void,
    #[cfg(unix)]
    real_get_instance_proc: Option<PfnGetInstanceProcAddr>,
    #[cfg(unix)]
    real_get_device_proc: Option<PfnGetDeviceProcAddr>,
    real_fns: RwLock<HashMap<String, usize>>,
    /// Lock-free O(1) Vulkan function pointer table indexed by `Win32Runtime` host slot id
    /// (shared by direct 128-byte AArch64 L1 passthrough stubs and intercepted thunk calls).
    vk_slot_fns: Arc<[AtomicUsize]>,
    bind_fn: AtomicUsize,
    published_stubs: Mutex<HashSet<u64>>,
    jit: Arc<JitEngine>,
    vk_instance: AtomicU64,
    pipeline_writer:Mutex<()>,
    pipelines:Mutex<pipeline::Cache>,
    pub pipeline_stats:[AtomicU64;3],
    vk_device: AtomicU64,
    bcn_compute: OnceLock<Arc<BcnComputeState>>,
    bcn_init_lock: Mutex<bool>,
    /// Cached storage VkImageViews keyed by `VkImage -> Vec<(mip, layer, view)>` for O(1) lookup & destroy
    storage_views: Mutex<HashMap<u64, Vec<(u32, u32, u64)>>>,
    /// Currently active VkSwapchainKHR handle and its packed `(width << 32) | height` extent
    active_swapchain: AtomicU64,
    swapchain_extent: AtomicU64,
    /// Tracks Unity's last bound VK_PIPELINE_BIND_POINT_COMPUTE pipeline per VkCommandBuffer
    /// so BCn compute dispatches can restore it cleanly without breaking Unity's state cache.
    bound_compute_pipelines: Mutex<HashMap<u64, u64>>,
    bound_compute_count: AtomicUsize,
    /// Optional swapchain present mode preference (`false` = MAILBOX low-latency, `true` = FIFO VSync)
    cap30: AtomicBool,
    target_ns: AtomicU64,
    display: Mutex<display::Clock>,
    profiling: AtomicBool,
    previous_present: Mutex<Option<Instant>>,
    tiles: Mutex<TileDescriptors>,
    tile_calls: AtomicU64,
    tile_ns: AtomicU64,
    tile_hits: AtomicU64,
    presentation: AtomicU32,
    actual_mode: AtomicU32,
    physical: AtomicU64,
    /// Lightweight Vulkan memory slab, non-BCn image, and VkBuffer accounting for live VRAM telemetry
    vk_mem_allocs: Mutex<HashMap<u64, u64>>,
    pub(crate) vk_mem_total_bytes: AtomicU64,
    non_bcn_images: Mutex<HashMap<u64, (u32, u32, i32, u64)>>,
    vk_buffers: Mutex<HashMap<u64, u64>>,
    vk_buffers_total_bytes: AtomicU64,
    present_count: AtomicU64,
    pub(crate) turbo: OnceLock<Arc<crate::adaptive::Adaptive>>,
    fps_x10: AtomicU32,
    frame_ms_x10: AtomicU32,
    fps_tracker: Mutex<FpsTracker>,
    /// Lightweight GPU/Vulkan timing accumulators (swapped every ~12s by background profiler)
    prof_frames: AtomicU64,
    prof_fence_ns: AtomicU64,
    prof_fence_calls: AtomicU64,
    prof_acq_ns: AtomicU64,
    prof_submit_ns: AtomicU64,
    prof_submit_calls: AtomicU64,
    prof_present_ns: AtomicU64,
    prof_bcn_ns: AtomicU64,
    prof_bcn_calls: AtomicU64,
    vk_bridge: Arc<VulkanMaliBridge>,
    win32: Arc<Win32Runtime>,
    log_fn: fn(&str),
}

unsafe impl Send for VulkanThunk {}
unsafe impl Sync for VulkanThunk {}

#[inline]
fn extract_win64_args(ctx: &GuestContext) -> [u64; 10] {
    let rsp = ctx.regs[4] as usize;
    let st = |i: usize| -> u64 {
        unsafe { core::ptr::read_unaligned((rsp + 0x28 + i * 8) as *const u64) }
    };
    [
        ctx.regs[1], // RCX
        ctx.regs[2], // RDX
        ctx.regs[8], // R8
        ctx.regs[9], // R9
        st(0),
        st(1),
        st(2),
        st(3),
        st(4),
        st(5),
    ]
}

impl VulkanThunk {
    pub fn new(
        vk_bridge: Arc<VulkanMaliBridge>,
        win32: Arc<Win32Runtime>,
        jit: Arc<JitEngine>,
        log_fn: fn(&str),
        _driver: usize,
    ) -> Self {
        #[cfg(unix)]
        let (lib_handle, real_get_instance_proc, real_get_device_proc) = {
            let cname = CString::new("/system/lib64/libvulkan.so").unwrap();
            let h = if _driver != 0 { _driver as *mut c_void } else { unsafe { libc::dlopen(cname.as_ptr(), libc::RTLD_NOW) } };
            log_fn(&format!("[vk-bridge] selected loader -> {:p}", h));
            if !h.is_null() {
                let gip_name = CString::new("vkGetInstanceProcAddr").unwrap();
                let gdp_name = CString::new("vkGetDeviceProcAddr").unwrap();
                let gip = unsafe { libc::dlsym(h, gip_name.as_ptr()) };
                let gdp = unsafe { libc::dlsym(h, gdp_name.as_ptr()) };
                let gip_fn = if !gip.is_null() {
                    Some(unsafe { core::mem::transmute::<*mut c_void, PfnGetInstanceProcAddr>(gip) })
                } else {
                    None
                };
                let gdp_fn = if !gdp.is_null() {
                    Some(unsafe { core::mem::transmute::<*mut c_void, PfnGetDeviceProcAddr>(gdp) })
                } else {
                    None
                };
                (h, gip_fn, gdp_fn)
            } else {
                (core::ptr::null_mut(), None, None)
            }
        };

        Self {
            #[cfg(unix)]
            lib_handle,
            #[cfg(unix)]
            real_get_instance_proc,
            #[cfg(unix)]
            real_get_device_proc,
            real_fns: RwLock::new(HashMap::new()),
            vk_slot_fns: (0..VK_SLOT_CAP).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>().into(),
            bind_fn: AtomicUsize::new(0),
            published_stubs: Mutex::new(HashSet::new()),
            jit,
            vk_instance: AtomicU64::new(0),
            pipeline_writer:Mutex::new(()),
            pipelines:Default::default(),pipeline_stats:Default::default(),
            vk_device: AtomicU64::new(0),
            bcn_compute: OnceLock::new(),
            bcn_init_lock: Mutex::new(false),
            storage_views: Mutex::new(HashMap::new()),
            active_swapchain: AtomicU64::new(0),
            swapchain_extent: AtomicU64::new(0),
            bound_compute_pipelines: Mutex::new(HashMap::new()),
            bound_compute_count: AtomicUsize::new(0),
            cap30: AtomicBool::new(false),
            target_ns: AtomicU64::new(FRAME_30_NS),
            display: Default::default(),
            profiling: AtomicBool::new(false),
            previous_present: Mutex::new(None),
            tiles: Mutex::new(TileDescriptors::default()),
            tile_calls: AtomicU64::new(0),
            tile_ns: AtomicU64::new(0),
            tile_hits: AtomicU64::new(0),
            presentation: AtomicU32::new(0),
            actual_mode: AtomicU32::new(u32::MAX),
            physical: AtomicU64::new(0),
            vk_mem_allocs: Mutex::new(HashMap::new()),
            vk_mem_total_bytes: AtomicU64::new(0),
            non_bcn_images: Mutex::new(HashMap::new()),
            vk_buffers: Mutex::new(HashMap::new()),
            vk_buffers_total_bytes: AtomicU64::new(0),
            present_count: AtomicU64::new(0),
            turbo: OnceLock::new(),
            fps_x10: AtomicU32::new(0),
            frame_ms_x10: AtomicU32::new(0),
            fps_tracker: Mutex::new(FpsTracker {
                window_start: Instant::now(),
                last_present: Instant::now(),
                window_frames: 0,
            }),
            prof_frames: AtomicU64::new(0),
            prof_fence_ns: AtomicU64::new(0),
            prof_fence_calls: AtomicU64::new(0),
            prof_acq_ns: AtomicU64::new(0),
            prof_submit_ns: AtomicU64::new(0),
            prof_submit_calls: AtomicU64::new(0),
            prof_present_ns: AtomicU64::new(0),
            prof_bcn_ns: AtomicU64::new(0),
            prof_bcn_calls: AtomicU64::new(0),
            vk_bridge,
            win32,
            log_fn,
        }
    }

    #[inline]
    fn rotating_set(comp: &BcnComputeState) -> u64 {
        let prefix = comp.desc_sets.len() / 16;
        let seq = comp.next_set.fetch_add(1, Ordering::Relaxed);
        comp.desc_sets[prefix + seq % (comp.desc_sets.len() - prefix)]
    }

    pub fn enable_cache(&self,path:std::path::PathBuf,sig:u64){self.pipelines.lock().config=Some((path,sig))}
    pub fn configure_perf(&self, fps: i32, profile: bool, present: i32) {
        self.target_ns.store(frame_period(fps).unwrap_or(FRAME_30_NS), Ordering::Relaxed);
        self.cap30.store(fps != 0, Ordering::Release);
        self.presentation.store(present.clamp(0,2) as u32, Ordering::Relaxed);
        self.profiling.store(profile, Ordering::Release);
    }

    pub fn active_mode(&self) -> &'static str {
        match self.actual_mode.load(Ordering::Acquire) {
            0 => "Immediate", 1 => "Mailbox", 2 => "FIFO", 3 => "FIFO Relaxed", _ => ""
        }
    }

    #[cfg(unix)]
    unsafe fn surface_options(&self, surface: u64) -> Option<(Vec<u32>,u32,u32)> {
        let phys = self.physical.load(Ordering::Acquire);
        if phys == 0 {return None;}
        let mut caps = [0u32; 16];
        let mut n = 0u32;
        let mut params = [phys,surface,caps.as_mut_ptr() as u64,0,0,0,0,0,0,0];
        if self.call_real("vkGetPhysicalDeviceSurfaceCapabilitiesKHR",&params)? as i32 != 0 {return None;}
        params[2]=&mut n as *mut _ as u64;
        let query = "vkGetPhysicalDeviceSurfacePresentModesKHR";
        if self.call_real(query,&params)? as i32 != 0 || n==0 || n>256 {return None;}
        let mut modes=vec![0u32;n as usize];
        params[3]=modes.as_mut_ptr() as u64;
        if self.call_real(query,&params)? as i32 != 0 {return None;}
        modes.truncate(n as usize);
        Some((modes,caps[0],caps[1]))
    }

    pub fn profiling(&self) -> bool { self.profiling.load(Ordering::Relaxed) }

    pub fn tile_stats(&self) -> (u64, u64, u64) {
        (self.tile_calls.swap(0, Ordering::Relaxed), self.tile_ns.swap(0, Ordering::Relaxed) / 1000,
         self.tile_hits.swap(0, Ordering::Relaxed))
    }

    #[inline]
    pub fn present_count(&self) -> u64 {
        self.present_count.load(Ordering::Relaxed)
    }

    /// Snapshots and resets per-window Vulkan GPU/CPU timing counters for background profiling.
    pub fn take_vk_perf_snapshot(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64, bool) {
        let adpf_on = {
            #[cfg(target_os = "android")]
            { adpf::is_active() }
            #[cfg(not(target_os = "android"))]
            { false }
        };
        (
            self.prof_frames.swap(0, Ordering::Relaxed),
            self.prof_fence_ns.swap(0, Ordering::Relaxed),
            self.prof_fence_calls.swap(0, Ordering::Relaxed),
            self.prof_acq_ns.swap(0, Ordering::Relaxed),
            self.prof_submit_ns.swap(0, Ordering::Relaxed),
            self.prof_submit_calls.swap(0, Ordering::Relaxed),
            self.prof_present_ns.swap(0, Ordering::Relaxed),
            self.prof_bcn_ns.swap(0, Ordering::Relaxed),
            self.prof_bcn_calls.swap(0, Ordering::Relaxed),
            adpf_on,
        )
    }

    /// Returns `(width, height)` of the currently active Vulkan swapchain, or `(0, 0)` if none.
    #[inline]
    pub fn swapchain_extent(&self) -> (u32, u32) {
        let packed = self.swapchain_extent.load(Ordering::Acquire);
        ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
    }

    /// Returns `(rolling_fps, avg_frame_ms, total_presents)` for HUD & watchdog diagnostics.
    #[inline]
    pub fn perf_stats(&self) -> (f32, f32, u64) {
        (
            self.fps_x10.load(Ordering::Relaxed) as f32 / 10.0,
            self.frame_ms_x10.load(Ordering::Relaxed) as f32 / 10.0,
            self.present_count.load(Ordering::Relaxed),
        )
    }

    #[cfg(target_os = "android")]
    unsafe fn create_bcn_pipeline(&self, dev: u64, pipe_layout: u64, spv: &[u8], tag: &str) -> u64 {
        if spv.len() < 16 {
            return 0;
        }
        let mut words = Vec::with_capacity(spv.len() / 4);
        for chunk in spv.chunks_exact(4) {
            words.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        let sm_ci = VkShaderModuleCreateInfo {
            s_type: 16,
            _pad0: 0,
            p_next: 0,
            flags: 0,
            _pad1: 0,
            code_size: words.len() * 4,
            p_code: words.as_ptr(),
        };
        let mut shader_module = 0u64;
        let a = [dev, &sm_ci as *const _ as u64, 0, &mut shader_module as *mut u64 as u64, 0, 0, 0, 0, 0, 0];
        let rc = self.call_real("vkCreateShaderModule", &a).unwrap_or(u64::MAX) as i32;
        if rc != 0 || shader_module == 0 {
            (self.log_fn)(&format!("[vk-bcn] WARN: vkCreateShaderModule({}) rc={}", tag, rc));
            return 0;
        }
        let entry = CString::new("main").unwrap();
        let cp_ci = VkComputePipelineCreateInfo {
            s_type: 29,
            _pad0: 0,
            p_next: 0,
            flags: 0,
            _pad1: 0,
            stage: VkPipelineShaderStageCreateInfo {
                s_type: 18,
                _pad0: 0,
                p_next: 0,
                flags: 0,
                stage: 0x20,
                module: shader_module,
                p_name: entry.as_ptr(),
                p_specialization_info: 0,
            },
            layout: pipe_layout,
            base_pipeline_handle: 0,
            base_pipeline_index: -1,
            _pad2: 0,
        };
        let mut pipeline = 0u64;
        let pa = [dev, 0, 1, &cp_ci as *const _ as u64, 0, &mut pipeline as *mut u64 as u64, 0, 0, 0, 0];
        let rc = self.create_pipelines("vkCreateComputePipelines", &pa).unwrap_or(u64::MAX) as i32;
        if rc != 0 || pipeline == 0 {
            (self.log_fn)(&format!("[vk-bcn] WARN: vkCreateComputePipelines({}) rc={}", tag, rc));
            return 0;
        }
        pipeline
    }

    #[inline]
    fn max_reported_vram_bytes(&self) -> u64 {
        if self.vk_bridge.low_vram_mode_enabled() {
            MAX_REPORTED_VRAM_LOW_BYTES
        } else {
            MAX_REPORTED_VRAM_HIGH_BYTES
        }
    }

    #[cfg(unix)]
    #[inline]
    fn get_or_init_bcn_compute(&self) -> Option<&Arc<BcnComputeState>> {
        if let Some(st) = self.bcn_compute.get() {
            return Some(st);
        }
        let mut attempted = self.bcn_init_lock.lock();
        if let Some(st) = self.bcn_compute.get() {
            return Some(st);
        }
        if *attempted {
            return None;
        }
        *attempted = true;

        #[cfg(not(target_os = "android"))]
        {
            return None;
        }

        #[cfg(target_os = "android")]
        unsafe {
            let dev = self.vk_device.load(Ordering::Acquire);
            if dev == 0 || BCN_DECOMPRESS_SPV.len() < 16 {
                return None;
            }

            let bindings = [
                VkDescriptorSetLayoutBinding {
                    binding: 0,
                    descriptor_type: 7, // VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                    descriptor_count: 1,
                    stage_flags: 0x20, // VK_SHADER_STAGE_COMPUTE_BIT
                    p_immutable_samplers: 0,
                },
                VkDescriptorSetLayoutBinding {
                    binding: 1,
                    descriptor_type: 3, // VK_DESCRIPTOR_TYPE_STORAGE_IMAGE
                    descriptor_count: 1,
                    stage_flags: 0x20,
                    p_immutable_samplers: 0,
                },
            ];
            let dsl_ci = VkDescriptorSetLayoutCreateInfo {
                s_type: 32,
                _pad0: 0,
                p_next: 0,
                flags: 0,
                binding_count: 2,
                p_bindings: bindings.as_ptr(),
            };
            let mut ds_layout = 0u64;
            let mut a = [dev, &dsl_ci as *const _ as u64, 0, &mut ds_layout as *mut u64 as u64, 0, 0, 0, 0, 0, 0];
            let rc = self.call_real("vkCreateDescriptorSetLayout", &a)? as i32;
            if rc != 0 || ds_layout == 0 {
                (self.log_fn)(&format!("[vk-bcn] ERROR: vkCreateDescriptorSetLayout rc={}", rc));
                return None;
            }

            let pc_range = VkPushConstantRange {
                stage_flags: 0x20,
                offset: 0,
                size: core::mem::size_of::<BcnPushConstants>() as u32,
            };
            let pl_ci = VkPipelineLayoutCreateInfo {
                s_type: 30,
                _pad0: 0,
                p_next: 0,
                flags: 0,
                set_layout_count: 1,
                p_set_layouts: &ds_layout as *const u64,
                push_constant_range_count: 1,
                _pad1: 0,
                p_push_constant_ranges: &pc_range as *const _,
            };
            let mut pipe_layout = 0u64;
            a = [dev, &pl_ci as *const _ as u64, 0, &mut pipe_layout as *mut u64 as u64, 0, 0, 0, 0, 0, 0];
            let rc = self.call_real("vkCreatePipelineLayout", &a)? as i32;
            if rc != 0 || pipe_layout == 0 {
                (self.log_fn)(&format!("[vk-bcn] ERROR: vkCreatePipelineLayout rc={}", rc));
                return None;
            }

            let pipeline_rgba8 = self.create_bcn_pipeline(dev, pipe_layout, BCN_DECOMPRESS_SPV, "rgba8");
            if pipeline_rgba8 == 0 {
                return None;
            }
            let pipeline_bc6h = self.create_bcn_pipeline(dev, pipe_layout, BCN_BC6H_SPV, "bc6h");
            let (pipeline_r8, pipeline_rg8) = if self.vk_bridge.ext_storage_formats_enabled() {
                (
                    self.create_bcn_pipeline(dev, pipe_layout, BCN_R8_SPV, "r8"),
                    self.create_bcn_pipeline(dev, pipe_layout, BCN_RG8_SPV, "rg8"),
                )
            } else {
                (0, 0)
            };

            let mut desc_pool = 0u64;
            let mut desc_sets: Vec<u64> = Vec::new();
            let mut ring_size = 0usize;
            for &candidate in &[BCN_DESC_RING, 16384, 8192] {
                let pool_sizes = [
                    VkDescriptorPoolSize { ty: 7, descriptor_count: candidate as u32 },
                    VkDescriptorPoolSize { ty: 3, descriptor_count: candidate as u32 },
                ];
                let dp_ci = VkDescriptorPoolCreateInfo {
                    s_type: 33,
                    _pad0: 0,
                    p_next: 0,
                    flags: 0,
                    max_sets: candidate as u32,
                    pool_size_count: 2,
                    _pad1: 0,
                    p_pool_sizes: pool_sizes.as_ptr(),
                };
                let mut pool_try = 0u64;
                a = [dev, &dp_ci as *const _ as u64, 0, &mut pool_try as *mut u64 as u64, 0, 0, 0, 0, 0, 0];
                let rc = self.call_real("vkCreateDescriptorPool", &a)? as i32;
                if rc != 0 || pool_try == 0 {
                    (self.log_fn)(&format!("[vk-bcn] WARN: vkCreateDescriptorPool({}) rc={}", candidate, rc));
                    continue;
                }
                let layouts = vec![ds_layout; candidate];
                let mut sets_try = vec![0u64; candidate];
                let alloc_i = VkDescriptorSetAllocateInfo {
                    s_type: 34,
                    _pad0: 0,
                    p_next: 0,
                    descriptor_pool: pool_try,
                    descriptor_set_count: candidate as u32,
                    _pad1: 0,
                    p_set_layouts: layouts.as_ptr(),
                };
                a = [dev, &alloc_i as *const _ as u64, sets_try.as_mut_ptr() as u64, 0, 0, 0, 0, 0, 0, 0];
                let rc2 = self.call_real("vkAllocateDescriptorSets", &a)? as i32;
                if rc2 == 0 {
                    desc_pool = pool_try;
                    desc_sets = sets_try;
                    ring_size = candidate;
                    break;
                }
                (self.log_fn)(&format!("[vk-bcn] WARN: vkAllocateDescriptorSets({}) rc={}", candidate, rc2));
                let da = [dev, pool_try, 0, 0, 0, 0, 0, 0, 0, 0];
                let _ = self.call_real("vkDestroyDescriptorPool", &da);
            }
            if desc_pool == 0 || desc_sets.is_empty() {
                (self.log_fn)("[vk-bcn] ERROR: failed to allocate BCn descriptor ring");
                return None;
            }

            let fn_update_desc: PfnGeneric10 = core::mem::transmute(self.lookup_real("vkUpdateDescriptorSets")?);
            let fn_pipeline_barrier: PfnGeneric10 = core::mem::transmute(self.lookup_real("vkCmdPipelineBarrier")?);
            let fn_bind_pipeline: PfnGeneric10 = core::mem::transmute(self.lookup_real("vkCmdBindPipeline")?);
            let fn_bind_desc_sets: PfnGeneric10 = core::mem::transmute(self.lookup_real("vkCmdBindDescriptorSets")?);
            let fn_push_constants: PfnGeneric10 = core::mem::transmute(self.lookup_real("vkCmdPushConstants")?);
            let fn_dispatch: PfnGeneric10 = core::mem::transmute(self.lookup_real("vkCmdDispatch")?);

            (self.log_fn)(&format!(
                "[vk-bcn] *** Vulkan Compute Pipelines READY (rgba8=0x{:X} r8=0x{:X} rg8=0x{:X} bc6h=0x{:X}, {} ring sets) ***",
                pipeline_rgba8, pipeline_r8, pipeline_rg8, pipeline_bc6h, ring_size
            ));
            let state = Arc::new(BcnComputeState {
                device: dev,
                ds_layout,
                pipe_layout,
                pipeline_rgba8,
                pipeline_r8,
                pipeline_rg8,
                pipeline_bc6h,
                desc_pool,
                desc_sets,
                next_set: AtomicUsize::new(0),
                fn_update_desc,
                fn_pipeline_barrier,
                fn_bind_pipeline,
                fn_bind_desc_sets,
                fn_push_constants,
                fn_dispatch,
            });
            let _ = self.bcn_compute.set(state);
            self.bcn_compute.get()
        }
    }

    #[cfg(unix)]
    unsafe fn get_or_create_storage_view(
        &self,
        dev: u64,
        img: u64,
        storage_fmt: i32,
        mip: u32,
        layer: u32,
    ) -> Option<u64> {
        {
            let map = self.storage_views.lock();
            if let Some(list) = map.get(&img) {
                for &(m, l, v) in list {
                    if m == mip && l == layer {
                        return Some(v);
                    }
                }
            }
        }
        let ci = VkImageViewCreateInfo {
            s_type: 15,
            _pad0: 0,
            p_next: 0,
            flags: 0,
            _pad1: 0,
            image: img,
            view_type: 1, // VK_IMAGE_VIEW_TYPE_2D
            format: storage_fmt,
            components: [0, 0, 0, 0],
            aspect_mask: 1, // COLOR
            base_mip_level: mip,
            level_count: 1,
            base_array_layer: layer,
            layer_count: 1,
            _pad2: 0,
        };
        let mut view = 0u64;
        let a = [dev, &ci as *const _ as u64, 0, &mut view as *mut u64 as u64, 0, 0, 0, 0, 0, 0];
        let rc = self.call_real("vkCreateImageView", &a)? as i32;
        if rc == 0 && view != 0 {
            self.storage_views
                .lock()
                .entry(img)
                .or_default()
                .push((mip, layer, view));
            Some(view)
        } else {
            None
        }
    }

    #[cfg(unix)]
    fn lookup_real(&self, name: &str) -> Option<usize> {
        if let Some(&p) = self.real_fns.read().get(name) {
            if p != 0 {
                return Some(p);
            }
        }
        let cname = CString::new(name).ok()?;
        let mut ptr: *const c_void = core::ptr::null();
        let dev = self.vk_device.load(Ordering::Acquire);
        if dev != 0 {
            if let Some(gdp) = self.real_get_device_proc {
                ptr = unsafe { gdp(dev, cname.as_ptr()) };
            }
        }
        if ptr.is_null() {
            let inst = self.vk_instance.load(Ordering::Acquire);
            if let Some(gip) = self.real_get_instance_proc {
                ptr = unsafe { gip(inst, cname.as_ptr()) };
            }
        }
        if ptr.is_null() && !self.lib_handle.is_null() {
            ptr = unsafe { libc::dlsym(self.lib_handle, cname.as_ptr()) };
        }
        if !ptr.is_null() {
            let addr = ptr as usize;
            self.real_fns.write().insert(name.to_string(), addr);
            Some(addr)
        } else {
            None
        }
    }

    #[cfg(unix)]
    unsafe fn call_real(&self, name: &str, a: &[u64; 10]) -> Option<u64> {
        let addr = self.lookup_real(name)?;
        let f: PfnGeneric10 = core::mem::transmute(addr);
        Some(f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]))
    }

    #[cfg(unix)]
    #[inline]
    unsafe fn call_real_slot(&self, slot_id: u32, name: &str, a: &[u64; 10]) -> Option<u64> {
        let idx = slot_id as usize;
        if idx < self.vk_slot_fns.len() {
            let cached = self.vk_slot_fns[idx].load(Ordering::Acquire);
            if cached != 0 {
                let f: PfnGeneric10 = core::mem::transmute(cached);
                return Some(f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]));
            }
            let addr = self.lookup_real(name)?;
            self.vk_slot_fns[idx].store(addr, Ordering::Release);
            let f: PfnGeneric10 = core::mem::transmute(addr);
            return Some(f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]));
        }
        self.call_real(name, a)
    }

    fn track_bind(&self, cmd:u64,point:u32,pipeline:u64){
        if point==1 && self.bound_compute_pipelines.lock().insert(cmd,pipeline).is_none(){
            self.bound_compute_count.fetch_add(1,Ordering::Relaxed);
        }
    }

    // The bridge is Arc-owned throughout guest execution. Retain the compute
    // binding for BCn restoration while avoiding the full host dispatcher on draws.
    #[cfg(all(unix,target_arch="aarch64"))]
    unsafe extern "C" fn bind_fast(this:*const Self,ctx:*mut GuestContext)->u64 {
        let this=&*this;
        let regs=&(*ctx).regs;
        let (cmd,point,pipeline)=(regs[1],regs[2] as u32,regs[8]);
        this.track_bind(cmd,point,pipeline);
        let call:unsafe extern "C" fn(u64,u32,u64)=core::mem::transmute(this.bind_fn.load(Ordering::Acquire));
        call(cmd,point,pipeline);
        0
    }
    #[cfg(unix)]
    fn bind_vk_slot_and_maybe_publish_l1(&self, pname: &str, real_ptr: usize) -> u64 {
        let va = self.win32.resolve_or_register("vulkan-1.dll", &ImportSymbol::Name(pname.to_string()));
        if va >= HOST_TRAMPOLINE_BASE {
            let slot_id = ((va - HOST_TRAMPOLINE_BASE) / HOST_TRAMPOLINE_STRIDE) as usize;
            if slot_id < self.vk_slot_fns.len() {
                self.vk_slot_fns[slot_id].store(real_ptr, Ordering::Release);
                #[cfg(target_arch="aarch64")]
                if pname=="vkCmdBindPipeline" && real_ptr!=0 && self.turbo.get().is_some() {
                    self.bind_fn.store(real_ptr,Ordering::Release);
                    let mut published=self.published_stubs.lock();
                    if !published.contains(&va) {
                        let stub=crate::emit_aarch64_win32_l1_stub(self as *const _ as u64,Self::bind_fast as *const () as u64);
                        if self.jit.register_native_stub(va,&stub).is_ok(){published.insert(va);}
                    }
                }
                #[cfg(target_arch = "aarch64")]
                if is_passthrough_vulkan_fn(pname) {
                    let mut pub_set = self.published_stubs.lock();
                    if pub_set.insert(va) {
                        let slot_addr = (&self.vk_slot_fns[slot_id] as *const AtomicUsize) as u64;
                        let stub = emit_aarch64_vk_passthrough_stub(slot_addr);
                        let _ = self.jit.register_native_stub(va, &stub);
                    }
                }
            }
        }
        va
    }

    pub fn dispatch(&self, slot_id: u32, fn_name: &str, ctx: &mut GuestContext) -> Option<u64> {
        #[cfg(not(unix))]
        {
            let _ = (slot_id, fn_name, ctx);
            return None;
        }

        #[cfg(unix)]
        {
            let a = extract_win64_args(ctx);
            match fn_name {
                "vkGetInstanceProcAddr" => {
                    let instance = a[0];
                    let name_ptr = a[1] as *const c_char;
                    if name_ptr.is_null() {
                        return Some(0);
                    }
                    let pname = unsafe { CStr::from_ptr(name_ptr).to_string_lossy().into_owned() };
                    // Synthetic Win32 surface extensions implemented via Android ANativeWindow
                    if pname == "vkCreateWin32SurfaceKHR"
                        || pname == "vkGetPhysicalDeviceWin32PresentationSupportKHR"
                    {
                        (self.log_fn)(&format!("[vk-bridge] vkGetInstanceProcAddr('{}') -> HLE", pname));
                        return Some(self.win32.resolve_or_register("vulkan-1.dll", &ImportSymbol::Name(pname)));
                    }
                    let cname = CString::new(pname.as_str()).ok()?;
                    let mut real_p: *const c_void = core::ptr::null();
                    if let Some(gip) = self.real_get_instance_proc {
                        real_p = unsafe { gip(instance, cname.as_ptr()) };
                    }
                    if real_p.is_null() && instance == 0 && !self.lib_handle.is_null() {
                        real_p = unsafe { libc::dlsym(self.lib_handle, cname.as_ptr()) };
                    }
                    if real_p.is_null() {
                        return Some(0);
                    }
                    self.real_fns.write().insert(pname.clone(), real_p as usize);
                    Some(self.bind_vk_slot_and_maybe_publish_l1(&pname, real_p as usize))
                }

                "vkGetDeviceProcAddr" => {
                    let device = a[0];
                    let name_ptr = a[1] as *const c_char;
                    if name_ptr.is_null() {
                        return Some(0);
                    }
                    let pname = unsafe { CStr::from_ptr(name_ptr).to_string_lossy().into_owned() };
                    let cname = CString::new(pname.as_str()).ok()?;
                    let mut real_p: *const c_void = core::ptr::null();
                    if let Some(gdp) = self.real_get_device_proc {
                        real_p = unsafe { gdp(device, cname.as_ptr()) };
                    }
                    if real_p.is_null() {
                        return Some(0);
                    }
                    self.real_fns.write().insert(pname.clone(), real_p as usize);
                    Some(self.bind_vk_slot_and_maybe_publish_l1(&pname, real_p as usize))
                }

                "vkEnumerateInstanceExtensionProperties" => {
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    // Rewrite VK_KHR_android_surface -> VK_KHR_win32_surface so Unity Windows recognizes it!
                    if (res as i32) >= 0 && a[1] != 0 && a[2] != 0 {
                        let count = unsafe { *(a[1] as *const u32) as usize };
                        let props = a[2] as *mut VkExtensionProperties;
                        for i in 0..count {
                            let p = unsafe { &mut *props.add(i) };
                            if p.extension_name.starts_with(b"VK_KHR_android_surface\0") {
                                p.extension_name.fill(0);
                                let win_ext = b"VK_KHR_win32_surface";
                                p.extension_name[..win_ext.len()].copy_from_slice(win_ext);
                                (self.log_fn)("[vk-bridge] Rewrote VK_KHR_android_surface -> VK_KHR_win32_surface in ext list");
                            }
                        }
                    }
                    Some(res)
                }

                "vkCreateInstance" => {
                    let p_ci = a[0];
                    if p_ci == 0 {
                        return Some((-1i32) as u32 as u64);
                    }
                    // Clone 64-byte VkInstanceCreateInfo and rewrite VK_KHR_win32_surface -> VK_KHR_android_surface
                    let mut ci = [0u8; 64];
                    unsafe { core::ptr::copy_nonoverlapping(p_ci as *const u8, ci.as_mut_ptr(), 64) };
                    let ext_count = u32::from_le_bytes(ci[48..52].try_into().unwrap()) as usize;
                    let ext_ptr = u64::from_le_bytes(ci[56..64].try_into().unwrap()) as *const *const c_char;
                    let mut owned_exts: Vec<CString> = Vec::with_capacity(ext_count);
                    let mut ptrs: Vec<*const c_char> = Vec::with_capacity(ext_count);
                    for i in 0..ext_count {
                        let ep = unsafe { *ext_ptr.add(i) };
                        if !ep.is_null() {
                            let s = unsafe { CStr::from_ptr(ep).to_string_lossy().into_owned() };
                            let mapped = if s == "VK_KHR_win32_surface" {
                                "VK_KHR_android_surface".to_string()
                            } else {
                                s
                            };
                            (self.log_fn)(&format!("[vk-bridge] vkCreateInstance ext: {}", mapped));
                            if let Ok(cs) = CString::new(mapped) {
                                ptrs.push(cs.as_ptr());
                                owned_exts.push(cs);
                            }
                        }
                    }
                    // Clear any Windows-only validation layers
                    ci[32..36].copy_from_slice(&0u32.to_le_bytes());
                    ci[40..48].copy_from_slice(&0u64.to_le_bytes());
                    ci[48..52].copy_from_slice(&(ptrs.len() as u32).to_le_bytes());
                    ci[56..64].copy_from_slice(&(ptrs.as_ptr() as u64).to_le_bytes());

                    let mut call_a = a;
                    call_a[0] = ci.as_ptr() as u64;
                    let res = unsafe { self.call_real("vkCreateInstance", &call_a)? };
                    let inst = if a[2] != 0 { unsafe { *(a[2] as *const u64) } } else { 0 };
                    if (res as i32) == 0 && inst != 0 {
                        self.vk_instance.store(inst, Ordering::Release);
                    }
                    (self.log_fn)(&format!("[vk-bridge] vkCreateInstance -> rc={} instance=0x{:X}", res as i32, inst));
                    drop(owned_exts);
                    Some(res)
                }

                "vkCreateWin32SurfaceKHR" => {
                    let instance = a[0];
                    let p_alloc = a[2];
                    let p_surface = a[3];
                    // Wait briefly if Android UI thread hasn't delivered SurfaceHolder yet
                    let mut win = *self.vk_bridge.native_window_ptr.lock();
                    for _ in 0..300 {
                        if win != 0 {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        win = *self.vk_bridge.native_window_ptr.lock();
                    }
                    if win == 0 {
                        (self.log_fn)("[vk-bridge] ERROR: ANativeWindow is NULL during vkCreateWin32SurfaceKHR");
                        return Some((-13i32) as u32 as u64); // VK_ERROR_UNKNOWN
                    }
                    let android_ci = VkAndroidSurfaceCreateInfoKHR {
                        s_type: 1000008000, // VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR
                        _pad0: 0,
                        p_next: 0,
                        flags: 0,
                        _pad1: 0,
                        window: win,
                    };
                    let mut call_a = [0u64; 10];
                    call_a[0] = instance;
                    call_a[1] = &android_ci as *const _ as u64;
                    call_a[2] = p_alloc;
                    call_a[3] = p_surface;
                    let res = unsafe { self.call_real("vkCreateAndroidSurfaceKHR", &call_a)? };
                    let surf = if p_surface != 0 { unsafe { *(p_surface as *const u64) } } else { 0 };
                    (self.log_fn)(&format!(
                        "[vk-bridge] vkCreateWin32SurfaceKHR -> vkCreateAndroidSurfaceKHR(win=0x{:X}) rc={} surf=0x{:X}",
                        win, res as i32, surf
                    ));
                    Some(res)
                }

                "vkGetPhysicalDeviceWin32PresentationSupportKHR" => Some(1), // VK_TRUE

                "vkGetPhysicalDeviceFeatures" => {
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if a[1] != 0 {
                        // Spoof textureCompressionBC (VkPhysicalDeviceFeatures field #22 -> byte offset 88)
                        unsafe { *((a[1] + 88) as *mut u32) = 1 };
                    }
                    Some(res)
                }

                "vkGetPhysicalDeviceFeatures2" | "vkGetPhysicalDeviceFeatures2KHR" => {
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if a[1] != 0 {
                        // VkPhysicalDeviceFeatures2: features starts at +16 -> textureCompressionBC at +104
                        unsafe { *((a[1] + 104) as *mut u32) = 1 };
                    }
                    Some(res)
                }

                "vkGetPhysicalDeviceFormatProperties" => {
                    let fmt = a[1] as i32;
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if a[2] != 0 {
                        if let Some(bits) = self.vk_bridge.spoofed_bcn_optimal_tiling_features(fmt) {
                            unsafe {
                                *(a[2] as *mut u32) |= bits;       // linearTilingFeatures
                                *((a[2] + 4) as *mut u32) |= bits; // optimalTilingFeatures
                            }
                        }
                    }
                    Some(res)
                }

                "vkGetPhysicalDeviceFormatProperties2" | "vkGetPhysicalDeviceFormatProperties2KHR" => {
                    let fmt = a[1] as i32;
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if a[2] != 0 {
                        if let Some(bits) = self.vk_bridge.spoofed_bcn_optimal_tiling_features(fmt) {
                            unsafe {
                                *((a[2] + 16) as *mut u32) |= bits;
                                *((a[2] + 20) as *mut u32) |= bits;
                            }
                        }
                    }
                    Some(res)
                }

                "vkGetPhysicalDeviceMemoryProperties" => {
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if a[1] != 0 {
                        let cap = self.max_reported_vram_bytes();
                        // VkPhysicalDeviceMemoryProperties: memoryHeapCount @ +260, memoryHeaps[16] @ +264 (stride 16: size u64, flags u32)
                        unsafe {
                            let heap_cnt = (*((a[1] + 260) as *const u32) as usize).min(16);
                            for i in 0..heap_cnt {
                                let sz_ptr = (a[1] + 264 + (i * 16) as u64) as *mut u64;
                                if *sz_ptr > cap {
                                    *sz_ptr = cap;
                                }
                            }
                        }
                    }
                    Some(res)
                }

                "vkGetPhysicalDeviceMemoryProperties2" | "vkGetPhysicalDeviceMemoryProperties2KHR" => {
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if a[1] != 0 {
                        let cap = self.max_reported_vram_bytes();
                        // VkPhysicalDeviceMemoryProperties2: memoryProperties starts at +16
                        unsafe {
                            let mp = a[1] + 16;
                            let heap_cnt = (*((mp + 260) as *const u32) as usize).min(16);
                            for i in 0..heap_cnt {
                                let sz_ptr = (mp + 264 + (i * 16) as u64) as *mut u64;
                                if *sz_ptr > cap {
                                    *sz_ptr = cap;
                                }
                            }
                            let mut p_next = *((a[1] + 8) as *const u64);
                            while p_next != 0 {
                                let stype = *(p_next as *const u32);
                                if stype == 1000237000 {
                                    // VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT
                                    for i in 0..heap_cnt {
                                        let bud_ptr = (p_next + 16 + (i * 8) as u64) as *mut u64;
                                        if *bud_ptr > cap {
                                            *bud_ptr = cap;
                                        }
                                    }
                                }
                                p_next = *((p_next + 8) as *const u64);
                            }
                        }
                    }
                    Some(res)
                }

                "vkGetPhysicalDeviceImageFormatProperties" => {
                    let mut call_a = a;
                    let compact = self.vk_bridge.ext_storage_formats_enabled();
                    if let Some(remap) = remap_bcn_format_ex(a[1] as i32, compact) {
                        call_a[1] = remap.mali_image_format as u32 as u64;
                    }
                    unsafe { self.call_real(fn_name, &call_a) }
                }

                "vkCreateDevice" => {
                    let phys_dev = a[0];
                    let p_ci = a[1];
                    if p_ci == 0 {
                        return Some((-1i32) as u32 as u64);
                    }
                    let mut ci = [0u8; 72];
                    unsafe { core::ptr::copy_nonoverlapping(p_ci as *const u8, ci.as_mut_ptr(), 72) };

                    // Probe real Mali-G720 support for shaderStorageImageExtendedFormats + R8/RG8 STORAGE_IMAGE
                    let mut enable_ext_storage = false;
                    let mut hw_feats = [0u32; 55];
                    let f_args = [phys_dev, hw_feats.as_mut_ptr() as u64, 0, 0, 0, 0, 0, 0, 0, 0];
                    if unsafe { self.call_real("vkGetPhysicalDeviceFeatures", &f_args) }.is_some()
                        && hw_feats[29] != 0
                    {
                        let mut fp_r8 = [0u32; 3];
                        let mut fp_rg8 = [0u32; 3];
                        let a_r8 = [phys_dev, 9, fp_r8.as_mut_ptr() as u64, 0, 0, 0, 0, 0, 0, 0];
                        let a_rg8 = [phys_dev, 16, fp_rg8.as_mut_ptr() as u64, 0, 0, 0, 0, 0, 0, 0];
                        let ok1 = unsafe { self.call_real("vkGetPhysicalDeviceFormatProperties", &a_r8) }.is_some();
                        let ok2 = unsafe { self.call_real("vkGetPhysicalDeviceFormatProperties", &a_rg8) }.is_some();
                        if ok1 && ok2 && (fp_r8[1] & 0x02) != 0 && (fp_rg8[1] & 0x02) != 0 {
                            enable_ext_storage = true;
                        }
                    }

                    // Strip spoofed textureCompressionBC and enable shaderStorageImageExtendedFormats when supported
                    let mut feats_copy = [0u8; 220];
                    let p_feats = u64::from_le_bytes(ci[64..72].try_into().unwrap());
                    let mut has_f2_chain = false;
                    let mut saved_f2_bc: Option<(u64, u32)> = None;
                    let mut saved_f2_ext: Option<(u64, u32)> = None;
                    let mut p_next = u64::from_le_bytes(ci[8..16].try_into().unwrap());
                    while p_next != 0 {
                        let stype = unsafe { *(p_next as *const u32) };
                        if stype == 1000059000 {
                            has_f2_chain = true;
                            let old_bc = unsafe { *((p_next + 104) as *const u32) };
                            unsafe { *((p_next + 104) as *mut u32) = 0 };
                            saved_f2_bc = Some((p_next + 104, old_bc));
                            if enable_ext_storage {
                                let old_ext = unsafe { *((p_next + 132) as *const u32) };
                                unsafe { *((p_next + 132) as *mut u32) = 1 };
                                saved_f2_ext = Some((p_next + 132, old_ext));
                            }
                            break;
                        }
                        p_next = unsafe { *((p_next + 8) as *const u64) };
                    }
                    if p_feats != 0 {
                        unsafe { core::ptr::copy_nonoverlapping(p_feats as *const u8, feats_copy.as_mut_ptr(), 220) };
                        feats_copy[88..92].copy_from_slice(&0u32.to_le_bytes()); // textureCompressionBC = VK_FALSE
                        if enable_ext_storage {
                            feats_copy[116..120].copy_from_slice(&1u32.to_le_bytes()); // shaderStorageImageExtendedFormats = VK_TRUE
                        }
                        ci[64..72].copy_from_slice(&(feats_copy.as_ptr() as u64).to_le_bytes());
                    } else if !has_f2_chain && enable_ext_storage {
                        feats_copy[116..120].copy_from_slice(&1u32.to_le_bytes());
                        ci[64..72].copy_from_slice(&(feats_copy.as_ptr() as u64).to_le_bytes());
                    }

                    let mut call_a = a;
                    let original = ci;
                    let mut names = Vec::new();
                    let mut dt_status = if self.cap30.load(Ordering::Relaxed) {
                        unsafe { display::request(self, phys_dev, &mut ci, &mut names) }
                    } else {
                        display::RequestStatus::Unavailable
                    };
                    call_a[1] = ci.as_ptr() as u64;
                    let mut res = unsafe { self.call_real("vkCreateDevice", &call_a)? };
                    if dt_status == display::RequestStatus::Added && res as i32 == -7 {
                        dt_status = display::RequestStatus::Unavailable;
                        call_a[1] = original.as_ptr() as u64;
                        res = unsafe { self.call_real("vkCreateDevice", &call_a)? };
                    }
                    if let Some((addr, old)) = saved_f2_bc {
                        unsafe { *(addr as *mut u32) = old };
                    }
                    if let Some((addr, old)) = saved_f2_ext {
                        unsafe { *(addr as *mut u32) = old };
                    }
                    let dev = if a[3] != 0 { unsafe { *(a[3] as *const u64) } } else { 0 };
                    if (res as i32) == 0 && dev != 0 {
                        self.physical.store(phys_dev, Ordering::Release);
                        self.vk_device.store(dev, Ordering::Release);
                        if dt_status != display::RequestStatus::Unavailable {
                            unsafe { self.display.lock().bind(dev, self.real_get_device_proc) };
                            (self.log_fn)(&format!("[display8] bound VK_GOOGLE_display_timing ({:?})", dt_status));
                        } else {
                            self.display.lock().reset();
                        }
                        self.vk_bridge.set_ext_storage_formats(enable_ext_storage);
                        unsafe{self.start_cache(a[0],dev)}
                        #[cfg(target_os = "android")]
                        {
                            let ready = self.get_or_init_bcn_compute();
                            if ready.is_none_or(|c| c.pipeline_bc6h == 0) {
                                (self.log_fn)("[vk-bcn] required pipelines unavailable");
                                unsafe { self.call_real("vkDestroyDevice",&[dev,a[2],0,0,0,0,0,0,0,0]); *(a[3] as *mut u64)=0; }
                                self.vk_device.store(0,Ordering::Release);
                                return Some((-3i32) as u32 as u64);
                            }
                            if ready.is_some_and(|c| c.pipeline_r8 == 0 || c.pipeline_rg8 == 0) {
                                self.vk_bridge.set_ext_storage_formats(false);
                            }
                        }
                    }
                    (self.log_fn)(&format!(
                        "[vk-bridge] vkCreateDevice -> rc={} device=0x{:X} (R8/RG8 compact BC4/BC5={})",
                        res as i32, dev, enable_ext_storage
                    ));
                    Some(res)
                }

                "vkCreateGraphicsPipelines"|"vkCreateComputePipelines"=>unsafe{self.create_pipelines(fn_name,&a)},
                "vkCreatePipelineCache"=>unsafe{
                    let res=self.call_real(fn_name,&a)?;
                    if res as i32==0 && a[3]!=0 {self.merge_cache(a[0],*(a[3] as *const u64),true,*((a[1]+16) as *const u32));}
                    Some(res)
                },
                "vkMergePipelineCaches"=>unsafe{
                    let _ownership=self.pipelines.lock();
                    self.call_real(fn_name,&a)
                },
                "vkDestroyPipelineCache"=>unsafe{
                    self.merge_cache(a[0],a[1],false,0);
                    self.call_real(fn_name,&a)
                },
                "vkDestroyDevice"=>unsafe{
                    self.display.lock().reset();
                    self.flush_cache(Some(a[0]));
                    self.call_real(fn_name,&a)
                },
                "vkAllocateMemory" => {
                    let res = unsafe { self.call_real(fn_name, &a)? };
                    if (res as i32) == 0 && a[1] != 0 && a[3] != 0 {
                        let sz = unsafe { *((a[1] + 16) as *const u64) };
                        let mem = unsafe { *(a[3] as *const u64) };
                        if mem != 0 && sz > 0 {
                            let prev = self.vk_mem_allocs.lock().insert(mem, sz).unwrap_or(0);
                            if sz >= prev {
                                self.vk_mem_total_bytes.fetch_add(sz - prev, Ordering::Relaxed);
                            } else {
                                self.vk_mem_total_bytes.fetch_sub(prev - sz, Ordering::Relaxed);
                            }
                        }
                    }
                    Some(res)
                }

                "vkFreeMemory" => {
                    let mem = a[1];
                    if mem != 0 {
                        if let Some(sz) = self.vk_mem_allocs.lock().remove(&mem) {
                            let _ = self.vk_mem_total_bytes.fetch_update(
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                                |cur| Some(cur.saturating_sub(sz)),
                            );
                        }
                    }
                    unsafe { self.call_real(fn_name, &a) }
                }

                "vkCreateBuffer" => {
                    // Add VK_BUFFER_USAGE_STORAGE_BUFFER_BIT (0x20) to any TRANSFER_SRC staging buffer
                    // so our Mali-G720 BC1-BC7 compute shader can read compressed blocks directly as an SSBO!
                    let p_ci = a[1];
                    let mut buf_sz = 0u64;
                    let mut ci = [0u8; 56];
                    let mut call_a = a;
                    if p_ci != 0 {
                        buf_sz = unsafe { *((p_ci + 24) as *const u64) };
                        let usage = unsafe { *((p_ci + 32) as *const u32) };
                        if (usage & 0x0000_0001) != 0 && (usage & 0x0000_0020) == 0 {
                            unsafe { core::ptr::copy_nonoverlapping(p_ci as *const u8, ci.as_mut_ptr(), 56) };
                            ci[32..36].copy_from_slice(&(usage | 0x0000_0020).to_le_bytes());
                            call_a[1] = ci.as_ptr() as u64;
                        }
                    }
                    let res = unsafe { self.call_real_slot(slot_id, fn_name, &call_a)? };
                    if (res as i32) == 0 && a[3] != 0 && buf_sz > 0 {
                        let buf_h = unsafe { *(a[3] as *const u64) };
                        if buf_h != 0 {
                            let prev = self.vk_buffers.lock().insert(buf_h, buf_sz).unwrap_or(0);
                            if buf_sz >= prev {
                                self.vk_buffers_total_bytes.fetch_add(buf_sz - prev, Ordering::Relaxed);
                            } else {
                                self.vk_buffers_total_bytes.fetch_sub(prev - buf_sz, Ordering::Relaxed);
                            }
                        }
                    }
                    Some(res)
                }

                "vkDestroyBuffer" => {
                    let buf_h = a[1];
                    if buf_h != 0 {
                        self.tiles.lock().entries.retain(|&(buf, _, _), _| buf != buf_h);
                        if let Some(sz) = self.vk_buffers.lock().remove(&buf_h) {
                            let _ = self.vk_buffers_total_bytes.fetch_update(
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                                |cur| Some(cur.saturating_sub(sz)),
                            );
                        }
                    }
                    unsafe { self.call_real_slot(slot_id, fn_name, &a) }
                }

                "vkCreateImage" => {
                    let p_ci = a[1];
                    if p_ci == 0 {
                        return unsafe { self.call_real(fn_name, &a) };
                    }
                    let req_fmt = unsafe { *((p_ci + 24) as *const i32) };
                    let (mali_fmt, extra_cflags, extra_uflags, remap_opt) =
                        self.vk_bridge.translate_image_create(req_fmt);
                    if let Some(remap) = remap_opt {
                        let mut ci = [0u8; 88];
                        unsafe { core::ptr::copy_nonoverlapping(p_ci as *const u8, ci.as_mut_ptr(), 88) };
                        let old_flags = u32::from_le_bytes(ci[16..20].try_into().unwrap());
                        let old_usage = u32::from_le_bytes(ci[56..60].try_into().unwrap());
                        let w = u32::from_le_bytes(ci[28..32].try_into().unwrap());
                        let h = u32::from_le_bytes(ci[32..36].try_into().unwrap());
                        let mips = u32::from_le_bytes(ci[40..44].try_into().unwrap());
                        let layers = u32::from_le_bytes(ci[44..48].try_into().unwrap());
                        let (scale_shift, actual_w, actual_h, actual_mips) =
                            compute_vram_scale_shift_for_kind_mode(
                                remap.kind,
                                w,
                                h,
                                mips,
                                remap.decoded_bytes_per_pixel,
                                self.vk_bridge.low_vram_mode_enabled(),
                            );

                        ci[16..20].copy_from_slice(&(old_flags | extra_cflags).to_le_bytes());
                        ci[24..28].copy_from_slice(&mali_fmt.to_le_bytes());
                        ci[28..32].copy_from_slice(&actual_w.to_le_bytes());
                        ci[32..36].copy_from_slice(&actual_h.to_le_bytes());
                        ci[40..44].copy_from_slice(&actual_mips.to_le_bytes());
                        ci[56..60].copy_from_slice(&(old_usage | extra_uflags).to_le_bytes());

                        let mut call_a = a;
                        call_a[1] = ci.as_ptr() as u64;
                        let res = unsafe { self.call_real(fn_name, &call_a)? };
                        if (res as i32) == 0 && a[3] != 0 {
                            let img = unsafe { *(a[3] as *const u64) };
                            static BCN_IMG_LOGS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                            let idx = BCN_IMG_LOGS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if idx < 25 {
                                (self.log_fn)(&format!(
                                    "[vk-bcn] Remapped VkImage #{}: {:?} (fmt={} -> {}) {}x{} -> {}x{} (shift={}, mips={}->{}, layers={})",
                                    idx + 1, remap.kind, req_fmt, mali_fmt, w, h, actual_w, actual_h, scale_shift, mips, actual_mips, layers
                                ));
                            }
                            self.vk_bridge.register_remapped_image(RemappedImageState {
                                handle: img,
                                remap,
                                width: w,
                                height: h,
                                mip_levels: mips,
                                array_layers: layers,
                                scale_shift,
                                actual_width: actual_w,
                                actual_height: actual_h,
                                actual_mip_levels: actual_mips,
                            });
                        }
                        Some(res)
                    } else {
                        let res = unsafe { self.call_real_slot(slot_id, fn_name, &a)? };
                        if (res as i32) == 0 && a[3] != 0 {
                            let img = unsafe { *(a[3] as *const u64) };
                            if img != 0 {
                                let w = unsafe { *((p_ci + 28) as *const u32) };
                                let h = unsafe { *((p_ci + 32) as *const u32) };
                                let mips = unsafe { *((p_ci + 40) as *const u32) }.max(1);
                                let layers = unsafe { *((p_ci + 44) as *const u32) }.max(1);
                                let bpp = non_bcn_format_bpp(req_fmt);
                                let base = (w as u64) * (h as u64) * (layers as u64) * bpp;
                                let est = if mips > 1 { base + base / 3 } else { base };
                                self.non_bcn_images.lock().insert(img, (w, h, req_fmt, est));
                            }
                        }
                        Some(res)
                    }
                }

                "vkCreateImageView" => {
                    let p_ci = a[1];
                    if p_ci != 0 {
                        let img = unsafe { *((p_ci + 24) as *const u64) };
                        let req_fmt = unsafe { *((p_ci + 36) as *const i32) };
                        let remapped = self.vk_bridge.lookup_remapped_image(img);
                        let compact = self.vk_bridge.ext_storage_formats_enabled();
                        let remap_opt = remapped.map(|s| s.remap).or_else(|| remap_bcn_format_ex(req_fmt, compact));
                        if let Some(remap) = remap_opt {
                            let mut ci = [0u8; 80];
                            unsafe { core::ptr::copy_nonoverlapping(p_ci as *const u8, ci.as_mut_ptr(), 80) };
                            ci[36..40].copy_from_slice(&remap.mali_image_format.to_le_bytes());
                            if let Some(st) = remapped {
                                let req_base = u32::from_le_bytes(ci[60..64].try_into().unwrap());
                                let req_levels = u32::from_le_bytes(ci[64..68].try_into().unwrap());
                                // Avoid double-downscaling when Unity texture streaming requests baseMipLevel > 0
                                // on an image that was already downscaled by `st.scale_shift`.
                                let adj_base = if st.scale_shift > 0 && (req_levels == u32::MAX || req_levels > 1) {
                                    req_base.saturating_sub(st.scale_shift)
                                } else {
                                    req_base
                                };
                                let base_mip = adj_base.min(st.actual_mip_levels.saturating_sub(1));
                                ci[60..64].copy_from_slice(&base_mip.to_le_bytes());
                                if req_levels != u32::MAX {
                                    let clamped = req_levels.min(st.actual_mip_levels.saturating_sub(base_mip)).max(1);
                                    ci[64..68].copy_from_slice(&clamped.to_le_bytes());
                                }
                            }
                            let mut call_a = a;
                            call_a[1] = ci.as_ptr() as u64;
                            return unsafe { self.call_real(fn_name, &call_a) };
                        }
                    }
                    unsafe { self.call_real(fn_name, &a) }
                }

                "vkDestroyImage" => {
                    let dev = a[0];
                    let img = a[1];
                    let was_bcn = self.vk_bridge.unregister_image(img);
                    if img != 0 {
                        if was_bcn {
                            // Drop cached bindings before Unity can recycle the handle.
                            if let Some(stale_views) = self.storage_views.lock().remove(&img) {
                                self.tiles.lock().entries.retain(|&(_, _, view), _|
                                    !stale_views.iter().any(|&(_, _, v)| v == view));
                                for (_, _, v) in stale_views {
                                    let da = [dev, v, 0, 0, 0, 0, 0, 0, 0, 0];
                                    let _ = unsafe { self.call_real("vkDestroyImageView", &da) };
                                }
                            }
                        } else {
                            self.non_bcn_images.lock().remove(&img);
                        }
                    }
                    unsafe { self.call_real_slot(slot_id, fn_name, &a) }
                }

                "vkCmdBindPipeline" => {
                    // Only track VK_PIPELINE_BIND_POINT_COMPUTE (1); graphics binds stay lock-free O(1).
                    self.track_bind(a[0],a[1] as u32,a[2]);
                    unsafe { self.call_real_slot(slot_id, fn_name, &a) }
                }

                "vkBeginCommandBuffer" | "vkResetCommandBuffer" => {
                    if self.bound_compute_count.load(Ordering::Relaxed) != 0 {
                        if self.bound_compute_pipelines.lock().remove(&a[0]).is_some() {
                            self.bound_compute_count.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    unsafe { self.call_real_slot(slot_id, fn_name, &a) }
                }

                "vkFreeCommandBuffers" => {
                    if self.bound_compute_count.load(Ordering::Relaxed) != 0 {
                        let count = a[2] as u32 as usize;
                        let p_cmds = a[3] as *const u64;
                        if count > 0 && !p_cmds.is_null() {
                            let mut map = self.bound_compute_pipelines.lock();
                            for i in 0..count {
                                let cmd = unsafe { *p_cmds.add(i) };
                                if map.remove(&cmd).is_some() {
                                    self.bound_compute_count.fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    unsafe { self.call_real(fn_name, &a) }
                }

                "vkCmdCopyImage" => {
                    let src_st = self.vk_bridge.lookup_remapped_image(a[1]);
                    let dst_st = self.vk_bridge.lookup_remapped_image(a[3]);
                    let region_count = (a[5] as u32) as usize;
                    let p_regions = a[6] as *const u8;
                    if region_count > 0 && !p_regions.is_null()
                        && (src_st.is_some() || dst_st.is_some())
                    {
                        let s_sh = src_st.map(|s| s.scale_shift).unwrap_or(0);
                        let d_sh = dst_st.map(|s| s.scale_shift).unwrap_or(0);
                        let e_sh = s_sh.max(d_sh);
                        let mut regs = Vec::with_capacity(region_count * 68);
                        let mut valid_regions = 0usize;
                        for r in 0..region_count {
                            let mut reg = [0u8; 68];
                            unsafe {
                                core::ptr::copy_nonoverlapping(p_regions.add(r * 68), reg.as_mut_ptr(), 68);
                            }
                            let src_mip = u32::from_le_bytes(reg[4..8].try_into().unwrap());
                            let dst_mip = u32::from_le_bytes(reg[32..36].try_into().unwrap());
                            if let Some(st) = src_st {
                                if src_mip >= st.actual_mip_levels {
                                    continue;
                                }
                            }
                            if let Some(st) = dst_st {
                                if dst_mip >= st.actual_mip_levels {
                                    continue;
                                }
                            }
                            let mut sx = i32::from_le_bytes(reg[16..20].try_into().unwrap());
                            let mut sy = i32::from_le_bytes(reg[20..24].try_into().unwrap());
                            let mut dx = i32::from_le_bytes(reg[44..48].try_into().unwrap());
                            let mut dy = i32::from_le_bytes(reg[48..52].try_into().unwrap());
                            let mut ew = u32::from_le_bytes(reg[56..60].try_into().unwrap());
                            let mut eh = u32::from_le_bytes(reg[60..64].try_into().unwrap());
                            if s_sh > 0 {
                                sx >>= s_sh;
                                sy >>= s_sh;
                            }
                            if d_sh > 0 {
                                dx >>= d_sh;
                                dy >>= d_sh;
                            }
                            if e_sh > 0 {
                                ew = (ew >> e_sh).max(1);
                                eh = (eh >> e_sh).max(1);
                            }
                            if let Some(st) = src_st {
                                let mw = (st.actual_width >> src_mip).max(1);
                                let mh = (st.actual_height >> src_mip).max(1);
                                sx = sx.clamp(0, mw.saturating_sub(1) as i32);
                                sy = sy.clamp(0, mh.saturating_sub(1) as i32);
                                ew = ew.min(mw.saturating_sub(sx as u32)).max(1);
                                eh = eh.min(mh.saturating_sub(sy as u32)).max(1);
                            }
                            if let Some(st) = dst_st {
                                let mw = (st.actual_width >> dst_mip).max(1);
                                let mh = (st.actual_height >> dst_mip).max(1);
                                dx = dx.clamp(0, mw.saturating_sub(1) as i32);
                                dy = dy.clamp(0, mh.saturating_sub(1) as i32);
                                ew = ew.min(mw.saturating_sub(dx as u32)).max(1);
                                eh = eh.min(mh.saturating_sub(dy as u32)).max(1);
                            }
                            reg[16..20].copy_from_slice(&sx.to_le_bytes());
                            reg[20..24].copy_from_slice(&sy.to_le_bytes());
                            reg[44..48].copy_from_slice(&dx.to_le_bytes());
                            reg[48..52].copy_from_slice(&dy.to_le_bytes());
                            reg[56..60].copy_from_slice(&ew.to_le_bytes());
                            reg[60..64].copy_from_slice(&eh.to_le_bytes());
                            regs.extend_from_slice(&reg);
                            valid_regions += 1;
                        }
                        if valid_regions == 0 {
                            return Some(0);
                        }
                        let mut call_a = a;
                        call_a[5] = valid_regions as u64;
                        call_a[6] = regs.as_ptr() as u64;
                        return unsafe { self.call_real(fn_name, &call_a) };
                    }
                    unsafe { self.call_real(fn_name, &a) }
                }

                "vkCmdCopyBufferToImage" => {
                    let cmd = a[0];
                    let src_buf = a[1];
                    let dst_img = a[2];
                    let dst_layout = a[3] as u32;
                    let region_count = (a[4] as u32) as usize;
                    let p_regions = a[5] as *const u8;
                    if let Some(st) = self.vk_bridge.lookup_remapped_image(dst_img) {
                        let t_bcn = Instant::now();
                        let cnt_val = self.vk_bridge.decompressed_uploads.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Some(comp) = self.get_or_init_bcn_compute() {
                            let pipe_mode: Option<(u64, u32)> = match st.remap.kind {
                                BcnKind::Bc1Rgb | BcnKind::Bc1Rgba => Some((comp.pipeline_rgba8, 0)),
                                BcnKind::Bc3 => Some((comp.pipeline_rgba8, 1)),
                                BcnKind::Bc4Unorm => {
                                    if st.remap.compute_storage_format == 9 && comp.pipeline_r8 != 0 {
                                        Some((comp.pipeline_r8, 0))
                                    } else {
                                        Some((comp.pipeline_rgba8, 2))
                                    }
                                }
                                BcnKind::Bc5Unorm => {
                                    if st.remap.compute_storage_format == 16 && comp.pipeline_rg8 != 0 {
                                        Some((comp.pipeline_rg8, 0))
                                    } else {
                                        Some((comp.pipeline_rgba8, 3))
                                    }
                                }
                                BcnKind::Bc7 => Some((comp.pipeline_rgba8, 4)),
                                BcnKind::Bc2 => Some((comp.pipeline_rgba8, 5)),
                                BcnKind::Bc6hUfloat if comp.pipeline_bc6h != 0 => Some((comp.pipeline_bc6h, 0)),
                                BcnKind::Bc6hSfloat if comp.pipeline_bc6h != 0 => Some((comp.pipeline_bc6h, 1)),
                                _ => None,
                            };

                            if let Some((pipeline, mode)) = pipe_mode {
                                if !p_regions.is_null() && region_count > 0 {
                                    // Zero-allocation stack fast path for single-region, single-layer uploads
                                    // (hot path for AmplifyTexture2 136x136 streaming virtual terrain tiles).
                                    let first_layer_count = unsafe { *(p_regions.add(28) as *const u32) }.max(1);
                                    if region_count == 1 && first_layer_count == 1 {
                                        let rp = p_regions;
                                        let buf_off = unsafe { *(rp as *const u64) };
                                        let buf_row_len = unsafe { *(rp.add(8) as *const u32) };
                                        let mip_level = unsafe { *(rp.add(20) as *const u32) };
                                        let layer = unsafe { *(rp.add(24) as *const u32) };
                                        let img_off_x = unsafe { *(rp.add(32) as *const i32) }.max(0) as u32;
                                        let img_off_y = unsafe { *(rp.add(36) as *const i32) }.max(0) as u32;
                                        let ext_w = unsafe { *(rp.add(44) as *const u32) };
                                        let ext_h = unsafe { *(rp.add(48) as *const u32) };
                                        let mut dispatches = 0usize;
                                        if mip_level < st.actual_mip_levels && ext_w > 0 && ext_h > 0 {
                                            if let Some(view) = unsafe {
                                                self.get_or_create_storage_view(
                                                    comp.device,
                                                    dst_img,
                                                    st.remap.compute_storage_format,
                                                    mip_level,
                                                    layer,
                                                )
                                            } {
                                                let scaled_x = img_off_x >> st.scale_shift;
                                                let scaled_y = img_off_y >> st.scale_shift;
                                                let mip_w = (st.actual_width >> mip_level).max(1);
                                                let mip_h = (st.actual_height >> mip_level).max(1);
                                                let scaled_w = (ext_w >> st.scale_shift).max(1).min(mip_w.saturating_sub(scaled_x)).max(1);
                                                let scaled_h = (ext_h >> st.scale_shift).max(1).min(mip_h.saturating_sub(scaled_y)).max(1);
                                                let row_px = if buf_row_len != 0 { buf_row_len } else { ext_w };
                                                let row_blocks = (row_px + 3) >> 2;
                                                // Tile data moves inside staging buffers. For buffers within
                                                // the Vulkan minimum maxStorageBufferRange, keep one immutable
                                                // binding and send the exact word offset via push constants.
                                                let tile = ext_w == 136 && ext_h == 136 &&
                                                    self.vk_buffers.lock().get(&src_buf).is_some_and(|&size|
                                                        size <= 128 * 1024 * 1024 && buf_off < size);
                                                let aligned_off = if tile { 0 } else { buf_off & !0xFFu64 };
                                                let word_off = ((buf_off - aligned_off) / 4) as u32;
                                                let key = (src_buf, aligned_off, view);
                                                let mut tiles = tile.then(|| self.tiles.lock());
                                                let cached = tiles.as_ref().and_then(|t| t.entries.get(&key)).copied();
                                                let ds = if let Some(ds) = cached {
                                                    self.tile_hits.fetch_add(1, Ordering::Relaxed);
                                                    ds
                                                } else {
                                                    let ds = if let Some(t) = tiles.as_mut().filter(|t| t.used < comp.desc_sets.len() / 16) {
                                                        let ds = comp.desc_sets[t.used];
                                                        t.used += 1;
                                                        t.entries.insert(key, ds);
                                                        ds
                                                    } else {
                                                        Self::rotating_set(comp)
                                                    };
                                                    let buf_info = VkDescriptorBufferInfo {
                                                        buffer: src_buf,
                                                        offset: aligned_off,
                                                        range: u64::MAX,
                                                    };
                                                    let img_info = VkDescriptorImageInfo {
                                                        sampler: 0,
                                                        image_view: view,
                                                        image_layout: 1, // GENERAL
                                                        _pad0: 0,
                                                    };
                                                    let writes = [
                                                        VkWriteDescriptorSet {
                                                            s_type: 35,
                                                            _pad0: 0,
                                                            p_next: 0,
                                                            dst_set: ds,
                                                            dst_binding: 0,
                                                            dst_array_element: 0,
                                                            descriptor_count: 1,
                                                            descriptor_type: 7, // STORAGE_BUFFER
                                                            p_image_info: core::ptr::null(),
                                                            p_buffer_info: &buf_info,
                                                            p_texel_buffer_view: 0,
                                                        },
                                                        VkWriteDescriptorSet {
                                                            s_type: 35,
                                                            _pad0: 0,
                                                            p_next: 0,
                                                            dst_set: ds,
                                                            dst_binding: 1,
                                                            dst_array_element: 0,
                                                            descriptor_count: 1,
                                                            descriptor_type: 3, // STORAGE_IMAGE
                                                            p_image_info: &img_info,
                                                            p_buffer_info: core::ptr::null(),
                                                            p_texel_buffer_view: 0,
                                                        },
                                                    ];
                                                    let _ = unsafe {
                                                        (comp.fn_update_desc)(
                                                            comp.device,
                                                            2,
                                                            writes.as_ptr() as u64,
                                                            0, 0, 0, 0, 0, 0, 0,
                                                        )
                                                    };
                                                    ds
                                                };
                                                drop(tiles);
                                                let mem_b = VkMemoryBarrier {
                                                    s_type: 46,
                                                    _pad0: 0,
                                                    p_next: 0,
                                                    src_access_mask: 0x3000, // TRANSFER_WRITE | HOST_WRITE
                                                    dst_access_mask: 0x0020, // SHADER_READ
                                                };
                                                let pre_b = VkImageMemoryBarrier {
                                                    s_type: 45,
                                                    _pad0: 0,
                                                    p_next: 0,
                                                    src_access_mask: 0x1000, // TRANSFER_WRITE
                                                    dst_access_mask: 0x0040, // SHADER_WRITE
                                                    old_layout: dst_layout,
                                                    new_layout: 1, // VK_IMAGE_LAYOUT_GENERAL
                                                    src_queue_family_index: u32::MAX,
                                                    dst_queue_family_index: u32::MAX,
                                                    image: dst_img,
                                                    aspect_mask: 1,
                                                    base_mip_level: mip_level,
                                                    level_count: 1,
                                                    base_array_layer: layer,
                                                    layer_count: 1,
                                                    _pad1: 0,
                                                };
                                                let _ = unsafe {
                                                    (comp.fn_pipeline_barrier)(
                                                        cmd, 0x5000, 0x0800, 0,
                                                        1, &mem_b as *const _ as u64,
                                                        0, 0,
                                                        1, &pre_b as *const _ as u64,
                                                    )
                                                };
                                                let pc = BcnPushConstants {
                                                    src_word_offset: word_off,
                                                    dst_offset_x: scaled_x,
                                                    dst_offset_y: scaled_y,
                                                    copy_width: scaled_w,
                                                    copy_height: scaled_h,
                                                    row_blocks,
                                                    scale_shift: st.scale_shift,
                                                    mode,
                                                    src_width: ext_w,
                                                    src_height: ext_h,
                                                };
                                                let gx = ((scaled_w + 7) / 8) as u64;
                                                let gy = ((scaled_h + 7) / 8) as u64;
                                                let _ = unsafe {
                                                    (comp.fn_bind_pipeline)(cmd, 1, pipeline, 0, 0, 0, 0, 0, 0, 0)
                                                };
                                                let _ = unsafe {
                                                    (comp.fn_bind_desc_sets)(
                                                        cmd, 1, comp.pipe_layout, 0, 1, &ds as *const u64 as u64, 0, 0, 0, 0,
                                                    )
                                                };
                                                let _ = unsafe {
                                                    (comp.fn_push_constants)(
                                                        cmd,
                                                        comp.pipe_layout,
                                                        0x20,
                                                        0,
                                                        core::mem::size_of::<BcnPushConstants>() as u64,
                                                        &pc as *const _ as u64,
                                                        0, 0, 0, 0,
                                                    )
                                                };
                                                let _ = unsafe {
                                                    (comp.fn_dispatch)(cmd, gx, gy, 1, 0, 0, 0, 0, 0, 0)
                                                };
                                                if self.bound_compute_count.load(Ordering::Relaxed) != 0 {
                                                    if let Some(&saved_pipe) = self.bound_compute_pipelines.lock().get(&cmd) {
                                                        if saved_pipe != 0 {
                                                            let _ = unsafe {
                                                                (comp.fn_bind_pipeline)(cmd, 1, saved_pipe, 0, 0, 0, 0, 0, 0, 0)
                                                            };
                                                        }
                                                    }
                                                }
                                                let (post_dst_stage, post_dst_access) = if dst_layout == 7 {
                                                    // Image returns to TRANSFER_DST_OPTIMAL: shaders cannot read it until Unity's
                                                    // own layout barrier runs, so avoid stalling Mali vertex/fragment stages.
                                                    (0x1000u64, 0x1800u32)
                                                } else {
                                                    (0x1888u64, 0x1820u32)
                                                };
                                                let post_b = VkImageMemoryBarrier {
                                                    s_type: 45,
                                                    _pad0: 0,
                                                    p_next: 0,
                                                    src_access_mask: 0x0040, // SHADER_WRITE
                                                    dst_access_mask: post_dst_access,
                                                    old_layout: 1, // GENERAL
                                                    new_layout: dst_layout,
                                                    src_queue_family_index: u32::MAX,
                                                    dst_queue_family_index: u32::MAX,
                                                    image: dst_img,
                                                    aspect_mask: 1,
                                                    base_mip_level: mip_level,
                                                    level_count: 1,
                                                    base_array_layer: layer,
                                                    layer_count: 1,
                                                    _pad1: 0,
                                                };
                                                let _ = unsafe {
                                                    (comp.fn_pipeline_barrier)(
                                                        cmd, 0x0800, post_dst_stage, 0,
                                                        0, 0, 0, 0,
                                                        1, &post_b as *const _ as u64,
                                                    )
                                                };
                                                dispatches = 1;
                                            }
                                        }
                                        if cnt_val <= 3 || (self.profiling() && cnt_val % 2000 == 0) {
                                            (self.log_fn)(&format!(
                                                "[vk-bcn] GPU-DECODED #{} {:?} (fmt={}) {}x{} -> {}x{} ({} dispatches, 2 barriers)",
                                                cnt_val, st.remap.kind, st.remap.mali_image_format, st.width, st.height, st.actual_width, st.actual_height, dispatches
                                            ));
                                        }
                                        if st.width == 136 && st.height == 136 {
                                            self.tile_calls.fetch_add(1, Ordering::Relaxed);
                                            self.tile_ns.fetch_add(t_bcn.elapsed().as_nanos() as u64, Ordering::Relaxed);
                                        }
                                        self.prof_bcn_calls.fetch_add(1, Ordering::Relaxed);
                                        self.prof_bcn_ns.fetch_add(t_bcn.elapsed().as_nanos() as u64, Ordering::Relaxed);
                                        return Some(0);
                                    }

                                    struct DispatchJob {
                                        ds: u64,
                                        pc: BcnPushConstants,
                                        gx: u64,
                                        gy: u64,
                                    }
                                    let mut jobs: Vec<DispatchJob> = Vec::with_capacity(region_count);
                                    let mut pre_barriers: Vec<VkImageMemoryBarrier> = Vec::with_capacity(region_count);
                                    let mut post_barriers: Vec<VkImageMemoryBarrier> = Vec::with_capacity(region_count);
                                    let mut seen_subresources: Vec<(u32, u32)> = Vec::with_capacity(region_count.min(16));
                                    let mut buf_infos: Vec<VkDescriptorBufferInfo> = Vec::with_capacity(region_count);
                                    let mut img_infos: Vec<VkDescriptorImageInfo> = Vec::with_capacity(region_count);

                                    for r in 0..region_count {
                                        let rp = unsafe { p_regions.add(r * 56) };
                                        let buf_off = unsafe { *(rp as *const u64) };
                                        let buf_row_len = unsafe { *(rp.add(8) as *const u32) };
                                        let mip_level = unsafe { *(rp.add(20) as *const u32) };
                                        let base_layer = unsafe { *(rp.add(24) as *const u32) };
                                        let layer_count = unsafe { *(rp.add(28) as *const u32) }.max(1);
                                        let img_off_x = unsafe { *(rp.add(32) as *const i32) }.max(0) as u32;
                                        let img_off_y = unsafe { *(rp.add(36) as *const i32) }.max(0) as u32;
                                        let ext_w = unsafe { *(rp.add(44) as *const u32) };
                                        let ext_h = unsafe { *(rp.add(48) as *const u32) };
                                        if mip_level >= st.actual_mip_levels || ext_w == 0 || ext_h == 0 {
                                            continue;
                                        }
                                        let scaled_x = img_off_x >> st.scale_shift;
                                        let scaled_y = img_off_y >> st.scale_shift;
                                        let mip_w = (st.actual_width >> mip_level).max(1);
                                        let mip_h = (st.actual_height >> mip_level).max(1);
                                        let scaled_w = (ext_w >> st.scale_shift).max(1).min(mip_w.saturating_sub(scaled_x)).max(1);
                                        let scaled_h = (ext_h >> st.scale_shift).max(1).min(mip_h.saturating_sub(scaled_y)).max(1);
                                        let row_px = if buf_row_len != 0 { buf_row_len } else { ext_w };
                                        let row_blocks = (row_px + 3) >> 2;
                                        let block_bytes = st.remap.bytes_per_block as u64;
                                        let layer_blocks_y = (ext_h + 3) >> 2;
                                        let layer_stride = row_blocks as u64 * layer_blocks_y as u64 * block_bytes;

                                        for li in 0..layer_count {
                                            let layer = base_layer + li;
                                            let Some(view) = (unsafe {
                                                self.get_or_create_storage_view(
                                                    comp.device,
                                                    dst_img,
                                                    st.remap.compute_storage_format,
                                                    mip_level,
                                                    layer,
                                                )
                                            }) else {
                                                continue;
                                            };
                                            let layer_off = buf_off + (li as u64) * layer_stride;
                                            let aligned_off = layer_off & !0xFFu64;
                                            let word_off = ((layer_off - aligned_off) / 4) as u32;
                                            let ds = Self::rotating_set(comp);

                                            // Deduplicate layout transition barriers per (mip_level, layer) so multi-tile
                                            // AmplifyTexture updates to the same subresource never emit duplicate transitions (Vulkan UB).
                                            let sub_key = (mip_level, layer);
                                            if !seen_subresources.contains(&sub_key) {
                                                seen_subresources.push(sub_key);
                                                pre_barriers.push(VkImageMemoryBarrier {
                                                    s_type: 45,
                                                    _pad0: 0,
                                                    p_next: 0,
                                                    src_access_mask: 0x1000, // TRANSFER_WRITE
                                                    dst_access_mask: 0x0040, // SHADER_WRITE
                                                    old_layout: dst_layout,
                                                    new_layout: 1, // VK_IMAGE_LAYOUT_GENERAL
                                                    src_queue_family_index: u32::MAX,
                                                    dst_queue_family_index: u32::MAX,
                                                    image: dst_img,
                                                    aspect_mask: 1,
                                                    base_mip_level: mip_level,
                                                    level_count: 1,
                                                    base_array_layer: layer,
                                                    layer_count: 1,
                                                    _pad1: 0,
                                                });
                                                post_barriers.push(VkImageMemoryBarrier {
                                                    s_type: 45,
                                                    _pad0: 0,
                                                    p_next: 0,
                                                    src_access_mask: 0x0040, // SHADER_WRITE
                                                    dst_access_mask: if dst_layout == 7 { 0x1800 } else { 0x1820 },
                                                    old_layout: 1, // GENERAL
                                                    new_layout: dst_layout,
                                                    src_queue_family_index: u32::MAX,
                                                    dst_queue_family_index: u32::MAX,
                                                    image: dst_img,
                                                    aspect_mask: 1,
                                                    base_mip_level: mip_level,
                                                    level_count: 1,
                                                    base_array_layer: layer,
                                                    layer_count: 1,
                                                    _pad1: 0,
                                                });
                                            }
                                            buf_infos.push(VkDescriptorBufferInfo {
                                                buffer: src_buf,
                                                offset: aligned_off,
                                                range: u64::MAX,
                                            });
                                            img_infos.push(VkDescriptorImageInfo {
                                                sampler: 0,
                                                image_view: view,
                                                image_layout: 1, // GENERAL
                                                _pad0: 0,
                                            });
                                            jobs.push(DispatchJob {
                                                ds,
                                                pc: BcnPushConstants {
                                                    src_word_offset: word_off,
                                                    dst_offset_x: scaled_x,
                                                    dst_offset_y: scaled_y,
                                                    copy_width: scaled_w,
                                                    copy_height: scaled_h,
                                                    row_blocks,
                                                    scale_shift: st.scale_shift,
                                                    mode,
                                                    src_width: ext_w,
                                                    src_height: ext_h,
                                                },
                                                gx: ((scaled_w + 7) / 8) as u64,
                                                gy: ((scaled_h + 7) / 8) as u64,
                                            });
                                        }
                                    }

                                    if !jobs.is_empty() {
                                        // 1. Batched descriptor update (single driver call!)
                                        let mut writes = Vec::with_capacity(jobs.len() * 2);
                                        for (i, job) in jobs.iter().enumerate() {
                                            writes.push(VkWriteDescriptorSet {
                                                s_type: 35,
                                                _pad0: 0,
                                                p_next: 0,
                                                dst_set: job.ds,
                                                dst_binding: 0,
                                                dst_array_element: 0,
                                                descriptor_count: 1,
                                                descriptor_type: 7, // STORAGE_BUFFER
                                                p_image_info: core::ptr::null(),
                                                p_buffer_info: &buf_infos[i],
                                                p_texel_buffer_view: 0,
                                            });
                                            writes.push(VkWriteDescriptorSet {
                                                s_type: 35,
                                                _pad0: 0,
                                                p_next: 0,
                                                dst_set: job.ds,
                                                dst_binding: 1,
                                                dst_array_element: 0,
                                                descriptor_count: 1,
                                                descriptor_type: 3, // STORAGE_IMAGE
                                                p_image_info: &img_infos[i],
                                                p_buffer_info: core::ptr::null(),
                                                p_texel_buffer_view: 0,
                                            });
                                        }
                                        let _ = unsafe {
                                            (comp.fn_update_desc)(
                                                comp.device,
                                                writes.len() as u64,
                                                writes.as_ptr() as u64,
                                                0, 0, 0, 0, 0, 0, 0,
                                            )
                                        };

                                        // 2. Single batched PRE-barrier (TRANSFER|HOST -> COMPUTE)
                                        let mem_b = VkMemoryBarrier {
                                            s_type: 46,
                                            _pad0: 0,
                                            p_next: 0,
                                            src_access_mask: 0x3000, // TRANSFER_WRITE | HOST_WRITE
                                            dst_access_mask: 0x0020, // SHADER_READ
                                        };
                                        let _ = unsafe {
                                            (comp.fn_pipeline_barrier)(
                                                cmd, 0x5000, 0x0800, 0,
                                                1, &mem_b as *const _ as u64,
                                                0, 0,
                                                pre_barriers.len() as u64, pre_barriers.as_ptr() as u64,
                                            )
                                        };

                                        // 3. Single pipeline bind + dispatch all mip/layer jobs (zero RwLock lookups!)
                                        let _ = unsafe {
                                            (comp.fn_bind_pipeline)(cmd, 1 /* COMPUTE */, pipeline, 0, 0, 0, 0, 0, 0, 0)
                                        };
                                        for job in &jobs {
                                            let ds_val = job.ds;
                                            let _ = unsafe {
                                                (comp.fn_bind_desc_sets)(
                                                    cmd, 1, comp.pipe_layout, 0, 1, &ds_val as *const u64 as u64, 0, 0, 0, 0,
                                                )
                                            };
                                            let _ = unsafe {
                                                (comp.fn_push_constants)(
                                                    cmd,
                                                    comp.pipe_layout,
                                                    0x20,
                                                    0,
                                                    core::mem::size_of::<BcnPushConstants>() as u64,
                                                    &job.pc as *const _ as u64,
                                                    0, 0, 0, 0,
                                                )
                                            };
                                            let _ = unsafe {
                                                (comp.fn_dispatch)(cmd, job.gx, job.gy, 1, 0, 0, 0, 0, 0, 0)
                                            };
                                        }

                                        // 4. Restore Unity's previously bound compute pipeline on `cmd` (if any)
                                        if self.bound_compute_count.load(Ordering::Relaxed) != 0 {
                                            if let Some(&saved_pipe) = self.bound_compute_pipelines.lock().get(&cmd) {
                                                if saved_pipe != 0 {
                                                    let _ = unsafe {
                                                        (comp.fn_bind_pipeline)(cmd, 1 /* COMPUTE */, saved_pipe, 0, 0, 0, 0, 0, 0, 0)
                                                    };
                                                }
                                            }
                                        }

                                        // 5. Single batched POST-barrier (narrowed to TRANSFER when layout is TRANSFER_DST_OPTIMAL)
                                        let post_dst_stage = if dst_layout == 7 { 0x1000u64 } else { 0x1888u64 };
                                        let _ = unsafe {
                                            (comp.fn_pipeline_barrier)(
                                                cmd, 0x0800, post_dst_stage, 0,
                                                0, 0, 0, 0,
                                                post_barriers.len() as u64, post_barriers.as_ptr() as u64,
                                            )
                                        };
                                    }

                                    if cnt_val <= 3 || (self.profiling() && cnt_val % 2000 == 0) {
                                        (self.log_fn)(&format!(
                                            "[vk-bcn] GPU-DECODED #{} {:?} (fmt={}) {}x{} -> {}x{} ({} dispatches, 2 barriers)",
                                            cnt_val, st.remap.kind, st.remap.mali_image_format, st.width, st.height, st.actual_width, st.actual_height, jobs.len()
                                        ));
                                    }
                                }
                            } else if cnt_val <= 10 || cnt_val % 250 == 0 {
                                (self.log_fn)(&format!(
                                    "[vk-bcn] Skipped unsupported BCn #{} {:?} {}x{} (regions={})",
                                    cnt_val, st.remap.kind, st.width, st.height, region_count
                                ));
                            }
                        }
                        self.prof_bcn_calls.fetch_add(1, Ordering::Relaxed);
                        self.prof_bcn_ns.fetch_add(t_bcn.elapsed().as_nanos() as u64, Ordering::Relaxed);
                        return Some(0);
                    }
                    unsafe { self.call_real(fn_name, &a) }
                }

                // Float-by-value Vulkan commands (XMM1..XMM3 in Win64 ABI -> f32 args in AAPCS64)
                "vkCmdSetLineWidth" => {
                    let addr = self.lookup_real(fn_name)?;
                    let w = f32::from_bits(ctx.xmm[1][0] as u32);
                    let f: unsafe extern "C" fn(u64, f32) = unsafe { core::mem::transmute(addr) };
                    unsafe { f(a[0], w) };
                    Some(0)
                }
                "vkCmdSetDepthBias" => {
                    let addr = self.lookup_real(fn_name)?;
                    let f0 = f32::from_bits(ctx.xmm[1][0] as u32);
                    let f1 = f32::from_bits(ctx.xmm[2][0] as u32);
                    let f2 = f32::from_bits(ctx.xmm[3][0] as u32);
                    let f: unsafe extern "C" fn(u64, f32, f32, f32) = unsafe { core::mem::transmute(addr) };
                    unsafe { f(a[0], f0, f1, f2) };
                    Some(0)
                }
                "vkCmdSetDepthBounds" => {
                    let addr = self.lookup_real(fn_name)?;
                    let f0 = f32::from_bits(ctx.xmm[1][0] as u32);
                    let f1 = f32::from_bits(ctx.xmm[2][0] as u32);
                    let f: unsafe extern "C" fn(u64, f32, f32) = unsafe { core::mem::transmute(addr) };
                    unsafe { f(a[0], f0, f1) };
                    Some(0)
                }

                "vkWaitForFences" => {
                    let t0 = Instant::now();
                    let res = unsafe { self.call_real_slot(slot_id, fn_name, &a) };
                    let dt_ns = t0.elapsed().as_nanos() as u64;
                    self.prof_fence_calls.fetch_add(1, Ordering::Relaxed);
                    if let Some(t) = self.turbo.get() {
                        t.vk(dt_ns);
                        t.vk_wait(dt_ns);
                    }
                    self.prof_fence_ns.fetch_add(dt_ns, Ordering::Relaxed);
                    res
                }

                "vkQueueWaitIdle" | "vkDeviceWaitIdle" | "vkWaitSemaphores" | "vkWaitSemaphoresKHR" => {
                    let t0 = Instant::now();
                    let res = unsafe { self.call_real_slot(slot_id, fn_name, &a) };
                    let dt_ns = t0.elapsed().as_nanos() as u64;
                    if let Some(t) = self.turbo.get() {
                        t.vk(dt_ns);
                        t.vk_wait(dt_ns);
                    }
                    res
                }

                "vkQueueSubmit" => {
                    #[cfg(target_os = "android")]
                    adpf::register_gfx_tid(unsafe { libc::gettid() as i32 }, false);
                    let t0 = Instant::now();
                    let res = unsafe { self.call_real_slot(slot_id, fn_name, &a) };
                    self.prof_submit_calls.fetch_add(1, Ordering::Relaxed);
                    if let Some(t)=self.turbo.get(){t.vk(t0.elapsed().as_nanos() as u64);}
                    self.prof_submit_ns.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    res
                }

                "vkDestroySwapchainKHR" => {
                    let sc = a[1];
                    if sc != 0 && self.active_swapchain.load(Ordering::Acquire) == sc {
                        self.active_swapchain.store(0, Ordering::Release);
                        self.swapchain_extent.store(0, Ordering::Release);
                        *self.previous_present.lock() = None;
                        self.display.lock().unbind_chain();
                    }
                    unsafe { self.call_real(fn_name, &a) }
                }

                // Log major lifecycle milestones while forwarding directly to Mali-G720
                "vkCreateSwapchainKHR" | "vkQueuePresentKHR" | "vkAcquireNextImageKHR" | "vkAcquireNextImage2KHR" => {
                    let mut call_a = a;
                    let mut sc_buf = [0u8; 104];
                    let mut mode_override: Option<&'static str> = None;
                    let mut sc_ext_w = 0u32;
                    let mut sc_ext_h = 0u32;
                    if fn_name == "vkCreateSwapchainKHR" && a[1] != 0 {
                        unsafe { core::ptr::copy_nonoverlapping(a[1] as *const u8, sc_buf.as_mut_ptr(), 104) };
                        sc_ext_w = u32::from_le_bytes(sc_buf[44..48].try_into().unwrap());
                        sc_ext_h = u32::from_le_bytes(sc_buf[48..52].try_into().unwrap());
                        let req_mode = u32::from_le_bytes(sc_buf[88..92].try_into().unwrap());
                        let min_imgs = u32::from_le_bytes(sc_buf[32..36].try_into().unwrap());
                        let surface = u64::from_le_bytes(sc_buf[24..32].try_into().unwrap());
                        let (options, min, max) = unsafe { self.surface_options(surface) }
                            .unwrap_or_else(|| (vec![2],min_imgs,min_imgs));
                        let mode = choose_present(self.presentation.load(Ordering::Acquire),req_mode,&options);
                        let mut count = min_imgs.max(min);
                        if mode == 1 || self.presentation.load(Ordering::Relaxed)==2 {count=count.max(3);}
                        if max!=0 {count=count.min(max);}
                        if mode!=req_mode || count!=min_imgs {
                            sc_buf[88..92].copy_from_slice(&mode.to_le_bytes());
                            sc_buf[32..36].copy_from_slice(&count.to_le_bytes());
                            call_a[1]=sc_buf.as_ptr() as u64;
                            mode_override=Some(if mode==1 {"MAILBOX"} else {"FIFO"});
                        }
                    }
                    let capped = self.cap30.load(Ordering::Relaxed);
                    let period = self.target_ns.load(Ordering::Relaxed);
                    let mut scheduled = display::Submit::default();
                    let mut slept = 0i64;
                    if capped && fn_name == "vkQueuePresentKHR" {
                        let prev = *self.previous_present.lock();
                        let timed = unsafe { self.display.lock().schedule(
                            self.active_swapchain.load(Ordering::Acquire), period, a[1],
                            &mut scheduled, self.log_fn) };
                        let before = Instant::now();
                        let wait = if let Some((info, ns)) = timed {
                            call_a[1] = info;
                            std::time::Duration::from_nanos(ns)
                        } else {
                            frame_wait(prev, before, period)
                        };
                        if !wait.is_zero() {
                            std::thread::sleep(wait);
                            slept = before.elapsed().as_nanos() as i64;
                        }
                        let actual=Instant::now();
                        *self.previous_present.lock() = Some(if timed.is_none() && self.turbo.get().is_some(){phase_anchor(prev,actual,period)}else{actual});
                    }
                    let _ = slept;
                    let t_call = Instant::now();
                    let mut res = unsafe { self.call_real(fn_name, &call_a)? };
                    let call_dt_ns = t_call.elapsed().as_nanos() as u64;
                    if fn_name == "vkQueuePresentKHR" {
                        self.prof_present_ns.fetch_add(call_dt_ns, Ordering::Relaxed);
                        if let Some(t)=self.turbo.get(){t.vk(call_dt_ns);}
                        self.prof_frames.fetch_add(1, Ordering::Relaxed);
                    } else if matches!(fn_name, "vkAcquireNextImageKHR" | "vkAcquireNextImage2KHR") {
                        self.prof_acq_ns.fetch_add(call_dt_ns, Ordering::Relaxed);
                        if let Some(t) = self.turbo.get() {
                            t.vk(call_dt_ns);
                            t.vk_wait(call_dt_ns);
                        }
                    }
                    // Fallback to caller's original swapchain params if overridden present mode isn't supported
                    if fn_name == "vkCreateSwapchainKHR" && (res as i32) != 0 && mode_override.is_some() {
                        mode_override = None;
                        res = unsafe { self.call_real(fn_name, &a)? };
                    }
                    // Android landscape SurfaceView returns VK_SUBOPTIMAL_KHR (1000001003) when preTransform != currentTransform;
                    // treating it as VK_SUCCESS stops Unity from destroying/recreating the swapchain on every single frame!
                    if (res as i32) == 1000001003
                        && matches!(fn_name, "vkQueuePresentKHR" | "vkAcquireNextImageKHR" | "vkAcquireNextImage2KHR")
                    {
                        res = 0;
                    }
                    if fn_name == "vkCreateSwapchainKHR" {
                        if (res as i32) == 0 && a[3] != 0 {
                            let actual_ci = if mode_override.is_some() {call_a[1]} else {a[1]};
                            self.actual_mode.store(unsafe { ((actual_ci + 88) as *const u32).read_unaligned() },Ordering::Release);
                            let new_sc = unsafe { *(a[3] as *const u64) };
                            self.active_swapchain.store(new_sc, Ordering::Release);
                            if sc_ext_w > 0 && sc_ext_h > 0 {
                                let packed = ((sc_ext_w as u64) << 32) | (sc_ext_h as u64);
                                self.swapchain_extent.store(packed, Ordering::Release);
                            }
                        }
                        let used_mode = self.active_mode();
                        let stubs_n = self.published_stubs.lock().len();
                        (self.log_fn)(&format!(
                            "[vk-bridge] *** vkCreateSwapchainKHR ({}x{}, mode={}, l1Stubs={}) -> rc={} ***",
                            sc_ext_w, sc_ext_h, used_mode, stubs_n, res as i32
                        ));
                    } else if fn_name == "vkQueuePresentKHR" {
                        if res as i32 != 0 {return Some(res);}
                        let n = self.present_count.fetch_add(1, Ordering::Relaxed) + 1;
                        let now = Instant::now();
                        let frame_ns: i64 = {
                            let mut tr = self.fps_tracker.lock();
                            let dt = now.saturating_duration_since(tr.last_present).as_nanos() as i64;
                            tr.last_present = now;
                            tr.window_frames += 1;
                            let elapsed = tr.window_start.elapsed().as_secs_f32();
                            if elapsed >= 0.5 {
                                let fps = tr.window_frames as f32 / elapsed;
                                let ms = (elapsed * 1000.0) / tr.window_frames.max(1) as f32;
                                self.fps_x10.store((fps * 10.0) as u32, Ordering::Relaxed);
                                self.frame_ms_x10.store((ms * 10.0) as u32, Ordering::Relaxed);
                                tr.window_frames = 0;
                                tr.window_start = now;
                            }
                            dt
                        };
                        #[cfg(target_os = "android")]
                        {
                            let ptid = unsafe { libc::gettid() as i32 };
                            adpf::register_gfx_tid(ptid, true);
                            adpf::report_frame_duration_ns(
                                frame_ns.saturating_sub(slept),
                                ptid,
                                if capped { period as i64 } else { 22_222_222 },
                                self.log_fn,
                            );
                        }
                        if (res as i32)==0 {if let Some(t)=self.turbo.get(){t.present(frame_ns,slept);}}
                        let _ = frame_ns;
                        if n <= 5 || (self.profiling() && n % 120 == 0) {
                            let (fps, ms, _) = self.perf_stats();
                            if n == 5 || n % 360 == 0 {
                                let vram = self.vk_bridge.format_vram_breakdown();
                                let vk_alloc_mb = self.vk_mem_total_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
                                let vk_slabs = self.vk_mem_allocs.lock().len();
                                let vk_buf_mb = self.vk_buffers_total_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
                                let non_bcn_cnt = self.non_bcn_images.lock().len();
                                let (heap_mb, vm_mb) = self.win32.memory_stats_mb();
                                (self.log_fn)(&format!(
                                    "[vk-bridge] *** FRAME #{} PRESENTED (FPS={:.1}, {:.1}ms, rc={}) | {} | vkAlloc={:.1}MB ({} slabs) vkBuf={:.1}MB nonBCn={} | win32Heap={:.0}MB win32Vm={:.0}MB ***",
                                    n, fps, ms, res as i32, vram, vk_alloc_mb, vk_slabs, vk_buf_mb, non_bcn_cnt, heap_mb, vm_mb
                                ));
                            } else {
                                (self.log_fn)(&format!(
                                    "[vk-bridge] *** FRAME #{} PRESENTED (FPS={:.1}, {:.1}ms, rc={}) ***",
                                    n, fps, ms, res as i32
                                ));
                            }
                        }
                    }
                    Some(res)
                }

                // All other Vulkan 1.0–1.3 core & KHR/EXT functions: O(1) lock-free slot forward!
                _ => unsafe { self.call_real_slot(slot_id, fn_name, &a) },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adpf_smoothing_dampens_single_spike() {
        let target = FRAME_30_NS as i64;
        let mut ema = smooth_adpf_duration(0, 20_000_000, target);
        assert_eq!(ema, 20_000_000);
        // A single 200ms page-fault stall is capped at 1.5x target (50ms) and smoothed by EMA.
        ema = smooth_adpf_duration(ema, 200_000_000, target);
        assert!(ema < 30_000_000, "single spike should not slam ADPF (got {ema})");
        // Sustained 45ms frames smoothly raise EMA above 33.3ms so PowerHAL still boosts.
        for _ in 0..8 {
            ema = smooth_adpf_duration(ema, 45_000_000, target);
        }
        assert!(ema > 40_000_000, "sustained heavy load should raise ADPF (got {ema})");
    }

    #[test]
    fn test_limit_wait_only_for_fast_frames() {
        let t = Instant::now();
        assert!(frame_wait(None, t, FRAME_30_NS).is_zero());
        assert_eq!(frame_wait(Some(t), t + std::time::Duration::from_millis(20), FRAME_30_NS).as_nanos(), 13_333_333);
        assert!(frame_wait(Some(t), t + std::time::Duration::from_millis(40), FRAME_30_NS).is_zero());
    }

    #[test]
    fn stable_phase_does_not_accumulate_sleep_drift(){
        let t=Instant::now();
        let period=std::time::Duration::from_nanos(FRAME_30_NS);
        let mut prev=t;
        for i in 1..=600 {
            let awake=prev+period+std::time::Duration::from_micros(450);
            prev=phase_anchor(Some(prev),awake,FRAME_30_NS);
            assert_eq!(prev,t+period*i);
        }
        let late=prev+std::time::Duration::from_millis(95);
        assert_eq!(phase_anchor(Some(prev),late,FRAME_30_NS),late);
        assert_eq!(frame_wait(Some(late),late,FRAME_30_NS),period);
    }

    #[test]
    fn test_vk_passthrough_allowlist_and_aarch64_stub_encoding() {
        assert!(is_passthrough_vulkan_fn("vkCmdDrawIndexed"));
        assert!(is_passthrough_vulkan_fn("vkCmdBindDescriptorSets"));
        assert!(is_passthrough_vulkan_fn("vkCmdPipelineBarrier"));
        assert!(is_passthrough_vulkan_fn("vkMapMemory"));
        // Intercepted / float-by-value / >10-arg commands MUST NOT bypass VulkanThunk::dispatch
        assert!(!is_passthrough_vulkan_fn("vkCreateSwapchainKHR"));
        assert!(!is_passthrough_vulkan_fn("vkDestroySwapchainKHR"));
        assert!(!is_passthrough_vulkan_fn("vkQueuePresentKHR"));
        for name in ["vkDestroyDevice","vkCreateGraphicsPipelines","vkCreateComputePipelines","vkCreatePipelineCache","vkDestroyPipelineCache"]{assert!(!is_passthrough_vulkan_fn(name));}
        assert!(!is_passthrough_vulkan_fn("vkCmdBindPipeline"));
        assert!(!is_passthrough_vulkan_fn("vkCmdCopyBufferToImage"));
        assert!(!is_passthrough_vulkan_fn("vkCmdSetLineWidth"));
        assert!(!is_passthrough_vulkan_fn("vkCmdSetDepthBias"));
        assert!(!is_passthrough_vulkan_fn("vkCmdSetDepthBounds"));
        assert!(!is_passthrough_vulkan_fn("vkCmdWaitEvents"));

        let stub = emit_aarch64_vk_passthrough_stub(0x0000_7ABC_1234_5678);
        assert_eq!(stub.len(), 33 * 4, "Expected 33 AArch64 instructions (132 bytes)");
        let words: Vec<u32> = stub
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(words[0], 0xD100_83FF); // sub sp, sp, #32
        assert_eq!(words[1], 0xA901_7BF3); // stp x19, x30, [sp, #16]
        assert_eq!(words[2], 0xAA00_03F3); // mov x19, x0
        assert_eq!(words[15], 0xD280_0000 | (0x5678 << 5) | 16); // movz x16, #0x5678
        assert_eq!(words[16], 0xF2A0_0000 | (0x1234 << 5) | 16); // movk x16, #0x1234, lsl #16
        assert_eq!(words[17], 0xF2C0_0000 | (0x7ABC << 5) | 16); // movk x16, #0x7ABC, lsl #32
        assert_eq!(words[18], 0xF2E0_0000 | 16);                 // movk x16, #0, lsl #48
        assert_eq!(words[19], 0xF940_0210); // ldr x16, [x16]
        assert_eq!(words[20], 0xD63F_0200); // blr x16
        assert_eq!(words[32], 0xD65F_03C0); // ret
    }
}

#[test]
fn fps_and_swapchain_choices() {
    assert_eq!([0,24,30,40,45,60].map(frame_period), [None, Some(41666667),Some(33333333),Some(25000000),Some(22222222),Some(16666667)]);
    assert_eq!(choose_present(1,2,&[2]),2);
    assert_eq!(choose_present(1,2,&[1,2]),1);
    assert_eq!(choose_present(0,1,&[1,2]),1);
    assert_eq!(choose_present(2,1,&[1,2]),2);
}
