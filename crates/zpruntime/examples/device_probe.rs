#![allow(dead_code, unused_imports)]
use std::ffi::{c_char, c_void, CStr, CString};
use rejit_x64::{ExitReason, GuestContext, JitEngine, TargetArch, DEFAULT_CALLBACKS};

const SPIRV_BYTES: &[u8] = include_bytes!("../../vk_bcn_bridge/shaders/spv/bcn_decompress.spv");

#[repr(C)]
struct VkApplicationInfo {
    s_type: u32,
    p_next: *const c_void,
    p_application_name: *const c_char,
    application_version: u32,
    p_engine_name: *const c_char,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
}

#[repr(C)]
struct VkPhysicalDeviceProperties {
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_type: u32,
    device_name: [u8; 256],
    pipeline_cache_uuid: [u8; 16],
    limits_and_sparse: [u8; 600],
}

#[repr(C)]
struct VkPhysicalDeviceFeatures {
    // 55 VkBool32 fields; textureCompressionBC is field index 29 (0-based)!
    fields: [u32; 55],
}

#[repr(C)]
struct VkFormatProperties {
    linear_tiling_features: u32,
    optimal_tiling_features: u32,
    buffer_features: u32,
}

#[repr(C)]
struct VkDeviceQueueCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    queue_family_index: u32,
    queue_count: u32,
    p_queue_priorities: *const f32,
}

#[repr(C)]
struct VkDeviceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    queue_create_info_count: u32,
    p_queue_create_infos: *const VkDeviceQueueCreateInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
    p_enabled_features: *const VkPhysicalDeviceFeatures,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    code_size: usize,
    p_code: *const u32,
}

#[repr(C)]
struct VkDescriptorSetLayoutBinding {
    binding: u32,
    descriptor_type: u32,
    descriptor_count: u32,
    stage_flags: u32,
    p_immutable_samplers: *const c_void,
}

#[repr(C)]
struct VkDescriptorSetLayoutCreateInfo {
    s_type: u32,
    p_next: *const c_void,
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
    p_next: *const c_void,
    flags: u32,
    set_layout_count: u32,
    p_set_layouts: *const u64,
    push_constant_range_count: u32,
    p_push_constant_ranges: *const VkPushConstantRange,
}

#[repr(C)]
struct VkPipelineShaderStageCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    stage: u32,
    module: u64,
    p_name: *const c_char,
    p_specialization_info: *const c_void,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    stage: VkPipelineShaderStageCreateInfo,
    layout: u64,
    base_pipeline_handle: u64,
    base_pipeline_index: i32,
}

fn main() {
    println!("=== POCO X8 PRO LIVE DEVICE PROBE ===");

    // 1. Live x86-64 -> AArch64 JIT Execution on Cortex-A725 under Android 16
    println!("\n[1] Testing mmap(RWX) + Live x86-64 -> AArch64 JIT on Cortex-A725...");
    match JitEngine::new(TargetArch::AArch64Android, 4 * 1024 * 1024) {
        Ok(engine) => {
            // x86-64 loop: sum 1..=RCX in RAX
            let x64_loop: &[u8] = &[
                0x31, 0xC0,
                0x48, 0x85, 0xC9,
                0x74, 0x08,
                0x48, 0x01, 0xC8,
                0x48, 0xFF, 0xC9,
                0xEB, 0xF3,
                0xC3,
            ];
            let fn_loop = engine.get_or_compile(0x140001000, x64_loop).expect("JIT loop compile failed");
            let mut stack = vec![0u64; 64];
            stack[60] = 0xDEAD_BEEF;
            let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
            ctx.regs[1] = 1000; // sum 1..=1000 = 500500
            ctx.regs[4] = unsafe { stack.as_mut_ptr().add(60) } as u64;
            let ret = fn_loop(&mut ctx);
            println!(
                "  LOOP JIT OK! sum(1..=1000) = {} (expected 500500), ret_rip=0x{:X}, exit={}",
                ctx.regs[0], ret, ctx.exit_reason
            );
            assert_eq!(ctx.regs[0], 500500);
            assert_eq!(ctx.exit_reason, ExitReason::Return as u32);

            // SSE FP: (2.5 + 1.5) * 3.0 = 12.0
            let sse_code: &[u8] = &[0xF3, 0x0F, 0x58, 0xC1, 0xF3, 0x0F, 0x59, 0xC2, 0xC3];
            let fn_sse = engine.get_or_compile(0x140002000, sse_code).expect("JIT SSE compile failed");
            stack[60] = 0xCAFE_BABE;
            ctx.regs[4] = unsafe { stack.as_mut_ptr().add(60) } as u64;
            ctx.xmm[0][0] = 2.5f32.to_bits() as u64;
            ctx.xmm[1][0] = 1.5f32.to_bits() as u64;
            ctx.xmm[2][0] = 3.0f32.to_bits() as u64;
            let _ = fn_sse(&mut ctx);
            let fp = f32::from_bits(ctx.xmm[0][0] as u32);
            println!("  SSE JIT OK! (2.5 + 1.5) * 3.0 = {:.1} (expected 12.0)", fp);
            assert!((fp - 12.0).abs() < 1e-5);
        }
        Err(e) => {
            println!("  JIT/RWX FAILED on Android 16: {}", e);
        }
    }

    // 2. Live Vulkan + Mali-G720 MC8 feature check + bcn_decompress.spv pipeline compile
    println!("\n[2] Probing /system/lib64/libvulkan.so on Mali-G720 MC8...");
    #[cfg(unix)]
    unsafe { probe_vulkan() };
    #[cfg(not(unix))]
    println!("  (Vulkan dlopen probe runs on Android ARM64 target)");
}

#[cfg(unix)]
unsafe fn probe_vulkan() {
    let lib_name = CString::new("/system/lib64/libvulkan.so").unwrap();
    let lib = libc::dlopen(lib_name.as_ptr(), libc::RTLD_NOW);
    if lib.is_null() {
        println!("  ERROR: dlopen(/system/lib64/libvulkan.so) failed!");
        return;
    }

    macro_rules! load_vk {
        ($name:literal, $ty:ty) => {{
            let cname = CString::new($name).unwrap();
            let sym = libc::dlsym(lib, cname.as_ptr());
            assert!(!sym.is_null(), "Missing Vulkan symbol {}", $name);
            core::mem::transmute::<*mut c_void, $ty>(sym)
        }};
    }

    let vk_create_instance = load_vk!(
        "vkCreateInstance",
        extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut u64) -> i32
    );
    let vk_enum_phys = load_vk!(
        "vkEnumeratePhysicalDevices",
        extern "C" fn(u64, *mut u32, *mut u64) -> i32
    );
    let vk_get_props = load_vk!(
        "vkGetPhysicalDeviceProperties",
        extern "C" fn(u64, *mut VkPhysicalDeviceProperties)
    );
    let vk_get_feats = load_vk!(
        "vkGetPhysicalDeviceFeatures",
        extern "C" fn(u64, *mut VkPhysicalDeviceFeatures)
    );
    let vk_get_fmt = load_vk!(
        "vkGetPhysicalDeviceFormatProperties",
        extern "C" fn(u64, i32, *mut VkFormatProperties)
    );
    let vk_create_device = load_vk!(
        "vkCreateDevice",
        extern "C" fn(u64, *const VkDeviceCreateInfo, *const c_void, *mut u64) -> i32
    );
    let vk_create_shader = load_vk!(
        "vkCreateShaderModule",
        extern "C" fn(u64, *const VkShaderModuleCreateInfo, *const c_void, *mut u64) -> i32
    );
    let vk_create_dsl = load_vk!(
        "vkCreateDescriptorSetLayout",
        extern "C" fn(u64, *const VkDescriptorSetLayoutCreateInfo, *const c_void, *mut u64) -> i32
    );
    let vk_create_pl = load_vk!(
        "vkCreatePipelineLayout",
        extern "C" fn(u64, *const VkPipelineLayoutCreateInfo, *const c_void, *mut u64) -> i32
    );
    let vk_create_cp = load_vk!(
        "vkCreateComputePipelines",
        extern "C" fn(u64, u64, u32, *const VkComputePipelineCreateInfo, *const c_void, *mut u64) -> i32
    );

    let app_name = CString::new("ZeroParadesProbe").unwrap();
    let app_info = VkApplicationInfo {
        s_type: 0, // VK_STRUCTURE_TYPE_APPLICATION_INFO
        p_next: core::ptr::null(),
        p_application_name: app_name.as_ptr(),
        application_version: 1,
        p_engine_name: app_name.as_ptr(),
        engine_version: 1,
        api_version: (1 << 22) | (3 << 12), // Vulkan 1.3
    };
    let inst_ci = VkInstanceCreateInfo {
        s_type: 1, // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        p_application_info: &app_info,
        enabled_layer_count: 0,
        pp_enabled_layer_names: core::ptr::null(),
        enabled_extension_count: 0,
        pp_enabled_extension_names: core::ptr::null(),
    };

    let mut instance: u64 = 0;
    let rc = vk_create_instance(&inst_ci, core::ptr::null(), &mut instance);
    println!("  vkCreateInstance rc={} instance=0x{:X}", rc, instance);
    if rc != 0 {
        return;
    }

    let mut count = 0u32;
    vk_enum_phys(instance, &mut count, core::ptr::null_mut());
    let mut devs = vec![0u64; count as usize];
    vk_enum_phys(instance, &mut count, devs.as_mut_ptr());
    if devs.is_empty() {
        println!("  No physical devices found!");
        return;
    }
    let phys = devs[0];
    let mut props: VkPhysicalDeviceProperties = core::mem::zeroed();
    vk_get_props(phys, &mut props);
    let gpu_name = CStr::from_ptr(props.device_name.as_ptr() as *const c_char)
        .to_string_lossy()
        .into_owned();
    let v_maj = props.api_version >> 22;
    let v_min = (props.api_version >> 12) & 0x3FF;
    let v_pat = props.api_version & 0xFFF;
    println!(
        "  GPU: '{}' | Vulkan {}.{}.{} | Vendor=0x{:04X} Device=0x{:04X} Driver=0x{:X}",
        gpu_name, v_maj, v_min, v_pat, props.vendor_id, props.device_id, props.driver_version
    );

    let mut feats: VkPhysicalDeviceFeatures = core::mem::zeroed();
    vk_get_feats(phys, &mut feats);
    println!(
        "  Features: textureCompressionETC2={} textureCompressionASTC_LDR={} textureCompressionBC={}",
        feats.fields[27], feats.fields[28], feats.fields[29]
    );

    for (name, fmt) in [
        ("BC1_RGBA_UNORM (133)", 133),
        ("BC3_UNORM (137)", 137),
        ("BC5_UNORM (141)", 141),
        ("BC7_SRGB (146)", 146),
        ("R8G8B8A8_UNORM (37)", 37),
        ("R8G8B8A8_SRGB (43)", 43),
    ] {
        let mut fp: VkFormatProperties = core::mem::zeroed();
        vk_get_fmt(phys, fmt, &mut fp);
        println!("  Format {:<22}: optimal=0x{:08X}", name, fp.optimal_tiling_features);
    }

    // Create logical device & compile our real Mali BC1-BC5 compute shader SPIR-V!
    let prio = 1.0f32;
    let qci = VkDeviceQueueCreateInfo {
        s_type: 2, // VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        queue_family_index: 0,
        queue_count: 1,
        p_queue_priorities: &prio,
    };
    let dci = VkDeviceCreateInfo {
        s_type: 3, // VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        queue_create_info_count: 1,
        p_queue_create_infos: &qci,
        enabled_layer_count: 0,
        pp_enabled_layer_names: core::ptr::null(),
        enabled_extension_count: 0,
        pp_enabled_extension_names: core::ptr::null(),
        p_enabled_features: core::ptr::null(),
    };
    let mut device: u64 = 0;
    let rc_dev = vk_create_device(phys, &dci, core::ptr::null(), &mut device);
    println!("  vkCreateDevice rc={} device=0x{:X}", rc_dev, device);
    if rc_dev != 0 {
        return;
    }

    let mut aligned_spv = vec![0u32; SPIRV_BYTES.len() / 4];
    for (i, ch) in SPIRV_BYTES.chunks_exact(4).enumerate() {
        aligned_spv[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
    }
    let smci = VkShaderModuleCreateInfo {
        s_type: 16, // VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        code_size: SPIRV_BYTES.len(),
        p_code: aligned_spv.as_ptr(),
    };
    let mut sm: u64 = 0;
    let rc_sm = vk_create_shader(device, &smci, core::ptr::null(), &mut sm);
    println!("  vkCreateShaderModule(bcn_decompress.spv, {}B) rc={}", SPIRV_BYTES.len(), rc_sm);

    let bindings = [
        VkDescriptorSetLayoutBinding {
            binding: 0,
            descriptor_type: 7, // STORAGE_BUFFER
            descriptor_count: 1,
            stage_flags: 0x20, // COMPUTE_BIT
            p_immutable_samplers: core::ptr::null(),
        },
        VkDescriptorSetLayoutBinding {
            binding: 1,
            descriptor_type: 3, // STORAGE_IMAGE
            descriptor_count: 1,
            stage_flags: 0x20,
            p_immutable_samplers: core::ptr::null(),
        },
    ];
    let dslci = VkDescriptorSetLayoutCreateInfo {
        s_type: 32,
        p_next: core::ptr::null(),
        flags: 0,
        binding_count: 2,
        p_bindings: bindings.as_ptr(),
    };
    let mut dsl: u64 = 0;
    let rc_dsl = vk_create_dsl(device, &dslci, core::ptr::null(), &mut dsl);

    let pcr = VkPushConstantRange {
        stage_flags: 0x20,
        offset: 0,
        size: 16,
    };
    let plci = VkPipelineLayoutCreateInfo {
        s_type: 30,
        p_next: core::ptr::null(),
        flags: 0,
        set_layout_count: 1,
        p_set_layouts: &dsl,
        push_constant_range_count: 1,
        p_push_constant_ranges: &pcr,
    };
    let mut pl: u64 = 0;
    let rc_pl = vk_create_pl(device, &plci, core::ptr::null(), &mut pl);

    let entry = CString::new("main").unwrap();
    let cpci = VkComputePipelineCreateInfo {
        s_type: 29, // VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        stage: VkPipelineShaderStageCreateInfo {
            s_type: 18,
            p_next: core::ptr::null(),
            flags: 0,
            stage: 0x20,
            module: sm,
            p_name: entry.as_ptr(),
            p_specialization_info: core::ptr::null(),
        },
        layout: pl,
        base_pipeline_handle: 0,
        base_pipeline_index: -1,
    };
    let mut pipe: u64 = 0;
    let rc_cp = vk_create_cp(device, 0, 1, &cpci, core::ptr::null(), &mut pipe);
    println!(
        "  vkCreateComputePipelines(bcn_decompress.spv on Mali) dsl={} pl={} pipeline_rc={} handle=0x{:X}",
        rc_dsl, rc_pl, rc_cp, pipe
    );
}
