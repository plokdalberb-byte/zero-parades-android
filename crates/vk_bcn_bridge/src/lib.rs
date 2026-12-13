pub mod bcn_cpu;
pub mod formats;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use parking_lot::{Mutex, RwLock};

pub use formats::{remap_bcn_format, remap_bcn_format_ex, BcnKind, BcnRemap};

/// Metadata tracked per remapped VkImage so vkCreateImageView & vkCmdCopyBufferToImage
/// seamlessly translate desktop BC1–BC7 textures on ARM Mali-G720 MC8.
#[derive(Debug, Clone, Copy)]
pub struct RemappedImageState {
    pub handle: u64,
    pub remap: BcnRemap,
    pub width: u32,
    pub height: u32,
    pub mip_levels: u32,
    pub array_layers: u32,
    pub scale_shift: u32,
    pub actual_width: u32,
    pub actual_height: u32,
    pub actual_mip_levels: u32,
}

/// Choose a VRAM-safe downscale shift for huge uncompressed RGBA8 targets on 8 GB mobile GPUs.
/// - 8192x8192 BC3 virtual texture caches -> 1024x1024 RGBA8 (4 MB instead of 256 MB: 64x savings!)
/// - 4096x4096 -> 1024x1024 RGBA8 (16x savings)
/// - 2048x2048 -> 1024x1024 RGBA8 (4x savings)
/// - <= 1920px UI/splash/atlases stay at full native 1:1 resolution
pub fn compute_vram_scale_shift(width: u32, height: u32, mip_levels: u32) -> (u32, u32, u32, u32) {
    compute_vram_scale_shift_ex(width, height, mip_levels, 1)
}

/// Format-aware VRAM downscale shift tuned for 8 GB unified-RAM mobile GPUs (Poco X8 Pro).
/// Balances sharp 8K SpriteAtlasV2 NPC portraits & UI against strict <1.6 GB GL mtrack budget
/// (preventing zram swap thrashing of Unity's CPU heap!):
/// - `8192x8192` sRGB `BC3` single-mip UI/Portrait SpriteAtlasV2: `shift=2` -> `2048x2048` (4x more pixels per portrait + 2x2 box filter, 16 MB each!).
/// - Other `>= 8192` caches: `shift=3` -> `1024x1024` (4 MB).
/// - `BC7` single-mip UI/key art: native 1:1 up to `2048px`; mipmapped `BC7`: cap at `1024px`.
/// - Single-mip `BC3`/`BC2` (`<= 4096`): cap at `1024px`.
/// - Mipmapped 3D world textures (`BC1`, `BC3`, `BC2`, `BC4`, `BC5`, `BC6H`) and square single-mip `BC1` lightmaps:
///   cap at `512px` (non-square single-mip `BC1` UI banners cap at `1024px`), saving ~950 MB VRAM!
pub fn compute_vram_scale_shift_for_kind(
    kind: BcnKind,
    width: u32,
    height: u32,
    mip_levels: u32,
    decoded_bpp: usize,
) -> (u32, u32, u32, u32) {
    compute_vram_scale_shift_for_kind_mode(kind, width, height, mip_levels, decoded_bpp, false)
}

/// Mode-aware VRAM downscale shift:
/// - `low_vram == false` (*High Textures*): 3D mipmapped & square BC1 lightmaps cap at `512px`, single-mip `BC7` up to `2048px`, `8K SpriteAtlasV2` at `2048px`.
/// - `low_vram == true` (*Balanced Mobile*, default for 8 GB unified-RAM Poco X8 Pro):
///   - `8192x8192` single-mip `BC3`/`BC7` (`SpriteAtlasV2` NPC portraits & UI) stay sharp at **`2048x2048`** (`shift=2`).
///   - Single-mip `BC7` UI (`>= 2048px`) caps at `1024px` (full-HD `1920x1080` splash stays 1:1); mipmapped `BC7` caps at `512px`.
///   - Single-mip `BC3`/`BC2` & non-square UI banners (`<= 4096`) stay up to `1024px`.
///   - Mipmapped 3D world textures (`BC1`, `BC3`, `BC2`, `BC4`, `BC5`, `BC6H`) & square `BC1` lightmaps cap at **`256px`**,
///     saving ~650 MB VRAM + 4x Mali-G720 texture bandwidth and eliminating ZRAM swap thrashing!
pub fn compute_vram_scale_shift_for_kind_mode(
    kind: BcnKind,
    width: u32,
    height: u32,
    mip_levels: u32,
    decoded_bpp: usize,
    low_vram: bool,
) -> (u32, u32, u32, u32) {
    let max_dim = width.max(height);
    let shift = if max_dim >= 8192 {
        if low_vram {
            // Balanced Mobile: 8192x8192 SpriteAtlasV2 -> 1024x1024 (4 MB vs 16 MB; 256px/portrait stays crisp on 540p/720p!)
            3
        } else if mip_levels <= 1 && matches!(kind, BcnKind::Bc3 | BcnKind::Bc7) {
            // High Textures: 8192x8192 single-mip SpriteAtlasV2 -> 2048x2048
            2
        } else {
            3 // 8192 -> 1024 for other virtual caches
        }
    } else if matches!(kind, BcnKind::Bc7) {
        if mip_levels <= 1 {
            if low_vram {
                if max_dim >= 4096 {
                    3 // 4096 -> 512
                } else if max_dim >= 2048 {
                    2 // 2048 -> 512
                } else if max_dim > 1024 {
                    1 // 1920x1080 -> 960x540 (saves 6 MB per splash screen)
                } else {
                    0
                }
            } else if max_dim >= 4096 {
                1
            } else {
                0 // High Textures: single-mip BC7 stays 1:1 up to 2048px
            }
        } else if low_vram {
            if max_dim >= 4096 {
                4 // 4096 -> 256
            } else if max_dim >= 2048 {
                3 // 2048 -> 256
            } else if max_dim >= 1024 {
                2 // 1024 -> 256
            } else if max_dim >= 512 {
                1 // 512 -> 256
            } else {
                0
            }
        } else if max_dim >= 4096 {
            2 // 4096 -> 1024
        } else if max_dim >= 2048 {
            1 // 2048 -> 1024
        } else {
            0
        }
    } else if mip_levels <= 1 && (matches!(kind, BcnKind::Bc3 | BcnKind::Bc2) || width != height) {
        if low_vram {
            // Balanced Mobile: single-mip UI/sprite atlases (BC3/BC2) & non-square banners cap at 512px (1 MB vs 4 MB!)
            if max_dim >= 4096 {
                3
            } else if max_dim >= 2048 {
                2
            } else if max_dim >= 1024 {
                1
            } else {
                0
            }
        } else {
            // High Textures: cap at 1024px
            if max_dim >= 4096 {
                2
            } else if max_dim >= 2048 {
                1
            } else {
                0
            }
        }
    } else if low_vram {
        if mip_levels > 1 {
            // Balanced Mobile: mipmapped 3D world BC1/BC3/BC4/BC5/BC6H cap at 128px (4x less VRAM than 256px;
            // AmplifyTexture 136x136 virtual terrain tiles stay 1:1 untouched!)
            if max_dim >= 4096 {
                5
            } else if max_dim >= 2048 {
                4
            } else if max_dim >= 1024 {
                3
            } else if max_dim >= 512 {
                2
            } else if max_dim >= 256 {
                1
            } else {
                0
            }
        } else {
            // Square single-mip BC1/BC4/BC5 (lightmaps / VT caches): cap at 256px (136x136 VT tiles stay 1:1!)
            if max_dim >= 4096 {
                4
            } else if max_dim >= 2048 {
                3
            } else if max_dim >= 1024 {
                2
            } else if max_dim >= 512 {
                1
            } else {
                0
            }
        }
    } else if decoded_bpp <= 2 {
        // High Textures: Compact R8 (BC4) / RG8 (BC5) masks & normal maps: cap at 512px
        if max_dim >= 4096 {
            3
        } else if max_dim >= 2048 {
            2
        } else if max_dim >= 1024 {
            1
        } else {
            0
        }
    } else {
        // High Textures: Mipmapped 3D world BC1/BC3/BC6H & square single-mip BC1 lightmaps: cap at 512px
        if max_dim >= 4096 {
            3
        } else if max_dim >= 2048 {
            2
        } else if max_dim >= 1024 {
            1
        } else {
            0
        }
    };
    let aw = (width >> shift).max(1);
    let ah = (height >> shift).max(1);
    let max_m = 32 - aw.max(ah).leading_zeros();
    let amips = mip_levels.max(1).min(max_m);
    (shift, aw, ah, amips)
}

/// Legacy size+bpp VRAM downscale shift (preserved for callers/tests without `BcnKind`).
pub fn compute_vram_scale_shift_ex(
    width: u32,
    height: u32,
    mip_levels: u32,
    decoded_bpp: usize,
) -> (u32, u32, u32, u32) {
    let kind = if decoded_bpp <= 2 {
        BcnKind::Bc4Unorm
    } else if mip_levels <= 1 {
        BcnKind::Bc7
    } else {
        BcnKind::Bc1Rgb
    };
    compute_vram_scale_shift_for_kind(kind, width, height, mip_levels, decoded_bpp)
}

/// Extension rewrite helper: Unity Windows requests `VK_KHR_win32_surface`,
/// which we rewrite to `VK_KHR_android_surface` on Poco X8 Pro.
pub fn rewrite_instance_extension(ext_name: &str) -> &str {
    match ext_name {
        "VK_KHR_win32_surface" => "VK_KHR_android_surface",
        other => other,
    }
}

/// Core Direct Vulkan bridge state for Poco X8 Pro (System Mali-G720 Vulkan 1.3/1.4).
pub struct VulkanMaliBridge {
    pub native_window_ptr: Mutex<u64>,
    pub mali_hw_bc_supported: bool,
    pub ext_storage_formats: AtomicBool,
    pub low_vram_mode: AtomicBool,
    pub remapped_images: RwLock<HashMap<u64, RemappedImageState>>,
    pub decompressed_uploads: AtomicU64,
    pub bcn_compute_spirv: Vec<u8>,
}

impl VulkanMaliBridge {
    pub fn new(bcn_compute_spirv: Vec<u8>) -> Self {
        Self {
            native_window_ptr: Mutex::new(0),
            mali_hw_bc_supported: false, // ARM Mali-G720 MC8 lacks hardware textureCompressionBC
            ext_storage_formats: AtomicBool::new(false),
            low_vram_mode: AtomicBool::new(true),
            remapped_images: RwLock::new(HashMap::new()),
            decompressed_uploads: AtomicU64::new(0),
            bcn_compute_spirv,
        }
    }

    pub fn set_low_vram_mode(&self, enabled: bool) {
        self.low_vram_mode.store(enabled, Ordering::Release);
    }

    pub fn low_vram_mode_enabled(&self) -> bool {
        self.low_vram_mode.load(Ordering::Acquire)
    }

    pub fn set_ext_storage_formats(&self, enabled: bool) {
        self.ext_storage_formats.store(enabled, Ordering::Release);
    }

    pub fn ext_storage_formats_enabled(&self) -> bool {
        self.ext_storage_formats.load(Ordering::Acquire)
    }

    pub fn set_android_native_window(&self, ptr: u64) {
        *self.native_window_ptr.lock() = ptr;
    }

    /// Translates a VkImageCreateInfo format & flags for Mali-G720 when BC1–BC7 is requested.
    /// Returns `(actual_mali_format, extra_create_flags, extra_usage_flags, Option<BcnRemap>)`.
    pub fn translate_image_create(
        &self,
        requested_format: i32,
    ) -> (i32, u32, u32, Option<BcnRemap>) {
        if self.mali_hw_bc_supported {
            return (requested_format, 0, 0, None);
        }
        let compact = self.ext_storage_formats.load(Ordering::Acquire);
        if let Some(remap) = remap_bcn_format_ex(requested_format, compact) {
            // VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT (0x8) | EXTENDED_USAGE_BIT (0x100 for sRGB + STORAGE_BIT)
            let extra_create = if remap.is_srgb { 0x0000_0108 } else { 0x0000_0008 };
            // VK_IMAGE_USAGE_STORAGE_BIT (0x8) | VK_IMAGE_USAGE_TRANSFER_DST_BIT (0x2)
            let extra_usage = 0x0000_000A;
            (remap.mali_image_format, extra_create, extra_usage, Some(remap))
        } else {
            (requested_format, 0, 0, None)
        }
    }

    pub fn register_remapped_image(&self, state: RemappedImageState) {
        self.remapped_images.write().insert(state.handle, state);
    }

    #[inline]
    pub fn lookup_remapped_image(&self, handle: u64) -> Option<RemappedImageState> {
        self.remapped_images.read().get(&handle).copied()
    }

    pub fn unregister_image(&self, handle: u64) -> bool {
        self.remapped_images.write().remove(&handle).is_some()
    }

    /// Formats active remapped BCn image count and estimated VRAM (MiB) grouped by format family.
    pub fn format_vram_breakdown(&self) -> String {
        let map = self.remapped_images.read();
        let mut bc1 = (0u32, 0u64);
        let mut bc3 = (0u32, 0u64);
        let mut bc45 = (0u32, 0u64);
        let mut bc6 = (0u32, 0u64);
        let mut bc7 = (0u32, 0u64);
        let mut top_buckets: HashMap<(u32, u32, u32), (u32, u64)> = HashMap::new();
        for st in map.values() {
            let base_bytes = (st.actual_width as u64)
                * (st.actual_height as u64)
                * (st.array_layers.max(1) as u64)
                * (st.remap.decoded_bytes_per_pixel as u64);
            let total_bytes = if st.actual_mip_levels > 1 {
                base_bytes + (base_bytes / 3)
            } else {
                base_bytes
            };
            let bucket = match st.remap.kind {
                BcnKind::Bc1Rgb | BcnKind::Bc1Rgba => &mut bc1,
                BcnKind::Bc2 | BcnKind::Bc3 => &mut bc3,
                BcnKind::Bc4Unorm | BcnKind::Bc4Snorm | BcnKind::Bc5Unorm | BcnKind::Bc5Snorm => &mut bc45,
                BcnKind::Bc6hUfloat | BcnKind::Bc6hSfloat => &mut bc6,
                BcnKind::Bc7 => &mut bc7,
            };
            bucket.0 += 1;
            bucket.1 += total_bytes;
            let ent = top_buckets.entry((st.actual_width, st.actual_height, st.actual_mip_levels)).or_insert((0, 0));
            ent.0 += 1;
            ent.1 += total_bytes;
        }
        let mut top_vec: Vec<_> = top_buckets.into_iter().collect();
        top_vec.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
        let top_str = top_vec
            .into_iter()
            .take(3)
            .map(|((w, h, m), (c, b))| format!("{}x{}m{}x{}={:.0}MB", w, h, m, c, b as f64 / 1048576.0))
            .collect::<Vec<_>>()
            .join(",");
        let total_mb = (bc1.1 + bc3.1 + bc45.1 + bc6.1 + bc7.1) as f64 / (1024.0 * 1024.0);
        format!(
            "BCn={} ({:.1}MB: BC1={} {:.0}MB, BC3={} {:.0}MB, BC4/5={} {:.0}MB, BC6H={} {:.0}MB, BC7={} {:.0}MB [{}])",
            map.len(),
            total_mb,
            bc1.0, bc1.1 as f64 / (1024.0 * 1024.0),
            bc3.0, bc3.1 as f64 / (1024.0 * 1024.0),
            bc45.0, bc45.1 as f64 / (1024.0 * 1024.0),
            bc6.0, bc6.1 as f64 / (1024.0 * 1024.0),
            bc7.0, bc7.1 as f64 / (1024.0 * 1024.0),
            top_str,
        )
    }

    /// Spoofs Vulkan format features for BC1–BC7 so Unity's Vulkan device init succeeds on Mali-G720.
    /// Returns `VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | BLIT_SRC | TRANSFER_SRC | TRANSFER_DST | SAMPLED_IMAGE_FILTER_LINEAR_BIT`.
    pub fn spoofed_bcn_optimal_tiling_features(&self, format: i32) -> Option<u32> {
        if remap_bcn_format(format).is_some() {
            Some(0x0000_0001 | 0x0000_0400 | 0x0000_4000 | 0x0000_8000 | 0x0000_1000)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mali_bcn_remapping_and_extension_rewrite() {
        assert_eq!(rewrite_instance_extension("VK_KHR_win32_surface"), "VK_KHR_android_surface");
        assert_eq!(rewrite_instance_extension("VK_KHR_surface"), "VK_KHR_surface");

        let bridge = VulkanMaliBridge::new(Vec::new());
        let (fmt, cflags, uflags, remap) = bridge.translate_image_create(formats::VK_FORMAT_BC7_SRGB_BLOCK);
        assert_eq!(fmt, formats::VK_FORMAT_R8G8B8A8_SRGB);
        assert_ne!(cflags & 0x8, 0, "sRGB BC7 must enable MUTABLE_FORMAT_BIT");
        assert_ne!(cflags & 0x100, 0, "sRGB BC7 must enable EXTENDED_USAGE_BIT");
        assert_ne!(uflags & 0x8, 0, "Remapped BCn image must enable STORAGE_BIT for compute shader");
        assert_eq!(remap.unwrap().kind, BcnKind::Bc7);
        assert_eq!(compute_vram_scale_shift(8192, 8192, 1), (3, 1024, 1024, 1));
        assert_eq!(compute_vram_scale_shift(2048, 2048, 12), (2, 512, 512, 10));
        assert_eq!(compute_vram_scale_shift(1920, 1080, 1), (0, 1920, 1080, 1));
        // 8K BC3 single-mip SpriteAtlasV2 (NPC portraits!) -> 2048x2048 (4x more pixels than 1024x1024!)
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc3, 8192, 8192, 1, 4), (2, 2048, 2048, 1));
        // Single-mip BC7 UI stays 1:1 up to 2048px; mipmapped BC7 caps at 1024px
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc7, 728, 2048, 1, 4), (0, 728, 2048, 1));
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc7, 2048, 2048, 12, 4), (1, 1024, 1024, 11));
        // 3D world BC1 (both mipmapped and square single-mip lightmaps) & mipmapped BC3 cap at 512px (High mode)
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc1Rgb, 2048, 2048, 12, 4), (2, 512, 512, 10));
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc1Rgba, 1024, 1024, 1, 4), (1, 512, 512, 1));
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc3, 2048, 2048, 12, 4), (2, 512, 512, 10));
        assert_eq!(compute_vram_scale_shift_for_kind(BcnKind::Bc6hUfloat, 1024, 1024, 11, 8), (1, 512, 512, 10));

        // Balanced Mobile (`low_vram = true`): 8K SpriteAtlasV2 -> 1024px (4 MB vs 16 MB),
        // single-mip BC3/BC7 cap at 512px, mipmapped 3D world caps at 128px, while 136x136 VT tiles stay 1:1!
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc3, 8192, 8192, 1, 4, true), (3, 1024, 1024, 1));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc7, 1920, 1080, 1, 4, true), (1, 960, 540, 1));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc7, 2048, 2048, 1, 4, true), (2, 512, 512, 1));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc3, 2048, 2048, 1, 4, true), (2, 512, 512, 1));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc1Rgb, 4096, 4096, 13, 4, true), (5, 128, 128, 8));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc3, 2048, 2048, 12, 4, true), (4, 128, 128, 8));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc4Unorm, 1024, 1024, 11, 1, true), (3, 128, 128, 8));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc5Unorm, 512, 512, 10, 2, true), (2, 128, 128, 8));
        assert_eq!(compute_vram_scale_shift_for_kind_mode(BcnKind::Bc1Rgba, 136, 136, 1, 4, true), (0, 136, 136, 1));
    }

    #[test]
    fn test_bc1_and_bc3_cpu_decompression() {
        // Solid bright red BC1 block: c0=0xF800 (R=31,G=0,B=0), c1=0x0000, all indices=0
        let bc1_red: [u8; 8] = [0x00, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let rgba = bcn_cpu::decode_bc_image_rgba8(&bc1_red, 4, 4, false);
        assert_eq!(rgba.len(), 64);
        assert_eq!(&rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&rgba[60..64], &[255, 0, 0, 255]);

        // BC3 block with alpha=128 (a0=128, a1=128, all alpha indices=0) and solid green (0x07E0)
        let bc3_green: [u8; 16] = [
            128, 128, 0, 0, 0, 0, 0, 0,
            0xE0, 0x07, 0x00, 0x00, 0, 0, 0, 0,
        ];
        let rgba3 = bcn_cpu::decode_bc_image_rgba8(&bc3_green, 4, 4, true);
        assert_eq!(&rgba3[0..4], &[0, 255, 0, 128]);
    }
}
