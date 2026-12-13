/// Vulkan VkFormat constants for desktop BC1–BC7 and Mali-G720 hardware target formats.
pub const VK_FORMAT_R8_UNORM: i32 = 9;
pub const VK_FORMAT_R8_SNORM: i32 = 10;
pub const VK_FORMAT_R8G8_UNORM: i32 = 16;
pub const VK_FORMAT_R8G8_SNORM: i32 = 17;
pub const VK_FORMAT_R8G8B8A8_UNORM: i32 = 37;
pub const VK_FORMAT_R8G8B8A8_SRGB: i32 = 43;
pub const VK_FORMAT_R16G16B16A16_SFLOAT: i32 = 97;

pub const VK_FORMAT_BC1_RGB_UNORM_BLOCK: i32 = 131;
pub const VK_FORMAT_BC1_RGB_SRGB_BLOCK: i32 = 132;
pub const VK_FORMAT_BC1_RGBA_UNORM_BLOCK: i32 = 133;
pub const VK_FORMAT_BC1_RGBA_SRGB_BLOCK: i32 = 134;
pub const VK_FORMAT_BC2_UNORM_BLOCK: i32 = 135;
pub const VK_FORMAT_BC2_SRGB_BLOCK: i32 = 136;
pub const VK_FORMAT_BC3_UNORM_BLOCK: i32 = 137;
pub const VK_FORMAT_BC3_SRGB_BLOCK: i32 = 138;
pub const VK_FORMAT_BC4_UNORM_BLOCK: i32 = 139;
pub const VK_FORMAT_BC4_SNORM_BLOCK: i32 = 140;
pub const VK_FORMAT_BC5_UNORM_BLOCK: i32 = 141;
pub const VK_FORMAT_BC5_SNORM_BLOCK: i32 = 142;
pub const VK_FORMAT_BC6H_UFLOAT_BLOCK: i32 = 143;
pub const VK_FORMAT_BC6H_SFLOAT_BLOCK: i32 = 144;
pub const VK_FORMAT_BC7_UNORM_BLOCK: i32 = 145;
pub const VK_FORMAT_BC7_SRGB_BLOCK: i32 = 146;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcnKind {
    Bc1Rgb,
    Bc1Rgba,
    Bc2,
    Bc3,
    Bc4Unorm,
    Bc4Snorm,
    Bc5Unorm,
    Bc5Snorm,
    Bc6hUfloat,
    Bc6hSfloat,
    Bc7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BcnRemap {
    pub kind: BcnKind,
    pub original_format: i32,
    /// Actual VkFormat allocated on ARM Mali-G720 MC8
    pub mali_image_format: i32,
    /// Non-sRGB storage image format used by the compute shader `imageStore`
    pub compute_storage_format: i32,
    pub is_srgb: bool,
    pub bytes_per_block: usize,
    pub decoded_bytes_per_pixel: usize,
}

/// Returns remapping descriptor if `vk_format` is a desktop BC1–BC7 format unsupported on Mali-G720.
pub fn remap_bcn_format(vk_format: i32) -> Option<BcnRemap> {
    remap_bcn_format_ex(vk_format, false)
}

/// Remapping descriptor with optional compact `R8_UNORM` / `R8G8_UNORM` targets for BC4/BC5
/// (4x / 2x VRAM savings when `shaderStorageImageExtendedFormats` is active on Mali-G720).
pub fn remap_bcn_format_ex(vk_format: i32, compact_r8_rg8: bool) -> Option<BcnRemap> {
    let r = match vk_format {
        VK_FORMAT_BC1_RGB_UNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc1Rgb,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_UNORM,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: false,
            bytes_per_block: 8,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC1_RGB_SRGB_BLOCK => BcnRemap {
            kind: BcnKind::Bc1Rgb,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_SRGB,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: true,
            bytes_per_block: 8,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC1_RGBA_UNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc1Rgba,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_UNORM,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: false,
            bytes_per_block: 8,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC1_RGBA_SRGB_BLOCK => BcnRemap {
            kind: BcnKind::Bc1Rgba,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_SRGB,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: true,
            bytes_per_block: 8,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC2_UNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc2,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_UNORM,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: false,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC2_SRGB_BLOCK => BcnRemap {
            kind: BcnKind::Bc2,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_SRGB,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: true,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC3_UNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc3,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_UNORM,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: false,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC3_SRGB_BLOCK => BcnRemap {
            kind: BcnKind::Bc3,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_SRGB,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: true,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC4_UNORM_BLOCK => {
            let (fmt, bpp) = if compact_r8_rg8 {
                (VK_FORMAT_R8_UNORM, 1)
            } else {
                (VK_FORMAT_R8G8B8A8_UNORM, 4)
            };
            BcnRemap {
                kind: BcnKind::Bc4Unorm,
                original_format: vk_format,
                mali_image_format: fmt,
                compute_storage_format: fmt,
                is_srgb: false,
                bytes_per_block: 8,
                decoded_bytes_per_pixel: bpp,
            }
        }
        VK_FORMAT_BC4_SNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc4Snorm,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8_SNORM,
            compute_storage_format: VK_FORMAT_R8_SNORM,
            is_srgb: false,
            bytes_per_block: 8,
            decoded_bytes_per_pixel: 1,
        },
        VK_FORMAT_BC5_UNORM_BLOCK => {
            let (fmt, bpp) = if compact_r8_rg8 {
                (VK_FORMAT_R8G8_UNORM, 2)
            } else {
                (VK_FORMAT_R8G8B8A8_UNORM, 4)
            };
            BcnRemap {
                kind: BcnKind::Bc5Unorm,
                original_format: vk_format,
                mali_image_format: fmt,
                compute_storage_format: fmt,
                is_srgb: false,
                bytes_per_block: 16,
                decoded_bytes_per_pixel: bpp,
            }
        }
        VK_FORMAT_BC5_SNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc5Snorm,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8_SNORM,
            compute_storage_format: VK_FORMAT_R8G8_SNORM,
            is_srgb: false,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 2,
        },
        VK_FORMAT_BC6H_UFLOAT_BLOCK => BcnRemap {
            kind: BcnKind::Bc6hUfloat,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R16G16B16A16_SFLOAT,
            compute_storage_format: VK_FORMAT_R16G16B16A16_SFLOAT,
            is_srgb: false,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 8,
        },
        VK_FORMAT_BC6H_SFLOAT_BLOCK => BcnRemap {
            kind: BcnKind::Bc6hSfloat,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R16G16B16A16_SFLOAT,
            compute_storage_format: VK_FORMAT_R16G16B16A16_SFLOAT,
            is_srgb: false,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 8,
        },
        VK_FORMAT_BC7_UNORM_BLOCK => BcnRemap {
            kind: BcnKind::Bc7,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_UNORM,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: false,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 4,
        },
        VK_FORMAT_BC7_SRGB_BLOCK => BcnRemap {
            kind: BcnKind::Bc7,
            original_format: vk_format,
            mali_image_format: VK_FORMAT_R8G8B8A8_SRGB,
            compute_storage_format: VK_FORMAT_R8G8B8A8_UNORM,
            is_srgb: true,
            bytes_per_block: 16,
            decoded_bytes_per_pixel: 4,
        },
        _ => return None,
    };
    Some(r)
}
