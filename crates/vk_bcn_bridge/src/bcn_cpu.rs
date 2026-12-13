/// Pixel-exact CPU BC1 / BC2 / BC3 / BC4 / BC5 decoders used as staging fallback and GPU shader reference.

fn rgb565_to_rgba8(c: u16) -> [u8; 4] {
    let r = ((c >> 11) & 0x1F) as u32;
    let g = ((c >> 5) & 0x3F) as u32;
    let b = (c & 0x1F) as u32;
    [
        ((r << 3) | (r >> 2)) as u8,
        ((g << 2) | (g >> 4)) as u8,
        ((b << 3) | (b >> 2)) as u8,
        255,
    ]
}

pub fn decode_bc1_block(block: &[u8; 8], punchthrough_alpha: bool) -> [[u8; 4]; 16] {
    let c0 = u16::from_le_bytes([block[0], block[1]]);
    let c1 = u16::from_le_bytes([block[2], block[3]]);
    let p0 = rgb565_to_rgba8(c0);
    let p1 = rgb565_to_rgba8(c1);

    let mut pal = [p0, p1, [0; 4], [0; 4]];
    if c0 > c1 || !punchthrough_alpha {
        for ch in 0..3 {
            pal[2][ch] = ((2 * p0[ch] as u32 + p1[ch] as u32 + 1) / 3) as u8;
            pal[3][ch] = ((p0[ch] as u32 + 2 * p1[ch] as u32 + 1) / 3) as u8;
        }
        pal[2][3] = 255;
        pal[3][3] = 255;
    } else {
        for ch in 0..3 {
            pal[2][ch] = ((p0[ch] as u32 + p1[ch] as u32) / 2) as u8;
            pal[3][ch] = 0;
        }
        pal[2][3] = 255;
        pal[3][3] = 0;
    }

    let indices = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
    let mut out = [[0u8; 4]; 16];
    for i in 0..16 {
        out[i] = pal[((indices >> (i * 2)) & 3) as usize];
    }
    out
}

pub fn decode_bc4_unorm_block(block: &[u8; 8]) -> [u8; 16] {
    let a0 = block[0] as u32;
    let a1 = block[1] as u32;
    let mut pal = [0u8; 8];
    pal[0] = a0 as u8;
    pal[1] = a1 as u8;
    if a0 > a1 {
        for i in 1..=6 {
            pal[i + 1] = (((7 - i as u32) * a0 + (i as u32) * a1 + 3) / 7) as u8;
        }
    } else {
        for i in 1..=4 {
            pal[i + 1] = (((5 - i as u32) * a0 + (i as u32) * a1 + 2) / 5) as u8;
        }
        pal[6] = 0;
        pal[7] = 255;
    }

    let bits: u64 = (block[2] as u64)
        | ((block[3] as u64) << 8)
        | ((block[4] as u64) << 16)
        | ((block[5] as u64) << 24)
        | ((block[6] as u64) << 32)
        | ((block[7] as u64) << 40);

    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = pal[((bits >> (i * 3)) & 7) as usize];
    }
    out
}

pub fn decode_bc3_block(block: &[u8; 16]) -> [[u8; 4]; 16] {
    let alpha_blk: [u8; 8] = block[0..8].try_into().unwrap();
    let color_blk: [u8; 8] = block[8..16].try_into().unwrap();
    let alphas = decode_bc4_unorm_block(&alpha_blk);
    let mut colors = decode_bc1_block(&color_blk, false);
    for i in 0..16 {
        colors[i][3] = alphas[i];
    }
    colors
}

pub fn decode_bc5_unorm_block(block: &[u8; 16]) -> [[u8; 2]; 16] {
    let r_blk: [u8; 8] = block[0..8].try_into().unwrap();
    let g_blk: [u8; 8] = block[8..16].try_into().unwrap();
    let rs = decode_bc4_unorm_block(&r_blk);
    let gs = decode_bc4_unorm_block(&g_blk);
    let mut out = [[0u8; 2]; 16];
    for i in 0..16 {
        out[i] = [rs[i], gs[i]];
    }
    out
}

/// Decodes a full BC1/BC3 image into RGBA8 (`width * height * 4` bytes).
pub fn decode_bc_image_rgba8(src: &[u8], width: usize, height: usize, is_bc3: bool) -> Vec<u8> {
    let bx_count = (width + 3) / 4;
    let by_count = (height + 3) / 4;
    let bsz = if is_bc3 { 16 } else { 8 };
    let mut dst = vec![0u8; width * height * 4];

    for by in 0..by_count {
        for bx in 0..bx_count {
            let off = (by * bx_count + bx) * bsz;
            if off + bsz > src.len() {
                break;
            }
            let pixels = if is_bc3 {
                let blk: [u8; 16] = src[off..off + 16].try_into().unwrap();
                decode_bc3_block(&blk)
            } else {
                let blk: [u8; 8] = src[off..off + 8].try_into().unwrap();
                decode_bc1_block(&blk, true)
            };
            for py in 0..4 {
                let y = by * 4 + py;
                if y >= height { continue; }
                for px in 0..4 {
                    let x = bx * 4 + px;
                    if x >= width { continue; }
                    let di = (y * width + x) * 4;
                    dst[di..di + 4].copy_from_slice(&pixels[py * 4 + px]);
                }
            }
        }
    }
    dst
}
