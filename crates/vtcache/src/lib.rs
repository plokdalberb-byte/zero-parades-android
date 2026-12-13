pub const DLL_HASH: u64 = 0x49e001464742a1dc;
pub const MAX: usize = 34 * 34 * 16;
extern "C" {
    fn zp_unpack(src: *const u8, len: u32, dst: *mut u8, size: u32) -> i32;
}
pub fn size(src: &[u8]) -> Option<usize> {
    if !(74..=65535).contains(&src.len())
        || src[..4] != [0x48, 0x78, 0, 74]
        || u32::from_be_bytes(src[6..10].try_into().ok()?) as usize != src.len()
        || src[12..18] != [0, 136, 0, 136, 1, 1]
    {
        return None;
    }
    match src[18] {
        0 => Some(MAX / 2),
        7 => Some(MAX),
        _ => None,
    }
}
pub fn unpack(src: &[u8], dst: &mut [u8]) -> bool {
    size(src) == Some(dst.len())
        && unsafe {
            zp_unpack(
                src.as_ptr(),
                src.len() as u32,
                dst.as_mut_ptr(),
                dst.len() as u32,
            ) == 1
        }
}
use sha2::{Digest, Sha256};
pub const MAGIC: &[u8; 8] = b"ZPVT0001";
pub const LIMIT: u64 = 3 << 30;
pub const HEADER: usize = 64;
pub const ROW: usize = 32;
pub const MAX_ROWS: usize = 348_000;
pub type Key = [u8; 16];
pub fn key(bytes: &[u8]) -> Key {
    Sha256::digest(bytes)[..16].try_into().unwrap()
}
pub fn make_header(index: &[u8], file_len: u64) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..8].copy_from_slice(MAGIC);
    h[8..16].copy_from_slice(&DLL_HASH.to_le_bytes());
    h[16..24].copy_from_slice(&file_len.to_le_bytes());
    h[24..32].copy_from_slice(&(index.len() as u64).to_le_bytes());
    h[32..].copy_from_slice(&Sha256::digest(index));
    h
}
mod routes;
mod pack;
pub use pack::Pack;
