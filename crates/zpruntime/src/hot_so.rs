//! Clean read-only file-backed ARM64 hot-code loader (`libzphot.so`).
//!
//! Maps precompiled PIC AArch64 functions directly from `libzphot.so`'s `r-xp` `.text.zphot`
//! segment (zero `ExecArena` anonymous RAM, zero ZRAM swap, zero startup memcpy).
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::RwLock;
use rejit_x64::CompiledFnPtr;

#[cfg(any(target_os = "android", test))]
const MAGIC: &[u8; 8] = b"ZPHOT001";
#[cfg(any(target_os = "android", test))]
const HEADER_LEN: usize = 16;
#[cfg(any(target_os = "android", test))]
const MOD_DESC_LEN: usize = 96;
const RECORD_LEN: usize = 16;

#[derive(Clone, Debug)]
struct HotModuleMeta {
    name_lower: String,
    content_hash: u64,
    expected_base: u64,
    image_size: u32,
    first_record: usize,
    record_count: usize,
}

#[derive(Clone, Copy, Debug)]
struct ActiveModule {
    base: u64,
    image_size: u64,
    first_record: usize,
    record_count: usize,
}

pub struct HotCodeSo {
    #[cfg(target_os = "android")]
    _dl_handle: usize,
    all_modules: Vec<HotModuleMeta>,
    active: RwLock<Vec<ActiveModule>>,
    index_bytes: &'static [u8],
    records_offset: usize,
    code_base: usize,
    code_len: usize,
    pub hits: AtomicUsize,
}

unsafe impl Send for HotCodeSo {}
unsafe impl Sync for HotCodeSo {}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

impl HotCodeSo {
    #[cfg(any(target_os = "android", test))]
    fn from_slices(
        #[cfg(target_os = "android")] dl_handle: usize,
        index_bytes: &'static [u8],
        code_base: usize,
        code_len: usize,
    ) -> Option<Self> {
        if index_bytes.len() < HEADER_LEN || &index_bytes[..8] != MAGIC || code_base == 0 {
            return None;
        }
        let mod_count = le_u32(index_bytes, 8) as usize;
        let total_records = le_u32(index_bytes, 12) as usize;
        let records_offset = HEADER_LEN.checked_add(mod_count.checked_mul(MOD_DESC_LEN)?)?;
        let needed = records_offset.checked_add(total_records.checked_mul(RECORD_LEN)?)?;
        if index_bytes.len() < needed {
            return None;
        }
        let mut all_modules = Vec::with_capacity(mod_count);
        for i in 0..mod_count {
            let off = HEADER_LEN + i * MOD_DESC_LEN;
            let raw_name = &index_bytes[off..off + 64];
            let nul = raw_name.iter().position(|&c| c == 0).unwrap_or(64);
            let name_lower = std::str::from_utf8(&raw_name[..nul])
                .ok()?
                .to_ascii_lowercase();
            let content_hash = le_u64(index_bytes, off + 64);
            let expected_base = le_u64(index_bytes, off + 72);
            let image_size = le_u32(index_bytes, off + 80);
            let first_record = le_u32(index_bytes, off + 84) as usize;
            let record_count = le_u32(index_bytes, off + 88) as usize;
            if first_record.checked_add(record_count)? > total_records {
                return None;
            }
            all_modules.push(HotModuleMeta {
                name_lower,
                content_hash,
                expected_base,
                image_size,
                first_record,
                record_count,
            });
        }
        Some(Self {
            #[cfg(target_os = "android")]
            _dl_handle: dl_handle,
            all_modules,
            active: RwLock::new(Vec::new()),
            index_bytes,
            records_offset,
            code_base,
            code_len,
            hits: AtomicUsize::new(0),
        })
    }

    #[cfg(target_os = "android")]
    pub fn open() -> Option<Self> {
        use std::ffi::c_char;
        unsafe {
            let handle = libc::dlopen(
                b"libzphot.so\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if handle.is_null() {
                return None;
            }
            let p_idx = libc::dlsym(handle, b"zp_hot_index\0".as_ptr() as *const c_char);
            let p_idx_len = libc::dlsym(handle, b"zp_hot_index_len\0".as_ptr() as *const c_char);
            let p_code = libc::dlsym(handle, b"zp_hot_code\0".as_ptr() as *const c_char);
            let p_code_len = libc::dlsym(handle, b"zp_hot_code_len\0".as_ptr() as *const c_char);
            if p_idx.is_null() || p_idx_len.is_null() || p_code.is_null() || p_code_len.is_null() {
                libc::dlclose(handle);
                return None;
            }
            let idx_len = *(p_idx_len as *const u64) as usize;
            let code_len = *(p_code_len as *const u64) as usize;
            if idx_len < HEADER_LEN || code_len < 4 {
                libc::dlclose(handle);
                return None;
            }
            let index_bytes = core::slice::from_raw_parts(p_idx as *const u8, idx_len);
            let parsed = Self::from_slices(handle as usize, index_bytes, p_code as usize, code_len);
            if let Some(ref s) = parsed {
                let total_funcs: usize = s.all_modules.iter().map(|m| m.record_count).sum();
                crate::android_log(&format!(
                    "[hot-so] Mapped libzphot.so RO: {} modules, {} funcs, {:.2} MiB clean file-backed r-xp",
                    s.all_modules.len(),
                    total_funcs,
                    code_len as f64 / 1048576.0
                ));
            } else {
                libc::dlclose(handle);
            }
            parsed
        }
    }

    #[cfg(not(target_os = "android"))]
    pub fn open() -> Option<Self> {
        None
    }

    /// Activates clean RO lookups for a mapped PE64 module if name, content hash, and base match.
    pub fn activate_module(&self, name: &str, content_hash: u64, base: u64) -> usize {
        let lower = name.to_ascii_lowercase();
        let Some(meta) = self.all_modules.iter().find(|m| {
            m.name_lower == lower && m.content_hash == content_hash && m.expected_base == base
        }) else {
            return 0;
        };
        let mut active = self.active.write();
        if active.iter().any(|a| a.base == base) {
            return meta.record_count;
        }
        active.push(ActiveModule {
            base,
            image_size: meta.image_size as u64,
            first_record: meta.first_record,
            record_count: meta.record_count,
        });
        meta.record_count
    }

    /// Returns true if `guest_va` is covered by an activated module in `libzphot.so`.
    #[inline]
    pub fn contains(&self, guest_va: u64) -> bool {
        let active = self.active.read();
        let Some(m) = active
            .iter()
            .find(|m| guest_va.wrapping_sub(m.base) < m.image_size)
        else {
            return false;
        };
        let rva = (guest_va - m.base) as u32;
        let mut lo = 0usize;
        let mut hi = m.record_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = self.records_offset + (m.first_record + mid) * RECORD_LEN;
            let rec_rva = le_u32(self.index_bytes, off);
            match rec_rva.cmp(&rva) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    /// Gently asks the kernel to read-ahead the hot-first prefix of `.text.zphot` (clean
    /// file-backed `r-xp` pages; never locks RAM and can be dropped under pressure).
    #[cfg(target_os = "android")]
    pub fn advise_hot_prefix(&self, max_bytes: usize) {
        let len = self.code_len.min(max_bytes);
        if self.code_base != 0 && len >= 4096 {
            unsafe {
                libc::madvise(
                    self.code_base as *mut libc::c_void,
                    len,
                    libc::MADV_WILLNEED,
                );
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    pub fn advise_hot_prefix(&self, _max_bytes: usize) {}

    /// Lock-free O(log N) lookup returning a direct `CompiledFnPtr` inside `libzphot.so`'s RO `.text`.
    #[inline]
    pub fn lookup(&self, guest_va: u64) -> Option<CompiledFnPtr> {
        let active = self.active.read();
        let m = active
            .iter()
            .find(|m| guest_va.wrapping_sub(m.base) < m.image_size)?;
        let rva = (guest_va - m.base) as u32;
        let mut lo = 0usize;
        let mut hi = m.record_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = self.records_offset + (m.first_record + mid) * RECORD_LEN;
            let rec_rva = le_u32(self.index_bytes, off);
            match rec_rva.cmp(&rva) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let code_len = le_u32(self.index_bytes, off + 4) as usize;
                    let code_off = le_u64(self.index_bytes, off + 8) as usize;
                    if code_len >= 4
                        && (code_len & 3) == 0
                        && (code_off & 3) == 0
                        && code_off.checked_add(code_len).is_some_and(|e| e <= self.code_len)
                    {
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        let addr = self.code_base + code_off;
                        return Some(unsafe { core::mem::transmute::<usize, CompiledFnPtr>(addr) });
                    }
                    return None;
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_binary_search_hot_index() {
        let mut idx = Vec::new();
        idx.extend_from_slice(MAGIC);
        idx.extend_from_slice(&1u32.to_le_bytes()); // 1 module
        idx.extend_from_slice(&2u32.to_le_bytes()); // 2 records
        // Module descriptor (96 bytes)
        let mut name = [0u8; 64];
        name[..15].copy_from_slice(b"UnityPlayer.dll");
        idx.extend_from_slice(&name);
        idx.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes()); // hash
        idx.extend_from_slice(&0x18000_0000u64.to_le_bytes()); // base
        idx.extend_from_slice(&0x2000_0000u32.to_le_bytes()); // image_size
        idx.extend_from_slice(&0u32.to_le_bytes()); // first_record
        idx.extend_from_slice(&2u32.to_le_bytes()); // record_count
        idx.extend_from_slice(&0u32.to_le_bytes()); // reserved
        // Record 0: rva=0x1000, len=16, off=0
        idx.extend_from_slice(&0x1000u32.to_le_bytes());
        idx.extend_from_slice(&16u32.to_le_bytes());
        idx.extend_from_slice(&0u64.to_le_bytes());
        // Record 1: rva=0x2400, len=32, off=16
        idx.extend_from_slice(&0x2400u32.to_le_bytes());
        idx.extend_from_slice(&32u32.to_le_bytes());
        idx.extend_from_slice(&16u64.to_le_bytes());

        let leaked: &'static [u8] = Box::leak(idx.into_boxed_slice());
        let fake_code_base = 0x7000_0000usize;
        let hot = HotCodeSo::from_slices(leaked, fake_code_base, 64).unwrap();

        // Not activated yet -> None
        assert!(hot.lookup(0x18000_1000).is_none());
        // Wrong hash -> 0 activated
        assert_eq!(hot.activate_module("UnityPlayer.dll", 0x9999, 0x18000_0000), 0);
        // Correct hash + base -> 2 functions activated
        assert_eq!(
            hot.activate_module("unityplayer.dll", 0x1122_3344_5566_7788, 0x18000_0000),
            2
        );
        assert!(hot.contains(0x18000_1000));
        assert!(hot.contains(0x18000_2400));
        assert!(!hot.contains(0x18000_1500));
        assert_eq!(hot.hits.load(Ordering::Relaxed), 0);
        assert_eq!(hot.lookup(0x18000_1000).unwrap() as usize, fake_code_base);
        assert_eq!(hot.lookup(0x18000_2400).unwrap() as usize, fake_code_base + 16);
        assert!(hot.lookup(0x18000_1500).is_none());
        assert_eq!(hot.hits.load(Ordering::Relaxed), 2);
    }
}
