pub mod index;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use thiserror::Error;

pub const AOT_MAGIC: &[u8; 8] = b"ZPAOT005";
pub const AOT_VERSION: u32 = 5;
pub const REC1_TAG: u32 = 0x5245_4332; // 'REC2' LE
pub const JIT_CACHE_MAGIC: &[u8; 8] = b"ZPJIT005";
const JIT_REC_TAG: u32 = 0x4A49_5432; // 'JIT2' LE

/// Reads a crash-resilient incremental on-device JIT cache if magic and `build_sig` match.
/// Automatically truncates any partial/corrupted tail left by a mid-write `force-stop`
/// so subsequent `append_disk_jit_cache` calls attach cleanly to valid records!
pub fn read_disk_jit_cache(path: impl AsRef<Path>, expected_sig: u64) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let _ = stream_disk_jit_cache(path, expected_sig, |va, code| {
        out.push((va, code.to_vec()));
        Ok(())
    });
    out
}

pub fn stream_disk_jit_cache(
    path: impl AsRef<Path>, expected_sig: u64,
    mut consume: impl FnMut(u64, &[u8]) -> Result<(), AotError>,
) -> Result<usize, AotError> {
    let path = path.as_ref();
    let Ok(f) = File::open(path) else {
        return Ok(0);
    };
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut r = BufReader::with_capacity(512 * 1024, f);
    let mut magic = [0u8; 8];
    if r.read_exact(&mut magic).is_err() || &magic != JIT_CACHE_MAGIC {
        return Ok(0);
    }
    let Ok(sig) = read_u64(&mut r) else {
        return Ok(0);
    };
    if sig != expected_sig {
        return Ok(0);
    }
    let mut good_offset: u64 = 16;
    let mut count = 0;
    let mut code = Vec::new();
    loop {
        let Ok(tag) = read_u32(&mut r) else { break };
        if tag != JIT_REC_TAG {
            break;
        }
        let Ok(guest_va) = read_u64(&mut r) else { break };
        let Ok(code_len) = read_u32(&mut r) else { break };
        if code_len == 0 || code_len > 4 * 1024 * 1024 {
            break;
        }
        code.resize(code_len as usize, 0);
        if r.read_exact(&mut code).is_err() {
            break;
        }
        good_offset += 16 + code_len as u64;
        consume(guest_va, &code)?;
        count += 1;
    }
    drop(r);
    // Heal any truncated/corrupted tail so future appends are reachable on next boot!
    if good_offset < file_len {
        if let Ok(wf) = std::fs::OpenOptions::new().write(true).open(path) {
            let _ = wf.set_len(good_offset);
        }
    }
    Ok(count)
}

/// Appends newly compiled JIT functions to the on-device cache file (initializing header if needed).
pub fn append_disk_jit_cache(
    path: impl AsRef<Path>,
    build_sig: u64,
    records: &[(u64, Vec<u8>)],
) -> Result<usize, AotError> {
    if records.is_empty() {
        return Ok(0);
    }
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let need_header = match File::open(path) {
        Ok(mut f) => {
            let mut hdr = [0u8; 16];
            f.read_exact(&mut hdr).is_err()
                || &hdr[0..8] != JIT_CACHE_MAGIC
                || u64::from_le_bytes(hdr[8..16].try_into().unwrap()) != build_sig
        }
        Err(_) => true,
    };
    let f = if need_header {
        let mut f = File::create(path)?;
        f.write_all(JIT_CACHE_MAGIC)?;
        f.write_all(&build_sig.to_le_bytes())?;
        f
    } else {
        std::fs::OpenOptions::new().append(true).open(path)?
    };
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    for (guest_va, code) in records {
        w.write_all(&JIT_REC_TAG.to_le_bytes())?;
        w.write_all(&guest_va.to_le_bytes())?;
        w.write_all(&(code.len() as u32).to_le_bytes())?;
        w.write_all(code)?;
    }
    w.flush()?;
    Ok(records.len())
}

#[cfg(test)]
#[test]
fn stream_cache_recovers_tail_and_preserves_records_on_callback_error() {
    let path = std::env::temp_dir().join(format!("zp-stream-{}.bin", std::process::id()));
    let records = [(42, vec![1, 2, 3, 4]), (43, vec![9; 128])];
    std::fs::write(&path, []).unwrap();
    append_disk_jit_cache(&path, 100, &records).unwrap();
    let valid = path.metadata().unwrap().len();
    let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&JIT_REC_TAG.to_le_bytes()).unwrap();
    drop(file);
    assert_eq!(stream_disk_jit_cache(&path, 101, |_, _| unreachable!()).unwrap(), 0);
    assert!(stream_disk_jit_cache(&path, 100, |_, _| Err(AotError::ExecAllocFailed("full".into()))).is_err());
    assert_eq!(path.metadata().unwrap().len(), valid + 4);
    let mut i = 0;
    let n = stream_disk_jit_cache(&path, 100, |va, code| {
        assert_eq!((va, code), (records[i].0, records[i].1.as_slice()));
        i += 1;
        Ok(())
    }).unwrap();
    assert_eq!(n, 2);
    assert_eq!(path.metadata().unwrap().len(), valid);
    std::fs::remove_file(path).unwrap();
}

#[derive(Debug, Error)]
pub enum AotError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid AOT bundle format: {0}")]
    InvalidFormat(String),
    #[error("Executable memory allocation failed: {0}")]
    ExecAllocFailed(String),
}

#[derive(Debug, Clone)]
pub struct AotFuncRecord {
    pub guest_rva: u32,
    pub guest_size: u32,
    pub code: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AotModuleBundle {
    pub module_name: String,
    pub content_hash: u64,
    pub expected_base: u64,
    pub image_size: u32,
    pub functions: Vec<AotFuncRecord>,
}

#[derive(Debug, Clone)]
pub struct AotBundle {
    pub arch: String,
    pub modules: Vec<AotModuleBundle>,
}

impl AotBundle {
    pub fn write_to_file(&self, path: impl AsRef<Path>) -> Result<(), AotError> {
        let f = File::create(path)?;
        let mut w = BufWriter::with_capacity(1024 * 1024, f);
        self.write_to(&mut w)?;
        w.flush()?;
        Ok(())
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<(), AotError> {
        w.write_all(AOT_MAGIC)?;
        w.write_all(&AOT_VERSION.to_le_bytes())?;
        let arch_b = self.arch.as_bytes();
        w.write_all(&(arch_b.len() as u32).to_le_bytes())?;
        w.write_all(arch_b)?;
        w.write_all(&(self.modules.len() as u32).to_le_bytes())?;

        for m in &self.modules {
            let nb = m.module_name.as_bytes();
            w.write_all(&(nb.len() as u32).to_le_bytes())?;
            w.write_all(nb)?;
            w.write_all(&m.content_hash.to_le_bytes())?;
            w.write_all(&m.expected_base.to_le_bytes())?;
            w.write_all(&m.image_size.to_le_bytes())?;
            w.write_all(&(m.functions.len() as u32).to_le_bytes())?;

            for func in &m.functions {
                w.write_all(&REC1_TAG.to_le_bytes())?;
                w.write_all(&func.guest_rva.to_le_bytes())?;
                w.write_all(&func.guest_size.to_le_bytes())?;
                w.write_all(&(func.code.len() as u32).to_le_bytes())?;
                w.write_all(&func.code)?;
            }
        }
        Ok(())
    }

    pub fn read_from_file(path: impl AsRef<Path>) -> Result<Self, AotError> {
        let f = File::open(path)?;
        let mut r = BufReader::with_capacity(1024 * 1024, f);
        Self::read_from(&mut r)
    }

    pub fn read_from<R: Read>(r: &mut R) -> Result<Self, AotError> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != AOT_MAGIC {
            return Err(AotError::InvalidFormat("Bad AOT magic".into()));
        }
        let ver = read_u32(r)?;
        if ver != AOT_VERSION {
            return Err(AotError::InvalidFormat(format!("Unsupported AOT version {}", ver)));
        }
        let arch_len = read_u32(r)? as usize;
        let mut arch_b = vec![0u8; arch_len];
        r.read_exact(&mut arch_b)?;
        let arch = String::from_utf8_lossy(&arch_b).into_owned();

        let mod_count = read_u32(r)? as usize;
        let mut modules = Vec::with_capacity(mod_count);
        for _ in 0..mod_count {
            let name_len = read_u32(r)? as usize;
            let mut nb = vec![0u8; name_len];
            r.read_exact(&mut nb)?;
            let module_name = String::from_utf8_lossy(&nb).into_owned();
            let content_hash = read_u64(r)?;
            let expected_base = read_u64(r)?;
            let image_size = read_u32(r)?;
            let fn_count = read_u32(r)? as usize;
            let mut functions = Vec::with_capacity(fn_count);
            for _ in 0..fn_count {
                let tag = read_u32(r)?;
                if tag != REC1_TAG {
                    return Err(AotError::InvalidFormat(format!("Expected REC2 tag, got 0x{:08x}", tag)));
                }
                let guest_rva = read_u32(r)?;
                let guest_size = read_u32(r)?;
                let code_len = read_u32(r)? as usize;
                let mut code = vec![0u8; code_len];
                r.read_exact(&mut code)?;
                functions.push(AotFuncRecord {
                    guest_rva,
                    guest_size,
                    code,
                });
            }
            modules.push(AotModuleBundle {
                module_name,
                content_hash,
                expected_base,
                image_size,
                functions,
            });
        }

        Ok(Self { arch, modules })
    }

    pub fn total_functions(&self) -> usize {
        self.modules.iter().map(|m| m.functions.len()).sum()
    }

    pub fn total_code_bytes(&self) -> usize {
        self.modules
            .iter()
            .flat_map(|m| m.functions.iter())
            .map(|f| f.code.len())
            .sum()
    }
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32, AotError> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64, AotError> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

struct ExecChunk {
    ptr: *mut u8,
    capacity: usize,
    used: usize,
}

unsafe impl Send for ExecChunk {}
unsafe impl Sync for ExecChunk {}

impl Drop for ExecChunk {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            free_rwx(self.ptr, self.capacity);
        }
    }
}

/// Executable JIT/AOT code arena supporting growable RWX slabs across Android/Linux and Windows.
pub struct ExecArena {
    chunks: Vec<ExecChunk>,
    chunk_size: usize,
    max_total_bytes: usize,
    total_capacity: usize,
    total_used: usize,
}

impl ExecArena {
    pub fn new(capacity: usize) -> Result<Self, AotError> {
        Self::new_growable(capacity, capacity)
    }

    /// Creates a lazily-growing executable code arena starting at `chunk_size` and expanding
    /// by new `chunk_size` slabs on demand up to `max_total_bytes`.
    pub fn new_growable(chunk_size: usize, max_total_bytes: usize) -> Result<Self, AotError> {
        let cap = (chunk_size.max(0x10000) + 0xFFF) & !0xFFF;
        let max_tot = ((max_total_bytes.max(cap)) + 0xFFF) & !0xFFF;
        let ptr = alloc_rwx(cap)?;
        Ok(Self {
            chunks: vec![ExecChunk {
                ptr,
                capacity: cap,
                used: 0,
            }],
            chunk_size: cap,
            max_total_bytes: max_tot,
            total_capacity: cap,
            total_used: 0,
        })
    }

    /// Writes machine code aligned to 16 bytes, flushes instruction cache, and returns executable pointer.
    pub fn emit(&mut self, code: &[u8]) -> Result<*const u8, AotError> {
        if let Some(last) = self.chunks.last_mut() {
            let aligned = (last.used + 15) & !15;
            if aligned + code.len() <= last.capacity {
                unsafe {
                    let dst = last.ptr.add(aligned);
                    core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
                    flush_icache(dst, code.len());
                    let added = (aligned + code.len()) - last.used;
                    last.used = aligned + code.len();
                    self.total_used += added;
                    return Ok(dst as *const u8);
                }
            }
        }

        let needed_chunk = ((code.len().max(self.chunk_size)) + 0xFFF) & !0xFFF;
        if self.total_capacity + needed_chunk > self.max_total_bytes {
            return Err(AotError::ExecAllocFailed(format!(
                "ExecArena exhausted (used {}, cap {}, need +{}, max {})",
                self.total_used, self.total_capacity, needed_chunk, self.max_total_bytes
            )));
        }
        let ptr = alloc_rwx(needed_chunk)?;
        self.total_capacity += needed_chunk;
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), ptr, code.len());
            flush_icache(ptr, code.len());
        }
        self.chunks.push(ExecChunk {
            ptr,
            capacity: needed_chunk,
            used: code.len(),
        });
        self.total_used += code.len();
        Ok(ptr as *const u8)
    }

    pub fn used_bytes(&self) -> usize {
        self.total_used
    }

    pub fn total_capacity_bytes(&self) -> usize {
        self.total_capacity
    }

    pub fn chunk_ranges(&self) -> Vec<(u64, usize)> {
        self.chunks.iter().map(|c| (c.ptr as u64, c.capacity)).collect()
    }

    pub fn used_chunk_ranges(&self) -> Vec<(u64, usize)> {
        self.chunks
            .iter()
            .filter(|c| c.used > 0)
            .map(|c| (c.ptr as u64, c.used))
            .collect()
    }
}

#[cfg(unix)]
fn alloc_rwx(size: usize) -> Result<*mut u8, AotError> {
    let p = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(AotError::ExecAllocFailed("mmap(RWX) failed".into()));
    }
    Ok(p as *mut u8)
}

#[cfg(unix)]
fn free_rwx(ptr: *mut u8, size: usize) {
    unsafe {
        libc::munmap(ptr as *mut libc::c_void, size);
    }
}

#[cfg(unix)]
unsafe fn flush_icache(ptr: *mut u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        let start = ptr as usize;
        let end = start.saturating_add(len);
        let ctr: usize;
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
        let dmin = 4usize << ((ctr >> 16) & 0xF);
        let imin = 4usize << (ctr & 0xF);
        let mut p = start & !(dmin - 1);
        while p < end {
            core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack, preserves_flags));
            p += dmin;
        }
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
        let mut q = start & !(imin - 1);
        while q < end {
            core::arch::asm!("ic ivau, {}", in(reg) q, options(nostack, preserves_flags));
            q += imin;
        }
        core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (ptr, len);
    }
}

#[cfg(windows)]
fn alloc_rwx(size: usize) -> Result<*mut u8, AotError> {
    extern "system" {
        fn VirtualAlloc(lp_address: *mut core::ffi::c_void, dw_size: usize, fl_allocation_type: u32, fl_protect: u32) -> *mut core::ffi::c_void;
    }
    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    let p = unsafe { VirtualAlloc(core::ptr::null_mut(), size, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE) };
    if p.is_null() {
        return Err(AotError::ExecAllocFailed("VirtualAlloc(RWX) failed".into()));
    }
    Ok(p as *mut u8)
}

#[cfg(windows)]
fn free_rwx(ptr: *mut u8, _size: usize) {
    extern "system" {
        fn VirtualFree(lp_address: *mut core::ffi::c_void, dw_size: usize, dw_free_type: u32) -> i32;
    }
    unsafe {
        VirtualFree(ptr as *mut core::ffi::c_void, 0, 0x8000);
    }
}

#[cfg(windows)]
unsafe fn flush_icache(ptr: *mut u8, len: usize) {
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn FlushInstructionCache(h_process: *mut core::ffi::c_void, base: *const core::ffi::c_void, size: usize) -> i32;
    }
    FlushInstructionCache(GetCurrentProcess(), ptr as *const core::ffi::c_void, len);
}
