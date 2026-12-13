//! Secondary ARM64 AOT for cold calls. Only the authenticated index is resident.
//! The pack is on external storage, so never execute or map its contents directly.
use super::ModuleGraph;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const HEADER: usize = 64;
const RECORD: usize = 48;
const INDEX_LEN: usize = 12_287_056;
// Pinned in the signed runtime, derived from trusted PC compiler output by
// tools/index-world-aot.cjs. Change with the compiler ABI or supported game.
const INDEX_SHA: &str = "eba7cd16874d4c4011bb46a61e65eb1c6857dcd88485455218260a160b3c2316";
struct Table {
    base: u64,
    size: u32,
    offset: usize,
    count: usize,
}
pub struct WorldCode {
    data: File,
    index: Box<[u8]>,
    tables: Vec<Table>,
    pub stats: [AtomicU64; 4],
}
fn u32_at(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(src[off..off + 4].try_into().unwrap())
}
fn u64_at(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(src[off..off + 8].try_into().unwrap())
}
fn digest(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for v in Sha256::digest(data) {
        write!(s, "{v:02x}").unwrap();
    }
    s
}
fn read_exact_at(file: &File, mut off: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        #[cfg(unix)]
        let result = std::os::unix::fs::FileExt::read_at(file, buf, off);
        #[cfg(windows)]
        let result = std::os::windows::fs::FileExt::seek_read(file, buf, off);
        match result {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                off += n as u64;
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
impl WorldCode {
    pub fn open(root: &Path, modules: &ModuleGraph) -> Option<Self> {
        let mut f = File::open(root.join("world-full-v62.bin.idx")).ok()?;
        if f.metadata().ok()?.len() != INDEX_LEN as u64 {
            return None;
        }
        let mut index = vec![0; INDEX_LEN].into_boxed_slice();
        f.read_exact(&mut index).ok()?;
        if digest(&index) != INDEX_SHA || &index[..8] != b"ZPLAZY01" {
            return None;
        }
        let data = File::open(root.join("world-full-v62.bin")).ok()?;
        if data.metadata().ok()?.len() != u64_at(&index, 8) {
            return None;
        }
        let mut tables = Vec::new();
        let mut offset = HEADER;
        for (i, name) in ["UnityPlayer.dll", "GameAssembly.dll"].iter().enumerate() {
            let h = 16 + i * 24;
            let base = u64_at(&index, h + 8);
            let size = u32_at(&index, h + 16);
            let count = u32_at(&index, h + 20) as usize;
            let m = modules.find_module_by_base(base)?;
            if !m.parsed.module_name.eq_ignore_ascii_case(name)
                || m.parsed.content_hash != u64_at(&index, h)
                || m.parsed.size_of_image != size
            {
                return None;
            }
            tables.push(Table {
                base,
                size,
                offset,
                count,
            });
            offset += count * RECORD;
        }
        if offset != index.len() {
            return None;
        }
        Some(Self {
            data,
            index,
            tables,
            stats: Default::default(),
        })
    }
    fn record(&self, va: u64, span: usize) -> Option<&[u8]> {
        let t = self
            .tables
            .iter()
            .find(|t| va.wrapping_sub(t.base) < t.size as u64)?;
        let rva = (va - t.base) as u32;
        let mut lo = 0;
        let mut hi = t.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = t.offset + mid * RECORD;
            let row = &self.index[off..off + RECORD];
            match u32_at(row, 0).cmp(&rva) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    return (u32_at(row, 4) as usize == span).then_some(row)
                }
            }
        }
        None
    }
    pub fn fetch(&self, va: u64, span: usize) -> Option<Vec<u8>> {
        let row = self.record(va, span)?;
        let start = std::time::Instant::now();
        let len = u32_at(row, 12) as usize;
        if !(4..=4 * 1024 * 1024).contains(&len) || len % 4 != 0 {
            return None;
        }
        let mut code = vec![0; len];
        let file_off = u32_at(row, 8) as u64;
        if read_exact_at(&self.data, file_off, &mut code).is_err()
            || Sha256::digest(&code)[..] != row[16..]
        {
            self.stats[3].fetch_add(1, Relaxed);
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::posix_fadvise(
                    self.data.as_raw_fd(),
                    file_off as libc::off_t,
                    len as libc::off_t,
                    libc::POSIX_FADV_DONTNEED,
                );
            }
        }
        let us = start.elapsed().as_micros() as u64;
        self.stats[0].fetch_add(1, Relaxed);
        self.stats[1].fetch_add(us, Relaxed);
        self.stats[2].fetch_max(us, Relaxed);
        Some(code)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_pack_to_fresh_arm64_if_present() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../out");
        let Some(game) = std::env::var_os("ZP_GAME_DIR").map(std::path::PathBuf::from) else {
            return;
        };
        if !root.join("world-full-v62.bin.idx").is_file()
            || !game.join("GameAssembly.dll").is_file()
        {
            return;
        }
        let mut modules = ModuleGraph::new(vec![game.clone()]);
        for name in ["UnityPlayer.dll", "GameAssembly.dll"] {
            modules.load_module(&game.join(name)).unwrap();
        }
        // The Windows host uses heap mappings. Recreate the Android relocation
        // inputs only in the test graph, never execute the ARM64 output here.
        for m in &mut modules.modules {
            m.loaded_base = pe_loader::deterministic_base_for_module(&m.parsed.module_name);
        }
        let pack = WorldCode::open(&root, &modules).unwrap();
        let tr = rejit_x64::Translator::new(rejit_x64::TargetArch::AArch64Android).unwrap();
        for t in &pack.tables {
            let m = modules.find_module_by_base(t.base).unwrap();
            // MappedImage discards raw_bytes after relocation to save RAM.
            let source =
                pe_loader::ParsedPe64::from_file(&game.join(&m.parsed.module_name)).unwrap();
            let image = pe_loader::build_relocated_image_for_base(&source, t.base);
            for i in [0, t.count / 3, t.count / 2, t.count - 1] {
                let off = t.offset + i * RECORD;
                let start = u32_at(&pack.index, off) as usize;
                let n = u32_at(&pack.index, off + 4) as usize;
                let va = t.base + start as u64;
                assert_eq!(m.code_slice_from_rva(start as u32).unwrap().len(), n);
                let fresh = tr.compile_function(va, &image[start..start + n]).unwrap();
                let cached = pack.fetch(va, n).unwrap();
                let diff = cached
                    .iter()
                    .zip(&fresh.code)
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                assert!(
                    cached == fresh.code,
                    "va {va:x} len {} / {} offset {diff} cached {:02x?} fresh {:02x?}",
                    cached.len(),
                    fresh.code.len(),
                    &cached[diff..cached.len().min(diff + 24)],
                    &fresh.code[diff..fresh.code.len().min(diff + 24)]
                );
            }
        }
        modules.modules[0].loaded_base += 65536;
        assert!(WorldCode::open(&root, &modules).is_none());
    }
    #[test]
    fn exact_entry_only_and_corruption_fallback() {
        let path = std::env::temp_dir().join(format!("zp-test-{}-cold.bin", std::process::id()));
        let mut index = vec![0; 2 * RECORD];
        for (i, word) in [16u32, 32].into_iter().enumerate() {
            let row = &mut index[i * RECORD..][..RECORD];
            row[..4].copy_from_slice(&word.to_le_bytes());
            row[4] = 7;
            row[8] = (4 * i) as u8;
            row[12] = 4;
            row[16..].copy_from_slice(&Sha256::digest([i as u8; 4]));
        }
        std::fs::write(&path, [0, 0, 0, 0, 1, 1, 1, 2]).unwrap();
        let pack = WorldCode {
            data: File::open(&path).unwrap(),
            index: index.into_boxed_slice(),
            tables: vec![Table {
                base: 1024,
                size: 100,
                offset: 0,
                count: 2,
            }],
            stats: Default::default(),
        };
        assert_eq!(pack.fetch(1040, 7).unwrap(), vec![0; 4]);
        for (a, l) in [(1040, 6), (1041, 7), (0, 7), (1056, 7)] {
            assert!(pack.fetch(a, l).is_none());
        }
        assert_eq!(pack.stats[3].load(Relaxed), 1);
        drop(pack);
        std::fs::remove_file(path).unwrap();
    }
}
