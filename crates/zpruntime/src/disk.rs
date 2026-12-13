//! An index over the existing private ZPJIT005 cache and ZPAOT005 bundle.
//! Never retain a pointer into a growable file. Cold reads run under JitEngine's per-address gate.
use super::*;
use parking_lot::RwLock;
use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::path::Path;
const HOT: usize = 8192;
const AOT_HOT: usize = 12288;

#[cfg(unix)]
#[inline]
fn fadvise_dontneed(file: &File, off: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            off as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        );
    }
}

#[cfg(not(unix))]
#[inline]
fn fadvise_dontneed(_file: &File, _off: u64, _len: u64) {}

pub struct Disk {
    file: File,
    entries: HashMap<u64, (u64, u32)>,
    signature: u64,
    hot: Mutex<VecDeque<u64>>,
    dirty: AtomicBool,
    pub reads: AtomicU64,
    pub micros: AtomicU64,
}
impl Disk {
    pub fn open(
        path: &Path,
        signature: u64,
        jit: &JitEngine,
        lazy_aot: Option<&LazyAot>,
        hot_so: Option<&hot_so::HotCodeSo>,
    ) -> Option<Self> {
        let file = File::open(path).ok()?;
        let mut entries = HashMap::new();
        let data = std::fs::read(path.with_extension("hot7")).unwrap_or_default();
        let mut hot = VecDeque::new();
        if data.get(..8) == Some(signature.to_le_bytes().as_slice()) && data.len() <= 8 + 8 * HOT {
            hot.extend(
                data[8..]
                    .chunks_exact(8)
                    .map(|v| u64::from_le_bytes(v.try_into().unwrap())),
            );
        }
        let preload = hot.iter().copied().collect::<HashSet<_>>();
        let mut off = 16u64;
        let mut loaded = 0;
        let mut skipped_aot = 0usize;
        rejit_x64::aot::stream_disk_jit_cache(path, signature, |va, code| {
            let pos = off + 16;
            off = pos + code.len() as u64;
            if jit.lookup(va).is_none() {
                if hot_so.is_some_and(|h| h.contains(va)) || lazy_aot.is_some_and(|a| a.contains(va)) {
                    skipped_aot += 1;
                    return Ok(());
                }
                if preload.contains(&va) {
                    if jit.register_native_stub(va, code).is_ok() {
                        loaded += 1;
                        return Ok(());
                    }
                }
                entries.entry(va).or_insert((pos, code.len() as u32));
            }
            Ok(())
        })
        .ok()?;
        fadvise_dontneed(&file, 0, 0);
        android_log(&format!(
            "[disk7] preloaded={loaded} lazy={} skipped_aot={skipped_aot}",
            entries.len()
        ));
        Some(Self {
            file,
            entries,
            signature,
            hot: Mutex::new(hot),
            dirty: false.into(),
            reads: 0.into(),
            micros: 0.into(),
        })
    }
    pub fn fetch(&self, va: u64) -> Option<Vec<u8>> {
        let &(off, len) = self.entries.get(&va)?;
        let t = std::time::Instant::now();
        let mut b = vec![0; len as usize];
        #[cfg(unix)]
        std::os::unix::fs::FileExt::read_exact_at(&self.file, &mut b, off).ok()?;
        #[cfg(windows)]
        if std::os::windows::fs::FileExt::seek_read(&self.file, &mut b, off).ok()? != b.len() {
            return None;
        }
        let mut h = self.hot.lock();
        if h.len() >= HOT {
            h.pop_front();
        }
        h.push_back(va);
        self.dirty.store(true, Ordering::Release);
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.micros
            .fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        Some(b)
    }
    pub fn flush(&self, path: &Path) {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let mut b = self.signature.to_le_bytes().to_vec();
        let snapshot = self.hot.lock().clone();
        for v in snapshot {
            b.extend(v.to_le_bytes())
        }
        let tmp = path.with_extension("hot7.tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(tmp, path.with_extension("hot7"));
        }
    }
    pub fn drop_page_cache(&self) {
        fadvise_dontneed(&self.file, 0, 0);
    }
}

/// Demand-paged index over the private F2FS `zp-aot-arm64.bin` bundle.
/// Keeps cold AOT functions out of anonymous RWX `ExecArena` RAM/zRAM until actually called.
pub struct LazyAot {
    file: File,
    entries: RwLock<HashMap<u64, (u64, u32)>>,
    preload: HashSet<u64>,
    signature: u64,
    hot: Mutex<VecDeque<u64>>,
    dirty: AtomicBool,
    pub reads: AtomicU64,
    pub micros: AtomicU64,
}

impl LazyAot {
    pub fn open(aot_path: &Path, hot_path: &Path, signature: u64) -> Option<Self> {
        let file = File::open(aot_path).ok()?;
        let data = std::fs::read(hot_path).unwrap_or_default();
        let mut hot = VecDeque::new();
        if data.get(..8) == Some(signature.to_le_bytes().as_slice())
            && data.len() <= 8 + 8 * AOT_HOT
        {
            hot.extend(
                data[8..]
                    .chunks_exact(8)
                    .map(|v| u64::from_le_bytes(v.try_into().unwrap())),
            );
        }
        let preload = hot.iter().copied().collect::<HashSet<_>>();
        Some(Self {
            file,
            entries: RwLock::new(HashMap::new()),
            preload,
            signature,
            hot: Mutex::new(hot),
            dirty: false.into(),
            reads: 0.into(),
            micros: 0.into(),
        })
    }

    pub fn load_module(
        &self,
        mod_bundle: &ModuleIndex,
        jit: &JitEngine,
        eager_prefix: usize,
    ) -> Result<(usize, usize), rejit_x64::AotError> {
        let mut loaded = 0usize;
        let mut staged = Vec::new();
        mod_bundle.visit_selective(
            |idx, va| idx < eager_prefix || self.preload.contains(&va),
            |va, code| {
                if jit.lookup(va).is_none() && jit.register_native_stub(va, code).is_ok() {
                    loaded += 1;
                }
                Ok(())
            },
            |va, off, len| {
                if jit.lookup(va).is_none() {
                    staged.push((va, off, len));
                }
            },
        )?;
        jit.aot_loaded_count.fetch_add(loaded, Ordering::Relaxed);
        let lazy_added = staged.len();
        if !staged.is_empty() {
            let mut map = self.entries.write();
            for (va, off, len) in staged {
                map.entry(va).or_insert((off, len));
            }
        }
        fadvise_dontneed(&self.file, 0, 0);
        Ok((loaded, lazy_added))
    }

    pub fn contains(&self, va: u64) -> bool {
        self.entries.read().contains_key(&va)
    }

    pub fn fetch(&self, va: u64) -> Option<Vec<u8>> {
        let (off, len) = { *self.entries.read().get(&va)? };
        let t = std::time::Instant::now();
        let mut b = vec![0u8; len as usize];
        #[cfg(unix)]
        std::os::unix::fs::FileExt::read_exact_at(&self.file, &mut b, off).ok()?;
        #[cfg(windows)]
        if std::os::windows::fs::FileExt::seek_read(&self.file, &mut b, off).ok()? != b.len() {
            return None;
        }
        let mut h = self.hot.lock();
        if h.len() >= AOT_HOT {
            h.pop_front();
        }
        h.push_back(va);
        self.dirty.store(true, Ordering::Release);
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.micros
            .fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        Some(b)
    }

    pub fn flush(&self, hot_path: &Path) {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let mut b = self.signature.to_le_bytes().to_vec();
        let snapshot = self.hot.lock().clone();
        for v in snapshot {
            b.extend(v.to_le_bytes());
        }
        let tmp = hot_path.with_extension("tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(tmp, hot_path);
        }
    }

    pub fn drop_page_cache(&self) {
        fadvise_dontneed(&self.file, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn indexed_read_and_profile() {
        let p = std::env::temp_dir().join(format!("zpdisk7-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&p);
        rejit_x64::append_disk_jit_cache(&p, 9, &[(10, vec![1, 2]), (20, vec![3, 4, 5])]).unwrap();
        let jit = JitEngine::new_growable(TargetArch::HostNative, 65536, 65536).unwrap();
        let d = Disk::open(&p, 9, &jit, None, None).unwrap();
        assert_eq!(d.fetch(20), Some(vec![3, 4, 5]));
        assert_eq!(d.fetch(11), None);
        d.flush(&p);
        drop(d);
        assert!(Disk::open(&p, 8, &jit, None, None).unwrap().fetch(20).is_none());
        let d = Disk::open(&p, 9, &jit, None, None).unwrap();
        assert!(jit.lookup(20).is_some());
        assert_eq!(d.fetch(10), Some(vec![1, 2]));
        drop(d);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("hot7"));
    }

    #[test]
    fn lazy_aot_preloads_prefix_and_fetches_cold() {
        use rejit_x64::{AotBundle, AotFuncRecord, AotModuleBundle};
        let aot_p = std::env::temp_dir().join(format!("zpaot7-{}.bin", std::process::id()));
        let hot_p = std::env::temp_dir().join(format!("zpaot7-{}.hot7", std::process::id()));
        let _ = std::fs::remove_file(&aot_p);
        let _ = std::fs::remove_file(&hot_p);
        let jit = JitEngine::new_growable(TargetArch::HostNative, 65536, 65536).unwrap();
        let bundle = AotBundle {
            arch: jit.arch_name(),
            modules: vec![AotModuleBundle {
                module_name: "GameAssembly.dll".into(),
                content_hash: 42,
                expected_base: 0x2000_0000,
                image_size: 4096,
                functions: vec![
                    AotFuncRecord { guest_rva: 0x10, guest_size: 4, code: vec![0x90, 0xC3] },
                    AotFuncRecord { guest_rva: 0x20, guest_size: 4, code: vec![0x31, 0xC0, 0xC3] },
                ],
            }],
        };
        bundle.write_to_file(&aot_p).unwrap();
        let mods = ModuleIndex::open(&aot_p, &jit.arch_name()).unwrap();
        let lazy = LazyAot::open(&aot_p, &hot_p, 77).unwrap();
        let (loaded, deferred) = lazy.load_module(&mods[0], &jit, 1).unwrap();
        assert_eq!((loaded, deferred), (1, 1));
        assert!(jit.lookup(0x2000_0010).is_some());
        assert!(jit.lookup(0x2000_0020).is_none());
        assert_eq!(lazy.fetch(0x2000_0020), Some(vec![0x31, 0xC0, 0xC3]));
        lazy.flush(&hot_p);
        drop(lazy);

        // Second open uses persisted hot7 set and preloads 0x2000_0020 too.
        let jit2 = JitEngine::new_growable(TargetArch::HostNative, 65536, 65536).unwrap();
        let lazy2 = LazyAot::open(&aot_p, &hot_p, 77).unwrap();
        let (loaded2, deferred2) = lazy2.load_module(&mods[0], &jit2, 1).unwrap();
        assert_eq!((loaded2, deferred2), (2, 0));
        assert!(jit2.lookup(0x2000_0020).is_some());
        drop(lazy2);
        let _ = std::fs::remove_file(&aot_p);
        let _ = std::fs::remove_file(&hot_p);
    }
}
