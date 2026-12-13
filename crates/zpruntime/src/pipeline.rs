#![allow(dead_code, unused_imports)]
use super::*;
use std::io::{Read, Write};
use std::path::PathBuf;
const MAX: usize = 16 << 20;
#[derive(Default)]
pub(super) struct Cache {
    pub config: Option<(PathBuf, u64)>,
    dev: u64,
    handle: u64,
    key: u64,
    id: [u8; 24],
    dirty: bool,
    saved: Option<u64>,
    shared: HashSet<u64>,
    file: PathBuf,
}
fn valid(data: &[u8], id: &[u8; 24]) -> bool {
    (32..=MAX).contains(&data.len())
        && data[..8] == [32, 0, 0, 0, 1, 0, 0, 0]
        && data[8..32] == id[..]
}
impl Cache {
    fn read(&self) -> Option<Vec<u8>> {
        let mut f = std::fs::File::open(&self.file).ok()?;
        let n = f.metadata().ok()?.len() as usize;
        if !(56..=MAX + 24).contains(&n) {
            return None;
        }
        let mut h = [0; 24];
        f.read_exact(&mut h).ok()?;
        if &h[..8] != b"ZPVK0001" || h[8..16] != self.key.to_le_bytes() {
            return None;
        }
        let mut b = vec![0; n - 24];
        f.read_exact(&mut b).ok()?;
        if !valid(&b, &self.id) || h[16..] != pe_loader::fnv1a_64(&b).to_le_bytes() {
            return None;
        }
        Some(b)
    }
    fn save(file: &std::path::Path, key: u64, b: &[u8]) -> std::io::Result<()> {
        let tmp = file.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(b"ZPVK0001")?;
        f.write_all(&key.to_le_bytes())?;
        f.write_all(&pe_loader::fnv1a_64(b).to_le_bytes())?;
        f.write_all(b)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(tmp, file)
    }
}
#[cfg(unix)]
impl VulkanThunk {
    pub(super) unsafe fn start_cache(&self, physical: u64, dev: u64) {
        let now = Instant::now();
        let mut c = self.pipelines.lock();
        let Some((path, sig)) = c.config.clone() else {
            return;
        };
        if c.handle != 0 {
            return;
        }
        let mut props = [0u64; 256];
        if self
            .call_real(
                "vkGetPhysicalDeviceProperties",
                &[physical, props.as_mut_ptr() as u64, 0, 0, 0, 0, 0, 0, 0, 0],
            )
            .is_none()
        {
            return;
        }
        let p = std::slice::from_raw_parts(props.as_ptr() as *const u8, 2048);
        c.file = path.join("pipelines-v1.bin");
        c.key = sig ^ pe_loader::fnv1a_64(&p[..292]);
        c.id[..8].copy_from_slice(&p[8..16]);
        c.id[8..].copy_from_slice(&p[276..292]);
        let mut initial = c.read().unwrap_or_default();
        loop {
            // VkPipelineCacheCreateInfo on LP64, no external synchronization flag.
            let ci = [
                17u64,
                0,
                0,
                initial.len() as u64,
                if initial.is_empty() {
                    0
                } else {
                    initial.as_ptr() as u64
                },
            ];
            let mut handle = 0u64;
            let rc = self.call_real(
                "vkCreatePipelineCache",
                &[
                    dev,
                    ci.as_ptr() as u64,
                    0,
                    &mut handle as *mut _ as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            );
            if rc.map(|r| r as i32) == Some(0) && handle != 0 {
                c.dev = dev;
                c.handle = handle;
                break;
            }
            if initial.is_empty() {
                return;
            }
            initial.clear();
        }
        let bytes = initial.len();
        c.saved = (!initial.is_empty()).then(|| pe_loader::fnv1a_64(&initial));
        drop(initial);
        drop(c);
        // Only bridge compute pipelines have complete, replayable creation state.
        // Never replay serialized guest handles. Unity builds its graphics PSOs normally.
        if bytes > 32 && now.elapsed().as_secs() < 30 {
            let _ = self.get_or_init_bcn_compute();
        }
        (self.log_fn)(&format!(
            "[pipeline] restored={bytes} startup_ms={}",
            now.elapsed().as_millis()
        ));
    }
    pub(super) unsafe fn create_pipelines(&self, name: &str, a: &[u64; 10]) -> Option<u64> {
        let mut args = *a;
        // The destination of vkMergePipelineCaches needs exclusive access.
        // Serialize use of our own cache. Guest pipeline creation stays parallel.
        let mut guard = (a[1] == 0).then(|| self.pipelines.lock());
        if let Some(c) = guard.as_mut() {
            if c.dev == a[0] && c.handle != 0 {
                args[1] = c.handle;
                c.dirty = true;
            }
        }
        let t = Instant::now();
        let rc = self.call_real(name, &args);
        if let Some(a) = self.turbo.get() {
            a.pipeline(t.elapsed().as_micros() as u64);
        }
        drop(guard);
        if a[1] != 0 {
            let mut c = self.pipelines.lock();
            if c.dev == a[0] && c.shared.contains(&a[1]) {
                c.dirty = true
            }
        }
        if self.profiling() {
            let us = t.elapsed().as_micros() as u64;
            self.pipeline_stats[0].fetch_add(a[2] as u32 as u64, Ordering::Relaxed);
            self.pipeline_stats[1].fetch_add(us, Ordering::Relaxed);
            self.pipeline_stats[2].fetch_max(us, Ordering::Relaxed);
        }
        rc
    }
    // Merge only at exclusive guest ownership boundaries, before publication or destruction.
    pub(super) unsafe fn merge_cache(&self, dev: u64, guest: u64, seed: bool, flags: u32) {
        let mut c = self.pipelines.lock();
        if c.dev != dev || c.handle == 0 || guest == 0 || guest == c.handle {
            return;
        }
        if seed && flags == 0 {
            c.shared.insert(guest);
        }
        if !seed {
            c.shared.remove(&guest);
        }
        let (dst, src) = if seed {
            (guest, c.handle)
        } else {
            (c.handle, guest)
        };
        if self
            .call_real(
                "vkMergePipelineCaches",
                &[dev, dst, 1, &src as *const _ as u64, 0, 0, 0, 0, 0, 0],
            )
            .map(|v| v as i32)
            == Some(0)
            && !seed
        {
            c.dirty = true
        }
    }
    pub fn flush_cache(&self, destroy: Option<u64>) {
        let _writer = self.pipeline_writer.lock();
        let mut c = self.pipelines.lock();
        if c.handle == 0 || destroy.is_some_and(|d| d != c.dev) {
            return;
        }
        let mut snapshot = None;
        if c.dirty {
            // Periodic snapshots for drivers where Unity keeps its cache until process death.
            // Only default internally synchronized guest caches, under the lifetime lock.
            for src in &c.shared {
                unsafe {
                    self.call_real(
                        "vkMergePipelineCaches",
                        &[
                            c.dev,
                            c.handle,
                            1,
                            src as *const u64 as u64,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ],
                    );
                }
            }
            let mut n = 0usize;
            let mut a = [
                c.dev,
                c.handle,
                &mut n as *mut _ as u64,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            let ok = |r: Option<u64>| r.map(|v| v as i32) == Some(0);
            if ok(unsafe { self.call_real("vkGetPipelineCacheData", &a) }) && n >= 32 {
                let mut bytes = vec![0u8; n.min(MAX)];
                n = bytes.len();
                a[3] = bytes.as_mut_ptr() as u64;
                let rc = unsafe { self.call_real("vkGetPipelineCacheData", &a) }.map(|v| v as i32);
                if matches!(rc, Some(0 | 5)) && n <= bytes.len() && valid(&bytes[..n], &c.id) {
                    c.dirty = false;
                    bytes.truncate(n);
                    snapshot = Some((c.file.clone(), c.key, bytes, c.saved));
                }
            }
        }
        if destroy.is_some() {
            unsafe {
                self.call_real(
                    "vkDestroyPipelineCache",
                    &[c.dev, c.handle, 0, 0, 0, 0, 0, 0, 0, 0],
                );
            }
            c.handle = 0;
            c.shared.clear();
            c.dev = 0;
            c.dirty = false;
        }
        drop(c);
        if let Some((path, key, bytes, saved)) = snapshot {
            let hash = pe_loader::fnv1a_64(&bytes);
            if self.turbo.get().is_some() && saved == Some(hash) && path.is_file() {
                return;
            }
            if Cache::save(&path, key, &bytes).is_ok() {
                let mut c = self.pipelines.lock();
                if c.key == key && c.file == path {
                    c.saved = Some(hash);
                }
                drop(c);
                (self.log_fn)(&format!("[pipeline] saved={}", bytes.len()));
            } else {
                self.pipelines.lock().dirty = true;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn driver_and_content_validation() {
        let mut c = Cache::default();
        c.file = std::env::temp_dir().join(format!("zp-vk-{}.bin", std::process::id()));
        let mut b = [0u8; 48];
        b[0] = 32;
        b[4] = 1;
        Cache::save(&c.file, c.key, &b).unwrap();
        assert_eq!(c.read().unwrap(), b);
        c.key = 15;
        assert!(c.read().is_none());
        c.key = 0;
        c.id[0] = 1;
        assert!(c.read().is_none());
        c.id[0] = 0;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&c.file)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        assert!(c.read().is_none());
        std::fs::remove_file(c.file).unwrap();
    }
}
