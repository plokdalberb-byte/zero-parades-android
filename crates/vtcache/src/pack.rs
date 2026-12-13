use super::*;
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::{
        mpsc::{sync_channel, SyncSender},
        Arc,
    },
};
const SLOTS: usize = 8 * 1024 * 1024 / MAX;
#[derive(Default)]
struct Hot {
    slots: HashMap<Key, (u64, Box<[u8]>)>,
    pending: HashSet<Key>,
    tick: u64,
    paused:bool,
}
impl Hot {
    fn insert(&mut self, k: Key, data: &[u8]) {
        self.tick += 1;
        let mut slot = if self.slots.len() == SLOTS {
            let victim = *self.slots.iter().min_by_key(|(_, v)| v.0).unwrap().0;
            self.slots.remove(&victim).unwrap().1
        } else {
            vec![0; MAX].into_boxed_slice()
        };
        slot[..data.len()].copy_from_slice(data);
        self.slots.insert(k, (self.tick, slot));
    }
}
pub struct Pack {
    signature: [u8; 32],
    routes: Mutex<Option<routes::Routes>>,
    predict: std::sync::atomic::AtomicBool,
    pub queued: [std::sync::atomic::AtomicU64; 2],
    index: Vec<[u8; ROW]>,
    tx: SyncSender<[u8; ROW]>,
    hot: Arc<Mutex<Hot>>,
}
fn bounds(r: &[u8; ROW]) -> (u64, usize, u32) {
    let u = |i: usize| u32::from_le_bytes(r[i..i + 4].try_into().unwrap());
    (u(16) as u64, u(20) as usize, u(24))
}
fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}
impl Pack {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut f = File::open(path)?;
        let bytes = f.metadata()?.len();
        let mut h = [0; HEADER];
        f.read_exact(&mut h)?;
        let n = u64::from_le_bytes(h[24..32].try_into().unwrap());
        if bytes > LIMIT
            || n == 0
            || n > (MAX_ROWS * ROW) as u64
            || n % ROW as u64 != 0
            || n + HEADER as u64 > bytes
        {
            return Err(invalid());
        }
        let mut index = vec![[0u8; ROW]; n as usize / ROW];
        f.read_exact(index.as_flattened_mut())?;
        if h != make_header(index.as_flattened(), bytes)
            || !index.windows(2).all(|p| p[0][..16] < p[1][..16])
        {
            return Err(invalid());
        }
        for row in &index {
            let (off, len, _) = bounds(row);
            if off < n + HEADER as u64 || off + len as u64 > bytes || (len != MAX && len != MAX / 2)
            {
                return Err(invalid());
            }
        }
        let hot = Arc::new(Mutex::new(Hot::default()));
        let worker = Arc::downgrade(&hot);
        let (tx, rx) = sync_channel::<[u8; ROW]>(32);
        std::thread::Builder::new()
            .name("zp-vt-read".into())
            .spawn(move || {
                #[cfg(target_os = "android")]
                unsafe {
                    let rc = libc::setpriority(libc::PRIO_PROCESS, 0, 10);
                    let actual = libc::getpriority(libc::PRIO_PROCESS, 0);
                    if rc != 0 || actual != 10 {
                        eprintln!("vt priority rc={rc} actual={actual}");
                    }
                }
                let mut buf = [0; MAX];
                for row in rx {
                    let Some(state) = worker.upgrade() else { break };
                    let k: Key = row[..16].try_into().unwrap();
                    let (off, len, crc) = bounds(&row);
                    let good = f.seek(SeekFrom::Start(off)).is_ok()
                        && f.read_exact(&mut buf[..len]).is_ok()
                        && crc32fast::hash(&buf[..len]) == crc;
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        unsafe {
                            libc::posix_fadvise(
                                f.as_raw_fd(),
                                off as libc::off_t,
                                len as libc::off_t,
                                libc::POSIX_FADV_DONTNEED,
                            );
                        }
                    }
                    let mut h = state.lock();
                    h.pending.remove(&k);
                    if good && !h.paused {
                        h.insert(k, &buf[..len]);
                    }
                }
            })?;
        Ok(Self {
            index,
            tx,
            hot,
            signature: h[32..].try_into().unwrap(),
            routes: Mutex::new(None),
            predict: true.into(),
            queued: Default::default(),
        })
    }
    pub fn load_routes(&self, path: &Path) -> bool {
        let r = routes::Routes::open(path, &self.signature);
        let ok = r.is_some();
        *self.routes.lock() = r;
        ok
    }
    pub fn pressure(&self,low:bool,predict:bool){
        self.predict.store(!low && predict,std::sync::atomic::Ordering::Relaxed);
        let mut h=self.hot.lock();h.paused=low;
        if low {h.slots.clear();}
    }
    pub fn stop_predictions(&self) {
        self.predict
            .store(false, std::sync::atomic::Ordering::Relaxed)
    }
    pub fn observe(&self, file: u32, off: u64, n: usize) {
        if let Some(mut routes) = self.routes.try_lock() {
            if let Some(r) = routes.as_mut() {
                r.observe(
                    file,
                    off,
                    n,
                    self.predict.load(std::sync::atomic::Ordering::Relaxed),
                    |i, p| self.enqueue(i, p),
                )
            }
        }
    }
    fn request(&self, src: &[u8]) -> bool {
        let k = key(src);
        let Ok(i) = self.index.binary_search_by(|row| row[..16].cmp(&k)) else {
            return true;
        };
        let row = self.index[i];
        if Some(bounds(&row).1) != size(src) {
            return true;
        }
        self.enqueue(i, false)
    }
    fn enqueue(&self, i: usize, predicted: bool) -> bool {
        let Some(&row) = self.index.get(i) else {
            return true;
        };
        let k: Key = row[..16].try_into().unwrap();
        let Some(mut h) = self.hot.try_lock() else {
            return true;
        };
        if h.paused || h.slots.contains_key(&k) || h.pending.contains(&k) {
            return true;
        }
        if h.pending.len() >= (if predicted { 12 } else { 32 }) || self.tx.try_send(row).is_err() {
            return false;
        }
        self.queued[predicted as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        h.pending.insert(k);
        true
    }
    // A read may begin inside a plane. Only enqueue complete, supported CRN streams.
    pub fn prefetch(&self, mut data: &[u8]) {
        while data.len() >= 74 {
            let Some(i) = data.iter().position(|&b| b == 0x48) else {
                break;
            };
            data = &data[i..];
            if data.len() < 74 {
                break;
            }
            if data[1..4] == [0x78, 0, 74] {
                let len = u32::from_be_bytes(data[6..10].try_into().unwrap()) as usize;
                if len <= data.len() && size(&data[..len]).is_some() {
                    if !self.request(&data[..len]) {
                        break;
                    }
                    data = &data[len..];
                    continue;
                }
            }
            data = &data[1..];
        }
    }
    pub fn get(&self, k: &Key, out: &mut [u8]) -> bool {
        if out.len() > MAX {
            return false;
        }
        let Some(mut h) = self.hot.try_lock() else {
            return false;
        };
        h.tick += 1;
        let t = h.tick;
        if let Some((age, data)) = h.slots.get_mut(k) {
            *age = t;
            out.copy_from_slice(&data[..out.len()]);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn budgets_and_inputs() {
        assert!(MAX_ROWS * ROW + SLOTS * MAX + 32 * ROW + 45000 * (72 + 8) + 512 * 1024 < 24 << 20);
        for n in 0..=75 {
            assert_eq!(size(&vec![0; n]), None);
        }
        assert!(!unpack(&[], &mut []));
    }
    #[test]
    fn prefetch_and_corruption() {
        let path = std::env::temp_dir().join(format!("vt-{}.pack", std::process::id()));
        let mut src = [0; 80];
        src[..4].copy_from_slice(b"Hx\0J");
        src[9] = 80;
        src[12..18].copy_from_slice(&[0, 136, 0, 136, 1, 1]);
        let k = key(&src);
        let mut entry = [0; ROW];
        entry[..16].copy_from_slice(&k);
        entry[16..20].copy_from_slice(&((HEADER + ROW) as u32).to_le_bytes());
        entry[20..24].copy_from_slice(&((MAX / 2) as u32).to_le_bytes());
        let data = vec![42u8; MAX / 2];
        entry[24..28].copy_from_slice(&crc32fast::hash(&data).to_le_bytes());
        let hdr = make_header(&entry, (HEADER + ROW + data.len()) as u64);
        let mut file = [&hdr[..], &entry, &data].concat();
        std::fs::write(&path, &file).unwrap();
        let pack = Pack::open(&path).unwrap();
        let mut buf = vec![0; data.len()];
        for _ in 0..100 {
            pack.prefetch(&src);
            if pack.get(&k, &mut buf) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(buf, data);
        drop(pack);
        file[HEADER + ROW] ^= 1;
        std::fs::write(&path, &file).unwrap();
        let pack = Pack::open(&path).unwrap();
        pack.prefetch(&src);
        for _ in 0..100 {
            if pack.hot.lock().pending.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!pack.get(&k, &mut buf));
        drop(pack);
        file[HEADER] ^= 1;
        std::fs::write(&path, &file).unwrap();
        assert!(Pack::open(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
