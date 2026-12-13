use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use vtcache::*;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid vtc2 or decoder mismatch",
    )
}
fn le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

// Tables contain block id + u64 payload offset + length and 22-byte per-page descriptors.
// Use the stored block id, not the table ordinal. A page may occur out of order.
fn visit(
    path: &Path,
    step: u32,
    mut on: impl FnMut(&[u8], u64) -> io::Result<()>,
) -> io::Result<()> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut first = [0; 8];
    f.read_exact(&mut first)?;
    let n = le(&first) as usize;
    let count = le(&first[4..]) as usize;
    let base = (8 + 16 * n + 22 * count) as u64;
    if n == 0 || count == 0 || base > len || base > 64 << 20 {
        return Err(bad());
    }
    let mut blocks = HashMap::new();
    for _ in 0..n {
        let mut b = [0; 16];
        f.read_exact(&mut b)?;
        let off = u64::from_le_bytes(b[4..12].try_into().unwrap());
        let size = le(&b[12..]) as u64;
        if off > len - base
            || size > len - base - off
            || size > 16 << 20
            || blocks.insert(le(&b), (base + off, size)).is_some()
        {
            return Err(bad());
        }
    }
    let mut table = vec![[0u8; 22]; count];
    let mut pages = Vec::new();
    for row in &mut table {
        f.read_exact(row)?;
        let id = le(&row[4..]);
        let &(start, bytes) = blocks.get(&id).ok_or_else(bad)?;
        let offset = le(&row[8..]) as u64;
        let lengths: [usize; 5] = std::array::from_fn(|i| {
            u16::from_le_bytes([row[12 + i * 2], row[13 + i * 2]]) as usize
        });
        if offset + lengths.iter().sum::<usize>() as u64 > bytes {
            return Err(bad());
        }
        if id % step == 0 {
            pages.push((start + offset, lengths));
        }
    }
    pages.sort_unstable_by_key(|r| r.0);
    let mut page = Vec::new();
    let mut pos = base;
    for (start, lengths) in pages {
        if pos != start {
            f.seek(SeekFrom::Start(start))?;
        }
        page.resize(lengths.iter().sum(), 0);
        f.read_exact(&mut page)?;
        pos = start + page.len() as u64;
        let mut cur = 0;
        for (i, n) in lengths.into_iter().enumerate() {
            let src = &page[cur..cur + n];
            if i != 1 && size(src).is_some() {
                on(src, start + cur as u64)?
            }
            cur += n;
        }
    }
    Ok(())
}

#[cfg(windows)]
mod reference {
    use super::*;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt};
    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(p: *const u16, h: Handle, flags: u32) -> Handle;
        fn GetProcAddress(m: Handle, n: *const u8) -> *mut c_void;
        fn FreeLibrary(m: Handle) -> i32;
    }
    pub struct Oracle {
        module: Handle,
        ctx: Handle,
        decode: unsafe extern "system" fn(Handle, *const u8, u32, *mut u8) -> i32,
        destroy: unsafe extern "system" fn(Handle),
    }
    impl Oracle {
        pub fn open(root: &Path) -> io::Result<Self> {
            let path = root
                .join("ZeroParades_Data/Plugins/x86_64/AmplifyTextureNative.dll")
                .canonicalize()?;
            if Sha256::digest(fs::read(&path)?)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
                != "680a7b862649145e04f13c4bc1698ac307da1876dee5e52c9c8ce482034088a3"
            {
                return Err(bad());
            }
            let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            unsafe {
                let m = LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0x800);
                if m.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let make = GetProcAddress(m, b"CreatePageDecoder\0".as_ptr());
                let decode = GetProcAddress(m, b"TranscodeCrunchToBC\0".as_ptr());
                let destroy = GetProcAddress(m, b"DestroyPageDecoder\0".as_ptr());
                if make.is_null() || decode.is_null() || destroy.is_null() {
                    return Err(bad());
                }
                let make: unsafe extern "system" fn(u32, *const u8, u8) -> Handle =
                    std::mem::transmute(make);
                let ctx = make(136, [3, 2, 90].as_ptr(), 1);
                if ctx.is_null() {
                    return Err(bad());
                }
                Ok(Self {
                    module: m,
                    ctx,
                    decode: std::mem::transmute(decode),
                    destroy: std::mem::transmute(destroy),
                })
            }
        }
        pub fn check(&self, input: &[u8], expect: &[u8]) -> io::Result<()> {
            let mut out = [0x5a; MAX + 32];
            let rc = unsafe {
                (self.decode)(
                    self.ctx,
                    input.as_ptr(),
                    input.len() as u32,
                    out.as_mut_ptr(),
                )
            };
            if rc != 0
                || &out[..expect.len()] != expect
                || out[expect.len()..].iter().any(|&v| v != 0x5a)
            {
                eprintln!(
                    "Mismatch fmt={} len={} rc={rc} at {:?}",
                    input[18],
                    input.len(),
                    out.iter().zip(expect).position(|(a, b)| a != b)
                );
                return Err(bad());
            }
            Ok(())
        }
    }
    impl Drop for Oracle {
        fn drop(&mut self) {
            unsafe {
                (self.destroy)(self.ctx);
                FreeLibrary(self.module);
            }
        }
    }
}

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(
        args.next()
            .expect("vtcache_cli GAME_DIR --verify | OUT_FILE [TRACE]"),
    );
    let out = PathBuf::from(args.next().ok_or_else(bad)?);
    let mut paths = Vec::new();
    for item in fs::read_dir(root.join("ZeroParades_Data/AmplifyTexture"))? {
        let p = item?.path();
        if p.extension().is_some_and(|x| x == "vtc2") {
            paths.push(p)
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Err(bad());
    }
    if out == Path::new("--index") {
        return build_routes(&paths, &PathBuf::from(args.next().ok_or_else(bad)?));
    }
    #[cfg(windows)]
    if out == Path::new("--verify") {
        let oracle = reference::Oracle::open(&root)?;
        let mut counters = [0usize; 2];
        for p in paths {
            visit(&p, 127, |src, _| {
                let mut dst = [0; MAX];
                let out = &mut dst[..size(src).unwrap()];
                if !unpack(src, out) {
                    eprintln!("Crunch rejected len={} format={}", src.len(), src[18]);
                    return Err(bad());
                }
                oracle.check(src, out)?;
                counters[(src[18] == 7) as usize] += 1;
                Ok(())
            })?;
        }
        if counters.contains(&0) {
            return Err(bad());
        }
        println!(
            "Byte-exact vs original DLL: DXT1={} DXN={}",
            counters[0], counters[1]
        );
        return Ok(());
    }
    build(paths, out, args.next().map(PathBuf::from))
}
struct Candidate {
    file: usize,
    pos: u64,
    len: usize,
    size: usize,
    count: u32,
    hits: u32,
}

fn build(paths: Vec<PathBuf>, out: PathBuf, trace: Option<PathBuf>) -> io::Result<()> {
    let mut hot = HashMap::<Key, u32>::new();
    if let Some(trace) = trace {
        for k in fs::read(trace)?.chunks_exact(16) {
            *hot.entry(k.try_into().unwrap()).or_default() += 1;
        }
    }
    let mut all = HashMap::<Key, Candidate>::new();
    let mut total = 0u64;
    for (i, p) in paths.iter().enumerate() {
        visit(p, 1, |src, pos| {
            let k = key(src);
            let e = all.entry(k).or_insert_with(|| Candidate {
                file: i,
                pos,
                len: src.len(),
                size: size(src).unwrap(),
                count: 0,
                hits: *hot.get(&k).unwrap_or(&0),
            });
            e.count += 1;
            total += 1;
            Ok(())
        })?;
        println!("{} planes, {} unique", total, all.len());
    }
    let mut entries: Vec<_> = all.into_iter().collect();
    // Prefer actual calls, then occurrence count and bytes saved per output byte.
    entries.sort_unstable_by_key(|(k, e)| {
        (
            std::cmp::Reverse((e.hits, e.count, e.len * 1024 / e.size)),
            *k,
        )
    });
    let mut bytes = HEADER as u64;
    let mut selected = Vec::new();
    let mut coverage = 0u64;
    for (k, e) in entries {
        let cost = (e.size + ROW) as u64;
        if bytes + cost <= LIMIT && selected.len() < MAX_ROWS {
            bytes += cost;
            coverage += e.count as u64;
            selected.push((k, e));
        }
    }
    if selected.is_empty() {
        return Err(bad());
    }
    println!(
        "Selected {} chunks covering {coverage}/{total} occurrences. {bytes} bytes",
        selected.len()
    );
    selected.sort_unstable_by_key(|(_, e)| (e.file, e.pos));
    let mut files = paths
        .iter()
        .map(File::open)
        .collect::<io::Result<Vec<_>>>()?;
    let tmp = out.with_extension("pack.partial");
    if tmp == out {
        return Err(bad());
    }
    let mut w = BufWriter::with_capacity(
        2 << 20,
        File::options().write(true).create_new(true).open(&tmp)?,
    );
    let mut offset = (HEADER + selected.len() * ROW) as u64;
    w.seek(SeekFrom::Start(offset))?;
    let mut rows = Vec::with_capacity(selected.len());
    let mut src = vec![0u8; 65536];
    let mut dst = [0; MAX];
    for (k, e) in selected {
        let f = &mut files[e.file];
        f.seek(SeekFrom::Start(e.pos))?;
        let data = &mut src[..e.len];
        f.read_exact(data)?;
        let result = &mut dst[..e.size];
        if key(data) != k || !unpack(data, result) {
            eprintln!("Bad plane {} @ {}", e.file, e.pos);
            return Err(bad());
        }
        w.write_all(result)?;
        let mut row = [0; ROW];
        row[..16].copy_from_slice(&k);
        row[16..20].copy_from_slice(&(offset as u32).to_le_bytes());
        row[20..24].copy_from_slice(&(e.size as u32).to_le_bytes());
        row[24..28].copy_from_slice(&crc32fast::hash(result).to_le_bytes());
        rows.push(row);
        offset += e.size as u64;
    }
    if offset != bytes {
        return Err(bad());
    }
    rows.sort_unstable();
    let index = rows.as_flattened();
    w.seek(SeekFrom::Start(0))?;
    w.write_all(&make_header(index, bytes))?;
    w.write_all(index)?;
    w.flush()?;
    w.get_ref().sync_all()?;
    drop(w);
    fs::rename(tmp, out)?;
    println!("Wrote {bytes} bytes");
    Ok(())
}

fn build_routes(paths: &[PathBuf], pack: &Path) -> io::Result<()> {
    let mut f = File::open(pack)?;
    let mut h = [0; HEADER];
    f.read_exact(&mut h)?;
    let n = u64::from_le_bytes(h[24..32].try_into().unwrap()) as usize;
    if n == 0 || n > MAX_ROWS * ROW || n % ROW != 0 {
        return Err(bad());
    }
    let mut rows = vec![[0; ROW]; n / ROW];
    f.read_exact(rows.as_flattened_mut())?;
    if h != make_header(rows.as_flattened(), f.metadata()?.len()) {
        return Err(bad());
    }
    let lookup: HashMap<Key, u32> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r[..16].try_into().unwrap(), i as u32))
        .collect();
    let mut routes = std::collections::BTreeMap::new();
    for p in paths {
        let id = u32::from_str_radix(
            p.file_stem()
                .and_then(|v| v.to_str())
                .and_then(|v| v.get(..8))
                .ok_or_else(bad)?,
            16,
        )
        .map_err(|_| bad())?;
        let mut f = File::open(p)?;
        let mut b = [0; 16];
        f.read_exact(&mut b[..8])?;
        let count = le(&b);
        let base = 8 + 16 * count as u64 + 22 * le(&b[4..]) as u64;
        if base > 64 << 20 {
            return Err(bad());
        }
        let mut blocks = std::collections::BTreeMap::new();
        for _ in 0..count {
            f.read_exact(&mut b)?;
            let start = base
                .checked_add(u64::from_le_bytes(b[4..12].try_into().unwrap()))
                .ok_or_else(bad)?;
            let end = start.checked_add(le(&b[12..]) as u64).ok_or_else(bad)?;
            if end > u32::MAX as u64 {
                return Err(bad());
            }
            blocks.insert(start, (end, Vec::new()));
        }
        visit(p, 1, |src, pos| {
            if let Some(&row) = lookup.get(&key(src)) {
                let (_, (_, list)) = blocks.range_mut(..=pos).next_back().ok_or_else(bad)?;
                if list.len() < 20 && !list.contains(&row) {
                    list.push(row)
                }
            }
            Ok(())
        })?;
        for (start, (end, list)) in blocks {
            if routes
                .insert((id, start as u32), (end as u32, list))
                .is_some()
            {
                return Err(bad());
            }
        }
        println!("Indexed {}", p.display());
    }
    let mut bytes = Vec::new();
    for ((id, start), (end, list)) in routes {
        for v in [id, start, end] {
            bytes.extend(v.to_le_bytes());
        }
        for i in 0..20 {
            bytes.extend(&list.get(i).copied().unwrap_or(u32::MAX).to_le_bytes()[..3]);
        }
    }
    if bytes.len() > 45000 * 72 {
        return Err(bad());
    }
    let mut w = BufWriter::new(File::create(pack.with_extension("routes"))?);
    w.write_all(b"ZPROUTE1")?;
    w.write_all(&h[32..])?;
    w.write_all(&Sha256::digest(&bytes))?;
    w.write_all(&bytes)?;
    w.flush()?;
    println!("{} routes, {} bytes", bytes.len() / 72, bytes.len() + 72);
    Ok(())
}
