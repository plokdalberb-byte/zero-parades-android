use super::{read_u32, read_u64, AotError, AOT_MAGIC, AOT_VERSION, REC1_TAG};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct ModuleIndex {
    pub module_name: String,
    pub content_hash: u64,
    pub expected_base: u64,
    image_size: u32,
    path: PathBuf,
    offset: u64,
    count: u32,
}

fn check(ok: bool) -> Result<(), AotError> {
    if ok {
        Ok(())
    } else {
        Err(AotError::InvalidFormat(
            "Bad AOT index or function range".into(),
        ))
    }
}
fn string(r: &mut impl Read) -> Result<String, AotError> {
    let n = read_u32(r)? as usize;
    check((1..=512).contains(&n))?;
    let mut buf = vec![0; n];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|_| AotError::InvalidFormat("Bad AOT name".into()))
}

impl ModuleIndex {
    // Index and validate the entire private bundle before publishing any function.
    pub fn open(path: &Path, arch: &str) -> Result<Vec<Self>, AotError> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut r = BufReader::with_capacity(256 * 1024, file);
        let mut magic = [0; 8];
        r.read_exact(&mut magic)?;
        check(&magic == AOT_MAGIC && read_u32(&mut r)? == AOT_VERSION && string(&mut r)? == arch)?;
        let count = read_u32(&mut r)?;
        check(count <= 512)?;
        let mut entries = Vec::new();
        for _ in 0..count {
            let item = Self {
                module_name: string(&mut r)?,
                content_hash: read_u64(&mut r)?,
                expected_base: read_u64(&mut r)?,
                image_size: read_u32(&mut r)?,
                path: path.into(),
                count: read_u32(&mut r)?,
                offset: r.stream_position()?,
            };
            check(item.count <= 2_000_000)?;
            for _ in 0..item.count {
                let (_, size) = item.record(&mut r)?;
                r.seek_relative(size as i64)?;
            }
            entries.push(item);
        }
        check(r.stream_position()? == len)?;
        Ok(entries)
    }

    fn record(&self, r: &mut impl Read) -> Result<(u32, usize), AotError> {
        check(read_u32(r)? == REC1_TAG)?;
        let rva = read_u32(r)?;
        let span = read_u32(r)?;
        let size = read_u32(r)? as usize;
        check(
            rva < self.image_size
                && span <= self.image_size - rva
                && (1..=4 * 1024 * 1024).contains(&size),
        )?;
        Ok((rva, size))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn visit_selective(
        &self,
        mut should_preload: impl FnMut(usize, u64) -> bool,
        mut on_preload: impl FnMut(u64, &[u8]) -> Result<(), AotError>,
        mut on_lazy: impl FnMut(u64, u64, u32),
    ) -> Result<(), AotError> {
        let mut r = BufReader::with_capacity(256 * 1024, File::open(&self.path)?);
        r.seek(SeekFrom::Start(self.offset))?;
        let mut pos = self.offset;
        let mut buf = Vec::new();
        for idx in 0..self.count as usize {
            let (rva, n) = self.record(&mut r)?;
            let code_off = pos + 16;
            pos = code_off + n as u64;
            let va = self.expected_base + rva as u64;
            if should_preload(idx, va) {
                buf.resize(n, 0);
                r.read_exact(&mut buf)?;
                on_preload(va, &buf)?;
            } else {
                r.seek_relative(n as i64)?;
                on_lazy(va, code_off, n as u32);
            }
        }
        Ok(())
    }

    pub fn visit(
        &self,
        mut f: impl FnMut(u64, &[u8]) -> Result<(), AotError>,
    ) -> Result<(), AotError> {
        let mut r = BufReader::with_capacity(256 * 1024, File::open(&self.path)?);
        r.seek(SeekFrom::Start(self.offset))?;
        let mut buf = Vec::new();
        for _ in 0..self.count {
            let (rva, n) = self.record(&mut r)?;
            buf.resize(n, 0);
            r.read_exact(&mut buf)?;
            f(self.expected_base + rva as u64, &buf)?;
        }
        Ok(())
    }
}

#[test]
fn validate_stream() {
    use super::{AotBundle, AotFuncRecord, AotModuleBundle};
    let file = std::env::temp_dir().join(format!("zp-aot-{}.bin", std::process::id()));
    let mut bundle = AotBundle {
        arch: "arm".into(),
        modules: vec![],
    };
    for k in 1..=2 {
        bundle.modules.push(AotModuleBundle {
            module_name: format!("m{k}"),
            content_hash: k,
            expected_base: k * 100,
            image_size: 64,
            functions: vec![AotFuncRecord {
                guest_rva: 1,
                guest_size: 2,
                code: vec![k as u8; 300000],
            }],
        });
    }
    bundle.write_to_file(&file).unwrap();
    assert!(ModuleIndex::open(&file, "x86").is_err());
    let index = ModuleIndex::open(&file, "arm").unwrap();
    let mut addresses = vec![];
    for m in index.iter().rev() {
        m.visit(|va, code| {
            addresses.push(va);
            assert_eq!(code, &vec![m.content_hash as u8; 300000]);
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(addresses, [201, 101]);
    let mut lazy_entries = Vec::new();
    let mut preloaded = 0usize;
    index[0]
        .visit_selective(
            |_, _| false,
            |_, _| {
                preloaded += 1;
                Ok(())
            },
            |va, off, len| lazy_entries.push((va, off, len)),
        )
        .unwrap();
    assert_eq!(preloaded, 0);
    assert_eq!(lazy_entries.len(), 1);
    let (va, off, len) = lazy_entries[0];
    assert_eq!(va, 101);
    assert_eq!(len, 300000);
    let mut f = File::open(&file).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    let mut check_buf = vec![0u8; len as usize];
    f.read_exact(&mut check_buf).unwrap();
    assert_eq!(check_buf, vec![1u8; 300000]);
    drop(f);
    let size = file.metadata().unwrap().len();
    File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(size - 1)
        .unwrap();
    assert!(ModuleIndex::open(&file, "arm").is_err());
    std::fs::remove_file(file).unwrap();
}
