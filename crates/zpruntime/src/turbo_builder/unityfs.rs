//! Streaming UnityFS reader, LZ4 raw block decoder, SerializedFile v22 parser, and UnityFS writer.
//! Keeps peak RAM low on mobile devices by streaming blocks directly from/to disk while hashing SHA-256.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct BlockInfo {
    pub raw: u32,
    pub c: u32,
    pub codec: u16,
    pub off: u64,
    pub start: u64,
}

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub start: u64,
    pub len: u64,
    pub file_type: u32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct BundleInfo {
    pub size: u64,
    pub blocks: Vec<BlockInfo>,
    pub files: Vec<FileEntry>,
    pub first_64: [u8; 64],
    pub header_size_pos: usize,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct SerializedObj {
    pub row: usize,
    pub id: i64,
    pub off: usize,
    pub len: usize,
    pub type_idx: usize,
}

#[derive(Clone, Debug)]
pub struct SerializedFile {
    pub types: Vec<i32>,
    pub obs: Vec<SerializedObj>,
    pub buf: Vec<u8>,
    pub data_base: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct AnimLayout {
    pub hz: f32,
    pub base: usize,
    pub muscle_size: u32,
    pub at: usize,
    pub bytes: usize,
    pub end: usize,
}

#[inline]
pub fn be_u16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
#[inline]
pub fn be_u32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
#[inline]
pub fn be_u64(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}
#[inline]
pub fn le_u16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
#[inline]
pub fn le_u32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
#[inline]
pub fn le_i32(b: &[u8], i: usize) -> i32 {
    i32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
#[inline]
pub fn le_u64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}
#[inline]
pub fn le_i64(b: &[u8], i: usize) -> i64 {
    i64::from_le_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}
#[inline]
pub fn le_f32(b: &[u8], i: usize) -> f32 {
    f32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

pub fn hex_digest(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn sha256_file(path: &Path) -> Result<(u64, String), String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex_digest(&h.finalize())))
}

/// Raw LZ4 block decoder matching `unityfs.cjs::unpack`.
pub fn lz4_unpack(src: &[u8], raw_len: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; raw_len];
    let mut i = 0usize;
    let mut k = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let c = *src.get(i).ok_or("lz4 literal length eof")?;
                i += 1;
                lit += c as usize;
                if c != 255 {
                    break;
                }
            }
        }
        if i + lit > src.len() || k + lit > raw_len {
            return Err("lz4 literal out of bounds".into());
        }
        out[k..k + lit].copy_from_slice(&src[i..i + lit]);
        k += lit;
        i += lit;
        if i == src.len() {
            break;
        }
        if i + 2 > src.len() {
            return Err("lz4 offset eof".into());
        }
        let off = u16::from_le_bytes([src[i], src[i + 1]]) as usize;
        i += 2;
        let mut cnt = (token & 15) as usize;
        if cnt == 15 {
            loop {
                let c = *src.get(i).ok_or("lz4 match length eof")?;
                i += 1;
                cnt += c as usize;
                if c != 255 {
                    break;
                }
            }
        }
        cnt += 4;
        if off == 0 || off > k || k + cnt > raw_len {
            return Err("lz4 match out of bounds".into());
        }
        if off >= cnt {
            out.copy_within(k - off..k - off + cnt, k);
            k += cnt;
        } else {
            for _ in 0..cnt {
                out[k] = out[k - off];
                k += 1;
            }
        }
    }
    if k != raw_len {
        return Err(format!("lz4 decoded size mismatch: {k} != {raw_len}"));
    }
    Ok(out)
}

fn find_zero(b: &[u8], from: usize) -> Result<usize, String> {
    b.get(from..)
        .and_then(|s| s.iter().position(|&c| c == 0))
        .map(|off| from + off)
        .ok_or_else(|| "missing null terminator".to_string())
}

pub fn read_part(f: &mut File, off: u64, len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    f.seek(SeekFrom::Start(off))
        .map_err(|e| format!("seek {off}: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("read {len}@{off}: {e}"))?;
    Ok(buf)
}

pub fn parse_directory(path: &Path) -> Result<BundleInfo, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let file_len = f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    let head_read = (file_len as usize).min(100);
    if head_read < 64 {
        return Err("bundle too short".into());
    }
    let b = read_part(&mut f, 0, head_read)?;
    let mut first_64 = [0u8; 64];
    first_64.copy_from_slice(&b[..64]);

    let ver = be_u32(&b, 8);
    let mut p = 12usize;
    for _ in 0..2 {
        p = find_zero(&b, p)? + 1;
    }
    let header_size_pos = p;
    if p + 20 > b.len() {
        return Err("unityfs header truncated".into());
    }
    let size = be_u64(&b, p);
    let comp_idx = be_u32(&b, p + 8) as usize;
    let raw_idx = be_u32(&b, p + 12) as usize;
    let flags = be_u32(&b, p + 16);
    p += 20;
    if ver >= 7 {
        p = (p + 15) & !15;
    }
    let bix = if (flags & 128) != 0 {
        size.checked_sub(comp_idx as u64)
            .ok_or("bad trailing blocks info offset")?
    } else {
        p as u64
    };
    let index = read_part(&mut f, bix, comp_idx)?;
    let meta = if (flags & 63) != 0 {
        lz4_unpack(&index, raw_idx)?
    } else {
        index
    };
    if meta.len() < 20 {
        return Err("unityfs metadata truncated".into());
    }
    let block_count = be_u32(&meta, 16) as usize;
    let mut a = 20usize;
    let mut off = ((p + comp_idx + 15) & !15) as u64;
    let mut start = 0u64;
    let mut blocks = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        if a + 10 > meta.len() {
            return Err("block table truncated".into());
        }
        let raw = be_u32(&meta, a);
        let c = be_u32(&meta, a + 4);
        let codec = be_u16(&meta, a + 8);
        blocks.push(BlockInfo {
            raw,
            c,
            codec,
            off,
            start,
        });
        a += 10;
        off += c as u64;
        start += raw as u64;
    }
    if a + 4 > meta.len() {
        return Err("file table count truncated".into());
    }
    let file_count = be_u32(&meta, a) as usize;
    a += 4;
    let mut files = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        if a + 20 > meta.len() {
            return Err("file entry truncated".into());
        }
        let end = find_zero(&meta, a + 20)?;
        let f_start = be_u64(&meta, a);
        let f_len = be_u64(&meta, a + 8);
        let f_type = be_u32(&meta, a + 16);
        let name = String::from_utf8_lossy(&meta[a + 20..end]).into_owned();
        files.push(FileEntry {
            start: f_start,
            len: f_len,
            file_type: f_type,
            name,
        });
        a = end + 1;
    }
    if off != size || a != raw_idx {
        return Err(format!(
            "unityfs size/offset mismatch: off={off} size={size} a={a} raw={raw_idx}"
        ));
    }
    Ok(BundleInfo {
        size,
        blocks,
        files,
        first_64,
        header_size_pos,
        flags,
    })
}

/// Reads `[logical_start .. logical_start + len)` across compressed/uncompressed UnityFS blocks.
pub fn read_logical_range(
    f: &mut File,
    info: &BundleInfo,
    logical_start: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; len];
    if len == 0 {
        return Ok(out);
    }
    let logical_end = logical_start + len as u64;
    let mut pos = 0usize;
    let first_idx = info
        .blocks
        .partition_point(|r| r.start + r.raw as u64 <= logical_start);
    for r in &info.blocks[first_idx..] {
        if r.start >= logical_end {
            break;
        }
        let raw_block = read_part(f, r.off, r.c as usize)?;
        let data = if r.codec != 0 {
            if r.codec != 3 {
                return Err(format!("unsupported block codec {}", r.codec));
            }
            lz4_unpack(&raw_block, r.raw as usize)?
        } else {
            raw_block
        };
        let src_off = logical_start.saturating_sub(r.start) as usize;
        let avail = data.len().saturating_sub(src_off);
        let take = avail.min(len - pos);
        out[pos..pos + take].copy_from_slice(&data[src_off..src_off + take]);
        pos += take;
    }
    if pos != len {
        return Err(format!("short logical read: {pos} != {len}"));
    }
    Ok(out)
}

pub fn read_serialized(
    f: &mut File,
    info: &BundleInfo,
    entry: &FileEntry,
    full: bool,
) -> Result<SerializedFile, String> {
    let file_len = entry.len as usize;
    let mut b = read_logical_range(
        f,
        info,
        entry.start,
        if full { file_len } else { file_len.min(64) },
    )?;
    if b.len() < 48 || be_u32(&b, 8) != 22 {
        return Err("unsupported SerializedFile version".into());
    }
    let base = be_u64(&b, 32) as usize;
    if base > file_len {
        return Err("SerializedFile data_base out of bounds".into());
    }
    if !full {
        b = read_logical_range(f, info, entry.start, base)?;
    }
    let mut p = find_zero(&b, 48)? + 5;
    if p + 5 > b.len() {
        return Err("SerializedFile type header truncated".into());
    }
    let tree = b[p];
    p += 1;
    let n = le_u32(&b, p) as usize;
    p += 4;
    let mut types = Vec::with_capacity(n);
    for _ in 0..n {
        if p + 23 > b.len() {
            return Err("SerializedFile type entry truncated".into());
        }
        let ty = le_i32(&b, p);
        p += 7 + if ty == 114 { 16 } else { 0 } + 16;
        if tree != 0 {
            if p + 8 > b.len() {
                return Err("SerializedFile type tree truncated".into());
            }
            let cnt = le_u32(&b, p) as usize;
            let sz = le_u32(&b, p + 4) as usize;
            p += 8;
            let st = p + 32 * cnt;
            p = st + sz;
            if p + 4 > b.len() {
                return Err("SerializedFile type deps truncated".into());
            }
            p += 4 + 4 * le_u32(&b, p) as usize;
        }
        types.push(ty);
    }
    if p + 4 > b.len() {
        return Err("SerializedFile object count truncated".into());
    }
    let count = le_u32(&b, p) as usize;
    p = (p + 7) & !3;
    if count > 1_000_000 || p + count * 24 > base {
        return Err(format!("SerializedFile object table invalid: count={count}"));
    }
    let mut obs = Vec::with_capacity(count);
    for _ in 0..count {
        let id = le_i64(&b, p);
        let off = base + le_u64(&b, p + 8) as usize;
        let len = le_u32(&b, p + 16) as usize;
        let type_idx = le_u32(&b, p + 20) as usize;
        if off + len > file_len || type_idx >= n {
            return Err("SerializedFile object out of bounds".into());
        }
        obs.push(SerializedObj {
            row: p,
            id,
            off,
            len,
            type_idx,
        });
        p += 24;
    }
    Ok(SerializedFile {
        types,
        obs,
        buf: b,
        data_base: base,
    })
}

pub fn unity_str(b: &[u8], k: usize) -> String {
    if k + 4 > b.len() {
        return String::new();
    }
    let n = le_u32(b, k) as usize;
    if n < 245 && k + 4 + n <= b.len() {
        let s = String::from_utf8_lossy(&b[k + 4..k + 4 + n]);
        s.chars().take(66).collect()
    } else {
        String::new()
    }
}

/// Parses Unity AnimationClip (type 74) streamed-curve layout matching `unityfs.cjs::anim`.
pub fn parse_anim(b: &[u8]) -> Option<AnimLayout> {
    if b.len() < 4 {
        return None;
    }
    let mut p = ((le_u32(b, 0) as usize) + 7) & !3;
    p += 4;
    if p + 28 > b.len() || !b[p..p + 28].iter().all(|&v| v == 0) {
        return None;
    }
    p += 28;
    if p + 36 > b.len() {
        return None;
    }
    let hz = le_f32(b, p);
    let muscle_size = le_u32(b, p + 32);
    p += 36;
    let base = p;
    p += 68;
    let skip_arr = |stride: usize, pos: &mut usize| -> Option<()> {
        if *pos + 4 > b.len() {
            return None;
        }
        let n = le_u32(b, *pos) as usize;
        *pos = pos.checked_add(4 + n.checked_mul(stride)?)?;
        if *pos > b.len() {
            return None;
        }
        Some(())
    };
    skip_arr(64, &mut p)?;
    p += 40;
    skip_arr(4, &mut p)?;
    p += 56;
    skip_arr(4, &mut p)?;
    p += 16;
    skip_arr(4, &mut p)?;
    skip_arr(12, &mut p)?;
    p += 172;
    if p + 4 > b.len() {
        return None;
    }
    let n = le_u32(b, p) as usize;
    let bytes = n.checked_mul(4)?;
    let at = p + 4;
    let end = at.checked_add(bytes)?;
    Some(AnimLayout {
        hz,
        base,
        muscle_size,
        at,
        bytes,
        end,
    })
}

/// A single output block to write into a UnityFS container without buffering the whole bundle in RAM.
pub enum OutBlock {
    /// Copy `len` bytes verbatim from `src_file` starting at `src_off` with `codec`.
    Copy {
        src_off: u64,
        raw: u32,
        comp: u32,
        codec: u16,
    },
    /// Unpack an LZ4 block from `src_file` at `src_off` (`comp` -> `raw`) and emit uncompressed (`codec=0`).
    Unpack { src_off: u64, raw: u32, comp: u32 },
    /// Emit freshly generated bytes directly (`codec=0`).
    Inline(Vec<u8>),
}

impl OutBlock {
    pub fn raw_len(&self) -> u32 {
        match self {
            OutBlock::Copy { raw, .. } => *raw,
            OutBlock::Unpack { raw, .. } => *raw,
            OutBlock::Inline(v) => v.len() as u32,
        }
    }
    pub fn comp_len(&self) -> u32 {
        match self {
            OutBlock::Copy { comp, .. } => *comp,
            OutBlock::Unpack { raw, .. } => *raw,
            OutBlock::Inline(v) => v.len() as u32,
        }
    }
    pub fn codec(&self) -> u16 {
        match self {
            OutBlock::Copy { codec, .. } => *codec,
            OutBlock::Unpack { .. } | OutBlock::Inline(_) => 0,
        }
    }
}

/// Streams a UnityFS bundle with uncompressed metadata (`flags = 0x240`) to `dst_path`,
/// returning `(total_bytes, sha256_hex)`.
/// `copy_prefix_len` is `64` for `world.cjs`/`world7.cjs` or `header_size_pos + 20` for `world8_extras.cjs`.
pub fn write_unityfs_streaming(
    src_file: &mut File,
    info: &BundleInfo,
    files: &[FileEntry],
    blocks: &[OutBlock],
    copy_prefix_len: usize,
    dst_path: &Path,
) -> Result<(u64, String), String> {
    let mut meta = Vec::with_capacity(20 + blocks.len() * 10 + files.len() * 64);
    meta.extend_from_slice(&[0u8; 16]);
    meta.extend_from_slice(&(blocks.len() as u32).to_be_bytes());
    for b in blocks {
        meta.extend_from_slice(&b.raw_len().to_be_bytes());
        meta.extend_from_slice(&b.comp_len().to_be_bytes());
        meta.extend_from_slice(&b.codec().to_be_bytes());
    }
    meta.extend_from_slice(&(files.len() as u32).to_be_bytes());
    for e in files {
        meta.extend_from_slice(&e.start.to_be_bytes());
        meta.extend_from_slice(&e.len.to_be_bytes());
        meta.extend_from_slice(&e.file_type.to_be_bytes());
        meta.extend_from_slice(e.name.as_bytes());
        meta.push(0);
    }

    let aligned_meta = (meta.len() + 15) & !15;
    let mut head = vec![0u8; 64 + aligned_meta];
    let prefix = copy_prefix_len.min(64);
    head[..prefix].copy_from_slice(&info.first_64[..prefix]);
    head[64..64 + meta.len()].copy_from_slice(&meta);

    let data_total: u64 = blocks.iter().map(|b| b.comp_len() as u64).sum();
    let total_size = head.len() as u64 + data_total;
    let p = info.header_size_pos;
    if p + 20 > 64 {
        return Err("header_size_pos exceeds 64-byte prefix".into());
    }
    head[p..p + 8].copy_from_slice(&total_size.to_be_bytes());
    head[p + 8..p + 12].copy_from_slice(&(meta.len() as u32).to_be_bytes());
    head[p + 12..p + 16].copy_from_slice(&(meta.len() as u32).to_be_bytes());
    head[p + 16..p + 20].copy_from_slice(&0x240u32.to_be_bytes());

    let out_file =
        File::create(dst_path).map_err(|e| format!("create {}: {e}", dst_path.display()))?;
    let mut w = BufWriter::with_capacity(256 * 1024, out_file);
    let mut hasher = Sha256::new();

    w.write_all(&head).map_err(|e| format!("write head: {e}"))?;
    hasher.update(&head);

    let mut copy_buf = vec![0u8; 256 * 1024];
    for b in blocks {
        match b {
            OutBlock::Inline(data) => {
                w.write_all(data)
                    .map_err(|e| format!("write inline block: {e}"))?;
                hasher.update(data);
            }
            OutBlock::Copy {
                src_off, comp, ..
            } => {
                src_file
                    .seek(SeekFrom::Start(*src_off))
                    .map_err(|e| format!("seek copy {src_off}: {e}"))?;
                let mut left = *comp as usize;
                while left > 0 {
                    let n = left.min(copy_buf.len());
                    src_file
                        .read_exact(&mut copy_buf[..n])
                        .map_err(|e| format!("read copy: {e}"))?;
                    w.write_all(&copy_buf[..n])
                        .map_err(|e| format!("write copy: {e}"))?;
                    hasher.update(&copy_buf[..n]);
                    left -= n;
                }
            }
            OutBlock::Unpack { src_off, raw, comp } => {
                let packed = read_part(src_file, *src_off, *comp as usize)?;
                let unpacked = lz4_unpack(&packed, *raw as usize)?;
                w.write_all(&unpacked)
                    .map_err(|e| format!("write unpacked: {e}"))?;
                hasher.update(&unpacked);
            }
        }
    }
    w.flush().map_err(|e| format!("flush: {e}"))?;
    Ok((total_size, hex_digest(&hasher.finalize())))
}
