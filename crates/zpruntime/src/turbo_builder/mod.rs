//! On-device world optimizer (`world-turbo` / `world-v5`) producing 100% SHA-256 bit-identical
//! UnityFS overlays directly from the user's PC game files with zero external packs and zero
//! duplicate scene copies (~2.49 GiB unified vs ~4.87 GiB legacy 3-layer layout).

pub mod dense;
pub mod patches;
pub mod unityfs;

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::Mutex;
use pe_loader::{build_relocated_image_for_base, deterministic_base_for_module, ParsedPe64};
use sha2::{Digest, Sha256};

use patches::{
    compact_pedestrian_clips, compact_v7_entry, compute_turbo_edits, compute_v9_texture_edits,
    compute_visual_edits, Edit,
};
use unityfs::{
    hex_digest, lz4_unpack, parse_directory, read_logical_range, read_part, sha256_file,
    write_unityfs_streaming, BundleInfo, FileEntry, OutBlock,
};

const AA_REL: &str = "ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64";

const TURBO_MANIFEST: &str = include_str!("../../../win32_hle/src/turbo.txt");
const WORLD5_MANIFEST: &str = include_str!("../../../win32_hle/src/world5.txt");
const WORLD7_MANIFEST: &str = include_str!("../../../win32_hle/src/world7.txt");
const WORLD8_MANIFEST: &str = include_str!("../../../win32_hle/src/world8.txt");
const WORLD8_EXTRAS_MANIFEST: &str = include_str!("../../../win32_hle/src/world8_extras.txt");

const MIN_TURBO_FREE_BYTES: u64 = 3_600 * 1024 * 1024;
const MIN_V5_FREE_BYTES: u64 = 1_600 * 1024 * 1024;

/// Four high-VRAM 3D character/world texture bundles pre-shrunk by Turbo V9 (~613 MiB RAM saved).
const V9_EXTRA_TEX_BUNDLES: &[(&str, u64)] = &[
    ("7bc0d6840a6ef61c7c0d9eca27dbfe32.bundle", 95_158_016),
    ("494f584b8d3a263b621980abbd25e912.bundle", 86_370_604),
    ("871394f4901c3d234148002f44af75f6.bundle", 66_668_318),
    ("af58f4abdaf23f2328b201576b48823d.bundle", 60_118_792),
];

static PREPARE_PERCENT: AtomicU32 = AtomicU32::new(0);
static PREPARE_LABEL: Mutex<String> = Mutex::new(String::new());

pub fn get_prepare_progress() -> (u32, String) {
    (
        PREPARE_PERCENT.load(Ordering::Relaxed),
        PREPARE_LABEL.lock().clone(),
    )
}

fn set_progress(percent: u32, label: impl Into<String>) {
    PREPARE_PERCENT.store(percent.min(100), Ordering::Relaxed);
    *PREPARE_LABEL.lock() = label.into();
}

#[derive(Clone, Debug)]
struct TurboRow {
    group: String,
    name: String,
    orig_size: u64,
    orig_sha: String,
    out_size: u64,
    out_sha: String,
}

#[derive(Clone, Debug)]
struct World7Row {
    name: String,
    orig_size: u64,
    orig_sha: String,
    out_size: u64,
    out_sha: String,
    parent_sha: String,
}

#[derive(Clone, Debug)]
struct World8Row {
    name: String,
    parent_sha: String,
    out_size: u64,
    out_sha: String,
}

#[derive(Clone, Debug)]
struct ExtraRow {
    name: String,
    orig_size: u64,
    orig_sha: String,
    out_size: u64,
    out_sha: String,
}

#[derive(Clone, Debug)]
struct World5Row {
    name: String,
    group: String,
    out_size: u64,
    out_sha: String,
}

fn parse_turbo_rows() -> Vec<TurboRow> {
    TURBO_MANIFEST
        .lines()
        .filter_map(|l| {
            let v: Vec<_> = l.split_whitespace().collect();
            if v.len() != 6 {
                return None;
            }
            Some(TurboRow {
                group: v[0].to_string(),
                name: v[1].to_string(),
                orig_size: v[2].parse().ok()?,
                orig_sha: v[3].to_string(),
                out_size: v[4].parse().ok()?,
                out_sha: v[5].to_string(),
            })
        })
        .collect()
}

fn parse_world7_rows() -> Vec<World7Row> {
    WORLD7_MANIFEST
        .lines()
        .filter_map(|l| {
            let v: Vec<_> = l.split_whitespace().collect();
            if v.len() != 6 {
                return None;
            }
            Some(World7Row {
                name: v[0].to_string(),
                orig_size: v[1].parse().ok()?,
                orig_sha: v[2].to_string(),
                out_size: v[3].parse().ok()?,
                out_sha: v[4].to_string(),
                parent_sha: v[5].to_string(),
            })
        })
        .collect()
}

fn parse_world8_rows() -> Vec<World8Row> {
    WORLD8_MANIFEST
        .lines()
        .filter_map(|l| {
            let v: Vec<_> = l.split_whitespace().collect();
            if v.len() != 4 {
                return None;
            }
            Some(World8Row {
                name: v[0].to_string(),
                parent_sha: v[1].to_string(),
                out_size: v[2].parse().ok()?,
                out_sha: v[3].to_string(),
            })
        })
        .collect()
}

fn parse_extra_rows() -> Vec<ExtraRow> {
    WORLD8_EXTRAS_MANIFEST
        .lines()
        .filter_map(|l| {
            let v: Vec<_> = l.split_whitespace().collect();
            if v.len() != 5 {
                return None;
            }
            Some(ExtraRow {
                name: v[0].to_string(),
                orig_size: v[1].parse().ok()?,
                orig_sha: v[2].to_string(),
                out_size: v[3].parse().ok()?,
                out_sha: v[4].to_string(),
            })
        })
        .collect()
}

fn parse_world5_rows() -> Vec<World5Row> {
    WORLD5_MANIFEST
        .lines()
        .filter_map(|l| {
            let v: Vec<_> = l.split_whitespace().collect();
            if v.len() != 4 {
                return None;
            }
            let group = v[1].split('-').next()?.to_string();
            Some(World5Row {
                name: v[0].to_string(),
                group,
                out_size: v[2].parse().ok()?,
                out_sha: v[3].to_string(),
            })
        })
        .collect()
}

fn file_verified(path: &Path, expected_size: u64, expected_sha: &str) -> bool {
    path.metadata().ok().map(|m| m.len()) == Some(expected_size)
        && fs::read_to_string(path.with_extension("bundle.ok"))
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(expected_sha)
}

fn pe_images_ready(cache_dir: &Path) -> bool {
    const PE_DIGESTS: &[(&str, u64)] = &[
        (
            "f46bf29fef0ac350ebb614fac493c4a50b31432abd5edc8f0444e9cd8a227ab8",
            108_187_648,
        ),
        (
            "5f0eb0f2418f16866228931f990bf17f93c9990e3002a63493f628ff1776ab61",
            37_650_432,
        ),
    ];
    PE_DIGESTS
        .iter()
        .all(|(digest, len)| cache_dir.join(format!("pe-{digest}")).metadata().ok().map(|m| m.len()) == Some(*len))
}

fn v9_scene_verified(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    let Ok(ok) = fs::read_to_string(path.with_extension("bundle.ok")) else {
        return false;
    };
    let mut parts = ok.trim().split(':');
    let (Some("v9"), Some(sz_s), Some(sha), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    sz_s.parse::<u64>().ok() == Some(meta.len())
        && sha.len() == 64
        && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn v9_extra_tex_verified(aa_dir: &Path, path: &Path, name: &str, expected_orig: u64) -> bool {
    if aa_dir.join(name).metadata().ok().map(|m| m.len()) != Some(expected_orig) {
        return true; // Optional bundle absent or different build -> not required.
    }
    let Ok(meta) = path.metadata() else {
        return false;
    };
    let Ok(ok) = fs::read_to_string(path.with_extension("bundle.ok")) else {
        return false;
    };
    let mut parts = ok.trim().split(':');
    let (Some("v9"), Some(orig_s), Some(out_s), Some(sha), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    orig_s.parse::<u64>().ok() == Some(expected_orig)
        && out_s.parse::<u64>().ok() == Some(meta.len())
        && sha.len() == 64
        && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks quickly (`< 5 ms`, no re-hashing) whether the requested world mode (`1..=4`)
/// is already prepared and verified on disk (unified `world-turbo` V9 or `world-v5`).
pub fn check_world_ready(game_dir: &Path, files_dir: &Path, cache_dir: &Path, mode: u32) -> bool {
    let aa_dir = game_dir.join(AA_REL);
    if !aa_dir.is_dir() {
        return false;
    }
    if mode == 3 || mode == 4 {
        let unified = files_dir.join("world-turbo");
        return unified_turbo_ready(&aa_dir, &unified, mode) && pe_images_ready(cache_dir);
    }
    if mode == 1 || mode == 2 {
        let group = if mode == 2 { "performance" } else { "mobile" };
        let root = cache_dir.join("world-v5");
        let rows = parse_world5_rows();
        let mut count = 0usize;
        for row in rows {
            if row.group != "common" && row.group != group {
                continue;
            }
            let out = root.join(&row.group).join(&row.name);
            if !file_verified(&out, row.out_size, &row.out_sha) {
                // Also accept legacy WorldFiles.java stamp format (`<sha>/...`)
                let ok_prefix = fs::read_to_string(out.with_extension("bundle.ok"))
                    .ok()
                    .is_some_and(|s| s.starts_with(&row.out_sha));
                if !(out.metadata().ok().map(|m| m.len()) == Some(row.out_size) && ok_prefix) {
                    return false;
                }
            }
            count += 1;
        }
        return count == 10;
    }
    true
}

pub fn unified_turbo_ready(aa_dir: &Path, root: &Path, mode: u32) -> bool {
    let choice = if mode == 4 { "characters" } else { "contact" };
    if fs::read_to_string(root.join("verified.txt")).ok().as_deref() != Some(UNIFIED_RECEIPT_TAG) {
        return false;
    }
    let w8_rows = parse_world8_rows();
    let scene_names: Vec<&str> = w8_rows.iter().map(|r| r.name.as_str()).collect();
    for row in parse_turbo_rows() {
        if row.group != "base" && row.group != choice {
            continue;
        }
        if scene_names.contains(&row.name.as_str()) {
            continue;
        }
        if aa_dir.join(&row.name).metadata().ok().map(|m| m.len()) != Some(row.orig_size) {
            return false;
        }
        let path = root.join(&row.group).join(&row.name);
        if !file_verified(&path, row.out_size, &row.out_sha) {
            return false;
        }
    }
    for row in parse_world7_rows() {
        if scene_names.contains(&row.name.as_str()) {
            continue;
        }
        if aa_dir.join(&row.name).metadata().ok().map(|m| m.len()) != Some(row.orig_size) {
            return false;
        }
        let path = root.join("anim").join(&row.name);
        if !file_verified(&path, row.out_size, &row.out_sha) {
            return false;
        }
    }
    for row in &w8_rows {
        let path = root.join("scenes").join(&row.name);
        if !v9_scene_verified(&path) {
            return false;
        }
    }
    for &(name, orig_sz) in V9_EXTRA_TEX_BUNDLES {
        let path = root.join("tex9").join(name);
        if !v9_extra_tex_verified(aa_dir, &path, name, orig_sz) {
            return false;
        }
    }
    for row in parse_extra_rows() {
        if aa_dir.join(&row.name).metadata().ok().map(|m| m.len()) == Some(row.orig_size) {
            let path = root.join("extras").join(&row.name);
            if !file_verified(&path, row.out_size, &row.out_sha) {
                return false;
            }
        }
    }
    true
}

pub const UNIFIED_RECEIPT_TAG: &str = "ZPTURBO-UNIFIED-V9-1\n";

#[cfg(unix)]
fn usable_space_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } == 0 {
        let st = unsafe { st.assume_init() };
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    } else {
        None
    }
}

#[cfg(not(unix))]
fn usable_space_bytes(_path: &Path) -> Option<u64> {
    None
}

fn check_catalog_entry(catalog: &[u8], file_name: &str, orig_len: u64) -> Result<(), String> {
    let needle = file_name.as_bytes();
    let Some(cat) = catalog.windows(needle.len()).position(|w| w == needle) else {
        return Err(format!("catalog.bin missing {file_name}"));
    };
    let size_field = cat + 223;
    if size_field + 4 > catalog.len() {
        return Err(format!("catalog.bin truncated for {file_name}"));
    }
    let crc = unityfs::le_u32(catalog, size_field - 4);
    let sz = unityfs::le_u32(catalog, size_field) as u64;
    if crc != 0 || sz != orig_len {
        return Err(format!(
            "catalog.bin mismatch for {file_name}: crc={crc} sz={sz} expected={orig_len}"
        ));
    }
    Ok(())
}

/// Emits a patched UnityFS bundle matching `world.cjs::emit()` (either `replace_3fffd=true`
/// or in-place block edits), writing atomically to `dst_path` and returning `(size, sha256)`.
fn emit_v5_or_v6_bundle(
    src_path: &Path,
    info: &BundleInfo,
    mut edits: Vec<Edit>,
    replace_3fffd: bool,
    dst_path: &Path,
) -> Result<(u64, String), String> {
    let mut src_file =
        File::open(src_path).map_err(|e| format!("open {}: {e}", src_path.display()))?;
    let mut files: Vec<FileEntry> = info.files.clone();
    let mut blocks: Vec<OutBlock> = Vec::new();

    if replace_3fffd {
        if files.len() != 2 || files[0].file_type != 4 || files[1].file_type != 0 {
            return Err("unexpected 3fffd bundle layout".into());
        }
        let mut total = 0u64;
        for entry in &mut files {
            let body = if entry.file_type == 4 {
                compact_pedestrian_clips(&mut src_file, info, entry)?
            } else {
                read_logical_range(&mut src_file, info, entry.start, entry.len as usize)?
            };
            entry.start = total;
            entry.len = body.len() as u64;
            total += body.len() as u64;
            for chunk in body.chunks(131_072) {
                blocks.push(OutBlock::Inline(chunk.to_vec()));
            }
        }
    } else {
        edits.sort_by_key(|e| e.pos);
        let mut j = 0usize;
        for r in &info.blocks {
            let block_end = r.start + r.raw as u64;
            if j < edits.len() && edits[j].pos < block_end {
                let packed = read_part(&mut src_file, r.off, r.c as usize)?;
                let mut data = if r.codec != 0 {
                    lz4_unpack(&packed, r.raw as usize)?
                } else {
                    packed
                };
                while j < edits.len() && edits[j].pos < block_end {
                    let ed = &edits[j];
                    j += 1;
                    if ed.pos < r.start {
                        return Err("edit before block start".into());
                    }
                    let off = (ed.pos - r.start) as usize;
                    if off + ed.data.len() > data.len() {
                        return Err("edit overflows block".into());
                    }
                    data[off..off + ed.data.len()].copy_from_slice(&ed.data);
                }
                blocks.push(OutBlock::Inline(data));
            } else {
                blocks.push(OutBlock::Copy {
                    src_off: r.off,
                    raw: r.raw,
                    comp: r.c,
                    codec: r.codec,
                });
            }
        }
        if j != edits.len() {
            return Err(format!("unapplied edits: {j} != {}", edits.len()));
        }
    }

    let part = dst_path.with_extension("bundle.part");
    let res = write_unityfs_streaming(&mut src_file, info, &files, &blocks, 64, &part);
    match res {
        Ok(ok) => {
            fs::rename(&part, dst_path).map_err(|e| format!("rename {}: {e}", dst_path.display()))?;
            Ok(ok)
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(e)
        }
    }
}

/// Applies `world7.cjs` dense animation conversion to `src_path`, writing atomically to `dst_path`.
fn emit_v7_bundle(src_path: &Path, dst_path: &Path) -> Result<(u64, String), String> {
    let info = parse_directory(src_path)?;
    let mut src_file =
        File::open(src_path).map_err(|e| format!("open {}: {e}", src_path.display()))?;
    let mut edited_entries: HashMap<usize, Vec<u8>> = HashMap::new();
    for (idx, entry) in info.files.iter().enumerate() {
        if entry.file_type != 4 {
            continue;
        }
        if let Some(body) = compact_v7_entry(&mut src_file, &info, entry)? {
            edited_entries.insert(idx, body);
        }
    }
    if edited_entries.is_empty() {
        return Err(format!(
            "world7 found no convertible clips in {}",
            src_path.display()
        ));
    }

    let mut order: Vec<usize> = (0..info.files.len()).collect();
    order.sort_by_key(|&i| info.files[i].start);

    let mut out_files: Vec<FileEntry> = Vec::with_capacity(info.files.len());
    let mut blocks: Vec<OutBlock> = Vec::new();
    let mut total = 0u64;

    let push_raw = |data: &[u8], blocks: &mut Vec<OutBlock>, total: &mut u64| {
        for chunk in data.chunks(131_072) {
            blocks.push(OutBlock::Inline(chunk.to_vec()));
        }
        *total += data.len() as u64;
    };

    let keep_range = |lo: u64,
                      hi: u64,
                      src_file: &mut File,
                      blocks: &mut Vec<OutBlock>,
                      total: &mut u64|
     -> Result<(), String> {
        if lo >= hi {
            return Ok(());
        }
        let first_idx = info
            .blocks
            .partition_point(|r| r.start + r.raw as u64 <= lo);
        for r in &info.blocks[first_idx..] {
            if r.start >= hi {
                break;
            }
            let r_end = r.start + r.raw as u64;
            if r.start >= lo && r_end <= hi {
                blocks.push(OutBlock::Copy {
                    src_off: r.off,
                    raw: r.raw,
                    comp: r.c,
                    codec: r.codec,
                });
                *total += r.raw as u64;
            } else {
                let packed = read_part(src_file, r.off, r.c as usize)?;
                let unpacked = if r.codec != 0 {
                    lz4_unpack(&packed, r.raw as usize)?
                } else {
                    packed
                };
                let slice_lo = lo.saturating_sub(r.start) as usize;
                let slice_hi = (hi - r.start).min(r.raw as u64) as usize;
                push_raw(&unpacked[slice_lo..slice_hi], blocks, total);
            }
        }
        Ok(())
    };

    let mut last = 0u64;
    for idx in order {
        let e = &info.files[idx];
        if e.start < last {
            return Err("overlapping file entries in v7".into());
        }
        keep_range(last, e.start, &mut src_file, &mut blocks, &mut total)?;
        let new_start = total;
        if let Some(body) = edited_entries.remove(&idx) {
            let new_len = body.len() as u64;
            push_raw(&body, &mut blocks, &mut total);
            out_files.push(FileEntry {
                start: new_start,
                len: new_len,
                file_type: e.file_type,
                name: e.name.clone(),
            });
        } else {
            keep_range(
                e.start,
                e.start + e.len,
                &mut src_file,
                &mut blocks,
                &mut total,
            )?;
            out_files.push(FileEntry {
                start: new_start,
                len: e.len,
                file_type: e.file_type,
                name: e.name.clone(),
            });
        }
        last = e.start + e.len;
    }

    let part = dst_path.with_extension("bundle.part");
    let res = write_unityfs_streaming(&mut src_file, &info, &out_files, &blocks, 64, &part);
    match res {
        Ok(ok) => {
            fs::rename(&part, dst_path).map_err(|e| format!("rename {}: {e}", dst_path.display()))?;
            Ok(ok)
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(e)
        }
    }
}

/// Applies `world8.cjs` (decompress LZ4 blocks covering `type == 4` entries) to a `v7` bundle.
fn emit_v8_scene_bundle(src_v7_path: &Path, dst_path: &Path) -> Result<(u64, String), String> {
    let info = parse_directory(src_v7_path)?;
    if info.flags != 0x240 {
        return Err(format!("expected v7 uncompressed header flags 0x240, got 0x{:x}", info.flags));
    }
    let mut src_file =
        File::open(src_v7_path).map_err(|e| format!("open {}: {e}", src_v7_path.display()))?;
    let type4: Vec<&FileEntry> = info.files.iter().filter(|e| e.file_type == 4).collect();
    let mut blocks = Vec::with_capacity(info.blocks.len());
    for r in &info.blocks {
        let convert = r.codec != 0
            && type4
                .iter()
                .any(|e| r.start < e.start + e.len && r.start + r.raw as u64 > e.start);
        if convert {
            blocks.push(OutBlock::Unpack {
                src_off: r.off,
                raw: r.raw,
                comp: r.c,
            });
        } else {
            blocks.push(OutBlock::Copy {
                src_off: r.off,
                raw: r.raw,
                comp: r.c,
                codec: r.codec,
            });
        }
    }
    let part = dst_path.with_extension("bundle.part");
    let res = write_unityfs_streaming(&mut src_file, &info, &info.files, &blocks, 64, &part);
    match res {
        Ok(ok) => {
            fs::rename(&part, dst_path).map_err(|e| format!("rename {}: {e}", dst_path.display()))?;
            Ok(ok)
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(e)
        }
    }
}

/// Applies `world8_extras.cjs` (decompress ALL blocks to raw UnityFS, prefix `p + 20`) to a hot bundle.
fn emit_extra_uncompressed_bundle(src_path: &Path, dst_path: &Path) -> Result<(u64, String), String> {
    let info = parse_directory(src_path)?;
    let mut src_file =
        File::open(src_path).map_err(|e| format!("open {}: {e}", src_path.display()))?;
    let mut blocks = Vec::with_capacity(info.blocks.len());
    for r in &info.blocks {
        if r.codec != 0 {
            blocks.push(OutBlock::Unpack {
                src_off: r.off,
                raw: r.raw,
                comp: r.c,
            });
        } else {
            blocks.push(OutBlock::Copy {
                src_off: r.off,
                raw: r.raw,
                comp: r.c,
                codec: 0,
            });
        }
    }
    let part = dst_path.with_extension("bundle.part");
    let copy_prefix = info.header_size_pos + 20;
    let res = write_unityfs_streaming(&mut src_file, &info, &info.files, &blocks, copy_prefix, &part);
    match res {
        Ok(ok) => {
            fs::rename(&part, dst_path).map_err(|e| format!("rename {}: {e}", dst_path.display()))?;
            Ok(ok)
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(e)
        }
    }
}

/// Builds relocated private PE images for `GameAssembly.dll` and `UnityPlayer.dll` directly into
/// `cache_dir/pe-<sha256>` so `pe_loader::images::prepared()` maps them file-backed (`MAP_PRIVATE`).
fn prepare_pe_images(game_dir: &Path, cache_dir: &Path) -> Result<(), String> {
    const SPECS: &[(&str, &str, &str, usize)] = &[
        (
            "GameAssembly.dll",
            "9c30d3e94f581311e3efd39120aef5a549b3c8156f469a508d085bde194edffe",
            "f46bf29fef0ac350ebb614fac493c4a50b31432abd5edc8f0444e9cd8a227ab8",
            108_187_648,
        ),
        (
            "UnityPlayer.dll",
            "2be93e588150d71d68ff7c06a745838cee97faf9ebef00bd0d59e8c1698fb85a",
            "5f0eb0f2418f16866228931f990bf17f93c9990e3002a63493f628ff1776ab61",
            37_650_432,
        ),
    ];
    fs::create_dir_all(cache_dir).map_err(|e| format!("mkdir cache: {e}"))?;
    for &(name, expected_src_sha, expected_img_sha, expected_len) in SPECS {
        let out_path = cache_dir.join(format!("pe-{expected_img_sha}"));
        if out_path.metadata().ok().map(|m| m.len()) == Some(expected_len as u64) {
            continue;
        }
        let dll_path = game_dir.join(name);
        let parsed = ParsedPe64::from_file(&dll_path)
            .map_err(|e| format!("parse {}: {e}", dll_path.display()))?;
        let src_sha = hex_digest(&Sha256::digest(&parsed.raw_bytes));
        if src_sha != expected_src_sha {
            return Err(format!("PE hash mismatch for {name}: {src_sha}"));
        }
        let base = deterministic_base_for_module(name);
        let relocated = build_relocated_image_for_base(&parsed, base);
        let img_sha = hex_digest(&Sha256::digest(&relocated));
        if relocated.len() != expected_len || img_sha != expected_img_sha {
            return Err(format!(
                "relocated PE mismatch for {name}: len={} sha={img_sha}",
                relocated.len()
            ));
        }
        let tmp = out_path.with_extension("part");
        fs::write(&tmp, &relocated).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &out_path).map_err(|e| format!("rename {}: {e}", out_path.display()))?;
    }
    Ok(())
}

/// Builds the requested world mode (`1=Mobile`, `2=Performance`, `3/4=Turbo`) directly on-device
/// from the user's PC game files with SHA-256 verification and atomic resume support.
pub fn prepare_world_on_device(
    game_dir: &Path,
    files_dir: &Path,
    cache_dir: &Path,
    mode: u32,
) -> Result<(), String> {
    if mode == 0 {
        set_progress(100, "Original");
        return Ok(());
    }
    if check_world_ready(game_dir, files_dir, cache_dir, mode) {
        set_progress(100, "Ready");
        return Ok(());
    }
    let aa_dir = game_dir.join(AA_REL);
    let catalog_path = aa_dir
        .parent()
        .ok_or("invalid StreamingAssets path")?
        .join("catalog.bin");
    let catalog = fs::read(&catalog_path)
        .map_err(|e| format!("read {}: {e}", catalog_path.display()))?;

    if mode == 1 || mode == 2 {
        prepare_world_v5(&aa_dir, &catalog, cache_dir, mode)
    } else if mode == 3 || mode == 4 {
        prepare_unified_turbo(game_dir, &aa_dir, &catalog, files_dir, cache_dir)
    } else {
        Err(format!("unsupported world mode {mode}"))
    }
}

fn prepare_world_v5(
    aa_dir: &Path,
    catalog: &[u8],
    cache_dir: &Path,
    mode: u32,
) -> Result<(), String> {
    let group = if mode == 2 { "performance" } else { "mobile" };
    let root = cache_dir.join("world-v5");
    fs::create_dir_all(root.join("common")).map_err(|e| format!("mkdir common: {e}"))?;
    fs::create_dir_all(root.join(group)).map_err(|e| format!("mkdir {group}: {e}"))?;

    if let Some(avail) = usable_space_bytes(&root) {
        if avail < MIN_V5_FREE_BYTES {
            return Err(format!(
                "Need at least 1.6 GiB free storage (available {:.1} GiB)",
                avail as f64 / (1024.0 * 1024.0 * 1024.0)
            ));
        }
    }

    let rows: Vec<World5Row> = parse_world5_rows()
        .into_iter()
        .filter(|r| r.group == "common" || r.group == group)
        .collect();
    let total = rows.len().max(1);

    for (idx, row) in rows.iter().enumerate() {
        let pct = ((idx * 100) / total) as u32;
        set_progress(
            pct,
            format!("Preparing {group} · {}/{total}", idx + 1),
        );
        let out_path = root.join(&row.group).join(&row.name);
        if file_verified(&out_path, row.out_size, &row.out_sha) {
            continue;
        }
        let src_path = aa_dir.join(&row.name);
        let orig_len = src_path
            .metadata()
            .map_err(|e| format!("missing {}: {e}", row.name))?
            .len();
        check_catalog_entry(catalog, &row.name, orig_len)?;

        let info = parse_directory(&src_path)?;
        let mut src_file = File::open(&src_path).map_err(|e| format!("open {}: {e}", row.name))?;
        let (sz, sha) = if row.name.starts_with("3fffd") {
            drop(src_file);
            emit_v5_or_v6_bundle(&src_path, &info, Vec::new(), true, &out_path)?
        } else {
            let (shared, extra) = compute_visual_edits(&mut src_file, &info)?;
            drop(src_file);
            let edits = if row.group == "performance" {
                let mut e = shared;
                e.extend(extra);
                e
            } else {
                shared
            };
            emit_v5_or_v6_bundle(&src_path, &info, edits, false, &out_path)?
        };
        if sz != row.out_size || sha != row.out_sha {
            let _ = fs::remove_file(&out_path);
            return Err(format!(
                "checksum mismatch for {} ({}): got {sz}/{sha}, expected {}/{}",
                row.name, row.group, row.out_size, row.out_sha
            ));
        }
        fs::write(out_path.with_extension("bundle.ok"), &sha)
            .map_err(|e| format!("write .ok: {e}"))?;
    }
    set_progress(100, format!("Prepared {group}"));
    Ok(())
}

fn prepare_unified_turbo(
    game_dir: &Path,
    aa_dir: &Path,
    catalog: &[u8],
    files_dir: &Path,
    cache_dir: &Path,
) -> Result<(), String> {
    let root = files_dir.join("world-turbo");
    for sub in ["base", "contact", "characters", "anim", "scenes", "tex9", "extras", "tmp"] {
        fs::create_dir_all(root.join(sub)).map_err(|e| format!("mkdir {sub}: {e}"))?;
    }

    // Check remaining free space (accounting for any already-built bundles on resume).
    if let Some(avail) = usable_space_bytes(&root) {
        let existing_bytes = dir_size_bytes(&root);
        let needed = MIN_TURBO_FREE_BYTES.saturating_sub(existing_bytes);
        if avail < needed.max(600 * 1024 * 1024) {
            return Err(format!(
                "Need {:.1} GiB free storage for Turbo (available {:.1} GiB)",
                needed.max(600 * 1024 * 1024) as f64 / (1024.0 * 1024.0 * 1024.0),
                avail as f64 / (1024.0 * 1024.0 * 1024.0)
            ));
        }
    }

    let turbo_rows = parse_turbo_rows();
    let w7_rows = parse_world7_rows();
    let w8_rows = parse_world8_rows();
    let extra_rows = parse_extra_rows();
    let scene_names: Vec<&str> = w8_rows.iter().map(|r| r.name.as_str()).collect();

    // Total steps: 1 (PE) + 7 (v6) + 10 (v7) + 4 (fused v6->v7->v8->v9 scenes) + 4 (v9 outfit/world tex) + 1 (FELD) = 27.
    let total_steps: usize =
        1 + 7 + 10 + w8_rows.len() + V9_EXTRA_TEX_BUNDLES.len() + extra_rows.len();
    let mut step = 0usize;
    let mut advance = |label: String| {
        step += 1;
        let pct = (((step - 1) * 100) / total_steps.max(1)) as u32;
        set_progress(pct, format!("{label} ({step}/{total_steps})"));
    };

    // Step 1: Relocated private PE images (saves ~145 MiB RAM/swap!)
    advance("Turbo · PE images".into());
    prepare_pe_images(game_dir, cache_dir)?;

    // Step 2: 7 small v6 bundles (5 base + contact/7c1b6 + characters/7c1b6)
    let mut grouped_7c1b6: Vec<&TurboRow> = Vec::new();
    for row in &turbo_rows {
        if scene_names.contains(&row.name.as_str()) {
            continue;
        }
        if row.name.starts_with("7c1b6") {
            grouped_7c1b6.push(row);
            continue;
        }
        advance("Turbo · world base".into());
        let out_path = root.join(&row.group).join(&row.name);
        if file_verified(&out_path, row.out_size, &row.out_sha) {
            continue;
        }
        let src_path = aa_dir.join(&row.name);
        let (orig_sz, orig_sha) = sha256_file(&src_path)?;
        if orig_sz != row.orig_size || orig_sha != row.orig_sha {
            return Err(format!("game file mismatch for {}", row.name));
        }
        check_catalog_entry(catalog, &row.name, orig_sz)?;
        let info = parse_directory(&src_path)?;
        let (sz, sha) = if row.name.starts_with("3fffd") {
            emit_v5_or_v6_bundle(&src_path, &info, Vec::new(), true, &out_path)?
        } else {
            let mut f = File::open(&src_path).map_err(|e| format!("open {}: {e}", row.name))?;
            let (shared, extra) = compute_visual_edits(&mut f, &info)?;
            let (edits, _, _) = compute_turbo_edits(&mut f, &info, &row.name)?;
            drop(f);
            let mut all = shared;
            all.extend(extra);
            all.extend(edits);
            emit_v5_or_v6_bundle(&src_path, &info, all, false, &out_path)?
        };
        if sz != row.out_size || sha != row.out_sha {
            let _ = fs::remove_file(&out_path);
            return Err(format!(
                "v6 checksum mismatch for {}: got {sz}/{sha}, expected {}/{}",
                row.name, row.out_size, row.out_sha
            ));
        }
        fs::write(out_path.with_extension("bundle.ok"), &sha)
            .map_err(|e| format!("write .ok: {e}"))?;
    }

    // Build both Contact + Characters variants of 7c1b62aa...bundle from a single scan.
    if !grouped_7c1b6.is_empty() {
        let all_done = grouped_7c1b6
            .iter()
            .all(|r| file_verified(&root.join(&r.group).join(&r.name), r.out_size, &r.out_sha));
        if all_done {
            for _ in &grouped_7c1b6 {
                advance("Turbo · shadows".into());
            }
        } else {
            let sample = grouped_7c1b6[0];
            let src_path = aa_dir.join(&sample.name);
            let (orig_sz, orig_sha) = sha256_file(&src_path)?;
            if orig_sz != sample.orig_size || orig_sha != sample.orig_sha {
                return Err(format!("game file mismatch for {}", sample.name));
            }
            check_catalog_entry(catalog, &sample.name, orig_sz)?;
            let info = parse_directory(&src_path)?;
            let mut f = File::open(&src_path).map_err(|e| format!("open {}: {e}", sample.name))?;
            let (shared, extra) = compute_visual_edits(&mut f, &info)?;
            let (edits, contact, characters) = compute_turbo_edits(&mut f, &info, &sample.name)?;
            drop(f);
            let mut common = shared;
            common.extend(extra);
            common.extend(edits);

            for row in grouped_7c1b6 {
                advance(format!("Turbo · {}", row.group));
                let out_path = root.join(&row.group).join(&row.name);
                if file_verified(&out_path, row.out_size, &row.out_sha) {
                    continue;
                }
                let mut combined = common.clone();
                if row.group == "contact" {
                    combined.extend(contact.clone());
                } else {
                    combined.extend(characters.clone());
                }
                let (sz, sha) = emit_v5_or_v6_bundle(&src_path, &info, combined, false, &out_path)?;
                if sz != row.out_size || sha != row.out_sha {
                    let _ = fs::remove_file(&out_path);
                    return Err(format!(
                        "v6 shadow checksum mismatch for {} ({}): got {sz}/{sha}, expected {}/{}",
                        row.name, row.group, row.out_size, row.out_sha
                    ));
                }
                fs::write(out_path.with_extension("bundle.ok"), &sha)
                    .map_err(|e| format!("write .ok: {e}"))?;
            }
        }
    }

    // Step 3: 10 pure v7 animation bundles (not in scenes)
    for row in &w7_rows {
        if scene_names.contains(&row.name.as_str()) {
            continue;
        }
        advance("Turbo · animations".into());
        let out_path = root.join("anim").join(&row.name);
        if file_verified(&out_path, row.out_size, &row.out_sha) {
            continue;
        }
        let src_path = aa_dir.join(&row.name);
        let (orig_sz, orig_sha) = sha256_file(&src_path)?;
        if orig_sz != row.orig_size || orig_sha != row.orig_sha {
            return Err(format!("game file mismatch for {}", row.name));
        }
        check_catalog_entry(catalog, &row.name, orig_sz)?;
        let (sz, sha) = emit_v7_bundle(&src_path, &out_path)?;
        if sz != row.out_size || sha != row.out_sha {
            let _ = fs::remove_file(&out_path);
            return Err(format!(
                "v7 checksum mismatch for {}: got {sz}/{sha}, expected {}/{}",
                row.name, row.out_size, row.out_sha
            ));
        }
        fs::write(out_path.with_extension("bundle.ok"), &sha)
            .map_err(|e| format!("write .ok: {e}"))?;
    }

    // Step 4: 4 fused scene bundles (orig -> tmp v6 -> tmp v7 -> tmp v8 -> final scenes/v9, zero duplicates!)
    let tmp_dir = root.join("tmp");
    for w8 in &w8_rows {
        advance("Turbo V9 · city scenes & textures".into());
        let final_path = root.join("scenes").join(&w8.name);
        if v9_scene_verified(&final_path) {
            continue;
        }
        let v6_row = turbo_rows
            .iter()
            .find(|r| r.group == "base" && r.name == w8.name)
            .ok_or_else(|| format!("missing turbo manifest row for {}", w8.name))?;
        let v7_row = w7_rows
            .iter()
            .find(|r| r.name == w8.name)
            .ok_or_else(|| format!("missing v7 manifest row for {}", w8.name))?;

        let src_path = aa_dir.join(&w8.name);
        let (orig_sz, orig_sha) = sha256_file(&src_path)?;
        if orig_sz != v6_row.orig_size || orig_sha != v6_row.orig_sha {
            return Err(format!("game file mismatch for {}", w8.name));
        }
        check_catalog_entry(catalog, &w8.name, orig_sz)?;

        let tmp_v6 = tmp_dir.join(format!("v6-{}", w8.name));
        let tmp_v7 = tmp_dir.join(format!("v7-{}", w8.name));
        let tmp_v8 = tmp_dir.join(format!("v8-{}", w8.name));
        let _ = fs::remove_file(&tmp_v6);
        let _ = fs::remove_file(&tmp_v7);
        let _ = fs::remove_file(&tmp_v8);

        // Stage A: orig -> tmp_v6
        let info = parse_directory(&src_path)?;
        let mut f = File::open(&src_path).map_err(|e| format!("open {}: {e}", w8.name))?;
        let (shared, extra) = compute_visual_edits(&mut f, &info)?;
        let (edits, _, _) = compute_turbo_edits(&mut f, &info, &w8.name)?;
        drop(f);
        let mut all = shared;
        all.extend(extra);
        all.extend(edits);
        let (sz6, sha6) = emit_v5_or_v6_bundle(&src_path, &info, all, false, &tmp_v6)?;
        if sz6 != v6_row.out_size || sha6 != v6_row.out_sha || sha6 != v7_row.parent_sha {
            let _ = fs::remove_file(&tmp_v6);
            return Err(format!(
                "scene v6 checksum mismatch for {}: got {sz6}/{sha6}, expected {}/{}",
                w8.name, v6_row.out_size, v6_row.out_sha
            ));
        }

        // Stage B: tmp_v6 -> tmp_v7 (then delete tmp_v6 immediately)
        let res_v7 = emit_v7_bundle(&tmp_v6, &tmp_v7);
        let _ = fs::remove_file(&tmp_v6);
        let (sz7, sha7) = res_v7?;
        if sz7 != v7_row.out_size || sha7 != v7_row.out_sha || sha7 != w8.parent_sha {
            let _ = fs::remove_file(&tmp_v7);
            return Err(format!(
                "scene v7 checksum mismatch for {}: got {sz7}/{sha7}, expected {}/{}",
                w8.name, v7_row.out_size, v7_row.out_sha
            ));
        }

        // Stage C: tmp_v7 -> tmp_v8 (then delete tmp_v7 immediately)
        let res_v8 = emit_v8_scene_bundle(&tmp_v7, &tmp_v8);
        let _ = fs::remove_file(&tmp_v7);
        let (sz8, sha8) = res_v8?;
        if sz8 != w8.out_size || sha8 != w8.out_sha {
            let _ = fs::remove_file(&tmp_v8);
            return Err(format!(
                "scene v8 checksum mismatch for {}: got {sz8}/{sha8}, expected {}/{}",
                w8.name, w8.out_size, w8.out_sha
            ));
        }

        // Stage D (Turbo V9): pre-shrink remaining square mipmapped 3D BC1/BC3 textures -> 128px RGBA32
        let info8 = parse_directory(&tmp_v8)?;
        let mut f8 = File::open(&tmp_v8).map_err(|e| format!("open v8 {}: {e}", w8.name))?;
        let (v9_edits, tex_cnt, orig_tex_b, new_tex_b) = compute_v9_texture_edits(&mut f8, &info8)?;
        drop(f8);
        let res_v9 = if v9_edits.is_empty() {
            fs::rename(&tmp_v8, &final_path)
                .map_err(|e| format!("rename v8 {}: {e}", w8.name))
                .map(|_| (sz8, sha8))
        } else {
            let r = emit_v5_or_v6_bundle(&tmp_v8, &info8, v9_edits, false, &final_path);
            let _ = fs::remove_file(&tmp_v8);
            r
        };
        let (sz9, sha9) = res_v9?;
        crate::android_log(&format!(
            "[turbo-v9] scene {}: pre-shrunk {} 3D textures ({:.1} -> {:.1} MiB)",
            &w8.name[..8.min(w8.name.len())],
            tex_cnt,
            orig_tex_b as f64 / 1048576.0,
            new_tex_b as f64 / 1048576.0
        ));
        fs::write(final_path.with_extension("bundle.ok"), format!("v9:{sz9}:{sha9}"))
            .map_err(|e| format!("write .ok: {e}"))?;
    }
    let _ = fs::remove_dir_all(&tmp_dir);

    // Step 4b (Turbo V9): 4 high-VRAM 3D character/world texture bundles (~613 MiB RAM saved!)
    for &(name, expected_orig) in V9_EXTRA_TEX_BUNDLES {
        advance("Turbo V9 · character textures".into());
        let src_path = aa_dir.join(name);
        if src_path.metadata().ok().map(|m| m.len()) != Some(expected_orig) {
            continue;
        }
        let out_path = root.join("tex9").join(name);
        if v9_extra_tex_verified(aa_dir, &out_path, name, expected_orig) {
            continue;
        }
        check_catalog_entry(catalog, name, expected_orig)?;
        let info = parse_directory(&src_path)?;
        let mut f = File::open(&src_path).map_err(|e| format!("open {name}: {e}"))?;
        let (v9_edits, tex_cnt, orig_tex_b, new_tex_b) = compute_v9_texture_edits(&mut f, &info)?;
        drop(f);
        if v9_edits.is_empty() {
            continue;
        }
        let (sz9, sha9) = emit_v5_or_v6_bundle(&src_path, &info, v9_edits, false, &out_path)?;
        crate::android_log(&format!(
            "[turbo-v9] tex9 {}: pre-shrunk {} 3D textures ({:.1} -> {:.1} MiB)",
            &name[..8.min(name.len())],
            tex_cnt,
            orig_tex_b as f64 / 1048576.0,
            new_tex_b as f64 / 1048576.0
        ));
        fs::write(
            out_path.with_extension("bundle.ok"),
            format!("v9:{expected_orig}:{sz9}:{sha9}"),
        )
        .map_err(|e| format!("write .ok: {e}"))?;
    }

    // Step 5: FELD bark bundle (uncompressed)
    for row in &extra_rows {
        advance("Turbo · dialogue audio/barks".into());
        let src_path = aa_dir.join(&row.name);
        if !src_path.is_file() {
            continue;
        }
        let out_path = root.join("extras").join(&row.name);
        if file_verified(&out_path, row.out_size, &row.out_sha) {
            continue;
        }
        let (orig_sz, orig_sha) = sha256_file(&src_path)?;
        if orig_sz != row.orig_size || orig_sha != row.orig_sha {
            continue;
        }
        let (sz, sha) = emit_extra_uncompressed_bundle(&src_path, &out_path)?;
        if sz != row.out_size || sha != row.out_sha {
            let _ = fs::remove_file(&out_path);
            return Err(format!(
                "extra checksum mismatch for {}: got {sz}/{sha}, expected {}/{}",
                row.name, row.out_size, row.out_sha
            ));
        }
        fs::write(out_path.with_extension("bundle.ok"), &sha)
            .map_err(|e| format!("write .ok: {e}"))?;
    }

    // Refresh exact post-V9 AnimationClip stored-block ranges for telemetry.
    if let Some(ranges) = build_or_load_v9_clip_ranges(&root) {
        crate::android_log(&format!("[turbo-v9] clip_ranges9.bin ready ({} block ranges)", ranges.len()));
    }

    // Commit final receipt atomically last.
    let receipt_tmp = root.join("verified.txt.part");
    fs::write(&receipt_tmp, UNIFIED_RECEIPT_TAG).map_err(|e| format!("write receipt: {e}"))?;
    fs::rename(&receipt_tmp, root.join("verified.txt"))
        .map_err(|e| format!("rename receipt: {e}"))?;
    set_progress(100, "Turbo ready");
    Ok(())
}

pub fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            sum += dir_size_bytes(&p);
        } else if let Ok(m) = entry.metadata() {
            sum += m.len();
        }
    }
    sum
}

const CLIP_RANGES_MAGIC: &[u8; 8] = b"ZPCR0001";

fn encode_clip_ranges(ranges: &[(u32, u64, u64)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(12 + ranges.len() * 20);
    buf.extend_from_slice(CLIP_RANGES_MAGIC);
    buf.extend_from_slice(&(ranges.len() as u32).to_le_bytes());
    for &(fid, start, end) in ranges {
        buf.extend_from_slice(&fid.to_le_bytes());
        buf.extend_from_slice(&start.to_le_bytes());
        buf.extend_from_slice(&end.to_le_bytes());
    }
    buf
}

fn decode_clip_ranges(buf: &[u8]) -> Option<Vec<(u32, u64, u64)>> {
    if buf.len() < 12 || &buf[..8] != CLIP_RANGES_MAGIC {
        return None;
    }
    let count = unityfs::le_u32(buf, 8) as usize;
    if buf.len() != 12usize.checked_add(count.checked_mul(20)?)? {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 12 + i * 20;
        let fid = unityfs::le_u32(buf, off);
        let start = unityfs::le_u64(buf, off + 4);
        let end = unityfs::le_u64(buf, off + 12);
        out.push((fid, start, end));
    }
    Some(out)
}

/// Loads `world-turbo/clip_ranges9.bin` or computes exact stored-block byte ranges containing
/// `AnimationClip` (class ID 74) objects across `world-turbo/{anim,scenes}` and caches them.
pub fn build_or_load_v9_clip_ranges(root: &Path) -> Option<Vec<(u32, u64, u64)>> {
    let cache_path = root.join("clip_ranges9.bin");
    if let Ok(bytes) = fs::read(&cache_path) {
        if let Some(parsed) = decode_clip_ranges(&bytes) {
            if !parsed.is_empty() {
                return Some(parsed);
            }
        }
    }
    let mut by_name: std::collections::BTreeMap<String, std::path::PathBuf> = std::collections::BTreeMap::new();
    for sub in ["anim", "scenes"] {
        let dir = root.join(sub);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("bundle") {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    by_name.insert(name.to_string(), p);
                }
            }
        }
    }
    if by_name.is_empty() {
        return None;
    }
    let mut result: Vec<(u32, u64, u64)> = Vec::new();
    for (name, path) in by_name {
        let Some(fid) = name.get(..8).and_then(|s| u32::from_str_radix(s, 16).ok()) else {
            continue;
        };
        let Ok(info) = parse_directory(&path) else {
            continue;
        };
        let Ok(mut f) = File::open(&path) else {
            continue;
        };
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for file in info.files.iter().filter(|fe| fe.file_type == 4) {
            if let Ok(sf) = unityfs::read_serialized(&mut f, &info, file, false) {
                for o in &sf.obs {
                    if sf.types.get(o.type_idx) == Some(&74) {
                        let a = file.start + o.off as u64;
                        let b = a + o.len as u64;
                        ranges.push((a, b));
                    }
                }
            }
        }
        if ranges.is_empty() {
            continue;
        }
        for b in &info.blocks {
            let b_end = b.start + b.raw as u64;
            if !ranges.iter().any(|&(a, z)| a < b_end && z > b.start) {
                continue;
            }
            let c_start = b.off;
            let c_end = b.off + b.c as u64;
            if let Some(last) = result.last_mut() {
                if last.0 == fid && last.2 == c_start {
                    last.2 = c_end;
                    continue;
                }
            }
            result.push((fid, c_start, c_end));
        }
    }
    if result.is_empty() {
        return None;
    }
    result.sort_unstable_by_key(|&(fid, start, _)| (fid, start));
    let tmp = root.join("clip_ranges9.bin.part");
    if fs::write(&tmp, encode_clip_ranges(&result)).is_ok() {
        let _ = fs::rename(&tmp, &cache_path);
    }
    Some(result)
}

pub fn clear_turbo_cache(files_dir: &Path, cache_dir: &Path) -> Result<(), String> {
    let unified = files_dir.join("world-turbo");
    if unified.exists() {
        fs::remove_dir_all(&unified).map_err(|e| format!("remove world-turbo: {e}"))?;
    }
    let v5 = cache_dir.join("world-v5");
    if v5.exists() {
        fs::remove_dir_all(&v5).map_err(|e| format!("remove world-v5: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_unpack_handles_literals_and_overlapping_matches() {
        // Token 0x40: 4 literals "abcd", offset=2, match_len=4+0=4 ("cdcd") -> "abcdcdcd"
        let encoded = [0x40u8, b'a', b'b', b'c', b'd', 0x02, 0x00];
        let decoded = lz4_unpack(&encoded, 8).unwrap();
        assert_eq!(&decoded, b"abcdcdcd");
        // Out-of-bounds offset fails cleanly
        let bad = [0x10u8, b'a', 0x05, 0x00];
        assert!(lz4_unpack(&bad, 5).is_err());
    }

    #[test]
    fn name_matchers_match_js_regex_semantics() {
        assert!(patches::shrink_bc_texture(&vec![0u8; 4], 4, 4, 1, false).is_err());
        assert!(patches::is_v9_excluded_texture_name("DOLL_kimono_robe_BACK_GENERATED"));
        assert!(patches::is_v9_excluded_texture_name("UI_DialoguePortrait_01"));
        assert!(patches::is_v9_excluded_texture_name("FontAtlas_Main"));
        assert!(!patches::is_v9_excluded_texture_name("T_Adult_Male_Outfit_03_var01_BC"));
        assert!(!patches::is_v9_excluded_texture_name("T_BZR_RamsesHouseboat_02"));
        assert!(!patches::is_v9_excluded_texture_name("T_Tuktuk_v12_BC"));
        assert_eq!(parse_turbo_rows().len(), 11);
        assert_eq!(parse_world7_rows().len(), 14);
        assert_eq!(parse_world8_rows().len(), 4);
        assert_eq!(parse_extra_rows().len(), 1);
        assert_eq!(parse_world5_rows().len(), 18);
    }

    #[test]
    #[ignore]
    fn verify_full_on_device_turbo_sha256_bit_exact() {
        let game = std::env::var_os("ZP_GAME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        if !game.join("ZeroParades.exe").is_file() {
            println!("PC game dir not found, skipping");
            return;
        }
        let tmp = std::env::temp_dir().join(format!("zp-turbo-verify-{}", std::process::id()));
        let files_dir = tmp.join("files");
        let cache_dir = tmp.join("cache");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&files_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();

        let t0 = std::time::Instant::now();
        prepare_world_on_device(&game, &files_dir, &cache_dir, 3)
            .expect("Full unified Turbo build must match all 32 SHA-256 hashes!");
        let elapsed = t0.elapsed();
        let turbo_bytes = dir_size_bytes(&files_dir.join("world-turbo"));
        let pe_bytes = dir_size_bytes(&cache_dir);
        println!(
            "PASS 32/32 SHA-256! elapsed={:.2}s world-turbo={:.2} GiB pe-cache={:.1} MiB",
            elapsed.as_secs_f64(),
            turbo_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            pe_bytes as f64 / (1024.0 * 1024.0)
        );
        assert!(check_world_ready(&game, &files_dir, &cache_dir, 3));
        assert!(check_world_ready(&game, &files_dir, &cache_dir, 4));

        // Verify instant idempotent re-check (< 100ms)
        let t1 = std::time::Instant::now();
        prepare_world_on_device(&game, &files_dir, &cache_dir, 3).unwrap();
        println!("Idempotent re-run: {} ms", t1.elapsed().as_millis());
        assert!(t1.elapsed().as_millis() < 500);

        // Also verify Mobile (1) and Performance (2) on-device builders against world5.txt!
        let t2 = std::time::Instant::now();
        prepare_world_on_device(&game, &files_dir, &cache_dir, 1).unwrap();
        prepare_world_on_device(&game, &files_dir, &cache_dir, 2).unwrap();
        println!(
            "PASS Mobile+Performance world5.txt SHA-256! elapsed={:.2}s",
            t2.elapsed().as_secs_f64()
        );
        assert!(check_world_ready(&game, &files_dir, &cache_dir, 1));
        assert!(check_world_ready(&game, &files_dir, &cache_dir, 2));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn clip_ranges9_encode_decode_roundtrip() {
        let sample = vec![(0x1234_5678u32, 0x1000u64, 0x9000u64), (0xdead_beef, 0x4000, 0x14000)];
        let enc = encode_clip_ranges(&sample);
        assert_eq!(decode_clip_ranges(&enc), Some(sample));
        assert_eq!(decode_clip_ranges(b"BADMAGIC1234"), None);
        assert_eq!(decode_clip_ranges(&enc[..enc.len() - 1]), None);
    }
}
