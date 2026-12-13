//! Bit-exact Rust port of `tools/world.cjs` (`visuals`, `compact`) and `tools/turbo.cjs`
//! (`shrink` BC1/BC3 128px downscaler, `emissionOffset` TypeTree walker, and `patches`).

use std::collections::HashMap;
use std::fs::File;

use super::dense::{convert_clip_dense, safe_convert_clip_v7};
use super::unityfs::{
    le_f32, le_i32, le_i64, le_u16, le_u32, le_u64, read_logical_range, read_serialized,
    unity_str, BundleInfo, FileEntry, SerializedObj,
};

#[derive(Clone, Debug)]
pub struct Edit {
    pub pos: u64,
    pub data: Vec<u8>,
}

impl Edit {
    pub fn byte(pos: u64, val: u8) -> Self {
        Self {
            pos,
            data: vec![val],
        }
    }
    pub fn word(pos: u64, val: u32) -> Self {
        Self {
            pos,
            data: val.to_le_bytes().to_vec(),
        }
    }
    pub fn bytes(pos: u64, data: Vec<u8>) -> Self {
        Self { pos, data }
    }
}

fn align_up(n: usize, d: usize) -> usize {
    (n + d - 1) & !(d - 1)
}

fn is_pow2(x: u32) -> bool {
    x > 0 && (x & (x - 1)) == 0
}

fn log2_pow2(x: u32) -> u32 {
    x.trailing_zeros()
}

fn prefix_then_digits(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_turbo_texture_name(name: &str) -> bool {
    prefix_then_digits(name, "sd")
        || prefix_then_digits(name, "si")
        || prefix_then_digits(name, "Water_SunDirRefl")
        || name.starts_with("T_AdditiveLight_")
        || name.starts_with("AdditiveLight_")
}

fn is_smoke_particle_name(name: &str) -> bool {
    let lo = name.to_ascii_lowercase();
    lo.starts_with("ps_smokestack")
        || matches!(
            lo.as_str(),
            "smoke_outer" | "smoke_inner" | "dustmotes" | "dust" | "smoke" | "incensesmoke" | "steam"
        )
}

fn has_sep_or_end(rest: &str) -> bool {
    match rest.as_bytes().first().copied() {
        None => true,
        Some(b'_' | b' ') => true,
        Some(b) => b.is_ascii_digit(),
    }
}

fn is_plant_name(name: &str) -> bool {
    let lo = name.to_ascii_lowercase();
    let Some(after_sm) = lo.strip_prefix("sm_") else {
        return false;
    };
    for p in [
        "shrubflowers",
        "shrubgreen",
        "shrubdry",
        "houseplant",
        "bushcedar",
        "flower",
    ] {
        if let Some(rest) = after_sm.strip_prefix(p) {
            if has_sep_or_end(rest) {
                return true;
            }
        }
    }
    false
}

fn is_litter_name(name: &str) -> bool {
    let lo = name.to_ascii_lowercase();
    for p in [
        "sm_smallleafpile",
        "smallleafpile",
        "bobbler_paperbox",
        "bobbler_paper",
        "bobbler_can",
        "bobbler_bottle",
    ] {
        if let Some(rest) = lo.strip_prefix(p) {
            if has_sep_or_end(rest) {
                return true;
            }
        }
    }
    false
}

/// Decodes a single BC1 (`bc3=false`) or BC3 (`bc3=true`) texel into `sum[0..4]` matching `turbo.cjs::decode`.
fn decode_bc_texel(src: &[u8], mut offset: usize, pixel: usize, bc3: bool, sum: &mut [f64; 4]) {
    let mut a = 255.0f64;
    if bc3 {
        let bit = 3 * pixel;
        let i = offset + 2 + (bit >> 3);
        let code = ((le_u16(src, i) >> (bit & 7)) & 7) as usize;
        let x = src[offset] as f64;
        let y = src[offset + 1] as f64;
        a = if code < 2 {
            src[offset + code] as f64
        } else if x > y {
            x + (y - x) * ((code - 1) as f64) / 7.0
        } else if code < 6 {
            x + (y - x) * ((code - 1) as f64) / 5.0
        } else if code == 6 {
            0.0
        } else {
            255.0
        };
        offset += 8;
    }
    let u = le_u16(src, offset) as u32;
    let v = le_u16(src, offset + 2) as u32;
    let c = ((src[offset + 4 + (pixel >> 2)] >> (2 * (pixel & 3))) & 3) as u32;
    let punch = !bc3 && u <= v;
    if punch && c == 3 {
        return;
    }
    let k = if c < 2 {
        c as f64
    } else if punch {
        0.5
    } else {
        (c - 1) as f64 / 3.0
    };
    sum[0] += (((u >> 11) as f64) * (1.0 - k) + ((v >> 11) as f64) * k) * 255.0 / 31.0;
    sum[1] += ((((u >> 5) & 63) as f64) * (1.0 - k) + (((v >> 5) & 63) as f64) * k) * 255.0 / 63.0;
    sum[2] += (((u & 31) as f64) * (1.0 - k) + ((v & 31) as f64) * k) * 255.0 / 31.0;
    sum[3] += a;
}

/// Downscales BC1/BC3 texture mip chain to max 128px RGBA32 (`8` mips) matching `turbo.cjs::shrink`.
pub fn shrink_bc_texture(src: &[u8], w: u32, h: u32, mips: u32, bc3: bool) -> Result<Vec<u8>, String> {
    if w.max(h) < 256 || !is_pow2(w) || !is_pow2(h) {
        return Err(format!("invalid shrink dimensions {w}x{h}"));
    }
    let shift = log2_pow2(w.max(h) / 128);
    let stride = if bc3 { 16usize } else { 8usize };
    let mut out = vec![0u8; 128 * 128 * 6];
    let mut p = 0usize;
    let mut k = 0usize;

    for m in 0..mips {
        let width = (w >> m).max(1);
        let height = (h >> m).max(1);
        let blocks = (width + 3) / 4;
        let dw = (width >> shift).max(1);
        let dh = (height >> shift).max(1);
        if m < 8 {
            for y in 0..dh {
                for x in 0..dw {
                    let mut sum = [0.0f64; 4];
                    for tap in 0..4u32 {
                        let sx = ((x << shift) + ((tap & 1) << (shift - 1))).min(width - 1);
                        let sy = ((y << shift) + ((tap >> 1) << (shift - 1))).min(height - 1);
                        let off = p + (((sy >> 2) * blocks + (sx >> 2)) as usize) * stride;
                        let idx = (((sy & 3) * 4) + (sx & 3)) as usize;
                        decode_bc_texel(src, off, idx, bc3, &mut sum);
                    }
                    for &s in &sum {
                        // Exact match for JS `Math.round(s / 4)` on non-negative values.
                        let val = ((s / 4.0) + 0.5).floor().clamp(0.0, 255.0) as u8;
                        out[k] = val;
                        k += 1;
                    }
                }
            }
        }
        p += (blocks as usize) * (((height + 3) / 4) as usize) * stride;
    }
    if p != src.len() || k >= src.len() {
        return Err(format!(
            "shrink_bc_texture size check failed: p={p} src={} k={k}",
            src.len()
        ));
    }
    out.truncate(k);
    Ok(out)
}

#[derive(Clone)]
struct TypeNode {
    name: String,
    is_array: bool,
    align: bool,
    len: i32,
    children: Vec<TypeNode>,
}

fn skip_type_node(b: &[u8], node: &TypeNode, mut pos: usize) -> Result<usize, String> {
    if node.is_array {
        let count = le_u32(b, pos) as usize;
        if count >= 100_000 {
            return Err("particle array count overflow".into());
        }
        pos += 4;
        for _ in 0..count {
            pos = skip_type_node(b, &node.children[1], pos)?;
        }
    } else if !node.children.is_empty() {
        for child in &node.children {
            pos = skip_type_node(b, child, pos)?;
        }
    } else {
        if node.len < 0 {
            return Err("negative primitive type node len".into());
        }
        pos += node.len as usize;
    }
    Ok(if node.align { (pos + 3) & !3 } else { pos })
}

struct EmissionLocator {
    root: TypeNode,
}

impl EmissionLocator {
    fn parse(b: &[u8], target_type_idx: usize) -> Result<Self, String> {
        let nul = b[48..]
            .iter()
            .position(|&c| c == 0)
            .ok_or("missing unity version string")?;
        let mut p = 48 + nul + 6;
        let num = le_u32(b, p) as usize;
        p += 4;
        for i in 0..num {
            let ty = le_i32(b, p);
            p += 23 + if ty == 114 { 16 } else { 0 };
            let n = le_u32(b, p) as usize;
            let sz = le_u32(b, p + 4) as usize;
            p += 8;
            let strings = p + 32 * n;
            if i == target_type_idx && ty == 198 {
                let mut raw_nodes: Vec<(usize, TypeNode)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let off = le_u32(b, p + 8) as usize;
                    let level = b[p + 2] as usize;
                    let name = if off < sz {
                        let start = strings + off;
                        let end = b[start..]
                            .iter()
                            .position(|&c| c == 0)
                            .map(|o| start + o)
                            .unwrap_or(strings + sz);
                        String::from_utf8_lossy(&b[start..end]).into_owned()
                    } else {
                        String::new()
                    };
                    let node = TypeNode {
                        name,
                        is_array: (b[p + 3] & 1) != 0,
                        align: (le_u32(b, p + 20) & 16384) != 0,
                        len: le_i32(b, p + 12),
                        children: Vec::new(),
                    };
                    raw_nodes.push((level, node));
                    p += 32;
                }
                // Build tree bottom-up using a level stack matching `turbo.cjs::emissionOffset`.
                let mut stack: Vec<(usize, TypeNode)> = Vec::new();
                for (level, node) in raw_nodes {
                    while stack.last().is_some_and(|(lv, _)| *lv >= level) {
                        let (_, finished) = stack.pop().unwrap();
                        if let Some((_, parent)) = stack.last_mut() {
                            parent.children.push(finished);
                        }
                    }
                    stack.push((level, node));
                }
                while stack.len() > 1 {
                    let (_, finished) = stack.pop().unwrap();
                    stack.last_mut().unwrap().1.children.push(finished);
                }
                let root = stack.pop().ok_or("empty particle type tree")?.1;
                return Ok(Self { root });
            }
            p = strings + sz;
            p += 4 + 4 * (le_u32(b, p) as usize);
        }
        Err("particle layout not found".into())
    }

    fn locate(&self, b: &[u8], mut pos: usize) -> Result<usize, String> {
        for child in &self.root.children {
            if child.name == "EmissionModule" {
                if child.children.get(1).map(|c| c.name.as_str()) != Some("rateOverTime")
                    || child.children[1].children.get(1).map(|c| c.name.as_str())
                        != Some("scalar")
                {
                    return Err("unexpected EmissionModule layout".into());
                }
                return Ok(pos);
            }
            pos = skip_type_node(b, child, pos)?;
        }
        Err("missing EmissionModule".into())
    }
}

/// Exact port of `world.cjs::compact()` for `3fffda6cd2d8cc9648dccf4819c6b47c.bundle`.
pub fn compact_pedestrian_clips(
    f: &mut File,
    info: &BundleInfo,
    entry: &FileEntry,
) -> Result<Vec<u8>, String> {
    let sf = read_serialized(f, info, entry, true)?;
    let base = sf.data_base;
    let mut header = sf.buf[..base].to_vec();
    let mut sorted = sf.obs;
    sorted.sort_by_key(|o| o.off);

    let mut body = Vec::with_capacity(sf.buf.len().saturating_sub(base));
    let mut off = base;
    for o in sorted {
        let orig = &sf.buf[o.off..o.off + o.len];
        let mut owned: Option<Vec<u8>> = None;
        if sf.types[o.type_idx] == 74 {
            let name = unity_str(orig, 0).to_ascii_lowercase();
            if (name.contains("pedestrian") || name.contains("crowd"))
                && (name.contains("idle") || name.contains("loop"))
            {
                if let Some((smaller, _)) = convert_clip_dense(orig) {
                    owned = Some(smaller);
                }
            }
        }
        let v = owned.as_deref().unwrap_or(orig);
        header[o.row + 8..o.row + 16].copy_from_slice(&((off - base) as u64).to_le_bytes());
        header[o.row + 16..o.row + 20].copy_from_slice(&(v.len() as u32).to_le_bytes());
        let step = align_up(v.len(), 8);
        body.extend_from_slice(v);
        body.resize(body.len() + (step - v.len()), 0);
        off += step;
    }
    header[24..32].copy_from_slice(&(off as u64).to_be_bytes());
    let mut result = Vec::with_capacity(off);
    result.extend_from_slice(&header);
    result.extend_from_slice(&body);
    if result.len() != off {
        return Err("compact_pedestrian_clips length mismatch".into());
    }
    Ok(result)
}

/// Exact port of `world.cjs::visuals()`. Returns `(shared_edits, extra_edits)`.
pub fn compute_visual_edits(
    f: &mut File,
    info: &BundleInfo,
) -> Result<(Vec<Edit>, Vec<Edit>), String> {
    let mut shared = Vec::new();
    let mut extra = Vec::new();

    for entry in info.files.iter().filter(|e| e.file_type == 4) {
        let sf = read_serialized(f, info, entry, true)?;
        let b = &sf.buf;
        let idmap: HashMap<i64, usize> = sf
            .obs
            .iter()
            .enumerate()
            .map(|(idx, o)| (o.id, idx))
            .collect();
        let get_ref = |pos: usize| -> Option<&SerializedObj> {
            if le_u32(b, pos) == 0 {
                idmap.get(&le_i64(b, pos + 4)).map(|&idx| &sf.obs[idx])
            } else {
                None
            }
        };
        let kind = |o: Option<&SerializedObj>| -> i32 {
            o.map(|obj| sf.types[obj.type_idx]).unwrap_or(-1)
        };
        let mut push_byte = |o: &SerializedObj, field: usize, val: u8, to_extra: bool| {
            let at = o.off + field;
            if field < o.len && b[at] != val {
                let ed = Edit::byte(entry.start + at as u64, val);
                if to_extra {
                    extra.push(ed);
                } else {
                    shared.push(ed);
                }
            }
        };

        for o in &sf.obs {
            let p = o.off;
            let ty = sf.types[o.type_idx];
            if ty == 114 && o.len >= 36 && le_u32(b, p + 28) == 0 {
                let script = le_i64(b, p + 20);
                if script == 651523249649832600 && o.len >= 44 {
                    if let Some(a) = get_ref(p + 32) {
                        if sf.types[a.type_idx] == 95
                            && a.len == 56
                            && le_u32(b, a.off + 40) == 0
                            && b[a.off + 48] == 0
                        {
                            push_byte(a, 40, 1, false);
                        }
                    }
                }
                if script == 5895854067361230814 || script == -4018850777798947053 {
                    let i = if script < 0 { 36usize } else { 32usize };
                    if i + 4 <= o.len {
                        let cur = le_u32(b, p + i);
                        if (4..=64).contains(&cur) {
                            push_byte(o, i, ((cur + 1) / 2) as u8, false);
                        }
                    }
                }
                if script == 7927319822079500353 && le_u32(b, p + 32) == 4 {
                    push_byte(o, 32, 8, false);
                }
            }
            if ty == 20 && o.len == 184 && le_u32(b, p + 140) == 0x2a2792d7 {
                if let Some(go) = get_ref(p) {
                    if sf.types[go.type_idx] == 1 {
                        let name_off = go.off + 8 + 12 * (le_u32(b, go.off) as usize);
                        if unity_str(b, name_off) == "MCamera" {
                            push_byte(o, 143, 0xae, true);
                        }
                    }
                }
            }
            if ty != 23 || b[p + 12] != 1 || b[p + 13] > 1 {
                continue;
            }
            let Some(go) = get_ref(p) else { continue };
            if sf.types[go.type_idx] != 1
                || le_u32(b, go.off) != 3
                || le_u32(b, go.off + 40) != 0
            {
                continue;
            }
            let c0 = get_ref(go.off + 4);
            let c1 = get_ref(go.off + 16);
            let c2 = get_ref(go.off + 28);
            let mut kinds = [kind(c0), kind(c1), kind(c2)];
            kinds.sort_unstable();
            let includes_o = [c0, c1, c2]
                .iter()
                .any(|c| c.is_some_and(|x| x.id == o.id && x.off == o.off));
            if kinds != [4, 23, 33] || !includes_o {
                continue;
            }
            let tr = [c0, c1, c2]
                .into_iter()
                .flatten()
                .find(|c| sf.types[c.type_idx] == 4)
                .unwrap();
            if le_u32(b, tr.off + 52) != 0 {
                continue;
            }
            let name = unity_str(b, go.off + 44);
            let tag = go.off + 48 + align_up(le_u32(b, go.off + 44) as usize, 4);
            if tag + 3 > go.off + go.len || le_u16(b, tag) != 0 || b[tag + 2] == 0 {
                continue;
            }
            let plant = is_plant_name(&name);
            let litter = !plant && is_litter_name(&name);
            if !plant && !litter {
                continue;
            }
            if b[p + 13] != 0 {
                push_byte(o, 13, 0, false);
            }
            push_byte(go, 40, if plant { 26 } else { 31 }, true);
        }
    }
    Ok((shared, extra))
}

/// Exact port of `turbo.cjs::patches()`. Returns `(edits, contact_edits, characters_edits)`.
pub fn compute_turbo_edits(
    f: &mut File,
    info: &BundleInfo,
    bundle_name: &str,
) -> Result<(Vec<Edit>, Vec<Edit>, Vec<Edit>), String> {
    let mut edits = Vec::new();
    let mut contact = Vec::new();
    let mut characters = Vec::new();

    let is_scene_tex_bundle = bundle_name.starts_with("47ab2a")
        || bundle_name.starts_with("716289")
        || bundle_name.starts_with("5bcde2")
        || bundle_name.starts_with("eca7d9");

    for entry in info.files.iter().filter(|e| e.file_type == 4) {
        let sf = read_serialized(f, info, entry, true)?;
        let b = &sf.buf;
        let idmap: HashMap<i64, usize> = sf
            .obs
            .iter()
            .enumerate()
            .map(|(idx, o)| (o.id, idx))
            .collect();
        let mut emission: Option<EmissionLocator> = None;

        for o in &sf.obs {
            let p = o.off;
            let at = entry.start + p as u64;
            let ty = sf.types[o.type_idx];

            if ty == 28 && is_scene_tex_bundle {
                let name = unity_str(b, p);
                if !is_turbo_texture_name(&name) {
                    continue;
                }
                let q = p + (((le_u32(b, p) as usize) + 7) & !3);
                if q + 52 > p + o.len {
                    continue;
                }
                let w = le_u32(b, q + 4);
                let h = le_u32(b, q + 8);
                let len = le_u32(b, q + 12) as usize;
                let strip = le_u32(b, q + 16);
                let fmt = le_u32(b, q + 20);
                let mips = le_u32(b, q + 24);
                let readable = le_u32(b, q + 28);
                let x = le_u32(b, q + 32);
                let y = le_u32(b, q + 36);
                let z = le_u32(b, q + 40);
                let images = le_u32(b, q + 44);
                let dim = le_u32(b, q + 48);
                if (fmt != 10 && fmt != 12)
                    || w < 512
                    || h < 512
                    || !is_pow2(w)
                    || !is_pow2(h)
                    || w.max(h) > 4096
                    || images != 1
                    || dim != 2
                    || readable != 0
                    || x != 0
                    || y != 0
                    || z != 0
                    || strip != 0
                    || mips != log2_pow2(w.max(h)) + 1
                {
                    continue;
                }
                let v = &b[p..p + o.len];
                let Some(i) = v.windows(9).position(|win| win == b"archive:/") else {
                    continue;
                };
                if i < 16 || le_u32(v, i - 8) as usize != len {
                    continue;
                }
                let path_len = le_u32(v, i - 4) as usize;
                if i + path_len > v.len() {
                    continue;
                }
                let full_path = String::from_utf8_lossy(&v[i..i + path_len]);
                let res_name = full_path.rsplit('/').next().unwrap_or("");
                let Some(res) = info
                    .files
                    .iter()
                    .find(|fe| fe.name == res_name && fe.file_type == 0)
                else {
                    return Err(format!("missing resource {res_name}"));
                };
                let off = le_u64(v, i - 16);
                if off + len as u64 > res.len {
                    return Err("texture resource range out of bounds".into());
                }
                let start = res.start + off;
                let src = read_logical_range(f, info, start, len)?;
                let data = shrink_bc_texture(&src, w, h, mips, fmt == 12)?;
                let shift = log2_pow2(w.max(h) / 128);
                for (index, value) in [
                    (1u64, w >> shift),
                    (2, h >> shift),
                    (3, data.len() as u32),
                    (5, 4),
                    (6, 8),
                ] {
                    edits.push(Edit::word(entry.start + q as u64 + 4 * index, value));
                }
                edits.push(Edit::word(at + (i - 8) as u64, data.len() as u32));
                // Patch only the covered prefix split cleanly on UnityFS block boundaries.
                let end = start + data.len() as u64;
                let first_idx = info
                    .blocks
                    .partition_point(|r| r.start + r.raw as u64 <= start);
                for r in &info.blocks[first_idx..] {
                    if r.start >= end {
                        break;
                    }
                    let from = r.start.saturating_sub(start) as usize;
                    let to = ((r.start + r.raw as u64).saturating_sub(start) as usize)
                        .min(data.len());
                    if from < to {
                        edits.push(Edit::bytes(start.max(r.start), data[from..to].to_vec()));
                    }
                }
                continue;
            }

            if (ty != 114 && ty != 198 && ty != 20) || o.len < 32 || le_u32(b, p) != 0 {
                continue;
            }
            let Some(&go_idx) = idmap.get(&le_i64(b, p + 4)) else {
                continue;
            };
            let go = &sf.obs[go_idx];
            if sf.types[go.type_idx] != 1 {
                continue;
            }
            let name_off = go.off + 8 + 12 * (le_u32(b, go.off) as usize);
            let name = unity_str(b, name_off);

            if ty == 198 && is_smoke_particle_name(&name) && b[p + 44] == 1 && le_u32(b, p + 20) == 0
            {
                if emission.is_none() {
                    emission = Some(EmissionLocator::parse(b, o.type_idx)?);
                }
                let a = emission.as_ref().unwrap().locate(b, p)?;
                if a + 16 > p + o.len || b[a] > 1 || le_u16(b, a + 4) >= 4 {
                    return Err("invalid EmissionModule data".into());
                }
                if b[a] == 0 {
                    continue;
                }
                for j in [8usize, 12] {
                    let rate = le_f32(b, a + j) as f64;
                    if !rate.is_finite() || !(0.0..=100_000.0).contains(&rate) {
                        return Err("invalid particle emission rate".into());
                    }
                    let scaled = (rate * 0.35_f64) as f32;
                    edits.push(Edit::bytes(
                        entry.start + (a + j) as u64,
                        scaled.to_le_bytes().to_vec(),
                    ));
                }
            }
            if ty == 20 && name == "Sun Light" && o.len == 184 && le_u32(b, p + 140) == 0x20df35 {
                characters.push(Edit::word(at + 140, 0x201000));
            }
            if ty != 114 || le_u32(b, p + 28) != 0 || b[p + 12] == 0 {
                continue;
            }
            let id = le_i64(b, p + 20);
            let lo = name.to_ascii_lowercase();
            if name == "MCamera" && id == 7927319822079500353 {
                edits.push(Edit::byte(at + 12, 0));
            }
            if id == -4018850777798947053
                && !lo.contains("flashlight")
                && !lo.contains("projector")
                && !lo.contains("trigger")
                && !lo.contains("lightning")
            {
                edits.push(Edit::byte(at + 12, 0));
            }
            if id == -5456034457666781683
                && o.len >= 144
                && b[p + o.len - 24] == 1
                && !lo.contains("trigger")
                && !lo.contains("flashlight")
                && !lo.contains("signal")
            {
                edits.push(Edit::byte(at + (o.len - 24) as u64, 0));
            }
            if id == 3194734820643541028 && name == "Sun Light" {
                contact.push(Edit::byte(at + 12, 0));
            }
        }
    }
    Ok((edits, contact, characters))
}

/// Exact port of `world7.cjs` serialized-entry animation compression loop.
/// Returns `Some(rebuilt_entry_bytes)` if at least one AnimationClip was safely compacted.
pub fn compact_v7_entry(
    f: &mut File,
    info: &BundleInfo,
    entry: &FileEntry,
) -> Result<Option<Vec<u8>>, String> {
    let header_sf = read_serialized(f, info, entry, false)?;
    if !header_sf
        .obs
        .iter()
        .any(|o| header_sf.types[o.type_idx] == 74)
    {
        return Ok(None);
    }
    let sf = read_serialized(f, info, entry, true)?;
    let base = sf.data_base;
    let mut header = sf.buf[..base].to_vec();
    let mut sorted = sf.obs;
    sorted.sort_by_key(|o| o.off);

    let mut body = Vec::with_capacity(sf.buf.len().saturating_sub(base));
    let mut at = base;
    let mut changed = false;

    for o in sorted {
        let orig = &sf.buf[o.off..o.off + o.len];
        let mut owned: Option<Vec<u8>> = None;
        if sf.types[o.type_idx] == 74 {
            if let Some(smaller) = safe_convert_clip_v7(orig) {
                owned = Some(smaller);
                changed = true;
            }
        }
        let data = owned.as_deref().unwrap_or(orig);
        header[o.row + 8..o.row + 16].copy_from_slice(&((at - base) as u64).to_le_bytes());
        header[o.row + 16..o.row + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let pad = (8 - (data.len() & 7)) & 7;
        body.extend_from_slice(data);
        body.resize(body.len() + pad, 0);
        at += data.len() + pad;
    }

    if !changed {
        return Ok(None);
    }
    header[24..32].copy_from_slice(&(at as u64).to_be_bytes());
    let mut out = Vec::with_capacity(at);
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    Ok(Some(out))
}

/// Conservative UI/portrait/font/sprite/LUT exclusion filter for Turbo V9 3D world texture shrinking.
pub fn is_v9_excluded_texture_name(name: &str) -> bool {
    let lo = name.to_ascii_lowercase();
    for pat in [
        "doll_",
        "font",
        "portrait",
        "cursor",
        "glyph",
        "minimap",
        "ui_",
        "_ui",
        "hud_",
        "_hud",
        "icon",
        "logo",
        "splash",
        "loading",
        "subtitle",
        "dialogue",
        "dialog",
        "journal",
        "inventory",
        "thought",
        "skill",
        "atlas",
        "sprite",
        "tile",
        "lut",
        "ramp",
        "noise",
        "gradient",
    ] {
        if lo.contains(pat) {
            return true;
        }
    }
    false
}

/// Turbo V9 pre-shrinker: converts safe square full-mip 3D world BC1/BC3 textures (`512..=4096`)
/// into `128x128` 8-mip RGBA32 (`87,380` bytes) directly inside the UnityFS bundle — matching
/// `vk_bcn_bridge`'s runtime `low_vram` 128px cap with zero visual loss while eliminating hundreds
/// of MiB of Unity `VirtualAlloc` + Vulkan staging RAM/ZRAM swap and BCn compute decode work.
///
/// Guarantees:
/// - Skips any UI/portrait/doll/font/icon/sprite/VT-tile/LUT texture name.
/// - Skips non-square, single-mip, CPU-readable (`readable != 0`), or `< 512px` textures.
/// - Rejects any candidate whose `.resS` byte range overlaps ANY other Texture2D in the bundle.
/// - Strictly verifies `shrunk.len() < orig_len` before emitting in-place block edits.
pub fn compute_v9_texture_edits(
    f: &mut File,
    info: &BundleInfo,
) -> Result<(Vec<Edit>, usize, u64, u64), String> {
    struct Candidate {
        entry_start: u64,
        at: u64,
        q: usize,
        archive_i: usize,
        w: u32,
        h: u32,
        mips: u32,
        bc3: bool,
        res_start: u64,
        res_len: usize,
    }

    let mut all_ranges: Vec<(u64, u64)> = Vec::new();
    let mut candidates: Vec<Candidate> = Vec::new();

    for entry in info.files.iter().filter(|e| e.file_type == 4) {
        let sf = read_serialized(f, info, entry, true)?;
        let b = &sf.buf;
        for o in &sf.obs {
            if sf.types[o.type_idx] != 28 {
                continue;
            }
            let p = o.off;
            let q = p + (((le_u32(b, p) as usize) + 7) & !3);
            if q + 52 > p + o.len {
                continue;
            }
            let v = &b[p..p + o.len];
            let Some(i) = v.windows(9).position(|win| win == b"archive:/") else {
                continue;
            };
            if i < 16 {
                continue;
            }
            let stream_len = le_u32(v, i - 8) as usize;
            let path_len = le_u32(v, i - 4) as usize;
            if stream_len == 0 || i + path_len > v.len() {
                continue;
            }
            let full_path = String::from_utf8_lossy(&v[i..i + path_len]);
            let res_name = full_path.rsplit('/').next().unwrap_or("");
            let Some(res) = info
                .files
                .iter()
                .find(|fe| fe.name == res_name && fe.file_type == 0)
            else {
                continue;
            };
            let off = le_u64(v, i - 16);
            if off.saturating_add(stream_len as u64) > res.len {
                continue;
            }
            let res_start = res.start + off;
            let res_end = res_start + stream_len as u64;
            all_ranges.push((res_start, res_end));

            let name = unity_str(b, p);
            if is_v9_excluded_texture_name(&name) {
                continue;
            }
            let w = le_u32(b, q + 4);
            let h = le_u32(b, q + 8);
            let len = le_u32(b, q + 12) as usize;
            let strip = le_u32(b, q + 16);
            let fmt = le_u32(b, q + 20);
            let mips = le_u32(b, q + 24);
            let readable = le_u32(b, q + 28);
            let x = le_u32(b, q + 32);
            let y = le_u32(b, q + 36);
            let z = le_u32(b, q + 40);
            let images = le_u32(b, q + 44);
            let dim = le_u32(b, q + 48);
            if (fmt != 10 && fmt != 12)
                || w != h
                || w < 512
                || w > 4096
                || !is_pow2(w)
                || len != stream_len
                || images != 1
                || dim != 2
                || readable != 0
                || x != 0
                || y != 0
                || z != 0
                || strip != 0
                || mips != log2_pow2(w) + 1
            {
                continue;
            }
            candidates.push(Candidate {
                entry_start: entry.start,
                at: entry.start + p as u64,
                q,
                archive_i: i,
                w,
                h,
                mips,
                bc3: fmt == 12,
                res_start,
                res_len: len,
            });
        }
    }

    let mut edits = Vec::new();
    let mut shrunk_count = 0usize;
    let mut orig_bytes = 0u64;
    let mut new_bytes = 0u64;

    for c in candidates {
        let c_end = c.res_start + c.res_len as u64;
        // Require strict exclusive ownership of this .resS byte range.
        let overlaps = all_ranges
            .iter()
            .filter(|&&(s, e)| s < c_end && e > c.res_start)
            .count();
        if overlaps != 1 {
            continue;
        }
        let src = read_logical_range(f, info, c.res_start, c.res_len)?;
        let Ok(data) = shrink_bc_texture(&src, c.w, c.h, c.mips, c.bc3) else {
            continue;
        };
        if data.len() >= c.res_len {
            continue;
        }
        let shift = log2_pow2(c.w / 128);
        for (index, value) in [
            (1u64, c.w >> shift),
            (2, c.h >> shift),
            (3, data.len() as u32),
            (5, 4), // TextureFormat::RGBA32
            (6, 8), // 8 mip levels (128 -> 1)
        ] {
            edits.push(Edit::word(c.entry_start + c.q as u64 + 4 * index, value));
        }
        edits.push(Edit::word(c.at + (c.archive_i - 8) as u64, data.len() as u32));

        let end = c.res_start + data.len() as u64;
        let first_idx = info
            .blocks
            .partition_point(|r| r.start + r.raw as u64 <= c.res_start);
        for r in &info.blocks[first_idx..] {
            if r.start >= end {
                break;
            }
            let from = r.start.saturating_sub(c.res_start) as usize;
            let to = ((r.start + r.raw as u64).saturating_sub(c.res_start) as usize)
                .min(data.len());
            if from < to {
                edits.push(Edit::bytes(c.res_start.max(r.start), data[from..to].to_vec()));
            }
        }
        shrunk_count += 1;
        orig_bytes += c.res_len as u64;
        new_bytes += data.len() as u64;
    }

    Ok((edits, shrunk_count, orig_bytes, new_bytes))
}
