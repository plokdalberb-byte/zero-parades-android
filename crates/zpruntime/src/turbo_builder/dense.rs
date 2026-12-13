//! Bit-exact IEEE-754 f64 port of `tools/dense.cjs`: converts continuous cubic streamed
//! Unity `AnimationClip` (type 74) curves into compact dense float tables while preserving
//! root transforms, binding order, constants, time range, and events.

use super::unityfs::{le_f32, le_u32, parse_anim, unity_str};

pub fn convert_clip_dense(v: &[u8]) -> Option<(Vec<u8>, f64)> {
    let d = parse_anim(v)?;
    if d.end + 28 > v.len() || d.bytes == 0 {
        return None;
    }
    let width = le_u32(v, d.end) as usize;
    let frames = le_u32(v, d.end + 4) as usize;
    let size = frames.checked_mul(width)?.checked_mul(4)?;
    if width < 1
        || width > 1024
        || frames < 2
        || size + 16 >= d.bytes
        || le_u32(v, d.end + 8) != 0
        || le_f32(v, d.end + 12) != d.hz
        || le_f32(v, d.end + 16) != 0.0
        || le_u32(v, d.end + 20) != 0
        || (d.hz != 30.0 && d.hz != 60.0)
    {
        return None;
    }
    let times = d.end + 28 + 4 * (le_u32(v, d.end + 24) as usize);
    if times + 24 > v.len() {
        return None;
    }
    if le_f32(v, times) != 0.0
        || ((le_f32(v, times + 4) as f64) * (d.hz as f64) - ((frames as f64) - 2.0)).abs() > 0.005
    {
        return None;
    }
    let mut arrays = times + 24;
    for stride in [4usize, 8, 4] {
        if arrays + 4 > v.len() {
            return None;
        }
        arrays += 4 + stride * (le_u32(v, arrays) as usize);
    }
    if arrays + 12 - d.base + 388 != d.muscle_size as usize {
        return None;
    }

    let mut out = vec![0u8; size];
    let mut keys = vec![0usize; width];
    let mut key_time = vec![0.0f64; width];
    let mut p = d.at;

    let load = |time: f64, p: &mut usize, keys: &mut [usize], key_time: &mut [f64]| -> Option<()> {
        while *p < d.end && (le_f32(v, *p) as f64) <= time + 1e-6 {
            let t = le_f32(v, *p) as f64;
            let count = le_u32(v, *p + 4) as usize;
            *p += 8;
            if !t.is_finite() || count > width || *p + count * 20 > d.end {
                return None;
            }
            for _ in 0..count {
                let id = le_u32(v, *p) as usize;
                if id >= width {
                    return None;
                }
                keys[id] = *p + 4;
                key_time[id] = t;
                *p += 20;
            }
        }
        Some(())
    };

    let evaluate = |j: usize, t: f64, keys: &[usize], key_time: &[f64]| -> f64 {
        let k = keys[j];
        if k == 0 {
            return f64::NAN;
        }
        let dt = if key_time[j] < -1e20 {
            0.0
        } else {
            (t - key_time[j]).max(0.0)
        };
        let a = le_f32(v, k) as f64;
        let b = le_f32(v, k + 4) as f64;
        let c = le_f32(v, k + 8) as f64;
        let dd = le_f32(v, k + 12) as f64;
        ((a * dt + b) * dt + c) * dt + dd
    };

    let hz = d.hz as f64;
    for frame in 0..frames {
        // Exact equivalent of JS `Math.fround(frame / hz)`.
        let t = ((frame as f64) / hz) as f32 as f64;
        load(t, &mut p, &mut keys, &mut key_time)?;
        for j in 0..width {
            let val = evaluate(j, t, &keys, &key_time);
            if !val.is_finite() {
                return None;
            }
            let pos = 4 * (frame * width + j);
            out[pos..pos + 4].copy_from_slice(&(val as f32).to_le_bytes());
        }
    }

    // Validate between keyframes at quarter-frame intervals as well as sample times.
    p = d.at;
    keys.fill(0);
    key_time.fill(0.0);
    let mut err = 0.0f64;
    for frame in 0..frames - 1 {
        for q in 0..4 {
            let t = (frame as f64 + (q as f64) / 4.0) / hz;
            load(t, &mut p, &mut keys, &mut key_time)?;
            for j in 0..width {
                let i = 4 * (frame * width + j);
                let a = le_f32(&out, i) as f64;
                let b = le_f32(&out, i + 4 * width) as f64;
                let interp = a + (b - a) * (q as f64) / 4.0;
                err = err.max((interp - evaluate(j, t, &keys, &key_time)).abs());
                if !(err <= 0.002) {
                    return None;
                }
            }
        }
    }

    let mut sentinel = [0u8; 16];
    sentinel[0..4].copy_from_slice(&(-f32::MAX).to_le_bytes());
    sentinel[8..12].copy_from_slice(&f32::INFINITY.to_le_bytes());

    let new_len = d.at + 16 + 24 + out.len() + (v.len() - (d.end + 24));
    let mut buf = Vec::with_capacity(new_len);
    buf.extend_from_slice(&v[..d.at]);
    buf.extend_from_slice(&sentinel);
    buf.extend_from_slice(&v[d.end..d.end + 24]);
    buf.extend_from_slice(&out);
    buf.extend_from_slice(&v[d.end + 24..]);

    buf[d.at - 4..d.at].copy_from_slice(&4u32.to_le_bytes());
    buf[d.at + 16..d.at + 20].copy_from_slice(&0u32.to_le_bytes());
    buf[d.at + 24..d.at + 28].copy_from_slice(&(width as u32).to_le_bytes());
    buf[d.at + 36..d.at + 40].copy_from_slice(&((frames * width) as u32).to_le_bytes());
    let new_muscle = (d.muscle_size as isize + buf.len() as isize - v.len() as isize) as u32;
    buf[d.base - 4..d.base].copy_from_slice(&new_muscle.to_le_bytes());

    if buf[d.at + 40 + size..] != v[d.end + 24..] {
        return None;
    }
    Some((buf, err))
}

/// Safe wrapper matching `world7.cjs::safe()` invariants + sensitive clip error cap (`<= 0.001`).
pub fn safe_convert_clip_v7(clip: &[u8]) -> Option<Vec<u8>> {
    let d = parse_anim(clip)?;
    if d.end + 28 > clip.len() || d.bytes == 0 {
        return None;
    }
    let (out, peak_err) = convert_clip_dense(clip)?;
    let a = parse_anim(&out)?;
    if a.hz != d.hz || a.bytes != 16 || a.at != d.at {
        return None;
    }
    if out[..d.base - 4] != clip[..d.base - 4]
        || out[d.base..d.at - 4] != clip[d.base..d.at - 4]
        || out[a.end + 4..a.end + 8] != clip[d.end + 4..d.end + 8]
        || out[a.end + 12..a.end + 20] != clip[d.end + 12..d.end + 20]
    {
        return None;
    }
    let out_tail = a.end + 24 + (le_u32(&out, a.end + 20) as usize) * 4;
    if out_tail > out.len() || out[out_tail..] != clip[d.end + 24..] {
        return None;
    }
    let name = unity_str(clip, 0).to_ascii_lowercase();
    let sensitive = name.contains("hershel")
        || name.contains("player")
        || name.contains("story")
        || name.contains("sync")
        || name.contains("cutscene")
        || name.contains("cinematic");
    if sensitive && peak_err > 0.001 {
        return None;
    }
    Some(out)
}
