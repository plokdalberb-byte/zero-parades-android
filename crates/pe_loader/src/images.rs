//! Trusted hashes of unbound, relocated images produced by examples/images.rs.
//! Only private, validated copies are mapped. Guest PE pages are never executable.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

fn hash(data: &[u8]) -> String {
    hex(Sha256::digest(data).as_slice())
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn private_image(src: &Path, cache: &Path, expected: &str, len: usize) -> Option<fs::File> {
    let out = cache.join(format!("pe-{expected}"));
    let tmp = out.with_extension("part");
    for pass in 0..2 {
        let local = pass == 0;
        let Ok(mut f) = fs::File::open(if local { out.as_path() } else { src }) else {
            continue;
        };
        if f.metadata().ok()?.len() != len as u64 {
            continue;
        }
        let mut h = Sha256::new();
        let mut dest = if local {
            None
        } else {
            Some(fs::File::create(&tmp).ok()?)
        };
        let mut buf = vec![0u8; 262144];
        let mut left = len;
        while left != 0 {
            let n = buf.len().min(left);
            f.read_exact(&mut buf[..n]).ok()?;
            h.update(&buf[..n]);
            left -= n;
            if let Some(d) = dest.as_mut() {
                d.write_all(&buf[..n]).ok()?;
            }
        }
        if hex(h.finalize().as_slice()) != expected {
            if !local {
                drop(dest);
                let _ = fs::remove_file(&tmp);
            }
            continue;
        }
        if local {
            return Some(f);
        }
        drop(dest);
        fs::rename(&tmp, &out).ok()?;
        return fs::File::open(out).ok();
    }
    None
}

pub(super) fn prepared(p: &ParsedPe64, root: &Path, cache: &Path) -> Option<MappedMemory> {
    use std::os::fd::AsRawFd;
    let (base, len, source, digest) = match p.module_name.as_str() {
        "GameAssembly.dll" => (
            0x2040000000u64,
            108187648usize,
            "9c30d3e94f581311e3efd39120aef5a549b3c8156f469a508d085bde194edffe",
            "f46bf29fef0ac350ebb614fac493c4a50b31432abd5edc8f0444e9cd8a227ab8",
        ),
        "UnityPlayer.dll" => (
            0x2020000000,
            37650432,
            "2be93e588150d71d68ff7c06a745838cee97faf9ebef00bd0d59e8c1698fb85a",
            "5f0eb0f2418f16866228931f990bf17f93c9990e3002a63493f628ff1776ab61",
        ),
        _ => return None,
    };
    if p.size_of_image as usize != len
        || deterministic_base_for_module(&p.module_name) != base
        || hash(&p.raw_bytes) != source
    {
        return None;
    }
    let f = private_image(
        &root.join(format!("{}.img", p.module_name)),
        cache,
        digest,
        len,
    )?;
    unsafe {
        // A hint cannot overwrite an existing mapping. Require the exact relocated base.
        let ptr = libc::mmap(
            base as *mut _,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
            f.as_raw_fd(),
            0,
        );
        if ptr == libc::MAP_FAILED {
            return None;
        }
        if ptr as u64 != base {
            libc::munmap(ptr, len);
            return None;
        }
        Some(MappedMemory::Mmap {
            ptr: ptr.cast(),
            len,
            mapped_len: len,
        })
    }
}
