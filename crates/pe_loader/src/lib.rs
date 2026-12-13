use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PeError {
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Invalid PE64 image: {0}")]
    InvalidFormat(String),
    #[error("Memory mapping failed: {0}")]
    MapFailed(String),
    #[error("Missing module: {0}")]
    MissingModule(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ImportSymbol {
    Name(String),
    Ordinal(u16),
}

impl ImportSymbol {
    pub fn display_name(&self) -> String {
        match self {
            ImportSymbol::Name(n) => n.clone(),
            ImportSymbol::Ordinal(o) => format!("#{}", o),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImportEntry {
    pub dll_name: String,
    pub symbol: ImportSymbol,
    pub iat_rva: u32,
}

#[derive(Debug, Clone)]
pub struct ExportEntry {
    pub name: Option<String>,
    pub ordinal: u16,
    pub rva: u32,
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_info_rva: u32,
    pub is_chained: bool,
}

#[derive(Debug, Clone)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TlsDirectory {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct BaseReloc {
    pub rva: u32,
    pub kind: u8,
}

#[derive(Debug, Clone)]
pub struct ParsedPe64 {
    pub path: PathBuf,
    pub module_name: String,
    pub raw_bytes: Vec<u8>,
    pub timestamp: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry_point_rva: u32,
    pub is_dll: bool,
    pub sections: Vec<PeSection>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<ExportEntry>,
    pub runtime_functions: Vec<RuntimeFunction>,
    pub exc_rva: u32,
    pub exc_size: u32,
    pub relocations: Vec<BaseReloc>,
    pub tls: Option<TlsDirectory>,
    pub content_hash: u64,
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, PeError> {
    if off + 2 > b.len() {
        return Err(PeError::InvalidFormat(format!("EOF reading u16 at 0x{:x}", off)));
    }
    Ok(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, PeError> {
    if off + 4 > b.len() {
        return Err(PeError::InvalidFormat(format!("EOF reading u32 at 0x{:x}", off)));
    }
    Ok(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, PeError> {
    if off + 8 > b.len() {
        return Err(PeError::InvalidFormat(format!("EOF reading u64 at 0x{:x}", off)));
    }
    Ok(u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ]))
}

fn read_cstr(b: &[u8], off: usize) -> Result<String, PeError> {
    if off >= b.len() {
        return Err(PeError::InvalidFormat(format!("EOF reading cstr at 0x{:x}", off)));
    }
    let mut end = off;
    while end < b.len() && b[end] != 0 {
        end += 1;
    }
    Ok(String::from_utf8_lossy(&b[off..end]).into_owned())
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        h ^= byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl ParsedPe64 {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PeError> {
        let path = path.as_ref().to_path_buf();
        let raw_bytes = fs::read(&path).map_err(|source| PeError::Io {
            path: path.clone(),
            source,
        })?;
        let module_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.bin")
            .to_string();
        Self::from_bytes(path, module_name, raw_bytes)
    }

    pub fn from_bytes(path: PathBuf, module_name: String, raw_bytes: Vec<u8>) -> Result<Self, PeError> {
        if raw_bytes.len() < 0x100 || &raw_bytes[0..2] != b"MZ" {
            return Err(PeError::InvalidFormat("Missing MZ signature".into()));
        }
        let pe_off = read_u32(&raw_bytes, 0x3C)? as usize;
        if pe_off + 24 > raw_bytes.len() || &raw_bytes[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err(PeError::InvalidFormat("Missing PE signature".into()));
        }

        let machine = read_u16(&raw_bytes, pe_off + 4)?;
        if machine != 0x8664 {
            return Err(PeError::InvalidFormat(format!(
                "Unsupported machine 0x{:04x} (expected x86_64 0x8664)",
                machine
            )));
        }
        let num_sections = read_u16(&raw_bytes, pe_off + 6)? as usize;
        let timestamp = read_u32(&raw_bytes, pe_off + 8)?;
        let opt_size = read_u16(&raw_bytes, pe_off + 20)? as usize;
        let characteristics = read_u16(&raw_bytes, pe_off + 22)?;
        let is_dll = (characteristics & 0x2000) != 0;

        let opt_start = pe_off + 24;
        let magic = read_u16(&raw_bytes, opt_start)?;
        if magic != 0x20B {
            return Err(PeError::InvalidFormat(format!(
                "Not PE32+ optional header (magic=0x{:04x})",
                magic
            )));
        }

        let entry_point_rva = read_u32(&raw_bytes, opt_start + 16)?;
        let image_base = read_u64(&raw_bytes, opt_start + 24)?;
        let size_of_image = read_u32(&raw_bytes, opt_start + 56)?;
        let size_of_headers = read_u32(&raw_bytes, opt_start + 60)?;
        let num_rva_and_sizes = read_u32(&raw_bytes, opt_start + 108)? as usize;
        let dd_start = opt_start + 112;

        let data_dir = |idx: usize| -> Result<(u32, u32), PeError> {
            if idx >= num_rva_and_sizes {
                return Ok((0, 0));
            }
            let off = dd_start + idx * 8;
            Ok((read_u32(&raw_bytes, off)?, read_u32(&raw_bytes, off + 4)?))
        };

        let (exp_rva, exp_size) = data_dir(0)?;
        let (imp_rva, _imp_size) = data_dir(1)?;
        let (exc_rva, exc_size) = data_dir(3)?;
        let (reloc_rva, reloc_size) = data_dir(5)?;
        let (tls_rva, _tls_size) = data_dir(9)?;

        let sec_start = opt_start + opt_size;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let o = sec_start + i * 40;
            if o + 40 > raw_bytes.len() {
                return Err(PeError::InvalidFormat("Truncated section header".into()));
            }
            let name_bytes = &raw_bytes[o..o + 8];
            let name_len = name_bytes.iter().position(|&c| c == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
            sections.push(PeSection {
                name,
                virtual_size: read_u32(&raw_bytes, o + 8)?,
                virtual_address: read_u32(&raw_bytes, o + 12)?,
                raw_size: read_u32(&raw_bytes, o + 16)?,
                raw_offset: read_u32(&raw_bytes, o + 20)?,
                characteristics: read_u32(&raw_bytes, o + 36)?,
            });
        }

        let rva_to_off = |rva: u32| -> Option<usize> {
            if rva < size_of_headers {
                return Some(rva as usize);
            }
            for s in &sections {
                let span = s.virtual_size.max(s.raw_size);
                if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                    let delta = rva - s.virtual_address;
                    if delta < s.raw_size {
                        let off = (s.raw_offset as usize).checked_add(delta as usize)?;
                        if off < raw_bytes.len() {
                            return Some(off);
                        }
                    }
                }
            }
            None
        };

        // Parse imports
        let mut imports = Vec::new();
        if imp_rva != 0 {
            if let Some(mut desc_off) = rva_to_off(imp_rva) {
                while desc_off + 20 <= raw_bytes.len() {
                    let oft_rva = read_u32(&raw_bytes, desc_off)?;
                    let name_rva = read_u32(&raw_bytes, desc_off + 12)?;
                    let ft_rva = read_u32(&raw_bytes, desc_off + 16)?;
                    if name_rva == 0 && ft_rva == 0 {
                        break;
                    }
                    let dll_name = match rva_to_off(name_rva) {
                        Some(o) => read_cstr(&raw_bytes, o)?,
                        None => break,
                    };
                    let thunk_rva = if oft_rva != 0 { oft_rva } else { ft_rva };
                    if let Some(mut thunk_off) = rva_to_off(thunk_rva) {
                        let mut idx = 0u32;
                        while thunk_off + 8 <= raw_bytes.len() {
                            let val = read_u64(&raw_bytes, thunk_off)?;
                            if val == 0 {
                                break;
                            }
                            let iat_rva = ft_rva.wrapping_add(idx * 8);
                            let symbol = if (val & (1u64 << 63)) != 0 {
                                ImportSymbol::Ordinal((val & 0xFFFF) as u16)
                            } else {
                                let hint_rva = (val & 0x7FFF_FFFF) as u32;
                                if let Some(ho) = rva_to_off(hint_rva) {
                                    ImportSymbol::Name(read_cstr(&raw_bytes, ho + 2)?)
                                } else {
                                    ImportSymbol::Ordinal(0)
                                }
                            };
                            imports.push(ImportEntry {
                                dll_name: dll_name.clone(),
                                symbol,
                                iat_rva,
                            });
                            thunk_off += 8;
                            idx += 1;
                        }
                    }
                    desc_off += 20;
                }
            }
        }

        // Parse exports
        let mut exports = Vec::new();
        if exp_rva != 0 {
            if let Some(eo) = rva_to_off(exp_rva) {
                if eo + 40 <= raw_bytes.len() {
                    let ord_base = read_u32(&raw_bytes, eo + 16)? as u16;
                    let num_funcs = read_u32(&raw_bytes, eo + 20)? as usize;
                    let num_names = read_u32(&raw_bytes, eo + 24)? as usize;
                    let funcs_rva = read_u32(&raw_bytes, eo + 28)?;
                    let names_rva = read_u32(&raw_bytes, eo + 32)?;
                    let ords_rva = read_u32(&raw_bytes, eo + 36)?;

                    let mut idx_to_name: HashMap<usize, String> = HashMap::new();
                    if let (Some(no), Some(oo)) = (rva_to_off(names_rva), rva_to_off(ords_rva)) {
                        for i in 0..num_names {
                            if no + (i + 1) * 4 <= raw_bytes.len() && oo + (i + 1) * 2 <= raw_bytes.len() {
                                let name_rva = read_u32(&raw_bytes, no + i * 4)?;
                                let func_idx = read_u16(&raw_bytes, oo + i * 2)? as usize;
                                if let Some(str_off) = rva_to_off(name_rva) {
                                    idx_to_name.insert(func_idx, read_cstr(&raw_bytes, str_off)?);
                                }
                            }
                        }
                    }

                    if let Some(fo) = rva_to_off(funcs_rva) {
                        for i in 0..num_funcs {
                            if fo + (i + 1) * 4 > raw_bytes.len() {
                                break;
                            }
                            let func_rva = read_u32(&raw_bytes, fo + i * 4)?;
                            if func_rva == 0 {
                                continue;
                            }
                            let forwarder = if func_rva >= exp_rva && func_rva < exp_rva.saturating_add(exp_size) {
                                rva_to_off(func_rva).and_then(|o| read_cstr(&raw_bytes, o).ok())
                            } else {
                                None
                            };
                            exports.push(ExportEntry {
                                name: idx_to_name.remove(&i),
                                ordinal: ord_base.wrapping_add(i as u16),
                                rva: func_rva,
                                forwarder,
                            });
                        }
                    }
                }
            }
        }

        // Parse .pdata RUNTIME_FUNCTION entries
        let mut runtime_functions = Vec::new();
        if exc_rva != 0 && exc_size >= 12 {
            if let Some(po) = rva_to_off(exc_rva) {
                let count = (exc_size as usize) / 12;
                runtime_functions.reserve(count);
                for i in 0..count {
                    let o = po + i * 12;
                    if o + 12 > raw_bytes.len() {
                        break;
                    }
                    let begin_rva = read_u32(&raw_bytes, o)?;
                    let end_rva = read_u32(&raw_bytes, o + 4)?;
                    let unwind_info_rva = read_u32(&raw_bytes, o + 8)?;
                    if begin_rva == 0 && end_rva == 0 {
                        continue;
                    }
                    if end_rva > begin_rva {
                        // Win64 UNWIND_INFO first byte = (Flags << 3) | (Version & 7); UNW_FLAG_CHAININFO = 0x04.
                        let is_chained = if (unwind_info_rva & 1) != 0 {
                            true
                        } else if unwind_info_rva != 0 {
                            rva_to_off(unwind_info_rva)
                                .map(|uo| ((raw_bytes[uo] >> 3) & 0x04) != 0)
                                .unwrap_or(false)
                        } else {
                            false
                        };
                        runtime_functions.push(RuntimeFunction {
                            begin_rva,
                            end_rva,
                            unwind_info_rva,
                            is_chained,
                        });
                    }
                }
                runtime_functions.sort_by_key(|rf| rf.begin_rva);
            }
        }

        // Parse base relocations
        let mut relocations = Vec::new();
        if reloc_rva != 0 && reloc_size >= 8 {
            if let Some(ro) = rva_to_off(reloc_rva) {
                let end = (ro + reloc_size as usize).min(raw_bytes.len());
                let mut p = ro;
                while p + 8 <= end {
                    let page_rva = read_u32(&raw_bytes, p)?;
                    let block_size = read_u32(&raw_bytes, p + 4)? as usize;
                    if block_size < 8 || p + block_size > end {
                        break;
                    }
                    let entries = (block_size - 8) / 2;
                    for i in 0..entries {
                        let e = read_u16(&raw_bytes, p + 8 + i * 2)?;
                        let kind = (e >> 12) as u8;
                        let off = (e & 0x0FFF) as u32;
                        if kind != 0 {
                            relocations.push(BaseReloc {
                                rva: page_rva.wrapping_add(off),
                                kind,
                            });
                        }
                    }
                    p += block_size;
                }
            }
        }

        // Parse TLS directory
        let tls = if tls_rva != 0 {
            rva_to_off(tls_rva).and_then(|to| {
                if to + 40 <= raw_bytes.len() {
                    Some(TlsDirectory {
                        start_address_of_raw_data: read_u64(&raw_bytes, to).ok()?,
                        end_address_of_raw_data: read_u64(&raw_bytes, to + 8).ok()?,
                        address_of_index: read_u64(&raw_bytes, to + 16).ok()?,
                        address_of_callbacks: read_u64(&raw_bytes, to + 24).ok()?,
                        size_of_zero_fill: read_u32(&raw_bytes, to + 32).ok()?,
                        characteristics: read_u32(&raw_bytes, to + 36).ok()?,
                    })
                } else {
                    None
                }
            })
        } else {
            None
        };

        let content_hash = fnv1a_64(&raw_bytes);

        Ok(Self {
            path,
            module_name,
            raw_bytes,
            timestamp,
            image_base,
            size_of_image,
            size_of_headers,
            entry_point_rva,
            is_dll,
            sections,
            imports,
            exports,
            runtime_functions,
            exc_rva,
            exc_size,
            relocations,
            tls,
            content_hash,
        })
    }

    pub fn rva_to_file_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let delta = rva - s.virtual_address;
                if delta < s.raw_size {
                    let off = (s.raw_offset as usize).checked_add(delta as usize)?;
                    if off < self.raw_bytes.len() {
                        return Some(off);
                    }
                }
            }
        }
        None
    }

    pub fn slice_rva(&self, begin_rva: u32, end_rva: u32) -> Option<&[u8]> {
        if end_rva <= begin_rva {
            return None;
        }
        let start = self.rva_to_file_offset(begin_rva)?;
        let len = (end_rva - begin_rva) as usize;
        if start + len <= self.raw_bytes.len() {
            Some(&self.raw_bytes[start..start + len])
        } else {
            None
        }
    }

    pub fn unique_import_dlls(&self) -> Vec<String> {
        let mut seen = Vec::new();
        for imp in &self.imports {
            let lower = imp.dll_name.to_ascii_lowercase();
            if !seen.contains(&lower) {
                seen.push(lower);
            }
        }
        seen
    }

    /// Computes the merged end RVA of the function containing `start_rva`, absorbing any
    /// immediately contiguous `UNW_FLAG_CHAININFO` `.pdata` fragments (up to 256 KiB).
    /// Keeps individual `.pdata` records intact for exact SEH/C++ unwinding.
    pub fn merged_function_end_rva(&self, start_rva: u32) -> Option<u32> {
        let rfs = &self.runtime_functions;
        let idx = rfs.partition_point(|rf| rf.begin_rva <= start_rva);
        if idx == 0 {
            return None;
        }
        let i0 = idx - 1;
        let rf = rfs[i0];
        if start_rva < rf.begin_rva || start_rva >= rf.end_rva {
            return None;
        }
        let mut cur_end = rf.end_rva;
        let mut j = i0 + 1;
        while j < rfs.len() {
            let next = rfs[j];
            if !next.is_chained || next.begin_rva != cur_end {
                break;
            }
            if next.end_rva.saturating_sub(start_rva) > 0x40000 {
                break;
            }
            cur_end = next.end_rva;
            j += 1;
        }
        Some(cur_end)
    }

    /// Returns deduplicated `(begin_rva, merged_end_rva)` function ranges for AOT compilation,
    /// merging contiguous `UNW_FLAG_CHAININFO` fragments into their root function.
    pub fn merged_runtime_function_ranges(&self) -> Vec<(u32, u32)> {
        let rfs = &self.runtime_functions;
        let mut out = Vec::with_capacity(rfs.len());
        let mut i = 0usize;
        while i < rfs.len() {
            let begin = rfs[i].begin_rva;
            let mut cur_end = rfs[i].end_rva;
            let mut j = i + 1;
            while j < rfs.len() {
                let next = rfs[j];
                if !next.is_chained || next.begin_rva != cur_end {
                    break;
                }
                if next.end_rva.saturating_sub(begin) > 0x40000 {
                    break;
                }
                cur_end = next.end_rva;
                j += 1;
            }
            out.push((begin, cur_end));
            i = j;
        }
        out
    }
}

/// Deterministic 256 MiB / 512 MiB fixed virtual-address slot for each ZERO PARADES PE module
/// on Android ARM64 (`0x20_0000_0000 .. 0x25_0000_0000` is completely free on Android 16 ARM64).
/// Mapping modules to fixed VAs makes AOT v2 (`ZPAOT002`) and persistent disk JIT cache (`ZPJIT002`)
/// load with zero relocations and full direct-branch/L1-BLR chaining accuracy.
pub fn deterministic_base_for_module(module_name: &str) -> u64 {
    let lower = module_name.to_ascii_lowercase();
    match lower.as_str() {
        "zeroparades.exe" => 0x20_0000_0000,
        "baselib.dll" => 0x20_1000_0000,
        "unityplayer.dll" => 0x20_2000_0000,          // 512 MiB slot
        "gameassembly.dll" => 0x20_4000_0000,         // 512 MiB slot
        "amplifytexturenative.dll" => 0x20_6000_0000,
        "fmodstudio.dll" => 0x20_7000_0000,
        "fmod_haptics.dll" => 0x20_8000_0000,
        "incontrolnative.dll" => 0x20_9000_0000,
        "libonigwrap.dll" => 0x20_A000_0000,
        "lib_burst_generated.dll" => 0x20_B000_0000,
        "resonanceaudio.dll" => 0x20_C000_0000,
        "xinputinterface64.dll" => 0x20_D000_0000,
        _ => {
            let slot = fnv1a_64(lower.as_bytes()) & 0x3F;
            0x21_0000_0000 + (slot << 28)
        }
    }
}

/// Builds a relocated copy of a parsed PE64 image for an arbitrary `target_base`.
/// Used by `aot_cli` so offline AArch64 compilation sees the exact same `.text` bytes
/// (including any `DIR64` absolute immediate relocations) as the Android runtime.
pub fn build_relocated_image_for_base(parsed: &ParsedPe64, target_base: u64) -> Vec<u8> {
    let img_size = (parsed.size_of_image as usize).max(0x1000);
    let mut memory = vec![0u8; img_size];
    populate_and_relocate_image(parsed, &mut memory, target_base);
    memory
}

fn populate_and_relocate_image(parsed: &ParsedPe64, memory: &mut [u8], loaded_base: u64) {
    // Copy headers
    let hdr_len = (parsed.size_of_headers as usize)
        .min(parsed.raw_bytes.len())
        .min(memory.len());
    memory[..hdr_len].copy_from_slice(&parsed.raw_bytes[..hdr_len]);

    // Copy sections into virtual addresses
    for sec in &parsed.sections {
        let dst_off = sec.virtual_address as usize;
        let src_off = sec.raw_offset as usize;
        let copy_len = (sec.raw_size as usize)
            .min(parsed.raw_bytes.len().saturating_sub(src_off))
            .min(memory.len().saturating_sub(dst_off));
        if copy_len > 0 {
            memory[dst_off..dst_off + copy_len]
                .copy_from_slice(&parsed.raw_bytes[src_off..src_off + copy_len]);
        }
    }

    let delta = loaded_base.wrapping_sub(parsed.image_base);
    if delta != 0 {
        for rel in &parsed.relocations {
            let off = rel.rva as usize;
            match rel.kind {
                10 => {
                    // IMAGE_REL_BASED_DIR64
                    if off + 8 <= memory.len() {
                        let cur = u64::from_le_bytes(memory[off..off + 8].try_into().unwrap());
                        let patched = cur.wrapping_add(delta);
                        memory[off..off + 8].copy_from_slice(&patched.to_le_bytes());
                    }
                }
                3 => {
                    // IMAGE_REL_BASED_HIGHLOW
                    if off + 4 <= memory.len() {
                        let cur = u32::from_le_bytes(memory[off..off + 4].try_into().unwrap());
                        let patched = cur.wrapping_add(delta as u32);
                        memory[off..off + 4].copy_from_slice(&patched.to_le_bytes());
                    }
                }
                _ => {}
            }
        }
    }
}

/// Backing memory for a mapped PE64 image: fixed-VA `mmap` on Unix/Android, heap `Vec<u8>` on Windows.
pub enum MappedMemory {
    Vec(Vec<u8>),
    #[cfg(unix)]
    Mmap {
        ptr: *mut u8,
        len: usize,
        mapped_len: usize,
    },
}

unsafe impl Send for MappedMemory {}
unsafe impl Sync for MappedMemory {}

impl MappedMemory {
    fn alloc_for_module(module_name: &str, len: usize) -> Self {
        #[cfg(unix)]
        {
            const LINUX_MAP_FIXED_NOREPLACE: libc::c_int = 0x100000;
            let preferred = deterministic_base_for_module(module_name);
            let mapped_len = (len + 0xFFF) & !0xFFF;
            let prot = libc::PROT_READ | libc::PROT_WRITE;
            let base_flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            unsafe {
                let mut p = libc::mmap(
                    preferred as *mut libc::c_void,
                    mapped_len,
                    prot,
                    base_flags | LINUX_MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                );
                if p == libc::MAP_FAILED {
                    // Fallback to hint-only mmap (never overwrites existing mappings)
                    p = libc::mmap(
                        preferred as *mut libc::c_void,
                        mapped_len,
                        prot,
                        base_flags,
                        -1,
                        0,
                    );
                }
                if p != libc::MAP_FAILED {
                    return MappedMemory::Mmap {
                        ptr: p as *mut u8,
                        len,
                        mapped_len,
                    };
                }
            }
        }
        let _ = module_name;
        MappedMemory::Vec(vec![0u8; len])
    }
}

impl std::ops::Deref for MappedMemory {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            MappedMemory::Vec(v) => v.as_slice(),
            #[cfg(unix)]
            MappedMemory::Mmap { ptr, len, .. } => unsafe { std::slice::from_raw_parts(*ptr, *len) },
        }
    }
}

impl std::ops::DerefMut for MappedMemory {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            MappedMemory::Vec(v) => v.as_mut_slice(),
            #[cfg(unix)]
            MappedMemory::Mmap { ptr, len, .. } => unsafe {
                std::slice::from_raw_parts_mut(*ptr, *len)
            },
        }
    }
}

#[cfg(unix)]
impl Drop for MappedMemory {
    fn drop(&mut self) {
        if let MappedMemory::Mmap {
            ptr, mapped_len, ..
        } = self
        {
            unsafe {
                libc::munmap(*ptr as *mut libc::c_void, *mapped_len);
            }
        }
    }
}

/// An aligned, page-backed virtual memory image of a loaded PE64 module.
pub struct MappedImage {
    pub parsed: ParsedPe64,
    pub memory: MappedMemory,
    pub loaded_base: u64,
    pub export_by_name: HashMap<String, u64>,
    pub export_by_ordinal: HashMap<u16, u64>,
}

#[cfg(unix)] mod images;
impl MappedImage {
    /// Loads the PE64 image into contiguous guest memory and applies base relocations.
    pub fn load(parsed: ParsedPe64) -> Result<Self, PeError> {
        Self::with_image(parsed,None)
    }
    fn with_image(parsed:ParsedPe64,prepared:Option<MappedMemory>)->Result<Self,PeError>{
        let memory=prepared.unwrap_or_else(||{
        let img_size = (parsed.size_of_image as usize).max(0x1000);
        let mut memory = MappedMemory::alloc_for_module(&parsed.module_name, img_size);
        let loaded_base = memory.as_ptr() as u64;
        populate_and_relocate_image(&parsed, &mut memory, loaded_base);
        memory });
        let loaded_base=memory.as_ptr() as u64;

        let mut export_by_name = HashMap::new();
        let mut export_by_ordinal = HashMap::new();
        for exp in &parsed.exports {
            if exp.forwarder.is_none() {
                let va = loaded_base.wrapping_add(exp.rva as u64);
                export_by_ordinal.insert(exp.ordinal, va);
                if let Some(ref name) = exp.name {
                    export_by_name.insert(name.clone(), va);
                }
            }
        }

        let mut parsed = parsed;
        parsed.runtime_functions.sort_by_key(|rf| rf.begin_rva);
        // Free duplicate raw file bytes to save ~150 MB RAM on 8 GB Poco X8 Pro
        parsed.raw_bytes.clear();
        parsed.raw_bytes.shrink_to_fit();

        Ok(Self {
            parsed,
            memory,
            loaded_base,
            export_by_name,
            export_by_ordinal,
        })
    }

    pub fn find_runtime_function(&self, rva: u32) -> Option<RuntimeFunction> {
        let rfs = &self.parsed.runtime_functions;
        let idx = rfs.partition_point(|rf| rf.begin_rva <= rva);
        if idx > 0 {
            let rf = rfs[idx - 1];
            if rva >= rf.begin_rva && rva < rf.end_rva {
                return Some(rf);
            }
        }
        None
    }

    /// Returns `(RuntimeFunction, guest_va_of_RUNTIME_FUNCTION_in_pdata)` so `RtlLookupFunctionEntry`
    /// returns a genuine guest `.pdata` pointer usable by in-guest `__CxxFrameHandler4`.
    pub fn find_runtime_function_with_va(&self, rva: u32) -> Option<(RuntimeFunction, u64)> {
        let rf = self.find_runtime_function(rva)?;
        let exc_rva = self.parsed.exc_rva as usize;
        let exc_size = self.parsed.exc_size as usize;
        if exc_rva != 0 && exc_size >= 12 && exc_rva + exc_size <= self.memory.len() {
            let count = exc_size / 12;
            let pdata = &self.memory[exc_rva..exc_rva + count * 12];
            // Scan/binary-search sorted PE .pdata entries directly in guest memory
            let mut lo = 0usize;
            let mut hi = count;
            while lo < hi {
                let mid = (lo + hi) / 2;
                let o = mid * 12;
                let b = u32::from_le_bytes(pdata[o..o + 4].try_into().ok()?);
                if b <= rva {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo > 0 {
                let idx = lo - 1;
                let o = idx * 12;
                let b = u32::from_le_bytes(pdata[o..o + 4].try_into().ok()?);
                let e = u32::from_le_bytes(pdata[o + 4..o + 8].try_into().ok()?);
                if rva >= b && rva < e {
                    return Some((rf, self.loaded_base + (exc_rva + o) as u64));
                }
            }
            // Linear fallback if .pdata had unsorted gap entries
            for idx in 0..count {
                let o = idx * 12;
                let b = u32::from_le_bytes(pdata[o..o + 4].try_into().ok()?);
                let e = u32::from_le_bytes(pdata[o + 4..o + 8].try_into().ok()?);
                if b == rf.begin_rva && e == rf.end_rva {
                    return Some((rf, self.loaded_base + (exc_rva + o) as u64));
                }
            }
        }
        None
    }

    pub fn code_slice_from_rva(&self, rva: u32) -> Option<&[u8]> {
        let start = rva as usize;
        if start >= self.memory.len() {
            return None;
        }
        let end = if let Some(merged_end) = self.parsed.merged_function_end_rva(rva) {
            let rf_len = merged_end.saturating_sub(rva);
            if rf_len > 0 && rf_len <= 0x40000 && (merged_end as usize) <= self.memory.len() {
                merged_end as usize
            } else {
                (start + 1024).min(self.memory.len())
            }
        } else {
            (start + 1024).min(self.memory.len())
        };
        if end > start {
            Some(&self.memory[start..end])
        } else {
            None
        }
    }

    pub fn entry_va(&self) -> u64 {
        self.loaded_base.wrapping_add(self.parsed.entry_point_rva as u64)
    }

    pub fn contains_va(&self, va: u64) -> bool {
        va >= self.loaded_base && va < self.loaded_base.wrapping_add(self.memory.len() as u64)
    }

    pub fn write_iat_slot(&mut self, iat_rva: u32, target_va: u64) -> Result<(), PeError> {
        let off = iat_rva as usize;
        if off + 8 > self.memory.len() {
            return Err(PeError::InvalidFormat(format!(
                "IAT RVA 0x{:x} out of bounds",
                iat_rva
            )));
        }
        self.memory[off..off + 8].copy_from_slice(&target_va.to_le_bytes());
        Ok(())
    }

    pub fn resolve_export(&self, sym: &ImportSymbol) -> Option<u64> {
        let found = match sym {
            ImportSymbol::Name(n) => self.export_by_name.get(n).copied(),
            ImportSymbol::Ordinal(o) => self.export_by_ordinal.get(o).copied(),
        };
        if found.is_some() {
            return found;
        }
        // Fallback: live in-memory PE64 Export Directory lookup (handles UPX / runtime-unpacked DLLs)
        self.resolve_export_live(sym)
    }

    fn resolve_export_live(&self, sym: &ImportSymbol) -> Option<u64> {
        let mem = &self.memory;
        if mem.len() < 0x100 {
            return None;
        }
        let pe_off = u32::from_le_bytes(mem[0x3C..0x40].try_into().ok()?) as usize;
        if pe_off + 0x90 > mem.len() || &mem[pe_off..pe_off + 4] != b"PE\0\0" {
            return None;
        }
        let dd_off = pe_off + 24 + 112; // OptionalHeader64 DataDirectory[0] (Export Table)
        if dd_off + 8 > mem.len() {
            return None;
        }
        let exp_rva = u32::from_le_bytes(mem[dd_off..dd_off + 4].try_into().ok()?) as usize;
        let exp_size = u32::from_le_bytes(mem[dd_off + 4..dd_off + 8].try_into().ok()?) as usize;
        if exp_rva == 0 || exp_rva + 40 > mem.len() {
            return None;
        }
        let ord_base = u32::from_le_bytes(mem[exp_rva + 16..exp_rva + 20].try_into().ok()?);
        let num_funcs = u32::from_le_bytes(mem[exp_rva + 20..exp_rva + 24].try_into().ok()?) as usize;
        let num_names = u32::from_le_bytes(mem[exp_rva + 24..exp_rva + 28].try_into().ok()?) as usize;
        let funcs_rva = u32::from_le_bytes(mem[exp_rva + 28..exp_rva + 32].try_into().ok()?) as usize;
        let names_rva = u32::from_le_bytes(mem[exp_rva + 32..exp_rva + 36].try_into().ok()?) as usize;
        let ords_rva = u32::from_le_bytes(mem[exp_rva + 36..exp_rva + 40].try_into().ok()?) as usize;
        if funcs_rva + num_funcs.saturating_mul(4) > mem.len() {
            return None;
        }
        let func_va_at = |idx: usize| -> Option<u64> {
            if idx >= num_funcs {
                return None;
            }
            let rva = u32::from_le_bytes(mem[funcs_rva + idx * 4..funcs_rva + idx * 4 + 4].try_into().ok()?) as usize;
            if rva == 0 || (rva >= exp_rva && rva < exp_rva + exp_size) {
                return None;
            }
            Some(self.loaded_base.wrapping_add(rva as u64))
        };
        match sym {
            ImportSymbol::Ordinal(o) => {
                let idx = (*o as u32).checked_sub(ord_base)? as usize;
                func_va_at(idx)
            }
            ImportSymbol::Name(target) => {
                if names_rva + num_names.saturating_mul(4) > mem.len()
                    || ords_rva + num_names.saturating_mul(2) > mem.len()
                {
                    return None;
                }
                for i in 0..num_names {
                    let nrva = u32::from_le_bytes(mem[names_rva + i * 4..names_rva + i * 4 + 4].try_into().ok()?) as usize;
                    if nrva >= mem.len() {
                        continue;
                    }
                    let end = mem[nrva..].iter().position(|&b| b == 0).unwrap_or(0);
                    if let Ok(s) = core::str::from_utf8(&mem[nrva..nrva + end]) {
                        if s == target {
                            let ord_idx = u16::from_le_bytes(mem[ords_rva + i * 2..ords_rva + i * 2 + 2].try_into().ok()?) as usize;
                            return func_va_at(ord_idx);
                        }
                    }
                }
                None
            }
        }
    }
}

/// Manages a loaded graph of guest PE64 modules and binds inter-module + host imports.
pub struct ModuleGraph {
    pub modules: Vec<MappedImage>,
    by_lower_name: HashMap<String, usize>,
    search_dirs: Vec<PathBuf>,
}

#[derive(Debug, Default, Clone)]
pub struct BindReport {
    pub inter_module_bound: usize,
    pub host_bound: usize,
    pub unresolved: Vec<(String, String, String)>,
}

impl ModuleGraph {
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        Self {
            modules: Vec::new(),
            by_lower_name: HashMap::new(),
            search_dirs,
        }
    }

    pub fn load_module(&mut self, path: impl AsRef<Path>) -> Result<usize, PeError> {
        self.load_prepared(path,None).map(|p|p.0)
    }
    pub fn load_prepared(&mut self,path:impl AsRef<Path>,_paths:Option<(&Path,&Path)>)->Result<(usize,bool),PeError>{
        let parsed = ParsedPe64::from_file(path)?;
        let key = parsed.module_name.to_ascii_lowercase();
        if let Some(&idx) = self.by_lower_name.get(&key) {
            return Ok((idx,false));
        }
        #[cfg(unix)] let image=_paths.and_then(|(root,cache)|images::prepared(&parsed,root,cache));
        #[cfg(not(unix))] let image=None;
        let used=image.is_some();
        let mapped=MappedImage::with_image(parsed,image)?;
        let idx = self.modules.len();
        self.by_lower_name.insert(key, idx);
        self.modules.push(mapped);
        Ok((idx,used))
    }

    pub fn find_module(&self, dll_name: &str) -> Option<usize> {
        let lower = dll_name.to_ascii_lowercase();
        self.by_lower_name.get(&lower).copied()
    }

    pub fn try_load_by_name(&mut self, dll_name: &str) -> Result<Option<usize>, PeError> {
        if let Some(idx) = self.find_module(dll_name) {
            return Ok(Some(idx));
        }
        for dir in &self.search_dirs {
            let candidate = dir.join(dll_name);
            if candidate.is_file() {
                return Ok(Some(self.load_module(candidate)?));
            }
            // Case-insensitive lookup for Android/Linux filesystems
            if let Ok(entries) = fs::read_dir(dir) {
                let target_lower = dll_name.to_ascii_lowercase();
                for ent in entries.flatten() {
                    if let Some(name) = ent.file_name().to_str() {
                        if name.to_ascii_lowercase() == target_lower && ent.path().is_file() {
                            return Ok(Some(self.load_module(ent.path())?));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Binds all IAT entries across currently loaded modules.
    /// `host_resolver(dll_lower, symbol) -> Option<synthetic_host_va>`
    pub fn bind_imports<F>(&mut self, mut host_resolver: F) -> Result<BindReport, PeError>
    where
        F: FnMut(&str, &ImportSymbol) -> Option<u64>,
    {
        let mut report = BindReport::default();
        let mod_count = self.modules.len();

        // Collect resolutions first to avoid overlapping mutable borrows.
        let mut patches: Vec<(usize, u32, u64)> = Vec::new();
        for mod_idx in 0..mod_count {
            let mod_name = self.modules[mod_idx].parsed.module_name.clone();
            let imports = self.modules[mod_idx].parsed.imports.clone();
            for imp in imports {
                let dll_lower = imp.dll_name.to_ascii_lowercase();
                // 1. Check if the DLL is another loaded guest PE module
                if let Some(&target_idx) = self.by_lower_name.get(&dll_lower) {
                    if let Some(va) = self.modules[target_idx].resolve_export(&imp.symbol) {
                        patches.push((mod_idx, imp.iat_rva, va));
                        report.inter_module_bound += 1;
                        continue;
                    }
                }
                // 2. Ask the host HLE layer
                if let Some(host_va) = host_resolver(&dll_lower, &imp.symbol) {
                    patches.push((mod_idx, imp.iat_rva, host_va));
                    report.host_bound += 1;
                } else {
                    report
                        .unresolved
                        .push((mod_name.clone(), dll_lower, imp.symbol.display_name()));
                }
            }
        }

        for (mod_idx, iat_rva, va) in patches {
            self.modules[mod_idx].write_iat_slot(iat_rva, va)?;
        }
        Ok(report)
    }

    pub fn lookup_module_for_va(&self, va: u64) -> Option<(usize, u32)> {
        for (i, m) in self.modules.iter().enumerate() {
            if m.contains_va(va) {
                return Some((i, (va - m.loaded_base) as u32));
            }
        }
        None
    }

    pub fn code_slice_for_va(&self, va: u64) -> Option<Vec<u8>> {
        let (idx, rva) = self.lookup_module_for_va(va)?;
        self.modules[idx].code_slice_from_rva(rva).map(|s| s.to_vec())
    }

    pub fn lookup_runtime_function(&self, va: u64) -> Option<(u64, RuntimeFunction, u64)> {
        let (idx, rva) = self.lookup_module_for_va(va)?;
        let m = &self.modules[idx];
        let (rf, rf_va) = m.find_runtime_function_with_va(rva)?;
        Some((m.loaded_base, rf, rf_va))
    }

    pub fn find_module_by_base(&self, base: u64) -> Option<&MappedImage> {
        self.modules.iter().find(|m| m.loaded_base == base)
    }

    pub fn module_base_by_name(&self, name: &str) -> Option<u64> {
        let lower = name.to_ascii_lowercase();
        let idx = self.by_lower_name.get(&lower).copied()?;
        Some(self.modules[idx].loaded_base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid PE64 image in memory to verify parser & relocation without external files.
    fn build_synthetic_pe64() -> Vec<u8> {
        let mut buf = vec![0u8; 0x2000];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        let pe = 0x80;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // x86_64
        buf[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes()); // 2 sections (.text, .pdata)
        buf[pe + 20..pe + 22].copy_from_slice(&0xF0u16.to_le_bytes()); // opt header size
        buf[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint RVA
        buf[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes()); // ImageBase
        buf[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumRvaAndSizes
        // Exception directory (.pdata at RVA 0x2000, size 12)
        buf[opt + 112 + 24..opt + 112 + 28].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 112 + 28..opt + 112 + 32].copy_from_slice(&12u32.to_le_bytes());

        let sec = opt + 0xF0;
        // .text
        buf[sec..sec + 5].copy_from_slice(b".text");
        buf[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x60000020u32.to_le_bytes());
        // .pdata
        let s2 = sec + 40;
        buf[s2..s2 + 6].copy_from_slice(b".pdata");
        buf[s2 + 8..s2 + 12].copy_from_slice(&12u32.to_le_bytes());
        buf[s2 + 12..s2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[s2 + 16..s2 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[s2 + 20..s2 + 24].copy_from_slice(&0x600u32.to_le_bytes());
        buf[s2 + 36..s2 + 40].copy_from_slice(&0x40000040u32.to_le_bytes());

        // x86_64 code at raw 0x400: mov eax, 42; ret
        buf[0x400..0x406].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);
        // .pdata entry at raw 0x600
        buf[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x604..0x608].copy_from_slice(&0x1006u32.to_le_bytes());
        buf[0x608..0x60C].copy_from_slice(&0x0u32.to_le_bytes());
        buf
    }

    #[test]
    fn test_synthetic_pe64_parse_and_map() {
        let raw = build_synthetic_pe64();
        let parsed = ParsedPe64::from_bytes(PathBuf::from("test.exe"), "test.exe".into(), raw).unwrap();
        assert_eq!(parsed.entry_point_rva, 0x1000);
        assert_eq!(parsed.runtime_functions.len(), 1);
        assert_eq!(parsed.runtime_functions[0].begin_rva, 0x1000);
        assert_eq!(parsed.runtime_functions[0].end_rva, 0x1006);
        assert_eq!(parsed.slice_rva(0x1000, 0x1006).unwrap(), &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);

        let mapped = MappedImage::load(parsed).unwrap();
        assert!(mapped.contains_va(mapped.entry_va()));
    }

    #[test]
    fn test_chained_pdata_merging_preserves_seh_entries() {
        let mut raw = build_synthetic_pe64();
        // Expand .pdata to 24 bytes (2 entries): root [0x1000..0x1004) + chained [0x1004..0x1006)
        let opt = 0x80 + 24;
        raw[opt + 112 + 28..opt + 112 + 32].copy_from_slice(&24u32.to_le_bytes());
        let s2 = opt + 0xF0 + 40;
        raw[s2 + 8..s2 + 12].copy_from_slice(&24u32.to_le_bytes());

        // UNWIND_INFO at RVA 0x2040 (raw 0x640): root flags=0, version=1 -> 0x01
        raw[0x640] = 0x01;
        // UNWIND_INFO at RVA 0x2050 (raw 0x650): UNW_FLAG_CHAININFO (0x04 << 3) | 1 -> 0x21
        raw[0x650] = 0x21;

        // Entry 0: [0x1000..0x1004) -> unwind 0x2040
        raw[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[0x604..0x608].copy_from_slice(&0x1004u32.to_le_bytes());
        raw[0x608..0x60C].copy_from_slice(&0x2040u32.to_le_bytes());
        // Entry 1 (chained): [0x1004..0x1006) -> unwind 0x2050
        raw[0x60C..0x610].copy_from_slice(&0x1004u32.to_le_bytes());
        raw[0x610..0x614].copy_from_slice(&0x1006u32.to_le_bytes());
        raw[0x614..0x618].copy_from_slice(&0x2050u32.to_le_bytes());

        let parsed = ParsedPe64::from_bytes(PathBuf::from("chain.exe"), "chain.exe".into(), raw).unwrap();
        assert_eq!(parsed.runtime_functions.len(), 2);
        assert!(!parsed.runtime_functions[0].is_chained);
        assert!(parsed.runtime_functions[1].is_chained);
        assert_eq!(parsed.merged_function_end_rva(0x1000), Some(0x1006));
        assert_eq!(parsed.merged_runtime_function_ranges(), vec![(0x1000, 0x1006)]);

        let mapped = MappedImage::load(parsed).unwrap();
        // Code slicing merges chained fragments into one full 6-byte function
        assert_eq!(
            mapped.code_slice_from_rva(0x1000).unwrap(),
            &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]
        );
        // SEH lookup still returns the exact individual .pdata record!
        let (rf0, _) = mapped.find_runtime_function_with_va(0x1000).unwrap();
        let (rf1, _) = mapped.find_runtime_function_with_va(0x1004).unwrap();
        assert_eq!((rf0.begin_rva, rf0.end_rva), (0x1000, 0x1004));
        assert_eq!((rf1.begin_rva, rf1.end_rva), (0x1004, 0x1006));
    }

    #[test]
    fn test_zero_parades_real_exe_and_baselib_if_present() {
        let Some(root) = std::env::var_os("ZP_GAME_DIR").map(std::path::PathBuf::from) else {
            return;
        };
        let exe = root.join("ZeroParades.exe");
        let base = root.join("baselib.dll");
        if exe.is_file() && base.is_file() {
            let p_exe = ParsedPe64::from_file(&exe).unwrap();
            assert_eq!(p_exe.entry_point_rva, 0x1264);
            assert!(p_exe.runtime_functions.len() >= 300);
            let p_base = ParsedPe64::from_file(&base).unwrap();
            assert!(p_base.is_dll);
            assert!(p_base.exports.len() >= 10);
        }
    }
}
