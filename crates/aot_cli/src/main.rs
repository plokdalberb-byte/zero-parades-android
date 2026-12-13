use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use iced_x86::Mnemonic;
use pe_loader::ParsedPe64;
use rayon::prelude::*;
use rejit_x64::{
    summarize_function_regs, AotBundle, AotFuncRecord, AotModuleBundle, CalleeRegSummary,
    TargetArch, Translator,
};

/// GameAssembly.dll RVAs intercepted by zpruntime hooks — never inline or direct-BL these during AOT.
const GAME_ASSEMBLY_EXCLUDED_RVAS: &[u32] = &[
    0x6E04B0, 0x6E0740, 0x72F020, 0x74F000, 0x751B50, 0x761C50, 0xABD250, 0xAD39C0, 0xAD3A20,
    0xAD3D70, 0xAD41B0, 0xAD4760, 0xAD4FA0, 0xAD5060, 0xAD6F20, 0xADD000, 0xADE120, 0xADFD40,
    0xBA51A0, 0xFB2E80, 0xFB30F0, 0xFB3500, 0xFB3F10, 0xFB40B0, 0xFB40F0, 0xFB43A0, 0x28D2D40,
    0x408AB70, 0x40AE9B0, 0x412CE20, 0x485C920,
];

/// AmplifyTextureNative.dll hooked export RVA (`TranscodeCrunchToBC`).
const AMPLIFY_EXCLUDED_RVAS: &[u32] = &[0x72A0];

#[inline]
fn encode_arm64_bl(delta_bytes: i64) -> Option<u32> {
    if (delta_bytes & 3) != 0 || !(-0x0800_0000i64..=0x07FF_FFFCi64).contains(&delta_bytes) {
        return None;
    }
    Some(0x9400_0000u32 | (((delta_bytes >> 2) as u32) & 0x03FF_FFFF))
}

/// Emits a 12-byte position-independent AArch64 veneer (`adrp x16; add x16; br x16`)
/// reaching ±4 GiB from a 4 KiB-aligned `.text.zphot` section (`.balign 16384`).
fn emit_arm64_pic_veneer(code_buf: &mut Vec<u8>, target_off: u64) -> u64 {
    while (code_buf.len() & 3) != 0 {
        code_buf.push(0);
    }
    let veneer_off = code_buf.len() as u64;
    let page_delta = ((target_off >> 12) as i64) - ((veneer_off >> 12) as i64);
    assert!(
        (-(1i64 << 20)..(1i64 << 20)).contains(&page_delta),
        "AArch64 ADRP veneer target out of +-4 GiB range: delta={} pages",
        page_delta
    );
    let immlo = (page_delta as u32) & 0x3;
    let immhi = ((page_delta >> 2) as u32) & 0x7_FFFF;
    let adrp_x16 = 0x9000_0000u32 | (immlo << 29) | (immhi << 5) | 16;
    let page_off = (target_off as u32) & 0xFFF;
    let add_x16 = 0x9100_0000u32 | (page_off << 10) | (16 << 5) | 16;
    let br_x16 = 0xD61F_0200u32;
    code_buf.extend_from_slice(&adrp_x16.to_le_bytes());
    code_buf.extend_from_slice(&add_x16.to_le_bytes());
    code_buf.extend_from_slice(&br_x16.to_le_bytes());
    veneer_off
}

const ZERO_PARADES_MODULES: &[&str] = &[
    "ZeroParades.exe",
    "baselib.dll",
    "UnityPlayer.dll",
    "GameAssembly.dll",
    r"ZeroParades_Data\Plugins\x86_64\AmplifyTextureNative.dll",
    r"ZeroParades_Data\Plugins\x86_64\fmodstudio.dll",
    r"ZeroParades_Data\Plugins\x86_64\fmod_haptics.dll",
    r"ZeroParades_Data\Plugins\x86_64\InControlNative.dll",
    r"ZeroParades_Data\Plugins\x86_64\libonigwrap.dll",
    r"ZeroParades_Data\Plugins\x86_64\lib_burst_generated.dll",
    r"ZeroParades_Data\Plugins\x86_64\resonanceaudio.dll",
    r"ZeroParades_Data\Plugins\x86_64\XInputInterface64.dll",
];

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage:");
        eprintln!("  aot_cli <game_dir> <out.bin> [--limit-per-module N] [--large-limit N] [--modules mod1,mod2] [--profile module-rvas.txt] [--inline-leaves] [--emit-hot-dir DIR]");
        std::process::exit(1);
    }

    let game_dir = PathBuf::from(&args[1]);
    let out_path = PathBuf::from(&args[2]);
    let mut limit_per_mod: Option<usize> = None;
    let mut large_limit: Option<usize> = None;
    let mut filter_mods: Option<Vec<String>> = None;
    let mut emit_hot_dir: Option<PathBuf> = None;
    let mut inline_leaves = false;

    let mut profiles: HashMap<(String, u32), u32> = HashMap::new();
    let mut next_rank = 0u32;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--inline-leaves" => {
                inline_leaves = true;
                i += 1;
            }
            "--emit-hot-dir" if i + 1 < args.len() => {
                emit_hot_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--limit-per-module" if i + 1 < args.len() => {
                limit_per_mod = args[i + 1].parse().ok();
                i += 2;
            }
            "--large-limit" if i + 1 < args.len() => {
                large_limit = args[i + 1].parse().ok();
                i += 2;
            }
            "--modules" if i + 1 < args.len() => {
                filter_mods = Some(
                    args[i + 1]
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect(),
                );
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                for line in std::fs::read_to_string(&args[i + 1])
                    .expect("read profile")
                    .lines()
                {
                    let mut row = line.split_whitespace();
                    if let (Some(name), Some(rva)) = (row.next(), row.next()) {
                        let key = (
                            name.to_ascii_lowercase(),
                            u32::from_str_radix(rva, 16).expect("profile RVA"),
                        );
                        profiles.entry(key).or_insert_with(|| {
                            let r = next_rank;
                            next_rank = next_rank.saturating_add(1);
                            r
                        });
                    }
                }
                i += 2;
            }
            _ => i += 1,
        }
    }

    let translator = Translator::new(TargetArch::AArch64Android)
        .expect("Failed to initialize Cranelift AArch64 translator");
    println!(
        "=== ZERO PARADES AOT Compiler (target: {}) ===",
        translator.arch_name()
    );

    let t0 = Instant::now();
    let mut module_bundles = Vec::new();
    let mut module_relocs: Vec<HashMap<u32, Vec<(u32, u64)>>> = Vec::new();
    let global_unsupported: Mutex<HashMap<Mnemonic, usize>> = Mutex::new(HashMap::new());
    let mut grand_total_funcs = 0usize;
    let mut grand_compiled = 0usize;
    let mut grand_clean = 0usize;
    let mut grand_total_insns = 0usize;
    let mut grand_unsup_insns = 0usize;
    let mut grand_inlined = 0usize;
    let mut grand_direct_bl = 0usize;

    for rel in ZERO_PARADES_MODULES {
        let mod_path = game_dir.join(rel);
        let mod_file = Path::new(rel)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(rel);
        if let Some(ref f) = filter_mods {
            if !f.contains(&mod_file.to_ascii_lowercase()) {
                continue;
            }
        }
        if !mod_path.is_file() {
            eprintln!("WARN: Missing module {}", mod_path.display());
            continue;
        }

        let mt0 = Instant::now();
        let pe = ParsedPe64::from_file(&mod_path).expect("Failed to parse PE64");
        let expected_base = pe_loader::deterministic_base_for_module(mod_file);
        let relocated_img = pe_loader::build_relocated_image_for_base(&pe, expected_base);
        let total_raw_pdata = pe.runtime_functions.len();
        let merged_ranges = pe.merged_runtime_function_ranges();
        let hot_ranks: HashMap<u32, u32> = profiles
            .iter()
            .filter(|((name, _), _)| name.eq_ignore_ascii_case(mod_file))
            .map(|((_, rva), &rank)| (*rva, rank))
            .collect();
        let limit = if let Some(ll) = large_limit {
            if merged_ranges.len() > 6000 {
                ll
            } else {
                limit_per_mod.unwrap_or(usize::MAX)
            }
        } else {
            limit_per_mod.unwrap_or(usize::MAX)
        };
        let mut seen_rvas = HashSet::new();
        let mut funcs_slice: Vec<_> = merged_ranges
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(i, f)| {
                if i < limit || hot_ranks.contains_key(&f.0) {
                    seen_rvas.insert(f.0);
                    Some(f)
                } else {
                    None
                }
            })
            .collect();
        // Also compile profiled non-.pdata leaf helpers ONLY when they cleanly terminate in a
        // straight-line `ret` (avoiding 1 KiB trailing data/padding mis-decodes!).
        let mut extra_leaf = 0usize;
        let mut hot_rvas_sorted: Vec<(u32, u32)> = hot_ranks.iter().map(|(&rva, &rk)| (rk, rva)).collect();
        hot_rvas_sorted.sort_unstable();
        for (_, rva) in hot_rvas_sorted {
            if seen_rvas.contains(&rva) {
                continue;
            }
            let in_exec = pe.sections.iter().any(|s| {
                let sz = s.virtual_size.max(s.raw_size);
                (s.characteristics & 0x2000_0000) != 0
                    && rva >= s.virtual_address
                    && rva < s.virtual_address.saturating_add(sz)
            });
            let start = rva as usize;
            if in_exec && start < relocated_img.len() {
                let raw_end = if let Some(merged_end) = pe.merged_function_end_rva(rva) {
                    let rf_len = merged_end.saturating_sub(rva);
                    if rf_len > 0 && rf_len <= 0x40000 && (merged_end as usize) <= relocated_img.len() {
                        merged_end as usize
                    } else {
                        (start + 1024).min(relocated_img.len())
                    }
                } else {
                    (start + 1024).min(relocated_img.len())
                };
                let window = &relocated_img[start..raw_end];
                let extent = rejit_x64::lower::leaf_extent(window);
                // Only emit non-.pdata profiles when leaf_extent found an actual `ret` boundary
                // (or `merged_function_end_rva` gave exact bounds), never 1 KiB raw padding!
                if !extent.is_empty() && (extent.len() < 1024 || pe.merged_function_end_rva(rva).is_some()) {
                    funcs_slice.push((rva, rva.saturating_add(extent.len() as u32)));
                    seen_rvas.insert(rva);
                    extra_leaf += 1;
                }
            }
        }
        if extra_leaf > 0 {
            println!("  +{} non-.pdata profiled leaf functions in {}", extra_leaf, mod_file);
        }

        let mut excluded_rvas: HashSet<u32> = pe.exports.iter().map(|e| e.rva).collect();
        if mod_file.eq_ignore_ascii_case("GameAssembly.dll") {
            excluded_rvas.extend(GAME_ASSEMBLY_EXCLUDED_RVAS.iter().copied());
        } else if mod_file.eq_ignore_ascii_case("AmplifyTextureNative.dll") {
            excluded_rvas.extend(AMPLIFY_EXCLUDED_RVAS.iter().copied());
        }
        let exec_ranges: Vec<(u32, u32)> = pe
            .sections
            .iter()
            .filter(|s| (s.characteristics & 0x2000_0000) != 0)
            .map(|s| {
                let sz = s.virtual_size.max(s.raw_size);
                (s.virtual_address, s.virtual_address.saturating_add(sz))
            })
            .collect();

        // Direct AArch64 `BL` intra-module targets (only for contiguous `libzphot.so` output).
        let use_direct_bl = emit_hot_dir.is_some();
        let direct_targets: HashSet<u64> = if use_direct_bl {
            funcs_slice
                .iter()
                .filter(|&&(begin_rva, end_rva)| {
                    end_rva > begin_rva
                        && (end_rva as usize) <= relocated_img.len()
                        && !excluded_rvas.contains(&begin_rva)
                })
                .map(|&(begin_rva, _)| expected_base.wrapping_add(begin_rva as u64))
                .collect()
        } else {
            HashSet::new()
        };

        // Whole-module interprocedural register-clobber fixed-point over direct-BL targets!
        // Any indirect/external/excluded call conservatively propagates `CalleeRegSummary::ALL`.
        let callee_summaries: HashMap<u64, CalleeRegSummary> = if use_direct_bl {
            let raw_list: Vec<(u64, _)> = funcs_slice
                .par_iter()
                .filter_map(|&(begin_rva, end_rva)| {
                    let va = expected_base.wrapping_add(begin_rva as u64);
                    if !direct_targets.contains(&va) {
                        return None;
                    }
                    let bytes = &relocated_img[begin_rva as usize..end_rva as usize];
                    Some((va, summarize_function_regs(va, bytes)))
                })
                .collect();
            let mut va_to_idx: HashMap<u64, usize> = HashMap::with_capacity(raw_list.len());
            for (idx, &(va, _)) in raw_list.iter().enumerate() {
                va_to_idx.insert(va, idx);
            }
            let mut sums: Vec<CalleeRegSummary> = Vec::with_capacity(raw_list.len());
            let mut edges: Vec<Vec<usize>> = Vec::with_capacity(raw_list.len());
            for (_, r) in &raw_list {
                let mut unknown = r.has_unknown;
                let mut e = Vec::new();
                for &t_va in &r.direct_callees {
                    if let Some(&ti) = va_to_idx.get(&t_va) {
                        e.push(ti);
                    } else {
                        unknown = true;
                    }
                }
                if unknown {
                    sums.push(CalleeRegSummary::ALL);
                    edges.push(Vec::new());
                } else {
                    sums.push(CalleeRegSummary {
                        clobbers_gpr: r.local_gpr_write | (1 << 4),
                        clobbers_xmm: r.local_xmm_write,
                    });
                    edges.push(e);
                }
            }
            for _ in 0..24 {
                let mut changed = false;
                for idx in 0..sums.len() {
                    let cur = sums[idx];
                    if cur == CalleeRegSummary::ALL {
                        continue;
                    }
                    let mut ng = cur.clobbers_gpr;
                    let mut nx = cur.clobbers_xmm;
                    for &ti in &edges[idx] {
                        ng |= sums[ti].clobbers_gpr;
                        nx |= sums[ti].clobbers_xmm;
                    }
                    if ng != cur.clobbers_gpr || nx != cur.clobbers_xmm {
                        sums[idx] = CalleeRegSummary {
                            clobbers_gpr: ng,
                            clobbers_xmm: nx,
                        };
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
            let mut out = HashMap::with_capacity(raw_list.len());
            for ((va, _), s) in raw_list.into_iter().zip(sums.into_iter()) {
                out.insert(va, s);
            }
            out
        } else {
            HashMap::new()
        };

        let compile_one = |begin_rva: u32, end_rva: u32, allowed_direct: &HashSet<u64>| {
            let start = begin_rva as usize;
            let end = end_rva as usize;
            if end <= start || end > relocated_img.len() {
                return None;
            }
            let bytes = &relocated_img[start..end];
            let guest_va = expected_base.wrapping_add(begin_rva as u64);
            let resolve_leaf = |target_va: u64| -> Option<Cow<'_, [u8]>> {
                if !inline_leaves {
                    return None;
                }
                let rva_u64 = target_va.checked_sub(expected_base)?;
                if rva_u64 >= relocated_img.len() as u64 {
                    return None;
                }
                let rva = rva_u64 as u32;
                if excluded_rvas.contains(&rva) {
                    return None;
                }
                let sec_end = exec_ranges
                    .iter()
                    .find(|&&(s, e)| rva >= s && rva < e)
                    .map(|&(_, e)| e)?;
                let s = rva as usize;
                let limit = (sec_end as usize).min(relocated_img.len());
                let stop = (s + 192).min(limit);
                (stop > s).then_some(Cow::Borrowed(&relocated_img[s..stop]))
            };
            let compiled = if use_direct_bl {
                translator.compile_function_with_summary(
                    guest_va,
                    bytes,
                    resolve_leaf,
                    |t_va| allowed_direct.contains(&t_va),
                    |t_va| {
                        callee_summaries
                            .get(&t_va)
                            .copied()
                            .unwrap_or(CalleeRegSummary::ALL)
                    },
                    true,
                    true,
                )
            } else if inline_leaves {
                translator.compile_function_with_inliner(guest_va, bytes, resolve_leaf)
            } else {
                translator.compile_function(guest_va, bytes)
            };
            compiled.ok().map(|cf| (begin_rva, end_rva, cf))
        };

        let mut results: Vec<_> = funcs_slice
            .par_iter()
            .filter_map(|&(begin_rva, end_rva)| compile_one(begin_rva, end_rva, &direct_targets))
            .collect();

        // Safety guarantee: if any candidate target failed to compile, recompile only the
        // callers referencing missing targets against the actually compiled target set.
        if use_direct_bl {
            let compiled_targets: HashSet<u64> = results
                .iter()
                .filter(|(rva, _, _)| !excluded_rvas.contains(rva))
                .map(|&(rva, _, _)| expected_base.wrapping_add(rva as u64))
                .collect();
            if compiled_targets.len() < direct_targets.len() {
                for slot in &mut results {
                    if slot
                        .2
                        .direct_relocs
                        .iter()
                        .any(|&(_, t_va)| !compiled_targets.contains(&t_va))
                    {
                        if let Some((_, _, cf2)) = compile_one(slot.0, slot.1, &compiled_targets) {
                            slot.2 = cf2;
                        }
                    }
                }
            }
        }

        let mut mod_clean = 0usize;
        let mut mod_insns = 0usize;
        let mut mod_unsup = 0usize;
        let mut mod_inlined = 0usize;
        let mut mod_direct_bl = 0usize;
        let mut aot_recs = Vec::with_capacity(results.len());
        let mut mod_reloc_map: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();
        {
            let mut umap = global_unsupported.lock().unwrap();
            for (rva, _, cf) in results {
                mod_insns += cf.instruction_count;
                mod_inlined += cf.inlined_calls;
                mod_direct_bl += cf.direct_relocs.len();
                if !cf.direct_relocs.is_empty() {
                    mod_reloc_map.insert(rva, cf.direct_relocs);
                }
                if cf.unsupported_opcodes.is_empty() {
                    mod_clean += 1;
                } else {
                    mod_unsup += cf.unsupported_opcodes.len();
                    for op in cf.unsupported_opcodes {
                        *umap.entry(op).or_insert(0) += 1;
                    }
                }
                aot_recs.push(AotFuncRecord {
                    guest_rva: rva,
                    guest_size: cf.guest_size,
                    code: cf.code,
                });
            }
        }

        // Physical hot-first order: profile rank 0..N first, remaining .pdata functions by RVA.
        aot_recs.sort_by_key(|r| (hot_ranks.get(&r.guest_rva).copied().unwrap_or(u32::MAX), r.guest_rva));
        if !hot_ranks.is_empty() {
            println!(
                "{} priority functions in {}",
                aot_recs
                    .iter()
                    .filter(|r| hot_ranks.contains_key(&r.guest_rva))
                    .count(),
                mod_file
            );
        }
        let code_bytes: usize = aot_recs.iter().map(|r| r.code.len()).sum();
        let insn_cov = if mod_insns > 0 {
            100.0 * (mod_insns - mod_unsup) as f64 / mod_insns as f64
        } else {
            100.0
        };

        println!(
            "  {:<26} funcs={:>6}/{:<6} (merged {}<-{} pdata) clean={:>6} inlined={:>5} direct_bl={:>6} insn_cov={:>6.2}% arm64={:>7.2} MiB ({:.2}s)",
            mod_file,
            aot_recs.len(),
            funcs_slice.len(),
            merged_ranges.len(),
            total_raw_pdata,
            mod_clean,
            mod_inlined,
            mod_direct_bl,
            insn_cov,
            code_bytes as f64 / 1048576.0,
            mt0.elapsed().as_secs_f64()
        );

        grand_total_funcs += funcs_slice.len();
        grand_compiled += aot_recs.len();
        grand_clean += mod_clean;
        grand_total_insns += mod_insns;
        grand_unsup_insns += mod_unsup;
        grand_inlined += mod_inlined;
        grand_direct_bl += mod_direct_bl;

        module_bundles.push(AotModuleBundle {
            module_name: mod_file.to_string(),
            content_hash: pe.content_hash,
            expected_base,
            image_size: pe.size_of_image,
            functions: aot_recs,
        });
        module_relocs.push(mod_reloc_map);
    }

    let bundle = AotBundle {
        arch: translator.arch_name(),
        modules: module_bundles,
    };
    if let Some(ref hot_dir) = emit_hot_dir {
        std::fs::create_dir_all(hot_dir).expect("mkdir hot_dir");
        let total_records: usize = bundle.modules.iter().map(|m| m.functions.len()).sum();
        let mut idx_buf = Vec::with_capacity(16 + bundle.modules.len() * 96 + total_records * 16);
        let mut code_buf = Vec::with_capacity(bundle.total_code_bytes() + 65536);
        idx_buf.extend_from_slice(b"ZPHOT001");
        idx_buf.extend_from_slice(&(bundle.modules.len() as u32).to_le_bytes());
        idx_buf.extend_from_slice(&(total_records as u32).to_le_bytes());

        // Write module descriptors first (record counts & cursor match RVA-sorted index records).
        let mut rec_cursor = 0u32;
        for m in &bundle.modules {
            let mut name_field = [0u8; 64];
            let nb = m.module_name.as_bytes();
            let nlen = nb.len().min(63);
            name_field[..nlen].copy_from_slice(&nb[..nlen]);
            idx_buf.extend_from_slice(&name_field);
            idx_buf.extend_from_slice(&m.content_hash.to_le_bytes());
            idx_buf.extend_from_slice(&m.expected_base.to_le_bytes());
            idx_buf.extend_from_slice(&m.image_size.to_le_bytes());
            idx_buf.extend_from_slice(&rec_cursor.to_le_bytes());
            idx_buf.extend_from_slice(&(m.functions.len() as u32).to_le_bytes());
            idx_buf.extend_from_slice(&0u32.to_le_bytes());
            rec_cursor += m.functions.len() as u32;
        }

        // Emit physical machine code in HOT-FIRST order, patch intra-module direct AArch64 `BL`
        // relocations (with PIC `adrp+add+br` fallback veneer if > ±128 MiB), and keep ONLY
        // `hot_index.bin` records sorted by `guest_rva` for O(log N) binary search!
        let mut total_patched_bl = 0usize;
        let mut total_veneers = 0usize;
        for (m, rel_map) in bundle.modules.iter().zip(module_relocs.iter()) {
            let mut rva_to_off: HashMap<u32, u64> = HashMap::with_capacity(m.functions.len());
            let mut idx_entries: Vec<(u32, u32, u64)> = Vec::with_capacity(m.functions.len());
            for r in &m.functions {
                while (code_buf.len() & 3) != 0 {
                    code_buf.push(0);
                }
                let code_off = code_buf.len() as u64;
                code_buf.extend_from_slice(&r.code);
                rva_to_off.insert(r.guest_rva, code_off);
                idx_entries.push((r.guest_rva, r.code.len() as u32, code_off));
            }

            let mut veneer_map: HashMap<u64, u64> = HashMap::new();
            for r in &m.functions {
                let Some(rels) = rel_map.get(&r.guest_rva) else {
                    continue;
                };
                let caller_off = rva_to_off[&r.guest_rva];
                for &(rel_off, target_va) in rels {
                    let target_rva = u32::try_from(
                        target_va
                            .checked_sub(m.expected_base)
                            .expect("direct BL target below module base"),
                    )
                    .expect("direct BL target RVA overflow");
                    let target_off = *rva_to_off
                        .get(&target_rva)
                        .unwrap_or_else(|| panic!("missing direct BL target {}+0x{:x}", m.module_name, target_rva));
                    let bl_off = caller_off + rel_off as u64;
                    let slot = bl_off as usize;
                    let orig = u32::from_le_bytes(code_buf[slot..slot + 4].try_into().unwrap());
                    assert_eq!(
                        orig, 0x9400_0000,
                        "expected unpatched BL 0 at {}+0x{:x} (off 0x{:x}), found 0x{:08x}",
                        m.module_name, r.guest_rva, rel_off, orig
                    );
                    let delta = target_off as i64 - bl_off as i64;
                    let patched = if let Some(word) = encode_arm64_bl(delta) {
                        word
                    } else {
                        let v_off = *veneer_map.entry(target_off).or_insert_with(|| {
                            total_veneers += 1;
                            emit_arm64_pic_veneer(&mut code_buf, target_off)
                        });
                        let v_delta = v_off as i64 - bl_off as i64;
                        encode_arm64_bl(v_delta).unwrap_or_else(|| {
                            panic!(
                                "veneer out of +-128 MiB BL range in {} (bl=0x{:x}, veneer=0x{:x})",
                                m.module_name, bl_off, v_off
                            )
                        })
                    };
                    code_buf[slot..slot + 4].copy_from_slice(&patched.to_le_bytes());
                    total_patched_bl += 1;
                }
            }

            idx_entries.sort_unstable_by_key(|&(rva, _, _)| rva);
            for (rva, len, off) in idx_entries {
                idx_buf.extend_from_slice(&rva.to_le_bytes());
                idx_buf.extend_from_slice(&len.to_le_bytes());
                idx_buf.extend_from_slice(&off.to_le_bytes());
            }
        }
        std::fs::write(hot_dir.join("hot_index.bin"), &idx_buf).expect("write hot_index.bin");
        std::fs::write(hot_dir.join("hot_code.bin"), &code_buf).expect("write hot_code.bin");
        let asm = "\
.section .rodata.zphot,\"a\",@progbits
.balign 16
.global zp_hot_index
.global zp_hot_index_len
zp_hot_index:
    .incbin \"hot_index.bin\"
zp_hot_index_end:
.balign 8
zp_hot_index_len:
    .quad zp_hot_index_end - zp_hot_index

.section .text.zphot,\"ax\",@progbits
.balign 16384
.global zp_hot_code
.global zp_hot_code_len
zp_hot_code:
    .incbin \"hot_code.bin\"
zp_hot_code_end:
.section .rodata.zphot,\"a\",@progbits
.balign 8
zp_hot_code_len:
    .quad zp_hot_code_end - zp_hot_code
";
        std::fs::write(hot_dir.join("zphot.S"), asm).expect("write zphot.S");
        println!(
            "Emitted clean RO hot-so inputs -> {} (index={:.2} MiB, code={:.2} MiB, {} funcs, direct_bl={}, veneers={})",
            hot_dir.display(),
            idx_buf.len() as f64 / 1048576.0,
            code_buf.len() as f64 / 1048576.0,
            total_records,
            total_patched_bl,
            total_veneers
        );
    } else {
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        bundle
            .write_to_file(&out_path)
            .expect("Failed to write AOT bundle");
    }

    let overall_cov = if grand_total_insns > 0 {
        100.0 * (grand_total_insns - grand_unsup_insns) as f64 / grand_total_insns as f64
    } else {
        100.0
    };
    println!(
        "\nTOTAL: compiled {}/{} functions ({} 100%-clean, {} leaf calls inlined, {} direct BL), instruction coverage {:.2}% ({} insns, {} fallback), bundle {:.2} MiB -> {} in {:.2}s",
        grand_compiled,
        grand_total_funcs,
        grand_clean,
        grand_inlined,
        grand_direct_bl,
        overall_cov,
        grand_total_insns,
        grand_unsup_insns,
        bundle.total_code_bytes() as f64 / 1048576.0,
        out_path.display(),
        t0.elapsed().as_secs_f64()
    );

    let umap = global_unsupported.lock().unwrap();
    if !umap.is_empty() {
        let mut top: Vec<_> = umap.iter().collect();
        top.sort_by(|a, b| b.1.cmp(a.1));
        println!("Top unsupported x86-64 mnemonics:");
        for (op, cnt) in top.into_iter().take(20) {
            println!("  {:?}: {}", op, cnt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm64_bl_and_pic_veneer_encodings_are_exact() {
        assert_eq!(encode_arm64_bl(0), Some(0x9400_0000));
        assert_eq!(encode_arm64_bl(4), Some(0x9400_0001));
        assert_eq!(encode_arm64_bl(-4), Some(0x97FF_FFFF));
        assert_eq!(encode_arm64_bl(0x07FF_FFFC), Some(0x95FF_FFFF));
        assert_eq!(encode_arm64_bl(-0x0800_0000), Some(0x9600_0000));
        assert_eq!(encode_arm64_bl(0x0800_0000), None);
        assert_eq!(encode_arm64_bl(-0x0800_0004), None);
        assert_eq!(encode_arm64_bl(2), None);

        let mut buf = vec![0u8; 0x2000];
        let v_off = emit_arm64_pic_veneer(&mut buf, 0x0900_0124);
        assert_eq!(v_off, 0x2000);
        assert_eq!(buf.len(), 0x200C);
        let w0 = u32::from_le_bytes(buf[0x2000..0x2004].try_into().unwrap());
        let w1 = u32::from_le_bytes(buf[0x2004..0x2008].try_into().unwrap());
        let w2 = u32::from_le_bytes(buf[0x2008..0x200C].try_into().unwrap());
        // page_delta = (0x09000 - 0x2) = 0x8FFE -> immlo=2, immhi=0x23FF
        assert_eq!(w0, 0x9000_0000 | (2 << 29) | (0x23FF << 5) | 16);
        // add x16, x16, #0x124
        assert_eq!(w1, 0x9100_0000 | (0x124 << 10) | (16 << 5) | 16);
        // br x16
        assert_eq!(w2, 0xD61F_0200);
    }
}
