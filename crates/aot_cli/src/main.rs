use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use iced_x86::Mnemonic;
use pe_loader::ParsedPe64;
use rayon::prelude::*;
use rejit_x64::{AotBundle, AotFuncRecord, AotModuleBundle, TargetArch, Translator};

/// GameAssembly.dll RVAs intercepted by zpruntime hooks — never inline these during AOT.
const GAME_ASSEMBLY_EXCLUDED_RVAS: &[u32] = &[
    0x6E04B0, 0x6E0740, 0x72F020, 0x74F000, 0x751B50, 0x761C50, 0xABD250, 0xAD39C0, 0xAD3A20,
    0xAD3D70, 0xAD41B0, 0xAD4760, 0xAD4FA0, 0xAD5060, 0xAD6F20, 0xADD000, 0xADE120, 0xADFD40,
    0xBA51A0, 0xFB2E80, 0xFB30F0, 0xFB3500, 0xFB3F10, 0xFB40B0, 0xFB40F0, 0xFB43A0, 0x28D2D40,
    0x408AB70, 0x40AE9B0, 0x412CE20, 0x485C920,
];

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

    let mut profiles = HashSet::new();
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
                        profiles.insert((
                            name.to_ascii_lowercase(),
                            u32::from_str_radix(rva, 16).expect("profile RVA"),
                        ));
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
    let global_unsupported: Mutex<HashMap<Mnemonic, usize>> = Mutex::new(HashMap::new());
    let mut grand_total_funcs = 0usize;
    let mut grand_compiled = 0usize;
    let mut grand_clean = 0usize;
    let mut grand_total_insns = 0usize;
    let mut grand_unsup_insns = 0usize;
    let mut grand_inlined = 0usize;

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
        let hot: std::collections::HashSet<u32> = profiles
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(mod_file))
            .map(|(_, rva)| *rva)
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
                if i < limit || hot.contains(&f.0) {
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
        for &rva in &hot {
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

        let results: Vec<_> = funcs_slice
            .par_iter()
            .filter_map(|&(begin_rva, end_rva)| {
                let start = begin_rva as usize;
                let end = end_rva as usize;
                if end <= start || end > relocated_img.len() {
                    return None;
                }
                let bytes = &relocated_img[start..end];
                let guest_va = expected_base.wrapping_add(begin_rva as u64);
                let compiled = if inline_leaves {
                    translator.compile_function_with_inliner(guest_va, bytes, |target_va| {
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
                        let stop = (s + 128).min(limit);
                        (stop > s).then_some(Cow::Borrowed(&relocated_img[s..stop]))
                    })
                } else {
                    translator.compile_function(guest_va, bytes)
                };
                match compiled {
                    Ok(cf) => Some((begin_rva, cf)),
                    Err(_) => None,
                }
            })
            .collect();

        let mut mod_clean = 0usize;
        let mut mod_insns = 0usize;
        let mut mod_unsup = 0usize;
        let mut mod_inlined = 0usize;
        let mut aot_recs = Vec::with_capacity(results.len());
        {
            let mut umap = global_unsupported.lock().unwrap();
            for (rva, cf) in results {
                mod_insns += cf.instruction_count;
                mod_inlined += cf.inlined_calls;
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

        aot_recs.sort_by_key(|r| (!hot.contains(&r.guest_rva), r.guest_rva));
        if !hot.is_empty() {
            println!(
                "{} priority functions in {}",
                aot_recs
                    .iter()
                    .filter(|r| hot.contains(&r.guest_rva))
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
            "  {:<26} funcs={:>6}/{:<6} (merged {}<-{} pdata) clean={:>6} inlined={:>5} insn_cov={:>6.2}% arm64={:>7.2} MiB ({:.2}s)",
            mod_file,
            aot_recs.len(),
            funcs_slice.len(),
            merged_ranges.len(),
            total_raw_pdata,
            mod_clean,
            mod_inlined,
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

        module_bundles.push(AotModuleBundle {
            module_name: mod_file.to_string(),
            content_hash: pe.content_hash,
            expected_base,
            image_size: pe.size_of_image,
            functions: aot_recs,
        });
    }

    let bundle = AotBundle {
        arch: translator.arch_name(),
        modules: module_bundles,
    };
    if let Some(ref hot_dir) = emit_hot_dir {
        std::fs::create_dir_all(hot_dir).expect("mkdir hot_dir");
        let total_records: usize = bundle.modules.iter().map(|m| m.functions.len()).sum();
        let mut idx_buf = Vec::with_capacity(16 + bundle.modules.len() * 96 + total_records * 16);
        let mut code_buf = Vec::with_capacity(bundle.total_code_bytes());
        idx_buf.extend_from_slice(b"ZPHOT001");
        idx_buf.extend_from_slice(&(bundle.modules.len() as u32).to_le_bytes());
        idx_buf.extend_from_slice(&(total_records as u32).to_le_bytes());

        let mut sorted_mods: Vec<(&AotModuleBundle, Vec<&AotFuncRecord>)> = Vec::with_capacity(bundle.modules.len());
        let mut rec_cursor = 0u32;
        for m in &bundle.modules {
            let mut recs: Vec<&AotFuncRecord> = m.functions.iter().collect();
            recs.sort_by_key(|r| r.guest_rva);
            let mut name_field = [0u8; 64];
            let nb = m.module_name.as_bytes();
            let nlen = nb.len().min(63);
            name_field[..nlen].copy_from_slice(&nb[..nlen]);
            idx_buf.extend_from_slice(&name_field);
            idx_buf.extend_from_slice(&m.content_hash.to_le_bytes());
            idx_buf.extend_from_slice(&m.expected_base.to_le_bytes());
            idx_buf.extend_from_slice(&m.image_size.to_le_bytes());
            idx_buf.extend_from_slice(&rec_cursor.to_le_bytes());
            idx_buf.extend_from_slice(&(recs.len() as u32).to_le_bytes());
            idx_buf.extend_from_slice(&0u32.to_le_bytes());
            rec_cursor += recs.len() as u32;
            sorted_mods.push((m, recs));
        }
        for (_, recs) in sorted_mods {
            for r in recs {
                while (code_buf.len() & 3) != 0 {
                    code_buf.push(0);
                }
                let code_off = code_buf.len() as u64;
                code_buf.extend_from_slice(&r.code);
                idx_buf.extend_from_slice(&r.guest_rva.to_le_bytes());
                idx_buf.extend_from_slice(&(r.code.len() as u32).to_le_bytes());
                idx_buf.extend_from_slice(&code_off.to_le_bytes());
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
            "Emitted clean RO hot-so inputs -> {} (index={:.2} MiB, code={:.2} MiB, {} funcs)",
            hot_dir.display(),
            idx_buf.len() as f64 / 1048576.0,
            code_buf.len() as f64 / 1048576.0,
            total_records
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
        "\nTOTAL: compiled {}/{} functions ({} 100%-clean, {} leaf calls inlined), instruction coverage {:.2}% ({} insns, {} fallback), bundle {:.2} MiB -> {} in {:.2}s",
        grand_compiled,
        grand_total_funcs,
        grand_clean,
        grand_inlined,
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
