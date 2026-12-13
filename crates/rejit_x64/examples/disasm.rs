use std::env;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use pe_loader::ParsedPe64;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: disasm <pe_path> <rva_hex> [extra_rva_hex...]");
        std::process::exit(1);
    }
    let pe = ParsedPe64::from_file(&args[1]).expect("parse PE");
    let mut rfs = pe.runtime_functions.clone();
    rfs.sort_by_key(|r| r.begin_rva);

    let mut fmt = IntelFormatter::new();
    for rva_str in &args[2..] {
        let rva = u32::from_str_radix(rva_str.trim_start_matches("0x"), 16).expect("hex rva");
        let idx = rfs.partition_point(|rf| rf.begin_rva <= rva);
        let (begin, end) = if idx > 0 && rva < rfs[idx - 1].end_rva && (rfs[idx - 1].end_rva - rfs[idx - 1].begin_rva) <= 0x20000 {
            let rf = rfs[idx - 1];
            println!("=== {} RVA 0x{:X} inside .pdata [0x{:X}..0x{:X}) (len={}) ===",
                pe.module_name, rva, rf.begin_rva, rf.end_rva, rf.end_rva - rf.begin_rva);
            (rf.begin_rva, rf.end_rva)
        } else {
            println!("=== {} RVA 0x{:X} (raw window 0x180 bytes) ===", pe.module_name, rva);
            (rva.saturating_sub(0x40), rva + 0x140)
        };
        if let Some(bytes) = pe.slice_rva(begin, end) {
            let mut dec = Decoder::with_ip(64, bytes, begin as u64, DecoderOptions::NONE);
            let mut out = String::new();
            while dec.can_decode() {
                let ins = dec.decode();
                out.clear();
                fmt.format(&ins, &mut out);
                let mark = if ins.ip() <= rva as u64 && rva as u64 <= ins.next_ip() { " <<<" } else { "" };
                println!("  +0x{:08X}: {:44} ; {:?}{}", ins.ip(), out, ins.mnemonic(), mark);
            }
        }
    }
}
