use pe_loader::{build_relocated_image_for_base, deterministic_base_for_module, ParsedPe64};
use sha2::{Digest, Sha256};
fn main() {
    let root = std::env::args_os().nth(1).expect("game root");
    let out = std::path::Path::new("out/world-v7");
    std::fs::create_dir_all(out).unwrap();
    for file in ["GameAssembly.dll", "UnityPlayer.dll"] {
        let p = ParsedPe64::from_file(std::path::Path::new(&root).join(file)).unwrap();
        let base = deterministic_base_for_module(file);
        let b = build_relocated_image_for_base(&p, base);
        let hash = |v: &[u8]| {
            Sha256::digest(v)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        println!(
            "{} {base:x} {} {} {}",
            file,
            b.len(),
            hash(&p.raw_bytes),
            hash(&b)
        );
        std::fs::write(out.join(format!("{file}.img")), b).unwrap();
    }
}
