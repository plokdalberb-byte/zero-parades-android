// Export only module-relative entry points for the next desktop AOT run.
// The private native code cache stays in the app sandbox.
use super::ModuleGraph;
use std::io::{BufWriter, Write};
use std::path::Path;
pub struct Profile {
    file: BufWriter<std::fs::File>,
    ranges: Vec<(String, u64, u64)>,
}
impl Profile {
    pub fn create(save: &Path, modules: &ModuleGraph) -> Option<Self> {
        let file = std::fs::File::create(save.parent()?.join("world-aot-v5.txt")).ok()?;
        let ranges = modules
            .modules
            .iter()
            .filter(|m| {
                ["GameAssembly.dll", "UnityPlayer.dll"]
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&m.parsed.module_name))
            })
            .map(|m| {
                (
                    m.parsed.module_name.clone(),
                    m.loaded_base,
                    m.memory.len() as u64,
                )
            })
            .collect();
        Some(Self {
            file: BufWriter::new(file),
            ranges,
        })
    }
    pub fn record(&mut self, va: u64) {
        for (name, base, len) in &self.ranges {
            let rva = va.wrapping_sub(*base);
            if rva < *len {
                let _ = writeln!(self.file, "{name} {rva:x}");
                break;
            }
        }
    }
    pub fn flush(&mut self) {
        let _ = self.file.flush();
    }
}
