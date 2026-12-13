use std::fs;
use std::path::PathBuf;

/// Clean-room Steamworks HLE for ZERO PARADES: Director's Cut (AppId 2863680).
/// Keeps saves isolated under `<save_dir>/steam_saves` and satisfies Facepunch.Steamworks / SteamAPI calls.
pub struct SteamHle {
    pub app_id: u32,
    pub steam_id: u64,
    pub language: String,
    pub persona_name: String,
    pub remote_storage_dir: PathBuf,
    pub initialized: bool,
}

impl SteamHle {
    pub fn new(save_dir: &PathBuf, language: &str) -> Self {
        let remote_storage_dir = save_dir.join("steam_saves");
        let _ = fs::create_dir_all(&remote_storage_dir);
        Self {
            app_id: 2863680,
            steam_id: 76561198000001638,
            language: language.to_string(),
            persona_name: "PocoX8Player".to_string(),
            remote_storage_dir,
            initialized: false,
        }
    }

    pub fn init(&mut self) -> bool {
        self.initialized = true;
        true
    }

    pub fn file_write(&self, name: &str, data: &[u8]) -> bool {
        let safe = name.replace('\\', "/");
        let target = self.remote_storage_dir.join(safe.trim_start_matches('/'));
        if let Some(p) = target.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(target, data).is_ok()
    }

    pub fn file_read(&self, name: &str) -> Option<Vec<u8>> {
        let safe = name.replace('\\', "/");
        let target = self.remote_storage_dir.join(safe.trim_start_matches('/'));
        fs::read(target).ok()
    }

    pub fn file_exists(&self, name: &str) -> bool {
        let safe = name.replace('\\', "/");
        self.remote_storage_dir.join(safe.trim_start_matches('/')).is_file()
    }
}
