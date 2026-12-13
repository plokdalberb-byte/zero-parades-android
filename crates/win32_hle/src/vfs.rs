use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};

pub const INVALID_HANDLE_VALUE: u64 = u64::MAX;

pub struct DirectoryScan {
    entries: Vec<PathBuf>,
    next_entry: usize,
}

#[derive(Default)]
pub struct ReadCounters {
    calls: AtomicU64,
    bytes: AtomicU64,
    repeats: AtomicU64,
    time_ns: AtomicU64,
    max_ns: AtomicU64,
}

impl ReadCounters {
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        let take = |c: &AtomicU64| c.swap(0, Ordering::Relaxed);
        (take(&self.calls), take(&self.bytes), take(&self.repeats),
            take(&self.time_ns) / 1000, take(&self.max_ns) / 1000)
    }
}

pub struct AssetCursor {
    file_id: u32,
    offset: u64,
    kind: usize,
    // Bounded direct-mapped history per open handle, no asset bytes retained.
    recent: Box<[(u64, usize); 64]>,
}

pub enum VfsHandle {
    File {
        file: File,
        path: PathBuf,
        directory_scan: Option<DirectoryScan>,
        asset: Option<AssetCursor>,
        /// When overwriting an existing real `autosave-*.png`, writes go to a temp file and
        /// only replace the destination on close if the new PNG is a full screenshot (`>= 1024 B`).
        staged_replace: Option<(PathBuf, PathBuf)>,
    },
    FileMapping {
        file_len: usize,
        path: Option<PathBuf>,
        anon: Option<Vec<u8>>,
    },
    FindDir {
        entries: Vec<PathBuf>,
        index: usize,
    },
}

enum MappedView {
    #[cfg(unix)]
    Mmap { ptr: *mut libc::c_void, len: usize },
    Owned(#[allow(dead_code)] Vec<u8>),
}

unsafe impl Send for MappedView {}
unsafe impl Sync for MappedView {}

impl Drop for MappedView {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let MappedView::Mmap { ptr, len } = *self {
            if !ptr.is_null() && len > 0 {
                unsafe { libc::munmap(ptr, len) };
            }
        }
    }
}

/// Maps Windows game/user paths (`C:\Game\...`, `C:\Users\...`, relative paths) to Android paths
/// with case-insensitive path segment resolution for ext4/f2fs filesystems.
pub struct VirtualFs {
    pub game_dir: PathBuf,
    pub save_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub reads: [ReadCounters; 2],
    pub on_bundle: Option<Arc<dyn Fn(u32,u64,u64,u64)+Send+Sync>>,
    pub on_vtc_range:Option<Arc<dyn Fn(u32,u64,usize)+Send+Sync>>,
    pub on_vtc: Option<Arc<dyn Fn(&[u8]) + Send + Sync>>,
    world: HashMap<String, PathBuf>,
    boot_override: Option<PathBuf>,
    next_handle: AtomicU64,
    handles: RwLock<HashMap<u64, Arc<Mutex<VfsHandle>>>>,
    mapped_views: Mutex<HashMap<u64, MappedView>>,
    /// Cache of case-insensitively resolved existing paths inside the read-only `game_dir`
    /// (eliminates repeated per-segment `stat()`/`readdir()` syscalls on `.bank`/`.assets`/`.vtc2`).
    resolved_paths: RwLock<HashMap<String, PathBuf>>,
}

/// Decides whether to drop Linux page-cache pages after reading an asset slice.
/// - Always keeps the first 64 KiB (UnityFS headers / block tables) resident.
/// - Always evicts `.vtc2` one-shot tile streams (`kind == 0`).
/// - Keeps repeated `.bundle` reads and small `< 128 KiB` `.bundle` chunks warm so
///   animation/mesh re-reads avoid disk thrashing while huge one-shot payloads still drop.
#[cfg(any(unix, test))]
#[inline]
fn should_evict_asset_read(kind: usize, start_off: u64, n: usize, repeated: bool) -> bool {
    if n == 0 || start_off < 65536 {
        return false;
    }
    if kind == 0 {
        return true;
    }
    !repeated && n >= 131_072
}

#[inline]
fn is_recent_asset_hit(recent: &[(u64, usize); 64], start_off: u64, len: usize) -> bool {
    let end = start_off.saturating_add(len as u64);
    recent.iter().any(|&(off, rlen)| {
        if off == u64::MAX || rlen == 0 {
            return false;
        }
        let rend = off.saturating_add(rlen as u64);
        start_off < rend && off < end
    })
}

impl VirtualFs {
    pub fn new(game_dir: PathBuf, save_dir: PathBuf, temp_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&save_dir);
        let _ = fs::create_dir_all(&temp_dir);
        Self {
            game_dir,
            save_dir,
            temp_dir,
            reads: Default::default(),
            on_bundle:None,
            on_vtc: None, on_vtc_range:None,
            world: HashMap::new(),
            boot_override: None,
            next_handle: AtomicU64::new(0x1000),
            handles: RwLock::new(HashMap::new()),
            mapped_views: Mutex::new(HashMap::new()),
            resolved_paths: RwLock::new(HashMap::new()),
        }
    }

    /// Override only the guest's boot.config. Leave the PC cache untouched.
    pub fn compact_boot_config(&mut self) -> io::Result<()> {
        let original = fs::read_to_string(self.game_dir.join("ZeroParades_Data/boot.config"))?;
        const OVERRIDES: &[(&str, &str)] = &[
            ("memorysetup-main-allocator-block-size=", "4194304"),
            ("memorysetup-thread-allocator-block-size=", "4194304"),
            ("memorysetup-gfx-main-allocator-block-size=", "4194304"),
            ("memorysetup-gfx-thread-allocator-block-size=", "4194304"),
            ("memorysetup-job-temp-allocator-block-size=", "1048576"),
            ("memorysetup-job-temp-allocator-block-size-background=", "262144"),
            ("memorysetup-job-temp-allocator-reduction-small-platforms=", "262144"),
            ("memorysetup-temp-allocator-size-main=", "4194304"),
            ("memorysetup-temp-allocator-size-gfx=", "4194304"),
            ("memorysetup-temp-allocator-size-job-worker=", "262144"),
            ("memorysetup-temp-allocator-size-background-worker=", "65536"),
            ("memorysetup-temp-allocator-size-preload-manager=", "262144"),
            ("memorysetup-temp-allocator-size-audio-worker=", "65536"),
            ("memorysetup-temp-allocator-size-nav-mesh-worker=", "65536"),
            ("memorysetup-cache-allocator-block-size=", "1048576"),
            ("memorysetup-typetree-allocator-block-size=", "1048576"),
            ("memorysetup-bucket-allocator-block-size=", "2097152"),
            ("memorysetup-bucket-allocator-block-count=", "4"),
            ("gc-helper-count=", "2"),
            ("job-system-wait-spin-time-ns=", "1000"),
            ("async-pso-job-count=", "1"),
        ];
        let mut config = String::new();
        for line in original.lines() {
            if !OVERRIDES.iter().any(|(key, _)| line.starts_with(key)) {
                config.push_str(line);
                config.push('\n');
            }
        }
        for (key, val) in OVERRIDES {
            config.push_str(key);
            config.push_str(val);
            config.push('\n');
        }
        let path = self.temp_dir.join("unity-mobile-boot.config");
        fs::write(&path, config)?;
        self.boot_override = Some(path);
        Ok(())
    }

    #[inline]
    fn alloc_handle(&self) -> u64 {
        self.next_handle.fetch_add(4, Ordering::Relaxed)
    }

    #[inline]
    fn get_handle(&self, handle: u64) -> Option<Arc<Mutex<VfsHandle>>> {
        self.handles.read().get(&handle).cloned()
    }

    /// Called only after checking the exact GameAssembly build and Java patch manifest.
    pub fn mount_world(&mut self, root: &std::path::Path, mode: u32) -> bool {
        let group = match mode {1 => "mobile", 2 => "performance", 3 => "contact", 4 => "characters", _ => return false};
        let mut files = HashMap::new();
        for dir in [if mode>=3 {"base"} else {"common"}, group] {
            let Ok(entries) = fs::read_dir(root.join(dir)) else { return false; };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let Some(id) = name.strip_suffix(".bundle") else {continue};
                if id.len() != 32 || !id.bytes().all(|v| v.is_ascii_hexdigit()) { continue; }
                if !entry.path().is_file() || !entry.path().with_extension("bundle.ok").is_file() {
                    return false;
                }
                files.insert(name, entry.path());
            }
        }
        if files.len() != 10 {return false;}
        self.world = files;
        true
    }


    /// The installer hashes original, Turbo parent and output, then commits the receipt last.
    pub fn mount_animations(&mut self,root:&std::path::Path)->bool{
        const MANIFEST:&str=include_str!("world7.txt");
        if self.world.len()!=10 || fs::read_to_string(root.join("verified.txt")).as_deref().ok()!=Some(MANIFEST){return false}
        let mut next=self.world.clone();
        for row in MANIFEST.lines(){
            let v:Vec<_>=row.split_whitespace().collect();
            if v.len()!=6{return false}
            let path=root.join(v[0]);
            let orig=self.game_dir.join("ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64").join(v[0]);
            if orig.metadata().ok().map(|m|m.len())!=v[1].parse().ok()
                ||path.metadata().ok().map(|m|m.len())!=v[3].parse().ok()
                ||fs::read_to_string(path.with_extension("bundle.ok")).as_deref().ok()!=Some(v[4]){return false}
            if v[5]!=v[2] && next.get(v[0]).and_then(|p|fs::read_to_string(p.with_extension("bundle.ok")).ok()).as_deref()!=Some(v[5]){return false}
            next.insert(v[0].to_owned(),path);
        }
        self.world=next;true
    }


    pub fn mount_scenes(&mut self,root:&Path)->bool{
        let ok = self.mount_scene_set(root, include_str!("world8.txt"));
        if ok {
            self.mount_optional_extras(root, include_str!("world8_extras.txt"));
        }
        ok
    }

    /// Mounts the unified on-device `world-turbo/` directory (zero duplicate scene copies:
    /// 6 small v6 bundles + 10 pure v7 anim bundles + 4 fused v6->v7->v8 scenes + optional FELD).
    /// Returns `(mounted_v6, mounted_v7, mounted_v8)`.
    pub fn mount_turbo_unified(&mut self, root: &Path, mode: u32) -> (bool, bool, bool) {
        let choice = match mode {
            3 => "contact",
            4 => "characters",
            _ => return (false, false, false),
        };
        let receipt = fs::read_to_string(root.join("verified.txt")).ok();
        let is_v9 = receipt.as_deref() == Some("ZPTURBO-UNIFIED-V9-1\n");
        let is_v8 = receipt.as_deref() == Some("ZPTURBO-UNIFIED-V8-1\n");
        if !is_v9 && !is_v8 {
            return (false, false, false);
        }
        let aa = self
            .game_dir
            .join("ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64");
        let w8_manifest = include_str!("world8.txt");
        let scene_names: Vec<&str> = w8_manifest
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        if scene_names.len() != 4 {
            return (false, false, false);
        }

        let mut next = HashMap::new();

        // 1. 6 small v6 bundles (5 base + 1 shadow choice)
        for row in include_str!("turbo.txt").lines() {
            let v: Vec<_> = row.split_whitespace().collect();
            if v.len() != 6 || (v[0] != "base" && v[0] != choice) {
                continue;
            }
            if scene_names.contains(&v[1]) {
                continue;
            }
            let (Ok(orig_sz), Ok(out_sz)) = (v[2].parse::<u64>(), v[4].parse::<u64>()) else {
                return (false, false, false);
            };
            let path = root.join(v[0]).join(v[1]);
            if aa.join(v[1]).metadata().ok().map(|m| m.len()) != Some(orig_sz)
                || path.metadata().ok().map(|m| m.len()) != Some(out_sz)
                || fs::read_to_string(path.with_extension("bundle.ok"))
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    != Some(v[5])
            {
                return (false, false, false);
            }
            next.insert(v[1].to_owned(), path);
        }

        // 2. 10 pure v7 animation bundles
        for row in include_str!("world7.txt").lines() {
            let v: Vec<_> = row.split_whitespace().collect();
            if v.len() != 6 {
                return (false, false, false);
            }
            if scene_names.contains(&v[0]) {
                continue;
            }
            let (Ok(orig_sz), Ok(out_sz)) = (v[1].parse::<u64>(), v[3].parse::<u64>()) else {
                return (false, false, false);
            };
            let path = root.join("anim").join(v[0]);
            if aa.join(v[0]).metadata().ok().map(|m| m.len()) != Some(orig_sz)
                || path.metadata().ok().map(|m| m.len()) != Some(out_sz)
                || fs::read_to_string(path.with_extension("bundle.ok"))
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    != Some(v[4])
            {
                return (false, false, false);
            }
            next.insert(v[0].to_owned(), path);
        }

        // 3. 4 final fused scene bundles (v8 exact or v9 with pre-shrunk 3D textures)
        for row in w8_manifest.lines() {
            let v: Vec<_> = row.split_whitespace().collect();
            if v.len() != 4 {
                return (false, false, false);
            }
            let Ok(out_sz) = v[2].parse::<u64>() else {
                return (false, false, false);
            };
            let path = root.join("scenes").join(v[0]);
            let ok_str = fs::read_to_string(path.with_extension("bundle.ok")).ok();
            let valid = if is_v9 {
                let actual_sz = path.metadata().ok().map(|m| m.len());
                ok_str.as_deref().map(str::trim).is_some_and(|s| {
                    let mut p = s.split(':');
                    matches!(
                        (p.next(), p.next(), p.next(), p.next()),
                        (Some("v9"), Some(sz_s), Some(sha), None)
                            if sz_s.parse::<u64>().ok() == actual_sz
                                && sha.len() == 64
                                && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    )
                })
            } else {
                path.metadata().ok().map(|m| m.len()) == Some(out_sz)
                    && ok_str.as_deref().map(str::trim) == Some(v[3])
            };
            if !valid {
                return (false, false, false);
            }
            next.insert(v[0].to_owned(), path);
        }

        if next.len() != 20 {
            return (false, false, false);
        }
        // 4. V9 pre-shrunk 3D character/world texture bundles (optional verified overlays)
        if is_v9 {
            let tex9_dir = root.join("tex9");
            if let Ok(entries) = fs::read_dir(&tex9_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) != Some("bundle") {
                        continue;
                    }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                        continue;
                    };
                    let Ok(ok_raw) = fs::read_to_string(p.with_extension("bundle.ok")) else {
                        continue;
                    };
                    let mut parts = ok_raw.trim().split(':');
                    let (Some("v9"), Some(orig_s), Some(out_s), Some(sha), None) = (
                        parts.next(),
                        parts.next(),
                        parts.next(),
                        parts.next(),
                        parts.next(),
                    ) else {
                        continue;
                    };
                    let (Ok(orig_sz), Ok(out_sz)) = (orig_s.parse::<u64>(), out_s.parse::<u64>()) else {
                        continue;
                    };
                    if aa.join(&name).metadata().ok().map(|m| m.len()) == Some(orig_sz)
                        && p.metadata().ok().map(|m| m.len()) == Some(out_sz)
                        && sha.len() == 64
                        && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        next.insert(name, p);
                    }
                }
            }
        }
        self.world = next;
        // 5. Optional uncompressed extras (FELD bark bundle)
        self.mount_optional_extras(&root.join("extras"), include_str!("world8_extras.txt"));
        (true, true, true)
    }

    /// Mounts optional verified uncompressed AssetBundles (such as the FELD bark bundle) from
    /// `root` when present and verified against `manifest`, without ever failing the parent overlay.
    fn mount_optional_extras(&mut self, root: &Path, manifest: &str) -> usize {
        let mut mounted = 0;
        for row in manifest.lines() {
            let v: Vec<_> = row.split_whitespace().collect();
            if v.len() != 5 {
                continue;
            }
            let (Ok(orig_size), Ok(new_size)) = (v[1].parse::<u64>(), v[3].parse::<u64>()) else {
                continue;
            };
            let path = root.join(v[0]);
            let orig = self
                .game_dir
                .join("ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64")
                .join(v[0]);
            if orig.metadata().ok().map(|m| m.len()) == Some(orig_size)
                && path.metadata().ok().map(|m| m.len()) == Some(new_size)
                && fs::read_to_string(path.with_extension("bundle.ok")).as_deref().ok()
                    == Some(v[4])
            {
                self.world.insert(v[0].to_ascii_lowercase(), path);
                mounted += 1;
            }
        }
        mounted
    }

    fn mount_scene_set(&mut self,root:&Path,manifest:&str)->bool{
        if fs::read_to_string(root.join("verified.txt")).as_deref().ok()!=Some(manifest){return false}
        let mut next=self.world.clone();
        for row in manifest.lines(){
            let v:Vec<_>=row.split_whitespace().collect();
            if v.len()!=4{return false}
            let Ok(size) = v[2].parse::<u64>() else {return false};
            let path=root.join(v[0]);
            if self.world.get(v[0]).and_then(|p|fs::read_to_string(p.with_extension("bundle.ok")).ok()).as_deref()!=Some(v[1])
                || path.metadata().ok().map(|m|m.len())!=Some(size)
                || fs::read_to_string(path.with_extension("bundle.ok")).as_deref().ok()!=Some(v[3]){return false}
            next.insert(v[0].to_owned(),path);
        }
        self.world=next;true
    }

    /// Translates a Windows path (with `\` separators, drive letters, `\\?\` prefix) into host path.
    pub fn resolve_win_path(&self, win_path: &str) -> PathBuf {
        let trimmed = win_path
            .trim()
            .trim_start_matches(r"\\?\")
            .trim_start_matches(r"\\.\");
        let norm = trimmed.replace('\\', "/");
        let lower = norm.to_ascii_lowercase();

        let owned_rel: String;
        let mut is_game_dir = false;
        let (base, rel): (&PathBuf, &str) = if lower.strip_prefix("c:/game/").is_some() {
            is_game_dir = true;
            (&self.game_dir, &norm[8..])
        } else if lower == "c:/game" {
            return self.game_dir.clone();
        } else if lower.starts_with("c:/users/") || lower.contains("/appdata/") || lower.contains("/locallow/") {
            owned_rel = norm.split('/').skip(3).collect::<Vec<_>>().join("/");
            (&self.save_dir, owned_rel.as_str())
        } else if lower.starts_with("c:/temp/") || lower.starts_with("c:/windows/temp/") {
            let idx = norm.rfind('/').map(|i| i + 1).unwrap_or(0);
            (&self.temp_dir, &norm[idx..])
        } else if norm.starts_with('/') {
            // Already a native Android/Unix path
            return PathBuf::from(norm);
        } else if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
            is_game_dir = true;
            (&self.game_dir, norm[2..].trim_start_matches('/'))
        } else {
            is_game_dir = true;
            (&self.game_dir, norm.trim_start_matches("./"))
        };

        if is_game_dir && rel.eq_ignore_ascii_case("ZeroParades_Data/boot.config") {
            if let Some(path) = &self.boot_override { return path.clone(); }
        }
        if is_game_dir {
            if !self.world.is_empty() && lower.ends_with(".bundle") {
                if let Some((dir, name)) = rel.rsplit_once('/') {
                    if dir.eq_ignore_ascii_case("ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64") {
                        if let Some(file) = self.world.get(&name.to_ascii_lowercase()) {
                            return file.clone();
                        }
                    }
                }
            }
            if let Some(cached) = self.resolved_paths.read().get(&lower) {
                return cached.clone();
            }
            let resolved = resolve_case_insensitive(base, rel);
            if resolved.exists() {
                let mut cache = self.resolved_paths.write();
                if cache.len() < 8192 {
                    cache.insert(lower, resolved.clone());
                }
            }
            resolved
        } else {
            resolve_case_insensitive(base, rel)
        }
    }

    pub fn open_file(&self, win_path: &str, access: u32, creation_disp: u32) -> Result<u64, u32> {
        let host_path = self.resolve_win_path(win_path);
        let want_write = (access & 0x4000_0000) != 0 || (access & 0x1000_0000) != 0;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        if host_path.is_dir() {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
        }
        if want_write {
            opts.write(true);
        }
        match creation_disp {
            1 => {
                // CREATE_NEW
                opts.create_new(true).write(true);
            }
            2 => {
                // CREATE_ALWAYS
                opts.create(true).truncate(true).write(true);
            }
            3 => {
                // OPEN_EXISTING
            }
            4 => {
                // OPEN_ALWAYS
                opts.create(true);
            }
            5 => {
                // TRUNCATE_EXISTING
                opts.truncate(true).write(true);
            }
            _ => {}
        }
        if want_write {
            if let Some(p) = host_path.parent() {
                let _ = fs::create_dir_all(p);
            }
        }
        // Preserve existing real autosave-*.png screenshots when walking auto-saves write tiny
        // placeholder PNGs (< 1024 B): stage into *.png.zpnew and decide on close_handle().
        let mut staged_replace = None;
        let open_path = if want_write && matches!(creation_disp, 2 | 5) {
            let is_autosave_png = host_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| {
                    let l = n.to_ascii_lowercase();
                    l.starts_with("autosave-") && l.ends_with(".png")
                })
                .unwrap_or(false);
            if is_autosave_png
                && host_path.metadata().ok().map(|m| m.len()).unwrap_or(0) > 2048
            {
                let tmp = host_path.with_extension("png.zpnew");
                staged_replace = Some((tmp.clone(), host_path.clone()));
                opts.create(true).truncate(true).write(true);
                tmp
            } else {
                host_path.clone()
            }
        } else {
            host_path.clone()
        };
        let file = opts.open(&open_path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => 2u32,         // ERROR_FILE_NOT_FOUND
            std::io::ErrorKind::PermissionDenied => 5u32, // ERROR_ACCESS_DENIED
            std::io::ErrorKind::AlreadyExists => 183u32,  // ERROR_ALREADY_EXISTS
            _ => 3u32,                                    // ERROR_PATH_NOT_FOUND
        })?;
        let asset = if !want_write && creation_disp == 3 && (host_path.starts_with(&self.game_dir) || self.world.values().any(|p| p == &host_path)) {
            let ext = host_path.extension().and_then(|v| v.to_str()).unwrap_or("");
            ["vtc2", "bundle"].iter().position(|s| ext.eq_ignore_ascii_case(s))
                .map(|kind| AssetCursor { file_id:host_path.file_stem().and_then(|v|v.to_str()).and_then(|s|s.get(..8)).and_then(|s|u32::from_str_radix(s,16).ok()).unwrap_or(0), offset: 0, kind, recent: Box::new([(u64::MAX, 0); 64]) })
        } else { None };
        let h = self.alloc_handle();
        self.handles.write().insert(
            h,
            Arc::new(Mutex::new(VfsHandle::File {
                file,
                path: host_path,
                directory_scan: None,
                asset,
                staged_replace,
            })),
        );
        Ok(h)
    }

    pub fn read_file(&self, handle: u64, dst: &mut [u8]) -> Result<usize, u32> {
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let mut guard = entry.lock();
        match &mut *guard {
            VfsHandle::File { file, asset: Some(cursor), .. } => {
                if cursor.kind==0 && dst.len()>=74 {
                    if let Some(cb)=&self.on_vtc_range {cb(cursor.file_id,cursor.offset,dst.len());}
                }
                let start_off = cursor.offset;
                let start = std::time::Instant::now();
                #[cfg(unix)]
                let read = std::os::unix::fs::FileExt::read_at(file, dst, start_off);
                #[cfg(windows)]
                let read = std::os::windows::fs::FileExt::seek_read(file, dst, start_off);
                let n = read.map_err(|_| 5u32)?;
                let ns = start.elapsed().as_nanos() as u64;
                let slot = (start_off.wrapping_mul(0x9e3779b97f4a7c15) >> 58) as usize;
                let key = (start_off, dst.len());
                let exact_repeat = cursor.recent[slot] == key;
                let overlap_repeat = exact_repeat || (cursor.kind == 1 && is_recent_asset_hit(&cursor.recent, start_off, n));
                // Defer `posix_fadvise` until after `guard` drops (while `entry` keeps `fd` alive)
                // so concurrent operations on the same handle never wait behind page-cache eviction.
                #[cfg(unix)]
                let fadvise_fd = if should_evict_asset_read(cursor.kind, start_off, n, overlap_repeat) {
                    use std::os::unix::io::AsRawFd;
                    Some(file.as_raw_fd())
                } else {
                    None
                };
                #[cfg(not(unix))]
                let _ = overlap_repeat;
                if cursor.kind==1 {if let Some(cb)=&self.on_bundle{cb(cursor.file_id,start_off,n as u64,ns);}}
                let stats = &self.reads[cursor.kind];
                stats.calls.fetch_add(1, Ordering::Relaxed);
                stats.bytes.fetch_add(n as u64, Ordering::Relaxed);
                stats.time_ns.fetch_add(ns, Ordering::Relaxed);
                stats.max_ns.fetch_max(ns, Ordering::Relaxed);
                if exact_repeat {
                    stats.repeats.fetch_add(1, Ordering::Relaxed);
                }
                cursor.recent[slot] = key;
                cursor.offset = start_off + n as u64;
                let vtc = cursor.kind == 0;
                drop(guard);
                #[cfg(unix)]
                if let Some(fd) = fadvise_fd {
                    unsafe {
                        libc::posix_fadvise(
                            fd,
                            start_off as libc::off_t,
                            n as libc::off_t,
                            libc::POSIX_FADV_DONTNEED,
                        );
                    }
                }
                drop(entry);
                if vtc && n >= 74 {
                    if let Some(cb) = &self.on_vtc { cb(&dst[..n]); }
                }
                Ok(n)
            }
            VfsHandle::File { file, .. } => file.read(dst).map_err(|_| 5u32),
            _ => Err(6u32), // ERROR_INVALID_HANDLE
        }
    }

    pub fn write_file(&self, handle: u64, src: &[u8]) -> Result<usize, u32> {
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let mut guard = entry.lock();
        match &mut *guard {
            VfsHandle::File { file, .. } => file.write(src).map_err(|_| 5u32),
            _ => Err(6u32),
        }
    }

    pub fn seek_file(&self, handle: u64, distance: i64, method: u32) -> Result<u64, u32> {
        let pos = match method {
            0 => SeekFrom::Start(distance as u64),
            1 => SeekFrom::Current(distance),
            2 => SeekFrom::End(distance),
            _ => return Err(87u32),
        };
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let mut guard = entry.lock();
        match &mut *guard {
            VfsHandle::File { file, asset: Some(cursor), .. } => {
                let base = match method {
                    0 => 0,
                    1 => cursor.offset,
                    _ => file.metadata().map_err(|_| 5u32)?.len(),
                };
                cursor.offset = base.checked_add_signed(distance).filter(|v| *v <= i64::MAX as u64).ok_or(131u32)?;
                Ok(cursor.offset)
            }
            VfsHandle::File { file, .. } => file.seek(pos).map_err(|_| 5u32),
            _ => Err(6u32),
        }
    }

    pub fn file_size(&self, handle: u64) -> Result<u64, u32> {
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let guard = entry.lock();
        match &*guard {
            VfsHandle::File { file, .. } => file.metadata().map(|m| m.len()).map_err(|_| 5u32),
            _ => Err(6u32),
        }
    }

    pub fn set_end_of_file(&self, handle: u64) -> Result<(), u32> {
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let mut guard = entry.lock();
        match &mut *guard {
            VfsHandle::File { file, .. } => {
                let pos = file.stream_position().map_err(|_| 5u32)?;
                file.set_len(pos).map_err(|_| 5u32)
            }
            _ => Err(6u32),
        }
    }

    pub fn set_file_len(&self, handle: u64, len: u64) -> Result<(), u32> {
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let guard = entry.lock();
        match &*guard {
            VfsHandle::File { file, .. } => file.set_len(len).map_err(|_| 5u32),
            _ => Err(6u32),
        }
    }

    pub fn flush_file(&self, handle: u64) -> Result<(), u32> {
        let entry = self.get_handle(handle).ok_or(6u32)?;
        let mut guard = entry.lock();
        match &mut *guard {
            VfsHandle::File { file, .. } => file.flush().map_err(|_| 5u32),
            _ => Err(6u32),
        }
    }

    pub fn move_file(&self, src_win: &str, dst_win: &str, replace_existing: bool) -> Result<(), u32> {
        let src = self.resolve_win_path(src_win);
        let dst = self.resolve_win_path(dst_win);
        if !src.exists() {
            return Err(2); // ERROR_FILE_NOT_FOUND
        }
        if dst.exists() && !replace_existing {
            return Err(183); // ERROR_ALREADY_EXISTS
        }
        if let Some(p) = dst.parent() {
            let _ = fs::create_dir_all(p);
        }
        if replace_existing && dst.is_file() {
            let _ = fs::remove_file(&dst);
        }
        match fs::rename(&src, &dst) {
            Ok(()) => Ok(()),
            Err(_) => {
                // Cross-filesystem fallback (copy + remove)
                fs::copy(&src, &dst).map_err(|_| 5u32)?;
                let _ = fs::remove_file(&src);
                Ok(())
            }
        }
    }

    pub fn copy_file(&self, src_win: &str, dst_win: &str, fail_if_exists: bool) -> Result<(), u32> {
        let src = self.resolve_win_path(src_win);
        let dst = self.resolve_win_path(dst_win);
        if !src.exists() {
            return Err(2);
        }
        if fail_if_exists && dst.exists() {
            return Err(80); // ERROR_FILE_EXISTS
        }
        if let Some(p) = dst.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::copy(&src, &dst).map(|_| ()).map_err(|_| 5u32)
    }

    pub fn remove_dir(&self, win_path: &str) -> Result<(), u32> {
        let p = self.resolve_win_path(win_path);
        fs::remove_dir(&p).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => 2,
            _ => 145, // ERROR_DIR_NOT_EMPTY
        })
    }

    pub fn delete_file(&self, win_path: &str) -> Result<(), u32> {
        let p = self.resolve_win_path(win_path);
        fs::remove_file(&p).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => 2,
            _ => 5,
        })
    }

    pub fn create_file_mapping(&self, file_handle: u64, max_size: usize) -> Result<u64, u32> {
        let entry = if file_handle == INVALID_HANDLE_VALUE {
            let sz = max_size.max(4096);
            VfsHandle::FileMapping {
                file_len: sz,
                path: None,
                anon: Some(vec![0u8; sz]),
            }
        } else {
            let entry = self.get_handle(file_handle).ok_or(6u32)?;
            let (p, flen) = {
                let guard = entry.lock();
                match &*guard {
                    VfsHandle::File { file, path, .. } => {
                        let len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
                        (path.clone(), len)
                    }
                    _ => return Err(6u32),
                }
            };
            let final_len = if max_size > 0 { max_size } else { flen.max(4096) };
            VfsHandle::FileMapping {
                file_len: final_len,
                path: Some(p),
                anon: None,
            }
        };
        let h = self.alloc_handle();
        self.handles.write().insert(h, Arc::new(Mutex::new(entry)));
        Ok(h)
    }

    pub fn map_view_of_file(&self, mapping_handle: u64, offset: usize, len: usize) -> Result<u64, u32> {
        let (path_opt, file_len, anon_slice) = {
            let entry = self.get_handle(mapping_handle).ok_or(6u32)?;
            let guard = entry.lock();
            match &*guard {
                VfsHandle::FileMapping { file_len, path, anon } => {
                    let end = if len == 0 { *file_len } else { (offset + len).min(*file_len) };
                    if offset > *file_len {
                        return Err(87u32);
                    }
                    let slice = anon.as_ref().map(|v| v[offset..end.min(v.len())].to_vec());
                    (path.clone(), end - offset, slice)
                }
                _ => return Err(6u32),
            }
        };

        if let Some(buf) = anon_slice {
            let ptr = buf.as_ptr() as u64;
            self.mapped_views.lock().insert(ptr, MappedView::Owned(buf));
            return Ok(ptr);
        }

        let Some(path) = path_opt else {
            return Err(6u32);
        };
        let map_len = file_len.max(4096);

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let f = File::open(&path).map_err(|_| 5u32)?;
            let ptr = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE,
                    f.as_raw_fd(),
                    offset as libc::off_t,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(8u32);
            }
            let addr = ptr as u64;
            self.mapped_views.lock().insert(addr, MappedView::Mmap { ptr, len: map_len });
            return Ok(addr);
        }

        #[cfg(not(unix))]
        {
            let mut f = File::open(&path).map_err(|_| 5u32)?;
            f.seek(SeekFrom::Start(offset as u64)).map_err(|_| 5u32)?;
            let mut buf = vec![0u8; map_len];
            let _ = f.read(&mut buf);
            let addr = buf.as_ptr() as u64;
            self.mapped_views.lock().insert(addr, MappedView::Owned(buf));
            Ok(addr)
        }
    }

    pub fn unmap_view_of_file(&self, ptr: u64) -> bool {
        self.mapped_views.lock().remove(&ptr).is_some()
    }

    pub fn file_attributes(&self, win_path: &str) -> u32 {
        let p = self.resolve_win_path(win_path);
        match fs::metadata(&p) {
            Ok(m) => {
                if m.is_dir() {
                    0x10 // FILE_ATTRIBUTE_DIRECTORY
                } else {
                    0x80 // FILE_ATTRIBUTE_NORMAL
                }
            }
            Err(_) => u32::MAX, // INVALID_FILE_ATTRIBUTES
        }
    }

    pub fn find_first(&self, win_pattern: &str) -> Result<(u64, PathBuf), u32> {
        let norm = win_pattern.replace('\\', "/");
        let (dir_part, glob_part) = match norm.rfind('/') {
            Some(i) => (&norm[..i], &norm[i + 1..]),
            None => (".", norm.as_str()),
        };
        let host_dir = self.resolve_win_path(dir_part);
        let entries = directory_entries(&host_dir, Some(glob_part)).map_err(|_| 2u32)?;
        if entries.is_empty() {
            return Err(2u32);
        }
        let first = entries[0].clone();
        let h = self.alloc_handle();
        self.handles
            .write()
            .insert(h, Arc::new(Mutex::new(VfsHandle::FindDir { entries, index: 1 })));
        Ok((h, first))
    }

    pub fn find_next(&self, handle: u64) -> Option<PathBuf> {
        let entry = self.get_handle(handle)?;
        let mut guard = entry.lock();
        if let VfsHandle::FindDir { entries, index } = &mut *guard {
            if *index < entries.len() {
                let p = entries[*index].clone();
                *index += 1;
                return Some(p);
            }
        }
        None
    }

    pub fn query_full_directory_information(
        &self,
        handle: u64,
        output: &mut [u8],
        filter: Option<&str>,
        single_entry: bool,
        restart: bool,
    ) -> Result<usize, u32> {
        const HEADER_LEN: usize = 68;
        const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
        const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
        let entry = self.get_handle(handle).ok_or(0xC000_0008u32)?;
        let mut guard = entry.lock();
        let VfsHandle::File { path, directory_scan, .. } = &mut *guard else {
            return Err(0xC000_0008); // STATUS_INVALID_HANDLE
        };
        let first_query = directory_scan.is_none();
        if first_query {
            let entries = directory_entries(path, filter).map_err(|err| match err.kind() {
                io::ErrorKind::NotADirectory => 0xC000_0103u32, // STATUS_NOT_A_DIRECTORY
                io::ErrorKind::PermissionDenied => 0xC000_0022u32, // STATUS_ACCESS_DENIED
                _ => 0xC000_000Fu32, // STATUS_NO_SUCH_FILE
            })?;
            *directory_scan = Some(DirectoryScan { entries, next_entry: 0 });
        }
        let scan = directory_scan.as_mut().unwrap();
        if restart {
            scan.next_entry = 0;
        }

        let mut written = 0usize;
        let mut previous = None;
        while let Some(path) = scan.entries.get(scan.next_entry) {
            let Ok(metadata) = fs::metadata(path) else {
                scan.next_entry += 1;
                continue;
            };
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let name_len = name.encode_utf16().count() * 2;
            let start = (written + 7) & !7;
            let end = start + HEADER_LEN + name_len;
            if end > output.len() {
                if written == 0 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                break;
            }
            output[written..end].fill(0);
            if let Some(prev) = previous {
                output[prev..prev + 4].copy_from_slice(&((start - prev) as u32).to_le_bytes());
            }
            let entry = &mut output[start..end];
            entry[8..16].copy_from_slice(&filetime(metadata.created()).to_le_bytes());
            entry[16..24].copy_from_slice(&filetime(metadata.accessed()).to_le_bytes());
            entry[24..32].copy_from_slice(&filetime(metadata.modified()).to_le_bytes());
            let (file_size, attributes) = if metadata.is_dir() {
                (0, 0x10u32) // FILE_ATTRIBUTE_DIRECTORY
            } else {
                (metadata.len(), 0x80u32) // FILE_ATTRIBUTE_NORMAL
            };
            entry[40..48].copy_from_slice(&file_size.to_le_bytes());
            entry[48..56].copy_from_slice(&((file_size + 4095) & !4095).to_le_bytes());
            entry[56..60].copy_from_slice(&attributes.to_le_bytes());
            entry[60..64].copy_from_slice(&(name_len as u32).to_le_bytes());
            for (dest, unit) in entry[HEADER_LEN..].chunks_exact_mut(2).zip(name.encode_utf16()) {
                dest.copy_from_slice(&unit.to_le_bytes());
            }
            scan.next_entry += 1;
            previous = Some(start);
            written = end;
            if single_entry {
                break;
            }
        }
        if written != 0 {
            Ok(written)
        } else if first_query && filter.is_some() {
            Err(0xC000_000F) // STATUS_NO_SUCH_FILE
        } else {
            Err(STATUS_NO_MORE_FILES)
        }
    }

    pub fn close_handle(&self, handle: u64) -> bool {
        let Some(entry) = self.handles.write().remove(&handle) else {
            return false;
        };
        let staged = {
            let mut guard = entry.lock();
            if let VfsHandle::File {
                file,
                path,
                asset,
                staged_replace,
                ..
            } = &mut *guard
            {
                let _ = file.flush();
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let drop_cache = match asset.as_ref() {
                        Some(cur) if cur.kind == 1 => file
                            .metadata()
                            .ok()
                            .map_or(true, |m| m.len() >= 8 * 1024 * 1024),
                        Some(_) => true,
                        None => path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| {
                                e.eq_ignore_ascii_case("ress")
                                    || e.eq_ignore_ascii_case("resource")
                                    || e.eq_ignore_ascii_case("assets")
                                    || e.eq_ignore_ascii_case("bank")
                            }),
                    };
                    if drop_cache {
                        unsafe {
                            libc::posix_fadvise(
                                file.as_raw_fd(),
                                0,
                                0,
                                libc::POSIX_FADV_DONTNEED,
                            );
                        }
                    }
                }
                #[cfg(not(unix))]
                let _ = (path, asset);
                staged_replace.take()
            } else {
                None
            }
        };
        drop(entry);
        if let Some((tmp, dst)) = staged {
            let len = fs::metadata(&tmp).ok().map(|m| m.len()).unwrap_or(0);
            if len >= 1024 {
                if fs::rename(&tmp, &dst).is_err() {
                    let _ = fs::remove_file(&dst);
                    if fs::rename(&tmp, &dst).is_err() {
                        let _ = fs::copy(&tmp, &dst);
                        let _ = fs::remove_file(&tmp);
                    }
                }
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
        true
    }
}

fn directory_entries(dir: &Path, filter: Option<&str>) -> io::Result<Vec<PathBuf>> {
    Ok(fs::read_dir(dir)?
        .flatten()
        .filter(|entry| {
            filter.is_none_or(|pattern| wildcard_match(pattern, &entry.file_name().to_string_lossy()))
        })
        .map(|entry| entry.path())
        .collect())
}

fn filetime(time: io::Result<SystemTime>) -> u64 {
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    match time.map(|time| time.duration_since(UNIX_EPOCH)) {
        Ok(Ok(offset)) => UNIX_EPOCH_FILETIME.saturating_add((offset.as_nanos() / 100) as u64),
        Ok(Err(before_epoch)) => UNIX_EPOCH_FILETIME.saturating_sub((before_epoch.duration().as_nanos() / 100) as u64),
        Err(_) => 0,
    }
}

fn resolve_case_insensitive(base: &Path, rel: &str) -> PathBuf {
    let mut cur = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if seg == ".." {
            cur.pop();
            continue;
        }
        let exact = cur.join(seg);
        if exact.exists() {
            cur = exact;
            continue;
        }
        let seg_lower = seg.to_ascii_lowercase();
        let mut matched = None;
        if let Ok(rd) = fs::read_dir(&cur) {
            for ent in rd.flatten() {
                if ent.file_name().to_string_lossy().to_ascii_lowercase() == seg_lower {
                    matched = Some(ent.path());
                    break;
                }
            }
        }
        cur = matched.unwrap_or(exact);
    }
    cur
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[test]
fn asset_read_seek_and_repeat() {
    let tmp = std::env::temp_dir().join(format!("zp-assets-{}", std::process::id()));
    let vfs = VirtualFs::new(tmp.clone(), tmp.clone(), tmp.clone());
    for (i, name) in ["fixture.vtc2", "fixture.bundle"].iter().enumerate() {
        fs::write(tmp.join(name), b"abcdefgh").unwrap();
        let h = vfs.open_file(name, 0x80000000, 3).unwrap();
        let mut buf = [0; 3];
        assert_eq!(vfs.seek_file(h, 2, 0), Ok(2));
        assert_eq!(vfs.read_file(h, &mut buf), Ok(3));
        assert_eq!(&buf, b"cde");
        assert_eq!(vfs.seek_file(h, -3, 1), Ok(2));
        assert_eq!(vfs.read_file(h, &mut buf), Ok(3));
        assert_eq!(vfs.seek_file(h, -9, 2), Err(131));
        assert_eq!(vfs.seek_file(h, 0, 1), Ok(5));
        assert_eq!(vfs.seek_file(h, -1, 2), Ok(7));
        assert_eq!(vfs.read_file(h, &mut buf), Ok(1));
        assert_eq!(vfs.read_file(h, &mut buf), Ok(0));
        assert_eq!(vfs.reads[i].snapshot().2, 1);
        vfs.close_handle(h);
        fs::remove_file(tmp.join(name)).unwrap();
    }
    fs::remove_dir(tmp).unwrap();
}

#[test]
fn boot_override_is_private_and_idempotent() {
    let tmp = std::env::temp_dir().join(format!("zp-boot-{}", std::process::id()));
    let data = tmp.join("ZeroParades_Data");
    fs::create_dir_all(&data).unwrap();
    let orig = data.join("boot.config");
    let initial = "gfx-threading-mode=6\r\nmemorysetup-main-allocator-block-size=16777216\r\n";
    fs::write(&orig, initial).unwrap();
    let mut vfs = VirtualFs::new(tmp.clone(), tmp.clone(), tmp.clone());
    let guest = r"C:/Game/ZeroParades_Data\boot.config";
    assert_eq!(vfs.resolve_win_path(guest), orig);
    vfs.compact_boot_config().unwrap();
    vfs.compact_boot_config().unwrap();
    let mobile = vfs.resolve_win_path(guest);
    let cfg = fs::read_to_string(&mobile).unwrap();
    assert_eq!(fs::read_to_string(&orig).unwrap(), initial);
    assert!(cfg.starts_with("gfx-threading-mode=6\n"));
    assert_eq!(cfg.matches("=4194304").count(), 6);
    assert!(cfg.contains("job-system-wait-spin-time-ns=1000\n"));
    assert!(cfg.contains("gc-helper-count=2\n"));
    assert!(cfg.contains("async-pso-job-count=1\n"));
    assert!(!cfg.contains("16777216"));
    fs::remove_file(orig).unwrap();
    fs::remove_file(mobile).unwrap();
    fs::remove_dir(data).unwrap();
    fs::remove_dir(tmp).unwrap();
}

#[test]
fn mount_world_requires_complete_set_and_exact_asset_directory() {
    let tmp = std::env::temp_dir().join(format!("zp-world-{}", std::process::id()));
    let mut vfs = VirtualFs::new(tmp.clone(),tmp.clone(),tmp.clone());
    let filename = format!("{:032x}.bundle",9);
    let guest = format!(r"C:\Game\ZeroParades_Data\StreamingAssets\aa\StandaloneWindows64\{filename}");
    for i in 0..10 {
        let dir = tmp.join(if i<2 {"common"} else {"performance"});
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join(format!("{i:032x}.bundle"));
        fs::write(&target, b"ready").unwrap();
        assert!(!vfs.mount_world(&tmp,2));
        fs::write(target.with_extension("bundle.ok"), b"verified").unwrap();
    }
    assert!(!vfs.mount_world(&tmp,0));
    assert!(!vfs.mount_world(&tmp,1));
    assert!(vfs.mount_world(&tmp,2));
    let target=tmp.join("performance").join(&filename);
    assert_eq!(vfs.resolve_win_path(&guest.to_uppercase()),target);
    assert_ne!(vfs.resolve_win_path(&filename),target);
    assert_eq!(fs::read(vfs.resolve_win_path(&guest)).unwrap(),b"ready");
    for i in 0..10 {
        let f=tmp.join(if i<2 {"common"} else {"performance"}).join(format!("{i:032x}.bundle"));
        fs::remove_file(&f).unwrap();
        fs::remove_file(f.with_extension("bundle.ok")).unwrap();
    }
    for dir in ["performance","common",""] {fs::remove_dir(tmp.join(dir)).unwrap();}
}

#[test]
fn scene_overlay_is_all_or_nothing() {
    let root = std::env::temp_dir().join(format!("zp-v8-{}",std::process::id()));
    let parent = root.join("v7");
    let mut vfs=VirtualFs::new(root.clone(),root.clone(),root.clone());
    fs::create_dir_all(&parent).unwrap();
    let receipt="a.bundle parent 1 child\nb.bundle parent 1 child\n";
    fs::write(root.join("verified.txt"),receipt).unwrap();
    for filename in ["a.bundle","b.bundle"] {
        let p=parent.join(filename);
        fs::write(p.with_extension("bundle.ok"),"parent").unwrap();
        vfs.world.insert(filename.into(),p);
        fs::write(root.join(filename),b"x").unwrap();
        fs::write(root.join(filename).with_extension("bundle.ok"),"child").unwrap();
    }
    let old=vfs.world.clone();
    fs::write(root.join("b.bundle.ok"),"bad").unwrap();
    assert!(!vfs.mount_scene_set(&root,receipt));
    assert_eq!(vfs.world,old);
    fs::write(root.join("b.bundle.ok"),"child").unwrap();
    assert!(vfs.mount_scene_set(&root,receipt));
    assert_eq!(vfs.world["a.bundle"],root.join("a.bundle"));
    for filename in ["a.bundle","b.bundle"] {
        fs::remove_file(root.join(filename)).unwrap();
        fs::remove_file(root.join(filename).with_extension("bundle.ok")).unwrap();
        fs::remove_file(parent.join(filename).with_extension("bundle.ok")).unwrap();
    }
    fs::remove_file(root.join("verified.txt")).unwrap();
    fs::remove_dir(parent).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
fn animations_require_complete_receipt_and_turbo_parent() {
    let dir = std::env::temp_dir().join(format!("zp-v7-{}", std::process::id()));
    let mut vfs=VirtualFs::new(dir.clone(),dir.clone(),dir.clone());
    for i in 0..10 {vfs.world.insert(format!("{i:032x}.bundle"),dir.join("old"));}
    let snapshot=vfs.world.clone();
    assert!(!vfs.mount_animations(&dir));
    let receipt=dir.join("verified.txt");
    std::fs::write(&receipt,include_str!("world7.txt")).unwrap();
    assert!(!vfs.mount_animations(&dir)); // missing assets
    assert_eq!(vfs.world,snapshot);
    std::fs::remove_file(receipt).unwrap();std::fs::remove_dir(dir).unwrap();
}

#[test]
fn optional_extra_overlay_mounts_only_when_verified() {
    let root = std::env::temp_dir().join(format!("zp-v8-extra-{}", std::process::id()));
    let aa = root.join("ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64");
    let ov = root.join("world-v8");
    fs::create_dir_all(&aa).unwrap();
    fs::create_dir_all(&ov).unwrap();
    let name = "g5ibkj7vdwf2g67g_assets_all_test.bundle";
    fs::write(aa.join(name), b"orig").unwrap();
    let manifest = format!("{name} 4 deadbeef 6 cafebabe\n");
    let mut vfs = VirtualFs::new(root.clone(), root.clone(), root.clone());
    // Missing extra file -> 0 mounted, no error.
    assert_eq!(vfs.mount_optional_extras(&ov, &manifest), 0);
    // Wrong hash -> 0 mounted.
    fs::write(ov.join(name), b"uncomp").unwrap();
    fs::write(ov.join(name).with_extension("bundle.ok"), "wrong").unwrap();
    assert_eq!(vfs.mount_optional_extras(&ov, &manifest), 0);
    // Exact size + verified receipt -> mounts and redirects resolve_win_path!
    fs::write(ov.join(name).with_extension("bundle.ok"), "cafebabe").unwrap();
    assert_eq!(vfs.mount_optional_extras(&ov, &manifest), 1);
    let guest = format!(r"C:\Game\ZeroParades_Data\StreamingAssets\aa\StandaloneWindows64\{name}");
    assert_eq!(vfs.resolve_win_path(&guest), ov.join(name));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn autosave_png_preserves_existing_preview_on_tiny_write() {
    let root = std::env::temp_dir().join(format!("zp-png-keep-{}", std::process::id()));
    let saves = root.join("saves");
    fs::create_dir_all(&saves).unwrap();
    let vfs = VirtualFs::new(root.clone(), saves.clone(), root.clone());
    let win = r"C:\Users\Player\AppData\LocalLow\ZAUM Studio\Zero Parades\Saves\autosave-abc.png";
    // First real screenshot (> 2048 bytes) writes normally.
    let real_png = vec![0x89u8; 4096];
    let h1 = vfs.open_file(win, 0x4000_0000, 2).unwrap();
    assert_eq!(vfs.write_file(h1, &real_png).unwrap(), 4096);
    assert!(vfs.close_handle(h1));
    let host_png = vfs.resolve_win_path(win);
    assert_eq!(fs::read(&host_png).unwrap().len(), 4096);

    // Subsequent tiny placeholder (< 1024 bytes) while walking preserves the real 4096B preview!
    let h2 = vfs.open_file(win, 0x4000_0000, 2).unwrap();
    assert_eq!(vfs.write_file(h2, &[0x42u8; 120]).unwrap(), 120);
    assert!(vfs.close_handle(h2));
    assert_eq!(fs::read(&host_png).unwrap(), real_png);

    // Real full screenshot (>= 1024 bytes) while stationary replaces the old preview cleanly.
    let newer_png = vec![0x55u8; 3000];
    let h3 = vfs.open_file(win, 0x4000_0000, 2).unwrap();
    assert_eq!(vfs.write_file(h3, &newer_png).unwrap(), 3000);
    assert!(vfs.close_handle(h3));
    assert_eq!(fs::read(&host_png).unwrap(), newer_png);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn turbo_unified_mount_rejects_incomplete_or_bad_receipt() {
    let root = std::env::temp_dir().join(format!("zp-turbo-uni-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let mut vfs = VirtualFs::new(root.clone(), root.clone(), root.clone());
    assert_eq!(vfs.mount_turbo_unified(&root, 3), (false, false, false));
    fs::write(root.join("verified.txt"), "ZPTURBO-UNIFIED-V8-1\n").unwrap();
    // Missing bundles -> all-or-nothing reject, self.world stays empty.
    assert_eq!(vfs.mount_turbo_unified(&root, 3), (false, false, false));
    assert!(vfs.world.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn smart_fadvise_keeps_headers_small_and_repeated_bundles_warm() {
    assert!(!should_evict_asset_read(0, 0, 262_144, false));
    assert!(should_evict_asset_read(0, 65536, 4096, false));
    assert!(should_evict_asset_read(0, 65536, 4096, true));
    // `.bundle` (kind == 1): keep small (<128 KiB) & repeated chunks warm, evict large one-shots.
    assert!(!should_evict_asset_read(1, 65536, 65536, false));
    assert!(should_evict_asset_read(1, 65536, 131_072, false));
    assert!(!should_evict_asset_read(1, 65536, 262_144, true));

    let mut recent = [(u64::MAX, 0usize); 64];
    assert!(!is_recent_asset_hit(&recent, 0x20000, 0x20000));
    recent[3] = (0x20000, 0x10000);
    assert!(is_recent_asset_hit(&recent, 0x28000, 0x20000));
    assert!(!is_recent_asset_hit(&recent, 0x30000, 0x10000));
}
