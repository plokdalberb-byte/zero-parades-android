# ZERO PARADES: Director's Cut — Unofficial Android ARM64 Port

Clean-room AOT + Lazy JIT x86-64 → AArch64 runtime, Win32/FMOD/Steam HLE, Direct Vulkan bridge with compute-based BC1–BC7 texture decompression, and standalone Android launcher (`ch.zp.port`).

> **Legal Notice:** This repository contains **only** the clean-room runtime, launcher, shaders, and build tools. **Original PC game files of *ZERO PARADES: Director's Cut* are required and are NOT included.**

---

## System Requirements

| Requirement | Details |
|---|---|
| **Android version** | Android 12 (API 31) or later (**Android 13–15 recommended**) |
| **CPU architecture** | **ARM64-v8a (`aarch64`) only** (32-bit `armeabi-v7a` is not supported) |
| **Graphics API** | **Vulkan 1.3** |
| **RAM** | **8 GB+ recommended** |
| **Free storage** | **~13–15 GB** (~200 MB APK + ~11.8 GB unpacked PC game files + shader/JIT cache) |
| **Controls** | Touchscreen RPG overlay, Gamepad (Android / XInput controllers), Keyboard & Mouse |
| **Tested hardware** | **POCO X8 Pro** (Dimensity 8500-Ultra, Mali-G720 MC8, 8 GB RAM, Android 15). Adreno Turnip driver import is supported in the launcher; Snapdragon hardware testing is ongoing. |

---

## Installation Guide (End Users)

### English
1. Install `zero-parades-0.9.1-arm64.apk`.
2. Copy your legally owned PC copy of *ZERO PARADES: Director's Cut* (`ZeroParades.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `baselib.dll`, and `ZeroParades_Data` — ~11.8 GB, excluding `_extras`) to your device:
   - Default app folder: `/sdcard/Android/data/ch.zp.port/files/game/`
   - Or OBB folder: `/sdcard/Android/obb/ch.zp.port/`
   - Or **any local folder** (e.g., `Games/ZeroParades`, `Download/ZeroParades`, or SD card).
3. Open **ZERO PARADES** launcher → **Game files** → **Choose folder in file explorer (OBB / game)** to select your folder directly in the system file explorer (grant *All Files Access* if choosing a folder outside `Android/data` or `Android/obb`), or use **App / OBB folders / Auto detect**.
4. Tap **PLAY**.

### Русский (Инструкция по установке)
1. Установите `zero-parades-0.9.1-arm64.apk`.
2. Скопируйте файлы вашей ПК-версии *ZERO PARADES: Director's Cut* (`ZeroParades.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `baselib.dll` и папку `ZeroParades_Data` — ~11.8 ГБ без `_extras`) на телефон:
   - В папку приложения: `/sdcard/Android/data/ch.zp.port/files/game/`
   - Или в OBB: `/sdcard/Android/obb/ch.zp.port/`
   - Или в **любую локальную папку** (`Games/ZeroParades`, `Download/ZeroParades`, SD-карта).
3. Запустите лаунчер → **Файлы игры** → **Выбрать папку через проводник (OBB / игра)**, чтобы указать путь через системный проводник (для папок вне `Android/data` и `Android/obb` выдайте доступ ко всем файлам), либо используйте встроенный выбор OBB / автопоиск.
4. Нажмите **ИГРАТЬ**.

---

## Launcher 0.9.1 Highlights

- **Game files → Choose folder in file explorer (OBB / game):** opens Android's system file explorer (`ACTION_OPEN_DOCUMENT_TREE`) with automatic POSIX path resolution (internal storage, `Documents`, SD card) and parent auto-descent (`ch.zp.port` / `game`), alongside the built-in app/OBB folder browser and auto-detection.
- **Graphics profiles & frame pacing:** Battery saver / Balanced / Quality / Custom presets, resolution scaling (`360p`–`1080p`), FPS limiter (`24`/`30`/`40`/`45`/`60`/Unlimited), presentation mode (`Auto`/`Mailbox`/`FIFO`), and Vulkan pipeline cache management.
- **Drivers → Turnip (Adreno):** import trusted Mesa ADPKG v1 Turnip `.zip` packages on Adreno GPUs; system driver remains the safe default on Mali/other GPUs.
- **Bilingual UI:** English, Russian, or device language (`Settings → Menu language`).

---

## Workspace Architecture

- `crates/pe_loader` — Multi-module PE64 (PE32+) parser, virtual memory mapper, `.reloc` patcher, `.pdata` extractor, and inter-module + host import binder.
- `crates/rejit_x64` — `iced-x86` → `Cranelift IR` → `AArch64` translator, `ZPAOT005` AOT bundle serializer, RWX `ExecArena` with icache flush, and Lazy JIT fallback.
- `crates/win32_hle` — Clean-room Win32/CRT/VFS/Sync (`WaitOnAddress`, `SRWLOCK`, `TLS/FLS`), FMOD `WASAPI` audio ring buffer, `USER32` touch-to-RPG-mouse queue, and `steam_api64` HLE (`AppId 2863680`).
- `crates/vk_bcn_bridge` — Direct Windows `vulkan-1.dll` → Android `libvulkan.so` bridge (`VK_KHR_win32_surface` → `VK_KHR_android_surface`) + BC1–BC7 Vulkan compute decompression shaders (`shaders/*.comp` + prebuilt `shaders/spv/*.spv`) for GPUs without hardware `textureCompressionBC`.
- `crates/vtcache` — Virtual texture tile cache and route prefetching.
- `crates/aot_cli` — Parallel PC-side AOT compiler for the PE64 modules of *ZERO PARADES*.
- `crates/zpruntime` — Android `cdylib` (`libzpruntime.so`, `aarch64-linux-android`) with JNI exports, frame pacing, adaptive streaming, and stutter-elimination hooks.
- `android/` — Standalone Android APK (`ch.zp.port`) with `LauncherActivity`, `GameActivity`, `RpgTouchOverlay`, `libadrenotools` driver loader, and `build_apk.ps1`.
- `tools/` — Deterministic ZIP-STORE APK packager (`ApkPack.java`), unit tests (`TestGameFolders.java`, `TestGraphicsPrefs.java`), `import_manifest.json`, and optional asset preparation utilities.

---

## Building from Source

### Prerequisites
- Rust toolchain with `aarch64-linux-android` target (`rustup target add aarch64-linux-android`)
- Android SDK (Platform 35, Build-Tools 35.0.0) and Android NDK (`r27`, e.g., `27.2.12479018`)
- JDK 17+ (`javac`, `java`, `keytool`)
- CMake & Ninja (for `android/build_driver.ps1`)

Set `ANDROID_SDK_ROOT` (or `ANDROID_HOME`) and `ANDROID_NDK_HOME` if they are not in the default `%LOCALAPPDATA%\Android\Sdk` location.

```powershell
# 1. Run all host Rust unit tests (optional: set $env:ZP_GAME_DIR for live PE binding checks)
cargo test --workspace

# 2. (Optional) Pre-compile the AArch64 AOT bundle from your PC copy of ZERO PARADES
$env:ZP_GAME_DIR = "C:\Path\To\ZeroParades"
cargo run --release -p aot_cli -- "$env:ZP_GAME_DIR" "out\zp-aot-arm64.bin"

# 3. Cross-compile libzpruntime.so, compile SPIR-V & Java, package (ZIP STORE), and sign APK
#    Optional release signing: set ZP_KEYSTORE, ZP_KEYSTORE_PASS, ZP_KEY_PASS
.\android\build_apk.ps1

# 4. Install on an Android ARM64 device via ADB
adb install -r out\zero-parades-0.9.1-arm64.apk
```
