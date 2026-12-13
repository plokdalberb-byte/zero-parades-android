# ZERO PARADES: Director's Cut — Android ARM64 Port

<p>
  <img alt="Android 12+" src="https://img.shields.io/badge/Android-12%2B-3DDC84?logo=android&logoColor=white">
  <img alt="ABI arm64-v8a" src="https://img.shields.io/badge/ABI-arm64--v8a-blue">
  <img alt="Vulkan 1.3" src="https://img.shields.io/badge/Vulkan-1.3-AC162C?logo=vulkan&logoColor=white">
  <img alt="Mali Tested" src="https://img.shields.io/badge/Mali--G720-Tested-brightgreen">
  <img alt="Adreno Turnip Ready" src="https://img.shields.io/badge/Adreno-Turnip%20Ready-yellowgreen">
  <img alt="License MIT" src="https://img.shields.io/badge/License-MIT-yellow">
</p>

Unofficial clean-room **AOT + Lazy JIT x86-64 → AArch64 runtime**, Win32 / FMOD / Steam HLE, Direct Vulkan bridge with compute-based BC1–BC7 texture decompression, and standalone Android launcher (`ch.zp.port`) for running the PC version of ***ZERO PARADES: Director's Cut*** natively on ARM64 Android devices — without Wine or Box64.

> [!IMPORTANT]
> **Bring Your Own Game (BYOG):** This repository contains **only** the clean-room runtime, launcher, Vulkan compute shaders, and build tools. **Zero copyrighted game files or assets are included.** You must supply your own legally owned PC copy of *ZERO PARADES: Director's Cut*.

---

## Screenshots (POCO X8 Pro · Mali-G720 MC8 · Android 15)

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/01_pavilion_plaza.jpg" alt="Pavilion Plaza on POCO X8 Pro"><br>
      <sub>Open-world pavilion plaza — Direct Vulkan 1.3 + compute BC1–BC7</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/03_market_archway.jpg" alt="Market Archway & Café on POCO X8 Pro"><br>
      <sub>Market archway &amp; café district with full lighting and shadows</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/04_stone_bridge.jpg" alt="Stone Bridge Intersection on POCO X8 Pro"><br>
      <sub>Stone bridge intersection with touch RPG overlay (<code>Pad</code>)</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/02_waterfront_walk.jpg" alt="Waterfront Walk on POCO X8 Pro"><br>
      <sub>Waterfront street — steady 25–30 FPS on 8 GB RAM</sub>
    </td>
  </tr>
</table>

---

## Status & Tested Hardware

### What Works
- [x] Full 3D open-world rendering via Direct Vulkan 1.3 bridge (`VK_KHR_win32_surface` → `VK_KHR_android_surface`)
- [x] On-GPU BC1–BC7 texture decompression via custom SPIR-V compute shaders (enables Mali & other GPUs without hardware `textureCompressionBC`)
- [x] Custom Rust x86-64 → AArch64 translator (`iced-x86` + Cranelift) with AOT bundle + Lazy JIT fallback
- [x] Full FMOD audio playback via clean-room WASAPI ring buffer
- [x] Save / load system (manual, quick, and auto-saves with thumbnail preservation)
- [x] Adapted touchscreen RPG overlay, Android / XInput gamepads, and keyboard & mouse
- [x] Built-in launcher with graphics profiles, FPS limiter, resolution scaling, Turnip driver import (Adreno), **on-device Turbo world optimizer** (zero external packs), and system file explorer folder picker (`ACTION_OPEN_DOCUMENT_TREE`)

### Verified Device Performance (`v0.9.1`)

| Device | SoC / GPU | RAM / OS | Status & Measured Gameplay |
|---|---|---|---|
| **POCO X8 Pro** *(reference device)* | MediaTek Dimensity 8500-Ultra · **Mali-G720 MC8** | 8 GB · Android 15 (HyperOS) | **Playable** — ~25–30 FPS in open-world city streets (`p95 ~49 ms`, `p99 ~70 ms` in steady walking with 30 FPS cap) |
| **Snapdragon / Adreno** | Adreno 6xx / 7xx / 8xx | 8 GB+ · Android 12+ | **Untested on hardware** — Mesa Turnip ADPKG v1 import is built into the launcher; community reports welcome! |

### Known Limitations
- **64-bit ARM (`arm64-v8a`) only** — 32-bit `armeabi-v7a` is not supported because the PC game binary is 64-bit (`PE64`).
- **Vulkan 1.3** required.
- Open-world streaming on 8 GB devices relies heavily on memory management and can still exhibit occasional brief hitching when crossing dense district seams on first visit.
- Snapdragon / Adreno and Exynos / Xclipse GPUs still need community hardware testing.

---

## System Requirements

| Requirement | Details |
|---|---|
| **Android version** | Android 12 (API 31) or later (**Android 13–15 recommended**) |
| **CPU architecture** | **ARM64-v8a (`aarch64`) only** |
| **Graphics API** | **Vulkan 1.3** |
| **RAM** | **8 GB+ recommended** |
| **Free storage** | **~15–16 GB** (~100 MB APK + ~11.8 GB unpacked PC game files + ~2.4 GB one-time on-device Turbo cache) |
| **Controls** | Touchscreen RPG overlay, Gamepad (Android / XInput), Keyboard & Mouse |
| **Original game files** | **Required** (user-supplied PC copy of *ZERO PARADES: Director's Cut*) |

---

## Installation Guide (End Users)

### English
1. Install `zero-parades-0.9.1-arm64.apk`.
2. Copy your legally owned PC copy of *ZERO PARADES: Director's Cut* (`ZeroParades.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `baselib.dll`, and the `ZeroParades_Data` folder — ~11.8 GB, excluding `_extras`) to your Android device:
   - App folder: `/sdcard/Android/data/ch.zp.port/files/game/`
   - OBB folder: `/sdcard/Android/obb/ch.zp.port/`
   - Or **any local folder** (e.g. `Games/ZeroParades`, `Download/ZeroParades`, or SD card).
3. Open the **ZERO PARADES** launcher → **Game files** → **Choose folder in file explorer (OBB / game)** to select your folder in Android's system file explorer (grant *All Files Access* when selecting a folder outside `Android/data` or `Android/obb`), or use **App / OBB folders / Auto detect**.
4. Tap **PLAY**.

### Русский (Инструкция по установке)
1. Установите `zero-parades-0.9.1-arm64.apk`.
2. Скопируйте файлы вашей ПК-версии *ZERO PARADES: Director's Cut* (`ZeroParades.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `baselib.dll` и папку `ZeroParades_Data` — ~11.8 ГБ без `_extras`) на телефон:
   - В папку приложения: `/sdcard/Android/data/ch.zp.port/files/game/`
   - Или в OBB: `/sdcard/Android/obb/ch.zp.port/`
   - Или в **любую локальную папку** (`Games/ZeroParades`, `Download/ZeroParades`, SD-карта).
3. Откройте лаунчер **ZERO PARADES** → **Файлы игры** → **Выбрать папку через проводник (OBB / игра)** и укажите папку с файлами (для папок вне `Android/data` и `Android/obb` выдайте доступ ко всем файлам по подсказке), либо выберите OBB / автопоиск.
4. Нажмите **ИГРАТЬ**.

---

## Launcher 0.9.1 Highlights

- **On-Device Turbo Optimizer:** on first launch in **Turbo** mode (the default Balanced profile), the Rust runtime automatically optimizes and verifies the user's PC scene/animation bundles directly on the phone (~30–60 s one-time, ~2.4 GiB unified cache, zero external packs or ADB required, resumable if interrupted, and clearable in one tap from *Game files*).
- **System File Explorer OBB/Game Picker:** launches Android's `ACTION_OPEN_DOCUMENT_TREE` with automatic POSIX path resolution (internal storage, `Documents`, SD cards) and parent auto-descent (`ch.zp.port` / `game`), alongside the built-in app/OBB folder browser.
- **Graphics Profiles & Frame Pacing:** Battery saver / Balanced / Quality / Custom presets, resolution scaling (`360p`–`1080p`), FPS limiter (`24`/`30`/`40`/`45`/`60`/Unlimited), presentation mode (`Auto`/`Mailbox`/`FIFO`), and Vulkan pipeline cache management.
- **Drivers (Adreno Turnip):** import trusted Mesa ADPKG v1 Turnip `.zip` packages on Adreno GPUs; system driver remains the default on Mali and other GPUs.
- **Bilingual UI:** English, Russian, or automatic device language (`Settings → Menu language`).

---

## Workspace Architecture

- `crates/pe_loader` — Multi-module PE64 (PE32+) parser, virtual memory mapper, `.reloc` patcher, `.pdata` extractor, and inter-module + host import binder.
- `crates/rejit_x64` — `iced-x86` → `Cranelift IR` → `AArch64` translator, `ZPAOT005` AOT bundle serializer, RWX `ExecArena` with icache flush, and Lazy JIT fallback.
- `crates/win32_hle` — Clean-room Win32/CRT/VFS/Sync (`WaitOnAddress`, `SRWLOCK`, `TLS/FLS`), FMOD `WASAPI` audio ring buffer, `USER32` touch-to-RPG-mouse queue, and `steam_api64` HLE (`AppId 2863680`).
- `crates/vk_bcn_bridge` — Direct Windows `vulkan-1.dll` → Android `libvulkan.so` bridge (`VK_KHR_win32_surface` → `VK_KHR_android_surface`) + BC1–BC7 Vulkan compute decompression shaders (`shaders/*.comp` + prebuilt `shaders/spv/*.spv`).
- `crates/vtcache` — Virtual texture tile cache and route prefetching.
- `crates/aot_cli` — Parallel PC-side AOT compiler for the PE64 modules of *ZERO PARADES*.
- `crates/zpruntime` — Android `cdylib` (`libzpruntime.so`, `aarch64-linux-android`) with JNI exports, frame pacing, adaptive streaming, and stutter-elimination hooks.
- `android/` — Standalone Android APK (`ch.zp.port`) with `LauncherActivity`, `GameActivity`, `RpgTouchOverlay`, `libadrenotools` driver loader, and `build_apk.ps1`.
- `tools/` — Deterministic ZIP-STORE APK packager (`ApkPack.java`), unit tests (`TestGameFolders.java`, `TestGraphicsPrefs.java`), `import_manifest.json`, and optional asset preparation utilities.

---

## Building from Source

### Prerequisites
- Rust toolchain with `aarch64-linux-android` target (`rustup target add aarch64-linux-android`)
- Android SDK (Platform 35, Build-Tools 35.0.0) and Android NDK (`r27`, e.g. `27.2.12479018`)
- JDK 17+ (`javac`, `java`, `keytool`)
- CMake & Ninja (for `android/build_driver.ps1`)

Set `ANDROID_SDK_ROOT` (or `ANDROID_HOME`) and `ANDROID_NDK_HOME` if they are not in `%LOCALAPPDATA%\Android\Sdk`.

### Option A: Clean-Room Lazy JIT APK (No Game Files Needed to Build)
```powershell
# 1. Run all host Rust unit tests
cargo test --workspace

# 2. Cross-compile libzpruntime.so, compile SPIR-V & Java, package (ZIP STORE), and sign APK
#    Optional release signing: set ZP_KEYSTORE, ZP_KEYSTORE_PASS, ZP_KEY_PASS
.\android\build_apk.ps1
```

### Option B: Self-Build AOT APK (Faster Startup & Smoother Gameplay From Your Own PC Copy)
```powershell
$env:ZP_GAME_DIR = "C:\Path\To\ZeroParades"

# Pre-compile the AArch64 AOT bundle from your PC copy
cargo run --release -p aot_cli -- "$env:ZP_GAME_DIR" "out\zp-aot-arm64.bin"

# Build APK (automatically bundles out\zp-aot-arm64.bin via true ZIP STORE)
.\android\build_apk.ps1

# Install via ADB
adb install -r out\zero-parades-0.9.1-arm64.apk
```

---

## Contact & Community

- **Telegram:** https://t.me/Kopjon
- **Bug reports & device compatibility:** open an [Issue](https://github.com/plokdalberb-byte/zero-parades-android/issues) with the diagnostics report from **Launcher → Diagnostics → Copy report**.

---

## License

Licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party component licenses and legal disclaimers.
