# Third-Party Notices & Legal Disclaimer

## Clean-Room / Bring Your Own Game (BYOG) Notice

`zero-parades-android` is an unofficial, clean-room compatibility runtime, dynamic/static x86-64 → AArch64 translator, Vulkan bridge, and Android launcher.

- This repository contains **zero copyrighted game assets, binaries, textures, audio, or scripts** from *ZERO PARADES: Director's Cut*.
- Users must supply their own legally owned PC copy of *ZERO PARADES: Director's Cut*.
- *ZERO PARADES* and all related trademarks belong to their respective owners (ZA/UM). This project is not affiliated with or endorsed by the original developers or publishers.

---

## Bundled Third-Party Components

1. **`libadrenotools`** (`android/vendor/libadrenotools/`)
   - Used on Adreno GPUs to support optional user-imported Mesa Turnip Vulkan drivers (ADPKG v1).
   - See [`android/vendor/libadrenotools/LICENSE`](android/vendor/libadrenotools/LICENSE) and [`android/vendor/libadrenotools/lib/linkernsbypass/LICENSE`](android/vendor/libadrenotools/lib/linkernsbypass/LICENSE) for full license text.

2. **`crunch` decompressor headers** (`crates/vtcache/vendor/crn_decomp.h`, `crn_defs.h`)
   - Derived from Rich Geldreich's Crunch texture decompression library (Public Domain / Zlib license; see header comments).
