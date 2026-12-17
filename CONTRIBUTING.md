# Contributing to mirrlyengine

`mirrlyengine` is the canonical cross-platform Rust proxy core for Android, Windows, Linux, macOS, and iOS.

## Prerequisites
- Rust stable toolchain (`Cargo.lock` locked dependencies)
- Windows: Visual Studio Build Tools 2022 (`vcvars64.bat`) for MSVC SDK headers and `cl`
- Android: Android NDK (r27/r28), `cargo-ndk`, and targets (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `i686-linux-android`)

## Verification Before Opening a PR
1. Verify C header syntax:
   - Windows: `cl /nologo /TC /Zs /WX /I . include\mirrlyengine.h`
   - Linux/macOS: `cc -std=c99 -Wall -Wextra -Werror -fsyntax-only -I. include/mirrlyengine.h`
2. Run all unit and integration tests:
   ```bash
   cargo test --locked --all-features
   cargo test --locked --features heartbeat-test-utils
   ```
3. Preserve cross-platform rules:
   - Do not add Android-only `/proc/self/*` checks or APK signature coupling.
   - Keep `include/mirrlyengine.h` synchronized with `#[no_mangle] extern "C"` exports in `src/lib.rs`.
   - Do not commit `target/`, `*.so`, `*.dll`, `*.apk`, or test artifacts.

## License
All contributions are licensed under GNU GPLv3 (see `LICENSE`).
