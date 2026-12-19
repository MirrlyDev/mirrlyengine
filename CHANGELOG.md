# Changelog

## v6.0.0

MirrlyEngine V6 release focusing on loopback reliability, FFI runtime safety, lower idle overhead, CI fixes, and Windows + Android 4-ABI release packaging.

### Stability, Loopback & FFI Safety
- Added dual IPv4 + IPv6 loopback binding (`bind_local_tcp_with_loopback_v6` and `run_accept_loop_dual` in `src/platform.rs`, `src/proxy.rs`, `src/socks5.rs`, `src/lib.rs`) with `IPV6_V6ONLY` isolation on `[::1]:port` so IPv6-preferring clients (TDLib / Unigram) connect cleanly to `StartProxy` and `StartSocks5Proxy`.
- Added `block_on_engine_runtime` in `src/lib.rs` to prevent `SIGABRT` / nested Tokio runtime panics in `GetDialBudgetStatsJson`, `PingHost`, `PingWorker`, and `ProbeTransportHealth`, with regression test `blocking_ffi_probers_do_not_panic_inside_tokio_runtime` in `tests/cross_platform_contract.rs`.

### CI & Release Packaging
- Fixed `.github/workflows/ci.yml`: switched `macos-and-ios` from retired `macos-14` to `macos-latest`, and added missing `id: setup-ndk` to `nttld/setup-ndk@v1` in the `android` job.
- Verified `227` tests (`152` unit + `75` integration) with `--all-features` and `219` tests with `--features heartbeat-test-utils`.
- Published release artifacts for Android 4 ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86` with `LOAD 0x4000` on 64-bit) and Windows `x86_64` (`.dll`, `.dll.lib`, `.lib`), plus `mirrlyengine.h` and `SHA256SUMS.txt`.

### Benchmarks (`Windows x86_64`, `>= 60` s per mode via `MirrlyBench`)
- `energy_survival`: energy score `1239` (open ref-1000), survival `1000/1000`, `100.00%` delivery (`2624/2624`), `0.45` mW sleep / `0.00` wakeups/s, QoS `0->2` `-92.5%` CPU and `-91.5%` power, `thermal 100/100`, `17.2` MiB peak RSS.
- `quick --live`: score `1208` (open ref-1000), `18 603.3` Mbps sustained (`23 965.7` peak), `1018` rps, `p50 15.82` ms / `p99 16.37` ms, `19.8` MiB peak RSS, `0` leaked sockets.
- `mtproto-live`: energy score `863` (open ref-1000), survival `1000/1000`, `100.00%` delivery (`446/446`), `13.4` MiB peak RSS, `0.73` mW sleep.
- `socks5-live`: energy score `851` (open ref-1000), survival `998/1000`, `99.56%` delivery (`452/454`), `12.2` MiB peak RSS, `0.53` mW sleep.
- `ru_carriers_live`: `871/1000` overall (`5 PASS`, `1 WARN`, `0 FAIL`, `100.0%` CGNAT recovery, `6/6` DPI evasion pass).

## v1.0.0

First canonical release of `mirrlyengine` as a standalone cross-platform Rust repository (`Android`, `Windows`, `Linux`, `macOS`, `iOS`).

### Core Architecture & Protocols
- Extracted and unified the Rust/Tokio core (`rustls 0.23`, `ring 0.17`, `webpki-roots`) with `101` C-FFI exports (`include/mirrlyengine.h`) and `65` Android JNI exports (`MirrlyEngineController`).
- Local `SOCKS5` (`RFC 1928` / `RFC 1929` constant-time SHA-256 auth, Telegram IPv4/IPv6 DC normalization, `Socks5WarmSlot`, `SetSocks5Optimistic`, `SetSocks5SafeMediaHandshakeEnabled`) and `MTProto` (`Obfuscated2` + `FakeTLS` HMAC verification, `WsPool`, `MsgSplitter`).
- Added multiplexed `HTTP/2 POST /api` transport (`src/cf_h2.rs`, TLS ALPN `h2`) for Flowseal media flows with automatic WebSocket fallback and port-80 rescue H2 bypass.
- Added Flowseal per-DC domain pinning, `SetMediaCdnStripeEnabled`, `SetMediaGatewayMode`, DoH mode selection (`auto`, `system_only`, `yandex`, `adguard`, `cloudflare_clean`, `comss`), `ClientHello` split options (`sni_mid`, `byte_2`, `byte_5`, `multisplit`), and TLS 1.3 `TLSInnerPlaintext` AEAD padding.

### Autonomous AutoPilot & Unified Settings ABI
- Added 3-mode `AutoPilot` (`0 = off`, `1 = full_auto`, `2 = emergency_rescue`) with 3-plane telemetry (`network_online`, `chats_ok`, `media_ok`), VPN-safe route handover, mid-session rescue, and 7-day profile cache (`autopilot-profiles-cache.json`).
- Added unified settings contract: `GetEngineSettingsSchemaJson`, `GetEngineSettingsJson`, and `ApplyEngineSettingsJson` (33 settings).
- Added thermal/battery QoS (`0`/`1`/`2`), `SetDevicePowerTelemetry`, non-blocking Android/Linux `sysfs` fallback, and `SetZombiePoolMaxAgeSecs`.

### Benchmark & Testing
- Added isolated in-process benchmark module (`src/bench/*`, `feature = "bench-runner"`) with `energy_survival`, RU carrier simulator (`src/bench/carrier_sim.rs`), and external black-box binary harness (`feature = "bench-cli"`).
- Verified `225` tests (`151` unit + `74` integration) with `--all-features` and released 4-ABI Android `.so` binaries (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) with 16 KiB `LOAD` alignment (`0x4000`) on 64-bit ABIs.
