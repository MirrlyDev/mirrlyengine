# Changelog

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
