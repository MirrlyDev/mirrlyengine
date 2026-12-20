<div align="center">

<img src="docs/assets/logo.png" alt="MirrlyEngine Logo" width="220" />

# mirrlyengine

**Cross-platform native Rust proxy core (`Tokio`, `rustls`, `ring`, `h2`) for `Windows`, `Linux`, `macOS`, `iOS`, and `Android` supporting `SOCKS5`, `MTProto FakeTLS`, `HTTP/2 /api`, autonomous `AutoPilot`, Anycast CDN ([Flowseal](https://github.com/Flowseal)), and Cloudflare Worker `WSS`**

<br/>

**[ Русский ](README.md)** &nbsp;|&nbsp; **[ English ](README_EN.md)**

<br/>

[![CI](https://github.com/joycecurcirt539-dot/mirrlyengine/actions/workflows/ci.yml/badge.svg)](https://github.com/joycecurcirt539-dot/mirrlyengine/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v6.0.0-1E293B?logo=github&logoColor=00E676)](https://github.com/joycecurcirt539-dot/mirrlyengine/releases)
[![Downloads](https://img.shields.io/github/downloads/joycecurcirt539-dot/mirrlyengine/total?color=1E293B&logo=github&logoColor=0088CC)](https://github.com/joycecurcirt539-dot/mirrlyengine/releases)
[![Stars](https://img.shields.io/github/stars/joycecurcirt539-dot/mirrlyengine?color=1E293B&logo=github&logoColor=F5A623)](https://github.com/joycecurcirt539-dot/mirrlyengine/stargazers)
<br/>
[![Rust](https://img.shields.io/badge/Core-Rust_Tokio-1E293B?logo=rust&logoColor=DEA584)](src/lib.rs)
[![Platforms](https://img.shields.io/badge/Platforms-Win_%7C_Linux_%7C_macOS_%7C_iOS_%7C_Android-1E293B)](#2-supported-platforms-and-packaging)
[![FFI](https://img.shields.io/badge/ABI-101_C--FFI_%7C_65_JNI-1E293B)](#5-c-ffi-and-jni-reference)
[![Telegram](https://img.shields.io/badge/Telegram-@WhyOKyHb-1E293B?logo=telegram&logoColor=26A5E4)](https://t.me/WhyOKyHb)
[![License](https://img.shields.io/badge/GPLv3-1E293B)](LICENSE)

*Single proxy routing core for Telegram traffic without a system-wide VPN. **MirrlyEngine V6 (`v6.0.0`)** improves stability, cuts idle power and CPU overhead, and reduces latency: dual `127.0.0.1` + `[::1]` loopback listeners, Tokio-safe synchronous C-FFI probers, multiplexed `HTTP/2 /api`, 3-mode `AutoPilot`, and adaptive thermal QoS `0`/`1`/`2` with zero standby wakeups.*

---

<h3>Support Development</h3>

Mirrly projects are free and open-source. You can support ongoing development via bank card, SBP, Mir Pay, Yandex Pay, or cryptocurrency:

<br/>

[![CloudTips](https://img.shields.io/badge/CloudTips-SBP_%C2%B7_Mir_Pay-1E293B?style=for-the-badge&labelColor=0F172A&logo=contactlesspayment&logoColor=00E676)](https://pay.cloudtips.ru/p/e8c24aee)
&nbsp;
[![Yandex Tips](https://img.shields.io/badge/Yandex_Tips-SBP_%C2%B7_Yandex_Pay-1E293B?style=for-the-badge&labelColor=0F172A&logo=lightning&logoColor=FFCC00)](https://tips.yandex.ru/guest/payment/3754149)
&nbsp;
[![DaLink](https://img.shields.io/badge/DaLink-Cards_%C2%B7_Wallets-1E293B?style=for-the-badge&labelColor=0F172A&logo=githubsponsors&logoColor=26A5E4)](https://dalink.to/cartneyzix)

<br/>

<details>
<summary><b>Cryptocurrency (USDT: TON · TRC20 · ERC20)</b></summary>

<br/>

| Coin | Network | Address |
| :--- | :--- | :--- |
| **USDT** | TON | `UQB7l819Ov3h35PGVn2O35xiDZhMSenXbTVyDFYmA22OOOiN` |
| **USDT** | TRON (TRC20) | `TJM5rwzE3YDn6txr9mA85BkVpoaQ1gNHdX` |
| **USDT** | Ethereum (ERC20) | `0x8b84c9364e9098EB001815ad6ccDcf0Ac336c2D6` |

<sub>Send only USDT on the matching network.</sub>

</details>

---

</div>

## Table of Contents

1. [Purpose and Role](#1-purpose-and-role)
2. [Supported Platforms and Packaging](#2-supported-platforms-and-packaging)
3. [Protocols and Traffic Handling](#3-protocols-and-traffic-handling)
4. [Architecture and Modules](#4-architecture-and-modules)
5. [C-FFI and JNI Reference](#5-c-ffi-and-jni-reference)
6. [Benchmark Module (`mirrlyengine::bench`)](#6-benchmark-module-mirrlyenginebench)
7. [Building and Testing](#7-building-and-testing)
8. [Security, Privacy, and License](#8-security-privacy-and-license)
9. [Ecosystem and Links](#9-ecosystem-and-links)

---

## 1. Purpose and Role

**`mirrlyengine`** is the single canonical Rust proxy core repository across the Mirrly ecosystem (`Tokio`, `rustls 0.23`, `ring 0.17`, `h2 0.4`).

Client applications (`Mirrly TG Proxy`, `MirrlyGram`, `Mirrly Proxy` for Windows, and desktop/iOS builds) do not maintain separate forks of the engine:
* Mobile and binary hosts link prebuilt artifacts (`libmirrlyengine.so`, `mirrlyengine.dll`, `libmirrlyengine.dylib`, `libmirrlyengine.a`, `MirrlyEngine.xcframework`) via [include/mirrlyengine.h](include/mirrlyengine.h) (`101` C-FFI functions) or the `MirrlyEngineController` JNI bridge (`65` JNI functions).
* The Windows desktop client `Mirrly Proxy` links this crate directly as a Cargo `rlib` workspace dependency.

### Core Capabilities
* **Two local listeners (`127.0.0.1` with optional `[::1]` companion, including ephemeral port `0`)**:
  * **`SOCKS5` (`RFC 1928` / `RFC 1929`)**: constant-time `SHA-256` credential verification, Telegram IPv4/IPv6 subnet classification (`DC1`–`DC5`, `DC203`, media nodes), configurable 0-RTT optimistic reply (`SetSocks5Optimistic`), warm slot pool (`Socks5WarmSlot`), and socket-protected direct TCP passthrough (`dial_direct_tcp`) for non-Telegram hosts.
  * **`MTProto` (`Obfuscated2` + `FakeTLS`)**: supports `dd<32_hex>` and `ee<32_hex><domain_hex>` secrets, HMAC-SHA256 `FakeTLS ClientHello` verification with replay protection, per-DC/media demultiplexing, `MsgSplitter` packet framing, and sharded `WsPool`.
  * **Dual IPv4 + IPv6 loopback (`bind_local_tcp_with_loopback_v6`)**: binding `127.0.0.1`, `localhost`, or `0.0.0.0` also opens an isolated `[::1]:port` listener (`IPV6_V6ONLY`) so IPv6-preferring clients (such as TDLib / Unigram) connect without timeouts.
* **Tokio-safe synchronous C-FFI (`block_on_engine_runtime`)**: `PingHost`, `PingWorker`, `ProbeTransportHealth`, and `GetDialBudgetStatsJson` run safely even when invoked from inside an active Tokio runtime without triggering `SIGABRT`.
* **Multiplexed `HTTP/2 /api` and WebSocket Upstream (`src/cf_h2.rs`, `src/ws.rs`, `src/cfproxy.rs`)**:
  * Two uplink modes: distributed Cloudflare Anycast CDN ([Flowseal](https://github.com/Flowseal) `kws1..kws5`) and custom Cloudflare Worker (`WSS /apiws`).
  * Discrete MTProto RPC multiplexing over `HTTP/2 POST /api` (TLS ALPN `h2`) for Flowseal media flows with automatic WebSocket fallback and port-80 rescue H2 bypass.
* **Autonomous `AutoPilot` and Unified Settings JSON ABI (`src/autopilot.rs`, `src/lib.rs`)**:
  * Three modes: `0` (`off`), `1` (`full_auto`), `2` (`emergency_rescue`).
  * Three-plane monitoring (`network_online`, `chats_ok`, `media_ok`), route escalation, VPN-safe route handover, mid-session rescue, 7-day persistent profile cache (`autopilot-profiles-cache.json`), and unified settings ABI (`GetEngineSettingsSchemaJson`, `GetEngineSettingsJson`, `ApplyEngineSettingsJson`).
* **DPI Evasion, DoH, and Thermal/Battery QoS**:
  * Configurable `ClientHello` splitting (`sni_mid`, `byte_2`, `byte_5`, `multisplit`, `delay_ms`, `record_fragment`), TLS 1.3 `TLSInnerPlaintext` AEAD padding, browser TLS fingerprint profiles (`chrome`, `firefox`, `safari`, `ios`, `randomized`), `SetTcpMss`, DoH mode (`auto`, `system_only`, `yandex`, `adguard`, `cloudflare_clean`, `comss`), `SetZombiePoolMaxAgeSecs`, and thermal/battery QoS tiers `0`/`1`/`2` with non-blocking Android/Linux `sysfs` fallback.

---

## 2. Supported Platforms and Packaging

Built as `cdylib`, `staticlib`, and `rlib` with zero OpenSSL dependency (`rustls` + `ring` + `webpki-roots`):

| Platform | Build Artifacts | ABI / Interface | Rust Targets |
| :--- | :--- | :--- | :--- |
| **Windows** | `mirrlyengine.dll`, `mirrlyengine.dll.lib`, `mirrlyengine.lib`, `.rlib` | `C-FFI` ([mirrlyengine.h](include/mirrlyengine.h)) / Rust `rlib` | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` |
| **Linux** | `libmirrlyengine.so`, `libmirrlyengine.a`, `.rlib` | `C-FFI` ([mirrlyengine.h](include/mirrlyengine.h)) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` |
| **macOS** | `libmirrlyengine.dylib`, `libmirrlyengine.a`, `.rlib` | `C-FFI` (`C` / `C++` / `Swift` / `Obj-C`) | `aarch64-apple-darwin`, `x86_64-apple-darwin` |
| **iOS** | `libmirrlyengine.a`, `MirrlyEngine.xcframework` | `C-FFI` ([module.modulemap](include/module.modulemap)) | `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` |
| **Android** | `libmirrlyengine.so` (`16 KiB` `LOAD` alignment on 64-bit) | `C-FFI` (JNA / NDK) + `65` `JNI` methods | `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `i686-linux-android` |

Platform adapter highlights ([src/platform.rs](src/platform.rs), [.cargo/config.toml](.cargo/config.toml)):
* **Android 15+ (`16 KiB` page size + `aes_armv8`)**: `.cargo/config.toml` sets `--build-id=sha1` for all Android targets, `-Wl,-z,max-page-size=16384` for `aarch64` / `x86_64`, and `--cfg aes_armv8` for `aarch64`.
* **macOS and iOS**: applies `SO_NOSIGPIPE` on created sockets so peer resets never raise `SIGPIPE` into the host app.
* **Windows**: uses `SO_EXCLUSIVEADDRUSE` on local listeners so port conflicts deterministically return `MIRRLY_START_ERR_ADDR_IN_USE` (`-3`).
* **Logging**: supports `SetLogCallback`, Android `logcat`, and `stderr`.

---

## 3. Protocols and Traffic Handling

1. **SOCKS5 ([src/socks5.rs](src/socks5.rs))**: supports `0x00` and `0x02` (`RFC 1929`), normalizes Telegram IPv4/IPv6 ranges according to `SetMediaGatewayMode` (`0`/`1`/`2`), supports `SetSocks5Optimistic` + `SetSocks5SafeMediaHandshakeEnabled`, and forwards non-Telegram TCP hosts via `dial_direct_tcp` (`SetProtectSocketCallback`).
2. **MTProto ([src/proxy.rs](src/proxy.rs), [src/faketls.rs](src/faketls.rs))**: validates secrets via `SetSecret`, strips `FakeTLS`, decrypts `Obfuscated2` (`0xEFEFEFEF`, `0xEEEEEEEE`, `0xDDDDDDDD`), and routes frames through the 32-shard `WsPool`.
3. **HTTP/2 `/api`, WebSocket & DPI ([src/cf_h2.rs](src/cf_h2.rs), [src/ws.rs](src/ws.rs))**: multiplexes Flowseal media RPCs over `H2Lane` (up to `16` concurrent streams, `4 MiB` max payload, `16 MiB` channel inflight cap, `64 KiB` idempotent replay up to `3` attempts, automatic fallback to WebSocket). Supports `SetTlsSplitOptions`, `PaddedTls13AeadAlgorithm`, and port-80 WS fallback.
4. **AutoPilot & Thermal QoS ([src/autopilot.rs](src/autopilot.rs), [src/config.rs](src/config.rs))**: single-authority arbitration across manual settings (`ApplyEngineSettingsJson`) and autonomous calibration/escalation (`off`, `full_auto`, `emergency_rescue`), paired with host telemetry (`SetDevicePowerTelemetry`) and non-blocking Android/Linux `sysfs` fallback.

---

## 4. Architecture and Modules

```mermaid
flowchart TD
    subgraph Hosts ["1. Host Applications (5 OS)"]
        Desktop["Windows / Linux / macOS\n(Mirrly Proxy rlib • C/C++/Swift/C# via C-FFI)"]
        Android["Android\n(Mirrly TG Proxy via JNA • MirrlyGram via JNI)"]
        AppleIOS["iOS\n(Swift / NetworkExtension via XCFramework)"]
    end

    subgraph Engine ["2. mirrlyengine Core (Rust / Tokio)"]
        FFI["src/lib.rs\n101 C-FFI (mirrlyengine.h) + 65 Android JNI"]
        AutoPilot["src/autopilot.rs\n3-Mode AutoPilot • 3-Plane Escalation • Profile Cache"]
        Listeners{"Local TCP Listeners\n127.0.0.1 / [::1]:port"}
        Socks5["src/socks5.rs\nSOCKS5 (RFC 1928/1929) + Socks5WarmSlot"]
        Mtproto["src/proxy.rs + src/faketls.rs + src/crypto.rs\nMTProto Obfuscated2 / FakeTLS + WsPool"]
        Bridge["src/bridge.rs\nBidirectional Pump + Heartbeat / Drain"]
        Prober["src/prober.rs\nPingHost • PingWorker • ProbeTransportHealth"]
        Bench["src/bench/* (bench-runner)\nIsolated Benchmark + RU Carrier Sim"]
        Control["src/balancer.rs • src/budget.rs • src/recovery.rs\nsrc/node_independence.rs • src/generation_guard.rs\nsrc/network_profile.rs • src/tls_observability.rs"]
        Transport["src/cfproxy.rs + src/cf_h2.rs + src/ws.rs + src/platform.rs\nDoH • Happy Eyeballs • H2 /api • TLS Padding & Split"]

        Desktop -->|"C-FFI / rlib"| FFI
        Android -->|"JNA / JNI"| FFI
        AppleIOS -->|"C-FFI"| FFI

        FFI --> AutoPilot
        FFI --> Listeners
        FFI --> Prober
        FFI --> Bench
        AutoPilot --> Control
        AutoPilot --> Transport
        Listeners -->|"SOCKS5"| Socks5
        Listeners -->|"MTProto"| Mtproto
        Socks5 --> Bridge
        Mtproto --> Bridge
        Socks5 --> Transport
        Mtproto --> Transport
        Bridge --> Control
        Prober --> Transport
        Control --> Transport
    end

    subgraph Upstream ["3. Upstreams"]
        Flowseal["Cloudflare Anycast CDN\n(Flowseal kws1..kws5: WSS / H2 /api)"]
        CFWorker["Cloudflare Worker\n(WSS /apiws)"]
        Transport --> Flowseal
        Transport --> CFWorker
    end

    Flowseal --> TelegramDC["Telegram DCs (DC1–DC5, DC203)"]
    CFWorker --> TelegramDC
```

---

## 5. C-FFI and JNI Reference

* [include/mirrlyengine.h](include/mirrlyengine.h) defines **`101` C-FFI functions** (C99/C++/Swift/JNA/cgo/P/Invoke). Every returned `char*` must be released via `FreeString(char*)`.
* Android builds (`target_os = "android"` or `--features jni`) export **`65` JNI methods** on `org.telegram.messenger.mirrly.MirrlyEngineController`.
* See [README.md](README.md#5-справочник-c-ffi-и-jni-интерфейса) or [include/mirrlyengine.h](include/mirrlyengine.h) for the complete function list and error codes (`0`, `-1`, `-3`, `-4`, `-5`).

---

## 6. Benchmark Module (`mirrlyengine::bench`)

`src/bench/` (enabled by `bench-runner`, extended black-box driver by `bench-cli`) exposes in-process benchmarks (`StartEngineBenchmark`, `GetEngineBenchmarkStatusJson`, `StopEngineBenchmark`) completely isolated from global `STATS`. It powers both the mobile app and desktop CLI/HTML viewer in [MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench).

### `MirrlyEngine V6` (`v6.0.0`) Benchmark Results

Environment: `Windows x86_64` (`mirrlyengine.dll`, release build), sequential `mirrlybench` runs (`>= 60` s per mode, live internet traffic for `live` modes):

| Mode | Dur. | Score | Delivery / Reliability | Latency `p50` / `p99` | CPU / Peak RSS | Idle (power / wakeups) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`energy_survival`** (4 Flowseal domains, Screen OFF/ON, QoS `0`/`1`/`2`) | `62` s | **`1239`** (open ref-1000)<br/>`1000/1000` survival | `100.00%` (`2624/2624`)<br/>Wake: `100.0%` (`8` zombies caught, `0` stalls) | `23.73` / `63.14` ms<br/>Wake `p50`: `31.6` ms | `2.37%` / `17.2` MiB<br/>QoS `0->2`: `-92.5%` CPU, `-91.5%` power | `0.45` mW / `0.00`/s<br/>`5.71` mJ/MiB (`0.04` mAh/100 MiB) |
| **`quick --live`** (loopback + crypto micro + live probes) | `72.4` s | **`1208`** (open ref-1000) | `18 603.3` Mbps sustained (`23 965.7` peak)<br/>`1018` rps, `throttle 0.99`, `0` leaked sockets | `15.82` / `16.37` ms | `7.90%` / `19.8` MiB | `0.00%` / `0` standby wakeups |
| **`mtproto-live`** (live network, isolated PID) | `61.6` s | **`863`** (open ref-1000)<br/>`1000/1000` survival | `100.00%` (`446/446`)<br/>Wake: `100.0%` | `130.55` / `905.85` ms<br/>Wake `p50`: `372.2` ms | `0.03%` / `13.4` MiB | `0.73` mW / `0.00`/s (`0.001%` CPU) |
| **`socks5-live`** (live network, isolated PID) | `62` s | **`851`** (open ref-1000)<br/>`998/1000` survival | `99.56%` (`452/454`)<br/>Wake: `100.0%` | `121.46` / `873.65` ms<br/>Wake `p50`: `373.3` ms | `0.04%` / `12.2` MiB | `0.53` mW / `0.00`/s (`0.000%` CPU) |
| **`ru_carriers_live`** (6 RU carrier profiles over live Wi-Fi) | `108.2` s | **`871/1000`** overall | `5 PASS`, `1 WARN`, `0 FAIL`<br/>`CGNAT`: `100.0%`, `DPI`: `6/6` pass | `201.17` / `808.88` ms | `0.01%` / `11.3` MiB | — |

Per-carrier `ru_carriers_live` breakdown: `MTS` `895` (`PASS`, `97.5%`), `MegaFon` `897` (`PASS`, `97.4%`), `T2` `872` (`PASS`, `95.5%`), `Yota` `857` (`PASS`, `97.7%`), `Beeline` `855` (`PASS`, `95.1%`), `Metro / Weak LTE` `854` (`WARN`, `89.5%`). Live probe in `quick --live`: `pclead.co.uk` `ALIVE` (`252` ms, `TLL`, `FLOWSEAL_WS_80`), direct `149.154.167.51` `CONNECT_TIMEOUT`.

---

## 7. Building and Testing

### Header Check & Test Suite (`227` tests with `--all-features`)

On Windows (inside VS Build Tools 2022 `vcvars64.bat`):
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /TC /Zs /WX /I . include\mirrlyengine.h
cargo test --locked --all-features
cargo test --locked --features heartbeat-test-utils
```

On Linux and macOS:
```bash
cc -std=c99 -Wall -Wextra -Werror -fsyntax-only -I. include/mirrlyengine.h
cargo test --locked --all-features
```

### Android 4-ABI Release Build
```bash
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 --platform 23 -o target/jniLibs build --locked --release
llvm-strip --strip-all --remove-section=.comment --remove-section=.note.GNU-stack target/jniLibs/arm64-v8a/libmirrlyengine.so
llvm-readelf -lW target/jniLibs/arm64-v8a/libmirrlyengine.so
```

---

## 8. Security, Privacy, and License

* **Strict TLS certificate verification**: uses `webpki_roots::TLS_SERVER_ROOTS` and validates SNI.
* **No host lock-in**: no APK signature verification or package-name restrictions.
* **Local traffic processing**: traffic passes strictly between `127.0.0.1` and the configured upstream without external analytics.
* **License**: GNU General Public License v3.0 ([LICENSE](LICENSE)).

---

## 9. Ecosystem and Links

* **[Mirrly TG Proxy](https://github.com/joycecurcirt539-dot/Mirrly-TG-Proxy)**: Android local proxy (`MTProto` / `SOCKS5` via JNA) and VPN client.
* **[MirrlyGram](https://github.com/joycecurcirt539-dot/MirrlyGram)**: Android Telegram client with embedded `libmirrlyengine.so` (JNI).
* **Mirrly Proxy (Windows Desktop)**: Rust/Tauri desktop client linking `mirrlyengine` as an `rlib`.
* **[MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench)**: Android & PC CLI benchmark suite using `mirrlyengine` (`feature = "bench-cli"`).
* **[Flowseal](https://github.com/Flowseal)**: original Cloudflare WebSocket tunneling concept (`tg-ws-proxy`).
* **Telegram**: [@WhyOKyHb](https://t.me/WhyOKyHb)
