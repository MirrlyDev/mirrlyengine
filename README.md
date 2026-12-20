<div align="center">

<img src="docs/assets/logo.png" alt="MirrlyEngine Logo" width="220" />

# mirrlyengine

**Кроссплатформенное нативное прокси-ядро на Rust (`Tokio`, `rustls`, `ring`, `h2`) для `Windows`, `Linux`, `macOS`, `iOS` и `Android` с поддержкой `SOCKS5`, `MTProto FakeTLS`, `HTTP/2 /api`, автономного `AutoPilot`, Anycast CDN ([Flowseal](https://github.com/Flowseal)) и Cloudflare Worker `WSS`**

<br/>

**[ Русский ](README.md)** &nbsp;|&nbsp; **[ English ](README_EN.md)**

<br/>

[![CI](https://github.com/joycecurcirt539-dot/mirrlyengine/actions/workflows/ci.yml/badge.svg)](https://github.com/joycecurcirt539-dot/mirrlyengine/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Релиз-v6.0.0-1E293B?logo=github&logoColor=00E676)](https://github.com/joycecurcirt539-dot/mirrlyengine/releases)
[![Downloads](https://img.shields.io/github/downloads/joycecurcirt539-dot/mirrlyengine/total?color=1E293B&logo=github&logoColor=0088CC)](https://github.com/joycecurcirt539-dot/mirrlyengine/releases)
[![Stars](https://img.shields.io/github/stars/joycecurcirt539-dot/mirrlyengine?color=1E293B&logo=github&logoColor=F5A623)](https://github.com/joycecurcirt539-dot/mirrlyengine/stargazers)
<br/>
[![Rust](https://img.shields.io/badge/Ядро-Rust_Tokio-1E293B?logo=rust&logoColor=DEA584)](src/lib.rs)
[![Windows](https://img.shields.io/badge/Desktop-Windows-1E293B?logo=windows&logoColor=0078D6)](#2-поддерживаемые-платформы-и-форматы-поставки)
[![Linux](https://img.shields.io/badge/Desktop-Linux-1E293B?logo=linux&logoColor=FCC624)](#2-поддерживаемые-платформы-и-форматы-поставки)
[![macOS](https://img.shields.io/badge/Desktop-macOS-1E293B?logo=apple&logoColor=A2AAAD)](#2-поддерживаемые-платформы-и-форматы-поставки)
[![Android](https://img.shields.io/badge/Mobile-Android_API_23%2B-1E293B?logo=android&logoColor=3DDC84)](#2-поддерживаемые-платформы-и-форматы-поставки)
[![iOS](https://img.shields.io/badge/Mobile-iOS_XCFramework-1E293B?logo=apple&logoColor=A2AAAD)](#2-поддерживаемые-платформы-и-форматы-поставки)
<br/>
[![SOCKS5](https://img.shields.io/badge/Протокол-SOCKS5_RFC_1928_%2F_1929-1E293B)](#3-протоколы-и-обработка-трафика)
[![MTProto](https://img.shields.io/badge/Протокол-MTProto_Obfuscated2_%2F_FakeTLS-1E293B?logo=telegram&logoColor=26A5E4)](#3-протоколы-и-обработка-трафика)
[![Cloudflare](https://img.shields.io/badge/Cloudflare-Anycast_%26_Workers_%2F_H2-1E293B?logo=cloudflare&logoColor=F38020)](#4-архитектура-и-модули-ядра)
[![FFI](https://img.shields.io/badge/ABI-101_C--FFI_%7C_65_JNI-1E293B)](#5-справочник-c-ffi-и-jni-интерфейса)
<br/>
[![Telegram](https://img.shields.io/badge/Telegram-@WhyOKyHb-1E293B?logo=telegram&logoColor=26A5E4)](https://t.me/WhyOKyHb)
[![MirrlyGram](https://img.shields.io/badge/Клиент-MirrlyGram-1E293B?logo=github&logoColor=38BDF8)](https://github.com/joycecurcirt539-dot/MirrlyGram)
[![Mirrly TG Proxy](https://img.shields.io/badge/Прокси-Mirrly_TG_Proxy-1E293B?logo=github&logoColor=38BDF8)](https://github.com/joycecurcirt539-dot/Mirrly-TG-Proxy)
[![License](https://img.shields.io/badge/GPLv3-1E293B)](LICENSE)

*Единое сетевое ядро маршрутизации трафика Telegram без системного VPN. Выпуск **MirrlyEngine V6 (`v6.0.0`)** повышает стабильность, снижает энергопотребление и задержки: двойной локальный слушатель `127.0.0.1` + `[::1]`, потокобезопасные синхронные C-FFI проберы, мультиплексирование `HTTP/2 /api`, автономный 3-режимный `AutoPilot` и адаптивный тепловой QoS `0`/`1`/`2` с нулевыми пробуждениями в простое.*

---

<h3>Поддержать разработку</h3>

Проекты экосистемы Mirrly распространяются бесплатно и с открытым исходным кодом. Поддержать дальнейшее развитие ядра и клиентов можно банковской картой, через СБП, Mir Pay, Яндекс Пэй или криптовалютой:

<br/>

[![CloudTips](https://img.shields.io/badge/CloudTips-СБП_%C2%B7_Mir_Pay-1E293B?style=for-the-badge&labelColor=0F172A&logo=contactlesspayment&logoColor=00E676)](https://pay.cloudtips.ru/p/e8c24aee)
&nbsp;
[![Яндекс Чаевые](https://img.shields.io/badge/Яндекс_Чаевые-СБП_%C2%B7_Яндекс_Пэй-1E293B?style=for-the-badge&labelColor=0F172A&logo=lightning&logoColor=FFCC00)](https://tips.yandex.ru/guest/payment/3754149)
&nbsp;
[![DaLink](https://img.shields.io/badge/DaLink-Карты_%C2%B7_Кошельки-1E293B?style=for-the-badge&labelColor=0F172A&logo=githubsponsors&logoColor=26A5E4)](https://dalink.to/cartneyzix)

<br/>

<details>
<summary><b>Криптовалюта (USDT: TON · TRC20 · ERC20)</b></summary>

<br/>

| Монета | Сеть | Адрес |
| :--- | :--- | :--- |
| **USDT** | TON | `UQB7l819Ov3h35PGVn2O35xiDZhMSenXbTVyDFYmA22OOOiN` |
| **USDT** | TRON (TRC20) | `TJM5rwzE3YDn6txr9mA85BkVpoaQ1gNHdX` |
| **USDT** | Ethereum (ERC20) | `0x8b84c9364e9098EB001815ad6ccDcf0Ac336c2D6` |

<sub>Отправляйте только USDT в выбранной сети.</sub>

</details>

---

</div>

## Оглавление

1. [Назначение и роль репозитория](#1-назначение-и-роль-репозитория)
2. [Поддерживаемые платформы и форматы поставки](#2-поддерживаемые-платформы-и-форматы-поставки)
3. [Протоколы и обработка трафика](#3-протоколы-и-обработка-трафика)
4. [Архитектура и модули ядра](#4-архитектура-и-модули-ядра)
5. [Справочник C-FFI и JNI-интерфейса](#5-справочник-c-ffi-и-jni-интерфейса)
6. [Изолированный бенчмарк и симулятор мобильных сетей (`mirrlybench`)](#6-изолированный-бенчмарк-и-симулятор-мобильных-сетей-mirrlybench)
7. [Структура репозитория, сборка и тестирование](#7-структура-репозитория-сборка-и-тестирование)
8. [Безопасность, приватность и лицензия](#8-безопасность-приватность-и-лицензия)
9. [Экосистема и ссылки](#9-экосистема-и-ссылки)

---

## 1. Назначение и роль репозитория

**`mirrlyengine`** — единый канонический репозиторий нативного прокси-ядра экосистемы Mirrly на базе `Tokio`, `rustls 0.23`, `ring 0.17` и `h2 0.4`.

Клиентские приложения (`Mirrly TG Proxy`, `MirrlyGram`, `Mirrly Proxy` для Windows и будущие клиенты под Linux/macOS/iOS) не дублируют исходный код движка:
* Мобильные и бинарные клиенты подключают скомпилированные артефакты (`libmirrlyengine.so`, `mirrlyengine.dll`, `libmirrlyengine.dylib`, `libmirrlyengine.a`, `MirrlyEngine.xcframework`) через единый C-заголовок [include/mirrlyengine.h](include/mirrlyengine.h) (`101` функция `C-FFI`) или JNI-мост `MirrlyEngineController` (`65` функций `JNI`).
* Rust-клиент `Mirrly Proxy` для Windows подключает этот репозиторий напрямую как `rlib`-зависимость в Cargo workspace.

### Основные подсистемы
* **Два локальных шлюза (`127.0.0.1` и сопутствующий `[::1]`, включая эфемерный порт `0`)**:
  * **`SOCKS5` (`RFC 1928` / `RFC 1929`)**: аутентификация за константное время (`SHA-256`), распознавание IPv4/IPv6-подсетей Telegram (`DC1`–`DC5`, `DC203`, медиа-узлы), управляемый 0-RTT оптимистичный ответ (`SetSocks5Optimistic`), тёплый пул `Socks5WarmSlot` и защищённый прямой TCP-пасстру (`dial_direct_tcp`) для сторонних хостов.
  * **`MTProto` (`Obfuscated2` + `FakeTLS`)**: секреты `dd<32_hex>` и `ee<32_hex><domain_hex>`, верификация `FakeTLS ClientHello` (HMAC-SHA256 и защита от повторов), демультиплексирование по дата-центрам и медиа-потокам, нарезка пакетов `MsgSplitter` и шардированный пул `WsPool`.
  * **Двойной loopback IPv4 + IPv6 (`bind_local_tcp_with_loopback_v6`)**: при привязке к `127.0.0.1`, `localhost` или `0.0.0.0` дополнительно открывается изолированный сокет `[::1]:port` (`IPV6_V6ONLY`), чтобы клиенты с приоритетом IPv6 (например, TDLib / Unigram) подключались без отказов и лишних таймаутов.
* **Безопасность вызовов C-FFI из async-контекста (`block_on_engine_runtime`)**: синхронные проберы (`PingHost`, `PingWorker`, `ProbeTransportHealth`, `GetDialBudgetStatsJson`) корректно работают даже при вызове из активного Tokio runtime без аварийного `SIGABRT`.
* **Мультиплексированный транспорт `HTTP/2 /api` и WebSocket (`src/cf_h2.rs`, `src/ws.rs`, `src/cfproxy.rs`)**:
  * Два режима аплинка: распределённый пул Cloudflare Anycast CDN ([Flowseal](https://github.com/Flowseal) `kws1..kws5`) и пользовательский Cloudflare Worker (`WSS /apiws`).
  * Мультиплексирование дискретных RPC-пакетов MTProto через `HTTP/2 POST /api` (TLS ALPN `h2`) для медиапотоков с автоматическим откатом на WebSocket при отсутствии поддержки `/api` или срабатывании порт-80 rescue.
* **Автономный `AutoPilot` и единая схема настроек (`src/autopilot.rs`, `src/lib.rs`)**:
  * Три режима работы: `0` (`off`), `1` (`full_auto`), `2` (`emergency_rescue`).
  * Трёхплоскостной мониторинг (`network_online`, `chats_ok`, `media_ok`) с эскалацией маршрута, VPN-безопасным переключением (handover), экстренным восстановлением посреди сессии, 7-дневным дисковым кэшем профилей (`autopilot-profiles-cache.json`) и единым JSON ABI настроек (`GetEngineSettingsSchemaJson`, `GetEngineSettingsJson`, `ApplyEngineSettingsJson`).
* **Обход ТСПУ/DPI, DNS и энергоадаптивный QoS**:
  * Настраиваемое разрезание `ClientHello` (`sni_mid`, `byte_2`, `byte_5`, `multisplit`, задержка `delay_ms`, `record_fragment`), TLS 1.3 `TLSInnerPlaintext` AEAD padding (`PaddedTls13AeadAlgorithm`), браузерные профили TLS (`chrome`, `firefox`, `safari`, `ios`, `randomized`), управление `TCP_MSS` (`SetTcpMss`) и `TCP_NODELAY`, выбор DoH-резолвера (`auto`, `system_only`, `yandex`, `adguard`, `cloudflare_clean`, `comss`) и ограничение возраста сокетов в пуле (`SetZombiePoolMaxAgeSecs`).
  * Тепловой и батарейный QoS уровней `0`/`1`/`2` (`SetBatteryQoSLevel`, `SetDevicePowerTelemetry`) с неблокирующим чтением `sysfs` на Android/Linux при отсутствии телеметрии от хоста.
* **Встроенный бенчмарк-стенд и симулятор операторов (`src/bench/*`)**:
  * Полностью изолированные прогоны внутри процесса (без влияния на рабочий `STATS`) через C-FFI/JNI (`StartEngineBenchmark`) и библиотечный модуль `mirrlyengine::bench` (`feature = "bench-cli"`, используется в репозитории [MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench) для Android и ПК CLI).

---

## 2. Поддерживаемые платформы и форматы поставки

Крейт собирается как `cdylib`, `staticlib` и `rlib` без зависимости от OpenSSL (`rustls` + `ring` + `webpki-roots`):

| Платформа | Артефакты сборки | ABI / Интерфейс | Целевые триплеты Rust |
| :--- | :--- | :--- | :--- |
| **Windows** | `mirrlyengine.dll`, `mirrlyengine.dll.lib`, `mirrlyengine.lib`, `.rlib` | `C-FFI` ([mirrlyengine.h](include/mirrlyengine.h)) / Rust `rlib` | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` |
| **Linux** | `libmirrlyengine.so`, `libmirrlyengine.a`, `.rlib` | `C-FFI` ([mirrlyengine.h](include/mirrlyengine.h)) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` |
| **macOS** | `libmirrlyengine.dylib`, `libmirrlyengine.a`, `.rlib` | `C-FFI` (`C` / `C++` / `Swift` / `Obj-C`) | `aarch64-apple-darwin`, `x86_64-apple-darwin` |
| **iOS** | `libmirrlyengine.a`, `MirrlyEngine.xcframework` | `C-FFI` ([module.modulemap](include/module.modulemap)) | `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` |
| **Android** | `libmirrlyengine.so` (выравнивание `LOAD` `0x4000` / `16 KiB` для 64-бит) | `C-FFI` (JNA / NDK) + `65` методов `JNI` | `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `i686-linux-android` |

Особенности платформенного слоя ([src/platform.rs](src/platform.rs), [.cargo/config.toml](.cargo/config.toml)):
* **Android (`16 KiB` page size + ARMv8 AES)**: в [.cargo/config.toml](.cargo/config.toml) для всех Android-целей задан `--build-id=sha1`, для `aarch64` и `x86_64` — `-Wl,-z,max-page-size=16384`, а для `aarch64` на Unix/Android/Apple включён флаг `--cfg aes_armv8` для аппаратного ускорения AES.
* **macOS и iOS**: на всех создаваемых сокетах выставляется `SO_NOSIGPIPE`, предотвращающий завершение хост-приложения сигналом `SIGPIPE` при записи в закрытый сокет.
* **Мобильный `TCP_MAXSEG`**: ограничение MSS применяется только при активной мобильной сети или ручной настройке `SetTcpMss`, и не затрагивает `127.0.0.1` / `::1` и широкополосные каналы.
* **Windows `SO_EXCLUSIVEADDRUSE`**: при привязке локальных слушателей используется эксклюзивный бинд, гарантирующий детерминированный возврат `MIRRLY_START_ERR_ADDR_IN_USE` (`-3`) при занятом порте.
* **Логирование**: помимо `stderr` и Android `logcat`, поддерживается хост-колбэк `SetLogCallback` для GUI-приложений без консоли.

---

## 3. Протоколы и обработка трафика

### 3.1. Локальный шлюз `SOCKS5` ([src/socks5.rs](src/socks5.rs))
1. **Рукопожатие и авторизация**: поддержка `0x00` (без авторизации) и `0x02` (`RFC 1929` Username/Password с хэшированием `SHA-256` и сравнением за константное время без утечки длины/секрета в логи).
2. **Маршрутизация дата-центров Telegram**:
   * Распознавание подсетей IPv4/IPv6 Telegram (`149.154.160.0/20`, `91.108.4.0/22`–`91.108.20.0/22`, `91.108.56.0/22`, `91.105.192.0/23`, `185.76.151.0/24`, `2001:b28:f23d::/48`, `2001:b28:f23f::/48`, `2001:67c:4e8::/48`).
   * Нормализация IPv6-адресов Telegram в канонические IPv4 дата-центров с учётом политики `SetMediaGatewayMode` (`0` = стандартные узлы, `1` = `149.154.167.220`, `2` = сквозная передача IPv4 медиа-IP).
3. **Оптимистичный ответ и безопасный медиа-хэндшейк**:
   * При `SetSocks5Optimistic(1)` шлюз сразу отправляет `0x05, 0x00`, считывает 64-байтный `Obfuscated2` и первый RPC-пакет и подбирает восходящий туннель (с исключением оптимистичного ответа для медиа при `SetSocks5SafeMediaHandshakeEnabled(1)`).
   * При `SetSocks5Optimistic(0)` ответ `0x05, 0x00` отправляется только после готовности `Socks5WarmSlot` или нового аплинка (при отказе возвращается `0x05, 0x05`).
4. **Сторонние хосты**: адреса вне подсетей Telegram направляются через защищённый `dial_direct_tcp` (`SetProtectSocketCallback`).

### 3.2. Локальный шлюз `MTProto` ([src/proxy.rs](src/proxy.rs), [src/faketls.rs](src/faketls.rs))
1. **Секреты и `GetSecretWithPrefix()`**:
   * `StartProxy` и `SetSecret` принимают 32-символьный hex, `dd<32_hex>` или `ee<32_hex><domain_hex>`. При невалидном секрете `StartProxy` возвращает `-5`, `SetSecret` возвращает `-1` без затирания предыдущего валидного секрета.
   * `GetSecretWithPrefix()` возвращает `ee{32_hex}{domain_hex}` при `IsTlsEnabled() == 1` или `dd{32_hex}` при `0`.
2. **Обработка `FakeTLS` и `Obfuscated2`**:
   * При наличии TLS-заголовка (`0x16 0x03 0x01..0x03`) `faketls.rs` проверяет `ClientHello` по HMAC-SHA256 и времени, отвечает синтетическим `ServerHello + ChangeCipherSpec + ApplicationData` и снимает внешнюю обёртку `FakeTlsStream`.
   * Далее дешифруется 64-байтный заголовок `Obfuscated2`, проверяется тег (`0xEFEFEFEF`, `0xEEEEEEEE`, `0xDDDDDDDD`) и извлекаются `dc_id` и флаг медиа.
3. **Шардированный пул `WsPool`**: 32 шарда по `(dc, is_media)` с адаптивным размером стендбая и приоритетом пользовательских подключений над фоновым прогревом.

### 3.3. Восходящий транспорт: `HTTP/2 /api`, `WebSocket` и обход DPI ([src/cf_h2.rs](src/cf_h2.rs), [src/ws.rs](src/ws.rs))
* **Мультиплексирование `HTTP/2 /api` (`src/cf_h2.rs`)**:
  * Для медиапотоков поверх Flowseal CDN используется общий пул `H2Lane` (до `16` одновременных запросов на соединение, лимит полезной нагрузки `4 МиБ`, лимит буферизации канала `16 МиБ`, адаптивное сжатие до `1`–`2` потоков и `1` линии на слот при `BatteryQoSLevel >= 1`, idle TTL `55` с).
  * Идемпотентные RPC до `64 КиБ` поддерживают автоматический повтор (до `3` попыток в пределах `30` с). Домены, не поддерживающие ALPN `h2` или `/api`, кэшируются в `H2_UNSUPPORTED` на `300` с с прозрачным переходом на WebSocket.
* **Фрагментация `ClientHello` и TLS 1.3 Padding (`src/ws.rs`)**:
  * Разрезание записи `ClientHello` (`sni_mid`, `byte_2`, `byte_5`, `multisplit`, настраиваемые задержка `delay_ms` и фрагментация TLS-записи `record_fragment` через `SetTlsSplitOptions`).
  * `PaddedTls13AeadAlgorithm` добавляет `RFC 8446 §5.4` inner plaintext padding (`16..=255` байт в пределах лимита записи `16384` байт).
  * При `SetWsHttpFallbackEnabled(1)` при блокировке TLS 443 выполняется откат на порт 80 (с обходом H2 в режиме rescue).

### 3.4. Автономный `AutoPilot` и адаптивный `QoS` ([src/autopilot.rs](src/autopilot.rs), [src/config.rs](src/config.rs))
* **Режимы (`SetAutoPilotMode` / `GetAutoPilotMode`)**:
  * `0` (`MIRRLY_AUTOPILOT_OFF`): ручное управление всеми параметрами движка.
  * `1` (`MIRRLY_AUTOPILOT_FULL_AUTO`): полная калибровка маршрута (`StartAutoCalibration`), кэширование профилей на `7` суток (до `32` сетевых ключей в `autopilot-profiles-cache.json` без сохранения эфемерных термальных полей), непрерывный контроль 3 плоскостей (`network_online`, `chats_ok`, `media_ok`) и эскалация при деградации.
  * `2` (`MIRRLY_AUTOPILOT_EMERGENCY_RESCUE`): аварийное спасение посреди сессии при обрыве чатов/медиа или детектировании `tspu_16kb_detected`.
* **Единый авторитет (Single Authority)**: в `ApplyEngineSettingsJson` сначала применяется `autopilot_mode`, затем остальные поля; внешняя телеметрия питания (`SetDevicePowerTelemetry`) и автономный неблокирующий опрос `sysfs` на Android/Linux (`maybe_refresh_autonomous_sysfs_telemetry`, троттлинг `5` с при отсутствии свежего отчёта хоста > `30` с) управляют тепловым/батарейным `QoS` (`0` = норма, `1` = умеренное ограничение, `2` = агрессивная экономия и сброс фонового прогрева).

---

## 4. Архитектура и модули ядра

```mermaid
flowchart TD
    subgraph Hosts ["1. Хост-приложения (5 ОС)"]
        Desktop["Windows / Linux / macOS\n(Mirrly Proxy rlib • C/C++/Swift/C# via C-FFI)"]
        Android["Android\n(Mirrly TG Proxy via JNA • MirrlyGram via JNI)"]
        AppleIOS["iOS\n(Swift / NetworkExtension via XCFramework)"]
    end

    subgraph Engine ["2. Ядро mirrlyengine (Rust / Tokio)"]
        FFI["src/lib.rs\n101 C-FFI (mirrlyengine.h) + 65 Android JNI"]
        AutoPilot["src/autopilot.rs\n3-режимный AutoPilot • 3-Plane Escalation • Кэш профилей"]
        Listeners{"Локальные TCP-слушатели\n127.0.0.1 / [::1]:port"}
        Socks5["src/socks5.rs\nSOCKS5 (RFC 1928/1929) + Socks5WarmSlot"]
        Mtproto["src/proxy.rs + src/faketls.rs + src/crypto.rs\nMTProto Obfuscated2 / FakeTLS + WsPool"]
        Bridge["src/bridge.rs\nДвунаправленный мост + Heartbeat / Drain"]
        Prober["src/prober.rs\nPingHost • PingWorker • ProbeTransportHealth"]
        Bench["src/bench/* (bench-runner)\nИзолированный бенчмарк + RU Carrier Sim"]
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

    subgraph Upstream ["3. Восходящие шлюзы"]
        Flowseal["Cloudflare Anycast CDN\n(Flowseal kws1..kws5: WSS / H2 /api)"]
        CFWorker["Cloudflare Worker\n(WSS /apiws)"]
        Transport --> Flowseal
        Transport --> CFWorker
    end

    Flowseal --> TelegramDC["Серверы Telegram (DC1–DC5, DC203)"]
    CFWorker --> TelegramDC
```

### Модули в `src/`

| Файл | Назначение |
| :--- | :--- |
| [src/lib.rs](src/lib.rs) | Точка входа `101` функции `C-FFI` и `65` функций Android `JNI`, управление Tokio runtime, жизненный цикл слушателей `MTProto` и `SOCKS5`, единая схема и применение настроек (`GetEngineSettingsSchemaJson` / `GetEngineSettingsJson` / `ApplyEngineSettingsJson`), `GetStatsJson`, колбэк `SetProtectSocketCallback`. |
| [src/autopilot.rs](src/autopilot.rs) | Автономный 3-режимный `AutoPilot` (`off` / `full_auto` / `emergency_rescue`), 3-плоскостной мониторинг и эскалация, VPN-безопасное переключение маршрутов, экстренное спасение и дисковый кэш профилей `autopilot-profiles-cache.json`. |
| [src/cf_h2.rs](src/cf_h2.rs) | Транспорт `HTTP/2 POST /api` (TLS ALPN `h2`) для Flowseal-медиапотоков: пул `H2Lane`, ограничение одновременных запросов и памяти, повтор идемпотентных RPC, кэш `H2_UNSUPPORTED` и откат на WebSocket. |
| [src/config.rs](src/config.rs) | Атомарные настройки (`TCP_NODELAY`, `TCP_MSS`, режимы DoH и TLS split, `SOCKS5_OPTIMISTIC_RESPONSE`, `ZOMBIE_POOL_MAX_AGE_SECS`), парсинг секретов, бюджеты пула, тепловой `BatteryQoSLevel` (`0..=2`) и неблокирующее чтение `sysfs`. |
| [src/platform.rs](src/platform.rs) | Платформенный адаптер для `Android`, `Linux`, `Windows`, `macOS`, `iOS`: логирование (`SetLogCallback`, `logcat`, `stderr`), `SO_NOSIGPIPE` на Apple ОС, `SO_EXCLUSIVEADDRUSE` на Windows, мобильный `TCP_MAXSEG`. |
| [src/socks5.rs](src/socks5.rs) | Сервер `SOCKS5` (`RFC 1928`/`1929`), таблица подсетей и канонических IP дата-центров Telegram, оптимистичный и безопасный режимы хэндшейка, тёплый пул `Socks5WarmSlot`, защищённый прямой TCP-пасстру. |
| [src/proxy.rs](src/proxy.rs) | Сервер `MTProto`, демультиплексирование `FakeTLS` и `Obfuscated2`, шардированный пул `WsPool`, фоновый прогрев и статистика `MtprotoWarmPoolStatus`. |
| [src/faketls.rs](src/faketls.rs) | Проверка `FakeTLS ClientHello` (HMAC-SHA256, проверка времени и `session_id`), синтетический `ServerHello` и обёртка `FakeTlsStream`. |
| [src/crypto.rs](src/crypto.rs) | Потоковый шифр `AES-256-CTR` (`TrackedStream` со снимком состояния для ретраев) и `MsgSplitter` для разделения склеенных MTProto-фреймов. |
| [src/ws.rs](src/ws.rs) | Клиент `WebSocket` (`RFC 6455`), TLS-профили `rustls` (`chrome`, `firefox`, `safari`, `ios`, `randomized`), `PaddedTls13AeadAlgorithm`, `TlsClientHelloSplitStream` (разрезание и задержка сплита), heartbeat (`15..=120` с). |
| [src/cfproxy.rs](src/cfproxy.rs) | Работа с Flowseal Anycast CDN и Cloudflare Worker, `DoH`-резолвер (`auto`, `yandex`, `adguard`, `cloudflare_clean`, `comss`, `system_only`), чередование IPv6/IPv4, `Happy Eyeballs` и карантин `HTTP 429`. |
| [src/bridge.rs](src/bridge.rs) | Двунаправленный насос между локальным клиентом и восходящим транспортом, контроль `half-close`, дренаж буферов и детектор blackhole по дедлайну `Pong`. |
| [src/balancer.rs](src/balancer.rs) | Пер-DC `(dc_id, is_media)` EWMA-скоринг доменов с гистерезисом стабильности и сводкой `BalancerHealthSummary`. |
| [src/budget.rs](src/budget.rs) | Семафор бюджета одновременных исходящих подключений (`DialBudget`) и `Singleflight`-дедупликация DNS-запросов. |
| [src/recovery.rs](src/recovery.rs) | Многоуровневая эскалация восстановления (понижение IP-пути -> ротация домена -> сброс DoH-кэша -> ресет сокетов) и быстрое отключение битого IPv6. |
| [src/node_independence.rs](src/node_independence.rs) | Отслеживание независимости маршрутов по `ASN`, префиксам `/24` и `/48` и дата-центрам `CF-RAY`. |
| [src/network_profile.rs](src/network_profile.rs) | Профиль сети `NetworkProfile` (`transport`, `MTU`, `power_mode`, `ip_family_preference`, `happy_eyeballs_delay_ms`, `websocket_keep_alive_seconds`) и `UsefulRxSliTracker`. |
| [src/generation_guard.rs](src/generation_guard.rs) | Атомарные счётчики поколений сети (`NETWORK_GENERATION`) и конфигурации (`CONFIG_GENERATION`) для отсечения устаревших задач. |
| [src/tls_observability.rs](src/tls_observability.rs) | Метрики TLS-рукопожатий (доля возобновлённых сессий, минимальное/среднее/максимальное время, ошибки). |
| [src/prober.rs](src/prober.rs) | Нативные проберы: TCP-пинг (`PingHost`), проверка воркера (`PingWorker`) и проверка транспорта (`ProbeTransportHealth`). |
| [src/bench/](src/bench/mod.rs) | Изолированный бенчмарк-стенд (фича `bench-runner`), симулятор операторов РФ (`carrier_sim.rs`), тест энерговыживаемости (`energy_survival.rs`) и внешний драйвер бинарников (`external_engine.rs`, `bin_harness.rs`, фича `bench-cli` для [MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench)). |

---

## 5. Справочник C-FFI и JNI-интерфейса

Заголовок [include/mirrlyengine.h](include/mirrlyengine.h) совместим с `C99`, `C++`, `Swift` ([include/module.modulemap](include/module.modulemap)), `JNA`, `C# P/Invoke` и `Go cgo`. Все функции, возвращающие `char*`, выделяют строку в куче; вызывающая сторона обязана освободить её вызовом `FreeString(char*)`.

### 5.1. Полная таблица C-FFI (`101` функция)

| Категория | Сигнатуры / Функции | Описание и коды возврата |
| :--- | :--- | :--- |
| **Запуск, остановка и порты** | `StartProxy(host, port, dc_ips, secret, verbose)`<br/>`StartSocks5Proxy(host, port, verbose)`<br/>`StopProxy()`, `StopMtprotoProxy()`, `StopSocks5Proxy()`<br/>`GetMtprotoListenPort()`, `GetSocks5ListenPort()`<br/>`GetLastStartError()` | Поддержка `port = 0` (эфемерный порт ОС). Коды старта: `0` (`MIRRLY_START_OK`), `-1` (`GENERAL`), `-3` (`ADDR_IN_USE`), `-4` (`PERMISSION_DENIED`), `-5` (`OTHER`). `GetLastStartError()` возвращает текст ошибки ОС последнего неудачного бинда. |
| **Рантайм, логи и защита сокетов** | `SetRuntimeWorkerThreads(threads)`<br/>`SetLogCallback(callback, user_data)`<br/>`SetProtectSocketCallback(callback)` | `SetRuntimeWorkerThreads(1..16)` задаёт потоки Tokio до первого старта (`-1`, если рантайм уже создан). `SetProtectSocketCallback` регистрирует `int (*)(int fd)` (вызывается перед `connect()`, например `VpnService.protect(fd)`). |
| **Сетевые события и питание** | `ResetNetworkSockets()`, `EmergencyKillAllSockets()`<br/>`SuspendNetworkSockets()`, `WarmupWsPool()`<br/>`OnScreenWakeup()`, `SetScreenState(screen_on, power_save_mode)`<br/>`SetBatteryQoSLevel(level)`, `GetBatteryQoSLevel()`<br/>`SetDevicePowerTelemetry(thermal_status, temp_tenths_c, current_ma, heat_rate_tenths_per_min, is_charging)` | Сброс/приостановка сокетов, прогрев пула, сигналы экрана и энергосбережения, явное управление или телеметрия теплового/батарейного QoS (`0`/`1`/`2`). |
| **Профиль и поколение сети** | `SetNetworkProfile(is_mobile)`<br/>`SetNetworkProfileJson(json)`, `GetNetworkProfileJson()`<br/>`SetNetworkGeneration(generation)`<br/>`SetIpv6OnlyNetwork(is_ipv6_only)`<br/>`SetDialThrottlingEnabled(enabled)`, `IsDialThrottlingEnabled()` | Применение JSON-профиля сети (`transport`, `mtu`, `power_mode`, `ip_family_preference`, `happy_eyeballs_delay_ms`, `websocket_keep_alive_seconds` `15..=120`), смена поколения сети и троттлинг подключений. |
| **Пул, MSS и буферы ОС** | `SetMtprotoStandbyPerActiveSlot(size)`, `SetPoolSize(size)`<br/>`SetZombiePoolMaxAgeSecs(secs)`<br/>`SetSocketBufferSizes(recv_size, send_size)`<br/>`SetMaxSocketBufferCeiling(ceiling)`<br/>`GetSocketBufferStatusJson()`<br/>`GetLastOsSocketBufferSizes(&recv_out, &send_out)`<br/>`SetTcpNoDelay(enabled)`<br/>`SetTcpMss(mss_bytes)`, `GetTcpMss()` | Настройка стендбай-пула, максимального возраста неактивных соединений пула, размеров буферов `SO_RCVBUF`/`SO_SNDBUF` (потолок до `8 МиБ`), `TCP_NODELAY` и принудительного ограничения `TCP_MAXSEG`. |
| **Cloudflare, DoH, TLS и секреты** | `SetCfProxyCacheDir(cache_dir)`<br/>`SetCfProxyConfig(enabled, user_domain)`<br/>`PromoteCfproxyDomainForDc(dc_id, is_media, domain)`<br/>`SetFlowsealPerDcEnabled(enabled)`, `IsFlowsealPerDcEnabled()`<br/>`SetFlowsealDcDomain(dc_id, is_media, domain)`<br/>`SetFlowsealDcDomainsJson(json)`, `ClearFlowsealDcDomains()`, `GetFlowsealDcConfigJson()`<br/>`SetDohMode(mode)`, `GetDohMode()`<br/>`SetTlsEnabled(enabled)`, `IsTlsEnabled()`<br/>`SetTlsRecordPaddingEnabled(enabled)`, `IsTlsRecordPaddingEnabled()`<br/>`SetTlsClientHelloSplitEnabled(enabled)`, `IsTlsClientHelloSplitEnabled()`<br/>`SetTlsSplitOptions(mode, delay_ms, record_fragment)`<br/>`SetTlsFingerprintProfile(profile)`, `GetTlsFingerprintProfile()`<br/>`SetSecret(secret)`, `GetSecretWithPrefix()` | Выбор DoH (`auto`, `system_only`, `yandex`, `adguard`, `cloudflare_clean`, `comss`), управление Worker/Flowseal per-DC маршрутами, параметрами разрезания `ClientHello` (`sni_mid`, `byte_2`, `byte_5`, `multisplit`, задержка, record fragment), TLS 1.3 padding, профилем отпечатка и секретами (`0` успех, `-1` ошибка). |
| **Media Rescue и Anti-Block** | `SetTlsSplitAllDomainsEnabled(enabled)`, `IsTlsSplitAllDomainsEnabled()`<br/>`SetWsHttpFallbackEnabled(enabled)`, `IsWsHttpFallbackEnabled()`<br/>`SetMediaGatewayMode(mode)`, `GetMediaGatewayMode()`<br/>`SetSocks5SafeMediaHandshakeEnabled(enabled)`, `IsSocks5SafeMediaHandshakeEnabled()`<br/>`SetMediaCdnStripeEnabled(enabled)`, `IsMediaCdnStripeEnabled()` | Сплит SNI на всех доменах, откат на HTTP 80 WS, политика медиа-IP Worker (`0`/`1`/`2`), безопасный хэндшейк медиа в SOCKS5 и полосовое распределение загрузок по здоровым CDN-доменам. |
| **Настройки `SOCKS5`** | `SetSocks5Auth(username, password)`<br/>`SetSocks5Optimistic(enabled)`, `IsSocks5Optimistic()`<br/>`SetSocks5UplinkMode(mode)`, `GetSocks5UplinkMode()` | Учётные данные `RFC 1929`, переключение оптимистичного `0x05, 0x00` и выбор аплинка (`0` = Worker, `1` = Flowseal). |
| **`AutoPilot` и единый JSON-контракт настроек** | `SetAutoPilotEnabled(enabled)`, `IsAutoPilotEnabled()`<br/>`SetAutoPilotMode(mode)`, `GetAutoPilotMode()`<br/>`StartAutoCalibration(network_key, local_mode, force_recalibrate, timeout_ms)`<br/>`CancelAutoCalibration()`, `GetAutoCalibrationStatusJson()`, `ResetAutoCalibrationCache()`<br/>`GetEngineSettingsSchemaJson()`, `GetEngineSettingsJson()`, `ApplyEngineSettingsJson(json)` | Режимы `0` (`OFF`), `1` (`FULL_AUTO`), `2` (`EMERGENCY_RESCUE`), запуск/отмена калибровки, сброс кэша профилей и инспекция/применение всех `33` настроек движка единым JSON-объектом (возвращает число применённых ключей или `-1` при ошибке). |
| **Телеметрия и память** | `GetStats()`, `GetStatsJson()`, `GetUsefulRxSliJson()`<br/>`GetTransportPoolStatusJson()`, `GetWarmPoolStatusJson()`<br/>`GetDomainBalancerStatusJson()`, `GetDialBudgetStatsJson()`<br/>`GetNodeIndependenceStatusJson()`, `GetTlsObservabilityStatusJson()`<br/>`FreeString(ptr)` | Детальная JSON-телеметрия по трафику, SLI, состоянию пулов, скорингу DC, бюджету диалов, независимости узлов, TLS и 3-плоскостному состоянию `AutoPilot`. |
| **Проберы и встроенный бенчмарк** | `PingHost(host, port, timeout_ms)`<br/>`PingWorker(domain, timeout_ms)`<br/>`ProbeTransportHealth(mode, domain, timeout_ms)`<br/>`StartEngineBenchmark(config_json)`<br/>`GetEngineBenchmarkStatusJson()`, `StopEngineBenchmark()` | Замер TCP RTT, проверка Worker (`ONLINE`/`RATE_LIMITED_429`/`OFFLINE`), проверка маршрутов `0..=3` и запуск/опрос/остановка изолированного бенчмарка внутри процесса. |

### 5.2. Android JNI-мост (`65` функций `MirrlyEngineController`)

При сборке под `target_os = "android"` или с `--features jni` экспортируются методы класса `org.telegram.messenger.mirrly.MirrlyEngineController`:
* **Жизненный цикл и секреты**: `nativeStartSocks5`, `nativeStartMtproto`, `nativeStopProxy`, `nativeStopSocks5`, `nativeStopMtproto`, `nativeSoftReconnect`, `nativeGetStatsJson`, `nativeGenerateSecret`, `nativeSetSecret`, `nativeSetVerboseLogging`, `nativeSetRuntimeWorkerThreads`.
* **Сеть, питание и сокеты**: `nativeOnNetworkStateChanged`, `nativeOnScreenWake`, `nativeOnScreenStateChanged`, `nativeResetNetworkSockets`, `nativeSetPoolSize`, `nativeSetZombiePoolMaxAgeSecs`, `nativeSetSocketBufferSizes`, `nativeSetMaxSocketBufferCeiling`, `nativeSetTcpNoDelay`, `nativeSetTcpMss`, `nativeSetDialThrottlingEnabled`, `nativeSetBatteryQoSLevel`, `nativeSetDevicePowerTelemetry`.
* **TLS, DoH, SOCKS5 и Flowseal**: `nativeSetCfProxyCacheDir`, `nativeSetCfProxyConfig`, `nativeSetDohMode`, `nativeSetTlsEnabled`, `nativeIsTlsEnabled`, `nativeSetTlsClientHelloSplit`, `nativeSetTlsSplitOptions`, `nativeSetTlsRecordPaddingEnabled`, `nativeSetTlsFingerprintProfile`, `nativeSetFlowsealPerDcEnabled`, `nativeIsFlowsealPerDcEnabled`, `nativeSetFlowsealDcDomain`, `nativeSetFlowsealDcDomainsJson`, `nativeClearFlowsealDcDomains`, `nativeGetFlowsealDcConfigJson`, `nativeSetSocks5Optimistic`, `nativeSetSocks5UplinkMode`.
* **Media Rescue**: `nativeSetTlsSplitAllDomainsEnabled`, `nativeIsTlsSplitAllDomainsEnabled`, `nativeSetWsHttpFallbackEnabled`, `nativeIsWsHttpFallbackEnabled`, `nativeSetMediaGatewayMode`, `nativeGetMediaGatewayMode`, `nativeSetSocks5SafeMediaHandshakeEnabled`, `nativeIsSocks5SafeMediaHandshakeEnabled`, `nativeSetMediaCdnStripeEnabled`, `nativeIsMediaCdnStripeEnabled`.
* **AutoPilot, Settings ABI и Benchmark**: `nativeSetAutoPilotEnabled`, `nativeIsAutoPilotEnabled`, `nativeSetAutoPilotMode`, `nativeGetAutoPilotMode`, `nativeGetEngineSettingsSchemaJson`, `nativeGetEngineSettingsJson`, `nativeApplyEngineSettingsJson`, `nativeStartAutoCalibration`, `nativeCancelAutoCalibration`, `nativeGetAutoCalibrationStatusJson`, `nativeResetAutoCalibrationCache`, `nativeStartBenchmark`, `nativeGetBenchmarkStatusJson`, `nativeStopBenchmark`.

---

## 6. Изолированный бенчмарк и симулятор мобильных сетей (`mirrlyengine::bench`)

Модуль `src/bench/` (включается фичей `bench-runner`, а расширенный драйвер внешних бинарников — фичей `bench-cli`) позволяет запускать диагностику внутри клиентского приложения через `StartEngineBenchmark`, а также служит библиотечной основой для отдельного проекта [MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench) (Android-приложение + ПК CLI `mirrlybench` и HTML-просмотрщик отчётов). Внутренние прогоны полностью изолированы от глобального `STATS` и рабочих слушателей движка.

### Поддерживаемые сценарии и драйверы
* **Синтетические и энерготесты**: `quick`, `ab_compare`, `energy_soak`, `energy_survival` (проверка 4 доменов Flowseal, переходов Screen OFF/ON и уровней QoS `0`/`1`/`2`), `proxy_thermal_audit`, `gauntlet`, `offline_battery`, `full`.
* **Симулятор мобильных сетей РФ (`src/bench/carrier_sim.rs`)**:
  * Режимы `ru_carriers` (локальный симулятор) и `ru_carriers_live` (через живую сеть) моделируют 6 профилей: `ru_mts`, `ru_megafon`, `ru_yota`, `ru_beeline`, `ru_t2`, `ru_metro_edge`, а также интерактивный локальный релей поверх Wi-Fi.
* **Чёрноящичный драйвер бинарников и движков (`bin_harness.rs`, `external_engine.rs`)**:
  * Запуск и A/B-сравнение скомпилированных `.dll` / `.so` / `.dylib` или сторонних прокси (`mirrly-so`, `tg-ws-proxy`, `mtg`, `telemt`, `cmd`, `attach`) в изолированном дочернем процессе по протоколам `socks5`, `socks5-live`, `mtproto`, `mtproto-faketls`, `mtproto-live`, `live-socks5`, `live-mtproto`.
* **Визуализация и CLI**: сам CLI-раннер `mirrlybench` и интерактивный HTML-просмотрщик отчётов вынесены в репозиторий [MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench) (`desktop/`).

### Результаты замеров `MirrlyEngine V6` (`v6.0.0`)

Стенд: `Windows x86_64` (`mirrlyengine.dll`, релизная сборка), последовательные прогоны через `mirrlybench` (длительность от `60` с на режим, реальная сеть без локальных моков для `live`-режимов):

| Режим | Длит. | Балл (шкала) | Доставка / Устойчивость | Задержка `p50` / `p99` | CPU / Пиковый RSS | Простой (энергия / wakeups) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`energy_survival`** (4 домена Flowseal, Screen OFF/ON, QoS `0`/`1`/`2`) | `62` с | **`1239`** (open ref-1000)<br/>`1000/1000` survival | `100.00%` (`2624/2624`)<br/>Wake: `100.0%` (`8` зомби поймано, `0` зависаний) | `23.73` / `63.14` мс<br/>Wake `p50`: `31.6` мс | `2.37%` / `17.2` МиБ<br/>QoS `0->2`: `-92.5%` CPU, `-91.5%` power | `0.45` мВт / `0.00` в с<br/>`5.71` мДж/МиБ (`0.04` мАч/100 МиБ) |
| **`quick --live`** (loopback + крипто-ядра + live-пробы) | `72.4` с | **`1208`** (open ref-1000) | `18 603.3` Мбит/с sustained (`23 965.7` peak)<br/>`1018` rps, `throttle 0.99`, `0` утечек сокетов | `15.82` / `16.37` мс | `7.90%` / `19.8` МиБ | `0.00%` / `0` wakeups в standby |
| **`mtproto-live`** (реальная сеть, изолированный PID) | `61.6` с | **`863`** (open ref-1000)<br/>`1000/1000` survival | `100.00%` (`446/446`)<br/>Wake: `100.0%` | `130.55` / `905.85` мс<br/>Wake `p50`: `372.2` мс | `0.03%` / `13.4` МиБ | `0.73` мВт / `0.00` в с (`0.001%` CPU) |
| **`socks5-live`** (реальная сеть, изолированный PID) | `62` с | **`851`** (open ref-1000)<br/>`998/1000` survival | `99.56%` (`452/454`)<br/>Wake: `100.0%` | `121.46` / `873.65` мс<br/>Wake `p50`: `373.3` мс | `0.04%` / `12.2` МиБ | `0.53` мВт / `0.00` в с (`0.000%` CPU) |
| **`ru_carriers_live`** (6 профилей операторов РФ через живую сеть) | `108.2` с | **`871/1000`** overall | `5 PASS`, `1 WARN`, `0 FAIL`<br/>`CGNAT`: `100.0%`, `DPI`: `6/6` обход | `201.17` / `808.88` мс | `0.01%` / `11.3` МиБ | — |

По профилям `ru_carriers_live`: `MTS` `895` (`PASS`, `97.5%`), `MegaFon` `897` (`PASS`, `97.4%`), `T2` `872` (`PASS`, `95.5%`), `Yota` `857` (`PASS`, `97.7%`), `Beeline` `855` (`PASS`, `95.1%`), `Metro / Weak LTE` `854` (`WARN`, `89.5%`). Live-проба в `quick --live`: `pclead.co.uk` — `ALIVE` (`252` мс, `TLL`, `FLOWSEAL_WS_80`), прямой `149.154.167.51` — `CONNECT_TIMEOUT`.

---

## 7. Структура репозитория, сборка и тестирование

### Дерево файлов

```text
mirrlyengine/
├── .cargo/
│   └── config.toml                              # Флаги линковки Android (16 KiB page size, SHA-1 build-id, aes_armv8)
├── .github/
│   └── workflows/ci.yml                         # CI: Windows, Linux, macOS, iOS, Android (4 ABI) + проверка C-заголовка
├── docs/
│   └── assets/
│       └── logo.png                             # Логотип проекта
├── include/
│   ├── mirrlyengine.h                           # Канонический C/C++/Swift заголовок (101 функция C-FFI)
│   └── module.modulemap                         # Clang/Swift modulemap для Apple XCFramework
├── src/
│   ├── bench/                                   # Изолированный бенчмарк, energy_survival, carrier_sim и bin_harness
│   │   ├── bin_harness.rs
│   │   ├── carrier_sim.rs
│   │   ├── energy_survival.rs
│   │   ├── external_engine.rs
│   │   ├── metrics.rs
│   │   ├── mock_upstream.rs
│   │   ├── mod.rs
│   │   ├── scenarios.rs
│   │   └── tls_cert.rs
│   ├── autopilot.rs                             # Автономный 3-режимный AutoPilot, 3-plane escalation и кэш профилей
│   ├── balancer.rs                              # Пер-DC скоринг доменов и BalancerHealthSummary
│   ├── bridge.rs                                # Двунаправленный мост TCP <-> WebSocket
│   ├── budget.rs                                # Семафор DialBudget и DNS Singleflight
│   ├── cf_h2.rs                                 # Мультиплексированный HTTP/2 POST /api транспорт для Flowseal медиа
│   ├── cfproxy.rs                               # Anycast CDN (Flowseal), Worker WSS, DoH, Happy Eyeballs
│   ├── config.rs                                # Атомарные настройки, секреты, FakeTLS-домен, QoS и sysfs-телеметрия
│   ├── crypto.rs                                # AES-256-CTR (Obfuscated2) и MsgSplitter
│   ├── faketls.rs                               # Рукопожатие и фрейминг FakeTLS (ee-секреты)
│   ├── generation_guard.rs                      # Изоляция поколений сети и конфигурации
│   ├── lib.rs                                   # 101 C-FFI и 65 JNI экспортов, Tokio runtime, Settings JSON ABI
│   ├── network_profile.rs                       # NetworkProfile (keep-alive 15..120 с, IP-политика) и SLI
│   ├── node_independence.rs                     # Диверсификация кандидатов по ASN / префиксам / CF-RAY
│   ├── platform.rs                              # Адаптер ОС (Android, Linux, Windows, macOS, iOS)
│   ├── prober.rs                                # Нативные проберы PingHost, PingWorker, ProbeTransportHealth
│   ├── proxy.rs                                 # Локальный MTProto-сервер и шардированный WsPool
│   ├── recovery.rs                              # Ступенчатое восстановление и карантин маршрутов
│   ├── socks5.rs                                # Локальный SOCKS5-сервер (RFC 1928/1929) и Socks5WarmSlot
│   ├── tls_observability.rs                     # Метрики TLS-сессий и возобновления рукопожатий
│   └── ws.rs                                    # WebSocket, TLS 1.3 record padding, ClientHello split
├── tests/                                       # 17 интеграционных тестовых наборов (75 тестов)
│   ├── adversarial_socket_buffer_challenge.rs
│   ├── background_generation_guard.rs
│   ├── balancer_per_dc_scoring.rs
│   ├── bench_isolation.rs
│   ├── bridge_lifecycle.rs
│   ├── cfproxy_429_quarantine.rs
│   ├── cfproxy_scope_isolation.rs
│   ├── cross_platform_contract.rs
│   ├── native_heartbeat_contract.rs
│   ├── network_anti_flapping.rs
│   ├── offline_and_energy_efficiency.rs
│   ├── recovery_fault_injection.rs
│   ├── socket_buffer_runtime.rs
│   ├── socks5_worker_transport.rs
│   ├── tls_disabled_transport.rs
│   ├── transport_pool_contract.rs
│   └── worker_failover_flow_drain.rs
├── Cargo.toml                                   # Манифест крейта (cdylib, staticlib, rlib)
├── Cargo.lock                                   # Зафиксированное дерево зависимостей
├── LICENSE                                      # GNU GPLv3
└── README.md
```

### Проверка заголовка и запуск всех тестов (`227` тестов со всеми фичами)

На Windows (из окружения Visual Studio Build Tools 2022 `vcvars64.bat`):

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /TC /Zs /WX /I . include\mirrlyengine.h
cargo test --locked --all-features
cargo test --locked --features heartbeat-test-utils
```

На Linux и macOS:

```bash
cc -std=c99 -Wall -Wextra -Werror -fsyntax-only -I. include/mirrlyengine.h
cargo test --locked --all-features
```

При `--all-features` на Windows прогон включает `152` модульных теста (`src/`) и `75` интеграционных/контрактных тестов (`tests/`) — суммарно `227` тестов (и `219` тестов при `--features heartbeat-test-utils`).

### Сборка бинарных артефактов для целевых платформ

```bash
# 1. Десктопная сборка (Windows .dll/.lib, Linux .so/.a, macOS .dylib/.a)
cargo build --locked --release

# 2. Сборка под все 4 архитектуры Android (с поддержкой страниц 16 KiB из .cargo/config.toml)
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 --platform 23 -o target/jniLibs build --locked --release

# Очистка отладочных символов и проверка 16 KiB выравнивания (arm64-v8a / x86_64 -> 0x4000)
llvm-strip --strip-all --remove-section=.comment --remove-section=.note.GNU-stack \
  target/jniLibs/arm64-v8a/libmirrlyengine.so
llvm-readelf -lW target/jniLibs/arm64-v8a/libmirrlyengine.so

# 3. Сборка XCFramework для iOS (на macOS)
cargo build --locked --release --target aarch64-apple-ios
cargo build --locked --release --target aarch64-apple-ios-sim
cargo build --locked --release --target x86_64-apple-ios
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libmirrlyengine.a -headers include \
  -library target/aarch64-apple-ios-sim/release/libmirrlyengine.a -headers include \
  -output target/MirrlyEngine.xcframework
```

---

## 8. Безопасность, приватность и лицензия

* **Строгая верификация сертификатов**: внешние TLS-соединения проверяют цепочку сертификатов через корневое хранилище `webpki_roots::TLS_SERVER_ROOTS` и валидируют SNI.
* **Отсутствие платформенных блокировок**: движок не проверяет подпись APK или имя пакета хост-приложения и работает идентично на всех 5 поддерживаемых ОС.
* **Локальная обработка**: весь трафик маршрутизируется в памяти процесса между локальным сокетом `127.0.0.1` и выбранным восходящим шлюзом без сторонней аналитики.
* **Лицензия**: проект распространяется на условиях `GNU General Public License v3.0` (см. [LICENSE](LICENSE)).

---

## 9. Экосистема и ссылки

* **[Mirrly TG Proxy](https://github.com/joycecurcirt539-dot/Mirrly-TG-Proxy)**: Android-клиент локального прокси (`MTProto` / `SOCKS5` на базе `libmirrlyengine.so` через JNA) и системного VPN.
* **[MirrlyGram](https://github.com/joycecurcirt539-dot/MirrlyGram)**: модифицированный клиент Telegram для Android со встроенным `libmirrlyengine.so` (через JNI-мост `MirrlyEngineController`).
* **Mirrly Proxy (Windows Desktop)**: десктопный клиент на базе Rust/Tauri, подключающий `mirrlyengine` как прямую `rlib`-зависимость.
* **[MirrlyBench](https://github.com/joycecurcirt539-dot/MirrlyBench)**: бенчмарк для Android и ПК (`desktop/`, `mirrlybench` CLI и HTML-отчёты), использующий `mirrlyengine` (`feature = "bench-cli"`).
* **[Flowseal](https://github.com/Flowseal)**: автор концепции маршрутизации трафика Telegram через Anycast CDN и WebSocket-сессии Cloudflare (`tg-ws-proxy`).
* **Официальный Telegram-канал**: [@WhyOKyHb](https://t.me/WhyOKyHb) (новости разработки и релизы).

---

## Динамика звёзд

<a href="https://www.star-history.com/?repos=joycecurcirt539-dot%2Fmirrlyengine&type=timeline&logscale=&releases=&legend=top-right">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=joycecurcirt539-dot/mirrlyengine&type=timeline&theme=dark&logscale&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=joycecurcirt539-dot/mirrlyengine&type=timeline&theme=light&logscale&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=joycecurcirt539-dot/mirrlyengine&type=timeline&logscale&legend=top-left" />
 </picture>
</a>
