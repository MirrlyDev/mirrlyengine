use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Constants & Configuration
// ---------------------------------------------------------------------------

// Controls TCP_NODELAY on proxy and WebSocket sockets (default true to eliminate Delayed ACK stalls; toggled via SetTcpNoDelay).
pub static TCP_NODELAY: AtomicBool = AtomicBool::new(true);
pub static SOCKS5_OPTIMISTIC_RESPONSE: AtomicBool = AtomicBool::new(true);

pub const SOCKS5_UPLINK_WORKER: i32 = 0;
pub const SOCKS5_UPLINK_FLOWSEAL: i32 = 1;
pub static SOCKS5_UPLINK_MODE: AtomicI32 = AtomicI32::new(SOCKS5_UPLINK_WORKER);

#[inline]
pub fn get_socks5_uplink_mode() -> i32 {
    SOCKS5_UPLINK_MODE.load(Ordering::Relaxed)
}

#[inline]
pub fn set_socks5_uplink_mode(mode: i32) {
    SOCKS5_UPLINK_MODE.store(mode, Ordering::Relaxed);
}

const TLS_FP_CHROME: u8 = 0;
const TLS_FP_FIREFOX: u8 = 1;
const TLS_FP_SAFARI: u8 = 2;
const TLS_FP_IOS: u8 = 3;
const TLS_FP_RANDOMIZED: u8 = 4;

static TLS_FINGERPRINT_PROFILE: AtomicU8 = AtomicU8::new(TLS_FP_CHROME);

#[inline]
pub fn get_tls_fingerprint_profile() -> &'static str {
    match TLS_FINGERPRINT_PROFILE.load(Ordering::Acquire) {
        TLS_FP_FIREFOX => "firefox",
        TLS_FP_SAFARI => "safari",
        TLS_FP_IOS => "ios",
        TLS_FP_RANDOMIZED => "randomized",
        _ => "chrome",
    }
}

#[inline]
pub fn set_tls_fingerprint_profile(canonical: &str) {
    let code = match canonical {
        "firefox" => TLS_FP_FIREFOX,
        "safari" => TLS_FP_SAFARI,
        "ios" => TLS_FP_IOS,
        "randomized" => TLS_FP_RANDOMIZED,
        _ => TLS_FP_CHROME,
    };
    TLS_FINGERPRINT_PROFILE.store(code, Ordering::Release);
}
pub const DEFAULT_RECV_BUF: usize = 0;
pub const DEFAULT_SEND_BUF: usize = 0;
pub const DEFAULT_MTPROTO_STANDBY_PER_ACTIVE_SLOT: i32 = 2;

/// Profile-aware absolute idle timeout for active bridges.
/// Data idle != dead: a flow with active transport health (PONG frames / TCP keepalive)
/// remains open across idle pauses up to 15 minutes without prematurely closing active
/// sessions, while capping resource leaks on abandoned flows.
pub fn profile_aware_absolute_idle_timeout() -> Duration {
    let _ = (
        is_power_save_mode(),
        is_screen_on(),
        crate::network_profile::is_constrained_fast(),
    );
    Duration::from_secs(15 * 60)
}

/// Helper struct representing a bounded range [min .. max] for adaptive network calibration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveRange<T> {
    pub min: T,
    pub max: T,
}

impl<T: Ord + Copy> AdaptiveRange<T> {
    pub const fn new(min: T, max: T) -> Self {
        Self { min, max }
    }

    pub fn clamp(&self, val: T) -> T {
        val.clamp(self.min, self.max)
    }
}

pub const ESTABLISHMENT_BUDGET_MOBILE_RANGE: AdaptiveRange<usize> = AdaptiveRange::new(2, 8);
pub const ESTABLISHMENT_BUDGET_WIFI_RANGE: AdaptiveRange<usize> = AdaptiveRange::new(4, 12);
pub const BACKGROUND_BUDGET_MOBILE_RANGE: AdaptiveRange<usize> = AdaptiveRange::new(1, 3);
pub const BACKGROUND_BUDGET_WIFI_RANGE: AdaptiveRange<usize> = AdaptiveRange::new(2, 6);

pub const DIAL_TIMEOUT_WIFI_RANGE_MS: AdaptiveRange<u64> = AdaptiveRange::new(1500, 5000);
pub const DIAL_TIMEOUT_MOBILE_RANGE_MS: AdaptiveRange<u64> = AdaptiveRange::new(2500, 9000);
pub const HAPPY_EYEBALLS_RANGE_MS: AdaptiveRange<u64> = AdaptiveRange::new(80, 800);

/// Adaptive establishment and background concurrency budgets.
/// Calibrated against current network profile: RTT, jitter, downlink throughput, power state, and thermal QoS.
pub fn adaptive_establishment_budget(is_mobile: bool) -> (usize, usize) {
    let qos = get_battery_qos_level();
    if qos >= 2 {
        // Severe thermal/drain protection: allow minimal user-flow dials and halt background prewarms.
        return (if is_mobile { 1 } else { 2 }, 0);
    }

    let (rtt, jitter, downstream_bps, est_down_kbps) = crate::network_profile::sli_metrics_fast();
    let down_kbps = if downstream_bps > 0 {
        downstream_bps / 1000
    } else {
        est_down_kbps as u64
    };
    let is_congested = crate::network_profile::is_congested_fast() || (rtt > 600) || (jitter > 300);
    let power_save = is_power_save_mode();

    let (est, bg) = if is_mobile {
        let est = if power_save || is_congested {
            2
        } else if rtt > 0 && rtt < 100 && down_kbps > 20_000 {
            if down_kbps > 50_000 && rtt < 60 { 8 } else { 6 }
        } else if rtt > 0 && rtt < 250 && down_kbps > 5_000 {
            5
        } else {
            // Cold start default on mobile LTE: enough parallelism for multi-DC without TLS storm
            4
        };
        let bg = if power_save || is_congested { 1 } else { 2 };
        (ESTABLISHMENT_BUDGET_MOBILE_RANGE.clamp(est), BACKGROUND_BUDGET_MOBILE_RANGE.clamp(bg))
    } else {
        let est = if power_save || is_congested {
            4
        } else if (rtt > 0 && rtt < 40 && down_kbps > 50_000) || down_kbps > 100_000 {
            12
        } else if (rtt > 0 && rtt < 80 && down_kbps > 25_000) || down_kbps > 40_000 {
            10
        } else if rtt > 0 && rtt < 150 {
            8
        } else {
            6
        };
        let bg = if power_save || is_congested { 2 } else if est >= 10 { 4 } else { 3 };
        (ESTABLISHMENT_BUDGET_WIFI_RANGE.clamp(est), BACKGROUND_BUDGET_WIFI_RANGE.clamp(bg))
    };

    if qos == 1 {
        (
            est.min(if is_mobile { 3 } else { 5 }),
            bg.min(if is_mobile { 1 } else { 2 }),
        )
    } else {
        (est, bg)
    }
}

/// Adaptive dial phase timeout calibrated to radio channel characteristics.
pub fn adaptive_dial_timeout(is_mobile: bool) -> Duration {
    let (rtt, jitter, _, _) = crate::network_profile::sli_metrics_fast();

    if is_mobile {
        let base_ms = if rtt > 0 {
            (rtt as u64) * 4 + jitter * 3 + 1500
        } else {
            4000
        };
        Duration::from_millis(DIAL_TIMEOUT_MOBILE_RANGE_MS.clamp(base_ms))
    } else {
        let base_ms = if rtt > 0 {
            (rtt as u64) * 3 + jitter * 2 + 1000
        } else {
            2500
        };
        Duration::from_millis(DIAL_TIMEOUT_WIFI_RANGE_MS.clamp(base_ms))
    }
}

/// Physical parallel dial throttling inside ws.rs (`true` when user enabled OR thermal/drain QoS active)
pub fn adaptive_parallel_socket_limit() -> usize {
    let qos = get_battery_qos_level();
    if qos >= 2 {
        return 1;
    }
    let (rtt, jitter, _, _) = crate::network_profile::sli_metrics_fast();
    let constrained = crate::network_profile::is_constrained_fast();
    let congested = crate::network_profile::is_congested_fast();
    let power_save = is_power_save_mode();
    let base = if constrained {
        if power_save || congested || rtt > 500 || jitter > 250 {
            2
        } else if rtt > 0 && rtt < 100 {
            4
        } else {
            3
        }
    } else if congested || power_save {
        4
    } else if rtt > 0 && rtt < 50 {
        8
    } else {
        6
    };
    if qos == 1 {
        base.min(2)
    } else {
        base
    }
}

/// Adaptive WebSocket pool connect timeout in seconds.
pub fn adaptive_ws_connect_timeout() -> f64 {
    let (rtt, jitter, _, _) = crate::network_profile::sli_metrics_fast();
    let constrained = crate::network_profile::is_constrained_fast();
    let secs = if rtt > 0 {
        ((rtt as f64) * 4.0 + (jitter as f64) * 2.0 + 3000.0) / 1000.0
    } else if constrained {
        10.0
    } else {
        8.0
    };
    secs.clamp(4.0, 14.0)
}


pub const BRIDGE_WRITE_TIMEOUT: Duration = Duration::from_secs(45);
pub const WS_HEARTBEAT_CHECK_INTERVAL: Duration = Duration::from_secs(5);
pub const WS_POOL_HOUSEKEEP_INTERVAL: Duration = Duration::from_secs(30);
pub const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
// Control writes tolerate the same network stalls as payload writes.
pub const WS_CONTROL_TIMEOUT: Duration = Duration::from_secs(45);
pub const WS_BRIDGE_CHUNK_SIZE: usize = 64 * 1024;

pub const WS_POOL_REUSE_MAX_AGE: f64 = 120.0;

pub const CFPROXY_CACHE_FILE_NAME: &str = "cfproxy-domains-cache.txt";
pub const CFPROXY_REFRESH_INTERVAL: Duration = Duration::from_secs(12 * 3600);
pub const CFPROXY_429_COOLDOWN: Duration = Duration::from_secs(45);
pub const CFPROXY_429_MAX_COOLDOWN: Duration = Duration::from_secs(300);

pub const MIN_SOCKET_BUFFER: i32 = 32 * 1024;
pub const DEFAULT_MAX_SOCKET_BUFFER: i32 = 2 * 1024 * 1024;
pub const HIGH_THROUGHPUT_MAX_SOCKET_BUFFER: i32 = 8 * 1024 * 1024;

/// Backward-compatible alias for existing code
pub const MAX_SOCKET_BUFFER: i32 = DEFAULT_MAX_SOCKET_BUFFER;

/// Dynamic atomic ceiling for TCP / SOCKS5 sockets (defaults to 2 MiB)
pub static MAX_SOCKET_BUFFER_CEILING: AtomicI32 = AtomicI32::new(DEFAULT_MAX_SOCKET_BUFFER);

#[inline]
pub fn max_socket_buffer() -> i32 {
    let ceiling = MAX_SOCKET_BUFFER_CEILING.load(Ordering::Relaxed);
    match get_battery_qos_level() {
        2 => ceiling.min(128 * 1024),
        1 => ceiling.min(256 * 1024),
        _ => ceiling,
    }
}

#[inline]
pub fn set_max_socket_buffer_ceiling(ceiling: i32) {
    let clamped = ceiling.clamp(MIN_SOCKET_BUFFER, HIGH_THROUGHPUT_MAX_SOCKET_BUFFER);
    MAX_SOCKET_BUFFER_CEILING.store(clamped, Ordering::Relaxed);
}

pub static REQUESTED_RECV_BUF: AtomicI32 = AtomicI32::new(DEFAULT_RECV_BUF as i32);
pub static REQUESTED_SEND_BUF: AtomicI32 = AtomicI32::new(DEFAULT_SEND_BUF as i32);
pub static RECV_BUF: AtomicI32 = AtomicI32::new(DEFAULT_RECV_BUF as i32);
pub static SEND_BUF: AtomicI32 = AtomicI32::new(DEFAULT_SEND_BUF as i32);
pub static LAST_OS_RECV_BUF: AtomicI32 = AtomicI32::new(0);
pub static LAST_OS_SEND_BUF: AtomicI32 = AtomicI32::new(0);
pub static SOCKETS_CONFIGURED_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static LAST_LOGGED_OS_BUFFER_PAIR: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SocketBufferStatus {
    pub configured_recv_bytes: i32,
    pub configured_send_bytes: i32,
    pub clamped_recv_bytes: i32,
    pub clamped_send_bytes: i32,
    pub last_os_recv_bytes: i32,
    pub last_os_send_bytes: i32,
    pub sockets_configured_total: u64,
    pub autotune_baseline: bool,
    #[serde(default)]
    pub effective_max_ceiling: i32,
}

pub fn get_socket_buffer_status() -> SocketBufferStatus {
    let configured_recv = REQUESTED_RECV_BUF.load(Ordering::Relaxed);
    let configured_send = REQUESTED_SEND_BUF.load(Ordering::Relaxed);
    let clamped_recv = RECV_BUF.load(Ordering::Relaxed);
    let clamped_send = SEND_BUF.load(Ordering::Relaxed);
    let autotune = clamped_recv == 0 && clamped_send == 0;
    SocketBufferStatus {
        configured_recv_bytes: configured_recv,
        configured_send_bytes: configured_send,
        clamped_recv_bytes: clamped_recv,
        clamped_send_bytes: clamped_send,
        last_os_recv_bytes: LAST_OS_RECV_BUF.load(Ordering::Relaxed),
        last_os_send_bytes: LAST_OS_SEND_BUF.load(Ordering::Relaxed),
        sockets_configured_total: SOCKETS_CONFIGURED_TOTAL.load(Ordering::Relaxed),
        autotune_baseline: autotune,
        effective_max_ceiling: max_socket_buffer(),
    }
}

pub static MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED: AtomicI32 =
    AtomicI32::new(DEFAULT_MTPROTO_STANDBY_PER_ACTIVE_SLOT);
pub static LOG_VERBOSE: AtomicBool = AtomicBool::new(false);
/// Set by the Android connectivity observer. Wi-Fi keeps the existing tuning;
/// cellular uses a smaller shared dial budget and a conservative idle pool.
/// Defaults to `true` on Android (cellular profile enabled by default) and `false` on desktop/iOS.
pub static MOBILE_NETWORK: AtomicBool = AtomicBool::new(cfg!(target_os = "android"));
/// Mirrors `NetworkProfile.screen_on` for lock-free checks in warm pools, heartbeats, and timers.
pub static SCREEN_ON: AtomicBool = AtomicBool::new(true);
/// Mirrors `NetworkProfile.power_save_mode` for lock-free checks in socket options and pools.
pub static POWER_SAVE_MODE: AtomicBool = AtomicBool::new(false);
/// Wakes sleeping warm-pool housekeepers and heartbeat loops immediately on screen wakeup.
pub static SCREEN_WAKE_NOTIFY: Lazy<tokio::sync::Notify> = Lazy::new(tokio::sync::Notify::new);
/// Notifies live WebSocket bridges whenever `screen_on` or `power_save_mode` changes
/// (both wake and sleep transitions) so kernel TCP keepalive and heartbeat schedules adapt immediately.
pub static POWER_STATE_NOTIFY: Lazy<tokio::sync::Notify> = Lazy::new(tokio::sync::Notify::new);
/// Notifies offline waiters when host network transitions back to online.
pub static NETWORK_ONLINE_NOTIFY: Lazy<tokio::sync::Notify> = Lazy::new(tokio::sync::Notify::new);

#[inline]
pub fn is_screen_on() -> bool {
    SCREEN_ON.load(Ordering::Relaxed)
}

#[inline]
pub fn is_power_save_mode() -> bool {
    POWER_SAVE_MODE.load(Ordering::Relaxed)
}

/// Throttling of concurrent dial attempts (enabled by default to prevent mobile TLS storms).
pub static DIAL_THROTTLING_ENABLED: AtomicBool = AtomicBool::new(true);

pub fn is_dial_throttling_enabled() -> bool {
    DIAL_THROTTLING_ENABLED.load(Ordering::Relaxed)
}

#[inline]
pub fn is_dial_throttling_effective(is_mobile: bool) -> bool {
    let qos = get_battery_qos_level();
    qos >= 1 || (DIAL_THROTTLING_ENABLED.load(Ordering::Relaxed) && is_mobile)
}

pub fn set_dial_throttling_enabled(enabled: bool) {
    DIAL_THROTTLING_ENABLED.store(enabled, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Transport Pool & Concurrency Metrics (MOB-016)
// ---------------------------------------------------------------------------

pub const MTPROTO_MIN_STANDBY: i32 = 1;
pub const MTPROTO_MAX_STANDBY: i32 = 4;

/// Computes the effective MTProto standby socket limit per active DC slot.
/// On mobile: 1 standby socket to keep resource and radio footprint minimal.
/// On Wi-Fi: requested pool size clamped to 1..4 (native upper bound).
pub fn effective_mtproto_standby(requested: i32, is_mobile: bool) -> usize {
    let qos = get_battery_qos_level();
    if qos >= 2 {
        return 1;
    }
    let base = if is_mobile {
        1
    } else {
        requested.clamp(MTPROTO_MIN_STANDBY, MTPROTO_MAX_STANDBY) as usize
    };
    if qos == 1 {
        base.min(2)
    } else {
        base
    }
}

/// Global establishment (dial) budget.
/// Dynamically scales within [1 .. 5] on mobile and [3 .. 8] on Wi-Fi.
pub fn global_establishment_budget(is_mobile: bool) -> usize {
    adaptive_establishment_budget(is_mobile).0
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TransportPoolStatus {
    pub transport: String,
    pub is_mobile: bool,
    pub mtproto_standby_per_active_slot_requested: i32,
    pub mtproto_standby_per_active_slot_effective: i32,
    pub global_establishment_budget: usize,
    pub socks_concurrent_flows: i64,
}

pub fn get_transport_pool_status(running_transport: &str) -> TransportPoolStatus {
    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let requested = MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED.load(Ordering::Relaxed);
    let effective = effective_mtproto_standby(requested, is_mobile) as i32;
    let budget = global_establishment_budget(is_mobile);
    let flows = if running_transport == "socks5" {
        STATS.connections_active.load(Ordering::Relaxed)
    } else {
        0
    };

    TransportPoolStatus {
        transport: running_transport.to_string(),
        is_mobile,
        mtproto_standby_per_active_slot_requested: requested,
        mtproto_standby_per_active_slot_effective: effective,
        global_establishment_budget: budget,
        socks_concurrent_flows: flows,
    }
}

#[derive(Clone, Default)]
pub struct Cfproxy429State {
    pub until: Option<Instant>,
    pub strikes: i32,
}

// Cloudflare proxy config
pub static CFPROXY_ENABLED: AtomicBool = AtomicBool::new(true);

pub struct CfproxyConfig {
    pub user_domain: String,
    pub domains: Vec<String>,
    pub active: String,
    pub cache_dir: String,
}

pub static CFPROXY: Lazy<RwLock<CfproxyConfig>> = Lazy::new(|| {
    RwLock::new(CfproxyConfig {
        user_domain: String::new(),
        domains: Vec::new(),
        active: String::new(),
        cache_dir: String::new(),
    })
});

pub static CFPROXY_429: Lazy<RwLock<HashMap<String, Cfproxy429State>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

// Flowseal Anycast CDN per-DC routing configuration (independent of Cloudflare Worker `user_domain`).
pub static FLOWSEAL_PER_DC_ENABLED: AtomicBool = AtomicBool::new(true);

// ---------------------------------------------------------------------------
// Media Rescue & Recovery Settings (CDN/domain recovery defaults ON, Worker gateway DEFAULT)
// ---------------------------------------------------------------------------

/// Option 1 (Flowseal CDN + Cloudflare Worker): Split TLS ClientHello SNI on ALL domains
/// (including `.co.uk`, `.com`, and custom worker domains), not just `workers.dev`/`pages.dev`.
pub static TLS_SPLIT_ALL_DOMAINS_ENABLED: AtomicBool = AtomicBool::new(true);

/// Option 2 (Flowseal CDN + Cloudflare Worker): Automatically fall back to port 80 plain HTTP
/// WebSocket (`/apiws` carries end-to-end MTProto encryption) if TLS 443 handshake fails/times out.
pub static WS_HTTP_FALLBACK_ENABLED: AtomicBool = AtomicBool::new(true);

/// Option 3 (Cloudflare Worker only): Target Telegram DC4/DC2 media gateway IP policy.
pub const MEDIA_GATEWAY_DEFAULT: i32 = 0;
pub const MEDIA_GATEWAY_FLOWSEAL_220: i32 = 1;
pub const MEDIA_GATEWAY_PASSTHROUGH: i32 = 2;
pub static MEDIA_GATEWAY_MODE: AtomicI32 = AtomicI32::new(MEDIA_GATEWAY_DEFAULT);

/// Option 4 (Flowseal CDN + Cloudflare Worker · SOCKS5): Wait for upstream WebSocket readiness
/// on media streams before sending `0x05 0x00` SOCKS5 reply so Telegram immediately retries on failure.
pub static SOCKS5_SAFE_MEDIA_HANDSHAKE_ENABLED: AtomicBool = AtomicBool::new(true);

/// Option 5 (Flowseal CDN only): Stripe/rotate concurrent media download streams across top healthy
/// Anycast CDN domains to prevent Cloudflare Edge HTTP 429 rate-limiting under multi-chunk downloads.
pub static MEDIA_CDN_STRIPE_ENABLED: AtomicBool = AtomicBool::new(true);
pub static MEDIA_STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

pub const TLS_SPLIT_MODE_SNI_MID: u8 = 0;
pub const TLS_SPLIT_MODE_BYTE_2: u8 = 1;
pub const TLS_SPLIT_MODE_BYTE_5: u8 = 2;
pub const TLS_SPLIT_MODE_MULTISPLIT: u8 = 3;

pub static TLS_SPLIT_MODE: AtomicU8 = AtomicU8::new(TLS_SPLIT_MODE_SNI_MID);
pub static TLS_SPLIT_DELAY_MS: AtomicU64 = AtomicU64::new(0);
pub static TLS_RECORD_FRAGMENT_ENABLED: AtomicBool = AtomicBool::new(false);

pub const TRANSPORT_ALPN_WS_HTTP11: u8 = 0;
pub const TRANSPORT_ALPN_H2: u8 = 1;
pub const TRANSPORT_ALPN_HTTP80: u8 = 2;
pub static TRANSPORT_ALPN_MODE: AtomicU8 = AtomicU8::new(TRANSPORT_ALPN_WS_HTTP11);

pub const DOH_MODE_AUTO: u8 = 0;
pub const DOH_MODE_SYSTEM_ONLY: u8 = 1;
pub const DOH_MODE_YANDEX: u8 = 2;
pub const DOH_MODE_COMSS: u8 = 3;
pub const DOH_MODE_ADGUARD: u8 = 4;
pub const DOH_MODE_CLOUDFLARE_CLEAN: u8 = 5;
pub static DOH_MODE: AtomicU8 = AtomicU8::new(DOH_MODE_AUTO);
pub static LAST_DOH_PROVIDER: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new("system".to_string()));

/// 0 = adaptive/default mobile 1240, -1 = disable clamp, 536..1460 = explicit TCP MSS bytes.
pub static TCP_MSS_BYTES: AtomicI32 = AtomicI32::new(0);

/// 0 = default `WS_POOL_REUSE_MAX_AGE` (120s), else explicit zombie pool max age in seconds (10..300).
pub static ZOMBIE_POOL_MAX_AGE_SECS: AtomicU64 = AtomicU64::new(0);

/// 0 = NONE (full speed), 1 = MODERATE (balanced thermal/battery cooldown), 2 = SEVERE (aggressive cooling).
pub static BATTERY_QOS_LEVEL: AtomicI32 = AtomicI32::new(0);
pub static RUNTIME_THERMAL_QOS_LEVEL: AtomicI32 = AtomicI32::new(0);
pub static RUNTIME_THERMAL_REASON_CODE: AtomicU8 = AtomicU8::new(0);
pub static DEVICE_THERMAL_STATUS: AtomicI32 = AtomicI32::new(0);
pub static DEVICE_TEMP_TENTHS_C: AtomicI32 = AtomicI32::new(0);
pub static DEVICE_CURRENT_NOW_MA: AtomicI32 = AtomicI32::new(0);
pub static DEVICE_HEAT_RATE_TENTHS_PER_MIN: AtomicI32 = AtomicI32::new(0);
pub static DEVICE_IS_CHARGING: AtomicBool = AtomicBool::new(false);
pub static LAST_HOST_POWER_TELEMETRY_MS: AtomicU64 = AtomicU64::new(0);
pub static LAST_SYSFS_SAMPLE_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(any(target_os = "android", target_os = "linux"))]
static SYSFS_REFRESH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
/// `0 = none`, `1 = host`, `2 = sysfs_fallback`.
pub static POWER_TELEMETRY_SOURCE: AtomicU8 = AtomicU8::new(0);

const POWER_SOURCE_NONE: u8 = 0;
const POWER_SOURCE_HOST: u8 = 1;
const POWER_SOURCE_SYSFS: u8 = 2;

#[inline]
pub fn get_power_telemetry_source() -> &'static str {
    match POWER_TELEMETRY_SOURCE.load(Ordering::Acquire) {
        POWER_SOURCE_HOST => "host",
        POWER_SOURCE_SYSFS => "sysfs_fallback",
        _ => "none",
    }
}

#[inline]
fn now_unix_ms_config() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const QOS_REASON_OK: u8 = 0;
const QOS_REASON_THERMAL_MODERATE: u8 = 1;
const QOS_REASON_THERMAL_SEVERE: u8 = 2;
const QOS_REASON_THERMAL_CRITICAL: u8 = 3;
const QOS_REASON_HEATING_SLOPE: u8 = 4;
const QOS_REASON_HIGH_DRAIN: u8 = 5;
const QOS_REASON_DRAIN_SEVERE: u8 = 6;

#[inline]
fn qos_reason_str(code: u8) -> &'static str {
    match code {
        QOS_REASON_THERMAL_MODERATE => "thermal_moderate",
        QOS_REASON_THERMAL_SEVERE => "thermal_severe",
        QOS_REASON_THERMAL_CRITICAL => "thermal_critical",
        QOS_REASON_HEATING_SLOPE => "heating_slope",
        QOS_REASON_HIGH_DRAIN => "high_drain",
        QOS_REASON_DRAIN_SEVERE => "drain_severe",
        _ => "thermal_ok",
    }
}

#[derive(Debug, Clone, Copy)]
struct ThermalWindowPoint {
    elapsed_ms: u64,
    temp_tenths_c: i32,
    discharge_ma: i32,
}

/// Deterministic sliding-window thermal and battery-drain evaluator with 60s de-escalation hysteresis.
pub struct RuntimeThermalEvaluator {
    anchor: Instant,
    window: VecDeque<ThermalWindowPoint>,
    current_level: i32,
    current_reason_code: u8,
    last_severe_ms: u64,
    last_elevated_ms: u64,
}

impl Default for RuntimeThermalEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeThermalEvaluator {
    pub fn new() -> Self {
        Self {
            anchor: Instant::now(),
            window: VecDeque::with_capacity(16),
            current_level: 0,
            current_reason_code: QOS_REASON_OK,
            last_severe_ms: 0,
            last_elevated_ms: 0,
        }
    }

    pub fn reset(&mut self) {
        self.window.clear();
        self.current_level = 0;
        self.current_reason_code = QOS_REASON_OK;
        self.last_severe_ms = 0;
        self.last_elevated_ms = 0;
    }

    pub fn evaluate_sample(
        &mut self,
        thermal_status: i32,
        temp_tenths_c: i32,
        current_now_ma: i32,
        host_heat_rate_tenths_per_min: i32,
        is_charging: bool,
    ) -> (i32, u8) {
        let elapsed_ms = self.anchor.elapsed().as_millis() as u64;
        self.evaluate_sample_at(
            elapsed_ms,
            thermal_status,
            temp_tenths_c,
            current_now_ma,
            host_heat_rate_tenths_per_min,
            is_charging,
        )
    }

    pub fn evaluate_sample_at(
        &mut self,
        elapsed_ms: u64,
        thermal_status: i32,
        temp_tenths_c: i32,
        current_now_ma: i32,
        host_heat_rate_tenths_per_min: i32,
        is_charging: bool,
    ) -> (i32, u8) {
        const WINDOW_MS: u64 = 60_000;
        const MIN_SLOPE_ELAPSED_MS: u64 = 15_000;
        const HYSTERESIS_MS: u64 = 60_000;

        let clean_discharge = if is_charging { 0 } else { current_now_ma.max(0) };
        if let Some(last) = self.window.back() {
            if elapsed_ms < last.elapsed_ms {
                self.window.clear();
            }
        }
        if temp_tenths_c > 0 || clean_discharge > 0 {
            self.window.push_back(ThermalWindowPoint {
                elapsed_ms,
                temp_tenths_c,
                discharge_ma: clean_discharge,
            });
        }
        while self.window.len() > 16
            || self
                .window
                .front()
                .is_some_and(|pt| elapsed_ms.saturating_sub(pt.elapsed_ms) > WINDOW_MS)
        {
            self.window.pop_front();
        }

        let mut measured_slope = 0i32;
        if temp_tenths_c > 0 && self.window.len() >= 2 {
            if let Some(oldest) = self.window.iter().find(|pt| pt.temp_tenths_c > 0) {
                let dt = elapsed_ms.saturating_sub(oldest.elapsed_ms);
                if dt >= MIN_SLOPE_ELAPSED_MS {
                    measured_slope = (((temp_tenths_c - oldest.temp_tenths_c) as i64 * 60_000)
                        / dt as i64) as i32;
                }
            }
        }
        let effective_slope = measured_slope.max(host_heat_rate_tenths_per_min);

        let avg_discharge = if is_charging {
            0
        } else {
            let mut sum = 0i64;
            let mut cnt = 0i64;
            for pt in &self.window {
                if pt.discharge_ma > 0 {
                    sum += pt.discharge_ma as i64;
                    cnt += 1;
                }
            }
            if cnt > 0 {
                (sum / cnt) as i32
            } else {
                clean_discharge
            }
        };

        // Fast-charging dual/single-cell phones naturally warm PMIC/battery sensors by +2 C
        // while thermal_status stays nominal; allow soft +2.0 C headroom on charger unless OS
        // reports real throttling or battery crosses 44.0 C.
        let soft_charge_margin = if is_charging { 20 } else { 0 };
        let (raw_level, raw_reason) =
            if thermal_status >= 4 || temp_tenths_c >= 430 + soft_charge_margin {
                (2, QOS_REASON_THERMAL_CRITICAL)
            } else if thermal_status >= 3 || temp_tenths_c >= 420 + soft_charge_margin {
                (2, QOS_REASON_THERMAL_SEVERE)
            } else if effective_slope >= 25 && temp_tenths_c >= 380 + soft_charge_margin {
                (2, QOS_REASON_HEATING_SLOPE)
            } else if !is_charging && avg_discharge >= 1400 {
                (2, QOS_REASON_DRAIN_SEVERE)
            } else if thermal_status >= 2 || temp_tenths_c >= 390 + soft_charge_margin {
                (1, QOS_REASON_THERMAL_MODERATE)
            } else if effective_slope >= 12 && temp_tenths_c >= 360 + soft_charge_margin {
                (1, QOS_REASON_HEATING_SLOPE)
            } else if !is_charging && avg_discharge >= 900 {
                (1, QOS_REASON_HIGH_DRAIN)
            } else {
                (0, QOS_REASON_OK)
            };

        let below_severe_cooldown = thermal_status < 3
            && temp_tenths_c <= 405 + soft_charge_margin
            && (is_charging || avg_discharge <= 1200)
            && effective_slope < 20;
        let below_moderate_cooldown = thermal_status <= 1
            && temp_tenths_c <= 375 + soft_charge_margin
            && (is_charging || avg_discharge <= 700)
            && effective_slope < 10;

        if raw_level > self.current_level {
            self.current_level = raw_level;
            self.current_reason_code = raw_reason;
            self.last_elevated_ms = elapsed_ms;
            if raw_level >= 2 {
                self.last_severe_ms = elapsed_ms;
            }
        } else if raw_level == self.current_level {
            if raw_level > 0 {
                self.current_reason_code = raw_reason;
                self.last_elevated_ms = elapsed_ms;
                if raw_level >= 2 {
                    self.last_severe_ms = elapsed_ms;
                }
            } else {
                self.current_reason_code = QOS_REASON_OK;
            }
        } else if self.current_level == 2 {
            if !below_severe_cooldown {
                self.last_severe_ms = elapsed_ms;
                self.last_elevated_ms = elapsed_ms;
            } else if elapsed_ms.saturating_sub(self.last_severe_ms) >= HYSTERESIS_MS {
                if raw_level == 0
                    && below_moderate_cooldown
                    && elapsed_ms.saturating_sub(self.last_elevated_ms) >= HYSTERESIS_MS
                {
                    self.current_level = 0;
                    self.current_reason_code = QOS_REASON_OK;
                } else {
                    self.current_level = 1;
                    self.current_reason_code = if raw_level == 1 {
                        raw_reason
                    } else {
                        QOS_REASON_THERMAL_MODERATE
                    };
                    self.last_elevated_ms = elapsed_ms;
                }
            }
        } else if self.current_level == 1 {
            if !below_moderate_cooldown {
                self.last_elevated_ms = elapsed_ms;
            } else if elapsed_ms.saturating_sub(self.last_elevated_ms) >= HYSTERESIS_MS {
                self.current_level = 0;
                self.current_reason_code = QOS_REASON_OK;
            }
        }

        (self.current_level, self.current_reason_code)
    }
}

static RUNTIME_THERMAL_EVALUATOR: Lazy<Mutex<RuntimeThermalEvaluator>> =
    Lazy::new(|| Mutex::new(RuntimeThermalEvaluator::new()));

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DevicePowerTelemetry {
    pub thermal_status: i32,
    pub temp_tenths_c: i32,
    pub current_now_ma: i32,
    pub heat_rate_tenths_per_min: i32,
    pub is_charging: bool,
}

#[inline]
pub fn get_battery_qos_level() -> i32 {
    let host = BATTERY_QOS_LEVEL.load(Ordering::Relaxed);
    let runtime = RUNTIME_THERMAL_QOS_LEVEL.load(Ordering::Relaxed);
    host.max(runtime).clamp(0, 2)
}

#[inline]
pub fn get_effective_qos_reason() -> &'static str {
    let host = BATTERY_QOS_LEVEL.load(Ordering::Relaxed).clamp(0, 2);
    let runtime = RUNTIME_THERMAL_QOS_LEVEL.load(Ordering::Relaxed).clamp(0, 2);
    if runtime > 0 && runtime >= host {
        qos_reason_str(RUNTIME_THERMAL_REASON_CODE.load(Ordering::Relaxed))
    } else if host > 0 {
        "host_qos"
    } else {
        "thermal_ok"
    }
}

#[inline]
pub fn set_battery_qos_level(level: i32) {
    let prev = get_battery_qos_level();
    BATTERY_QOS_LEVEL.store(level.clamp(0, 2), Ordering::Release);
    if get_battery_qos_level() != prev {
        POWER_STATE_NOTIFY.notify_waiters();
    }
}

#[inline]
pub fn set_device_power_telemetry(
    thermal_status: i32,
    temp_tenths_c: i32,
    current_now_ma: i32,
    heat_rate_tenths_per_min: i32,
    is_charging: bool,
) {
    LAST_HOST_POWER_TELEMETRY_MS.store(now_unix_ms_config(), Ordering::Release);
    POWER_TELEMETRY_SOURCE.store(POWER_SOURCE_HOST, Ordering::Release);
    apply_power_telemetry_sample(
        thermal_status,
        temp_tenths_c,
        current_now_ma,
        heat_rate_tenths_per_min,
        is_charging,
    );
}

fn apply_power_telemetry_sample(
    thermal_status: i32,
    temp_tenths_c: i32,
    current_now_ma: i32,
    heat_rate_tenths_per_min: i32,
    is_charging: bool,
) {
    let prev = get_battery_qos_level();
    let th = thermal_status.clamp(0, 6);
    let temp = temp_tenths_c.clamp(-400, 1200);
    let curr = current_now_ma.clamp(-10_000, 20_000);
    let slope = heat_rate_tenths_per_min.clamp(-500, 500);
    DEVICE_THERMAL_STATUS.store(th, Ordering::Release);
    DEVICE_TEMP_TENTHS_C.store(temp, Ordering::Release);
    DEVICE_CURRENT_NOW_MA.store(curr, Ordering::Release);
    DEVICE_HEAT_RATE_TENTHS_PER_MIN.store(slope, Ordering::Release);
    DEVICE_IS_CHARGING.store(is_charging, Ordering::Release);

    let (auto_qos, reason_code) =
        RUNTIME_THERMAL_EVALUATOR
            .lock()
            .evaluate_sample(th, temp, curr, slope, is_charging);
    RUNTIME_THERMAL_QOS_LEVEL.store(auto_qos, Ordering::Release);
    RUNTIME_THERMAL_REASON_CODE.store(reason_code, Ordering::Release);
    if get_battery_qos_level() != prev {
        POWER_STATE_NOTIFY.notify_waiters();
    }
}

#[cfg_attr(not(any(target_os = "android", target_os = "linux")), allow(dead_code))]
#[inline]
fn normalize_sysfs_temp_tenths(raw: i32) -> Option<i32> {
    let tenths = if raw > 2000 {
        raw / 100
    } else if raw > 150 {
        raw
    } else {
        raw * 10
    };
    if (100..=1150).contains(&tenths) {
        Some(tenths)
    } else {
        None
    }
}

/// Normalizes Linux/Android `sysfs` battery & thermal zone readings into
/// `(thermal_status, temp_tenths_c, discharge_current_ma, is_charging)`.
/// Prefers direct battery/skin sensors over SoC junction sensors (which carry a conservative -20 C offset).
#[cfg_attr(not(any(target_os = "android", target_os = "linux")), allow(dead_code))]
pub(crate) fn normalize_sysfs_sample(
    battery_temp_raw: Option<i32>,
    skin_zone_raw_max: Option<i32>,
    soc_zone_raw_max: Option<i32>,
    current_now_raw: Option<i32>,
    voltage_uv_raw: Option<i32>,
    status_str: &str,
) -> Option<(i32, i32, i32, bool)> {
    let status_lc = status_str.trim().to_ascii_lowercase();
    let is_charging = status_lc == "charging" || status_lc == "full";

    let batt_tenths = battery_temp_raw.and_then(normalize_sysfs_temp_tenths);
    let skin_tenths = skin_zone_raw_max.and_then(normalize_sysfs_temp_tenths);
    let soc_tenths = soc_zone_raw_max.and_then(normalize_sysfs_temp_tenths);

    let temp_tenths_c = if let Some(bt) = batt_tenths {
        bt
    } else if let Some(sk) = skin_tenths {
        sk
    } else if let Some(soc) = soc_tenths {
        // SoC junction runs ~20-25 C warmer than battery skin; discount conservatively so
        // SoC 55 C doesn't trip a 42 C battery limit prematurely.
        (soc - 200).max(200)
    } else {
        0
    };

    let is_dual_cell = voltage_uv_raw.is_some_and(|v| v > 6_000_000 || (v > 6_000 && v <= 20_000));
    let current_ma = if is_charging {
        0
    } else if let Some(raw_ua) = current_now_raw {
        let abs_val = raw_ua.saturating_abs();
        let ma = if abs_val > 20_000 {
            abs_val / 1000
        } else {
            abs_val
        };
        if status_lc == "discharging" || raw_ua < 0 || ma > 50 {
            if is_dual_cell {
                ma.saturating_mul(2).min(20_000)
            } else {
                ma.min(20_000)
            }
        } else {
            0
        }
    } else {
        0
    };

    if temp_tenths_c <= 0 && current_ma <= 0 && !is_charging {
        return None;
    }
    let peak_soc_tenths = soc_tenths.unwrap_or(0);
    let thermal_status = if peak_soc_tenths >= 850 || temp_tenths_c >= 430 {
        4
    } else if peak_soc_tenths >= 750 || temp_tenths_c >= 420 {
        3
    } else if peak_soc_tenths >= 650 || temp_tenths_c >= 390 {
        2
    } else {
        0
    };
    Some((thermal_status, temp_tenths_c, current_ma, is_charging))
}

#[cfg(any(target_os = "android", target_os = "linux"))]
struct SysfsThermalSensorPaths {
    battery_or_skin_zones: Vec<std::path::PathBuf>,
    soc_junction_zones: Vec<std::path::PathBuf>,
}

#[cfg(any(target_os = "android", target_os = "linux"))]
static SYSFS_SENSOR_PATHS: once_cell::sync::OnceCell<SysfsThermalSensorPaths> =
    once_cell::sync::OnceCell::new();

#[cfg(any(target_os = "android", target_os = "linux"))]
fn discover_sysfs_thermal_paths() -> &'static SysfsThermalSensorPaths {
    SYSFS_SENSOR_PATHS.get_or_init(|| {
        let mut battery_or_skin_zones = Vec::new();
        let mut soc_junction_zones = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
            for entry in entries.flatten().take(48) {
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                if !name.starts_with("thermal_zone") {
                    continue;
                }
                let dir = entry.path();
                let temp_path = dir.join("temp");
                if !temp_path.exists() {
                    continue;
                }
                let zone_type = std::fs::read_to_string(dir.join("type"))
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if zone_type.contains("battery")
                    || zone_type.contains("batt")
                    || zone_type.contains("skin")
                    || zone_type.contains("xo-therm")
                    || zone_type.contains("xo_therm")
                    || zone_type.contains("quiet")
                    || zone_type.contains("shell")
                {
                    battery_or_skin_zones.push(temp_path);
                } else if zone_type.contains("cpu")
                    || zone_type.contains("soc")
                    || zone_type.contains("tsens")
                    || zone_type.contains("gpu")
                    || zone_type.contains("ap")
                    || zone_type.contains("big")
                    || zone_type.contains("little")
                    || zone_type.is_empty()
                {
                    soc_junction_zones.push(temp_path);
                }
            }
        }
        SysfsThermalSensorPaths {
            battery_or_skin_zones,
            soc_junction_zones,
        }
    })
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn read_sysfs_i32(path: &std::path::Path) -> Option<i32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn sample_sysfs_power_telemetry() -> Option<(i32, i32, i32, bool)> {
    use std::path::Path;
    let status_str = std::fs::read_to_string("/sys/class/power_supply/battery/status")
        .unwrap_or_default();
    let battery_temp = read_sysfs_i32(Path::new("/sys/class/power_supply/battery/temp"));
    let current_now = read_sysfs_i32(Path::new("/sys/class/power_supply/battery/current_now"));
    let voltage_now = read_sysfs_i32(Path::new("/sys/class/power_supply/battery/voltage_now"));

    let paths = discover_sysfs_thermal_paths();
    let mut max_skin_tenths: Option<i32> = None;
    for p in &paths.battery_or_skin_zones {
        if let Some(raw) = read_sysfs_i32(p) {
            if let Some(t) = normalize_sysfs_temp_tenths(raw) {
                max_skin_tenths = Some(max_skin_tenths.map_or(t, |cur| cur.max(t)));
            }
        }
    }
    let mut max_soc_tenths: Option<i32> = None;
    for p in &paths.soc_junction_zones {
        if let Some(raw) = read_sysfs_i32(p) {
            if let Some(t) = normalize_sysfs_temp_tenths(raw) {
                max_soc_tenths = Some(max_soc_tenths.map_or(t, |cur| cur.max(t)));
            }
        }
    }
    normalize_sysfs_sample(
        battery_temp,
        max_skin_tenths,
        max_soc_tenths,
        current_now,
        voltage_now,
        &status_str,
    )
}

/// Lazily polls Linux/Android `sysfs` thermal & battery sensors ONLY during active traffic
/// when the host app is not pushing `SetDevicePowerTelemetry`. Offloads I/O via `spawn_blocking`
/// when invoked from a Tokio worker thread, and produces zero wakeups during sleep.
pub fn maybe_refresh_autonomous_sysfs_telemetry() {
    if !is_screen_on() {
        return;
    }
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        let now = now_unix_ms_config();
        let last_host = LAST_HOST_POWER_TELEMETRY_MS.load(Ordering::Acquire);
        if last_host > 0 && now.saturating_sub(last_host) < 30_000 {
            return;
        }
        let prev_sysfs = LAST_SYSFS_SAMPLE_MS.load(Ordering::Relaxed);
        if now.saturating_sub(prev_sysfs) < 5_000 {
            return;
        }
        if LAST_SYSFS_SAMPLE_MS
            .compare_exchange(prev_sysfs, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        if SYSFS_REFRESH_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let finish_sample = || {
            if let Some((th, temp_tenths, curr_ma, is_charging)) = sample_sysfs_power_telemetry() {
                POWER_TELEMETRY_SOURCE.store(POWER_SOURCE_SYSFS, Ordering::Release);
                apply_power_telemetry_sample(th, temp_tenths, curr_ma, 0, is_charging);
            }
            SYSFS_REFRESH_IN_FLIGHT.store(false, Ordering::Release);
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                struct ResetInFlight;
                impl Drop for ResetInFlight {
                    fn drop(&mut self) {
                        SYSFS_REFRESH_IN_FLIGHT.store(false, Ordering::Release);
                    }
                }
                let _guard = ResetInFlight;
                if let Some((th, temp_tenths, curr_ma, is_charging)) =
                    sample_sysfs_power_telemetry()
                {
                    POWER_TELEMETRY_SOURCE.store(POWER_SOURCE_SYSFS, Ordering::Release);
                    apply_power_telemetry_sample(th, temp_tenths, curr_ma, 0, is_charging);
                }
            });
        } else {
            finish_sample();
        }
    }
}

pub fn reset_runtime_thermal_state() {
    RUNTIME_THERMAL_EVALUATOR.lock().reset();
    RUNTIME_THERMAL_QOS_LEVEL.store(0, Ordering::Release);
    RUNTIME_THERMAL_REASON_CODE.store(QOS_REASON_OK, Ordering::Release);
    DEVICE_THERMAL_STATUS.store(0, Ordering::Release);
    DEVICE_TEMP_TENTHS_C.store(0, Ordering::Release);
    DEVICE_CURRENT_NOW_MA.store(0, Ordering::Release);
    DEVICE_HEAT_RATE_TENTHS_PER_MIN.store(0, Ordering::Release);
    DEVICE_IS_CHARGING.store(false, Ordering::Release);
    LAST_HOST_POWER_TELEMETRY_MS.store(0, Ordering::Release);
    LAST_SYSFS_SAMPLE_MS.store(0, Ordering::Release);
    POWER_TELEMETRY_SOURCE.store(POWER_SOURCE_NONE, Ordering::Release);
}

#[inline]
pub fn get_device_power_telemetry() -> DevicePowerTelemetry {
    DevicePowerTelemetry {
        thermal_status: DEVICE_THERMAL_STATUS.load(Ordering::Relaxed),
        temp_tenths_c: DEVICE_TEMP_TENTHS_C.load(Ordering::Relaxed),
        current_now_ma: DEVICE_CURRENT_NOW_MA.load(Ordering::Relaxed),
        heat_rate_tenths_per_min: DEVICE_HEAT_RATE_TENTHS_PER_MIN.load(Ordering::Relaxed),
        is_charging: DEVICE_IS_CHARGING.load(Ordering::Relaxed),
    }
}

#[inline]
pub fn effective_keep_alive_secs_with_qos(base_secs: u64) -> u64 {
    match get_battery_qos_level() {
        2 => base_secs.max(90).clamp(15, 120),
        1 => base_secs.max(60).clamp(15, 120),
        _ => base_secs.clamp(15, 120),
    }
}

#[inline]
pub fn get_tls_split_mode_str() -> &'static str {
    match TLS_SPLIT_MODE.load(Ordering::Acquire) {
        TLS_SPLIT_MODE_BYTE_2 => "byte_2",
        TLS_SPLIT_MODE_BYTE_5 => "byte_5",
        TLS_SPLIT_MODE_MULTISPLIT => "multisplit",
        _ => "sni_mid",
    }
}

#[inline]
pub fn set_tls_split_mode_str(mode: &str) {
    let code = match mode.trim().to_ascii_lowercase().as_str() {
        "byte_2" => TLS_SPLIT_MODE_BYTE_2,
        "byte_5" => TLS_SPLIT_MODE_BYTE_5,
        "multisplit" => TLS_SPLIT_MODE_MULTISPLIT,
        _ => TLS_SPLIT_MODE_SNI_MID,
    };
    TLS_SPLIT_MODE.store(code, Ordering::Release);
}

#[inline]
pub fn get_tls_split_delay_ms() -> u64 {
    TLS_SPLIT_DELAY_MS.load(Ordering::Acquire)
}

#[inline]
pub fn set_tls_split_delay_ms(delay_ms: u64) {
    TLS_SPLIT_DELAY_MS.store(delay_ms.min(100), Ordering::Release);
}

#[inline]
pub fn is_tls_record_fragment_enabled() -> bool {
    TLS_RECORD_FRAGMENT_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn set_tls_record_fragment_enabled(enabled: bool) {
    TLS_RECORD_FRAGMENT_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn get_transport_alpn_mode_str() -> &'static str {
    match TRANSPORT_ALPN_MODE.load(Ordering::Acquire) {
        TRANSPORT_ALPN_H2 => "h2",
        TRANSPORT_ALPN_HTTP80 => "http80",
        _ => "ws_http11",
    }
}

#[inline]
pub fn set_transport_alpn_mode_str(mode: &str) {
    let code = match mode.trim().to_ascii_lowercase().as_str() {
        "h2" | "http2" => TRANSPORT_ALPN_H2,
        "http80" | "http" => TRANSPORT_ALPN_HTTP80,
        _ => TRANSPORT_ALPN_WS_HTTP11,
    };
    TRANSPORT_ALPN_MODE.store(code, Ordering::Release);
}

#[inline]
pub fn get_doh_mode_str() -> &'static str {
    match DOH_MODE.load(Ordering::Acquire) {
        DOH_MODE_SYSTEM_ONLY => "system_only",
        DOH_MODE_YANDEX => "yandex",
        DOH_MODE_COMSS => "comss",
        DOH_MODE_ADGUARD => "adguard",
        DOH_MODE_CLOUDFLARE_CLEAN => "cloudflare_clean",
        _ => "auto",
    }
}

#[inline]
pub fn set_doh_mode_str(mode: &str) {
    let code = match mode.trim().to_ascii_lowercase().as_str() {
        "system" | "system_only" => DOH_MODE_SYSTEM_ONLY,
        "yandex" => DOH_MODE_YANDEX,
        "comss" => DOH_MODE_COMSS,
        "adguard" => DOH_MODE_ADGUARD,
        "cloudflare" | "cloudflare_clean" => DOH_MODE_CLOUDFLARE_CLEAN,
        _ => DOH_MODE_AUTO,
    };
    DOH_MODE.store(code, Ordering::Release);
}

pub fn get_last_doh_provider() -> String {
    LAST_DOH_PROVIDER.read().clone()
}

pub fn set_last_doh_provider(provider: &str) {
    *LAST_DOH_PROVIDER.write() = provider.trim().to_string();
}

#[inline]
pub fn get_tcp_mss_bytes() -> i32 {
    TCP_MSS_BYTES.load(Ordering::Acquire)
}

#[inline]
pub fn set_tcp_mss_bytes(mss: i32) {
    let norm = if mss < 0 {
        -1
    } else if mss == 0 {
        0
    } else {
        mss.clamp(536, 1460)
    };
    TCP_MSS_BYTES.store(norm, Ordering::Release);
}

#[inline]
pub fn effective_pool_reuse_max_age_secs() -> i64 {
    let override_secs = ZOMBIE_POOL_MAX_AGE_SECS.load(Ordering::Acquire);
    if override_secs > 0 {
        override_secs as i64
    } else {
        WS_POOL_REUSE_MAX_AGE as i64
    }
}

#[inline]
pub fn set_zombie_pool_max_age_secs(secs: u64) {
    let norm = if secs == 0 { 0 } else { secs.clamp(10, 300) };
    ZOMBIE_POOL_MAX_AGE_SECS.store(norm, Ordering::Release);
}

#[inline]
pub fn is_tls_split_all_domains_enabled() -> bool {
    TLS_SPLIT_ALL_DOMAINS_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn set_tls_split_all_domains_enabled(enabled: bool) {
    TLS_SPLIT_ALL_DOMAINS_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_ws_http_fallback_enabled() -> bool {
    WS_HTTP_FALLBACK_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn set_ws_http_fallback_enabled(enabled: bool) {
    WS_HTTP_FALLBACK_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn get_media_gateway_mode() -> i32 {
    MEDIA_GATEWAY_MODE.load(Ordering::Acquire)
}

#[inline]
pub fn set_media_gateway_mode(mode: i32) -> i32 {
    let clamped = match mode {
        MEDIA_GATEWAY_FLOWSEAL_220 => MEDIA_GATEWAY_FLOWSEAL_220,
        MEDIA_GATEWAY_PASSTHROUGH => MEDIA_GATEWAY_PASSTHROUGH,
        _ => MEDIA_GATEWAY_DEFAULT,
    };
    MEDIA_GATEWAY_MODE.store(clamped, Ordering::Release);
    clamped
}

#[inline]
pub fn is_socks5_safe_media_handshake_enabled() -> bool {
    SOCKS5_SAFE_MEDIA_HANDSHAKE_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn set_socks5_safe_media_handshake_enabled(enabled: bool) {
    SOCKS5_SAFE_MEDIA_HANDSHAKE_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_media_cdn_stripe_enabled() -> bool {
    MEDIA_CDN_STRIPE_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn set_media_cdn_stripe_enabled(enabled: bool) {
    MEDIA_CDN_STRIPE_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn next_media_stripe_index(window: usize) -> usize {
    if window <= 1 {
        0
    } else {
        MEDIA_STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % window
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowsealDcRouteKey {
    pub dc_id: i32,
    /// `None` applies to both chat and media on `dc_id`; `Some(false)` = chat only; `Some(true)` = media only.
    pub is_media: Option<bool>,
}

pub static FLOWSEAL_DC_DOMAINS: Lazy<RwLock<HashMap<FlowsealDcRouteKey, String>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

#[inline]
pub fn is_flowseal_per_dc_enabled() -> bool {
    FLOWSEAL_PER_DC_ENABLED.load(Ordering::Relaxed)
}

#[inline]
pub fn set_flowseal_per_dc_enabled(enabled: bool) {
    FLOWSEAL_PER_DC_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn normalize_flowseal_dc_domain(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return String::new();
    }
    let stripped = crate::balancer::normalize_domain(trimmed)
        .trim_end_matches('.')
        .to_string();
    if stripped.is_empty() {
        return String::new();
    }
    if crate::cfproxy::FLOWSEAL_OPEN_BASES.contains(&stripped.as_str()) {
        return format!("{}.co.uk", stripped);
    }
    if !stripped.contains('.') {
        return String::new();
    }
    stripped
}

pub fn set_flowseal_dc_domain(dc_id: i32, is_media: Option<bool>, raw_domain: &str) -> bool {
    if !(1..=5).contains(&dc_id) {
        return false;
    }
    let key = FlowsealDcRouteKey { dc_id, is_media };
    if raw_domain.trim().is_empty() {
        FLOWSEAL_DC_DOMAINS.write().remove(&key);
        return true;
    }
    let normalized = normalize_flowseal_dc_domain(raw_domain);
    if normalized.is_empty() {
        return false;
    }
    FLOWSEAL_DC_DOMAINS.write().insert(key, normalized);
    true
}

pub fn clear_flowseal_dc_domains() {
    FLOWSEAL_DC_DOMAINS.write().clear();
}

pub fn get_flowseal_pinned_domain(dc_id: i32, is_media: bool) -> Option<String> {
    let effective_dc = DC_OVERRIDES.get(&dc_id).copied().unwrap_or(dc_id);
    let map = FLOWSEAL_DC_DOMAINS.read();
    map.get(&FlowsealDcRouteKey {
        dc_id: effective_dc,
        is_media: Some(is_media),
    })
    .or_else(|| {
        map.get(&FlowsealDcRouteKey {
            dc_id: effective_dc,
            is_media: None,
        })
    })
    .cloned()
}

pub fn flowseal_pinned_domains_for_other_slots(
    dc_id: i32,
    is_media: bool,
) -> std::collections::HashSet<String> {
    let effective_dc = DC_OVERRIDES.get(&dc_id).copied().unwrap_or(dc_id);
    let map = FLOWSEAL_DC_DOMAINS.read();
    let own = map
        .get(&FlowsealDcRouteKey {
            dc_id: effective_dc,
            is_media: Some(is_media),
        })
        .or_else(|| {
            map.get(&FlowsealDcRouteKey {
                dc_id: effective_dc,
                is_media: None,
            })
        });
    let mut reserved = std::collections::HashSet::new();
    for dom in map.values() {
        if own.map(|o| o.as_str()) != Some(dom.as_str()) {
            reserved.insert(dom.clone());
        }
    }
    reserved
}

pub fn snapshot_flowseal_dc_domains() -> Vec<(i32, Option<bool>, String)> {
    let map = FLOWSEAL_DC_DOMAINS.read();
    let mut entries: Vec<(FlowsealDcRouteKey, String)> =
        map.iter().map(|(k, v)| (*k, v.clone())).collect();
    entries.sort_by_key(|(k, _)| *k);
    entries
        .into_iter()
        .map(|(k, v)| (k.dc_id, k.is_media, v))
        .collect()
}

fn parse_flowseal_dc_map_key(raw_key: &str) -> Option<FlowsealDcRouteKey> {
    let lower = raw_key.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("dc").unwrap_or(&lower);
    let (dc_part, is_media) = if let Some(prefix) = rest.strip_suffix("_media") {
        (prefix, Some(true))
    } else if let Some(prefix) = rest.strip_suffix("-media") {
        (prefix, Some(true))
    } else if let Some(prefix) = rest.strip_suffix(":media") {
        (prefix, Some(true))
    } else if let Some(prefix) = rest.strip_suffix("_chat") {
        (prefix, Some(false))
    } else if let Some(prefix) = rest.strip_suffix("-chat") {
        (prefix, Some(false))
    } else if let Some(prefix) = rest.strip_suffix(":chat") {
        (prefix, Some(false))
    } else if let Some(prefix) = rest.strip_suffix('m') {
        (prefix, Some(true))
    } else if let Some(prefix) = rest.strip_suffix('c') {
        (prefix, Some(false))
    } else {
        (rest, None)
    };
    let dc_id = dc_part.parse::<i32>().ok()?;
    if !(1..=5).contains(&dc_id) {
        return None;
    }
    Some(FlowsealDcRouteKey { dc_id, is_media })
}

fn parse_flowseal_route_entry(
    val: &serde_json::Value,
    out: &mut HashMap<FlowsealDcRouteKey, String>,
) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "route entry must be an object".to_string())?;
    let dc_val = obj
        .get("dc_id")
        .or_else(|| obj.get("dc"))
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "route entry missing integer dc_id".to_string())?;
    let dc_id = dc_val as i32;
    if !(1..=5).contains(&dc_id) {
        return Err(format!("dc_id out of range 1..=5: {}", dc_id));
    }
    let is_media = match obj.get("is_media").or_else(|| obj.get("media")) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Bool(b)) => Some(*b),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            Some(-1) => None,
            _ => return Err("invalid numeric is_media (expected -1, 0, or 1)".to_string()),
        },
        _ => return Err("invalid is_media type".to_string()),
    };
    let domain_raw = obj
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "route entry missing string domain".to_string())?;
    let key = FlowsealDcRouteKey { dc_id, is_media };
    if domain_raw.trim().is_empty() {
        out.remove(&key);
        return Ok(());
    }
    let normalized = normalize_flowseal_dc_domain(domain_raw);
    if normalized.is_empty() {
        return Err(format!("invalid Flowseal domain: {}", domain_raw));
    }
    out.insert(key, normalized);
    Ok(())
}

fn parse_flowseal_map_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    out: &mut HashMap<FlowsealDcRouteKey, String>,
) -> Result<(), String> {
    for (k, v) in obj {
        let key = parse_flowseal_dc_map_key(k)
            .ok_or_else(|| format!("invalid DC route key: {}", k))?;
        let domain_raw = v
            .as_str()
            .ok_or_else(|| format!("domain for {} must be a string", k))?;
        if domain_raw.trim().is_empty() {
            out.remove(&key);
            continue;
        }
        let normalized = normalize_flowseal_dc_domain(domain_raw);
        if normalized.is_empty() {
            return Err(format!("invalid Flowseal domain for {}: {}", k, domain_raw));
        }
        out.insert(key, normalized);
    }
    Ok(())
}

/// Atomically parses and applies Flowseal per-DC routing configuration from JSON.
/// Supported formats:
/// - `{"enabled": true, "routes": [{"dc_id": 2, "is_media": true, "domain": "offshor.co.uk"}]}`
/// - `{"enabled": true, "domains": {"dc2": "pclead.co.uk", "dc4_media": "cakeisalie.co.uk"}}`
/// - `{"dc2": "pclead.co.uk", "4m": "cakeisalie.co.uk"}`
/// - `[{"dc_id": 4, "is_media": true, "domain": "cakeisalie.co.uk"}]`
pub fn set_flowseal_dc_domains_from_json(raw_json: &str) -> Result<usize, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid JSON: {}", e))?;
    let mut parsed_routes: HashMap<FlowsealDcRouteKey, String> = HashMap::new();
    let mut parsed_enabled: Option<bool> = None;

    match &val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                parse_flowseal_route_entry(item, &mut parsed_routes)?;
            }
        }
        serde_json::Value::Object(obj) => {
            if let Some(en) = obj.get("enabled") {
                parsed_enabled = Some(
                    en.as_bool()
                        .ok_or_else(|| "`enabled` field must be boolean".to_string())?,
                );
            }
            if let Some(routes_val) = obj.get("routes") {
                let arr = routes_val
                    .as_array()
                    .ok_or_else(|| "`routes` field must be an array".to_string())?;
                for item in arr {
                    parse_flowseal_route_entry(item, &mut parsed_routes)?;
                }
            } else if let Some(domains_val) = obj.get("domains") {
                let map = domains_val
                    .as_object()
                    .ok_or_else(|| "`domains` field must be an object".to_string())?;
                parse_flowseal_map_object(map, &mut parsed_routes)?;
            } else {
                let mut direct_map = serde_json::Map::new();
                for (k, v) in obj {
                    if k == "enabled" {
                        continue;
                    }
                    direct_map.insert(k.clone(), v.clone());
                }
                parse_flowseal_map_object(&direct_map, &mut parsed_routes)?;
            }
        }
        _ => return Err("JSON root must be an object or array".to_string()),
    }

    let count = parsed_routes.len();
    *FLOWSEAL_DC_DOMAINS.write() = parsed_routes;
    if let Some(en) = parsed_enabled {
        set_flowseal_per_dc_enabled(en);
    }
    Ok(count)
}

pub const CFPROXY_DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

// MTProto proxy secret (empty until explicitly configured via SetSecret / StartProxy)
pub static PROXY_SECRET: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(String::new()));
static PROXY_SECRET_DECODED_16: Lazy<RwLock<Option<[u8; 16]>>> = Lazy::new(|| RwLock::new(None));

#[inline]
fn decode_secret16_from_hex(hex_str: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(hex_str).ok()?;
    if bytes.len() >= 17 && (bytes[0] == 0xee || bytes[0] == 0xdd) {
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes[1..17]);
        Some(out)
    } else if bytes.len() >= 16 {
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes[..16]);
        Some(out)
    } else {
        None
    }
}

#[inline]
pub fn get_proxy_secret_bytes16() -> Option<[u8; 16]> {
    if let Some(arr) = *PROXY_SECRET_DECODED_16.read() {
        return Some(arr);
    }
    let hex_str = PROXY_SECRET.read();
    decode_secret16_from_hex(&hex_str)
}

pub const DEFAULT_FAKETLS_DOMAIN: &str = "www.google.com";

pub static FAKETLS_DOMAIN: Lazy<RwLock<String>> =
    Lazy::new(|| RwLock::new(DEFAULT_FAKETLS_DOMAIN.to_string()));

pub fn get_faketls_domain() -> String {
    let dom = FAKETLS_DOMAIN.read().trim().to_string();
    if dom.is_empty() {
        DEFAULT_FAKETLS_DOMAIN.to_string()
    } else {
        dom
    }
}

pub fn set_faketls_domain(domain: &str) {
    let trimmed = domain.trim();
    let effective = if trimmed.is_empty() || trimmed.contains('\0') {
        DEFAULT_FAKETLS_DOMAIN
    } else {
        trimmed
    };
    *FAKETLS_DOMAIN.write() = effective.to_string();
}

fn is_valid_faketls_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn parse_proxy_secret_input(raw: &str) -> Option<(String, Option<String>)> {
    let s = raw.trim();
    if !s.is_ascii() || s.len() < 32 {
        return None;
    }
    if s.len() >= 34 && s[..2].eq_ignore_ascii_case("ee") {
        let sec_hex = &s[2..34];
        if hex::decode(sec_hex).is_err() {
            return None;
        }
        let domain_hex = &s[34..];
        let parsed_domain = if domain_hex.is_empty() {
            None
        } else {
            let bytes = hex::decode(domain_hex).ok()?;
            let dom = String::from_utf8(bytes).ok()?;
            if !is_valid_faketls_domain(&dom) {
                return None;
            }
            Some(dom)
        };
        return Some((sec_hex.to_ascii_lowercase(), parsed_domain));
    }
    if s.len() == 34 && s[..2].eq_ignore_ascii_case("dd") {
        let sec_hex = &s[2..34];
        if hex::decode(sec_hex).is_err() {
            return None;
        }
        return Some((sec_hex.to_ascii_lowercase(), None));
    }
    if s.len() == 32 && hex::decode(s).is_ok() {
        return Some((s.to_ascii_lowercase(), None));
    }
    None
}

pub fn apply_parsed_proxy_secret(secret_hex: String, domain: Option<String>) {
    let decoded = decode_secret16_from_hex(&secret_hex);
    *PROXY_SECRET_DECODED_16.write() = decoded;
    *PROXY_SECRET.write() = secret_hex;
    set_faketls_domain(domain.as_deref().unwrap_or(DEFAULT_FAKETLS_DOMAIN));
}

pub fn has_valid_proxy_secret() -> bool {
    let sec = PROXY_SECRET.read();
    sec.len() == 32 && sec.is_ascii() && hex::decode(sec.as_str()).is_ok()
}

pub fn apply_proxy_secret_input(raw: &str) -> bool {
    if let Some((sec_hex, domain)) = parse_proxy_secret_input(raw) {
        apply_parsed_proxy_secret(sec_hex, domain);
        true
    } else {
        false
    }
}

pub fn format_secret_with_prefix(tls_enabled: bool) -> String {
    let sec = PROXY_SECRET.read().clone();
    if sec.len() != 32 || !sec.is_ascii() || hex::decode(&sec).is_err() {
        return String::new();
    }
    if tls_enabled {
        let domain = get_faketls_domain();
        let domain_hex = hex::encode(domain.as_bytes());
        format!("ee{}{}", sec, domain_hex)
    } else {
        format!("dd{}", sec)
    }
}

pub static LAST_SOCKS5_WORKER: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(String::new()));

// SOCKS5 User/Password Authentication (RFC 1928 / RFC 1929)
#[derive(Clone, Default, Debug)]
pub struct Socks5AuthConfig {
    pub username: String,
    pub password: String,
}

pub static SOCKS5_AUTH: Lazy<RwLock<Socks5AuthConfig>> = Lazy::new(|| {
    RwLock::new(Socks5AuthConfig {
        username: String::new(),
        password: String::new(),
    })
});

pub fn is_cloudflare_domain(domain: &str) -> bool {
    let d = domain.trim().to_lowercase();
    if d.is_empty() {
        return false;
    }
    if d.ends_with(".pages.dev")
        || d.ends_with(".workers.dev")
        || d.ends_with(".cloudflare.com")
        || d.ends_with(".cloudflareclient.com")
        || d.ends_with(".trycloudflare.com")
        || d.ends_with(".cloudflareaccess.com")
        || d == "pages.dev"
        || d == "workers.dev"
        || d == "cloudflare.com"
    {
        return true;
    }
    let base = crate::balancer::normalize_domain(&d);
    let cfg = CFPROXY.read();
    if !cfg.user_domain.is_empty() && crate::balancer::normalize_domain(&cfg.user_domain) == base {
        return true;
    }
    if cfg
        .domains
        .iter()
        .any(|dom| crate::balancer::normalize_domain(dom) == base)
    {
        return true;
    }
    drop(cfg);
    if !is_flowseal_per_dc_enabled() {
        return false;
    }
    FLOWSEAL_DC_DOMAINS
        .read()
        .values()
        .any(|dom| crate::balancer::normalize_domain(dom) == base)
}


pub static CFPROXY_ENC: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

pub fn canonical_dc_ipv4(dc: i32) -> &'static str {
    match dc {
        1 => "149.154.175.50",
        2 => "149.154.167.51",
        3 => "149.154.175.100",
        4 => "149.154.167.91",
        5 => "149.154.171.5",
        203 => "91.105.192.100",
        _ => "149.154.167.51",
    }
}

pub fn canonical_ipv4_for_dc(dc: i32) -> &'static str {
    canonical_dc_ipv4(dc)
}

pub fn canonical_media_ipv4_for_dc(dc: i32) -> &'static str {
    match dc {
        1 => "149.154.175.52",
        2 => "149.154.167.52",
        3 => "149.154.175.101",
        4 => "149.154.167.93",
        5 => "91.108.56.131",
        _ => canonical_dc_ipv4(dc),
    }
}

/// Resolves the canonical Telegram destination IPv4 passed to a personal Cloudflare Worker (`/apiws?dst=...`)
/// for `(dc, is_media)` according to the active `MEDIA_GATEWAY_MODE`.
pub fn canonical_worker_dst_for_slot(dc: i32, is_media: bool) -> &'static str {
    if !is_media {
        return canonical_dc_ipv4(dc);
    }
    if get_media_gateway_mode() == MEDIA_GATEWAY_FLOWSEAL_220 && (dc == 2 || dc == 4) {
        return "149.154.167.220";
    }
    canonical_media_ipv4_for_dc(dc)
}

pub fn lookup_telegram_dc_by_ip(ip_str: &str) -> Option<(i32, bool)> {
    let clean = ip_str.trim().trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return lookup_telegram_dc_ip(ip);
    }
    None
}

pub fn lookup_telegram_dc_ip(ip: IpAddr) -> Option<(i32, bool)> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Specific known media endpoints
            match o {
                [149, 154, 175, 51] | [149, 154, 175, 52] => return Some((1, true)),
                [149, 154, 175, 101] | [149, 154, 175, 102] => return Some((3, true)),
                [149, 154, 167, 52]
                | [149, 154, 167, 53]
                | [149, 154, 167, 151]
                | [149, 154, 167, 222]
                | [149, 154, 167, 223]
                | [149, 154, 162, 123] => return Some((2, true)),
                [149, 154, 167, 93]
                | [149, 154, 164, 250]
                | [149, 154, 166, 120]
                | [149, 154, 166, 121]
                | [149, 154, 167, 118]
                | [149, 154, 165, 111] => return Some((4, true)),
                [91, 108, 56, 102]
                | [91, 108, 56, 128]
                | [91, 108, 56, 131]
                | [91, 108, 56, 151]
                | [91, 108, 56, 166] => return Some((5, true)),
                _ => {}
            }

            // Subnet matching
            if o[0] == 149 && o[1] == 154 {
                if o[2] == 175 {
                    if (100..=102).contains(&o[3]) {
                        return Some((3, false));
                    }
                    return Some((1, false));
                }
                if o[2] == 167 {
                    if (91..=95).contains(&o[3]) {
                        return Some((4, false));
                    }
                    if o[3] == 118 {
                        return Some((4, true));
                    }
                    return Some((2, false));
                }
                if (160..=166).contains(&o[2]) {
                    return Some((4, false));
                }
                if (168..=174).contains(&o[2]) {
                    return Some((5, false));
                }
            }

            if o[0] == 91 && o[1] == 108 {
                if (56..=59).contains(&o[2]) || (4..=7).contains(&o[2]) {
                    return Some((5, false));
                }
                if (8..=11).contains(&o[2]) || (16..=31).contains(&o[2]) {
                    return Some((2, false));
                }
                if (12..=15).contains(&o[2]) {
                    return Some((4, false));
                }
            }

            if o[0] == 91 && o[1] == 105 && (o[2] == 192 || o[2] == 193) {
                return Some((203, false));
            }

            if o[0] == 95 && o[1] == 161 && (64..=79).contains(&o[2]) {
                return Some((2, false));
            }

            if o[0] == 185 && o[1] == 76 && o[2] == 151 {
                return Some((2, false));
            }

            None
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();

            // 1. 2001:67c:4e8::/48
            if seg[0] == 0x2001 && seg[1] == 0x067c && seg[2] == 0x04e8 {
                match seg[3] {
                    0xf001 => return Some((1, false)),
                    0xf002 => return Some((2, false)),
                    0xf003 => return Some((3, false)),
                    0xf004 => return Some((4, false)),
                    0xf005 => return Some((5, false)),
                    _ => return Some((2, false)),
                }
            }

            // 2. 2001:b28:f23c..f23f::/48
            if seg[0] == 0x2001 && seg[1] == 0x0b28 && (0xf23c..=0xf23f).contains(&seg[2]) {
                match seg[3] {
                    0xf001 => return Some((1, false)),
                    0xf002 => return Some((2, false)),
                    0xf003 => return Some((3, false)),
                    0xf004 => return Some((4, false)),
                    0xf005 => return Some((5, false)),
                    _ => {
                        if seg[2] == 0xf23f {
                            return Some((5, false));
                        }
                        return Some((2, false));
                    }
                }
            }

            // 3. 2a0a:f280..f287::/32
            if seg[0] == 0x2a0a && (0xf280..=0xf287).contains(&seg[1]) {
                match seg[2] {
                    1 => return Some((1, false)),
                    2 => return Some((2, false)),
                    3 => return Some((3, false)),
                    4 => return Some((4, false)),
                    5 => return Some((5, false)),
                    0x0203 | 203 => return Some((203, false)),
                    _ => match seg[3] {
                        0xf001 => return Some((1, false)),
                        0xf002 => return Some((2, false)),
                        0xf003 => return Some((3, false)),
                        0xf004 => return Some((4, false)),
                        0xf005 => return Some((5, false)),
                        _ => return Some((2, false)),
                    },
                }
            }

            None
        }
    }
}

pub fn lookup_telegram_dc(host: &str) -> Option<(i32, bool)> {
    let clean = host.trim().trim_matches(['[', ']']);
    if let Some(res) = lookup_telegram_dc_by_ip(clean) {
        return Some(res);
    }
    let lower = clean.to_ascii_lowercase();
    if lower.contains("pluto") { return Some((1, false)); }
    if lower.contains("venus") { return Some((2, false)); }
    if lower.contains("aurora") { return Some((3, false)); }
    if lower.contains("vesta") { return Some((4, false)); }
    if lower.contains("flora") { return Some((5, false)); }
    if lower.contains("kws1") { return Some((1, lower.contains("-1"))); }
    if lower.contains("kws2") { return Some((2, lower.contains("-1"))); }
    if lower.contains("kws3") { return Some((3, lower.contains("-1"))); }
    if lower.contains("kws4") { return Some((4, lower.contains("-1"))); }
    if lower.contains("kws5") { return Some((5, lower.contains("-1"))); }
    None
}

// Telegram protocols & DC mapping
pub fn valid_proto(p: u32) -> bool {
    matches!(p, 0xEFEFEFEF | 0xEEEEEEEE | 0xDDDDDDDD)
}

pub static DC_OVERRIDES: Lazy<HashMap<i32, i32>> = Lazy::new(|| {
    let mut m = HashMap::new();
    m.insert(203, 2);
    m
});

// Global state
pub static DC_OPT: Lazy<RwLock<HashMap<i32, String>>> = Lazy::new(|| RwLock::new(HashMap::new()));

// ---------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Stats {
    pub connections_total: AtomicI64,
    pub connections_active: AtomicI64,
    pub connections_ws: AtomicI64,
    pub connections_cfproxy: AtomicI64,
    pub socks5_fastpath_hits: AtomicI64,
    pub connections_http_reject: AtomicI64,
    pub connections_bad: AtomicI64,
    pub ws_errors: AtomicI64,
    pub bytes_up: AtomicI64,
    pub bytes_down: AtomicI64,
    pub pool_hits: AtomicI64,
    pub pool_misses: AtomicI64,
    pub mtproto_429_cooldown_hits: AtomicI64,
    pub socks5_429_cooldown_hits: AtomicI64,
    pub socks5_connections_total: AtomicI64,
    pub socks5_connections_active: AtomicI64,
    pub socks5_bytes_up: AtomicI64,
    pub socks5_bytes_down: AtomicI64,
    pub socks5_errors: AtomicI64,
    pub socks5_auth_failures: AtomicI64,
    pub mtproto_connections_total: AtomicI64,
    pub mtproto_connections_active: AtomicI64,
    pub mtproto_bytes_up: AtomicI64,
    pub mtproto_bytes_down: AtomicI64,
    pub mtproto_errors: AtomicI64,
}

pub static STATS: Lazy<Stats> = Lazy::new(Stats::default);

impl Stats {
    #[inline]
    pub fn dec_connections_active(&self) {
        let _ = self.connections_active.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |v| Some(if v > 0 { v - 1 } else { 0 }),
        );
    }

    #[inline]
    pub fn dec_socks5_connections_active(&self) {
        let _ = self.socks5_connections_active.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |v| Some(if v > 0 { v - 1 } else { 0 }),
        );
    }

    #[inline]
    pub fn dec_mtproto_connections_active(&self) {
        let _ = self.mtproto_connections_active.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |v| Some(if v > 0 { v - 1 } else { 0 }),
        );
    }

    pub fn summary(&self) -> String {
        let ph = self.pool_hits.load(Ordering::Relaxed);
        let pm = self.pool_misses.load(Ordering::Relaxed);
        format!(
            "total={} active={} ws={} cf={} fp={} bad={} err={} pool={}/{} up={} down={}",
            self.connections_total.load(Ordering::Relaxed),
            self.connections_active.load(Ordering::Relaxed),
            self.connections_ws.load(Ordering::Relaxed),
            self.connections_cfproxy.load(Ordering::Relaxed),
            self.socks5_fastpath_hits.load(Ordering::Relaxed),
            self.connections_bad.load(Ordering::Relaxed),
            self.ws_errors.load(Ordering::Relaxed),
            ph,
            ph + pm,
            human_bytes(self.bytes_up.load(Ordering::Relaxed)),
            human_bytes(self.bytes_down.load(Ordering::Relaxed)),
        )
    }

    pub fn summary_ru(&self) -> String {
        let mut parts = vec![format!(
            "акт:{}",
            self.connections_active.load(Ordering::Relaxed)
        )];
        let ws = self.connections_ws.load(Ordering::Relaxed);
        if ws > 0 {
            parts.push(format!("ws:{}", ws));
        }
        let cf = self.connections_cfproxy.load(Ordering::Relaxed);
        if cf > 0 {
            parts.push(format!("cf:{}", cf));
        }
        let fp = self.socks5_fastpath_hits.load(Ordering::Relaxed);
        if fp > 0 {
            parts.push(format!("fp:{}", fp));
        }
        let err = self.ws_errors.load(Ordering::Relaxed);
        if err > 0 {
            parts.push(format!("ош:{}", err));
        }
        let cf429_mt = self.mtproto_429_cooldown_hits.load(Ordering::Relaxed);
        if cf429_mt > 0 {
            parts.push(format!("cf429_mt:{}", cf429_mt));
        }
        let cf429_s5 = self.socks5_429_cooldown_hits.load(Ordering::Relaxed);
        if cf429_s5 > 0 {
            parts.push(format!("cf429_s5:{}", cf429_s5));
        }
        parts.push(format!(
            "↑{} ↓{}",
            human_bytes(self.bytes_up.load(Ordering::Relaxed)),
            human_bytes(self.bytes_down.load(Ordering::Relaxed))
        ));
        parts.join(" | ")
    }

    pub fn reset(&self) {
        self.connections_total.store(0, Ordering::Relaxed);
        self.connections_active.store(0, Ordering::Relaxed);
        self.connections_ws.store(0, Ordering::Relaxed);
        self.connections_cfproxy.store(0, Ordering::Relaxed);
        self.socks5_fastpath_hits.store(0, Ordering::Relaxed);
        self.connections_http_reject.store(0, Ordering::Relaxed);
        self.connections_bad.store(0, Ordering::Relaxed);
        self.ws_errors.store(0, Ordering::Relaxed);
        self.bytes_up.store(0, Ordering::Relaxed);
        self.bytes_down.store(0, Ordering::Relaxed);
        self.pool_hits.store(0, Ordering::Relaxed);
        self.pool_misses.store(0, Ordering::Relaxed);
        self.mtproto_429_cooldown_hits.store(0, Ordering::Relaxed);
        self.socks5_429_cooldown_hits.store(0, Ordering::Relaxed);
        self.socks5_connections_total.store(0, Ordering::Relaxed);
        self.socks5_connections_active.store(0, Ordering::Relaxed);
        self.socks5_bytes_up.store(0, Ordering::Relaxed);
        self.socks5_bytes_down.store(0, Ordering::Relaxed);
        self.socks5_errors.store(0, Ordering::Relaxed);
        self.socks5_auth_failures.store(0, Ordering::Relaxed);
        self.mtproto_connections_total.store(0, Ordering::Relaxed);
        self.mtproto_connections_active.store(0, Ordering::Relaxed);
        self.mtproto_bytes_up.store(0, Ordering::Relaxed);
        self.mtproto_bytes_down.store(0, Ordering::Relaxed);
        self.mtproto_errors.store(0, Ordering::Relaxed);
    }
}

pub fn human_bytes(n: i64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut f = n as f64;
    for (i, u) in units.iter().enumerate() {
        if f.abs() < 1024.0 || i == units.len() - 1 {
            return format!("{:.1}{}", f, u);
        }
        f /= 1024.0;
    }
    format!("{:.1}TB", f)
}

// ---------------------------------------------------------------------------
// Logger (platform stderr / Android logcat / C-FFI callback)
// ---------------------------------------------------------------------------

const DIAG_RING_CAP: usize = 180;

#[derive(Debug, Clone, serde::Serialize)]
struct DiagLogEntry {
    ts_ms: u64,
    level: u8,
    tag: String,
    msg: String,
}

struct DiagLogState {
    entries: VecDeque<DiagLogEntry>,
    last_connect_stage: String,
    last_connect_error: String,
    last_dns_error: String,
    last_packet_error: String,
}

static DIAG_LOG_STATE: Lazy<Mutex<DiagLogState>> = Lazy::new(|| {
    Mutex::new(DiagLogState {
        entries: VecDeque::with_capacity(DIAG_RING_CAP),
        last_connect_stage: String::new(),
        last_connect_error: String::new(),
        last_dns_error: String::new(),
        last_packet_error: String::new(),
    })
});

fn now_epoch_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn is_private_or_cgnat_ipv4(a: u8, b: u8) -> bool {
    a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
}

pub fn sanitize_diag_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(320));
    let trimmed = if input.len() > 320 {
        let mut end = 320;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        &input[..end]
    } else {
        input
    };
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Mask route fingerprint literals: v4:<addr>, v6:<addr>
        if (bytes[i] == b'v' || bytes[i] == b'V')
            && i + 3 < bytes.len()
            && (bytes[i + 1] == b'4' || bytes[i + 1] == b'6')
            && bytes[i + 2] == b':'
        {
            out.push(bytes[i] as char);
            out.push(bytes[i + 1] as char);
            out.push(':');
            i += 3;
            let start = i;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b'|' | b' ' | b',' | b')' | b']' | b'}' | b'"' | b'\'' | b'\\' | b'\n' | b'\r' | b';'
                )
            {
                i += 1;
            }
            if i > start {
                out.push_str("<ip>");
            }
            continue;
        }

        // Mask MTProto hex secrets (ee/dd + >=32 hex chars).
        if (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && i + 34 <= bytes.len()
            && ((bytes[i] == b'e' && bytes[i + 1] == b'e')
                || (bytes[i] == b'd' && bytes[i + 1] == b'd'))
        {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - i >= 34 {
                out.push_str("<secret>");
                i = j;
                continue;
            }
        }

        // Mask private/CGNAT IPv4 literals (keep loopback and public DC/anycast IPs readable).
        if bytes[i].is_ascii_digit() && (i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.')) {
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let cand = &trimmed[i..j];
            if let Ok(ip) = cand.parse::<std::net::Ipv4Addr>() {
                let oct = ip.octets();
                if is_private_or_cgnat_ipv4(oct[0], oct[1]) {
                    out.push_str("<local-ip>");
                    i = j;
                    continue;
                }
            }
            out.push_str(cand);
            i = j;
            continue;
        }

        // Mask link-local / ULA IPv6 literals (fe80::, fc00::/7).
        if (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && i + 5 < bytes.len()
            && ((trimmed[i..].starts_with("fe80:") || trimmed[i..].starts_with("FE80:"))
                || (bytes[i] == b'f'
                    && (bytes[i + 1] == b'c' || bytes[i + 1] == b'd')
                    && bytes[i + 2].is_ascii_hexdigit()
                    && bytes[i + 3].is_ascii_hexdigit()
                    && bytes[i + 4] == b':'))
        {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_hexdigit() || bytes[j] == b':' || bytes[j] == b'%')
            {
                j += 1;
            }
            out.push_str("<local-ipv6>");
            i = j;
            continue;
        }

        let ch = trimmed[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn record_diag_event(level: u8, tag: &str, msg: &str) {
    let entry = DiagLogEntry {
        ts_ms: now_epoch_ms_u64(),
        level,
        tag: sanitize_diag_text(tag),
        msg: sanitize_diag_text(msg),
    };
    let mut guard = DIAG_LOG_STATE.lock();
    if guard.entries.len() >= DIAG_RING_CAP {
        guard.entries.pop_front();
    }
    guard.entries.push_back(entry);
}

pub fn clear_diag_connect_errors() {
    let mut guard = DIAG_LOG_STATE.lock();
    guard.last_connect_error.clear();
    guard.last_dns_error.clear();
    guard.last_packet_error.clear();
    if matches!(
        guard.last_connect_stage.as_str(),
        "tcp_fail" | "tls_fail" | "tls_timeout" | "ws_upgrade_fail" | "ws_429" | "dns"
    ) {
        guard.last_connect_stage.clear();
    }
}

pub fn record_connect_stage(stage: &str, detail: &str) {
    let clean_stage = sanitize_diag_text(stage);
    let clean_detail = sanitize_diag_text(detail);
    let mut guard = DIAG_LOG_STATE.lock();
    if matches!(clean_stage.as_str(), "ws_101" | "autopilot_applied") {
        guard.last_connect_error.clear();
        guard.last_dns_error.clear();
        guard.last_packet_error.clear();
        guard.last_connect_stage = clean_stage.clone();
    } else if !(clean_stage == "tcp_ok" && !guard.last_connect_error.is_empty()) {
        // Keep the active failure stage intact while a concurrent TCP SYN/ACK lands
        // so diagnostics never pair "tcp_ok" with a prior timeout/upgrade error.
        guard.last_connect_stage = clean_stage.clone();
    }
    if guard.entries.len() >= DIAG_RING_CAP {
        guard.entries.pop_front();
    }
    guard.entries.push_back(DiagLogEntry {
        ts_ms: now_epoch_ms_u64(),
        level: 0,
        tag: clean_stage,
        msg: clean_detail,
    });
}

pub fn record_connect_error(stage: &str, err: &str) {
    let clean_stage = sanitize_diag_text(stage);
    let clean_err = sanitize_diag_text(err);
    let mut guard = DIAG_LOG_STATE.lock();
    guard.last_connect_stage = clean_stage.clone();
    guard.last_connect_error = clean_err.clone();
    if guard.entries.len() >= DIAG_RING_CAP {
        guard.entries.pop_front();
    }
    guard.entries.push_back(DiagLogEntry {
        ts_ms: now_epoch_ms_u64(),
        level: 1,
        tag: clean_stage,
        msg: clean_err,
    });
}

pub fn record_dns_error(err: &str) {
    let clean_err = sanitize_diag_text(err);
    let mut guard = DIAG_LOG_STATE.lock();
    guard.last_dns_error = clean_err.clone();
    guard.last_connect_stage = "dns".to_string();
    guard.last_connect_error = clean_err.clone();
    if guard.entries.len() >= DIAG_RING_CAP {
        guard.entries.pop_front();
    }
    guard.entries.push_back(DiagLogEntry {
        ts_ms: now_epoch_ms_u64(),
        level: 1,
        tag: "dns".to_string(),
        msg: clean_err,
    });
}

pub fn record_packet_error(stage: &str, err: &str) {
    let clean_stage = sanitize_diag_text(stage);
    let clean_err = sanitize_diag_text(err);
    let mut guard = DIAG_LOG_STATE.lock();
    guard.last_packet_error = format!("{clean_stage}: {clean_err}");
    if guard.entries.len() >= DIAG_RING_CAP {
        guard.entries.pop_front();
    }
    guard.entries.push_back(DiagLogEntry {
        ts_ms: now_epoch_ms_u64(),
        level: 1,
        tag: clean_stage,
        msg: clean_err,
    });
}

pub fn get_diag_stage_snapshot() -> (String, String, String, String) {
    let guard = DIAG_LOG_STATE.lock();
    (
        guard.last_connect_stage.clone(),
        guard.last_connect_error.clone(),
        guard.last_dns_error.clone(),
        guard.last_packet_error.clone(),
    )
}

pub fn build_diagnostic_log_json() -> String {
    let guard = DIAG_LOG_STATE.lock();
    serde_json::json!({
        "schema_version": 1,
        "last_connect_stage": guard.last_connect_stage,
        "last_connect_error": guard.last_connect_error,
        "last_dns_error": guard.last_dns_error,
        "last_packet_error": guard.last_packet_error,
        "entries": guard.entries.iter().collect::<Vec<_>>(),
    })
    .to_string()
}

fn emit(level: crate::platform::LogLevel, prefix: &str, msg: &str) {
    let line = format!("{}{}", prefix, msg);
    record_diag_event(level as u8, "engine", &line);
    crate::platform::emit_log(level, &line);
}

pub fn log_info(msg: &str) {
    emit(crate::platform::LogLevel::Info, "", msg);
}
pub fn log_warn(msg: &str) {
    emit(crate::platform::LogLevel::Warn, "[WARN] ", msg);
}
pub fn log_error(msg: &str) {
    emit(crate::platform::LogLevel::Error, "[ERROR] ", msg);
}
pub fn log_debug(msg: &str) {
    if LOG_VERBOSE.load(Ordering::Relaxed) {
        emit(crate::platform::LogLevel::Debug, "[DEBUG] ", msg);
    }
}

#[macro_export]
macro_rules! linfo  { ($($a:tt)*) => { $crate::config::log_info(&format!($($a)*)) }; }
#[macro_export]
macro_rules! lwarn  { ($($a:tt)*) => { $crate::config::log_warn(&format!($($a)*)) }; }
#[macro_export]
macro_rules! lerror { ($($a:tt)*) => { $crate::config::log_error(&format!($($a)*)) }; }
#[macro_export]
macro_rules! ldebug {
    ($($a:tt)*) => {
        if $crate::config::LOG_VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
            $crate::config::log_debug(&format!($($a)*));
        }
    };
}

pub fn init_logging(verbose: bool) {
    LOG_VERBOSE.store(verbose, Ordering::Relaxed);
}

pub fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
pub(crate) struct MobileNetworkTestGuard {
    _lock: parking_lot::MutexGuard<'static, ()>,
    prev: bool,
}

#[cfg(test)]
impl MobileNetworkTestGuard {
    pub(crate) fn set(is_mobile: bool) -> Self {
        static LOCK: Lazy<parking_lot::Mutex<()>> = Lazy::new(|| parking_lot::Mutex::new(()));
        let lock = LOCK.lock();
        let prev = MOBILE_NETWORK.swap(is_mobile, Ordering::SeqCst);
        Self { _lock: lock, prev }
    }
}

#[cfg(test)]
impl Drop for MobileNetworkTestGuard {
    fn drop(&mut self) {
        MOBILE_NETWORK.store(self.prev, Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) struct ZombiePoolMaxAgeTestGuard {
    _lock: parking_lot::MutexGuard<'static, ()>,
    prev: u64,
}

#[cfg(test)]
impl ZombiePoolMaxAgeTestGuard {
    pub(crate) fn set(secs: u64) -> Self {
        static LOCK: Lazy<parking_lot::Mutex<()>> = Lazy::new(|| parking_lot::Mutex::new(()));
        let lock = LOCK.lock();
        let prev = ZOMBIE_POOL_MAX_AGE_SECS.load(Ordering::Acquire);
        set_zombie_pool_max_age_secs(secs);
        Self { _lock: lock, prev }
    }
}

#[cfg(test)]
impl Drop for ZombiePoolMaxAgeTestGuard {
    fn drop(&mut self) {
        set_zombie_pool_max_age_secs(self.prev);
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    struct SecretTestGuard {
        _lock: parking_lot::MutexGuard<'static, ()>,
        prev_secret: String,
        prev_domain: String,
    }

    impl SecretTestGuard {
        fn acquire() -> Self {
            static LOCK: Lazy<parking_lot::Mutex<()>> = Lazy::new(|| parking_lot::Mutex::new(()));
            let lock = LOCK.lock();
            let prev_secret = PROXY_SECRET.read().clone();
            let prev_domain = FAKETLS_DOMAIN.read().clone();
            Self {
                _lock: lock,
                prev_secret,
                prev_domain,
            }
        }
    }

    impl Drop for SecretTestGuard {
        fn drop(&mut self) {
            *PROXY_SECRET_DECODED_16.write() = decode_secret16_from_hex(&self.prev_secret);
            *PROXY_SECRET.write() = self.prev_secret.clone();
            *FAKETLS_DOMAIN.write() = self.prev_domain.clone();
        }
    }

    #[test]
    fn secret_parsing_and_faketls_domain_contract() {
        let _guard = SecretTestGuard::acquire();

        // 1. ee<32_hex><domain_hex> stores normalized 32-hex secret + decoded domain.
        let cf_hex = hex::encode("cloudflare.com".as_bytes());
        assert!(apply_proxy_secret_input(&format!(
            "EE0123456789ABCDEF0123456789ABCDEF{}",
            cf_hex
        )));
        assert_eq!(*PROXY_SECRET.read(), "0123456789abcdef0123456789abcdef");
        assert_eq!(get_faketls_domain(), "cloudflare.com");
        assert_eq!(
            format_secret_with_prefix(true),
            format!("ee0123456789abcdef0123456789abcdef{}", cf_hex)
        );
        assert_eq!(
            format_secret_with_prefix(false),
            "dd0123456789abcdef0123456789abcdef"
        );

        // 2. ee<32_hex> without domain falls back to DEFAULT_FAKETLS_DOMAIN.
        assert!(apply_proxy_secret_input("eeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert_eq!(*PROXY_SECRET.read(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(get_faketls_domain(), DEFAULT_FAKETLS_DOMAIN);

        // 3. ee<32_hex><invalid_domain_hex> must fail without overwriting state.
        assert!(!apply_proxy_secret_input("eebbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbzzzz"));
        assert!(!apply_proxy_secret_input("eebbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2020"));
        assert!(!apply_proxy_secret_input(&format!(
            "eebbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb{}",
            hex::encode("bad/domain")
        )));
        assert_eq!(*PROXY_SECRET.read(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(get_faketls_domain(), DEFAULT_FAKETLS_DOMAIN);

        // 4. dd<32_hex> and bare <32_hex> reset domain to DEFAULT_FAKETLS_DOMAIN.
        assert!(apply_proxy_secret_input(&format!(
            "eecccccccccccccccccccccccccccccccc{}",
            cf_hex
        )));
        assert_eq!(get_faketls_domain(), "cloudflare.com");
        assert!(apply_proxy_secret_input("DDdddddddddddddddddddddddddddddddd"));
        assert_eq!(*PROXY_SECRET.read(), "dddddddddddddddddddddddddddddddd");
        assert_eq!(get_faketls_domain(), DEFAULT_FAKETLS_DOMAIN);

        assert!(apply_proxy_secret_input(&format!(
            "eecccccccccccccccccccccccccccccccc{}",
            cf_hex
        )));
        assert!(apply_proxy_secret_input("11111111111111111111111111111111"));
        assert_eq!(*PROXY_SECRET.read(), "11111111111111111111111111111111");
        assert_eq!(get_faketls_domain(), DEFAULT_FAKETLS_DOMAIN);

        // 5. Invalid inputs leave secret and domain unchanged.
        assert!(!apply_proxy_secret_input("short"));
        assert!(!apply_proxy_secret_input("not_hex_0123456789abcdef01234567"));
        assert!(!apply_proxy_secret_input("dd1234"));
        assert!(!apply_proxy_secret_input("п1111111111111111111111111111111"));
        assert_eq!(*PROXY_SECRET.read(), "11111111111111111111111111111111");
        assert_eq!(get_faketls_domain(), DEFAULT_FAKETLS_DOMAIN);
    }
}

#[cfg(test)]
pub struct FlowsealPerDcTestGuard {
    _lock: parking_lot::MutexGuard<'static, ()>,
    prev_enabled: bool,
    prev_map: HashMap<FlowsealDcRouteKey, String>,
}

#[cfg(test)]
impl FlowsealPerDcTestGuard {
    pub fn acquire() -> Self {
        static LOCK: Lazy<parking_lot::Mutex<()>> = Lazy::new(|| parking_lot::Mutex::new(()));
        let lock = LOCK.lock();
        let prev_enabled = is_flowseal_per_dc_enabled();
        let prev_map = FLOWSEAL_DC_DOMAINS.read().clone();
        set_flowseal_per_dc_enabled(false);
        clear_flowseal_dc_domains();
        Self {
            _lock: lock,
            prev_enabled,
            prev_map,
        }
    }
}

#[cfg(test)]
impl Drop for FlowsealPerDcTestGuard {
    fn drop(&mut self) {
        set_flowseal_per_dc_enabled(self.prev_enabled);
        *FLOWSEAL_DC_DOMAINS.write() = self.prev_map.clone();
    }
}

#[cfg(test)]
pub struct MediaRescueTestGuard {
    _lock: parking_lot::MutexGuard<'static, ()>,
    prev_split_all: bool,
    prev_http_fb: bool,
    prev_gw_mode: i32,
    prev_safe_hs: bool,
    prev_stripe: bool,
}

#[cfg(test)]
impl MediaRescueTestGuard {
    pub fn acquire() -> Self {
        static LOCK: Lazy<parking_lot::Mutex<()>> = Lazy::new(|| parking_lot::Mutex::new(()));
        let lock = LOCK.lock();
        let guard = Self {
            _lock: lock,
            prev_split_all: is_tls_split_all_domains_enabled(),
            prev_http_fb: is_ws_http_fallback_enabled(),
            prev_gw_mode: get_media_gateway_mode(),
            prev_safe_hs: is_socks5_safe_media_handshake_enabled(),
            prev_stripe: is_media_cdn_stripe_enabled(),
        };
        set_tls_split_all_domains_enabled(false);
        set_ws_http_fallback_enabled(false);
        set_media_gateway_mode(MEDIA_GATEWAY_DEFAULT);
        set_socks5_safe_media_handshake_enabled(false);
        set_media_cdn_stripe_enabled(false);
        MEDIA_STRIPE_CURSOR.store(0, Ordering::Relaxed);
        guard
    }
}

#[cfg(test)]
impl Drop for MediaRescueTestGuard {
    fn drop(&mut self) {
        set_tls_split_all_domains_enabled(self.prev_split_all);
        set_ws_http_fallback_enabled(self.prev_http_fb);
        set_media_gateway_mode(self.prev_gw_mode);
        set_socks5_safe_media_handshake_enabled(self.prev_safe_hs);
        set_media_cdn_stripe_enabled(self.prev_stripe);
    }
}

#[cfg(test)]
mod flowseal_per_dc_tests {
    use super::*;

    #[test]
    fn normalize_flowseal_dc_domain_handles_open_bases_prefixes_and_custom_domains() {
        assert_eq!(normalize_flowseal_dc_domain("pclead"), "pclead.co.uk");
        assert_eq!(
            normalize_flowseal_dc_domain("kws4.pclead.co.uk:443"),
            "pclead.co.uk"
        );
        assert_eq!(
            normalize_flowseal_dc_domain("https://kws2-1.offshor.co.uk/apiws"),
            "offshor.co.uk"
        );
        // Custom .com domains must NOT be Caesar-mangled.
        assert_eq!(
            normalize_flowseal_dc_domain("custom-cdn.example.com"),
            "custom-cdn.example.com"
        );
        assert_eq!(normalize_flowseal_dc_domain("149.154.167.51"), "");
        assert_eq!(normalize_flowseal_dc_domain("invalidlabel"), "");
        assert_eq!(normalize_flowseal_dc_domain("   "), "");
    }

    #[test]
    fn per_dc_pin_precedence_and_json_formats() {
        let _guard = FlowsealPerDcTestGuard::acquire();

        assert!(set_flowseal_dc_domain(2, None, "pclead"));
        assert!(set_flowseal_dc_domain(2, Some(true), "kws2.offshor.co.uk"));
        assert!(!set_flowseal_dc_domain(0, None, "pclead"));
        assert!(!set_flowseal_dc_domain(6, None, "pclead"));
        assert!(!set_flowseal_dc_domain(4, Some(true), "1.2.3.4"));

        // Exact (dc, is_media) beats general (dc, None); DC 203 resolves via DC_OVERRIDES -> DC 2.
        assert_eq!(
            get_flowseal_pinned_domain(2, false).as_deref(),
            Some("pclead.co.uk")
        );
        assert_eq!(
            get_flowseal_pinned_domain(2, true).as_deref(),
            Some("offshor.co.uk")
        );
        assert_eq!(
            get_flowseal_pinned_domain(203, false).as_deref(),
            Some("pclead.co.uk")
        );
        assert_eq!(get_flowseal_pinned_domain(4, true), None);

        // Reserved domains for DC4 include both DC2 pins.
        let reserved_dc4 = flowseal_pinned_domains_for_other_slots(4, true);
        assert!(reserved_dc4.contains("pclead.co.uk"));
        assert!(reserved_dc4.contains("offshor.co.uk"));

        // Batch JSON: routes array + enabled toggle.
        let count = set_flowseal_dc_domains_from_json(
            r#"{"enabled":true,"routes":[{"dc_id":2,"is_media":false,"domain":"pclead"},{"dc_id":4,"is_media":true,"domain":"cakeisalie.co.uk"}]}"#,
        )
        .expect("valid routes JSON");
        assert_eq!(count, 2);
        assert!(is_flowseal_per_dc_enabled());
        assert_eq!(
            get_flowseal_pinned_domain(2, false).as_deref(),
            Some("pclead.co.uk")
        );
        assert_eq!(
            get_flowseal_pinned_domain(4, true).as_deref(),
            Some("cakeisalie.co.uk")
        );
        assert!(is_cloudflare_domain("kws4.cakeisalie.co.uk"));

        // Batch JSON: direct map shorthand.
        let count2 = set_flowseal_dc_domains_from_json(
            r#"{"enabled":false,"dc1":"lovetrue","2m":"noskomnadzor.co.uk","dc4_media":"custom.cdn.example"}"#,
        )
        .expect("valid map JSON");
        assert_eq!(count2, 3);
        assert!(!is_flowseal_per_dc_enabled());
        assert_eq!(
            get_flowseal_pinned_domain(1, false).as_deref(),
            Some("lovetrue.co.uk")
        );
        assert_eq!(
            get_flowseal_pinned_domain(2, true).as_deref(),
            Some("noskomnadzor.co.uk")
        );
        assert_eq!(
            get_flowseal_pinned_domain(4, true).as_deref(),
            Some("custom.cdn.example")
        );
        // Experimental setting is OFF: pinned custom domain must NOT affect Cloudflare domain checks.
        assert!(!is_cloudflare_domain("kws4.custom.cdn.example"));
        set_flowseal_per_dc_enabled(true);
        assert!(is_cloudflare_domain("kws4.custom.cdn.example"));
        set_flowseal_per_dc_enabled(false);

        // Invalid JSON must NOT overwrite prior state.
        assert!(set_flowseal_dc_domains_from_json(r#"{"dc9":"pclead.co.uk"}"#).is_err());
        assert_eq!(
            get_flowseal_pinned_domain(4, true).as_deref(),
            Some("custom.cdn.example")
        );
    }
}

#[cfg(test)]
mod runtime_thermal_qos_tests {
    use super::*;

    #[test]
    fn thermal_evaluator_escalates_ignores_charging_and_enforces_60s_hysteresis() {
        let mut eval = RuntimeThermalEvaluator::new();

        // Normal cool operation stays level 0.
        assert_eq!(eval.evaluate_sample_at(0, 0, 330, 400, 0, false), (0, QOS_REASON_OK));

        // Charging current spike must never trigger battery drain throttling.
        assert_eq!(
            eval.evaluate_sample_at(10_000, 0, 340, 2200, 0, true),
            (0, QOS_REASON_OK)
        );

        // Sustained high discharge (>= 900 mA across 60s window) escalates to level 1.
        assert_eq!(
            eval.evaluate_sample_at(80_000, 0, 350, 1100, 0, false),
            (1, QOS_REASON_HIGH_DRAIN)
        );

        // Moderate temp without severe slope stays at level 1 until severe slope threshold trips.
        assert_eq!(
            eval.evaluate_sample_at(95_000, 0, 355, 500, 0, false),
            (1, QOS_REASON_HIGH_DRAIN)
        );
        let (lvl, reason) = eval.evaluate_sample_at(115_000, 0, 405, 500, 0, false);
        assert_eq!(lvl, 2);
        assert_eq!(reason, QOS_REASON_HEATING_SLOPE);

        // Cooldown into moderate zone holds level 2 during 60s hysteresis, then steps 2 -> 1.
        assert_eq!(eval.evaluate_sample_at(160_000, 2, 395, 200, 0, false).0, 2);
        assert_eq!(eval.evaluate_sample_at(176_000, 2, 395, 200, 0, false).0, 1);

        // Further cooldown below moderate thresholds holds level 1 for 60s, then drops 1 -> 0.
        assert_eq!(eval.evaluate_sample_at(210_000, 0, 340, 200, 0, false).0, 1);
        assert_eq!(eval.evaluate_sample_at(237_000, 0, 340, 200, 0, false), (0, QOS_REASON_OK));

        // Critical temperature (>= 43.0C) or thermal_status >= 4 jumps straight to critical level 2.
        assert_eq!(
            eval.evaluate_sample_at(240_000, 4, 430, 100, 0, false),
            (2, QOS_REASON_THERMAL_CRITICAL)
        );
    }

    #[test]
    fn fast_charge_margin_avoids_premature_severe_qos_without_thermal_status() {
        let mut eval = RuntimeThermalEvaluator::new();
        // While plugged into fast charger at 42.0 C and thermal_status=0, keep soft QoS 1
        // instead of stalling throughput with QoS 2; critical >=44.0C still triggers QoS 2.
        assert_eq!(
            eval.evaluate_sample_at(0, 0, 420, 0, 0, true),
            (1, QOS_REASON_THERMAL_MODERATE)
        );
        assert_eq!(
            eval.evaluate_sample_at(10_000, 0, 445, 0, 0, true),
            (2, QOS_REASON_THERMAL_SEVERE)
        );
        assert_eq!(
            eval.evaluate_sample_at(20_000, 0, 450, 0, 0, true),
            (2, QOS_REASON_THERMAL_CRITICAL)
        );
    }

    #[test]
    fn sysfs_normalization_prefers_skin_and_discounts_soc() {
        // Direct battery temp takes precedence over hot SoC junction, uA negative converted to +mA
        let s1 = normalize_sysfs_sample(
            Some(380),
            Some(400),
            Some(660),
            Some(-1_150_000),
            Some(3_900_000),
            "Discharging",
        )
        .expect("valid sample");
        assert_eq!(s1, (2, 380, 1150, false));

        // Missing battery/temp uses skin thermal zone directly without -20 C discount
        let s2 = normalize_sysfs_sample(
            None,
            Some(41_000), // millidegrees C -> 410 tenths (>= 39.0C -> thermal_status=2)
            Some(60_000),
            Some(500_000),
            Some(3_850_000),
            "Discharging",
        )
        .expect("skin sample");
        assert_eq!(s2, (2, 410, 500, false));

        // Only SoC junction available: apply -20 C discount conservatively
        let s3 = normalize_sysfs_sample(
            None,
            None,
            Some(58_000), // 58.0 C SoC -> 38.0 C equivalent
            None,
            None,
            "Discharging",
        )
        .expect("soc fallback");
        assert_eq!(s3, (0, 380, 0, false));

        // Dual-cell 2S pack (> 6V) scales discharge mA to single-cell power equivalent, charging zeroes drain
        let s4 = normalize_sysfs_sample(
            Some(360),
            None,
            None,
            Some(550_000),
            Some(8_300_000),
            "Discharging",
        )
        .expect("2S discharging");
        assert_eq!(s4, (0, 360, 1100, false));

        let s5 = normalize_sysfs_sample(
            Some(370),
            None,
            None,
            Some(1_800_000),
            Some(8_300_000),
            "Charging",
        )
        .expect("charging");
        assert_eq!(s5, (0, 370, 0, true));
    }
}


