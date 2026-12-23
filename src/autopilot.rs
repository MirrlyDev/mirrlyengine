use crate::cfproxy::{default_cfproxy_domains, resolve_dual_stack_ips};
use crate::config::{CFPROXY, CFPROXY_ENABLED};
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

pub const AUTOPILOT_CACHE_FILE_NAME: &str = "autopilot-profiles-cache.json";
pub const DEFAULT_CALIBRATION_TIMEOUT_MS: u64 = 45_000;
const MIN_CALIBRATION_TIMEOUT_MS: u64 = 2_000;
const MAX_CALIBRATION_TIMEOUT_MS: u64 = 60_000;
const CACHE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
const MAX_CACHED_PROFILES: usize = 32;

pub const AUTOPILOT_MODE_OFF: i32 = 0;
pub const AUTOPILOT_MODE_FULL_AUTO: i32 = 1;
pub const AUTOPILOT_MODE_EMERGENCY_RESCUE: i32 = 2;

pub static AUTO_PILOT_MODE: AtomicI32 = AtomicI32::new(AUTOPILOT_MODE_FULL_AUTO);
pub static AUTO_PILOT_ENABLED: AtomicBool = AtomicBool::new(true);
pub static AUTO_BOOTSTRAP_ENABLED: AtomicBool = AtomicBool::new(true);
pub static DEFERRED_APPLY: AtomicBool = AtomicBool::new(false);
static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

#[inline]
pub fn set_auto_bootstrap_enabled(enabled: bool) {
    AUTO_BOOTSTRAP_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_auto_bootstrap_enabled() -> bool {
    AUTO_BOOTSTRAP_ENABLED.load(Ordering::Acquire)
}

#[inline]
pub fn set_deferred_apply(enabled: bool) {
    DEFERRED_APPLY.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_deferred_apply() -> bool {
    DEFERRED_APPLY.load(Ordering::Acquire)
}

fn is_profile_cacheable(profile: &CalibratedProfile) -> bool {
    profile.schema_version >= 3
        && !profile.partial_timeout
        && (profile.chats_ok || profile.media_ok)
        && profile.diagnosis_code != "OFFLINE"
        && profile.diagnosis_code != "REGIONAL_WHITELIST"
        && !(!profile.tls_enabled && profile.diagnosis_code == "DEGRADED_OR_RATE_LIMITED")
}

/// Applies the staged profile captured by the latest completed calibration run.
/// Returns `1` on apply, `0` when no healthy staged profile is available, or `-1` on offline/incomplete profile.
pub fn apply_staged_profile_now() -> i32 {
    let profile_opt = {
        let guard = ACTIVE_RUN.lock();
        guard.status.applied_profile.clone()
    };
    let Some(profile) = profile_opt else {
        return 0;
    };
    if !is_profile_cacheable(&profile) {
        return -1;
    }
    apply_calibrated_profile(&profile);
    {
        let mut guard = ACTIVE_RUN.lock();
        guard.status.staged_profile_ready = false;
    }
    crate::config::record_connect_stage(
        "autopilot_applied",
        &format!(
            "tls={} split={} doh={} diag={}",
            profile.tls_enabled, profile.tls_split_mode, profile.doh_mode, profile.diagnosis_code
        ),
    );
    1
}

#[inline]
pub fn auto_pilot_mode_name(mode: i32) -> &'static str {
    match mode {
        AUTOPILOT_MODE_OFF => "off",
        AUTOPILOT_MODE_EMERGENCY_RESCUE => "emergency_rescue",
        _ => "full_auto",
    }
}

#[inline]
pub fn get_auto_pilot_mode() -> i32 {
    AUTO_PILOT_MODE.load(Ordering::Acquire).clamp(0, 2)
}

#[inline]
pub fn is_auto_pilot_enabled() -> bool {
    get_auto_pilot_mode() == AUTOPILOT_MODE_FULL_AUTO
}

#[inline]
pub fn set_auto_pilot_mode(mode: i32) {
    let prev = get_auto_pilot_mode();
    let clamped = mode.clamp(AUTOPILOT_MODE_OFF, AUTOPILOT_MODE_EMERGENCY_RESCUE);
    AUTO_PILOT_MODE.store(clamped, Ordering::Release);
    AUTO_PILOT_ENABLED.store(clamped == AUTOPILOT_MODE_FULL_AUTO, Ordering::Release);
    if clamped == AUTOPILOT_MODE_OFF {
        PLANE_HEALTH.lock().recalibration_in_flight = false;
        let mut guard = ACTIVE_RUN.lock();
        guard.cancel.cancel();
        if guard.status.state == "running" {
            guard.status.state = "canceled".to_string();
        }
        guard.status.enabled = false;
        guard.status.mode = clamped;
        guard.status.mode_name = auto_pilot_mode_name(clamped).to_string();
        guard.status.emergency_rescue_applied = false;
        guard.status.emergency_rescue_reason.clear();
        guard.status.emergency_rescue_actions.clear();
        guard.status.emergency_rescue_at_ms = 0;
        guard.status.emergency_rescue_recovered = false;
    } else {
        {
            let mut guard = ACTIVE_RUN.lock();
            guard.status.enabled = clamped == AUTOPILOT_MODE_FULL_AUTO;
            guard.status.mode = clamped;
            guard.status.mode_name = auto_pilot_mode_name(clamped).to_string();
        }
        if prev != AUTOPILOT_MODE_FULL_AUTO
            && clamped == AUTOPILOT_MODE_FULL_AUTO
            && is_auto_bootstrap_enabled()
            && crate::config::is_screen_on()
            && crate::is_any_proxy_running()
        {
            if let Some(handle) = Handle::try_current().ok().or_else(crate::try_runtime_handle) {
                let local_mode = if crate::SOCKS5_RUNNING.load(Ordering::Acquire) {
                    "socks5"
                } else {
                    "mtproto"
                };
                maybe_auto_bootstrap_calibration(&handle, local_mode);
            }
        }
    }
}

#[inline]
pub fn set_auto_pilot_enabled(enabled: bool) {
    set_auto_pilot_mode(if enabled {
        AUTOPILOT_MODE_FULL_AUTO
    } else {
        AUTOPILOT_MODE_OFF
    });
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlaneHealthSnapshot {
    pub network_online: bool,
    pub route_fingerprint: String,
    pub chats_ok: bool,
    pub chats_alive_count: usize,
    pub chats_consecutive_fails: u32,
    pub media_ok: bool,
    pub media_alive_count: usize,
    pub media_consecutive_fails: u32,
    pub escalation_round: u8,
    pub runtime_escalation_attempts: u8,
    pub pipeline_escalation_round: u8,
    pub last_escalation_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPilotDecision {
    pub code: String,
    pub setting: String,
    pub value: String,
    pub metric_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcDomainPin {
    pub dc_id: i32,
    pub is_media: bool,
    pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcHealthEntry {
    pub dc_id: i32,
    pub is_media: bool,
    pub alive: bool,
    pub rtt_ms: i64,
    pub domain: String,
    pub colo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPilotProbeTrace {
    pub phase: String,
    pub label: String,
    pub target: String,
    pub passed: bool,
    pub rtt_ms: i64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPilotSettingEntry {
    pub key: String,
    pub value: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CalibratedProfile {
    pub schema_version: u32,
    pub network_key: String,
    pub local_mode: String,
    pub ip_family_preference: String,
    pub happy_eyeballs_delay_ms: u64,
    pub tls_enabled: bool,
    pub tls_client_hello_split: bool,
    pub tls_split_all_domains: bool,
    pub tls_split_mode: String,
    pub tls_split_delay_ms: u64,
    pub tls_record_fragment: bool,
    pub tls_record_padding: bool,
    pub tls_fingerprint: String,
    pub transport_alpn_mode: String,
    pub doh_mode: String,
    pub doh_provider_used: String,
    pub ws_http_fallback: bool,
    pub socks5_uplink_mode: i32,
    pub socks5_optimistic: bool,
    pub flowseal_per_dc_enabled: bool,
    pub flowseal_dc_domains: Vec<DcDomainPin>,
    pub media_cdn_stripe: bool,
    pub socks5_safe_media_handshake: bool,
    pub media_gateway_mode: i32,
    pub cellular_profile: bool,
    pub dial_throttling: bool,
    pub adaptive_qos: bool,
    pub qos_level: i32,
    pub adaptive_qos_trigger_reason: String,
    pub device_temp_tenths_c: i32,
    pub current_draw_ma: i32,
    pub heat_rate_tenths_per_min: i32,
    pub tcp_mss: i32,
    pub tcp_nodelay: bool,
    pub socket_recv_buf: i32,
    pub socket_send_buf: i32,
    pub socket_buffer_ceiling: i32,
    pub mtproto_pool_size: i32,
    pub zombie_pool_max_age_secs: u64,
    pub websocket_keep_alive_seconds: u64,
    pub goodput_kbps: u64,
    pub tspu_16kb_detected: bool,
    pub ru_whitelist_probes_ok: u32,
    pub diagnosis_code: String,
    pub diagnosis_detail: String,
    pub applied_settings: Vec<AutoPilotSettingEntry>,
    pub decisions: Vec<AutoPilotDecision>,
    pub dc_health: Vec<DcHealthEntry>,
    pub probe_trace: Vec<AutoPilotProbeTrace>,
    pub updated_at_ms: u64,
    pub partial_timeout: bool,
    pub escalation_round: u8,
    pub chats_ok: bool,
    pub media_ok: bool,
    pub route_fingerprint: String,
}

impl Default for CalibratedProfile {
    fn default() -> Self {
        Self {
            schema_version: 3,
            network_key: "default".to_string(),
            local_mode: "socks5".to_string(),
            ip_family_preference: "DUAL_STACK".to_string(),
            happy_eyeballs_delay_ms: 200,
            tls_enabled: false,
            tls_client_hello_split: true,
            tls_split_all_domains: true,
            tls_split_mode: "sni_mid".to_string(),
            tls_split_delay_ms: 0,
            tls_record_fragment: false,
            tls_record_padding: false,
            tls_fingerprint: "chrome".to_string(),
            transport_alpn_mode: "ws_http11".to_string(),
            doh_mode: "auto".to_string(),
            doh_provider_used: "system".to_string(),
            ws_http_fallback: true,
            socks5_uplink_mode: crate::config::SOCKS5_UPLINK_FLOWSEAL,
            socks5_optimistic: true,
            flowseal_per_dc_enabled: true,
            flowseal_dc_domains: Vec::new(),
            media_cdn_stripe: true,
            socks5_safe_media_handshake: true,
            media_gateway_mode: crate::config::MEDIA_GATEWAY_DEFAULT,
            cellular_profile: cfg!(target_os = "android"),
            dial_throttling: true,
            adaptive_qos: true,
            qos_level: 0,
            adaptive_qos_trigger_reason: "thermal_ok".to_string(),
            device_temp_tenths_c: 0,
            current_draw_ma: 0,
            heat_rate_tenths_per_min: 0,
            tcp_mss: 0,
            tcp_nodelay: true,
            socket_recv_buf: 0,
            socket_send_buf: 0,
            socket_buffer_ceiling: crate::config::DEFAULT_MAX_SOCKET_BUFFER,
            mtproto_pool_size: crate::config::DEFAULT_MTPROTO_STANDBY_PER_ACTIVE_SLOT,
            zombie_pool_max_age_secs: if cfg!(target_os = "android") { 22 } else { 45 },
            websocket_keep_alive_seconds: 60,
            goodput_kbps: 0,
            tspu_16kb_detected: false,
            ru_whitelist_probes_ok: 0,
            diagnosis_code: "OK".to_string(),
            diagnosis_detail: String::new(),
            applied_settings: Vec::new(),
            decisions: Vec::new(),
            dc_health: Vec::new(),
            probe_trace: Vec::new(),
            updated_at_ms: 0,
            partial_timeout: false,
            escalation_round: 1,
            chats_ok: false,
            media_ok: false,
            route_fingerprint: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoCalibrationStatus {
    pub enabled: bool,
    pub mode: i32,
    pub mode_name: String,
    pub state: String,
    pub phase: String,
    pub progress_percent: u8,
    pub elapsed_ms: u64,
    pub timeout_ms: u64,
    pub network_key: String,
    pub local_mode: String,
    pub from_cache: bool,
    pub generation: u64,
    pub staged_profile_ready: bool,
    pub plane_health: PlaneHealthSnapshot,
    pub emergency_rescue_applied: bool,
    pub emergency_rescue_reason: String,
    pub emergency_rescue_actions: Vec<String>,
    pub emergency_rescue_at_ms: u64,
    pub emergency_rescue_recovered: bool,
    pub applied_profile: Option<CalibratedProfile>,
    pub error: String,
}

impl Default for AutoCalibrationStatus {
    fn default() -> Self {
        let mode = get_auto_pilot_mode();
        Self {
            enabled: mode == AUTOPILOT_MODE_FULL_AUTO,
            mode,
            mode_name: auto_pilot_mode_name(mode).to_string(),
            state: "idle".to_string(),
            phase: "idle".to_string(),
            progress_percent: 0,
            elapsed_ms: 0,
            timeout_ms: DEFAULT_CALIBRATION_TIMEOUT_MS,
            network_key: String::new(),
            local_mode: "socks5".to_string(),
            from_cache: false,
            generation: 1,
            staged_profile_ready: false,
            plane_health: PlaneHealthSnapshot::default(),
            emergency_rescue_applied: false,
            emergency_rescue_reason: String::new(),
            emergency_rescue_actions: Vec::new(),
            emergency_rescue_at_ms: 0,
            emergency_rescue_recovered: false,
            applied_profile: None,
            error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedProfileStore {
    entries: HashMap<String, CalibratedProfile>,
}

struct ActiveRunState {
    run_id: u64,
    cancel: CancellationToken,
    started_at: Option<Instant>,
    status: AutoCalibrationStatus,
}

static ACTIVE_RUN: Lazy<Mutex<ActiveRunState>> = Lazy::new(|| {
    Mutex::new(ActiveRunState {
        run_id: 0,
        cancel: CancellationToken::new(),
        started_at: None,
        status: AutoCalibrationStatus::default(),
    })
});

static CACHE_STORE: Lazy<RwLock<PersistedProfileStore>> =
    Lazy::new(|| RwLock::new(PersistedProfileStore::default()));
static CACHE_LOADED: AtomicBool = AtomicBool::new(false);

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn cache_composite_key(network_key: &str, local_mode: &str) -> String {
    let nk = if network_key.trim().is_empty() {
        "default"
    } else {
        network_key.trim()
    };
    let lm = normalize_local_mode(local_mode);
    format!("{lm}::{nk}")
}

fn normalize_local_mode(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case("mtproto") {
        "mtproto"
    } else {
        "socks5"
    }
}

fn cache_file_path() -> Option<PathBuf> {
    let dir = CFPROXY.read().cache_dir.trim().to_string();
    if dir.is_empty() {
        return None;
    }
    Some(PathBuf::from(dir).join(AUTOPILOT_CACHE_FILE_NAME))
}

fn ensure_cache_loaded() {
    if CACHE_LOADED.load(Ordering::Acquire) {
        return;
    }
    let Some(path) = cache_file_path() else {
        return;
    };
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<PersistedProfileStore>(&raw) {
            *CACHE_STORE.write() = parsed;
        }
    }
    CACHE_LOADED.store(true, Ordering::Release);
}

fn persist_cache_to_disk() {
    let Some(path) = cache_file_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let snapshot = CACHE_STORE.read().clone();
    let Ok(json) = serde_json::to_string_pretty(&snapshot) else {
        return;
    };
    let tmp_path = path.with_extension("json.tmp");
    if std::fs::write(&tmp_path, json.as_bytes()).is_ok() {
        if std::fs::rename(&tmp_path, &path).is_err() {
            let _ = std::fs::write(&path, json.as_bytes());
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
}

fn strip_ephemeral_thermal_fields(profile: &mut CalibratedProfile) {
    // Hardware temperature/drain telemetry is ephemeral; never cache yesterday's thermal level.
    profile.qos_level = 0;
    profile.device_temp_tenths_c = 0;
    profile.current_draw_ma = 0;
    profile.heat_rate_tenths_per_min = 0;
    profile.adaptive_qos_trigger_reason = "thermal_ok".to_string();
}

pub fn lookup_cached_profile(network_key: &str, local_mode: &str) -> Option<CalibratedProfile> {
    ensure_cache_loaded();
    let key = cache_composite_key(network_key, local_mode);
    let now = now_epoch_ms();
    let store = CACHE_STORE.read();
    let entry = store.entries.get(&key)?;
    if !is_profile_cacheable(entry) {
        return None;
    }
    if entry.updated_at_ms > 0 && now.saturating_sub(entry.updated_at_ms) > CACHE_TTL_MS {
        return None;
    }
    let mut cleaned = entry.clone();
    strip_ephemeral_thermal_fields(&mut cleaned);
    Some(cleaned)
}

pub fn save_cached_profile(mut profile: CalibratedProfile) {
    if !is_profile_cacheable(&profile) {
        return;
    }
    ensure_cache_loaded();
    strip_ephemeral_thermal_fields(&mut profile);
    let key = cache_composite_key(&profile.network_key, &profile.local_mode);
    {
        let mut store = CACHE_STORE.write();
        store.entries.insert(key, profile);
        while store.entries.len() > MAX_CACHED_PROFILES {
            if let Some(oldest_key) = store
                .entries
                .iter()
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                store.entries.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
    persist_cache_to_disk();
}

pub fn reset_calibration_cache() {
    CACHE_STORE.write().entries.clear();
    CACHE_LOADED.store(true, Ordering::Release);
    if let Some(path) = cache_file_path() {
        let _ = std::fs::remove_file(path);
    }
}

/// Applies a calibrated profile atomically across mirrlyengine configuration,
/// NetworkProfile, socket/DPI/DoH/zombie knobs, and Flowseal per-DC domain pins.
pub fn apply_calibrated_profile(profile: &CalibratedProfile) {
    crate::config::set_tls_fingerprint_profile(&profile.tls_fingerprint);
    crate::ws::set_tls_enabled(profile.tls_enabled);
    crate::ws::set_tls_client_hello_split_enabled(profile.tls_client_hello_split);
    crate::config::set_tls_split_all_domains_enabled(profile.tls_split_all_domains);
    crate::config::set_tls_split_mode_str(&profile.tls_split_mode);
    crate::config::set_tls_split_delay_ms(profile.tls_split_delay_ms);
    crate::config::set_tls_record_fragment_enabled(profile.tls_record_fragment);
    crate::ws::set_tls_record_padding_enabled(profile.tls_record_padding);
    crate::config::set_transport_alpn_mode_str(&profile.transport_alpn_mode);
    crate::config::set_doh_mode_str(&profile.doh_mode);
    crate::config::set_ws_http_fallback_enabled(profile.ws_http_fallback);
    crate::config::set_socks5_uplink_mode(profile.socks5_uplink_mode);
    crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(profile.socks5_optimistic, Ordering::Relaxed);
    crate::config::TCP_NODELAY.store(profile.tcp_nodelay, Ordering::Relaxed);
    crate::config::set_tcp_mss_bytes(profile.tcp_mss);
    crate::config::set_max_socket_buffer_ceiling(profile.socket_buffer_ceiling);
    let _ = crate::SetSocketBufferSizes(profile.socket_recv_buf, profile.socket_send_buf);
    crate::config::MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED.store(
        profile
            .mtproto_pool_size
            .clamp(crate::config::MTPROTO_MIN_STANDBY, crate::config::MTPROTO_MAX_STANDBY),
        Ordering::Relaxed,
    );
    crate::config::set_zombie_pool_max_age_secs(profile.zombie_pool_max_age_secs);
    crate::config::set_flowseal_per_dc_enabled(profile.flowseal_per_dc_enabled);
    if !profile.flowseal_dc_domains.is_empty() {
        crate::config::clear_flowseal_dc_domains();
    }
    for pin in &profile.flowseal_dc_domains {
        crate::config::set_flowseal_dc_domain(pin.dc_id, Some(pin.is_media), &pin.domain);
    }
    crate::config::set_media_cdn_stripe_enabled(profile.media_cdn_stripe);
    crate::config::set_socks5_safe_media_handshake_enabled(profile.socks5_safe_media_handshake);
    crate::config::set_media_gateway_mode(profile.media_gateway_mode);
    crate::config::set_dial_throttling_enabled(profile.dial_throttling);
    // Keep HOST_QOS_LEVEL under host control; transient thermal throttling is managed
    // dynamically by RuntimeThermalEvaluator with 60s cooldown hysteresis.

    let mut net_prof = crate::network_profile::get_profile();
    net_prof.ip_family_preference = profile.ip_family_preference.clone();
    net_prof.happy_eyeballs_delay_ms = profile.happy_eyeballs_delay_ms;
    net_prof.websocket_keep_alive_seconds = profile.websocket_keep_alive_seconds.clamp(15, 120);
    if profile.cellular_profile && crate::config::MOBILE_NETWORK.load(Ordering::Relaxed) {
        net_prof.cellular = true;
        net_prof.metered = true;
        net_prof.transport = "CELLULAR".to_string();
        net_prof.congested = false;
    } else {
        // Never leave sticky congested=true on healthy Wi-Fi / Ethernet routes.
        net_prof.congested = profile.tspu_16kb_detected
            || (profile.goodput_kbps > 0 && profile.goodput_kbps < 500);
    }
    crate::network_profile::apply_profile(net_prof);
}

pub fn evaluate_timed_thermal_qos(
    start: crate::config::DevicePowerTelemetry,
    end: crate::config::DevicePowerTelemetry,
    elapsed_secs: u64,
) -> (i32, i32, String, String) {
    let probe_slope = if elapsed_secs >= 3 && start.temp_tenths_c > 0 && end.temp_tenths_c > 0 {
        ((end.temp_tenths_c - start.temp_tenths_c) * 60) / (elapsed_secs as i32)
    } else {
        0
    };
    let effective_slope = probe_slope.max(end.heat_rate_tenths_per_min);
    let drain_delta_ma = if !end.is_charging && start.current_now_ma > 0 && end.current_now_ma > 0 {
        end.current_now_ma - start.current_now_ma
    } else {
        0
    };

    let (qos_level, reason) = if end.thermal_status >= 3
        || end.temp_tenths_c >= 420
        || (effective_slope >= 25 && end.temp_tenths_c >= 380)
        || (!end.is_charging && end.current_now_ma >= 1400)
    {
        let r = if end.thermal_status >= 3 || end.temp_tenths_c >= 420 || effective_slope >= 25 {
            "thermal_severe"
        } else {
            "drain_severe"
        };
        (2, r)
    } else if end.thermal_status >= 2
        || end.temp_tenths_c >= 390
        || (effective_slope >= 12 && end.temp_tenths_c >= 360)
        || (!end.is_charging && (end.current_now_ma >= 900 || drain_delta_ma >= 350))
    {
        let r = if effective_slope >= 12 && end.temp_tenths_c >= 360 && end.temp_tenths_c < 390 {
            "heating_slope"
        } else if !end.is_charging && (end.current_now_ma >= 900 || drain_delta_ma >= 350) && end.thermal_status < 2 && end.temp_tenths_c < 390 {
            "high_drain"
        } else {
            "thermal_moderate"
        };
        (1, r)
    } else {
        (0, "thermal_ok")
    };

    let temp_str = if end.temp_tenths_c > 0 {
        format!("{:.1}C", end.temp_tenths_c as f32 / 10.0)
    } else {
        "n/a".to_string()
    };
    let slope_str = if effective_slope != 0 {
        format!("{:+.1}C/m", effective_slope as f32 / 10.0)
    } else {
        "0.0C/m".to_string()
    };
    let detail = format!(
        "T={} slope={} {}mA th={} -> qos={}",
        temp_str,
        slope_str,
        end.current_now_ma,
        end.thermal_status,
        qos_level
    );
    (qos_level, effective_slope, reason.to_string(), detail)
}

pub fn build_applied_settings_snapshot(p: &CalibratedProfile) -> Vec<AutoPilotSettingEntry> {
    let buf_val = if p.socket_recv_buf == 0 && p.socket_send_buf == 0 {
        "OS autotune".to_string()
    } else {
        format!("{}K / {}K", p.socket_recv_buf / 1024, p.socket_send_buf / 1024)
    };
    let mss_val = match p.tcp_mss {
        v if v > 0 => format!("{v} B"),
        -1 => "unclamped".to_string(),
        _ => if p.cellular_profile { "auto 1240 B".to_string() } else { "auto".to_string() },
    };
    vec![
        AutoPilotSettingEntry {
            key: "diagnosis".to_string(),
            value: p.diagnosis_code.clone(),
            reason: if p.diagnosis_detail.is_empty() { "live_probe".to_string() } else { p.diagnosis_detail.clone() },
        },
        AutoPilotSettingEntry {
            key: "ip_stack".to_string(),
            value: format!("{} ({}ms)", p.ip_family_preference, p.happy_eyeballs_delay_ms),
            reason: "Happy Eyeballs".to_string(),
        },
        AutoPilotSettingEntry {
            key: "doh_resolver".to_string(),
            value: format!("{} -> {}", p.doh_mode, p.doh_provider_used),
            reason: "DNS integrity".to_string(),
        },
        AutoPilotSettingEntry {
            key: "tls_transport".to_string(),
            value: if p.tls_enabled {
                format!("TLS {} ({})", p.tls_fingerprint, p.transport_alpn_mode)
            } else {
                "HTTP 80 fallback".to_string()
            },
            reason: if p.tspu_16kb_detected { "16KB bypass".to_string() } else { "byte_probe".to_string() },
        },
        AutoPilotSettingEntry {
            key: "dpi_fragmentation".to_string(),
            value: format!(
                "split={} mode={} delay={}ms frag={} pad={} all={}",
                p.tls_client_hello_split,
                p.tls_split_mode,
                p.tls_split_delay_ms,
                p.tls_record_fragment,
                p.tls_record_padding,
                p.tls_split_all_domains
            ),
            reason: "TSPU evasion".to_string(),
        },
        AutoPilotSettingEntry {
            key: "ws_http_fallback".to_string(),
            value: if p.ws_http_fallback { "ON" } else { "OFF" }.to_string(),
            reason: "port 80 rescue".to_string(),
        },
        AutoPilotSettingEntry {
            key: "socks5_uplink".to_string(),
            value: format!(
                "{} / optimistic={}",
                if p.socks5_uplink_mode == crate::config::SOCKS5_UPLINK_WORKER { "Worker" } else { "Flowseal" },
                p.socks5_optimistic
            ),
            reason: "0-RTT safety".to_string(),
        },
        AutoPilotSettingEntry {
            key: "media_routing".to_string(),
            value: format!(
                "per_dc={} stripe={} safe_hs={} gw={}",
                p.flowseal_per_dc_enabled,
                p.media_cdn_stripe,
                p.socks5_safe_media_handshake,
                p.media_gateway_mode
            ),
            reason: format!("{} pinned DC", p.flowseal_dc_domains.len()),
        },
        AutoPilotSettingEntry {
            key: "tcp_and_buffers".to_string(),
            value: format!("mss={} nodelay={} buf={} ceil={}M", mss_val, p.tcp_nodelay, buf_val, p.socket_buffer_ceiling / (1024 * 1024)),
            reason: format!("goodput={} kbps", p.goodput_kbps),
        },
        AutoPilotSettingEntry {
            key: "pool_and_zombie".to_string(),
            value: format!(
                "pool={} max_age={}s ka={}s dial_thr={} cell={} qos={}",
                p.mtproto_pool_size,
                p.zombie_pool_max_age_secs,
                p.websocket_keep_alive_seconds,
                p.dial_throttling,
                p.cellular_profile,
                p.adaptive_qos
            ),
            reason: "CGNAT anti-zombie".to_string(),
        },
        AutoPilotSettingEntry {
            key: "adaptive_qos_thermal".to_string(),
            value: format!(
                "lvl={} ({}) T={:.1}C slope={:+.1}C/m drain={}mA",
                p.qos_level,
                match p.qos_level {
                    2 => "SEVERE",
                    1 => "MODERATE",
                    _ => "NONE",
                },
                p.device_temp_tenths_c as f32 / 10.0,
                p.heat_rate_tenths_per_min as f32 / 10.0,
                p.current_draw_ma
            ),
            reason: if p.adaptive_qos_trigger_reason.is_empty() {
                "thermal_ok".to_string()
            } else {
                p.adaptive_qos_trigger_reason.clone()
            },
        },
    ]
}

#[derive(Debug, Clone)]
struct MatrixCandidate {
    use_tls: bool,
    split_sni: bool,
    split_all: bool,
    split_mode: &'static str,
    split_delay_ms: u64,
    record_fragment: bool,
    tls_padding: bool,
    fingerprint: &'static str,
}

const MATRIX_CANDIDATES: &[MatrixCandidate] = &[
    MatrixCandidate {
        use_tls: true,
        split_sni: true,
        split_all: true,
        split_mode: "sni_mid",
        split_delay_ms: 0,
        record_fragment: false,
        tls_padding: false,
        fingerprint: "chrome",
    },
    MatrixCandidate {
        use_tls: true,
        split_sni: true,
        split_all: true,
        split_mode: "byte_2",
        split_delay_ms: 10,
        record_fragment: true,
        tls_padding: false,
        fingerprint: "chrome",
    },
    MatrixCandidate {
        use_tls: true,
        split_sni: true,
        split_all: true,
        split_mode: "multisplit",
        split_delay_ms: 15,
        record_fragment: true,
        tls_padding: true,
        fingerprint: "chrome",
    },
    MatrixCandidate {
        use_tls: true,
        split_sni: true,
        split_all: true,
        split_mode: "sni_mid",
        split_delay_ms: 10,
        record_fragment: true,
        tls_padding: false,
        fingerprint: "firefox",
    },
    MatrixCandidate {
        use_tls: true,
        split_sni: true,
        split_all: true,
        split_mode: "byte_5",
        split_delay_ms: 10,
        record_fragment: true,
        tls_padding: false,
        fingerprint: "ios",
    },
    MatrixCandidate {
        use_tls: true,
        split_sni: true,
        split_all: false,
        split_mode: "sni_mid",
        split_delay_ms: 0,
        record_fragment: false,
        tls_padding: false,
        fingerprint: "chrome",
    },
    MatrixCandidate {
        use_tls: false,
        split_sni: false,
        split_all: false,
        split_mode: "sni_mid",
        split_delay_ms: 0,
        record_fragment: false,
        tls_padding: false,
        fingerprint: "chrome",
    },
];

fn update_run_progress(
    run_id: u64,
    phase: &str,
    progress: u8,
    partial: Option<&CalibratedProfile>,
) {
    let mut guard = ACTIVE_RUN.lock();
    if guard.run_id != run_id {
        return;
    }
    guard.status.phase = phase.to_string();
    guard.status.progress_percent = progress.min(100);
    if let Some(started) = guard.started_at {
        guard.status.elapsed_ms = started.elapsed().as_millis() as u64;
    }
    if let Some(p) = partial {
        guard.status.applied_profile = Some(p.clone());
    }
}

fn finish_run_status(
    run_id: u64,
    state: &str,
    phase: &str,
    progress: u8,
    profile: Option<CalibratedProfile>,
    error: &str,
) {
    let plane_snap = {
        let mut ph = PLANE_HEALTH.lock();
        ph.recalibration_in_flight = false;
        ph.snapshot.clone()
    };
    let mut guard = ACTIVE_RUN.lock();
    if guard.run_id != run_id {
        return;
    }
    let mode = get_auto_pilot_mode();
    guard.status.enabled = mode == AUTOPILOT_MODE_FULL_AUTO;
    guard.status.mode = mode;
    guard.status.mode_name = auto_pilot_mode_name(mode).to_string();
    guard.status.state = state.to_string();
    guard.status.phase = phase.to_string();
    guard.status.progress_percent = progress.min(100);
    guard.status.plane_health = plane_snap;
    guard.status.elapsed_ms = guard.started_at.map(|s| s.elapsed().as_millis() as u64).unwrap_or(guard.status.elapsed_ms);
    if state == "canceled" || state == "error" || state == "timed_out_partial_started" {
        guard.status.staged_profile_ready = false;
    }
    if let Some(p) = profile {
        guard.status.applied_profile = Some(p);
    }
    guard.status.error = error.to_string();
}

pub fn get_auto_calibration_status_json() -> String {
    let plane_snap = PLANE_HEALTH.lock().snapshot.clone();
    let mut guard = ACTIVE_RUN.lock();
    let mode = get_auto_pilot_mode();
    guard.status.enabled = mode == AUTOPILOT_MODE_FULL_AUTO;
    guard.status.mode = mode;
    guard.status.mode_name = auto_pilot_mode_name(mode).to_string();
    guard.status.plane_health = plane_snap;
    if guard.status.state == "running" {
        if let Some(started) = guard.started_at {
            guard.status.elapsed_ms = started.elapsed().as_millis() as u64;
        }
    }
    serde_json::to_string(&guard.status).unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Clone)]
pub struct LiveAutopilotTelemetry {
    pub enabled: bool,
    pub mode: i32,
    pub mode_name: &'static str,
    pub diagnosis_code: String,
    pub tspu_16kb_detected: bool,
    pub emergency_rescue_applied: bool,
    pub emergency_rescue_reason: String,
    pub emergency_rescue_actions: Vec<String>,
    pub emergency_rescue_recovered: bool,
    pub plane_health: PlaneHealthSnapshot,
}

/// Non-blocking snapshot `(enabled, diagnosis_code, tspu_16kb_detected)` for live telemetry.
pub fn get_live_diagnosis_snapshot() -> (bool, String, bool) {
    let enabled = is_auto_pilot_enabled();
    let guard = ACTIVE_RUN.lock();
    match guard.status.applied_profile.as_ref() {
        Some(ap) => (enabled, ap.diagnosis_code.clone(), ap.tspu_16kb_detected),
        None => (enabled, "IDLE".to_string(), false),
    }
}

pub fn get_live_autopilot_telemetry() -> LiveAutopilotTelemetry {
    let plane_health = PLANE_HEALTH.lock().snapshot.clone();
    let mode = get_auto_pilot_mode();
    let guard = ACTIVE_RUN.lock();
    let (diagnosis_code, tspu_16kb_detected) = match guard.status.applied_profile.as_ref() {
        Some(ap) => (ap.diagnosis_code.clone(), ap.tspu_16kb_detected),
        None => (
            if !plane_health.network_online {
                "OFFLINE".to_string()
            } else {
                "IDLE".to_string()
            },
            false,
        ),
    };
    LiveAutopilotTelemetry {
        enabled: mode == AUTOPILOT_MODE_FULL_AUTO,
        mode,
        mode_name: auto_pilot_mode_name(mode),
        diagnosis_code,
        tspu_16kb_detected,
        emergency_rescue_applied: guard.status.emergency_rescue_applied,
        emergency_rescue_reason: guard.status.emergency_rescue_reason.clone(),
        emergency_rescue_actions: guard.status.emergency_rescue_actions.clone(),
        emergency_rescue_recovered: guard.status.emergency_rescue_recovered,
        plane_health,
    }
}

pub fn cancel_auto_calibration() {
    PLANE_HEALTH.lock().recalibration_in_flight = false;
    let mut guard = ACTIVE_RUN.lock();
    guard.cancel.cancel();
    if guard.status.state == "running" {
        guard.status.state = "canceled".to_string();
        crate::linfo!("[AutoPilot] Calibration canceled by caller/user");
    }
}

static NATIVE_DETECTOR_GEN_BUMP: AtomicBool = AtomicBool::new(false);
static LAST_HOST_GEN_CHANGE_MS: AtomicU64 = AtomicU64::new(0);
static LAST_ROUTE_CHECK_MS: AtomicU64 = AtomicU64::new(0);

/// Called from `network_profile::apply_profile` when network generation changes so
/// mid-calibration Wi-Fi <-> LTE handovers cancel obsolete runs immediately.
pub fn on_network_generation_changed(new_generation: u64) {
    if !NATIVE_DETECTOR_GEN_BUMP.swap(false, Ordering::AcqRel) {
        LAST_HOST_GEN_CHANGE_MS.store(now_epoch_ms(), Ordering::Release);
    }
    {
        let mut nat = NAT_DROP_TRACKER.lock();
        if nat.generation != new_generation {
            nat.generation = new_generation;
            nat.consecutive_drops = 0;
        }
    }
    {
        let mut st = STALL_16KB_TRACKER.lock();
        if st.generation != new_generation {
            st.generation = new_generation;
            st.consecutive_drops = 0;
        }
    }
    {
        let mut ph = PLANE_HEALTH.lock();
        if ph.generation != new_generation {
            ph.generation = new_generation;
            ph.chats_seen_success = false;
            ph.media_seen_success = false;
            ph.last_chat_success_ms = 0;
            ph.last_media_success_ms = 0;
            ph.emergency_rescue_stage_chat = 0;
            ph.emergency_rescue_stage_media = 0;
            ph.last_emergency_rescue_ms = 0;
            ph.chats_alive_dcs.clear();
            ph.media_alive_dcs.clear();
            ph.recalibration_in_flight = false;
            ph.snapshot.chats_ok = false;
            ph.snapshot.chats_alive_count = 0;
            ph.snapshot.chats_consecutive_fails = 0;
            ph.snapshot.media_ok = false;
            ph.snapshot.media_alive_count = 0;
            ph.snapshot.media_consecutive_fails = 0;
            ph.snapshot.escalation_round = 0;
            ph.snapshot.runtime_escalation_attempts = 0;
            ph.snapshot.pipeline_escalation_round = 0;
            ph.snapshot.last_escalation_ms = 0;
            crate::config::clear_diag_connect_errors();
        }
    }
    let mut guard = ACTIVE_RUN.lock();
    guard.status.emergency_rescue_applied = false;
    guard.status.emergency_rescue_reason.clear();
    guard.status.emergency_rescue_actions.clear();
    guard.status.emergency_rescue_at_ms = 0;
    guard.status.emergency_rescue_recovered = false;
    if guard.status.generation != new_generation {
        guard.status.applied_profile = None;
        guard.status.staged_profile_ready = false;
        guard.status.from_cache = false;
        guard.status.elapsed_ms = 0;
        if guard.status.state == "running" {
            guard.cancel.cancel();
            guard.status.state = "canceled".to_string();
            guard.status.error = "network_generation_changed".to_string();
            crate::linfo!(
                "[AutoPilot] Active calibration canceled due to network generation change -> gen={}",
                new_generation
            );
        } else {
            guard.status.state = "idle".to_string();
            guard.status.phase = "idle".to_string();
            guard.status.progress_percent = 0;
            guard.status.error.clear();
        }
        guard.status.generation = new_generation;
    }
}

struct NatDropState {
    generation: u64,
    consecutive_drops: u32,
}

static NAT_DROP_TRACKER: Lazy<Mutex<NatDropState>> = Lazy::new(|| {
    Mutex::new(NatDropState {
        generation: 1,
        consecutive_drops: 0,
    })
});

static STALL_16KB_TRACKER: Lazy<Mutex<NatDropState>> = Lazy::new(|| {
    Mutex::new(NatDropState {
        generation: 1,
        consecutive_drops: 0,
    })
});

struct PlaneHealthState {
    generation: u64,
    last_online_fingerprint: String,
    last_host_network_key: String,
    chats_seen_success: bool,
    media_seen_success: bool,
    last_chat_success_ms: u64,
    last_media_success_ms: u64,
    emergency_rescue_stage_chat: u8,
    emergency_rescue_stage_media: u8,
    last_emergency_rescue_ms: u64,
    chats_alive_dcs: HashSet<i32>,
    media_alive_dcs: HashSet<i32>,
    recalibration_in_flight: bool,
    snapshot: PlaneHealthSnapshot,
}

static PLANE_HEALTH: Lazy<Mutex<PlaneHealthState>> = Lazy::new(|| {
    Mutex::new(PlaneHealthState {
        generation: 1,
        last_online_fingerprint: String::new(),
        last_host_network_key: String::new(),
        chats_seen_success: false,
        media_seen_success: false,
        last_chat_success_ms: 0,
        last_media_success_ms: 0,
        emergency_rescue_stage_chat: 0,
        emergency_rescue_stage_media: 0,
        last_emergency_rescue_ms: 0,
        chats_alive_dcs: HashSet::new(),
        media_alive_dcs: HashSet::new(),
        recalibration_in_flight: false,
        snapshot: PlaneHealthSnapshot {
            network_online: !crate::network_profile::is_network_offline(),
            route_fingerprint: String::new(),
            chats_ok: false,
            chats_alive_count: 0,
            chats_consecutive_fails: 0,
            media_ok: false,
            media_alive_count: 0,
            media_consecutive_fails: 0,
            escalation_round: 0,
            runtime_escalation_attempts: 0,
            pipeline_escalation_round: 0,
            last_escalation_ms: 0,
        },
    })
});

fn record_emergency_rescue(reason: &str, actions: Vec<String>) {
    crate::config::record_connect_stage("autopilot_rescue", &format!("{reason}: {}", actions.join("+")));
    let now = now_epoch_ms();
    let mut guard = ACTIVE_RUN.lock();
    guard.status.emergency_rescue_applied = true;
    guard.status.emergency_rescue_reason = reason.to_string();
    guard.status.emergency_rescue_actions = actions.clone();
    guard.status.emergency_rescue_at_ms = now;
    guard.status.emergency_rescue_recovered = false;
    if guard.status.generation == crate::generation_guard::current_network() {
        if let Some(ref mut ap) = guard.status.applied_profile {
            ap.decisions.push(AutoPilotDecision {
                code: reason.to_string(),
                setting: "emergency_rescue".to_string(),
                value: actions.join("+"),
                metric_ms: now as i64,
            });
            ap.applied_settings = build_applied_settings_snapshot(ap);
        }
    }
}

/// Probes OS kernel routing table via non-blocking UDP `connect()` without sending
/// any packet over the wire (`0` network traffic, ~15 us). Protected via `protect_socket_fd`
/// inside VpnService processes so `tun0` routes never mask the underlying physical network.
pub fn probe_os_route_fingerprint() -> (bool, String) {
    let mut v4_str = String::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.set_nonblocking(true);
        let protected = {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                crate::protect_socket_fd(sock.as_raw_fd())
            }
            #[cfg(not(unix))]
            {
                true
            }
        };
        if protected && sock.connect("1.1.1.1:443").is_ok() {
            if let Ok(local) = sock.local_addr() {
                if !local.ip().is_unspecified() {
                    v4_str = local.ip().to_string();
                }
            }
        }
    }
    let mut v6_str = String::new();
    if let Ok(sock) = UdpSocket::bind("[::]:0") {
        let _ = sock.set_nonblocking(true);
        let protected = {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                crate::protect_socket_fd(sock.as_raw_fd())
            }
            #[cfg(not(unix))]
            {
                true
            }
        };
        if protected && sock.connect("[2606:4700:4700::1111]:443").is_ok() {
            if let Ok(local) = sock.local_addr() {
                if !local.ip().is_unspecified() {
                    v6_str = local.ip().to_string();
                }
            }
        }
    }
    if v4_str.is_empty() && v6_str.is_empty() {
        (false, "offline".to_string())
    } else {
        (true, format!("v4:{v4_str}|v6:{v6_str}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteTransitionAction {
    None,
    InitialRecorded,
    WentOffline,
    RecoveredSameRoute,
    Handover { prev_fp: String, after_offline: bool },
}

fn reset_plane_health_for_handover(ph: &mut PlaneHealthState) {
    ph.last_host_network_key.clear();
    ph.chats_seen_success = false;
    ph.media_seen_success = false;
    ph.last_chat_success_ms = 0;
    ph.last_media_success_ms = 0;
    ph.emergency_rescue_stage_chat = 0;
    ph.emergency_rescue_stage_media = 0;
    ph.last_emergency_rescue_ms = 0;
    ph.chats_alive_dcs.clear();
    ph.media_alive_dcs.clear();
    ph.recalibration_in_flight = false;
    ph.snapshot.chats_ok = false;
    ph.snapshot.chats_alive_count = 0;
    ph.snapshot.chats_consecutive_fails = 0;
    ph.snapshot.media_ok = false;
    ph.snapshot.media_alive_count = 0;
    ph.snapshot.media_consecutive_fails = 0;
    ph.snapshot.escalation_round = 0;
    ph.snapshot.runtime_escalation_attempts = 0;
    ph.snapshot.pipeline_escalation_round = 0;
    ph.snapshot.last_escalation_ms = 0;
}

fn evaluate_route_transition(
    ph: &mut PlaneHealthState,
    online: bool,
    fp: &str,
) -> RouteTransitionAction {
    if !online {
        let was_online = ph.snapshot.network_online;
        ph.snapshot.network_online = false;
        ph.snapshot.route_fingerprint = "offline".to_string();
        return if was_online {
            RouteTransitionAction::WentOffline
        } else {
            RouteTransitionAction::None
        };
    }

    let was_offline = !ph.snapshot.network_online || ph.snapshot.route_fingerprint == "offline";
    ph.snapshot.network_online = true;
    ph.snapshot.route_fingerprint = fp.to_string();

    if ph.last_online_fingerprint.is_empty() {
        ph.last_online_fingerprint = fp.to_string();
        return RouteTransitionAction::InitialRecorded;
    }

    if was_offline {
        ph.snapshot.chats_consecutive_fails = 0;
        ph.snapshot.media_consecutive_fails = 0;
        if ph.last_online_fingerprint != fp {
            let prev = std::mem::replace(&mut ph.last_online_fingerprint, fp.to_string());
            reset_plane_health_for_handover(ph);
            return RouteTransitionAction::Handover {
                prev_fp: prev,
                after_offline: true,
            };
        }
        return RouteTransitionAction::RecoveredSameRoute;
    }

    if ph.last_online_fingerprint != fp {
        let prev = std::mem::replace(&mut ph.last_online_fingerprint, fp.to_string());
        reset_plane_health_for_handover(ph);
        return RouteTransitionAction::Handover {
            prev_fp: prev,
            after_offline: false,
        };
    }

    RouteTransitionAction::None
}

/// Lazy, zero-wakeup native network-change detector. Never runs on a sleep timer;
/// checks kernel routing fingerprint on connect/failure/wake (throttled >= 2s).
pub fn maybe_detect_native_network_change(local_mode: &str) {
    if !crate::config::is_screen_on() || !CFPROXY_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let now = now_epoch_ms();
    let prev_check = LAST_ROUTE_CHECK_MS.load(Ordering::Relaxed);
    if now.saturating_sub(prev_check) < 2_000 {
        return;
    }
    if LAST_ROUTE_CHECK_MS
        .compare_exchange(prev_check, now, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    let (online, fp) = probe_os_route_fingerprint();
    let action = {
        let mut ph = PLANE_HEALTH.lock();
        evaluate_route_transition(&mut ph, online, &fp)
    };

    match action {
        RouteTransitionAction::None | RouteTransitionAction::InitialRecorded => {}
        RouteTransitionAction::WentOffline => {
            crate::linfo!("[AutoPilot] Native route detector: OS offline, suspending idle sockets");
            crate::SuspendNetworkSockets();
        }
        RouteTransitionAction::RecoveredSameRoute => {
            crate::linfo!(
                "[AutoPilot] Native route recovered on same interface ({}); clearing backoff & warming pool",
                fp
            );
            crate::cfproxy::reset_global_uplink_backoff();
            crate::cfproxy::clear_all_recovery_cooldowns();
            if crate::config::is_screen_on() {
                crate::WarmupWsPool();
            }
        }
        RouteTransitionAction::Handover { prev_fp, after_offline } => {
            if after_offline {
                crate::cfproxy::reset_global_uplink_backoff();
                crate::cfproxy::clear_all_recovery_cooldowns();
            }
            // Respect explicit host network generation handovers within the last 1.5s.
            if now.saturating_sub(LAST_HOST_GEN_CHANGE_MS.load(Ordering::Acquire)) < 1_500 {
                return;
            }
            crate::linfo!(
                "[AutoPilot] Native route change detected ({} -> {}, after_offline={}); rotating generation & flushing sockets",
                prev_fp,
                fp,
                after_offline
            );
            NATIVE_DETECTOR_GEN_BUMP.store(true, Ordering::Release);
            let next_gen = crate::network_profile::current_generation().saturating_add(1);
            crate::network_profile::update_generation(next_gen);
            crate::reset_network_sockets_for_reason(if after_offline {
                "native_route_changed_after_offline"
            } else {
                "native_route_fingerprint_changed"
            });

            if get_auto_pilot_mode() == AUTOPILOT_MODE_FULL_AUTO && is_auto_bootstrap_enabled() {
                if let Some(handle) = Handle::try_current().ok().or_else(crate::try_runtime_handle) {
                    let route_key = format!("route:{fp}");
                    let _ = start_auto_calibration(
                        &handle,
                        &route_key,
                        local_mode,
                        false,
                        DEFAULT_CALIBRATION_TIMEOUT_MS,
                    );
                }
            }
        }
    }
}

/// Updates 3-plane connectivity health (`Chat` vs `Media`) on every flow outcome.
/// - `OFF`: passive telemetry only, zero mutations.
/// - `EMERGENCY_RESCUE`: triggers minimal targeted rescue (Stage 1 & Stage 2) on hard Chat/Media outage while online.
/// - `FULL_AUTO`: triggers bounded multi-round re-escalation (max 3 attempts per network generation, anti-429 cooldown).
pub fn record_plane_outcome(dc_id: i32, is_media: bool, success: bool, bytes: u64) {
    crate::config::maybe_refresh_autonomous_sysfs_telemetry();
    record_plane_outcome_at(dc_id, is_media, success, bytes, now_epoch_ms());
}

/// Generation-guarded variant used by async dial/bridge failure branches so stale
/// pre-handover failures cannot poison the newly activated network generation.
pub fn record_plane_outcome_for_gen(
    expected_gen: u64,
    dc_id: i32,
    is_media: bool,
    success: bool,
    bytes: u64,
) {
    if !success && expected_gen != crate::generation_guard::current_network() {
        return;
    }
    record_plane_outcome(dc_id, is_media, success, bytes);
}

pub(crate) fn record_plane_outcome_at(
    dc_id: i32,
    is_media: bool,
    success: bool,
    bytes: u64,
    now: u64,
) {
    let gen_now = crate::generation_guard::current_network();
    let mode = get_auto_pilot_mode();

    let mut trigger_chat_rescue: Option<u8> = None;
    let mut trigger_media_rescue: Option<u8> = None;
    let mut trigger_full_auto_escalation: Option<(u8, String)> = None;
    let mut mark_rescue_recovered = false;

    {
        let mut ph = PLANE_HEALTH.lock();
        if ph.generation != gen_now {
            ph.generation = gen_now;
            reset_plane_health_for_handover(&mut ph);
        }
        if success && bytes > 0 {
            ph.snapshot.network_online = true;
            mark_rescue_recovered = true;
            if is_media {
                ph.media_seen_success = true;
                ph.last_media_success_ms = now;
                ph.media_alive_dcs.insert(dc_id);
                ph.snapshot.media_alive_count = ph.media_alive_dcs.len();
                ph.snapshot.media_ok = true;
                ph.snapshot.media_consecutive_fails = 0;
            } else {
                ph.chats_seen_success = true;
                ph.last_chat_success_ms = now;
                ph.chats_alive_dcs.insert(dc_id);
                ph.snapshot.chats_alive_count = ph.chats_alive_dcs.len();
                ph.snapshot.chats_ok = true;
                ph.snapshot.chats_consecutive_fails = 0;
            }
        } else if !success {
            if is_media {
                ph.snapshot.media_consecutive_fails =
                    ph.snapshot.media_consecutive_fails.saturating_add(1);
                if ph.snapshot.media_consecutive_fails >= 3 {
                    ph.snapshot.media_ok = false;
                    ph.media_alive_dcs.remove(&dc_id);
                    ph.snapshot.media_alive_count = ph.media_alive_dcs.len();
                }
            } else {
                ph.snapshot.chats_consecutive_fails =
                    ph.snapshot.chats_consecutive_fails.saturating_add(1);
                if ph.snapshot.chats_consecutive_fails >= 3 {
                    ph.snapshot.chats_ok = false;
                    ph.chats_alive_dcs.remove(&dc_id);
                    ph.snapshot.chats_alive_count = ph.chats_alive_dcs.len();
                }
            }

            if ph.snapshot.network_online {
                if mode == AUTOPILOT_MODE_EMERGENCY_RESCUE {
                    let (fails, seen_success, last_success_ms, stage) = if is_media {
                        (
                            ph.snapshot.media_consecutive_fails,
                            ph.media_seen_success,
                            ph.last_media_success_ms,
                            ph.emergency_rescue_stage_media,
                        )
                    } else {
                        (
                            ph.snapshot.chats_consecutive_fails,
                            ph.chats_seen_success,
                            ph.last_chat_success_ms,
                            ph.emergency_rescue_stage_chat,
                        )
                    };
                    let stage1_ready = stage == 0
                        && ((!seen_success && fails >= 3)
                            || (seen_success
                                && fails >= 5
                                && now.saturating_sub(last_success_ms) >= 15_000));
                    let stage2_ready = stage == 1
                        && fails >= 3
                        && now.saturating_sub(ph.last_emergency_rescue_ms) >= 20_000;

                    if stage1_ready || stage2_ready {
                        let next_stage = if stage1_ready { 1 } else { 2 };
                        ph.last_emergency_rescue_ms = now;
                        if is_media {
                            ph.snapshot.media_consecutive_fails = 0;
                            ph.emergency_rescue_stage_media = next_stage;
                            trigger_media_rescue = Some(next_stage);
                        } else {
                            ph.snapshot.chats_consecutive_fails = 0;
                            ph.emergency_rescue_stage_chat = next_stage;
                            trigger_chat_rescue = Some(next_stage);
                        }
                    }
                } else if mode == AUTOPILOT_MODE_FULL_AUTO
                    && !ph.recalibration_in_flight
                    && ph.snapshot.runtime_escalation_attempts < 3
                {
                    let (fails, seen_success, last_success_ms) = if is_media {
                        (
                            ph.snapshot.media_consecutive_fails,
                            ph.media_seen_success,
                            ph.last_media_success_ms,
                        )
                    } else {
                        (
                            ph.snapshot.chats_consecutive_fails,
                            ph.chats_seen_success,
                            ph.last_chat_success_ms,
                        )
                    };
                    let hard_fail = (!seen_success && fails >= 3)
                        || (seen_success
                            && fails >= 5
                            && now.saturating_sub(last_success_ms) >= 15_000);
                    let cooldown_ms = match ph.snapshot.runtime_escalation_attempts {
                        0 => 15_000,
                        1 => 45_000,
                        _ => 120_000,
                    };
                    let cooldown_ok = ph.snapshot.last_escalation_ms == 0
                        || now.saturating_sub(ph.snapshot.last_escalation_ms) >= cooldown_ms;
                    if hard_fail && cooldown_ok {
                        let next_attempt = ph.snapshot.runtime_escalation_attempts.saturating_add(1);
                        ph.snapshot.runtime_escalation_attempts = next_attempt;
                        ph.snapshot.escalation_round =
                            next_attempt.max(ph.snapshot.pipeline_escalation_round);
                        ph.snapshot.last_escalation_ms = now;
                        ph.snapshot.chats_consecutive_fails = 0;
                        ph.snapshot.media_consecutive_fails = 0;
                        ph.recalibration_in_flight = true;
                        let key = if !ph.last_host_network_key.is_empty() {
                            ph.last_host_network_key.clone()
                        } else if ph.snapshot.route_fingerprint.is_empty()
                            || ph.snapshot.route_fingerprint == "offline"
                        {
                            "default".to_string()
                        } else {
                            format!("route:{}", ph.snapshot.route_fingerprint)
                        };
                        trigger_full_auto_escalation = Some((next_attempt, key));
                    }
                }
            }
        }
    }

    if mark_rescue_recovered {
        let mut guard = ACTIVE_RUN.lock();
        if guard.status.emergency_rescue_applied && !guard.status.emergency_rescue_recovered {
            guard.status.emergency_rescue_recovered = true;
        }
    }

    if let Some(stage) = trigger_chat_rescue {
        if stage == 1 {
            crate::lwarn!(
                "[AutoPilot][EmergencyRescue] Hard chat outage detected on DC{}; applying minimal TLS split + HTTP80 rescue",
                dc_id
            );
            let mut actions = Vec::with_capacity(4);
            if !crate::ws::is_tls_enabled() {
                crate::ws::set_tls_enabled(true);
                actions.push("tls_enabled=true".to_string());
            }
            crate::ws::set_tls_client_hello_split_enabled(true);
            crate::config::set_tls_split_all_domains_enabled(true);
            crate::config::set_ws_http_fallback_enabled(true);
            actions.push("tls_client_hello_split=true".to_string());
            actions.push("tls_split_all_domains=true".to_string());
            actions.push("ws_http_fallback=true".to_string());
            crate::balancer::BALANCER.write().reset_ranking();
            record_emergency_rescue("chat_outage_rescue", actions);
        } else {
            crate::lwarn!(
                "[AutoPilot][EmergencyRescue] Persistent chat outage on DC{}; escalating to Stage 2 multisplit/fragment/padding rescue",
                dc_id
            );
            let mut actions = Vec::with_capacity(7);
            if !crate::ws::is_tls_enabled() {
                crate::ws::set_tls_enabled(true);
                actions.push("tls_enabled=true".to_string());
            }
            crate::ws::set_tls_client_hello_split_enabled(true);
            crate::config::set_tls_split_mode_str("multisplit");
            crate::config::set_tls_split_delay_ms(12);
            crate::config::set_tls_record_fragment_enabled(true);
            crate::ws::set_tls_record_padding_enabled(true);
            crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(false, Ordering::Relaxed);
            actions.push("tls_client_hello_split=true".to_string());
            actions.push("tls_split_mode=multisplit".to_string());
            actions.push("tls_split_delay_ms=12".to_string());
            actions.push("tls_record_fragment=true".to_string());
            actions.push("tls_record_padding=true".to_string());
            actions.push("socks5_optimistic=false".to_string());
            crate::balancer::BALANCER.write().reset_ranking();
            record_emergency_rescue("chat_outage_rescue_stage2", actions);
        }
    }

    if let Some(stage) = trigger_media_rescue {
        if stage == 1 {
            crate::lwarn!(
                "[AutoPilot][EmergencyRescue] Hard media outage detected on DC{}; enabling stripe/safe-handshake/HTTP80 rescue",
                dc_id
            );
            let mut actions = Vec::with_capacity(7);
            if !crate::ws::is_tls_enabled() {
                crate::ws::set_tls_enabled(true);
                crate::ws::set_tls_client_hello_split_enabled(true);
                actions.push("tls_enabled=true".to_string());
                actions.push("tls_client_hello_split=true".to_string());
            }
            crate::config::set_media_cdn_stripe_enabled(true);
            crate::config::set_socks5_safe_media_handshake_enabled(true);
            crate::config::set_tls_split_all_domains_enabled(true);
            crate::config::set_ws_http_fallback_enabled(true);
            actions.push("media_cdn_stripe=true".to_string());
            actions.push("socks5_safe_media_handshake=true".to_string());
            actions.push("tls_split_all_domains=true".to_string());
            actions.push("ws_http_fallback=true".to_string());
            if crate::config::get_media_gateway_mode() == crate::config::MEDIA_GATEWAY_DEFAULT {
                crate::config::set_media_gateway_mode(crate::config::MEDIA_GATEWAY_FLOWSEAL_220);
                actions.push("media_gateway_mode=flowseal_220".to_string());
            }
            record_emergency_rescue("media_outage_rescue", actions);
        } else {
            crate::lwarn!(
                "[AutoPilot][EmergencyRescue] Persistent media outage on DC{}; escalating to Stage 2 multisplit/fragment/padding rescue",
                dc_id
            );
            let mut actions = Vec::with_capacity(7);
            if !crate::ws::is_tls_enabled() {
                crate::ws::set_tls_enabled(true);
                actions.push("tls_enabled=true".to_string());
            }
            crate::ws::set_tls_client_hello_split_enabled(true);
            crate::config::set_tls_split_mode_str("multisplit");
            crate::config::set_tls_split_delay_ms(12);
            crate::config::set_tls_record_fragment_enabled(true);
            crate::ws::set_tls_record_padding_enabled(true);
            crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(false, Ordering::Relaxed);
            actions.push("tls_client_hello_split=true".to_string());
            actions.push("tls_split_mode=multisplit".to_string());
            actions.push("tls_split_delay_ms=12".to_string());
            actions.push("tls_record_fragment=true".to_string());
            actions.push("tls_record_padding=true".to_string());
            actions.push("socks5_optimistic=false".to_string());
            crate::balancer::BALANCER.write().reset_ranking();
            record_emergency_rescue("media_outage_rescue_stage2", actions);
        }
    }

    if let Some((attempt, route_key)) = trigger_full_auto_escalation {
        let mut started_ok = false;
        if let Some(handle) = Handle::try_current().ok().or_else(crate::try_runtime_handle) {
            let is_socks = crate::SOCKS5_RUNNING.load(Ordering::Relaxed);
            let local_mode = if is_socks { "socks5" } else { "mtproto" };
            let already_running = ACTIVE_RUN.lock().status.state == "running";
            if !already_running {
                crate::linfo!(
                    "[AutoPilot] Triggering background escalation attempt {}/3 for DC{} ({})",
                    attempt,
                    dc_id,
                    if is_media { "media" } else { "chat" }
                );
                started_ok = start_auto_calibration(
                    &handle,
                    &route_key,
                    local_mode,
                    true,
                    DEFAULT_CALIBRATION_TIMEOUT_MS,
                ) == 0;
            }
        }
        if !started_ok {
            PLANE_HEALTH.lock().recalibration_in_flight = false;
        }
    }
}

/// Records a runtime bridge stall or mid-stream reset in the 8..24 KiB window
/// characteristic of Russian TSPU 16 KB CDN throttling, updating diagnosis state.
pub fn record_runtime_stall(bytes_before_stall: u64) {
    let mode = get_auto_pilot_mode();
    if mode == AUTOPILOT_MODE_OFF || !(8 * 1024..=24 * 1024).contains(&bytes_before_stall) {
        return;
    }
    let gen_now = crate::generation_guard::current_network();
    let triggered = {
        let mut st = STALL_16KB_TRACKER.lock();
        if st.generation != gen_now {
            st.generation = gen_now;
            st.consecutive_drops = 1;
            false
        } else {
            st.consecutive_drops = st.consecutive_drops.saturating_add(1);
            if st.consecutive_drops >= 2 {
                st.consecutive_drops = 0;
                true
            } else {
                false
            }
        }
    };
    if !triggered {
        return;
    }
    crate::config::record_packet_error("tspu_16kb_stall", &format!("stalled at {} KB", bytes_before_stall / 1024));
    crate::lwarn!(
        "[AutoPilot] Runtime TSPU 16KB cutoff detected (~{} KB); hardening DPI split/padding and disabling optimistic SOCKS5",
        bytes_before_stall / 1024
    );
    let mut rescue_actions = Vec::with_capacity(5);
    if !crate::ws::is_tls_enabled() {
        crate::ws::set_tls_enabled(true);
        rescue_actions.push("tls_enabled=true".to_string());
    }
    crate::ws::set_tls_client_hello_split_enabled(true);
    crate::config::set_tls_split_all_domains_enabled(true);
    crate::config::set_tls_record_fragment_enabled(true);
    crate::ws::set_tls_record_padding_enabled(true);
    crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(false, Ordering::Relaxed);
    rescue_actions.push("tls_client_hello_split=true".to_string());
    rescue_actions.push("tls_record_fragment=true".to_string());
    rescue_actions.push("tls_record_padding=true".to_string());
    rescue_actions.push("socks5_optimistic=false".to_string());

    if mode == AUTOPILOT_MODE_EMERGENCY_RESCUE {
        record_emergency_rescue("tspu_16kb_cutoff_rescue", rescue_actions);
    }

    let mut updated = None;
    {
        let mut guard = ACTIVE_RUN.lock();
        if let Some(ref mut ap) = guard.status.applied_profile {
            ap.tls_enabled = true;
            ap.tls_client_hello_split = true;
            ap.tls_split_all_domains = true;
            ap.tls_record_fragment = true;
            ap.tls_record_padding = true;
            ap.socks5_optimistic = false;
            ap.tspu_16kb_detected = true;
            ap.diagnosis_code = "TSPU_CDN_THROTTLED".to_string();
            ap.diagnosis_detail = format!("runtime stall around {} KB", bytes_before_stall / 1024);
            ap.updated_at_ms = now_epoch_ms();
            ap.decisions.push(AutoPilotDecision {
                code: "tspu_16kb_runtime_hardened".to_string(),
                setting: "dpi_and_socks5_optimistic".to_string(),
                value: format!("{} KB -> hardened", bytes_before_stall / 1024),
                metric_ms: bytes_before_stall as i64,
            });
            ap.applied_settings = build_applied_settings_snapshot(ap);
            updated = Some(ap.clone());
        }
    }
    if mode == AUTOPILOT_MODE_FULL_AUTO {
        if let Some(p) = updated {
            save_cached_profile(p);
        }
    }
}

/// Steps WebSocket Keep-Alive down (`60 -> 30 -> 15`) when repeated idle NAT
/// heartbeat timeouts indicate aggressive carrier/router NAT closing idle TCP sockets.
pub fn record_idle_nat_drop() {
    if get_auto_pilot_mode() != AUTOPILOT_MODE_FULL_AUTO
        || !crate::config::is_screen_on()
        || crate::config::is_power_save_mode()
        || crate::config::get_battery_qos_level() >= 1
    {
        return;
    }
    let gen_now = crate::generation_guard::current_network();
    let should_step_down = {
        let mut nat = NAT_DROP_TRACKER.lock();
        if nat.generation != gen_now {
            nat.generation = gen_now;
            nat.consecutive_drops = 1;
            false
        } else {
            nat.consecutive_drops = nat.consecutive_drops.saturating_add(1);
            if nat.consecutive_drops >= 2 {
                nat.consecutive_drops = 0;
                true
            } else {
                false
            }
        }
    };
    if !should_step_down {
        return;
    }

    let mut prof = crate::network_profile::get_profile();
    let next_ka = if prof.websocket_keep_alive_seconds > 30 {
        30
    } else if prof.websocket_keep_alive_seconds > 15 {
        15
    } else {
        return;
    };
    prof.websocket_keep_alive_seconds = next_ka;
    crate::linfo!(
        "[AutoPilot] NAT timeout adaptation: stepping Keep-Alive down to {}s",
        next_ka
    );
    crate::network_profile::apply_profile(prof);

    let mut updated_profile = None;
    {
        let mut guard = ACTIVE_RUN.lock();
        if let Some(ref mut ap) = guard.status.applied_profile {
            ap.websocket_keep_alive_seconds = next_ka;
            ap.updated_at_ms = now_epoch_ms();
            ap.decisions.push(AutoPilotDecision {
                code: "keepalive_nat_adapted".to_string(),
                setting: "websocket_keep_alive_seconds".to_string(),
                value: format!("{next_ka}s"),
                metric_ms: next_ka as i64,
            });
            updated_profile = Some(ap.clone());
        }
    }
    if let Some(p) = updated_profile {
        save_cached_profile(p);
    }
}

/// Pure decision helper choosing IP family preference and Happy Eyeballs delay
/// from measured IPv4 and IPv6 probe latencies.
pub fn decide_ip_family_from_samples(
    v4_rtts: &[u64],
    v6_rtts: &[u64],
) -> (String, u64, AutoPilotDecision) {
    let v4_min = v4_rtts.iter().copied().min();
    let v6_min = v6_rtts.iter().copied().min();
    match (v4_min, v6_min) {
        (Some(v4), None) => (
            "IPV4_ONLY".to_string(),
            200,
            AutoPilotDecision {
                code: "ip_ipv4_only_blackhole".to_string(),
                setting: "ip_family_preference".to_string(),
                value: "IPV4_ONLY".to_string(),
                metric_ms: v4 as i64,
            },
        ),
        (None, Some(v6)) => (
            "IPV6_FIRST".to_string(),
            150,
            AutoPilotDecision {
                code: "ip_ipv6_first".to_string(),
                setting: "ip_family_preference".to_string(),
                value: "IPV6_FIRST".to_string(),
                metric_ms: v6 as i64,
            },
        ),
        (Some(v4), Some(v6)) => {
            let best = v4.min(v6);
            let delay = if best < 60 {
                100
            } else if best < 180 {
                200
            } else {
                300
            };
            (
                "DUAL_STACK".to_string(),
                delay,
                AutoPilotDecision {
                    code: "ip_dual_stack".to_string(),
                    setting: "ip_family_preference".to_string(),
                    value: format!("DUAL_STACK:{delay}ms"),
                    metric_ms: best as i64,
                },
            )
        }
        (None, None) => (
            "DUAL_STACK".to_string(),
            200,
            AutoPilotDecision {
                code: "ip_dual_stack_default".to_string(),
                setting: "ip_family_preference".to_string(),
                value: "DUAL_STACK".to_string(),
                metric_ms: -1,
            },
        ),
    }
}

fn select_probe_domains() -> Vec<String> {
    let mut domains = CFPROXY.read().domains.clone();
    if domains.is_empty() {
        domains = default_cfproxy_domains();
    }
    let mut out = Vec::new();
    for raw in domains {
        let dec = crate::cfproxy::decode_cf_domain(&raw);
        let norm = crate::balancer::normalize_domain(&dec);
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
        if out.len() >= 10 {
            break;
        }
    }
    for base in crate::cfproxy::FLOWSEAL_OPEN_BASES {
        let dom = format!("{base}.co.uk");
        if !out.contains(&dom) {
            out.push(dom);
        }
        if out.len() >= 10 {
            break;
        }
    }
    out
}

async fn probe_v4_v6_sets(
    v4_addrs: &[SocketAddr],
    v6_addrs: &[SocketAddr],
    cancel: &CancellationToken,
) -> (String, u64, AutoPilotDecision, u64, Vec<AutoPilotProbeTrace>) {
    let mut v4_rtts = Vec::new();
    let mut v6_rtts = Vec::new();
    let mut traces = Vec::new();

    let mut join_set = tokio::task::JoinSet::new();
    for &addr in v4_addrs.iter().take(2) {
        let tok = cancel.clone();
        join_set.spawn(async move {
            if tok.is_cancelled() {
                return (true, addr, None, 0);
            }
            let t0 = Instant::now();
            let ok = tokio::select! {
                _ = tok.cancelled() => false,
                res = crate::ws::connect_outbound_tcp(&addr, Duration::from_millis(2200)) => res.is_ok(),
            };
            let rtt = t0.elapsed().as_millis().max(1) as u64;
            (true, addr, if ok { Some(rtt) } else { None }, rtt)
        });
    }
    for &addr in v6_addrs.iter().take(2) {
        let tok = cancel.clone();
        join_set.spawn(async move {
            if tok.is_cancelled() {
                return (false, addr, None, 0);
            }
            let t0 = Instant::now();
            let ok = tokio::select! {
                _ = tok.cancelled() => false,
                res = crate::ws::connect_outbound_tcp(&addr, Duration::from_millis(2200)) => res.is_ok(),
            };
            let rtt = t0.elapsed().as_millis().max(1) as u64;
            (false, addr, if ok { Some(rtt) } else { None }, rtt)
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok((is_v4, addr, ok_rtt, elapsed_rtt)) = res {
            let fam = if is_v4 { "IPv4" } else { "IPv6" };
            traces.push(AutoPilotProbeTrace {
                phase: "ip_stack".to_string(),
                label: format!("{fam} TCP 443"),
                target: addr.to_string(),
                passed: ok_rtt.is_some(),
                rtt_ms: ok_rtt.map(|r| r as i64).unwrap_or(-1),
                detail: if let Some(r) = ok_rtt {
                    format!("{r}ms")
                } else {
                    format!("timeout/err ({elapsed_rtt}ms)")
                },
            });
            if let Some(rtt) = ok_rtt {
                if is_v4 {
                    v4_rtts.push(rtt);
                } else {
                    v6_rtts.push(rtt);
                }
            }
        }
    }

    let mut all_rtts = v4_rtts.clone();
    all_rtts.extend_from_slice(&v6_rtts);
    let jitter_ms = if all_rtts.len() >= 2 {
        let max_v = all_rtts.iter().copied().max().unwrap_or(0);
        let min_v = all_rtts.iter().copied().min().unwrap_or(0);
        max_v.saturating_sub(min_v)
    } else {
        0
    };

    let (pref, delay, decision) = decide_ip_family_from_samples(&v4_rtts, &v6_rtts);
    (pref, delay, decision, jitter_ms, traces)
}

async fn probe_ip_family_phase(
    host: &str,
    addrs: &[IpAddr],
    cancel: &CancellationToken,
) -> (String, u64, AutoPilotDecision, u64, Vec<AutoPilotProbeTrace>) {
    let mut v4_addrs: Vec<SocketAddr> = addrs
        .iter()
        .filter(|ip| ip.is_ipv4())
        .take(2)
        .map(|ip| SocketAddr::new(*ip, 443))
        .collect();
    let v6_addrs: Vec<SocketAddr> = addrs
        .iter()
        .filter(|ip| ip.is_ipv6())
        .take(2)
        .map(|ip| SocketAddr::new(*ip, 443))
        .collect();

    if v4_addrs.is_empty() && v6_addrs.is_empty() {
        let ips = resolve_dual_stack_ips(host).await;
        v4_addrs = ips
            .iter()
            .filter(|ip| ip.is_ipv4())
            .take(2)
            .map(|ip| SocketAddr::new(*ip, 443))
            .collect();
        let v6_res: Vec<SocketAddr> = ips
            .iter()
            .filter(|ip| ip.is_ipv6())
            .take(2)
            .map(|ip| SocketAddr::new(*ip, 443))
            .collect();
        return probe_v4_v6_sets(&v4_addrs, &v6_res, cancel).await;
    }

    probe_v4_v6_sets(&v4_addrs, &v6_addrs, cancel).await
}

fn filter_addrs_by_family(ips: &[IpAddr], ip_family: &str, port: u16) -> Vec<SocketAddr> {
    let mut filtered: Vec<IpAddr> = match ip_family {
        "IPV4_ONLY" => ips.iter().copied().filter(|ip| ip.is_ipv4()).collect(),
        "IPV6_FIRST" => {
            let mut v6: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv6()).collect();
            let v4: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv4()).collect();
            v6.extend(v4);
            v6
        }
        _ => ips.to_vec(),
    };
    if filtered.is_empty() {
        filtered = ips.to_vec();
    }
    filtered
        .into_iter()
        .take(3)
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}

async fn probe_matrix_phase(
    base_domain: &str,
    ip_family: &str,
    cancel: &CancellationToken,
) -> (Option<(MatrixCandidate, u64, u64, bool)>, Vec<AutoPilotProbeTrace>) {
    let host = format!("kws2.{base_domain}");
    let ips = resolve_dual_stack_ips(&host).await;
    let mut traces = Vec::new();
    if ips.is_empty() {
        traces.push(AutoPilotProbeTrace {
            phase: "tls_dpi_matrix".to_string(),
            label: "DNS resolve".to_string(),
            target: host,
            passed: false,
            rtt_ms: -1,
            detail: "no IPs resolved".to_string(),
        });
        return (None, traces);
    }

    let mut fallback_16kb_winner: Option<(MatrixCandidate, u64, u64, bool)> = None;

    // Batch probes (max 3 concurrent) to prevent Cloudflare 429 or TLS handshake storms.
    for chunk in MATRIX_CANDIDATES.chunks(3) {
        if cancel.is_cancelled() {
            return (fallback_16kb_winner, traces);
        }
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, cand) in chunk.iter().enumerate() {
            let port = if cand.use_tls { 443 } else { 80 };
            let addrs = filter_addrs_by_family(&ips, ip_family, port);
            let Some(addr) = addrs.first().copied() else {
                continue;
            };
            let cand_clone = cand.clone();
            let host_clone = host.clone();
            let tok = cancel.clone();
            join_set.spawn(async move {
                let res = crate::ws::ws_probe_endpoint_detailed(
                    addr,
                    &host_clone,
                    &host_clone,
                    "/apiws",
                    cand_clone.use_tls,
                    cand_clone.split_sni,
                    cand_clone.split_mode,
                    cand_clone.split_delay_ms,
                    cand_clone.record_fragment || cand_clone.tls_padding,
                    cand_clone.fingerprint,
                    Duration::from_millis(3200),
                    &tok,
                )
                .await;
                match res {
                    Ok((ws, rtt)) => {
                        let colo = ws.colo().to_string();
                        tokio::spawn(async move {
                            let _ = ws.close().await;
                        });
                        // Follow WS 101 with real keep-alive multi-request byte transfer (> 24 KB)
                        // on the same addr/DPI parameters to detect post-handshake 16 KB TSPU cutoff.
                        let byte_res = crate::ws::probe_edge_byte_payload(
                            addr,
                            &host_clone,
                            &host_clone,
                            cand_clone.use_tls,
                            cand_clone.split_sni,
                            cand_clone.split_mode,
                            cand_clone.split_delay_ms,
                            cand_clone.record_fragment || cand_clone.tls_padding,
                            cand_clone.fingerprint,
                            Duration::from_millis(3500),
                            &tok,
                        )
                        .await;
                        let (goodput, rx_bytes, tspu_16kb) = match byte_res {
                            Ok(br) => (br.goodput_kbps, br.bytes_received, br.tspu_16kb_suspected),
                            Err(_) => (0, 0, false),
                        };
                        (idx, cand_clone, Ok((rtt, colo, goodput, rx_bytes, tspu_16kb)))
                    }
                    Err(e) => (idx, cand_clone, Err(format!("{e:?}"))),
                }
            });
        }

        let mut best_clean: Option<(usize, MatrixCandidate, u64, u64, bool)> = None;
        while let Some(res) = join_set.join_next().await {
            if let Ok((_idx, cand, outcome)) = res {
                let label = if cand.use_tls {
                    format!(
                        "TLS {} {} +{}ms frag={} pad={}",
                        cand.fingerprint, cand.split_mode, cand.split_delay_ms, cand.record_fragment, cand.tls_padding
                    )
                } else {
                    "HTTP 80 plain".to_string()
                };
                match outcome {
                    Ok((rtt, colo, goodput, rx_bytes, tspu_16kb)) => {
                        let kb = rx_bytes / 1024;
                        let detail = if tspu_16kb {
                            format!("{rtt}ms · {kb}KB cutoff (16KB TSPU)")
                        } else if rx_bytes > 0 {
                            format!("{rtt}ms · {kb}KB ({goodput} kbps) {colo}")
                        } else if colo.is_empty() {
                            format!("{rtt}ms · 101 OK")
                        } else {
                            format!("{rtt}ms · 101 OK · {colo}")
                        };
                        traces.push(AutoPilotProbeTrace {
                            phase: "tls_dpi_matrix".to_string(),
                            label,
                            target: host.clone(),
                            passed: !tspu_16kb,
                            rtt_ms: rtt as i64,
                            detail,
                        });
                        if tspu_16kb {
                            if fallback_16kb_winner.is_none() {
                                fallback_16kb_winner = Some((cand, rtt, goodput, true));
                            }
                        } else {
                            let is_better = best_clean
                                .as_ref()
                                .map(|(_, _, prev_rtt, prev_gp, _)| {
                                    (goodput > 0 && *prev_gp == 0) || rtt < *prev_rtt
                                })
                                .unwrap_or(true);
                            if is_better {
                                best_clean = Some((0, cand, rtt, goodput, false));
                            }
                        }
                    }
                    Err(err_str) => {
                        traces.push(AutoPilotProbeTrace {
                            phase: "tls_dpi_matrix".to_string(),
                            label,
                            target: host.clone(),
                            passed: false,
                            rtt_ms: -1,
                            detail: err_str,
                        });
                    }
                }
            }
        }
        if let Some((_, cand, rtt, gp, tspu)) = best_clean {
            return (Some((cand, rtt, gp, tspu)), traces);
        }
    }
    (fallback_16kb_winner, traces)
}

fn compute_probe_budget_ms(timeout_ms: u64) -> u64 {
    const TRIAGE_RESERVE_MS: u64 = 6_000;
    if timeout_ms >= 14_000 {
        timeout_ms.saturating_sub(TRIAGE_RESERVE_MS)
    } else {
        timeout_ms.saturating_sub(timeout_ms / 5)
    }
}

/// Checks lightweight TCP connect reachability against neutral domestic Russian allowlisted
/// hosts (without sending user data) solely to distinguish regional TSPU whitelists ("белые списки")
/// from complete internet outage when all foreign/CDN paths fail.
async fn probe_ru_whitelist_beacons(cancel: &CancellationToken) -> (u32, Vec<AutoPilotProbeTrace>) {
    const RU_BEACONS: &[(&str, &str)] = &[
        ("Yandex DNS RU", "77.88.8.8:443"),
        ("Yandex RU", "ya.ru:443"),
        ("VK RU", "vk.com:443"),
    ];
    let mut join_set = tokio::task::JoinSet::new();
    for &(label, target) in RU_BEACONS {
        let tok = cancel.clone();
        join_set.spawn(async move {
            if tok.is_cancelled() {
                return None;
            }
            let started = Instant::now();
            let addr_opt: Option<SocketAddr> = if let Ok(sa) = target.parse() {
                Some(sa)
            } else {
                tokio::time::timeout(Duration::from_millis(900), tokio::net::lookup_host(target))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .and_then(|mut it| it.next())
            };
            let passed = if let Some(addr) = addr_opt {
                tokio::select! {
                    _ = tok.cancelled() => false,
                    res = crate::ws::connect_outbound_tcp(&addr, Duration::from_millis(1500)) => res.is_ok(),
                }
            } else {
                false
            };
            let rtt = started.elapsed().as_millis().max(1) as i64;
            Some((
                passed,
                AutoPilotProbeTrace {
                    phase: "ru_whitelist_triage".to_string(),
                    label: label.to_string(),
                    target: target.to_string(),
                    passed,
                    rtt_ms: if passed { rtt } else { -1 },
                    detail: if passed {
                        format!("RU beacon OK ({rtt}ms)")
                    } else {
                        "unreachable".to_string()
                    },
                },
            ))
        });
    }
    let mut ok_count = 0u32;
    let mut traces = Vec::with_capacity(RU_BEACONS.len());
    while let Some(res) = join_set.join_next().await {
        if let Ok(Some((passed, trace))) = res {
            if passed {
                ok_count += 1;
            }
            traces.push(trace);
        }
    }
    (ok_count, traces)
}

fn route_fp_is_v4_only(route_fp: &str) -> bool {
    let mut v4_present = false;
    let mut v6_present = false;
    for part in route_fp.split('|') {
        if let Some(v) = part.strip_prefix("v4:") {
            v4_present = !v.trim().is_empty();
        } else if let Some(v) = part.strip_prefix("v6:") {
            v6_present = !v.trim().is_empty();
        }
    }
    v4_present && !v6_present
}

pub fn classify_network_diagnosis_with_offline_guard(
    alive_dcs: usize,
    any_dc_dns_resolved: bool,
    engine_marked_offline: bool,
    ru_whitelist_ok: u32,
    tspu_16kb_detected: bool,
    avg_rtt: i64,
    goodput_kbps: u64,
    any_429: bool,
) -> (&'static str, String) {
    if alive_dcs == 0 && !any_dc_dns_resolved && engine_marked_offline {
        return (
            "OFFLINE",
            "Engine marked offline (network unvalidated); DC probes skipped".to_string(),
        );
    }
    classify_network_diagnosis(
        alive_dcs,
        ru_whitelist_ok,
        tspu_16kb_detected,
        avg_rtt,
        goodput_kbps,
        any_429,
    )
}

pub fn classify_network_diagnosis(
    alive_dcs: usize,
    ru_whitelist_ok: u32,
    tspu_16kb_detected: bool,
    avg_rtt: i64,
    goodput_kbps: u64,
    any_429: bool,
) -> (&'static str, String) {
    if alive_dcs == 0 && ru_whitelist_ok > 0 {
        return (
            "REGIONAL_WHITELIST",
            format!(
                "RU beacons OK ({ru_whitelist_ok}), all foreign/Cloudflare DCs blocked (TSPU whitelist)"
            ),
        );
    }
    if alive_dcs == 0 {
        return (
            "OFFLINE",
            "No local or external connectivity reachable".to_string(),
        );
    }
    if tspu_16kb_detected {
        return (
            "TSPU_CDN_THROTTLED",
            "TSPU 16KB post-handshake cutoff detected; fallback DPI bypass active".to_string(),
        );
    }
    if any_429 || avg_rtt > 1200 || (goodput_kbps > 0 && goodput_kbps < 80) {
        return (
            "DEGRADED_OR_RATE_LIMITED",
            format!("Degraded link (rtt={avg_rtt}ms, goodput={goodput_kbps} kbps, 429={any_429})"),
        );
    }
    (
        "OK",
        format!("Healthy ({alive_dcs} DC routes, {goodput_kbps} kbps)"),
    )
}

async fn probe_dc_slot(
    dc_id: i32,
    is_media: bool,
    domains: &[String],
    ip_family: &str,
    matrix: &MatrixCandidate,
    cancel: &CancellationToken,
) -> (DcHealthEntry, bool) {
    let port = if matrix.use_tls { 443 } else { 80 };
    let mut hit_429 = false;
    let slot_offset = ((dc_id - 1).max(0) as usize * 2 + usize::from(is_media)) % domains.len().max(1);

    for attempt in 0..domains.len().min(3) {
        if cancel.is_cancelled() {
            break;
        }
        let base = &domains[(slot_offset + attempt) % domains.len()];
        let host = format!("kws{dc_id}.{base}");
        let ips = resolve_dual_stack_ips(&host).await;
        let addrs = filter_addrs_by_family(&ips, ip_family, port);
        let Some(addr) = addrs.first().copied() else {
            continue;
        };

        let res = crate::ws::ws_probe_endpoint_detailed(
            addr,
            &host,
            &host,
            "/apiws",
            matrix.use_tls,
            matrix.split_sni,
            matrix.split_mode,
            matrix.split_delay_ms,
            matrix.record_fragment || matrix.tls_padding,
            matrix.fingerprint,
            Duration::from_millis(2800),
            cancel,
        )
        .await;

        match res {
            Ok((ws, rtt)) => {
                let colo = ws.colo().to_string();
                tokio::spawn(async move {
                    let _ = ws.close().await;
                });
                return (
                    DcHealthEntry {
                        dc_id,
                        is_media,
                        alive: true,
                        rtt_ms: rtt as i64,
                        domain: base.clone(),
                        colo,
                    },
                    hit_429,
                );
            }
            Err(crate::ws::WsError::Handshake(h))
                if h.status_code == 429 || h.status_code == 1015 || h.status_code == 1027 =>
            {
                hit_429 = true;
            }
            Err(_) => {}
        }
    }

    (
        DcHealthEntry {
            dc_id,
            is_media,
            alive: false,
            rtt_ms: -1,
            domain: String::new(),
            colo: String::new(),
        },
        hit_429,
    )
}

async fn probe_worker_media_gateway(
    user_domain: &str,
    ip_family: &str,
    matrix: &MatrixCandidate,
    cancel: &CancellationToken,
) -> Option<i32> {
    let norm = crate::cfproxy::normalize_cf_domain(user_domain);
    if norm.is_empty() {
        return None;
    }
    let port = if matrix.use_tls { 443 } else { 80 };
    let ips = resolve_dual_stack_ips(&norm).await;
    let addrs = filter_addrs_by_family(&ips, ip_family, port);
    let addr = addrs.first().copied()?;

    let candidates = [
        (crate::config::MEDIA_GATEWAY_DEFAULT, "/tcp-v2?dst=149.154.167.93:443"),
        (
            crate::config::MEDIA_GATEWAY_FLOWSEAL_220,
            "/tcp-v2?dst=149.154.167.220:443",
        ),
    ];

    for (mode, path) in candidates {
        if cancel.is_cancelled() {
            return None;
        }
        if let Ok((ws, _)) = crate::ws::ws_probe_endpoint_detailed(
            addr,
            &norm,
            &norm,
            path,
            matrix.use_tls,
            matrix.split_sni,
            matrix.split_mode,
            matrix.split_delay_ms,
            matrix.record_fragment || matrix.tls_padding,
            matrix.fingerprint,
            Duration::from_millis(2800),
            cancel,
        )
        .await
        {
            tokio::spawn(async move {
                let _ = ws.close().await;
            });
            return Some(mode);
        }
    }
    None
}

async fn run_calibration_pipeline(
    run_id: u64,
    network_key: String,
    local_mode: String,
    generation: u64,
    timeout_ms: u64,
    cancel: CancellationToken,
    working: Arc<Mutex<CalibratedProfile>>,
) {
    let cal_started_at = Instant::now();
    let start_power_telem = crate::config::get_device_power_telemetry();
    let (route_online, route_fp) = probe_os_route_fingerprint();
    {
        let mut ph = PLANE_HEALTH.lock();
        ph.snapshot.network_online = route_online;
        ph.snapshot.route_fingerprint = route_fp.clone();
    }
    if !route_online {
        let mut prof = working.lock().clone();
        prof.network_key = network_key;
        prof.local_mode = normalize_local_mode(&local_mode).to_string();
        prof.route_fingerprint = route_fp;
        prof.diagnosis_code = "OFFLINE".to_string();
        prof.diagnosis_detail = "OS route table offline (0 probes sent)".to_string();
        prof.updated_at_ms = now_epoch_ms();
        prof.applied_settings = build_applied_settings_snapshot(&prof);
        crate::linfo!("[AutoPilot] Route fingerprint offline; skipping calibration probes cleanly");
        finish_run_status(run_id, "completed", "done", 100, Some(prof), "");
        return;
    }

    let domains = select_probe_domains();
    let user_domain = CFPROXY.read().user_domain.trim().to_string();
    crate::linfo!(
        "[AutoPilot] Starting full calibration run={} key={} mode={} domains={} worker={} route={}",
        run_id,
        network_key,
        local_mode,
        domains.len(),
        if user_domain.is_empty() { "<none>" } else { &user_domain },
        route_fp
    );

    // Phase 0 & 1: DoH DNS integrity + IP Stack & Happy Eyeballs
    update_run_progress(run_id, "ip_stack", 15, None);
    let primary_probe_host = domains
        .first()
        .map(|d| format!("kws2.{d}"))
        .unwrap_or_else(|| "kws2.pclead.co.uk".to_string());
    let mut doh_mode_chosen = "auto".to_string();
    let mut doh_provider_chosen = "system".to_string();
    let mut prefetched_primary_ips: Vec<IpAddr> = Vec::new();
    let engine_marked_offline = crate::network_profile::is_network_offline();
    let sys_ok = tokio::time::timeout(
        Duration::from_millis(1200),
        tokio::net::lookup_host(format!("{primary_probe_host}:443")),
    )
    .await
    .map(|r| r.map(|mut it| it.next().is_some()).unwrap_or(false))
    .unwrap_or(false);
    {
        let mut p = working.lock();
        p.probe_trace.push(AutoPilotProbeTrace {
            phase: "ip_stack".to_string(),
            label: "System DNS".to_string(),
            target: primary_probe_host.clone(),
            passed: sys_ok,
            rtt_ms: -1,
            detail: if sys_ok { "system lookup ok".to_string() } else { "system DNS timeout/fail".to_string() },
        });
    }
    if !sys_ok {
        for cand_doh in ["yandex", "adguard", "cloudflare_clean"] {
            if cancel.is_cancelled() {
                return;
            }
            if let Some((doh_rtt, ips)) =
                crate::cfproxy::probe_doh_provider_with_ips(cand_doh, &primary_probe_host).await
            {
                doh_mode_chosen = cand_doh.to_string();
                doh_provider_chosen = cand_doh.to_string();
                prefetched_primary_ips = ips;
                let mut p = working.lock();
                p.probe_trace.push(AutoPilotProbeTrace {
                    phase: "ip_stack".to_string(),
                    label: format!("DoH {cand_doh}"),
                    target: primary_probe_host.clone(),
                    passed: true,
                    rtt_ms: doh_rtt as i64,
                    detail: format!("{doh_rtt}ms"),
                });
                break;
            } else {
                let mut p = working.lock();
                p.probe_trace.push(AutoPilotProbeTrace {
                    phase: "ip_stack".to_string(),
                    label: format!("DoH {cand_doh}"),
                    target: primary_probe_host.clone(),
                    passed: false,
                    rtt_ms: -1,
                    detail: "timeout/err".to_string(),
                });
            }
        }
        // Do NOT mutate live global doh_mode mid-calibration; commit strictly on profile apply.
    }

    let (mut ip_family, he_delay, mut ip_decision, ip_jitter, ip_traces) =
        probe_ip_family_phase(&primary_probe_host, &prefetched_primary_ips, &cancel).await;
    if ip_decision.code == "ip_dual_stack_default" && route_fp_is_v4_only(&route_fp) {
        ip_family = "IPV4_ONLY".to_string();
        ip_decision = AutoPilotDecision {
            code: "ip_ipv4_only_route_hint".to_string(),
            setting: "ip_family_preference".to_string(),
            value: "IPV4_ONLY".to_string(),
            metric_ms: -1,
        };
    }
    if cancel.is_cancelled() {
        return;
    }
    crate::linfo!(
        "[AutoPilot] Phase 1 done: doh={} ip_family={} he_delay={}ms jitter={}ms",
        doh_mode_chosen,
        ip_family,
        he_delay,
        ip_jitter
    );
    {
        let mut p = working.lock();
        p.doh_mode = doh_mode_chosen.clone();
        p.doh_provider_used = doh_provider_chosen.clone();
        p.ip_family_preference = ip_family.clone();
        p.happy_eyeballs_delay_ms = he_delay;
        p.decisions.push(ip_decision);
        p.probe_trace.extend(ip_traces);
    }

    // Phase 2: Extended TLS / DPI Matrix + >24KB TSPU 16KB Detection
    update_run_progress(run_id, "tls_dpi_matrix", 40, Some(&working.lock().clone()));
    let base_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| "pclead.co.uk".to_string());
    let (matrix_winner, matrix_traces) = probe_matrix_phase(&base_domain, &ip_family, &cancel).await;
    if cancel.is_cancelled() {
        return;
    }

    let mut measured_goodput_kbps: u64 = 0;
    let mut detected_16kb = false;
    let matrix_found = matrix_winner.is_some();
    let chosen_matrix = if let Some((cand, rtt, goodput, tspu_16kb)) = matrix_winner {
        measured_goodput_kbps = goodput;
        detected_16kb = tspu_16kb;
        crate::linfo!(
            "[AutoPilot] Phase 2 winner: tls={} mode={} delay={}ms frag={} fp={} rtt={}ms goodput={}kbps 16kb={}",
            cand.use_tls,
            cand.split_mode,
            cand.split_delay_ms,
            cand.record_fragment,
            cand.fingerprint,
            rtt,
            goodput,
            tspu_16kb
        );
        let mut p = working.lock();
        p.tls_enabled = cand.use_tls;
        p.tls_client_hello_split = cand.split_sni;
        p.tls_split_all_domains = cand.split_all;
        p.tls_split_mode = cand.split_mode.to_string();
        p.tls_split_delay_ms = cand.split_delay_ms;
        p.tls_record_fragment = cand.record_fragment;
        p.tls_record_padding = cand.tls_padding;
        p.tls_fingerprint = cand.fingerprint.to_string();
        p.transport_alpn_mode = if cand.use_tls { "ws_http11" } else { "http80" }.to_string();
        p.ws_http_fallback = !cand.use_tls || p.ws_http_fallback;
        p.goodput_kbps = goodput;
        p.tspu_16kb_detected = tspu_16kb;
        p.probe_trace.extend(matrix_traces);
        p.decisions.push(AutoPilotDecision {
            code: if !cand.use_tls {
                "http80_fallback_winner".to_string()
            } else if tspu_16kb {
                "tspu_16kb_bypass_selected".to_string()
            } else {
                format!("dpi_{}_selected", cand.split_mode)
            },
            setting: "tls_matrix".to_string(),
            value: if cand.use_tls {
                format!(
                    "TLS:{}:{}+{}ms frag={}",
                    cand.fingerprint, cand.split_mode, cand.split_delay_ms, cand.record_fragment
                )
            } else {
                "HTTP80".to_string()
            },
            metric_ms: rtt as i64,
        });
        cand
    } else {
        crate::lwarn!("[AutoPilot] Phase 2: all matrix candidates failed/timed out, using HTTP80 fallback");
        {
            let mut p = working.lock();
            p.probe_trace.extend(matrix_traces);
        }
        MatrixCandidate {
            use_tls: false,
            split_sni: true,
            split_all: true,
            split_mode: "byte_2",
            split_delay_ms: 10,
            record_fragment: true,
            tls_padding: false,
            fingerprint: "chrome",
        }
    };

    // Phase 3: Telegram DC1..DC5 Chat + DC2/DC4 Media
    update_run_progress(run_id, "dc_and_media", 68, Some(&working.lock().clone()));
    let slots: &[(i32, bool)] = &[
        (2, false),
        (4, true),
        (2, true),
        (1, false),
        (3, false),
        (4, false),
        (5, false),
    ];

    let probe_budget_ms = compute_probe_budget_ms(timeout_ms);
    let mut dc_results = Vec::new();
    let mut any_media_429 = false;

    for chunk in slots.chunks(3) {
        if cancel.is_cancelled() {
            return;
        }
        if (cal_started_at.elapsed().as_millis() as u64) >= probe_budget_ms {
            crate::linfo!(
                "[AutoPilot] Probe budget ({}ms) reached in Phase 3 R1; reserving remaining window for triage",
                probe_budget_ms
            );
            break;
        }
        let mut join_set = tokio::task::JoinSet::new();
        for &(dc_id, is_media) in chunk {
            let doms = domains.clone();
            let fam = ip_family.clone();
            let mat = chosen_matrix.clone();
            let tok = cancel.clone();
            join_set.spawn(async move {
                probe_dc_slot(dc_id, is_media, &doms, &fam, &mat, &tok).await
            });
        }
        while let Some(res) = join_set.join_next().await {
            if let Ok((entry, hit_429)) = res {
                if hit_429 {
                    any_media_429 = true;
                }
                {
                    let mut p = working.lock();
                    p.probe_trace.push(AutoPilotProbeTrace {
                        phase: "dc_and_media".to_string(),
                        label: if entry.is_media {
                            format!("DC{} Media", entry.dc_id)
                        } else {
                            format!("DC{} Chat", entry.dc_id)
                        },
                        target: if entry.domain.is_empty() {
                            format!("kws{}.cdn", entry.dc_id)
                        } else {
                            entry.domain.clone()
                        },
                        passed: entry.alive,
                        rtt_ms: entry.rtt_ms,
                        detail: if entry.alive {
                            if entry.colo.is_empty() {
                                format!("{}ms", entry.rtt_ms)
                            } else {
                                format!("{}ms · {}", entry.rtt_ms, entry.colo)
                            }
                        } else if hit_429 {
                            "HTTP 429 cooldown".to_string()
                        } else {
                            "unreachable".to_string()
                        },
                    });
                }
                dc_results.push(entry);
            }
        }
        {
            let mut p = working.lock();
            p.dc_health = dc_results.clone();
            update_run_progress(run_id, "dc_and_media", 78, Some(&p.clone()));
        }
    }
    if cancel.is_cancelled() {
        return;
    }

    let mut gw_mode = crate::config::MEDIA_GATEWAY_DEFAULT;
    let mut worker_preferred = false;
    let mut final_matrix = chosen_matrix.clone();
    let mut escalation_round: u8 = 1;

    if !user_domain.is_empty() {
        if let Some(best_gw) =
            probe_worker_media_gateway(&user_domain, &ip_family, &final_matrix, &cancel).await
        {
            gw_mode = best_gw;
            worker_preferred = true;
            let mut p = working.lock();
            p.probe_trace.push(AutoPilotProbeTrace {
                phase: "dc_and_media".to_string(),
                label: "Worker Gateway".to_string(),
                target: user_domain.clone(),
                passed: true,
                rtt_ms: -1,
                detail: format!("mode={best_gw}"),
            });
        }
    }
    if cancel.is_cancelled() {
        return;
    }

    // Bounded multi-round escalation when Round 1 leaves Chat or Media plane dead.
    let mut chats_alive = dc_results.iter().filter(|e| !e.is_media && e.alive).count();
    let mut media_alive = dc_results.iter().filter(|e| e.is_media && e.alive).count();
    if (chats_alive == 0 || media_alive == 0)
        && !any_media_429
        && (cal_started_at.elapsed().as_millis() as u64) < probe_budget_ms.saturating_sub(4_500)
        && !domains.is_empty()
        && !cancel.is_cancelled()
    {
        escalation_round = 2;
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(400)) => {}
        }
        let mut rotated_domains = domains.clone();
        if rotated_domains.len() > 2 {
            rotated_domains.rotate_left(2);
        }
        let hardened_matrix = if final_matrix.split_mode == "multisplit" && final_matrix.tls_padding {
            MatrixCandidate {
                use_tls: true,
                split_sni: true,
                split_all: true,
                split_mode: "byte_2",
                split_delay_ms: 15,
                record_fragment: true,
                tls_padding: true,
                fingerprint: "firefox",
            }
        } else {
            MatrixCandidate {
                use_tls: true,
                split_sni: true,
                split_all: true,
                split_mode: "multisplit",
                split_delay_ms: 12,
                record_fragment: true,
                tls_padding: true,
                fingerprint: "chrome",
            }
        };
        let failing_slots: Vec<(i32, bool)> = if !matrix_found && chats_alive == 0 && media_alive == 0 {
            vec![(2, false), (4, true)]
        } else {
            dc_results
                .iter()
                .filter(|e| !e.alive && ((chats_alive == 0 && !e.is_media) || (media_alive == 0 && e.is_media)))
                .map(|e| (e.dc_id, e.is_media))
                .collect()
        };
        crate::linfo!(
            "[AutoPilot] Escalation Round 2 on {} failing slot(s) (chats_alive={}, media_alive={})",
            failing_slots.len(),
            chats_alive,
            media_alive
        );
        let mut recovered_in_r2 = false;
        for chunk in failing_slots.chunks(3) {
            if cancel.is_cancelled() {
                return;
            }
            let mut js = tokio::task::JoinSet::new();
            for &(dc_id, is_media) in chunk {
                let doms = rotated_domains.clone();
                let fam = ip_family.clone();
                let mat = hardened_matrix.clone();
                let tok = cancel.clone();
                js.spawn(async move { probe_dc_slot(dc_id, is_media, &doms, &fam, &mat, &tok).await });
            }
            while let Some(res) = js.join_next().await {
                if let Ok((entry, hit_429)) = res {
                    if hit_429 {
                        any_media_429 = true;
                    }
                    if entry.alive {
                        recovered_in_r2 = true;
                        if let Some(existing) = dc_results
                            .iter_mut()
                            .find(|e| e.dc_id == entry.dc_id && e.is_media == entry.is_media)
                        {
                            *existing = entry.clone();
                        }
                    }
                    working.lock().probe_trace.push(AutoPilotProbeTrace {
                        phase: "escalation_r2".to_string(),
                        label: if entry.is_media {
                            format!("R2 DC{} Media", entry.dc_id)
                        } else {
                            format!("R2 DC{} Chat", entry.dc_id)
                        },
                        target: if entry.domain.is_empty() {
                            format!("kws{}.cdn", entry.dc_id)
                        } else {
                            entry.domain.clone()
                        },
                        passed: entry.alive,
                        rtt_ms: entry.rtt_ms,
                        detail: if entry.alive {
                            format!("{}ms (multisplit+pad)", entry.rtt_ms)
                        } else if hit_429 {
                            "HTTP 429 cooldown".to_string()
                        } else {
                            "unreachable".to_string()
                        },
                    });
                }
            }
        }
        if recovered_in_r2 {
            final_matrix = hardened_matrix;
        }
        if media_alive == 0 && gw_mode == crate::config::MEDIA_GATEWAY_DEFAULT {
            gw_mode = crate::config::MEDIA_GATEWAY_FLOWSEAL_220;
        }
        chats_alive = dc_results.iter().filter(|e| !e.is_media && e.alive).count();
        media_alive = dc_results.iter().filter(|e| e.is_media && e.alive).count();
    }

    if (chats_alive == 0 || media_alive == 0)
        && !any_media_429
        && (cal_started_at.elapsed().as_millis() as u64) < probe_budget_ms.saturating_sub(4_000)
        && !domains.is_empty()
        && !cancel.is_cancelled()
    {
        escalation_round = 3;
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(800)) => {}
        }
        let mut rotated_domains = domains.clone();
        if rotated_domains.len() > 4 {
            rotated_domains.rotate_left(4);
        }
        let http80_matrix = MatrixCandidate {
            use_tls: false,
            split_sni: false,
            split_all: false,
            split_mode: "sni_mid",
            split_delay_ms: 0,
            record_fragment: false,
            tls_padding: false,
            fingerprint: "chrome",
        };
        let failing_slots: Vec<(i32, bool)> = if !matrix_found && chats_alive == 0 && media_alive == 0 {
            vec![(2, false), (4, true)]
        } else {
            dc_results
                .iter()
                .filter(|e| !e.alive && ((chats_alive == 0 && !e.is_media) || (media_alive == 0 && e.is_media)))
                .map(|e| (e.dc_id, e.is_media))
                .collect()
        };
        crate::linfo!(
            "[AutoPilot] Escalation Round 3 (HTTP/80 rescue) on {} failing slot(s)",
            failing_slots.len()
        );
        let mut recovered_in_r3 = false;
        for chunk in failing_slots.chunks(3) {
            if cancel.is_cancelled() {
                return;
            }
            let mut js = tokio::task::JoinSet::new();
            for &(dc_id, is_media) in chunk {
                let doms = rotated_domains.clone();
                let fam = ip_family.clone();
                let mat = http80_matrix.clone();
                let tok = cancel.clone();
                js.spawn(async move { probe_dc_slot(dc_id, is_media, &doms, &fam, &mat, &tok).await });
            }
            while let Some(res) = js.join_next().await {
                if let Ok((entry, hit_429)) = res {
                    if hit_429 {
                        any_media_429 = true;
                    }
                    if entry.alive {
                        recovered_in_r3 = true;
                        if let Some(existing) = dc_results
                            .iter_mut()
                            .find(|e| e.dc_id == entry.dc_id && e.is_media == entry.is_media)
                        {
                            *existing = entry.clone();
                        }
                    }
                    working.lock().probe_trace.push(AutoPilotProbeTrace {
                        phase: "escalation_r3".to_string(),
                        label: if entry.is_media {
                            format!("R3 HTTP80 DC{} Media", entry.dc_id)
                        } else {
                            format!("R3 HTTP80 DC{} Chat", entry.dc_id)
                        },
                        target: if entry.domain.is_empty() {
                            format!("kws{}.cdn", entry.dc_id)
                        } else {
                            entry.domain.clone()
                        },
                        passed: entry.alive,
                        rtt_ms: entry.rtt_ms,
                        detail: if entry.alive {
                            format!("{}ms (HTTP 80 rescue)", entry.rtt_ms)
                        } else if hit_429 {
                            "HTTP 429 cooldown".to_string()
                        } else {
                            "unreachable".to_string()
                        },
                    });
                }
            }
        }
        if recovered_in_r3 {
            if chats_alive > 0 && media_alive == 0 {
                // Chats already succeeded over TLS 443; keep TLS on and enable HTTP/80 fallback
                // plus safe non-optimistic media handshakes instead of globally disabling TLS.
                let mut p = working.lock();
                p.ws_http_fallback = true;
                p.socks5_safe_media_handshake = true;
            } else {
                final_matrix = http80_matrix;
            }
        }
        chats_alive = dc_results.iter().filter(|e| !e.is_media && e.alive).count();
        media_alive = dc_results.iter().filter(|e| e.is_media && e.alive).count();
    }
    let media_slow_or_failed = media_alive == 0;

    // Phase 4: QoS / Cellular Profile / Commit
    update_run_progress(run_id, "cellular_and_qos", 92, Some(&working.lock().clone()));
    let alive_rtts: Vec<i64> = dc_results
        .iter()
        .filter(|e| e.alive && e.rtt_ms > 0)
        .map(|e| e.rtt_ms)
        .collect();
    let avg_rtt = if alive_rtts.is_empty() {
        -1
    } else {
        alive_rtts.iter().sum::<i64>() / alive_rtts.len() as i64
    };
    let is_mobile_env = crate::config::MOBILE_NETWORK.load(Ordering::Relaxed);
    let high_jitter_or_rtt = ip_jitter >= 35 || avg_rtt >= 180 || media_slow_or_failed;
    let enable_cellular = is_mobile_env;
    let constrained_shaping = is_mobile_env || high_jitter_or_rtt;

    let skipped_due_to_offline =
        alive_rtts.is_empty() && (engine_marked_offline || crate::network_profile::is_network_offline());
    let mut ru_ok = 0u32;
    if (alive_rtts.is_empty() || !matrix_found) && !skipped_due_to_offline {
        let (ok_cnt, ru_traces) = probe_ru_whitelist_beacons(&cancel).await;
        ru_ok = ok_cnt;
        let mut p = working.lock();
        p.probe_trace.extend(ru_traces);
    }

    let (diag_code, diag_detail) = classify_network_diagnosis_with_offline_guard(
        alive_rtts.len(),
        !skipped_due_to_offline,
        skipped_due_to_offline,
        ru_ok,
        detected_16kb,
        avg_rtt,
        measured_goodput_kbps,
        any_media_429,
    );

    let end_power_telem = crate::config::get_device_power_telemetry();
    let (eval_qos, effective_slope, qos_reason, thermal_trace_detail) =
        evaluate_timed_thermal_qos(start_power_telem, end_power_telem, cal_started_at.elapsed().as_secs());

    let (sock_recv, sock_send, sock_ceil) = if measured_goodput_kbps >= 15_000 {
        (512 * 1024, 512 * 1024, crate::config::HIGH_THROUGHPUT_MAX_SOCKET_BUFFER)
    } else if is_mobile_env || media_slow_or_failed {
        (256 * 1024, 256 * 1024, crate::config::DEFAULT_MAX_SOCKET_BUFFER)
    } else {
        (0, 0, crate::config::DEFAULT_MAX_SOCKET_BUFFER)
    };
    let chosen_mss = if constrained_shaping {
        1240
    } else if avg_rtt > 200 || ip_jitter > 50 {
        1360
    } else {
        0
    };
    let chosen_pool_size = if is_mobile_env { 2 } else if measured_goodput_kbps >= 15_000 { 4 } else { 3 };
    let chosen_zombie_max_age = if constrained_shaping { 22 } else { 45 };
    // Keep cellular active keep-alive at 45s (aligned with HeartbeatPolicy); QoS scaling happens dynamically at runtime.
    let chosen_keep_alive = if constrained_shaping { 45 } else { 60 };
    let chosen_socks5_opt = !media_slow_or_failed && !detected_16kb;

    let mut pins = Vec::new();
    let mut seen_domains = std::collections::HashSet::new();
    let mut pinned_slots = std::collections::HashSet::new();
    for entry in &dc_results {
        if entry.alive && !entry.domain.is_empty() && seen_domains.insert(entry.domain.clone()) {
            pinned_slots.insert((entry.dc_id, entry.is_media));
            pins.push(DcDomainPin {
                dc_id: entry.dc_id,
                is_media: entry.is_media,
                domain: entry.domain.clone(),
            });
        }
    }
    for entry in &dc_results {
        if entry.alive && !entry.domain.is_empty() && pinned_slots.insert((entry.dc_id, entry.is_media)) {
            pins.push(DcDomainPin {
                dc_id: entry.dc_id,
                is_media: entry.is_media,
                domain: entry.domain.clone(),
            });
        }
    }

    let final_profile = {
        let mut p = working.lock();
        p.tls_enabled = final_matrix.use_tls;
        p.tls_client_hello_split = final_matrix.split_sni;
        p.tls_split_all_domains = final_matrix.split_all;
        p.tls_split_mode = final_matrix.split_mode.to_string();
        p.tls_split_delay_ms = final_matrix.split_delay_ms;
        p.tls_record_fragment = final_matrix.record_fragment;
        p.tls_record_padding = final_matrix.tls_padding;
        p.tls_fingerprint = final_matrix.fingerprint.to_string();
        p.transport_alpn_mode = if final_matrix.use_tls { "ws_http11" } else { "http80" }.to_string();
        p.ws_http_fallback = !final_matrix.use_tls || p.ws_http_fallback;
        p.escalation_round = escalation_round;
        p.chats_ok = chats_alive > 0;
        p.media_ok = media_alive > 0;
        p.route_fingerprint = route_fp.clone();
        p.network_key = network_key;
        p.local_mode = normalize_local_mode(&local_mode).to_string();
        p.socks5_uplink_mode = if worker_preferred {
            crate::config::SOCKS5_UPLINK_WORKER
        } else {
            crate::config::SOCKS5_UPLINK_FLOWSEAL
        };
        p.socks5_optimistic = chosen_socks5_opt;
        p.flowseal_per_dc_enabled = true;
        p.flowseal_dc_domains = pins;
        p.media_cdn_stripe = true;
        p.socks5_safe_media_handshake = true;
        p.media_gateway_mode = gw_mode;
        p.cellular_profile = enable_cellular;
        p.dial_throttling = true;
        p.adaptive_qos = true;
        p.qos_level = eval_qos;
        p.adaptive_qos_trigger_reason = qos_reason.clone();
        p.device_temp_tenths_c = end_power_telem.temp_tenths_c;
        p.current_draw_ma = end_power_telem.current_now_ma;
        p.heat_rate_tenths_per_min = effective_slope;
        p.probe_trace.push(AutoPilotProbeTrace {
            phase: "cellular_and_qos".to_string(),
            label: "Timed Thermal & Power Test".to_string(),
            target: format!("{}s window", cal_started_at.elapsed().as_secs().max(1)),
            passed: true,
            rtt_ms: -1,
            detail: thermal_trace_detail,
        });
        p.tcp_mss = chosen_mss;
        p.tcp_nodelay = true;
        p.socket_recv_buf = sock_recv;
        p.socket_send_buf = sock_send;
        p.socket_buffer_ceiling = sock_ceil;
        p.mtproto_pool_size = chosen_pool_size;
        p.zombie_pool_max_age_secs = chosen_zombie_max_age;
        p.websocket_keep_alive_seconds = chosen_keep_alive;
        p.goodput_kbps = measured_goodput_kbps;
        p.tspu_16kb_detected = detected_16kb;
        p.ru_whitelist_probes_ok = ru_ok;
        p.diagnosis_code = diag_code.to_string();
        p.diagnosis_detail = diag_detail.clone();
        p.dc_health = dc_results;
        p.updated_at_ms = now_epoch_ms();
        p.partial_timeout = false;

        let dc_count = p.flowseal_dc_domains.len();
        if dc_count > 0 {
            p.decisions.push(AutoPilotDecision {
                code: "flowseal_per_dc_calibrated".to_string(),
                setting: "flowseal_per_dc".to_string(),
                value: format!("{dc_count} DC"),
                metric_ms: avg_rtt,
            });
        }
        if diag_code == "REGIONAL_WHITELIST" {
            p.decisions.push(AutoPilotDecision {
                code: "regional_whitelist_detected".to_string(),
                setting: "diagnosis".to_string(),
                value: format!("RU={ru_ok}"),
                metric_ms: -1,
            });
        }
        p.decisions.push(AutoPilotDecision {
            code: "sockets_and_zombie_tuned".to_string(),
            setting: "zombie_max_age".to_string(),
            value: format!("{}s / MSS={}", chosen_zombie_max_age, chosen_mss),
            metric_ms: measured_goodput_kbps as i64,
        });
        if any_media_429 || media_slow_or_failed || detected_16kb {
            p.decisions.push(AutoPilotDecision {
                code: "media_rescue_hardened".to_string(),
                setting: "media_rescue".to_string(),
                value: "stripe+safe_socks5".to_string(),
                metric_ms: avg_rtt,
            });
        }
        if enable_cellular {
            p.decisions.push(AutoPilotDecision {
                code: "cellular_throttling_enabled".to_string(),
                setting: "cellular_profile".to_string(),
                value: "ON".to_string(),
                metric_ms: ip_jitter as i64,
            });
        }
        if eval_qos > 0 {
            p.decisions.push(AutoPilotDecision {
                code: "adaptive_qos_engaged".to_string(),
                setting: "adaptive_qos".to_string(),
                value: format!(
                    "LVL{} ({}, {:.1}C, {}mA)",
                    eval_qos,
                    qos_reason,
                    end_power_telem.temp_tenths_c as f32 / 10.0,
                    end_power_telem.current_now_ma
                ),
                metric_ms: end_power_telem.current_now_ma as i64,
            });
        }
        p.applied_settings = build_applied_settings_snapshot(&p);
        p.clone()
    };

    if crate::generation_guard::current_network() != generation || cancel.is_cancelled() {
        return;
    }

    crate::linfo!(
        "[AutoPilot] Calibration completed: key={} alive_dcs={}/{} pins={} tls={} cellular={} gw={}",
        final_profile.network_key,
        final_profile.dc_health.iter().filter(|d| d.alive).count(),
        final_profile.dc_health.len(),
        final_profile.flowseal_dc_domains.len(),
        final_profile.tls_enabled,
        final_profile.cellular_profile,
        final_profile.media_gateway_mode
    );
    {
        let mut ph = PLANE_HEALTH.lock();
        ph.snapshot.network_online = route_online;
        ph.snapshot.route_fingerprint = route_fp.clone();
        if ph.last_online_fingerprint.is_empty() && route_online {
            ph.last_online_fingerprint = route_fp;
        }
        ph.chats_alive_dcs.clear();
        ph.media_alive_dcs.clear();
        for entry in &final_profile.dc_health {
            if entry.alive {
                if entry.is_media {
                    ph.media_alive_dcs.insert(entry.dc_id);
                } else {
                    ph.chats_alive_dcs.insert(entry.dc_id);
                }
            }
        }
        ph.snapshot.chats_alive_count = chats_alive.max(ph.chats_alive_dcs.len());
        ph.snapshot.chats_ok = chats_alive > 0;
        ph.snapshot.media_alive_count = media_alive.max(ph.media_alive_dcs.len());
        ph.snapshot.media_ok = media_alive > 0;
        ph.snapshot.pipeline_escalation_round = escalation_round;
        ph.snapshot.escalation_round = ph
            .snapshot
            .runtime_escalation_attempts
            .max(escalation_round);
        ph.recalibration_in_flight = false;
    }
    let can_commit = matrix_found && is_profile_cacheable(&final_profile);
    if can_commit {
        save_cached_profile(final_profile.clone());
        if !is_deferred_apply() {
            apply_calibrated_profile(&final_profile);
        }
    } else {
        crate::lwarn!(
            "[AutoPilot] Skipping cache & auto-apply for unverified/offline/whitelist profile key={} matrix_found={} chats_ok={} media_ok={} diag={}",
            final_profile.network_key,
            matrix_found,
            final_profile.chats_ok,
            final_profile.media_ok,
            final_profile.diagnosis_code
        );
    }
    let staged_ready = can_commit && is_deferred_apply();
    {
        let mut guard = ACTIVE_RUN.lock();
        if guard.run_id == run_id {
            guard.status.staged_profile_ready = staged_ready;
        }
    }
    crate::config::record_connect_stage(
        "autopilot_done",
        &format!(
            "diag={} chats={} media={} staged={} matrix_found={}",
            final_profile.diagnosis_code, final_profile.chats_ok, final_profile.media_ok, staged_ready, matrix_found
        ),
    );
    finish_run_status(run_id, "completed", "done", 100, Some(final_profile), "");
}

async fn refine_missing_dcs_in_background(
    generation: u64,
    network_key: String,
    local_mode: String,
) {
    let domains = select_probe_domains();
    if domains.is_empty() {
        return;
    }
    let snapshot_profile = {
        let guard = ACTIVE_RUN.lock();
        guard.status.applied_profile.clone()
    };
    let Some(mut profile) = snapshot_profile else {
        return;
    };
    let split_mode = match profile.tls_split_mode.as_str() {
        "byte_2" => "byte_2",
        "byte_5" => "byte_5",
        "multisplit" => "multisplit",
        _ => "sni_mid",
    };
    let fingerprint = match profile.tls_fingerprint.as_str() {
        "firefox" => "firefox",
        "safari" => "safari",
        "ios" => "ios",
        "randomized" => "randomized",
        _ => "chrome",
    };
    let matrix = MatrixCandidate {
        use_tls: profile.tls_enabled,
        split_sni: profile.tls_client_hello_split,
        split_all: profile.tls_split_all_domains,
        split_mode,
        split_delay_ms: profile.tls_split_delay_ms,
        record_fragment: profile.tls_record_fragment,
        tls_padding: profile.tls_record_padding,
        fingerprint,
    };
    let all_slots: &[(i32, bool)] = &[
        (1, false),
        (2, false),
        (3, false),
        (4, false),
        (5, false),
        (2, true),
        (4, true),
    ];
    let bg_cancel = CancellationToken::new();
    let mut updated_any = false;
    for &(dc_id, is_media) in all_slots {
        if crate::generation_guard::current_network() != generation {
            return;
        }
        let already_alive = profile
            .dc_health
            .iter()
            .any(|e| e.dc_id == dc_id && e.is_media == is_media && e.alive);
        if already_alive {
            continue;
        }
        let (entry, _) = probe_dc_slot(
            dc_id,
            is_media,
            &domains,
            &profile.ip_family_preference,
            &matrix,
            &bg_cancel,
        )
        .await;
        if entry.alive {
            if let Some(existing) = profile
                .dc_health
                .iter_mut()
                .find(|e| e.dc_id == dc_id && e.is_media == is_media)
            {
                *existing = entry.clone();
            } else {
                profile.dc_health.push(entry.clone());
            }
            if !entry.domain.is_empty() {
                crate::config::set_flowseal_dc_domain(dc_id, Some(is_media), &entry.domain);
                profile.flowseal_dc_domains.push(DcDomainPin {
                    dc_id,
                    is_media,
                    domain: entry.domain.clone(),
                });
            }
            updated_any = true;
        }
    }
    if updated_any
        && crate::generation_guard::current_network() == generation
        && profile.network_key == network_key
        && profile.local_mode == local_mode
    {
        profile.updated_at_ms = now_epoch_ms();
        profile.partial_timeout = false;
        let (dc, dd) = classify_network_diagnosis(
            profile.dc_health.iter().filter(|d| d.alive).count(),
            profile.ru_whitelist_probes_ok,
            profile.tspu_16kb_detected,
            0,
            profile.goodput_kbps,
            false,
        );
        profile.diagnosis_code = dc.to_string();
        profile.diagnosis_detail = dd;
        profile.applied_settings = build_applied_settings_snapshot(&profile);
        save_cached_profile(profile.clone());
        let mut guard = ACTIVE_RUN.lock();
        if guard.status.generation == generation {
            guard.status.applied_profile = Some(profile);
        }
        crate::linfo!("[AutoPilot] Background DC refinement finished for key={}", network_key);
    }
}

/// Starts Auto-Pilot calibration for `network_key` and `local_mode` (`"socks5"` or `"mtproto"`).
/// Returns `1` if resolved immediately from cache, `0` if async calibration started, `-1` if disabled.
pub fn start_auto_calibration(
    rt_handle: &Handle,
    network_key: &str,
    local_mode: &str,
    force_recalibrate: bool,
    timeout_ms: u64,
) -> i32 {
    if !is_auto_pilot_enabled() {
        return -1;
    }

    let clean_key = if network_key.trim().is_empty() {
        "default".to_string()
    } else {
        network_key.trim().to_string()
    };
    let clean_mode = normalize_local_mode(local_mode).to_string();
    let effective_timeout = if timeout_ms == 0 {
        DEFAULT_CALIBRATION_TIMEOUT_MS
    } else {
        timeout_ms.clamp(MIN_CALIBRATION_TIMEOUT_MS, MAX_CALIBRATION_TIMEOUT_MS)
    };
    let generation = crate::generation_guard::current_network();
    if !clean_key.starts_with("route:") && clean_key != "default" {
        PLANE_HEALTH.lock().last_host_network_key = clean_key.clone();
    }

    if !force_recalibrate {
        if let Some(cached) = lookup_cached_profile(&clean_key, &clean_mode) {
            crate::linfo!(
                "[AutoPilot] Cache hit for key={} mode={} (alive_dcs={}, decisions={})",
                clean_key,
                clean_mode,
                cached.dc_health.iter().filter(|d| d.alive).count(),
                cached.decisions.len()
            );
            let deferred = is_deferred_apply();
            if !deferred {
                apply_calibrated_profile(&cached);
            }
            let plane_snap = PLANE_HEALTH.lock().snapshot.clone();
            let mut guard = ACTIVE_RUN.lock();
            guard.cancel.cancel();
            let run_id = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
            guard.run_id = run_id;
            guard.started_at = Some(Instant::now());
            guard.status = AutoCalibrationStatus {
                enabled: true,
                mode: AUTOPILOT_MODE_FULL_AUTO,
                mode_name: "full_auto".to_string(),
                state: "cached_ready".to_string(),
                phase: "done".to_string(),
                progress_percent: 100,
                elapsed_ms: 0,
                timeout_ms: effective_timeout,
                network_key: clean_key,
                local_mode: clean_mode,
                from_cache: true,
                generation,
                staged_profile_ready: deferred,
                plane_health: plane_snap,
                emergency_rescue_applied: false,
                emergency_rescue_reason: String::new(),
                emergency_rescue_actions: Vec::new(),
                emergency_rescue_at_ms: 0,
                emergency_rescue_recovered: false,
                applied_profile: Some(cached),
                error: String::new(),
            };
            return 1;
        }
    }

    let cancel = CancellationToken::new();
    let run_id = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    {
        let plane_snap = PLANE_HEALTH.lock().snapshot.clone();
        let mut guard = ACTIVE_RUN.lock();
        guard.cancel.cancel();
        guard.run_id = run_id;
        guard.cancel = cancel.clone();
        guard.started_at = Some(Instant::now());
        guard.status = AutoCalibrationStatus {
            enabled: true,
            mode: AUTOPILOT_MODE_FULL_AUTO,
            mode_name: "full_auto".to_string(),
            state: "running".to_string(),
            phase: "cache_check".to_string(),
            progress_percent: 5,
            elapsed_ms: 0,
            timeout_ms: effective_timeout,
            network_key: clean_key.clone(),
            local_mode: clean_mode.clone(),
            from_cache: false,
            generation,
            staged_profile_ready: false,
            plane_health: plane_snap,
            emergency_rescue_applied: false,
            emergency_rescue_reason: String::new(),
            emergency_rescue_actions: Vec::new(),
            emergency_rescue_at_ms: 0,
            emergency_rescue_recovered: false,
            applied_profile: None,
            error: String::new(),
        };
    }

    let working = Arc::new(Mutex::new(CalibratedProfile {
        network_key: clean_key.clone(),
        local_mode: clean_mode.clone(),
        ..CalibratedProfile::default()
    }));
    let working_clone = working.clone();
    let cancel_child = cancel.clone();

    rt_handle.spawn(async move {
        let pipeline = run_calibration_pipeline(
            run_id,
            clean_key.clone(),
            clean_mode.clone(),
            generation,
            effective_timeout,
            cancel_child.clone(),
            working_clone.clone(),
        );
        let pipeline_cap_ms = if effective_timeout >= 15_000 {
            effective_timeout.saturating_sub(4_000)
        } else {
            effective_timeout
        };
        if tokio::time::timeout(Duration::from_millis(pipeline_cap_ms), pipeline)
            .await
            .is_err()
        {
            // Hard timeout reached: cancel remaining active probes, run whitelist triage
            // within the reserved tail window, commit best partial winners + safe defaults,
            // and release callers so proxy starts immediately without stalling.
            cancel_child.cancel();
            if crate::generation_guard::current_network() != generation {
                return;
            }
            let mut partial = working_clone.lock().clone();
            if partial.ru_whitelist_probes_ok == 0
                && !partial.probe_trace.iter().any(|t| t.phase == "ru_whitelist_triage")
                && !crate::network_profile::is_network_offline()
            {
                let triage_cancel = CancellationToken::new();
                if let Ok((ok_cnt, ru_traces)) = tokio::time::timeout(
                    Duration::from_millis(3_500),
                    probe_ru_whitelist_beacons(&triage_cancel),
                )
                .await
                {
                    partial.ru_whitelist_probes_ok = ok_cnt;
                    partial.probe_trace.extend(ru_traces);
                }
            }
            partial.partial_timeout = true;
            partial.updated_at_ms = now_epoch_ms();
            let (dc, dd) = classify_network_diagnosis(
                partial.dc_health.iter().filter(|d| d.alive).count(),
                partial.ru_whitelist_probes_ok,
                partial.tspu_16kb_detected,
                0,
                partial.goodput_kbps,
                false,
            );
            partial.diagnosis_code = dc.to_string();
            partial.diagnosis_detail = dd;
            partial.decisions.push(AutoPilotDecision {
                code: "timeout_partial_commit".to_string(),
                setting: "calibration_timeout".to_string(),
                value: format!("{effective_timeout}ms"),
                metric_ms: effective_timeout as i64,
            });
            partial.applied_settings = build_applied_settings_snapshot(&partial);
            crate::lwarn!(
                "[AutoPilot] Calibration cap reached for key={}, committing partial profile & refining DCs in background",
                partial.network_key
            );
            if !is_deferred_apply() {
                apply_calibrated_profile(&partial);
            }
            crate::config::record_connect_stage(
                "autopilot_timeout",
                &format!("partial diag={} deferred={}", partial.diagnosis_code, is_deferred_apply()),
            );
            crate::linfo!(
                "[AutoPilot] Skipping 7-day cache write for timed-out partial profile key={}",
                partial.network_key
            );
            finish_run_status(
                run_id,
                "timed_out_partial_started",
                "done",
                100,
                Some(partial.clone()),
                "calibration_timeout_partial_commit",
            );
            let nk = partial.network_key.clone();
            let lm = partial.local_mode.clone();
            tokio::spawn(async move {
                refine_missing_dcs_in_background(generation, nk, lm).await;
            });
        }
    });

    0
}

/// Autonomous startup bootstrap for 3rd-party hosts or unconfigured clients:
/// after a short 150ms yield (so explicit host `StartAutoCalibration` wins cleanly),
/// if `FULL_AUTO` is active, proxy is still running, CFProxy uplink is enabled,
/// and no active calibration owns the current network generation, starts calibration
/// using the zero-packet route fingerprint key.
pub fn maybe_auto_bootstrap_calibration(rt_handle: &Handle, local_mode: &str) {
    if !is_auto_bootstrap_enabled()
        || !crate::config::is_screen_on()
        || get_auto_pilot_mode() != AUTOPILOT_MODE_FULL_AUTO
        || !CFPROXY_ENABLED.load(Ordering::Relaxed)
        || crate::network_profile::is_network_offline()
    {
        return;
    }
    let handle_bg = rt_handle.clone();
    let mode_owned = normalize_local_mode(local_mode).to_string();
    let gen_at_start = crate::generation_guard::current_network();
    rt_handle.spawn(async move {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        if get_auto_pilot_mode() != AUTOPILOT_MODE_FULL_AUTO
            || !CFPROXY_ENABLED.load(Ordering::Relaxed)
            || crate::network_profile::is_network_offline()
            || crate::generation_guard::current_network() != gen_at_start
            || !crate::is_any_proxy_running()
        {
            return;
        }
        let should_start = {
            let guard = ACTIVE_RUN.lock();
            let same_gen = guard.status.generation == gen_at_start;
            let active_or_done = matches!(
                guard.status.state.as_str(),
                "running" | "completed" | "cached_ready" | "timed_out_partial_started"
            );
            !(same_gen && active_or_done)
        };
        if !should_start {
            return;
        }
        let (online, fp) = probe_os_route_fingerprint();
        {
            let mut ph = PLANE_HEALTH.lock();
            ph.snapshot.network_online = online;
            ph.snapshot.route_fingerprint = fp.clone();
        }
        if !online {
            return;
        }
        let route_key = format!("route:{fp}");
        crate::linfo!(
            "[AutoPilot] Autonomous bootstrap starting calibration mode={} key={}",
            mode_owned,
            route_key
        );
        let _ = start_auto_calibration(
            &handle_bg,
            &route_key,
            &mode_owned,
            false,
            DEFAULT_CALIBRATION_TIMEOUT_MS,
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    static AUTOPILOT_TEST_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    #[test]
    fn decide_ip_family_detects_v6_blackhole_v4_only_and_dual_stack() {
        let (fam1, delay1, dec1) = decide_ip_family_from_samples(&[45, 50], &[]);
        assert_eq!(fam1, "IPV4_ONLY");
        assert_eq!(delay1, 200);
        assert_eq!(dec1.code, "ip_ipv4_only_blackhole");

        let (fam2, delay2, dec2) = decide_ip_family_from_samples(&[], &[70]);
        assert_eq!(fam2, "IPV6_FIRST");
        assert_eq!(delay2, 150);
        assert_eq!(dec2.code, "ip_ipv6_first");

        let (fam3, delay3, dec3) = decide_ip_family_from_samples(&[35], &[40]);
        assert_eq!(fam3, "DUAL_STACK");
        assert_eq!(delay3, 100);
        assert_eq!(dec3.code, "ip_dual_stack");
    }

    #[test]
    fn calibrated_profile_cache_roundtrip_and_lru_cap() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let tmp_dir = std::env::temp_dir().join(format!(
            "mirrly_ap_cache_test_{}",
            now_epoch_ms()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let prev_dir = {
            let mut cfg = CFPROXY.write();
            let p = cfg.cache_dir.clone();
            cfg.cache_dir = tmp_dir.to_string_lossy().to_string();
            p
        };
        CACHE_LOADED.store(false, Ordering::Release);
        reset_calibration_cache();

        let mut prof = CalibratedProfile {
            network_key: "wifi-home-1".to_string(),
            local_mode: "socks5".to_string(),
            ip_family_preference: "IPV4_ONLY".to_string(),
            chats_ok: true,
            updated_at_ms: now_epoch_ms(),
            ..CalibratedProfile::default()
        };
        prof.decisions.push(AutoPilotDecision {
            code: "ip_ipv4_only_blackhole".to_string(),
            setting: "ip_family_preference".to_string(),
            value: "IPV4_ONLY".to_string(),
            metric_ms: 42,
        });
        save_cached_profile(prof.clone());

        CACHE_LOADED.store(false, Ordering::Release);
        CACHE_STORE.write().entries.clear();
        let loaded = lookup_cached_profile("wifi-home-1", "socks5").expect("cache hit");
        assert_eq!(loaded.ip_family_preference, "IPV4_ONLY");
        assert_eq!(loaded.decisions.len(), 1);

        reset_calibration_cache();
        assert!(lookup_cached_profile("wifi-home-1", "socks5").is_none());

        CFPROXY.write().cache_dir = prev_dir;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ws_probe_endpoint_plain_ws_upgrade_and_cancel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = accepted.clone();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                accepted_clone.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let key_line = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                    .unwrap_or("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==");
                let key = key_line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                let accept = crate::ws::compute_sec_websocket_accept(key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nCF-RAY: 123456-DME\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cancel = CancellationToken::new();
        let (ws, rtt) = crate::ws::ws_probe_endpoint_with_options(
            addr,
            "kws2.pclead.co.uk",
            "kws2.pclead.co.uk",
            "/apiws",
            false,
            false,
            false,
            "chrome",
            Duration::from_secs(2),
            &cancel,
        )
        .await
        .expect("plain WS upgrade succeeds");
        assert!(rtt >= 1);
        assert_eq!(ws.colo(), "DME");
        assert_eq!(accepted.load(Ordering::Relaxed), 1);

        let canceled = CancellationToken::new();
        canceled.cancel();
        let err = crate::ws::ws_probe_endpoint_with_options(
            addr,
            "kws2.pclead.co.uk",
            "kws2.pclead.co.uk",
            "/apiws",
            false,
            false,
            false,
            "chrome",
            Duration::from_secs(2),
            &canceled,
        )
        .await;
        assert!(matches!(err, Err(crate::ws::WsError::Canceled)));
    }

    #[test]
    fn on_network_generation_changed_cancels_active_calibration() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let cancel = CancellationToken::new();
        {
            let mut guard = ACTIVE_RUN.lock();
            guard.run_id = 999;
            guard.cancel = cancel.clone();
            guard.status = AutoCalibrationStatus {
                state: "running".to_string(),
                generation: 7,
                ..AutoCalibrationStatus::default()
            };
        }
        on_network_generation_changed(8);
        assert!(cancel.is_cancelled());
        let status_json = get_auto_calibration_status_json();
        assert!(status_json.contains("\"canceled\""));
        assert!(status_json.contains("network_generation_changed"));
    }

    #[test]
    fn classify_network_diagnosis_distinguishes_whitelist_offline_and_16kb_tspu() {
        let (wl_code, _) = classify_network_diagnosis(0, 2, false, -1, 0, false);
        assert_eq!(wl_code, "REGIONAL_WHITELIST");

        let (off_code, _) = classify_network_diagnosis(0, 0, false, -1, 0, false);
        assert_eq!(off_code, "OFFLINE");

        let (tspu_code, _) = classify_network_diagnosis(3, 0, true, 90, 420, false);
        assert_eq!(tspu_code, "TSPU_CDN_THROTTLED");

        let (deg_code, _) = classify_network_diagnosis(2, 0, false, 1500, 40, false);
        assert_eq!(deg_code, "DEGRADED_OR_RATE_LIMITED");

        let (ok_code, _) = classify_network_diagnosis(5, 0, false, 75, 12000, false);
        assert_eq!(ok_code, "OK");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn probe_edge_byte_payload_detects_16kb_cutoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let body = "X".repeat(16 * 1024);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: keep-alive\r\n\r\n{body}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                drop(sock);
            }
        });
        let cancel = CancellationToken::new();
        let report = crate::ws::probe_edge_byte_payload(
            addr,
            "kws2.pclead.co.uk",
            "kws2.pclead.co.uk",
            false,
            false,
            "sni_mid",
            0,
            false,
            "chrome",
            Duration::from_secs(3),
            &cancel,
        )
        .await
        .expect("partial 16KB response captured");
        assert!(report.bytes_received >= 8192);
        assert!(report.tspu_16kb_suspected);
    }

    #[test]
    fn applied_settings_snapshot_includes_all_hidden_and_socket_knobs() {
        let profile = CalibratedProfile {
            diagnosis_code: "OK".to_string(),
            tls_split_mode: "multisplit".to_string(),
            tls_split_delay_ms: 15,
            tls_record_fragment: true,
            doh_provider_used: "yandex".to_string(),
            tcp_mss: 1240,
            zombie_pool_max_age_secs: 22,
            ..CalibratedProfile::default()
        };
        let entries = build_applied_settings_snapshot(&profile);
        let keys: Vec<&str> = entries.iter().map(|e| e.key.as_str()).collect();
        for req in [
            "diagnosis",
            "ip_stack",
            "doh_resolver",
            "tls_transport",
            "dpi_fragmentation",
            "ws_http_fallback",
            "socks5_uplink",
            "media_routing",
            "tcp_and_buffers",
            "pool_and_zombie",
            "adaptive_qos_thermal",
        ] {
            assert!(keys.contains(&req), "missing applied_settings entry {req}");
        }
    }

    #[test]
    fn timed_thermal_qos_triggers_on_heat_slope_and_battery_drain() {
        use crate::config::DevicePowerTelemetry;
        let cool = DevicePowerTelemetry {
            thermal_status: 0,
            temp_tenths_c: 330,
            current_now_ma: 450,
            heat_rate_tenths_per_min: 0,
            is_charging: false,
        };
        let (q0, _, r0, _) = evaluate_timed_thermal_qos(cool, cool, 15);
        assert_eq!(q0, 0);
        assert_eq!(r0, "thermal_ok");

        // Rapid heating slope (+2.0C over 30s -> +4.0C/min while at 38.5C)
        let hot_end = DevicePowerTelemetry {
            thermal_status: 1,
            temp_tenths_c: 385,
            current_now_ma: 800,
            heat_rate_tenths_per_min: 0,
            is_charging: false,
        };
        let warm_start = DevicePowerTelemetry { temp_tenths_c: 365, ..cool };
        let (q_slope, slope, r_slope, _) = evaluate_timed_thermal_qos(warm_start, hot_end, 30);
        assert_eq!(q_slope, 2);
        assert!(slope >= 35);
        assert_eq!(r_slope, "thermal_severe");

        // High battery drain without overheating (>= 1000 mA discharge) -> Moderate QoS
        let drain_end = DevicePowerTelemetry {
            thermal_status: 0,
            temp_tenths_c: 340,
            current_now_ma: 1100,
            heat_rate_tenths_per_min: 0,
            is_charging: false,
        };
        let (q_drain, _, r_drain, _) = evaluate_timed_thermal_qos(cool, drain_end, 15);
        assert_eq!(q_drain, 1);
        assert_eq!(r_drain, "high_drain");

        // Same current while charging must NOT falsely throttle for drain
        let charging_end = DevicePowerTelemetry { is_charging: true, ..drain_end };
        let (q_chg, _, _, _) = evaluate_timed_thermal_qos(cool, charging_end, 15);
        assert_eq!(q_chg, 0);
    }

    #[test]
    fn cache_and_apply_do_not_stick_ephemeral_thermal_qos() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let _zombie_age_guard = crate::config::ZombiePoolMaxAgeTestGuard::set(0);
        let prev_profile = crate::network_profile::get_profile();
        let _mobile_guard = crate::config::MobileNetworkTestGuard::set(prev_profile.cellular);
        let prev_qos = crate::config::get_battery_qos_level();
        let prev_host_qos = crate::config::BATTERY_QOS_LEVEL.load(Ordering::Relaxed);
        let prev_pool_size =
            crate::config::MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED.load(Ordering::Relaxed);
        crate::config::reset_runtime_thermal_state();
        crate::config::set_battery_qos_level(0);

        let tmp_dir = std::env::temp_dir().join(format!(
            "mirrly_ap_qos_strip_{}",
            now_epoch_ms()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let prev_dir = {
            let mut cfg = CFPROXY.write();
            let p = cfg.cache_dir.clone();
            cfg.cache_dir = tmp_dir.to_string_lossy().to_string();
            p
        };
        CACHE_LOADED.store(false, Ordering::Release);
        reset_calibration_cache();

        let prof = CalibratedProfile {
            network_key: "lte-thermal-check".to_string(),
            local_mode: "socks5".to_string(),
            qos_level: 2,
            device_temp_tenths_c: 428,
            current_draw_ma: 1620,
            heat_rate_tenths_per_min: 28,
            adaptive_qos_trigger_reason: "thermal_severe".to_string(),
            websocket_keep_alive_seconds: 45,
            chats_ok: true,
            updated_at_ms: now_epoch_ms(),
            ..CalibratedProfile::default()
        };

        apply_calibrated_profile(&prof);
        assert_eq!(crate::config::BATTERY_QOS_LEVEL.load(Ordering::Relaxed), 0);
        assert_eq!(crate::config::get_battery_qos_level(), 0);
        assert_eq!(
            crate::network_profile::get_profile().websocket_keep_alive_seconds,
            45
        );

        save_cached_profile(prof);
        CACHE_LOADED.store(false, Ordering::Release);
        CACHE_STORE.write().entries.clear();
        let reloaded = lookup_cached_profile("lte-thermal-check", "socks5").expect("cache hit");
        assert_eq!(reloaded.qos_level, 0);
        assert_eq!(reloaded.device_temp_tenths_c, 0);
        assert_eq!(reloaded.adaptive_qos_trigger_reason, "thermal_ok");

        reset_calibration_cache();
        CFPROXY.write().cache_dir = prev_dir;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        crate::config::MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED
            .store(prev_pool_size, Ordering::Relaxed);
        crate::network_profile::apply_profile(prev_profile);
        crate::config::set_battery_qos_level(prev_host_qos);
        assert_eq!(crate::config::get_battery_qos_level(), prev_qos);
    }

    #[test]
    fn runtime_stall_16kb_hardens_dpi_and_disables_optimistic_socks5() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let prev_enabled = is_auto_pilot_enabled();
        let prev_tls = crate::ws::is_tls_enabled();
        let prev_split = crate::ws::is_tls_client_hello_split_enabled();
        let prev_split_all = crate::config::is_tls_split_all_domains_enabled();
        let prev_frag = crate::config::is_tls_record_fragment_enabled();
        let prev_pad = crate::ws::is_tls_record_padding_enabled();
        let prev_opt = crate::config::SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed);
        let prev_active = ACTIVE_RUN.lock().status.applied_profile.clone();

        set_auto_pilot_enabled(true);
        crate::ws::set_tls_enabled(false);
        crate::ws::set_tls_client_hello_split_enabled(false);
        crate::config::set_tls_split_all_domains_enabled(false);
        crate::config::set_tls_record_fragment_enabled(false);
        crate::ws::set_tls_record_padding_enabled(false);
        crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(true, Ordering::Relaxed);
        ACTIVE_RUN.lock().status.applied_profile = Some(CalibratedProfile::default());
        STALL_16KB_TRACKER.lock().consecutive_drops = 0;

        record_runtime_stall(16 * 1024);
        assert!(crate::config::SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed));

        record_runtime_stall(16 * 1024);
        assert!(crate::ws::is_tls_enabled());
        assert!(crate::ws::is_tls_client_hello_split_enabled());
        assert!(crate::config::is_tls_split_all_domains_enabled());
        assert!(crate::config::is_tls_record_fragment_enabled());
        assert!(crate::ws::is_tls_record_padding_enabled());
        assert!(!crate::config::SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed));

        let (_, diag, tspu) = get_live_diagnosis_snapshot();
        assert_eq!(diag, "TSPU_CDN_THROTTLED");
        assert!(tspu);

        ACTIVE_RUN.lock().status.applied_profile = prev_active;
        crate::ws::set_tls_enabled(prev_tls);
        crate::ws::set_tls_client_hello_split_enabled(prev_split);
        crate::config::set_tls_split_all_domains_enabled(prev_split_all);
        crate::config::set_tls_record_fragment_enabled(prev_frag);
        crate::ws::set_tls_record_padding_enabled(prev_pad);
        crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(prev_opt, Ordering::Relaxed);
        set_auto_pilot_enabled(prev_enabled);
    }

    #[test]
    fn autopilot_three_modes_and_emergency_rescue_semantics() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let prev_mode = get_auto_pilot_mode();
        let prev_tls = crate::ws::is_tls_enabled();
        let prev_split = crate::ws::is_tls_client_hello_split_enabled();
        let prev_split_all = crate::config::is_tls_split_all_domains_enabled();
        let prev_split_mode = crate::config::get_tls_split_mode_str();
        let prev_split_delay = crate::config::get_tls_split_delay_ms();
        let prev_frag = crate::config::is_tls_record_fragment_enabled();
        let prev_pad = crate::ws::is_tls_record_padding_enabled();
        let prev_opt = crate::config::SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed);
        let prev_http_fb = crate::config::is_ws_http_fallback_enabled();
        let prev_stripe = crate::config::is_media_cdn_stripe_enabled();
        let prev_safe_hs = crate::config::is_socks5_safe_media_handshake_enabled();
        let prev_gw = crate::config::get_media_gateway_mode();

        // 1. Mode OFF: strictly never mutates settings even on 16KB stalls or hard failures.
        set_auto_pilot_mode(AUTOPILOT_MODE_OFF);
        assert_eq!(get_auto_pilot_mode(), AUTOPILOT_MODE_OFF);
        assert!(!is_auto_pilot_enabled());
        crate::ws::set_tls_client_hello_split_enabled(false);
        crate::config::set_tls_split_all_domains_enabled(false);
        crate::config::set_ws_http_fallback_enabled(false);
        crate::config::set_media_cdn_stripe_enabled(false);
        crate::config::set_socks5_safe_media_handshake_enabled(false);
        crate::config::set_media_gateway_mode(crate::config::MEDIA_GATEWAY_DEFAULT);
        {
            let mut ph = PLANE_HEALTH.lock();
            reset_plane_health_for_handover(&mut ph);
            ph.snapshot.network_online = true;
        }
        for _ in 0..4 {
            record_plane_outcome_at(2, false, false, 0, 100_000);
            record_runtime_stall(16 * 1024);
        }
        assert!(!crate::ws::is_tls_client_hello_split_enabled());
        assert!(!crate::config::is_ws_http_fallback_enabled());
        assert!(!get_live_autopilot_telemetry().emergency_rescue_applied);

        // 2. Mode EMERGENCY_RESCUE: leaves healthy sessions untouched, rescues startup AND mid-session outages.
        crate::ws::set_tls_enabled(false);
        set_auto_pilot_mode(AUTOPILOT_MODE_EMERGENCY_RESCUE);
        assert_eq!(get_auto_pilot_mode(), AUTOPILOT_MODE_EMERGENCY_RESCUE);
        assert!(!is_auto_pilot_enabled());

        record_plane_outcome_at(2, false, true, 128, 100_000);
        assert!(!crate::config::is_ws_http_fallback_enabled());
        assert!(!get_live_autopilot_telemetry().emergency_rescue_applied);

        // Simulate hard Media outage (3 fails without prior media success on this gen) -> Stage 1
        {
            let mut ph = PLANE_HEALTH.lock();
            ph.media_seen_success = false;
            ph.emergency_rescue_stage_media = 0;
            ph.snapshot.media_consecutive_fails = 0;
            ph.snapshot.network_online = true;
        }
        for _ in 0..3 {
            record_plane_outcome_at(4, true, false, 0, 105_000);
        }

        let snap = get_live_autopilot_telemetry();
        assert!(snap.emergency_rescue_applied);
        assert!(!snap.emergency_rescue_recovered);
        assert_eq!(snap.emergency_rescue_reason, "media_outage_rescue");
        assert!(crate::config::is_media_cdn_stripe_enabled());
        assert!(crate::config::is_socks5_safe_media_handshake_enabled());
        assert!(crate::config::is_ws_http_fallback_enabled());
        assert!(crate::ws::is_tls_enabled());
        assert!(crate::ws::is_tls_client_hello_split_enabled());
        assert!(snap.emergency_rescue_actions.iter().any(|a| a == "tls_enabled=true"));
        assert_eq!(
            crate::config::get_media_gateway_mode(),
            crate::config::MEDIA_GATEWAY_FLOWSEAL_220
        );

        // Once media traffic recovers with >0 bytes, emergency_rescue_recovered flips true.
        record_plane_outcome_at(4, true, true, 2048, 110_000);
        assert!(get_live_autopilot_telemetry().emergency_rescue_recovered);

        // Mid-session Chat outage after prior success at t=100_000: 5 fails at t=120_000 (>= 15s gap) -> Stage 1
        crate::ws::set_tls_enabled(false);
        crate::ws::set_tls_client_hello_split_enabled(false);
        for _ in 0..5 {
            record_plane_outcome_at(2, false, false, 0, 120_000);
        }
        let snap2 = get_live_autopilot_telemetry();
        assert!(snap2.emergency_rescue_applied);
        assert!(!snap2.emergency_rescue_recovered);
        assert_eq!(snap2.emergency_rescue_reason, "chat_outage_rescue");
        assert!(crate::ws::is_tls_enabled());
        assert!(crate::ws::is_tls_client_hello_split_enabled());

        // Stage 2 escalation after >= 20s + 3 more failures, then capped cleanly at Stage 2.
        crate::config::set_tls_split_mode_str("sni_mid");
        crate::config::set_tls_record_fragment_enabled(false);
        crate::ws::set_tls_record_padding_enabled(false);
        for _ in 0..3 {
            record_plane_outcome_at(2, false, false, 0, 145_000);
        }
        let snap3 = get_live_autopilot_telemetry();
        assert_eq!(snap3.emergency_rescue_reason, "chat_outage_rescue_stage2");
        assert_eq!(crate::config::get_tls_split_mode_str(), "multisplit");
        assert!(crate::config::is_tls_record_fragment_enabled());
        assert!(crate::ws::is_tls_record_padding_enabled());
        assert!(!crate::config::SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed));

        // Further failures must NOT exceed Stage 2 on the same plane.
        {
            let ph = PLANE_HEALTH.lock();
            assert_eq!(ph.emergency_rescue_stage_chat, 2);
        }

        // Restore prior state cleanly
        {
            let mut ph = PLANE_HEALTH.lock();
            reset_plane_health_for_handover(&mut ph);
        }
        crate::ws::set_tls_enabled(prev_tls);
        crate::ws::set_tls_client_hello_split_enabled(prev_split);
        crate::config::set_tls_split_all_domains_enabled(prev_split_all);
        crate::config::set_tls_split_mode_str(prev_split_mode);
        crate::config::set_tls_split_delay_ms(prev_split_delay);
        crate::config::set_tls_record_fragment_enabled(prev_frag);
        crate::ws::set_tls_record_padding_enabled(prev_pad);
        crate::config::SOCKS5_OPTIMISTIC_RESPONSE.store(prev_opt, Ordering::Relaxed);
        crate::config::set_ws_http_fallback_enabled(prev_http_fb);
        crate::config::set_media_cdn_stripe_enabled(prev_stripe);
        crate::config::set_socks5_safe_media_handshake_enabled(prev_safe_hs);
        crate::config::set_media_gateway_mode(prev_gw);
        set_auto_pilot_mode(prev_mode);
    }

    #[test]
    fn full_auto_runtime_escalation_respects_three_round_cap_across_pipeline() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let prev_mode = get_auto_pilot_mode();
        let prev_active = ACTIVE_RUN.lock().status.clone();

        set_auto_pilot_mode(AUTOPILOT_MODE_FULL_AUTO);
        {
            let mut ph = PLANE_HEALTH.lock();
            reset_plane_health_for_handover(&mut ph);
            ph.generation = crate::generation_guard::current_network();
            ph.snapshot.network_online = true;
            ph.snapshot.route_fingerprint = "v4:192.168.1.10|v6:".to_string();
        }

        // Trigger 1 at t=10_000 (initial attempt when last_escalation_ms == 0).
        // Outside Tokio runtime, start_auto_calibration cannot spawn, so recalibration_in_flight clears;
        // runtime_escalation_attempts stays incremented (never reset by pipeline finish).
        for _ in 0..3 {
            record_plane_outcome_at(2, false, false, 0, 10_000);
        }
        assert_eq!(PLANE_HEALTH.lock().snapshot.runtime_escalation_attempts, 1);
        assert!(!PLANE_HEALTH.lock().recalibration_in_flight);

        // Cooldown guard: attempt 2 requires 45_000ms after attempt 1 (blocked at t=30_000).
        for _ in 0..3 {
            record_plane_outcome_at(2, false, false, 0, 30_000);
        }
        assert_eq!(PLANE_HEALTH.lock().snapshot.runtime_escalation_attempts, 1);

        // Simulate pipeline finishing with pipeline_escalation_round=1: must NOT clear runtime_escalation_attempts!
        {
            let mut ph = PLANE_HEALTH.lock();
            ph.snapshot.pipeline_escalation_round = 1;
            ph.snapshot.escalation_round = ph.snapshot.runtime_escalation_attempts.max(1);
        }

        // Attempt 2 at t=60_000 (>= 45s cooldown)
        for _ in 0..3 {
            record_plane_outcome_at(4, true, false, 0, 60_000);
        }
        assert_eq!(PLANE_HEALTH.lock().snapshot.runtime_escalation_attempts, 2);

        // Attempt 3 at t=190_000 (>= 120s cooldown)
        for _ in 0..3 {
            record_plane_outcome_at(2, false, false, 0, 190_000);
        }
        assert_eq!(PLANE_HEALTH.lock().snapshot.runtime_escalation_attempts, 3);

        // Attempt 4 at t=500_000 MUST be blocked by hard cap of 3 attempts per generation.
        for _ in 0..5 {
            record_plane_outcome_at(2, false, false, 0, 500_000);
        }
        assert_eq!(PLANE_HEALTH.lock().snapshot.runtime_escalation_attempts, 3);

        {
            let mut ph = PLANE_HEALTH.lock();
            reset_plane_health_for_handover(&mut ph);
        }
        ACTIVE_RUN.lock().status = prev_active;
        set_auto_pilot_mode(prev_mode);
    }

    #[test]
    fn native_route_transition_handles_offline_recovery_and_handover() {
        let mut ph = PlaneHealthState {
            generation: 1,
            last_online_fingerprint: String::new(),
            last_host_network_key: String::new(),
            chats_seen_success: true,
            media_seen_success: false,
            last_chat_success_ms: 1000,
            last_media_success_ms: 0,
            emergency_rescue_stage_chat: 1,
            emergency_rescue_stage_media: 0,
            last_emergency_rescue_ms: 1000,
            chats_alive_dcs: HashSet::from([2]),
            media_alive_dcs: HashSet::new(),
            recalibration_in_flight: false,
            snapshot: PlaneHealthSnapshot {
                network_online: true,
                route_fingerprint: String::new(),
                chats_consecutive_fails: 2,
                runtime_escalation_attempts: 2,
                ..PlaneHealthSnapshot::default()
            },
        };

        assert_eq!(
            evaluate_route_transition(&mut ph, true, "v4:192.168.1.5|v6:"),
            RouteTransitionAction::InitialRecorded
        );
        assert_eq!(
            evaluate_route_transition(&mut ph, true, "v4:192.168.1.5|v6:"),
            RouteTransitionAction::None
        );

        // Drop offline: preserve last_online_fingerprint while marking route offline.
        assert_eq!(
            evaluate_route_transition(&mut ph, false, "offline"),
            RouteTransitionAction::WentOffline
        );
        assert!(!ph.snapshot.network_online);
        assert_eq!(ph.last_online_fingerprint, "v4:192.168.1.5|v6:");

        // Recover on same Wi-Fi IP: RecoveredSameRoute without wiping generation.
        assert_eq!(
            evaluate_route_transition(&mut ph, true, "v4:192.168.1.5|v6:"),
            RouteTransitionAction::RecoveredSameRoute
        );
        assert!(ph.snapshot.network_online);

        // Drop offline again and come back on Cellular IP -> Handover(after_offline=true) + budget reset!
        assert_eq!(
            evaluate_route_transition(&mut ph, false, "offline"),
            RouteTransitionAction::WentOffline
        );
        assert_eq!(
            evaluate_route_transition(&mut ph, true, "v4:10.0.0.2|v6:fe80::1"),
            RouteTransitionAction::Handover {
                prev_fp: "v4:192.168.1.5|v6:".to_string(),
                after_offline: true,
            }
        );
        assert_eq!(ph.snapshot.runtime_escalation_attempts, 0);
        assert_eq!(ph.emergency_rescue_stage_chat, 0);

        // Direct Wi-Fi <-> Cellular handover while staying online -> Handover(after_offline=false).
        assert_eq!(
            evaluate_route_transition(&mut ph, true, "v4:192.168.1.99|v6:"),
            RouteTransitionAction::Handover {
                prev_fp: "v4:10.0.0.2|v6:fe80::1".to_string(),
                after_offline: false,
            }
        );
    }

    #[test]
    fn route_fingerprint_probe_completes_without_panic() {
        let (online, fp) = probe_os_route_fingerprint();
        if online {
            assert!(fp.contains("v4:") || fp.contains("v6:"));
        } else {
            assert_eq!(fp, "offline");
        }
    }

    #[test]
    fn cache_evicts_legacy_partial_and_unverified_profiles_and_clears_sticky_congested() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let tmp_dir = std::env::temp_dir().join(format!(
            "mirrly_ap_evict_test_{}",
            now_epoch_ms()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let prev_dir = {
            let mut cfg = CFPROXY.write();
            let p = cfg.cache_dir.clone();
            cfg.cache_dir = tmp_dir.to_string_lossy().to_string();
            p
        };
        CACHE_LOADED.store(false, Ordering::Release);
        reset_calibration_cache();

        // Legacy v2 cache entry must be evicted automatically.
        let legacy = CalibratedProfile {
            schema_version: 2,
            network_key: "wifi-legacy".to_string(),
            local_mode: "socks5".to_string(),
            chats_ok: true,
            updated_at_ms: now_epoch_ms(),
            ..CalibratedProfile::default()
        };
        save_cached_profile(legacy);
        assert!(lookup_cached_profile("wifi-legacy", "socks5").is_none());

        // Partial timeout entry must be evicted.
        let partial = CalibratedProfile {
            schema_version: 3,
            network_key: "wifi-partial".to_string(),
            local_mode: "socks5".to_string(),
            chats_ok: true,
            partial_timeout: true,
            updated_at_ms: now_epoch_ms(),
            ..CalibratedProfile::default()
        };
        save_cached_profile(partial);
        assert!(lookup_cached_profile("wifi-partial", "socks5").is_none());

        // Zero-alive fallback entry (e.g. HTTP/80 during transient drop) must be evicted.
        let unverified = CalibratedProfile {
            schema_version: 3,
            network_key: "wifi-dead".to_string(),
            local_mode: "socks5".to_string(),
            chats_ok: false,
            media_ok: false,
            updated_at_ms: now_epoch_ms(),
            ..CalibratedProfile::default()
        };
        save_cached_profile(unverified);
        assert!(lookup_cached_profile("wifi-dead", "socks5").is_none());

        // Healthy Wi-Fi profile clears any previously sticky congested=true flag.
        let mut sticky = crate::network_profile::get_profile();
        sticky.cellular = false;
        sticky.wifi = true;
        sticky.transport = "WIFI".to_string();
        sticky.congested = true;
        crate::network_profile::apply_profile(sticky);
        crate::config::MOBILE_NETWORK.store(false, Ordering::Relaxed);

        let clean_wifi = CalibratedProfile {
            schema_version: 3,
            network_key: "wifi-clean".to_string(),
            local_mode: "socks5".to_string(),
            chats_ok: true,
            cellular_profile: false,
            tspu_16kb_detected: false,
            goodput_kbps: 12_000,
            updated_at_ms: now_epoch_ms(),
            ..CalibratedProfile::default()
        };
        apply_calibrated_profile(&clean_wifi);
        assert!(!crate::network_profile::get_profile().congested);

        reset_calibration_cache();
        CFPROXY.write().cache_dir = prev_dir;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn route_fp_is_v4_only_detects_missing_ipv6_route() {
        assert!(route_fp_is_v4_only("v4:10.1.2.3|v6:"));
        assert!(!route_fp_is_v4_only("v4:10.1.2.3|v6:2001:db8::1"));
        assert!(!route_fp_is_v4_only("v4:|v6:2001:db8::1"));
        assert!(!route_fp_is_v4_only("offline"));
    }

    #[test]
    fn generation_change_clears_stale_profile_and_drops_stale_failures() {
        let _lock = AUTOPILOT_TEST_LOCK.lock();
        let prev_mode = get_auto_pilot_mode();
        let prev_active = ACTIVE_RUN.lock().status.clone();
        let cur_gen = crate::generation_guard::current_network();

        set_auto_pilot_mode(AUTOPILOT_MODE_EMERGENCY_RESCUE);
        {
            let mut ph = PLANE_HEALTH.lock();
            reset_plane_health_for_handover(&mut ph);
            ph.generation = cur_gen;
            ph.snapshot.network_online = true;
        }
        // Stale pre-handover failure MUST be ignored on the current generation.
        for _ in 0..5 {
            record_plane_outcome_for_gen(cur_gen.saturating_sub(1), 2, false, false, 0);
        }
        assert_eq!(PLANE_HEALTH.lock().snapshot.chats_consecutive_fails, 0);

        {
            let mut guard = ACTIVE_RUN.lock();
            guard.status.generation = cur_gen;
            guard.status.state = "timed_out_partial_started".to_string();
            guard.status.staged_profile_ready = true;
            guard.status.applied_profile = Some(CalibratedProfile {
                diagnosis_code: "OFFLINE".to_string(),
                ..CalibratedProfile::default()
            });
        }
        let next_gen = cur_gen.saturating_add(1);
        on_network_generation_changed(next_gen);
        {
            let guard = ACTIVE_RUN.lock();
            assert_eq!(guard.status.generation, next_gen);
            assert_eq!(guard.status.state, "idle");
            assert!(guard.status.applied_profile.is_none());
            assert!(!guard.status.staged_profile_ready);
        }

        // Restore active run and plane health cleanly
        {
            let mut ph = PLANE_HEALTH.lock();
            ph.generation = cur_gen;
            reset_plane_health_for_handover(&mut ph);
        }
        ACTIVE_RUN.lock().status = prev_active;
        set_auto_pilot_mode(prev_mode);
    }

    #[test]
    fn probe_budget_reserves_triage_tail() {
        assert_eq!(compute_probe_budget_ms(45_000), 39_000);
        assert_eq!(compute_probe_budget_ms(14_000), 8_000);
        assert_eq!(compute_probe_budget_ms(10_000), 8_000);
    }
}
