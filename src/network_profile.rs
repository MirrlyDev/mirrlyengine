use crate::config::{MOBILE_NETWORK, POWER_SAVE_MODE, SCREEN_ON, SCREEN_WAKE_NOTIFY};
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// Lock-free mirror of `NetworkProfile::is_offline()` for zero-overhead hot-path checks.
pub static NETWORK_OFFLINE: AtomicBool = AtomicBool::new(false);
pub static NETWORK_CONSTRAINED: AtomicBool = AtomicBool::new(cfg!(target_os = "android"));
pub static NETWORK_CELLULAR: AtomicBool = AtomicBool::new(cfg!(target_os = "android"));
pub static NETWORK_CONGESTED: AtomicBool = AtomicBool::new(false);
pub static WEBSOCKET_KEEP_ALIVE_SECS: AtomicU64 = AtomicU64::new(60);
pub static HAPPY_EYEBALLS_DELAY_MS: AtomicU64 = AtomicU64::new(0);
pub static SLI_SMOOTHED_RTT_MS: AtomicI64 = AtomicI64::new(-1);
pub static SLI_JITTER_MS: AtomicU64 = AtomicU64::new(0);
pub static SLI_DOWNSTREAM_BPS: AtomicU64 = AtomicU64::new(0);
pub static ESTIMATED_DOWN_KBPS: AtomicU32 = AtomicU32::new(0);
pub static IP_FAMILY_PREF_CODE: AtomicU8 = AtomicU8::new(0);
pub static CURRENT_NETWORK_GEN: AtomicU64 = AtomicU64::new(1);

const IP_FAMILY_DUAL_STACK: u8 = 0;
const IP_FAMILY_IPV4_ONLY: u8 = 1;
const IP_FAMILY_IPV6_FIRST: u8 = 2;

#[inline]
fn encode_ip_family(pref: &str) -> u8 {
    match pref {
        "IPV4_ONLY" => IP_FAMILY_IPV4_ONLY,
        "IPV6_FIRST" => IP_FAMILY_IPV6_FIRST,
        _ => IP_FAMILY_DUAL_STACK,
    }
}

#[inline]
pub fn is_network_offline() -> bool {
    NETWORK_OFFLINE.load(Ordering::Acquire)
}

#[inline]
pub fn is_constrained_fast() -> bool {
    NETWORK_CONSTRAINED.load(Ordering::Relaxed) || MOBILE_NETWORK.load(Ordering::Relaxed)
}

#[inline]
pub fn is_cellular_fast() -> bool {
    NETWORK_CELLULAR.load(Ordering::Relaxed)
}

#[inline]
pub fn is_congested_fast() -> bool {
    NETWORK_CONGESTED.load(Ordering::Relaxed)
}

#[inline]
pub fn websocket_keep_alive_secs_fast() -> u64 {
    WEBSOCKET_KEEP_ALIVE_SECS.load(Ordering::Relaxed)
}

#[inline]
pub fn happy_eyeballs_delay_ms_fast() -> u64 {
    HAPPY_EYEBALLS_DELAY_MS.load(Ordering::Relaxed)
}

#[inline]
pub fn sli_metrics_fast() -> (i64, u64, u64, u32) {
    (
        SLI_SMOOTHED_RTT_MS.load(Ordering::Relaxed),
        SLI_JITTER_MS.load(Ordering::Relaxed),
        SLI_DOWNSTREAM_BPS.load(Ordering::Relaxed),
        ESTIMATED_DOWN_KBPS.load(Ordering::Relaxed),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportSli {
    pub measured_at_ms: u64,
    pub smoothed_rtt_ms: i64,
    pub jitter_ms: u64,
    pub success_rate_percent: u8,
    pub downstream_bps: u64,
    pub upstream_bps: u64,
    pub bufferbloat_ms: u64,
}

impl Default for TransportSli {
    fn default() -> Self {
        Self {
            measured_at_ms: 0,
            smoothed_rtt_ms: -1,
            jitter_ms: 0,
            success_rate_percent: 100,
            downstream_bps: 0,
            upstream_bps: 0,
            bufferbloat_ms: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkProfile {
    pub schema_version: u32,
    pub generation: u64,
    pub validated: bool,
    pub suspended: bool,
    pub metered: bool,
    pub roaming: bool,
    pub congested: bool,
    pub transport: String,
    pub cellular: bool,
    pub wifi: bool,
    pub estimated_down_kbps: u32,
    pub estimated_up_kbps: u32,
    pub screen_on: bool,
    pub power_save_mode: bool,
    pub power_mode: String,
    pub transport_sli: TransportSli,
    /// Committed by the Kotlin FSM together with socket options; 0 is legacy mode.
    pub happy_eyeballs_delay_ms: u64,
    /// DUAL_STACK, IPV4_ONLY, or IPV6_FIRST. Committed by the advanced UI.
    pub ip_family_preference: String,
    /// Explicit WebSocket idle interval, in seconds. Zero is legacy adaptive mode.
    pub websocket_keep_alive_seconds: u64,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self {
            schema_version: 1,
            generation: 1,
            validated: true,
            suspended: false,
            metered: cfg!(target_os = "android"),
            roaming: false,
            congested: false,
            transport: crate::platform::default_transport().to_string(),
            cellular: cfg!(target_os = "android"),
            wifi: false,
            estimated_down_kbps: 0,
            estimated_up_kbps: 0,
            screen_on: true,
            power_save_mode: false,
            power_mode: "ACTIVE".to_string(),
            transport_sli: TransportSli::default(),
            happy_eyeballs_delay_ms: 0,
            ip_family_preference: crate::platform::default_ip_family_preference().to_string(),
            websocket_keep_alive_seconds: 60,
        }
    }
}

impl NetworkProfile {
    #[inline]
    pub fn is_offline(&self) -> bool {
        self.suspended || !self.validated || self.transport.eq_ignore_ascii_case("NONE")
    }

    pub fn is_constrained(&self) -> bool {
        self.cellular || self.metered
    }

    /// Measurements are telemetry, not a new routing policy. Invalidating in-flight
    /// work for every SLI/bandwidth sample starves probes and background scans.
    fn invalidates_background_results(&self, previous: &Self) -> bool {
        self.generation != previous.generation
            || self.validated != previous.validated
            || self.suspended != previous.suspended
            || self.transport != previous.transport
            || self.metered != previous.metered
            || self.roaming != previous.roaming
            || self.power_mode != previous.power_mode
            || self.happy_eyeballs_delay_ms != previous.happy_eyeballs_delay_ms
            || self.ip_family_preference != previous.ip_family_preference
            || self.websocket_keep_alive_seconds != previous.websocket_keep_alive_seconds
    }

    fn normalized(mut self) -> Self {
        self.schema_version = 1;
        self.generation = self.generation.max(1);
        self.transport = self.transport.trim().to_ascii_uppercase();
        if self.cellular {
            self.transport = "CELLULAR".to_string();
        } else if self.wifi {
            self.transport = "WIFI".to_string();
        }
        match self.transport.as_str() {
            "CELLULAR" => {
                self.cellular = true;
                self.wifi = false;
            }
            "WIFI" => {
                self.cellular = false;
                self.wifi = true;
            }
            "NONE" | "ETHERNET" | "VPN" | "OTHER" => {
                self.cellular = false;
                self.wifi = false;
            }
            _ => {
                self.transport = "OTHER".to_string();
                self.cellular = false;
                self.wifi = false;
            }
        }
        self.transport_sli.success_rate_percent = self.transport_sli.success_rate_percent.min(100);
        self.power_mode = if self.power_save_mode {
            "POWER_SAVE".to_string()
        } else if !self.screen_on {
            "SCREEN_OFF".to_string()
        } else {
            "ACTIVE".to_string()
        };
        self.ip_family_preference = match self.ip_family_preference.trim().to_ascii_uppercase().as_str() {
            "IPV4_ONLY" => "IPV4_ONLY".to_string(),
            "IPV6_FIRST" => "IPV6_FIRST".to_string(),
            _ => "DUAL_STACK".to_string(),
        };
        if self.websocket_keep_alive_seconds > 0 {
            self.websocket_keep_alive_seconds = self.websocket_keep_alive_seconds.clamp(15, 120);
        }
        self
    }
}

static EFFECTIVE_NETWORK_PROFILE: Lazy<RwLock<NetworkProfile>> =
    Lazy::new(|| RwLock::new(NetworkProfile::default()));

pub fn apply_profile(profile: NetworkProfile) -> NetworkProfile {
    let effective = profile.normalized();
    let mut generation_changed_to: Option<u64> = None;
    let applied = crate::generation_guard::change_profile(effective.generation, || {
        let (
            previous_generation,
            previous_screen_on,
            previous_power_save,
            was_offline,
            changed,
            policy_changed,
        ) = {
            let mut guard = EFFECTIVE_NETWORK_PROFILE.write();
            let previous_generation = guard.generation;
            let previous_screen_on = guard.screen_on;
            let previous_power_save = guard.power_save_mode;
            let was_offline = guard.is_offline();
            let changed = *guard != effective;
            let policy_changed = effective.invalidates_background_results(&guard);
            if changed {
                *guard = effective.clone();
            }
            (
                previous_generation,
                previous_screen_on,
                previous_power_save,
                was_offline,
                changed,
                policy_changed,
            )
        };

        let now_offline = effective.is_offline();
        NETWORK_OFFLINE.store(now_offline, Ordering::Release);
        NETWORK_CONSTRAINED.store(effective.is_constrained(), Ordering::Relaxed);
        NETWORK_CELLULAR.store(effective.cellular, Ordering::Relaxed);
        NETWORK_CONGESTED.store(effective.congested, Ordering::Relaxed);
        WEBSOCKET_KEEP_ALIVE_SECS.store(effective.websocket_keep_alive_seconds, Ordering::Relaxed);
        HAPPY_EYEBALLS_DELAY_MS.store(effective.happy_eyeballs_delay_ms, Ordering::Relaxed);
        SLI_SMOOTHED_RTT_MS.store(effective.transport_sli.smoothed_rtt_ms, Ordering::Relaxed);
        SLI_JITTER_MS.store(effective.transport_sli.jitter_ms, Ordering::Relaxed);
        SLI_DOWNSTREAM_BPS.store(effective.transport_sli.downstream_bps, Ordering::Relaxed);
        ESTIMATED_DOWN_KBPS.store(effective.estimated_down_kbps, Ordering::Relaxed);
        IP_FAMILY_PREF_CODE.store(encode_ip_family(&effective.ip_family_preference), Ordering::Relaxed);
        CURRENT_NETWORK_GEN.store(effective.generation, Ordering::Release);

        if changed {
            MOBILE_NETWORK.store(effective.cellular || effective.metered, Ordering::Relaxed);
            SCREEN_ON.store(effective.screen_on, Ordering::Relaxed);
            POWER_SAVE_MODE.store(effective.power_save_mode, Ordering::Relaxed);
            if was_offline && !now_offline {
                crate::config::NETWORK_ONLINE_NOTIFY.notify_waiters();
            }
            if !previous_screen_on && effective.screen_on {
                SCREEN_WAKE_NOTIFY.notify_waiters();
            }
            if previous_screen_on != effective.screen_on
                || previous_power_save != effective.power_save_mode
            {
                crate::config::POWER_STATE_NOTIFY.notify_waiters();
            }
            if effective.generation != previous_generation {
                crate::budget::DIAL_BUDGET.notify_generation_change(effective.generation);
                crate::balancer::BALANCER.write().notify_generation_change(effective.generation);
                generation_changed_to = Some(effective.generation);
            }
        }
        (effective, policy_changed)
    })
    .unwrap_or_else(get_profile);
    if let Some(new_gen) = generation_changed_to {
        crate::autopilot::on_network_generation_changed(new_gen);
    }
    applied
}

pub fn set_profile_json(json: &str) -> Result<NetworkProfile, String> {
    let parsed: NetworkProfile =
        serde_json::from_str(json).map_err(|error| format!("invalid network profile: {error}"))?;
    Ok(apply_profile(parsed))
}

pub fn get_profile() -> NetworkProfile {
    EFFECTIVE_NETWORK_PROFILE.read().clone()
}

#[inline]
pub fn current_generation() -> u64 {
    CURRENT_NETWORK_GEN.load(Ordering::Acquire)
}

/// Filters every outbound resolver result at the engine boundary. This applies
/// equally to MTProto, SOCKS5 Worker WSS and VPN dial paths.
pub fn filter_ip_family(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    match IP_FAMILY_PREF_CODE.load(Ordering::Relaxed) {
        IP_FAMILY_IPV4_ONLY => ips.into_iter().filter(|ip| ip.is_ipv4()).collect(),
        IP_FAMILY_IPV6_FIRST => {
            let mut v6 = Vec::new();
            let mut v4 = Vec::new();
            for ip in ips {
                if ip.is_ipv6() { v6.push(ip) } else { v4.push(ip) }
            }
            v6.extend(v4);
            v6
        }
        _ => ips,
    }
}

pub fn get_profile_json() -> String {
    serde_json::to_string(&get_profile()).unwrap_or_else(|_| "{}".to_string())
}

pub fn update_generation(generation: u64) {
    if generation == 0 {
        return;
    }
    let mut profile = get_profile();
    profile.generation = generation;
    apply_profile(profile);
}

pub fn update_legacy_transport(is_mobile: bool) {
    let mut profile = get_profile();
    profile.generation = profile.generation.max(crate::generation_guard::current_network());
    profile.cellular = is_mobile;
    profile.wifi = !is_mobile;
    profile.transport = if is_mobile { "CELLULAR" } else { "WIFI" }.to_string();
    apply_profile(profile);
}

/// Updates `screen_on` and `power_save_mode` without altering transport or generation.
/// Returns `true` if `screen_on` transitioned from `false` to `true`.
pub fn update_runtime_power(screen_on: bool, power_save_mode: bool) -> bool {
    let mut profile = get_profile();
    profile.generation = profile.generation.max(crate::generation_guard::current_network());
    let woke_up = !profile.screen_on && screen_on;
    if profile.screen_on == screen_on && profile.power_save_mode == power_save_mode {
        SCREEN_ON.store(screen_on, Ordering::Relaxed);
        POWER_SAVE_MODE.store(power_save_mode, Ordering::Relaxed);
        return false;
    }
    profile.screen_on = screen_on;
    profile.power_save_mode = power_save_mode;
    apply_profile(profile);
    woke_up
}

/// Marks `screen_on = true` when `OnScreenWakeup()` is invoked directly by a host.
pub fn ensure_screen_on() {
    let mut profile = get_profile();
    profile.generation = profile.generation.max(crate::generation_guard::current_network());
    if !profile.screen_on {
        profile.screen_on = true;
        apply_profile(profile);
    } else {
        SCREEN_ON.store(true, Ordering::Relaxed);
    }
}

/// Applies host network state changes (e.g. JNI `nativeOnNetworkStateChanged`), advancing
/// generation only when the active transport actually changes and avoiding redundant warmups.
/// Returns `(effective_generation, transport_changed_and_online)`.
pub fn update_host_network_state(connected: bool, is_wifi: bool, is_cellular: bool) -> (u64, bool) {
    let mut profile = get_profile();
    profile.generation = profile.generation.max(crate::generation_guard::current_network());
    let new_transport = if !connected {
        "NONE"
    } else if is_cellular {
        "CELLULAR"
    } else if is_wifi {
        "WIFI"
    } else {
        "OTHER"
    };

    let was_online = profile.validated && !profile.suspended && profile.transport != "NONE";
    let transport_changed = (was_online != connected) || (profile.transport != new_transport);

    if connected && transport_changed && profile.transport != new_transport {
        // Advance generation only when transitioning from a previously committed active transport
        // (or recovering from offline NONE) so stale half-open sockets on the old interface abort.
        if was_online || profile.transport == "NONE" {
            profile.generation = profile.generation.saturating_add(1);
        }
    }

    profile.validated = connected;
    profile.suspended = !connected;
    profile.cellular = connected && is_cellular;
    profile.wifi = connected && is_wifi && !is_cellular;
    profile.metered = connected && is_cellular;
    profile.transport = new_transport.to_string();

    let applied = apply_profile(profile);
    (applied.generation, connected && transport_changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_json_round_trip_preserves_every_dimension() {
        let profile = NetworkProfile {
            generation: 7,
            validated: true,
            suspended: false,
            metered: true,
            roaming: true,
            congested: true,
            transport: "CELLULAR".to_string(),
            cellular: true,
            estimated_down_kbps: 50_000,
            estimated_up_kbps: 12_000,
            screen_on: false,
            power_save_mode: true,
            transport_sli: TransportSli {
                measured_at_ms: 123,
                smoothed_rtt_ms: 88,
                jitter_ms: 14,
                success_rate_percent: 93,
                downstream_bps: 2_000_000,
                upstream_bps: 300_000,
                bufferbloat_ms: 31,
            },
            ..NetworkProfile::default()
        }
        .normalized();

        let json = serde_json::to_string(&profile).unwrap();
        let decoded: NetworkProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, profile);
    }

    #[test]
    fn changing_power_field_preserves_transport_and_sli() {
        let original = NetworkProfile {
            generation: 9,
            validated: true,
            transport: "WIFI".to_string(),
            wifi: true,
            estimated_down_kbps: 90_000,
            transport_sli: TransportSli {
                smoothed_rtt_ms: 42,
                jitter_ms: 6,
                ..TransportSli::default()
            },
            ..NetworkProfile::default()
        }
        .normalized();
        let updated = NetworkProfile {
            screen_on: false,
            ..original.clone()
        }
        .normalized();

        assert_eq!(updated.generation, original.generation);
        assert_eq!(updated.transport, original.transport);
        assert_eq!(updated.estimated_down_kbps, original.estimated_down_kbps);
        assert_eq!(updated.transport_sli, original.transport_sli);
    }

    #[test]
    fn websocket_keep_alive_seconds_clamps_to_15_120_range() {
        let below = NetworkProfile {
            websocket_keep_alive_seconds: 5,
            ..NetworkProfile::default()
        }
        .normalized();
        assert_eq!(below.websocket_keep_alive_seconds, 15);

        let mid = NetworkProfile {
            websocket_keep_alive_seconds: 90,
            ..NetworkProfile::default()
        }
        .normalized();
        assert_eq!(mid.websocket_keep_alive_seconds, 90);

        let max_valid = NetworkProfile {
            websocket_keep_alive_seconds: 120,
            ..NetworkProfile::default()
        }
        .normalized();
        assert_eq!(max_valid.websocket_keep_alive_seconds, 120);

        let above = NetworkProfile {
            websocket_keep_alive_seconds: 300,
            ..NetworkProfile::default()
        }
        .normalized();
        assert_eq!(above.websocket_keep_alive_seconds, 120);

        let adaptive_zero = NetworkProfile {
            websocket_keep_alive_seconds: 0,
            ..NetworkProfile::default()
        }
        .normalized();
        assert_eq!(adaptive_zero.websocket_keep_alive_seconds, 0);
    }

    #[test]
    fn host_network_and_screen_power_transitions_avoid_redundant_warmups() {
        let _flow_guard = crate::config::FlowsealPerDcTestGuard::acquire();
        // Restore global profile on exit so sibling tests see clean defaults.
        struct Restore(NetworkProfile);
        impl Drop for Restore {
            fn drop(&mut self) {
                let mut restored = self.0.clone();
                restored.generation = restored.generation.max(crate::generation_guard::current_network());
                apply_profile(restored);
            }
        }
        let _restore = Restore(get_profile());

        let (gen1, changed1) = update_host_network_state(true, false, true);
        assert!(changed1);
        assert!(MOBILE_NETWORK.load(Ordering::Relaxed));
        assert_eq!(get_profile().transport, "CELLULAR");

        // Duplicate cellular callback must NOT advance generation or request another warmup.
        let (gen2, changed2) = update_host_network_state(true, false, true);
        assert_eq!(gen2, gen1);
        assert!(!changed2);

        // Handover to Wi-Fi advances generation and flips MOBILE_NETWORK off.
        let (gen3, changed3) = update_host_network_state(true, true, false);
        assert!(gen3 > gen2);
        assert!(changed3);
        assert!(!MOBILE_NETWORK.load(Ordering::Relaxed));
        assert_eq!(get_profile().transport, "WIFI");

        // Screen off -> on transitions SCREEN_ON atomic cleanly without bumping generation.
        assert!(!update_runtime_power(false, true));
        assert!(!SCREEN_ON.load(Ordering::Relaxed));
        assert!(POWER_SAVE_MODE.load(Ordering::Relaxed));
        assert_eq!(get_profile().generation, gen3);

        assert!(update_runtime_power(true, false));
        assert!(SCREEN_ON.load(Ordering::Relaxed));
        assert!(!POWER_SAVE_MODE.load(Ordering::Relaxed));
        assert_eq!(get_profile().generation, gen3);
    }
}
