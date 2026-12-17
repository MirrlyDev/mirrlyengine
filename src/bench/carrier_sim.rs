use crate::balancer::Balancer;
use crate::bench::metrics::{
    logical_cpu_cores, EngineCpuTracker, LatencyRecorder, PhaseCpuWindow,
};
use crate::bench::mock_upstream::{
    bench_dial_upstream_ws, spawn_mock_upstream, FaultInjection, UpstreamBehavior,
};
use crate::bench::scenarios::{
    connect_bench_client, current_rss_mb, finalize_scenario, prewarm_pool, send_receive_echo_once,
    spawn_isolated_proxy_listener, IsolatedPipelineSpec, IsolatedPool, ProgressSink,
};
use crate::bench::tls_cert::IsolatedTlsMaterial;
use crate::bench::{BenchConfig, ScenarioResult, TimePoint};
use crate::config::Stats;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const BENCH_TARGET_SNI: &[u8] = b"bench.mirrly.local";

#[derive(Clone, Debug)]
pub enum RelayUpstreamTarget {
    LocalMock(SocketAddr),
    LiveTcp {
        connect_addr: SocketAddr,
        sni_match: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DpiAction {
    None,
    AsyncRst { delay_ms: u64 },
    SilentBlackhole,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CarrierProfile {
    pub id: String,
    pub name: String,
    pub operator_group: String,
    pub description: String,
    pub base_rtt_ms: u64,
    pub jitter_ms: u64,
    pub rrc_idle_threshold_ms: u64,
    pub rrc_wake_penalty_ms: u64,
    pub rrc_tail_power_mw: f64,
    pub downlink_kbps: u64,
    pub uplink_kbps: u64,
    pub bufferbloat_max_ms: u64,
    pub ge_p_good_to_bad: f64,
    pub ge_p_bad_to_good: f64,
    pub bad_state_stall_ms: u64,
    pub cgnat_idle_real_secs: u64,
    pub cgnat_idle_sim_ms: u64,
    pub mtu_payload_cap: usize,
    pub ipv6_blackhole: bool,
    pub clat_overhead_ms: u64,
    pub dpi_sni_action: DpiAction,
    pub tspu_throttle_after_kb: Option<(usize, u64)>,
    pub max_server_fragment_bytes: usize,
    pub handover_interval_ms: u64,
    pub seed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CarrierRunMetrics {
    pub id: String,
    pub name: String,
    pub operator_group: String,
    pub survival_score: u32,
    pub verdict: String,
    pub packet_delivery_pct: f64,
    pub packets_sent: u64,
    pub packets_verified: u64,
    pub packets_dropped: u64,
    pub baseline_p50_ms: f64,
    pub loaded_p99_ms: f64,
    pub bufferbloat_ratio: f64,
    pub throughput_mbps: f64,
    pub dpi_unsplit_blocked: bool,
    pub dpi_split_bypassed: bool,
    pub dpi_evasion_pass: bool,
    pub cgnat_zombies_injected: u64,
    pub cgnat_recovery_pct: f64,
    pub ipv6_failover_ms: f64,
    pub handover_ttr_ms: f64,
    pub rrc_wakeups: u64,
    pub modem_radio_tail_mw: f64,
    pub engine_cpu_pct: f64,
    pub rss_mb: f64,
    pub faults_injected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CarrierSimReport {
    pub profile_filter: String,
    pub mode_kind: String,
    #[serde(default)]
    pub live_target: Option<String>,
    #[serde(default)]
    pub live_wifi_baseline_rtt_ms: f64,
    pub overall_survival_score: u32,
    pub carriers_passed: usize,
    pub carriers_warn: usize,
    pub carriers_failed: usize,
    pub carriers: Vec<CarrierRunMetrics>,
}

pub fn russian_carrier_profiles() -> Vec<CarrierProfile> {
    vec![
        CarrierProfile {
            id: "ru_mts".to_string(),
            name: "MTS".to_string(),
            operator_group: "MTS".to_string(),
            description: "IPv6-first + 464XLAT, CF v6 blackhole, 16KB TSPU throttle, SNI RST".to_string(),
            base_rtt_ms: 55,
            jitter_ms: 18,
            rrc_idle_threshold_ms: 450,
            rrc_wake_penalty_ms: 220,
            rrc_tail_power_mw: 210.0,
            downlink_kbps: 12_000,
            uplink_kbps: 3_000,
            bufferbloat_max_ms: 480,
            ge_p_good_to_bad: 0.04,
            ge_p_bad_to_good: 0.45,
            bad_state_stall_ms: 350,
            cgnat_idle_real_secs: 24,
            cgnat_idle_sim_ms: 380,
            mtu_payload_cap: 1360,
            ipv6_blackhole: true,
            clat_overhead_ms: 12,
            dpi_sni_action: DpiAction::AsyncRst { delay_ms: 18 },
            tspu_throttle_after_kb: Some((16, 480)),
            max_server_fragment_bytes: 0,
            handover_interval_ms: 3500,
            seed: 0x4D54_535F_0001,
        },
        CarrierProfile {
            id: "ru_megafon".to_string(),
            name: "MegaFon".to_string(),
            operator_group: "MegaFon".to_string(),
            description: "Aggressive CGNAT (18s), PMTUD MTU 1300, peak bufferbloat, fast SNI RST".to_string(),
            base_rtt_ms: 45,
            jitter_ms: 15,
            rrc_idle_threshold_ms: 400,
            rrc_wake_penalty_ms: 180,
            rrc_tail_power_mw: 230.0,
            downlink_kbps: 16_000,
            uplink_kbps: 4_000,
            bufferbloat_max_ms: 650,
            ge_p_good_to_bad: 0.05,
            ge_p_bad_to_good: 0.40,
            bad_state_stall_ms: 420,
            cgnat_idle_real_secs: 18,
            cgnat_idle_sim_ms: 300,
            mtu_payload_cap: 1300,
            ipv6_blackhole: false,
            clat_overhead_ms: 0,
            dpi_sni_action: DpiAction::AsyncRst { delay_ms: 14 },
            tspu_throttle_after_kb: None,
            max_server_fragment_bytes: 0,
            handover_interval_ms: 2800,
            seed: 0x4D45_4741_0002,
        },
        CarrierProfile {
            id: "ru_yota".to_string(),
            name: "Yota".to_string(),
            operator_group: "MegaFon MVNO".to_string(),
            description: "MegaFon radio + tighter media shaping (4/1.5 Mbps) and 16KB TSPU cap".to_string(),
            base_rtt_ms: 50,
            jitter_ms: 18,
            rrc_idle_threshold_ms: 400,
            rrc_wake_penalty_ms: 200,
            rrc_tail_power_mw: 225.0,
            downlink_kbps: 4_000,
            uplink_kbps: 1_500,
            bufferbloat_max_ms: 700,
            ge_p_good_to_bad: 0.05,
            ge_p_bad_to_good: 0.40,
            bad_state_stall_ms: 450,
            cgnat_idle_real_secs: 18,
            cgnat_idle_sim_ms: 300,
            mtu_payload_cap: 1300,
            ipv6_blackhole: false,
            clat_overhead_ms: 0,
            dpi_sni_action: DpiAction::AsyncRst { delay_ms: 16 },
            tspu_throttle_after_kb: Some((16, 360)),
            max_server_fragment_bytes: 0,
            handover_interval_ms: 3200,
            seed: 0x594F_5441_0003,
        },
        CarrierProfile {
            id: "ru_beeline".to_string(),
            name: "Beeline".to_string(),
            operator_group: "Beeline".to_string(),
            description: "High jitter, small TCP chunking (23B), weak uplink, silent DPI blackhole".to_string(),
            base_rtt_ms: 70,
            jitter_ms: 35,
            rrc_idle_threshold_ms: 450,
            rrc_wake_penalty_ms: 240,
            rrc_tail_power_mw: 240.0,
            downlink_kbps: 6_000,
            uplink_kbps: 1_200,
            bufferbloat_max_ms: 580,
            ge_p_good_to_bad: 0.07,
            ge_p_bad_to_good: 0.35,
            bad_state_stall_ms: 520,
            cgnat_idle_real_secs: 22,
            cgnat_idle_sim_ms: 350,
            mtu_payload_cap: 1380,
            ipv6_blackhole: false,
            clat_overhead_ms: 0,
            dpi_sni_action: DpiAction::SilentBlackhole,
            tspu_throttle_after_kb: None,
            max_server_fragment_bytes: 23,
            handover_interval_ms: 3400,
            seed: 0x4245_454C_0004,
        },
        CarrierProfile {
            id: "ru_t2".to_string(),
            name: "T2 (Tele2 / T-Mobile / Sber)".to_string(),
            operator_group: "T2 / MVNO".to_string(),
            description: "Gilbert-Elliott burst drops, 464XLAT (+15ms), SNI RST + 16KB throttle".to_string(),
            base_rtt_ms: 65,
            jitter_ms: 30,
            rrc_idle_threshold_ms: 420,
            rrc_wake_penalty_ms: 230,
            rrc_tail_power_mw: 250.0,
            downlink_kbps: 8_000,
            uplink_kbps: 2_000,
            bufferbloat_max_ms: 560,
            ge_p_good_to_bad: 0.09,
            ge_p_bad_to_good: 0.30,
            bad_state_stall_ms: 750,
            cgnat_idle_real_secs: 20,
            cgnat_idle_sim_ms: 320,
            mtu_payload_cap: 1360,
            ipv6_blackhole: true,
            clat_overhead_ms: 15,
            dpi_sni_action: DpiAction::AsyncRst { delay_ms: 20 },
            tspu_throttle_after_kb: Some((16, 400)),
            max_server_fragment_bytes: 0,
            handover_interval_ms: 2600,
            seed: 0x5432_5255_0005,
        },
        CarrierProfile {
            id: "ru_metro_edge".to_string(),
            name: "Metro / Weak LTE".to_string(),
            operator_group: "Subway / Edge".to_string(),
            description: "Constrained 1.2/0.4 Mbps, deep Markov fades, MTU 1280, frequent handovers".to_string(),
            base_rtt_ms: 140,
            jitter_ms: 80,
            rrc_idle_threshold_ms: 350,
            rrc_wake_penalty_ms: 320,
            rrc_tail_power_mw: 340.0,
            downlink_kbps: 1_200,
            uplink_kbps: 400,
            bufferbloat_max_ms: 820,
            ge_p_good_to_bad: 0.12,
            ge_p_bad_to_good: 0.28,
            bad_state_stall_ms: 950,
            cgnat_idle_real_secs: 15,
            cgnat_idle_sim_ms: 260,
            mtu_payload_cap: 1280,
            ipv6_blackhole: true,
            clat_overhead_ms: 18,
            dpi_sni_action: DpiAction::AsyncRst { delay_ms: 25 },
            tspu_throttle_after_kb: Some((16, 280)),
            max_server_fragment_bytes: 19,
            handover_interval_ms: 1900,
            seed: 0x4D45_5452_0006,
        },
    ]
}

pub fn resolve_carrier_profiles(filter: Option<&str>) -> Result<Vec<CarrierProfile>, String> {
    let all = russian_carrier_profiles();
    let raw = match filter {
        Some(s) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
        _ => return Ok(all),
    };
    if raw == "all" {
        return Ok(all);
    }
    let matched: Vec<CarrierProfile> = all
        .into_iter()
        .filter(|p| p.id == raw || p.id.strip_prefix("ru_") == Some(raw.as_str()))
        .collect();
    if matched.is_empty() {
        Err(format!(
            "unknown carrier profile '{raw}'; expected all|ru_mts|ru_megafon|ru_yota|ru_beeline|ru_t2|ru_metro_edge"
        ))
    } else {
        Ok(matched)
    }
}

#[inline]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = 0x9E37_79B9_7F4A_7C15;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[inline]
fn rand_unit_f64(state: &mut u64) -> f64 {
    ((xorshift64(state) >> 11) as f64) / ((1u64 << 53) as f64)
}

#[derive(Default)]
pub struct CarrierRelayCounters {
    pub accepted_conns: AtomicU64,
    pub active_conns: AtomicUsize,
    pub dpi_blocked_unsplit: AtomicU64,
    pub dpi_passed_split: AtomicU64,
    pub cgnat_zombies_injected: AtomicU64,
    pub rrc_wakeups: AtomicU64,
    pub faults_injected: AtomicU64,
    pub throttle_events: AtomicU64,
    pub bytes_uplink: AtomicU64,
    pub bytes_downlink: AtomicU64,
}

struct RadioChannelState {
    downlink_next_free: Instant,
    uplink_next_free: Instant,
    last_activity: Instant,
    ge_bad_state: bool,
    prng: u64,
    active_radio_ms: f64,
}

pub struct CarrierSimRelay {
    profile: CarrierProfile,
    time_scale: f64,
    wifi_baseline_rtt_ms: u64,
    cgnat_override_ms: Option<u64>,
    state: Arc<Mutex<RadioChannelState>>,
    pub counters: Arc<CarrierRelayCounters>,
    cancel: CancellationToken,
    handover_token: Arc<Mutex<CancellationToken>>,
}

impl CarrierSimRelay {
    pub fn new(profile: CarrierProfile, time_scale: f64) -> Self {
        Self::new_with_options(profile, time_scale, 0, None)
    }

    pub fn new_with_options(
        profile: CarrierProfile,
        time_scale: f64,
        wifi_baseline_rtt_ms: u64,
        cgnat_override_ms: Option<u64>,
    ) -> Self {
        let now = Instant::now();
        let root = CancellationToken::new();
        let initial_handover = root.child_token();
        let seed = profile.seed;
        Self {
            profile,
            time_scale: time_scale.clamp(0.05, 1.0),
            wifi_baseline_rtt_ms,
            cgnat_override_ms,
            state: Arc::new(Mutex::new(RadioChannelState {
                downlink_next_free: now,
                uplink_next_free: now,
                last_activity: now - Duration::from_secs(5),
                ge_bad_state: false,
                prng: seed,
                active_radio_ms: 0.0,
            })),
            counters: Arc::new(CarrierRelayCounters::default()),
            cancel: root,
            handover_token: Arc::new(Mutex::new(initial_handover)),
        }
    }

    pub fn trigger_handover(&self) {
        let mut guard = self.handover_token.lock();
        guard.cancel();
        *guard = self.cancel.child_token();
        self.counters.faults_injected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn active_radio_ms(&self) -> f64 {
        self.state.lock().active_radio_ms
    }

    pub fn spawn_listener_for(
        &self,
        io_rt: &tokio::runtime::Handle,
        target: RelayUpstreamTarget,
        inspect_dpi: bool,
        enable_cgnat: bool,
    ) -> Result<SocketAddr, String> {
        self.spawn_listener_on_port(io_rt, 0, target, inspect_dpi, enable_cgnat)
    }

    pub fn spawn_listener_on_port(
        &self,
        io_rt: &tokio::runtime::Handle,
        bind_port: u16,
        target: RelayUpstreamTarget,
        inspect_dpi: bool,
        enable_cgnat: bool,
    ) -> Result<SocketAddr, String> {
        // Security boundary: bind strictly to 127.0.0.1 loopback (never 0.0.0.0).
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let std_listener = std::net::TcpListener::bind(&bind_addr)
            .map_err(|e| format!("carrier relay bind {bind_addr} failed: {e}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("carrier relay nonblocking failed: {e}"))?;
        let addr = std_listener
            .local_addr()
            .map_err(|e| format!("carrier relay local_addr failed: {e}"))?;

        let profile = self.profile.clone();
        let time_scale = self.time_scale;
        let wifi_baseline_rtt_ms = self.wifi_baseline_rtt_ms;
        let cgnat_override_ms = self.cgnat_override_ms;
        let state = Arc::clone(&self.state);
        let counters = Arc::clone(&self.counters);
        let cancel = self.cancel.clone();
        let handover_holder = Arc::clone(&self.handover_token);

        io_rt.spawn(async move {
            let listener = match TcpListener::from_std(std_listener) {
                Ok(l) => l,
                Err(_) => return,
            };
            let mut conn_seq = 0u64;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (client, _) = match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        };
                        let _ = client.set_nodelay(true);
                        conn_seq = conn_seq.wrapping_add(1);
                        let conn_cancel = handover_holder.lock().clone();
                        let prof = profile.clone();
                        let tgt = target.clone();
                        let st = Arc::clone(&state);
                        let cnt = Arc::clone(&counters);
                        cnt.accepted_conns.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            cnt.active_conns.fetch_add(1, Ordering::Relaxed);
                            let _guard = ActiveConnDropGuard(Arc::clone(&cnt));
                            handle_relay_conn(
                                client,
                                tgt,
                                prof,
                                time_scale,
                                wifi_baseline_rtt_ms,
                                cgnat_override_ms,
                                st,
                                cnt,
                                conn_cancel,
                                conn_seq,
                                inspect_dpi,
                                enable_cgnat,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(addr)
    }
}

impl Drop for CarrierSimRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct ActiveConnDropGuard(Arc<CarrierRelayCounters>);

impl Drop for ActiveConnDropGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[inline]
fn scaled_ms(raw_ms: u64, time_scale: f64) -> u64 {
    if raw_ms == 0 {
        return 0;
    }
    ((raw_ms as f64) * time_scale).round().max(1.0) as u64
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn first_tls_record_has_contiguous_sni(buf: &[u8], target_sni: &[u8]) -> Option<bool> {
    if target_sni.is_empty() || buf.len() < 6 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + rec_len).min(buf.len());
    Some(contains_subslice(&buf[5..end], target_sni))
}

#[allow(clippy::too_many_arguments)]
async fn schedule_channel_impairment(
    state: &Arc<Mutex<RadioChannelState>>,
    counters: &Arc<CarrierRelayCounters>,
    profile: &CarrierProfile,
    time_scale: f64,
    wifi_baseline_rtt_ms: u64,
    bytes_len: usize,
    is_downlink: bool,
    conn_downlink_bytes: u64,
    conn_seq: u64,
) {
    let now = Instant::now();
    let (depart_at, extra_delay_ms) = {
        let mut st = state.lock();
        let idle_ms = now.duration_since(st.last_activity).as_millis() as u64;
        let rrc_thresh = scaled_ms(profile.rrc_idle_threshold_ms, time_scale);
        let mut extra_ms = 0u64;
        if idle_ms >= rrc_thresh && profile.rrc_wake_penalty_ms > 0 {
            counters.rrc_wakeups.fetch_add(1, Ordering::Relaxed);
            let wake_ms = scaled_ms(profile.rrc_wake_penalty_ms, time_scale);
            extra_ms = extra_ms.saturating_add(wake_ms);
            st.active_radio_ms += wake_ms as f64;
        }
        st.last_activity = now;

        // One-way base latency calibrated against real Wi-Fi baseline + deterministic jitter + CLAT overhead
        let delta_rtt_ms = profile.base_rtt_ms.saturating_sub(wifi_baseline_rtt_ms);
        let half_rtt = scaled_ms(delta_rtt_ms / 2, time_scale);
        let half_clat = if profile.ipv6_blackhole {
            scaled_ms(profile.clat_overhead_ms / 2, time_scale)
        } else {
            0
        };
        let jitter_cap = scaled_ms(profile.jitter_ms / 2, time_scale);
        let jitter = if jitter_cap > 0 {
            (xorshift64(&mut st.prng) ^ conn_seq) % (jitter_cap + 1)
        } else {
            0
        };
        extra_ms = extra_ms.saturating_add(half_rtt + half_clat + jitter);

        // 2-state Gilbert-Elliott burst stall (only after small initial handshake)
        let p = rand_unit_f64(&mut st.prng);
        if st.ge_bad_state {
            if p < profile.ge_p_bad_to_good {
                st.ge_bad_state = false;
            }
        } else if p < profile.ge_p_good_to_bad {
            st.ge_bad_state = true;
            let stall = scaled_ms(profile.bad_state_stall_ms, time_scale);
            extra_ms = extra_ms.saturating_add(stall);
            counters.faults_injected.fetch_add(1, Ordering::Relaxed);
        }

        let mut kbps = if is_downlink {
            profile.downlink_kbps.max(64)
        } else {
            profile.uplink_kbps.max(64)
        };
        if is_downlink {
            if let Some((after_kb, cap_kbps)) = profile.tspu_throttle_after_kb {
                if conn_downlink_bytes >= (after_kb as u64) * 1024 {
                    kbps = kbps.min(cap_kbps.max(32));
                    counters.throttle_events.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let tx_secs = (bytes_len as f64 * 8.0) / (kbps as f64 * 1000.0);
        let tx_dur = Duration::from_secs_f64(tx_secs.max(0.0));
        let max_bloat = Duration::from_millis(scaled_ms(profile.bufferbloat_max_ms, time_scale));

        let next_free = if is_downlink {
            &mut st.downlink_next_free
        } else {
            &mut st.uplink_next_free
        };
        let queued_start = if *next_free > now {
            (*next_free).min(now + max_bloat)
        } else {
            now
        };
        let slot_end = queued_start + tx_dur;
        *next_free = slot_end;
        st.active_radio_ms += (tx_secs * 1000.0).max(0.5);
        (slot_end, extra_ms)
    };

    let target_time = depart_at + Duration::from_millis(extra_delay_ms);
    let now_after = Instant::now();
    if target_time > now_after {
        tokio::time::sleep(target_time - now_after).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_relay_conn(
    mut client: TcpStream,
    target: RelayUpstreamTarget,
    profile: CarrierProfile,
    time_scale: f64,
    wifi_baseline_rtt_ms: u64,
    cgnat_override_ms: Option<u64>,
    state: Arc<Mutex<RadioChannelState>>,
    counters: Arc<CarrierRelayCounters>,
    conn_cancel: CancellationToken,
    conn_seq: u64,
    inspect_dpi: bool,
    enable_cgnat: bool,
) {
    let (upstream_addr, sni_match): (SocketAddr, Vec<u8>) = match &target {
        RelayUpstreamTarget::LocalMock(addr) => (*addr, BENCH_TARGET_SNI.to_vec()),
        RelayUpstreamTarget::LiveTcp {
            connect_addr,
            sni_match,
        } => (*connect_addr, sni_match.as_bytes().to_vec()),
    };

    let mut initial_buf = Vec::with_capacity(1024);
    if inspect_dpi {
        let mut tmp = [0u8; 2048];
        let first_read = tokio::select! {
            _ = conn_cancel.cancelled() => return,
            r = tokio::time::timeout(Duration::from_millis(250), client.read(&mut tmp)) => r,
        };
        match first_read {
            Ok(Ok(n)) if n > 0 => {
                initial_buf.extend_from_slice(&tmp[..n]);
                if initial_buf.len() >= 5 && initial_buf[0] == 0x16 {
                    let rec_len = u16::from_be_bytes([initial_buf[3], initial_buf[4]]) as usize;
                    let wanted = (5 + rec_len).min(16384);
                    let deadline = Instant::now() + Duration::from_millis(25);
                    while initial_buf.len() < wanted && Instant::now() < deadline {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        match tokio::time::timeout(rem, client.read(&mut tmp)).await {
                            Ok(Ok(m)) if m > 0 => initial_buf.extend_from_slice(&tmp[..m]),
                            _ => break,
                        }
                    }
                }
            }
            _ => return,
        }

        if let Some(has_unsplit_sni) = first_tls_record_has_contiguous_sni(&initial_buf, &sni_match) {
            if has_unsplit_sni && profile.dpi_sni_action != DpiAction::None {
                counters.dpi_blocked_unsplit.fetch_add(1, Ordering::Relaxed);
                counters.faults_injected.fetch_add(1, Ordering::Relaxed);
                match profile.dpi_sni_action {
                    DpiAction::None => {}
                    DpiAction::AsyncRst { delay_ms } => {
                        tokio::time::sleep(Duration::from_millis(delay_ms.min(50))).await;
                        let _ = socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO));
                        drop(client);
                        return;
                    }
                    DpiAction::SilentBlackhole => {
                        let mut sink = [0u8; 1024];
                        loop {
                            tokio::select! {
                                _ = conn_cancel.cancelled() => break,
                                r = client.read(&mut sink) => {
                                    match r {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {}
                                    }
                                }
                            }
                        }
                        return;
                    }
                }
            } else if !has_unsplit_sni {
                counters.dpi_passed_split.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let mut upstream = match tokio::select! {
        _ = conn_cancel.cancelled() => return,
        c = TcpStream::connect(upstream_addr) => c,
    } {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = upstream.set_nodelay(true);

    if !initial_buf.is_empty() {
        schedule_channel_impairment(
            &state,
            &counters,
            &profile,
            time_scale,
            wifi_baseline_rtt_ms,
            initial_buf.len(),
            false,
            0,
            conn_seq,
        )
        .await;
        if upstream.write_all(&initial_buf).await.is_err() {
            return;
        }
        counters
            .bytes_uplink
            .fetch_add(initial_buf.len() as u64, Ordering::Relaxed);
    }

    let (mut clt_r, mut clt_w) = client.into_split();
    let (mut up_r, mut up_w) = upstream.into_split();

    let cgnat_dead = Arc::new(AtomicBool::new(false));
    let epoch = Instant::now();
    let last_io_ms = Arc::new(AtomicU64::new(epoch.elapsed().as_millis() as u64));
    let cgnat_timeout_ms = cgnat_override_ms
        .unwrap_or_else(|| scaled_ms(profile.cgnat_idle_sim_ms, time_scale))
        .max(40);

    let st_up = Arc::clone(&state);
    let cnt_up = Arc::clone(&counters);
    let prof_up = profile.clone();
    let cancel_up = conn_cancel.clone();
    let dead_up = Arc::clone(&cgnat_dead);
    let last_up = Arc::clone(&last_io_ms);
    let mtu_step = prof_up.mtu_payload_cap.saturating_sub(40).clamp(512, 1460);

    let up_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            let n = tokio::select! {
                _ = cancel_up.cancelled() => break,
                r = clt_r.read(&mut buf) => match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            if enable_cgnat {
                let now_ms = epoch.elapsed().as_millis() as u64;
                let prev = last_up.swap(now_ms, Ordering::Relaxed);
                if now_ms.saturating_sub(prev) >= cgnat_timeout_ms
                    && !dead_up.swap(true, Ordering::Relaxed)
                {
                    cnt_up
                        .cgnat_zombies_injected
                        .fetch_add(1, Ordering::Relaxed);
                    cnt_up.faults_injected.fetch_add(1, Ordering::Relaxed);
                }
                if dead_up.load(Ordering::Relaxed) {
                    // Silent CGNAT drop: absorb client bytes with zero FIN/RST and zero forwarding.
                    continue;
                }
            }
            for (idx, chunk) in buf[..n].chunks(mtu_step).enumerate() {
                if idx == 0 {
                    schedule_channel_impairment(
                        &st_up,
                        &cnt_up,
                        &prof_up,
                        time_scale,
                        wifi_baseline_rtt_ms,
                        n,
                        false,
                        0,
                        conn_seq,
                    )
                    .await;
                }
                if up_w.write_all(chunk).await.is_err() {
                    return;
                }
                cnt_up
                    .bytes_uplink
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            if enable_cgnat {
                last_up.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
    });

    let st_dn = Arc::clone(&state);
    let cnt_dn = Arc::clone(&counters);
    let prof_dn = profile.clone();
    let cancel_dn = conn_cancel.clone();
    let dead_dn = Arc::clone(&cgnat_dead);
    let last_dn = Arc::clone(&last_io_ms);
    let frag_cap = if prof_dn.max_server_fragment_bytes > 0 {
        prof_dn.max_server_fragment_bytes.clamp(8, mtu_step)
    } else {
        mtu_step
    };

    let dn_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        let mut conn_dn_bytes = 0u64;
        loop {
            let n = tokio::select! {
                _ = cancel_dn.cancelled() => break,
                r = up_r.read(&mut buf) => match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            if enable_cgnat && dead_dn.load(Ordering::Relaxed) {
                continue;
            }
            if enable_cgnat {
                last_dn.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
            for (idx, chunk) in buf[..n].chunks(frag_cap).enumerate() {
                if idx == 0 {
                    schedule_channel_impairment(
                        &st_dn,
                        &cnt_dn,
                        &prof_dn,
                        time_scale,
                        wifi_baseline_rtt_ms,
                        n,
                        true,
                        conn_dn_bytes,
                        conn_seq,
                    )
                    .await;
                } else if prof_dn.max_server_fragment_bytes > 0 && idx % 4 == 3 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                if clt_w.write_all(chunk).await.is_err() {
                    return;
                }
                conn_dn_bytes = conn_dn_bytes.saturating_add(chunk.len() as u64);
                cnt_dn
                    .bytes_downlink
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            if enable_cgnat {
                last_dn.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
    });

    tokio::select! {
        _ = conn_cancel.cancelled() => {}
        _ = up_task => {}
        _ = dn_task => {}
    }
}

fn compute_carrier_budget(cfg: &BenchConfig, num_carriers: usize) -> (Duration, f64) {
    let total_secs = cfg.duration_secs.unwrap_or(60);
    if total_secs <= 3 {
        // Fast unit-test mode
        return (Duration::from_millis(260), 0.12);
    }
    let per_carrier_secs = (total_secs as f64 / num_carriers.max(1) as f64).clamp(4.0, 20.0);
    let load_dur = Duration::from_secs_f64((per_carrier_secs * 0.55).clamp(2.0, 12.0));
    let time_scale = if per_carrier_secs >= 8.0 { 0.45 } else { 0.25 };
    (load_dur, time_scale)
}

fn run_single_carrier(
    profile: &CarrierProfile,
    load_dur: Duration,
    time_scale: f64,
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> (ScenarioResult, CarrierRunMetrics) {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let relay = Arc::new(CarrierSimRelay::new(profile.clone(), time_scale));

    // Spawn isolated local MockUpstreams on io_rt
    let acceptor = TlsAcceptor::from(tls_mat.server_config.clone());
    let echo_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor.clone()),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection::default(),
    )
    .expect("spawn carrier echo mock");

    let media_bytes = if time_scale < 0.2 {
        96 * 1024
    } else {
        384 * 1024
    };
    let media_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor.clone()),
        UpstreamBehavior::MediaStream {
            total_bytes: media_bytes,
            chunk_size: 16 * 1024,
            mtproto_encrypt: false,
        },
        FaultInjection::default(),
    )
    .expect("spawn carrier media mock");

    let blackhole_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            blackhole_count: usize::MAX,
            ..Default::default()
        },
    )
    .expect("spawn carrier ipv6 blackhole mock");

    let echo_relay_dpi = relay
        .spawn_listener_for(
            io_rt.handle(),
            RelayUpstreamTarget::LocalMock(echo_up.addr),
            true,
            false,
        )
        .expect("spawn carrier echo dpi relay");
    let echo_relay_cgnat = relay
        .spawn_listener_for(
            io_rt.handle(),
            RelayUpstreamTarget::LocalMock(echo_up.addr),
            true,
            true,
        )
        .expect("spawn carrier echo cgnat relay");
    let media_relay = relay
        .spawn_listener_for(
            io_rt.handle(),
            RelayUpstreamTarget::LocalMock(media_up.addr),
            true,
            false,
        )
        .expect("spawn carrier media relay");

    // 1. Reactive TSPU DPI Probe: unsplit ClientHello must be blocked (when configured),
    //    split ClientHello via TlsClientHelloSplitStream must succeed and echo!
    let (dpi_unsplit_blocked, dpi_split_bypassed) = eng_rt.block_on(async {
        let unsplit_res = tokio::time::timeout(
            Duration::from_millis(600),
            bench_dial_upstream_ws(echo_relay_dpi, Some(tls_mat), true, false, false, None),
        )
        .await;
        let blocked = if profile.dpi_sni_action == DpiAction::None {
            true
        } else {
            !matches!(unsplit_res, Ok(Ok(_)))
        };

        let split_ok = match tokio::time::timeout(
            Duration::from_millis(2500),
            bench_dial_upstream_ws(echo_relay_dpi, Some(tls_mat), true, true, true, None),
        )
        .await
        {
            Ok(Ok(ws)) => {
                let mut payload = vec![0xABu8; 64];
                payload[0..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x3C]);
                let ok = ws.send(&payload).await.is_ok();
                let _ = ws.close().await;
                ok
            }
            _ => false,
        };
        (blocked, split_ok)
    });
    let dpi_evasion_pass = dpi_unsplit_blocked && dpi_split_bypassed;

    // 2. 464XLAT / IPv6 Blackhole Failover Probe (using Balancer)
    let ipv6_failover_ms = if profile.ipv6_blackhole {
        eng_rt.block_on(async {
            let mut bal = Balancer::new();
            let v6_dom = format!("{}-v6.co.uk", profile.id);
            let v4_dom = format!("{}-v4-clat.co.uk", profile.id);
            bal.update_domains_list(&[v6_dom.clone(), v4_dom.clone()]);
            let t0 = Instant::now();
            let _ = tokio::time::timeout(
                Duration::from_millis(80),
                bench_dial_upstream_ws(blackhole_up.addr, Some(tls_mat), true, true, true, None),
            )
            .await;
            bal.record_failure(1, 2, false, &v6_dom);
            if let Ok(Ok(ws)) = tokio::time::timeout(
                Duration::from_millis(1000),
                bench_dial_upstream_ws(echo_relay_dpi, Some(tls_mat), true, true, true, None),
            )
            .await
            {
                bal.record_useful_success(1, 2, false, &v4_dom);
                let _ = ws.close().await;
            }
            t0.elapsed().as_secs_f64() * 1000.0
        })
    } else {
        0.0
    };

    // 3. Baseline unloaded chat p50 + Concurrent Chat + Media Bufferbloat & Gilbert-Elliott phase
    let spec_chat = IsolatedPipelineSpec {
        id: "carrier_chat",
        label: "Carrier Chat",
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: true,
        warm_pool: true,
        is_media: false,
    };
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    eng_rt.block_on(prewarm_pool(&pool, 4, echo_relay_dpi, Some(tls_mat), spec_chat));

    let proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        echo_relay_dpi,
        Some(Arc::clone(tls_mat)),
        spec_chat,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn carrier isolated proxy");

    // Baseline p50 (unloaded, 5 quick chat echos)
    let baseline_p50_ms = io_rt.block_on(async {
        let mut base_rec = LatencyRecorder::new(64);
        if let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec_chat).await {
            let mut payload = [0x42u8; 128];
            for seq in 0..5u64 {
                payload[..8].copy_from_slice(&seq.to_le_bytes());
                let t0 = Instant::now();
                if send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec_chat, &payload)
                    .await
                    .is_ok()
                {
                    base_rec.record_ns(t0.elapsed().as_nanos() as u64);
                }
            }
        }
        base_rec.summary().p50_ms.max(1.0)
    });

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let chat_rec = Arc::new(Mutex::new(LatencyRecorder::new(2048)));
    let packets_sent = Arc::new(AtomicU64::new(0));
    let packets_verified = Arc::new(AtomicU64::new(0));
    let packets_dropped = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    // 2 chat client tasks going through engine IsolatedProxyListener -> CarrierSimRelay -> Mock
    for worker_id in 0..2u64 {
        let stop = Arc::clone(&stop_flag);
        let rec_c = Arc::clone(&chat_rec);
        let sent_c = Arc::clone(&packets_sent);
        let ver_c = Arc::clone(&packets_verified);
        let drp_c = Arc::clone(&packets_dropped);
        let tx_c = Arc::clone(&tx_bytes);
        let rx_c = Arc::clone(&rx_bytes);
        let c_tok = local_cancel.clone();
        handles.push(io_rt.spawn(async move {
            let mut seq = worker_id * 100_000;
            let mut payload = [0x42u8; 128];
            let mut conn = connect_bench_client(proxy_addr, spec_chat).await.ok();
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                if conn.is_none() {
                    conn = connect_bench_client(proxy_addr, spec_chat).await.ok();
                    if conn.is_none() {
                        drp_c.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                }
                let (tcp, enc, dec) = conn.as_mut().unwrap();
                payload[..8].copy_from_slice(&seq.to_le_bytes());
                sent_c.fetch_add(1, Ordering::Relaxed);
                let t0 = Instant::now();
                let res = tokio::time::timeout(
                    Duration::from_millis(2500),
                    send_receive_echo_once(tcp, enc, dec, spec_chat, &payload),
                )
                .await;
                seq = seq.wrapping_add(1);
                match res {
                    Ok(Ok(())) => {
                        rec_c.lock().record_ns(t0.elapsed().as_nanos() as u64);
                        ver_c.fetch_add(1, Ordering::Relaxed);
                        let wire_bytes = (payload.len() + 4) as u64;
                        tx_c.fetch_add(wire_bytes, Ordering::Relaxed);
                        rx_c.fetch_add(wire_bytes, Ordering::Relaxed);
                    }
                    _ => {
                        drp_c.fetch_add(1, Ordering::Relaxed);
                        conn = None;
                    }
                }
            }
        }));
    }

    // 2 concurrent media download tasks sharing the SAME RadioChannelState (induces real bufferbloat)
    for _ in 0..2 {
        let stop = Arc::clone(&stop_flag);
        let tls_m = Arc::clone(tls_mat);
        let rx_c = Arc::clone(&rx_bytes);
        let tx_c = Arc::clone(&tx_bytes);
        let c_tok = local_cancel.clone();
        handles.push(eng_rt.spawn(async move {
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let Ok(Ok(ws)) = tokio::time::timeout(
                    Duration::from_millis(3000),
                    bench_dial_upstream_ws(media_relay, Some(&tls_m), true, true, true, None),
                )
                .await
                else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                };
                let trig = [0x5Au8; 64];
                tx_c.fetch_add(64, Ordering::Relaxed);
                if ws.send(&trig).await.is_err() {
                    continue;
                }
                let mut got = 0usize;
                while got < media_bytes && !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                    match ws.recv_with_timeout(Duration::from_millis(2500)).await {
                        Ok(chunk) if !chunk.is_empty() => {
                            got += chunk.len();
                            rx_c.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        }
                        _ => break,
                    }
                }
                let _ = ws.close().await;
            }
        }));
    }

    let mut timeseries = Vec::new();
    let sample_step = Duration::from_millis(200).min(load_dur / 2).max(Duration::from_millis(50));
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + load_dur;

    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(sample_step.min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let now_rx = rx_bytes.load(Ordering::Relaxed);
        let d_rx = now_rx.saturating_sub(prev_rx);
        prev_rx = now_rx;
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();

        let mbps = (d_rx as f64 * 8.0) / dt / 1_000_000.0;
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let lsnap = chat_rec.lock().summary();
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;
        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps,
            rps: packets_verified.load(Ordering::Relaxed) as f64 / (elapsed_ms.max(1) as f64 / 1000.0),
            cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: lsnap.p99_ms,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / load_dur.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb(
                &profile.id,
                phase_idx,
                phase_total,
                pct,
                mbps,
                lsnap.count as f64,
                lsnap.p50_ms,
                lsnap.p99_ms,
                cpu_pct,
            );
        }
    }

    // 4. Handover Churn & CGNAT Silent-Zombie Survival
    let handover_ttr_ms = io_rt.block_on(async {
        let t0 = Instant::now();
        relay.trigger_handover();
        let mut recovered = false;
        for _ in 0..8 {
            if let Ok(Ok((mut tcp, mut enc, mut dec))) = tokio::time::timeout(
                Duration::from_millis(2000),
                connect_bench_client(proxy_addr, spec_chat),
            )
            .await
            {
                if matches!(
                    tokio::time::timeout(
                        Duration::from_millis(2000),
                        send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec_chat, &[0x77u8; 64]),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    recovered = true;
                    break;
                }
            }
        }
        if recovered {
            t0.elapsed().as_secs_f64() * 1000.0
        } else {
            2500.0
        }
    });

    stop_flag.store(true, Ordering::Release);
    io_rt.block_on(async {
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
        }
    });

    // CGNAT silent-zombie probe: idle a live connection past cgnat_idle_sim_ms, confirm silent drop
    // (no FIN/RST) and verify engine fallback recovers on a fresh socket.
    let cgnat_wait_ms = scaled_ms(profile.cgnat_idle_sim_ms, time_scale).max(45) + 30;
    let cgnat_recovery_pct = eng_rt.block_on(async {
        let mut recovered_trials = 0u32;
        let total_trials = 2u32;
        let init_hdr = [0x11u8; 64];
        let echo_frame = vec![0x22u8; 64];
        for _ in 0..total_trials {
            let Ok(Ok(ws)) = tokio::time::timeout(
                Duration::from_millis(2000),
                bench_dial_upstream_ws(echo_relay_cgnat, Some(tls_mat), true, true, true, None),
            )
            .await
            else {
                continue;
            };
            if ws.send(&init_hdr).await.is_err()
                || ws.send(&echo_frame).await.is_err()
                || ws
                    .recv_with_timeout(Duration::from_millis(1500))
                    .await
                    .is_err()
            {
                let _ = ws.close().await;
                continue;
            }
            tokio::time::sleep(Duration::from_millis(cgnat_wait_ms)).await;
            // Send on CGNAT-expired socket -> relay swallows silently without FIN/RST
            let _ = ws.send(&echo_frame).await;
            let stale_reply = ws.recv_with_timeout(Duration::from_millis(180)).await;
            let _ = ws.close().await;
            if stale_reply.is_err() {
                // Reconnect on fresh socket
                if let Ok(Ok(fresh)) = tokio::time::timeout(
                    Duration::from_millis(2000),
                    bench_dial_upstream_ws(echo_relay_cgnat, Some(tls_mat), true, true, true, None),
                )
                .await
                {
                    if fresh.send(&init_hdr).await.is_ok()
                        && fresh.send(&echo_frame).await.is_ok()
                        && fresh
                            .recv_with_timeout(Duration::from_millis(1500))
                            .await
                            .is_ok()
                    {
                        recovered_trials += 1;
                    }
                    let _ = fresh.close().await;
                }
            }
        }
        (recovered_trials as f64 / total_trials as f64) * 100.0
    });

    eng_rt.block_on(async {
        while let Some(ws) = pool.try_pop() {
            let _ = ws.close().await;
        }
    });
    local_cancel.cancel();
    echo_up.cancel.cancel();
    media_up.cancel.cancel();
    blackhole_up.cancel.cancel();
    let active_radio_ms = relay.active_radio_ms();
    let cgnat_zombies = relay.counters.cgnat_zombies_injected.load(Ordering::Relaxed);
    let rrc_wakeups = relay.counters.rrc_wakeups.load(Ordering::Relaxed);
    let faults_injected = relay.counters.faults_injected.load(Ordering::Relaxed);
    drop(relay);
    std::thread::sleep(Duration::from_millis(30));

    let leaked = (echo_up.active_conns.load(Ordering::Relaxed)
        + media_up.active_conns.load(Ordering::Relaxed)
        + blackhole_up.active_conns.load(Ordering::Relaxed)) as u64;

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let total_tx = tx_bytes.load(Ordering::Relaxed);
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let total_mb = (total_tx + total_rx) as f64 / (1024.0 * 1024.0);
    let mbps = ((total_tx + total_rx) as f64 * 8.0) / wall_secs / 1_000_000.0;

    let lsnap = chat_rec.lock().summary();
    let sent = packets_sent.load(Ordering::Relaxed);
    let verified = packets_verified.load(Ordering::Relaxed);
    let dropped = packets_dropped.load(Ordering::Relaxed);
    let delivery_pct = if sent > 0 {
        ((verified as f64 / sent as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let loaded_p99_ms = lsnap.p99_ms.max(lsnap.p50_ms);
    let bufferbloat_ratio = (loaded_p99_ms / baseline_p50_ms.max(1.0)).max(1.0);
    let duty = (active_radio_ms / wall_ms as f64).clamp(0.05, 1.0);
    let modem_radio_tail_mw =
        profile.rrc_tail_power_mw * duty + (rrc_wakeups as f64 / wall_secs) * 6.5;

    // Score (0..1000)
    let mut score_f = 0.0_f64;
    score_f += (delivery_pct / 100.0) * 350.0;
    score_f += if dpi_evasion_pass { 250.0 } else { 0.0 };
    score_f += (cgnat_recovery_pct / 100.0) * 150.0;
    let ttr_pts = (150.0 / (1.0 + handover_ttr_ms / 250.0)).clamp(0.0, 150.0);
    score_f += ttr_pts;
    let bloat_pts = (100.0 / (1.0 + ((bufferbloat_ratio - 1.0).max(0.0)) * 0.12)).clamp(0.0, 100.0);
    score_f += bloat_pts;
    let survival_score = score_f.round().clamp(0.0, 1000.0) as u32;

    let verdict = if survival_score >= 800 && dpi_evasion_pass && delivery_pct >= 95.0 {
        "PASS"
    } else if survival_score >= 600 && dpi_evasion_pass {
        "WARN"
    } else {
        "FAIL"
    }
    .to_string();

    let hits = pool.hits.load(Ordering::Relaxed);
    let misses = pool.misses.load(Ordering::Relaxed);
    let rss_mb = current_rss_mb();

    let scenario = finalize_scenario(
        ScenarioResult {
            id: profile.id.clone(),
            label: format!("RU {} ({})", profile.name, verdict),
            transport: "socks5_tls_split".to_string(),
            uplink: "carrier_sim_local".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: true,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: total_tx,
            bytes_rx: total_rx,
            throughput_mbps: mbps,
            rps: verified as f64 / wall_secs,
            latency_p50_ms: lsnap.p50_ms,
            latency_p95_ms: lsnap.p95_ms,
            latency_p99_ms: lsnap.p99_ms,
            latency_p999_ms: lsnap.p999_ms,
            latency_max_ms: lsnap.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_mb > 0.01 {
                cpu_ms / total_mb
            } else {
                0.0
            },
            wakeups,
            errors: dropped,
            recovery_ttr_ms: Some(handover_ttr_ms),
            pool_hits: hits,
            pool_misses: misses,
            rss_mb,
            rss_delta_mb: 0.0,
            active_tasks_leaked: leaked,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    );

    let metrics = CarrierRunMetrics {
        id: profile.id.clone(),
        name: profile.name.clone(),
        operator_group: profile.operator_group.clone(),
        survival_score,
        verdict,
        packet_delivery_pct: delivery_pct,
        packets_sent: sent,
        packets_verified: verified,
        packets_dropped: dropped,
        baseline_p50_ms,
        loaded_p99_ms,
        bufferbloat_ratio,
        throughput_mbps: mbps,
        dpi_unsplit_blocked,
        dpi_split_bypassed,
        dpi_evasion_pass,
        cgnat_zombies_injected: cgnat_zombies,
        cgnat_recovery_pct,
        ipv6_failover_ms,
        handover_ttr_ms,
        rrc_wakeups,
        modem_radio_tail_mw,
        engine_cpu_pct: cpu_pct,
        rss_mb,
        faults_injected,
    };

    (scenario, metrics)
}

pub fn run_ru_carriers_suite(
    cfg: &BenchConfig,
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    start_phase: usize,
    total_phases: usize,
    progress: Option<&ProgressSink>,
) -> Result<(Vec<ScenarioResult>, CarrierSimReport), String> {
    let profiles = resolve_carrier_profiles(cfg.carrier_profile.as_deref())?;
    let (load_dur, time_scale) = compute_carrier_budget(cfg, profiles.len());

    let mut scenarios = Vec::with_capacity(profiles.len());
    let mut carriers = Vec::with_capacity(profiles.len());

    for (idx, profile) in profiles.iter().enumerate() {
        if cancel_global.is_cancelled() {
            break;
        }
        let (sc, cm) = run_single_carrier(
            profile,
            load_dur,
            time_scale,
            eng_rt,
            io_rt,
            tls_mat,
            cpu_tracker,
            cancel_global,
            start_phase + idx,
            total_phases,
            progress,
        );
        scenarios.push(sc);
        carriers.push(cm);
    }

    let carriers_passed = carriers.iter().filter(|c| c.verdict == "PASS").count();
    let carriers_warn = carriers.iter().filter(|c| c.verdict == "WARN").count();
    let carriers_failed = carriers.iter().filter(|c| c.verdict == "FAIL").count();
    let overall_survival_score = if carriers.is_empty() {
        0
    } else {
        (carriers.iter().map(|c| c.survival_score as u64).sum::<u64>() / carriers.len() as u64)
            as u32
    };

    let report = CarrierSimReport {
        profile_filter: cfg
            .carrier_profile
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "all".to_string()),
        mode_kind: "local_mock".to_string(),
        live_target: None,
        live_wifi_baseline_rtt_ms: 0.0,
        overall_survival_score,
        carriers_passed,
        carriers_warn,
        carriers_failed,
        carriers,
    };

    Ok((scenarios, report))
}

type LiveTlsConn =
    tokio_rustls::client::TlsStream<crate::ws::TlsClientHelloSplitStream<TcpStream>>;

fn parse_host_port(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty upstream host".to_string());
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(']') && !h.is_empty() {
            if let Ok(port) = p.parse::<u16>() {
                return Ok((h.to_string(), port));
            }
        }
    }
    Ok((trimmed.to_string(), default_port))
}

async fn resolve_ipv4_first(host: &str, port: u16) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_millis(2500),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timeout for {host}:{port}"))?
    .map_err(|e| format!("DNS lookup failed for {host}:{port}: {e}"))?
    .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("no addresses resolved for {host}:{port}"))
}

async fn live_tls_connect(
    addr: SocketAddr,
    sni_host: &str,
    split_sni: bool,
    timeout_dur: Duration,
) -> Result<LiveTlsConn, String> {
    tokio::time::timeout(timeout_dur, async {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("tcp connect failed: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let split_stream = crate::ws::TlsClientHelloSplitStream::new_with_options(
            tcp,
            split_sni,
            Duration::ZERO,
            split_sni,
        );
        let connector = tokio_rustls::TlsConnector::from(crate::ws::TLS_CONFIG_CHROME.clone());
        let sni = crate::ws::server_name(sni_host);
        connector
            .connect(sni, split_stream)
            .await
            .map_err(|e| format!("tls handshake failed: {e}"))
    })
    .await
    .map_err(|_| "live tls connect timeout".to_string())?
}

async fn live_http_head_once(
    tls: &mut LiveTlsConn,
    host: &str,
    timeout_dur: Duration,
) -> Result<(f64, usize), String> {
    tokio::time::timeout(timeout_dur, async {
        let req = format!(
            "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mirrlybench/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
        );
        let t0 = Instant::now();
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("http head write failed: {e}"))?;
        let _ = tls.flush().await;
        let mut resp = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        loop {
            let n = tls
                .read(&mut tmp)
                .await
                .map_err(|e| format!("http head read failed: {e}"))?;
            if n == 0 {
                return Err("http head eof".to_string());
            }
            resp.extend_from_slice(&tmp[..n]);
            if resp.windows(4).any(|w| w == b"\r\n\r\n") || resp.len() >= 8192 {
                break;
            }
        }
        if !resp.starts_with(b"HTTP/1.") {
            return Err("unexpected http response prefix".to_string());
        }
        Ok((t0.elapsed().as_secs_f64() * 1000.0, resp.len()))
    })
    .await
    .map_err(|_| "http head timeout".to_string())?
}

async fn live_http_get_once(
    tls: &mut LiveTlsConn,
    host: &str,
    max_bytes: usize,
    timeout_dur: Duration,
) -> Result<usize, String> {
    tokio::time::timeout(timeout_dur, async {
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mirrlybench/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("http get write failed: {e}"))?;
        let _ = tls.flush().await;
        let mut total = 0usize;
        let mut tmp = [0u8; 4096];
        while total < max_bytes {
            match tls.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => total = total.saturating_add(n),
                Err(e) => {
                    if total > 0 {
                        break;
                    }
                    return Err(format!("http get read failed: {e}"));
                }
            }
        }
        if total == 0 {
            Err("http get empty".to_string())
        } else {
            Ok(total)
        }
    })
    .await
    .map_err(|_| "http get timeout".to_string())?
}

async fn resolve_reachable_live_target(
    cfg: &BenchConfig,
) -> Result<(String, u16, SocketAddr, f64), String> {
    let mut candidates: Vec<(String, u16)> = Vec::new();
    if let Some(ref custom) = cfg.live_probe_domain {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            if let Ok((h, p)) = parse_host_port(trimmed, 443) {
                candidates.push((h, p));
            }
        }
    } else {
        for &(h, p) in &[
            ("pclead.co.uk", 443),
            ("cloudflare.com", 443),
            ("ya.ru", 443),
            ("www.google.com", 443),
        ] {
            candidates.push((h.to_string(), p));
        }
    }

    let mut errors = Vec::new();
    for (host, port) in candidates {
        let addr = match resolve_ipv4_first(&host, port).await {
            Ok(a) => a,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let mut tls = match live_tls_connect(addr, &host, true, Duration::from_millis(3500)).await {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{host}:{port}: {e}"));
                continue;
            }
        };
        let mut samples = Vec::with_capacity(3);
        for _ in 0..3 {
            if let Ok((ms, _)) = live_http_head_once(&mut tls, &host, Duration::from_millis(2500)).await {
                samples.push(ms);
            } else if let Ok(mut fresh) =
                live_tls_connect(addr, &host, true, Duration::from_millis(3000)).await
            {
                if let Ok((ms, _)) =
                    live_http_head_once(&mut fresh, &host, Duration::from_millis(2500)).await
                {
                    samples.push(ms);
                    tls = fresh;
                }
            }
        }
        if !samples.is_empty() {
            samples.sort_by(|a, b| a.total_cmp(b));
            let median = samples[samples.len() / 2];
            return Ok((host, port, addr, median));
        }
        errors.push(format!("{host}:{port}: HTTP HEAD probe failed"));
    }

    Err(format!(
        "no reachable live TLS target over Wi-Fi ({})",
        errors.join("; ")
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_single_carrier_live(
    profile: &CarrierProfile,
    host: &str,
    connect_addr: SocketAddr,
    wifi_baseline_rtt_ms: f64,
    load_dur: Duration,
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> (ScenarioResult, CarrierRunMetrics) {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let base_rtt_rounded = wifi_baseline_rtt_ms.round().max(0.0) as u64;
    let relay = Arc::new(CarrierSimRelay::new_with_options(
        profile.clone(),
        1.0,
        base_rtt_rounded,
        Some(900),
    ));

    let live_target = RelayUpstreamTarget::LiveTcp {
        connect_addr,
        sni_match: host.to_string(),
    };
    let dpi_relay = relay
        .spawn_listener_for(io_rt.handle(), live_target.clone(), true, false)
        .expect("spawn live carrier dpi relay");
    let cgnat_relay = relay
        .spawn_listener_for(io_rt.handle(), live_target, true, true)
        .expect("spawn live carrier cgnat relay");

    // 1. Reactive TSPU DPI Probe against live TLS server
    let (dpi_unsplit_blocked, dpi_split_bypassed) = eng_rt.block_on(async {
        let unsplit_res =
            live_tls_connect(dpi_relay, host, false, Duration::from_millis(1200)).await;
        let blocked = if profile.dpi_sni_action == DpiAction::None {
            true
        } else {
            unsplit_res.is_err()
        };

        let mut split_ok = false;
        for _ in 0..2 {
            if let Ok(mut tls) =
                live_tls_connect(dpi_relay, host, true, Duration::from_millis(6000)).await
            {
                if live_http_head_once(&mut tls, host, Duration::from_millis(4500))
                    .await
                    .is_ok()
                {
                    split_ok = true;
                    break;
                }
            }
        }
        (blocked, split_ok)
    });
    let dpi_evasion_pass = dpi_unsplit_blocked && dpi_split_bypassed;

    // 2. 464XLAT / IPv6 Blackhole Failover Probe
    let ipv6_failover_ms = if profile.ipv6_blackhole {
        let acceptor = TlsAcceptor::from(tls_mat.server_config.clone());
        let blackhole_up = spawn_mock_upstream(
            io_rt.handle(),
            Some(acceptor),
            UpstreamBehavior::Socks5Echo { skip_init_64: true },
            FaultInjection {
                blackhole_count: usize::MAX,
                ..Default::default()
            },
        )
        .expect("spawn ipv6 blackhole mock");
        let ms = eng_rt.block_on(async {
            let mut bal = Balancer::new();
            let v6_dom = format!("{}-v6.co.uk", profile.id);
            bal.update_domains_list(&[v6_dom.clone(), host.to_string()]);
            let t0 = Instant::now();
            let _ = tokio::time::timeout(
                Duration::from_millis(90),
                bench_dial_upstream_ws(blackhole_up.addr, Some(tls_mat), true, true, true, None),
            )
            .await;
            bal.record_failure(1, 2, false, &v6_dom);
            if let Ok(mut tls) =
                live_tls_connect(dpi_relay, host, true, Duration::from_millis(3500)).await
            {
                if live_http_head_once(&mut tls, host, Duration::from_millis(3000))
                    .await
                    .is_ok()
                {
                    bal.record_useful_success(1, 2, false, host);
                }
            }
            t0.elapsed().as_secs_f64() * 1000.0
        });
        blackhole_up.cancel.cancel();
        ms
    } else {
        0.0
    };

    // 3. Baseline unloaded HEAD p50 + Concurrent Keep-Alive HEAD + GET Download Load over Wi-Fi
    let baseline_p50_ms = eng_rt.block_on(async {
        let mut base_rec = LatencyRecorder::new(32);
        if let Ok(mut tls) =
            live_tls_connect(dpi_relay, host, true, Duration::from_millis(4000)).await
        {
            for _ in 0..3 {
                if let Ok((ms, _)) =
                    live_http_head_once(&mut tls, host, Duration::from_millis(3000)).await
                {
                    base_rec.record_ns((ms * 1_000_000.0) as u64);
                }
            }
        }
        base_rec.summary().p50_ms.max(wifi_baseline_rtt_ms).max(1.0)
    });

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let chat_rec = Arc::new(Mutex::new(LatencyRecorder::new(1024)));
    let packets_sent = Arc::new(AtomicU64::new(0));
    let packets_verified = Arc::new(AtomicU64::new(0));
    let packets_dropped = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    // 2 keep-alive HEAD workers simulating interactive chat RPCs over real Wi-Fi + CarrierSimRelay
    for _ in 0..2 {
        let stop = Arc::clone(&stop_flag);
        let rec_c = Arc::clone(&chat_rec);
        let sent_c = Arc::clone(&packets_sent);
        let ver_c = Arc::clone(&packets_verified);
        let drp_c = Arc::clone(&packets_dropped);
        let tx_c = Arc::clone(&tx_bytes);
        let rx_c = Arc::clone(&rx_bytes);
        let c_tok = local_cancel.clone();
        let host_s = host.to_string();
        handles.push(eng_rt.spawn(async move {
            let mut conn = live_tls_connect(dpi_relay, &host_s, true, Duration::from_millis(4000))
                .await
                .ok();
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                if conn.is_none() {
                    conn = live_tls_connect(dpi_relay, &host_s, true, Duration::from_millis(4000))
                        .await
                        .ok();
                    if conn.is_none() {
                        drp_c.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        continue;
                    }
                }
                let tls = conn.as_mut().unwrap();
                sent_c.fetch_add(1, Ordering::Relaxed);
                match live_http_head_once(tls, &host_s, Duration::from_millis(3500)).await {
                    Ok((ms, rx_len)) => {
                        rec_c.lock().record_ns((ms * 1_000_000.0) as u64);
                        ver_c.fetch_add(1, Ordering::Relaxed);
                        tx_c.fetch_add(110, Ordering::Relaxed);
                        rx_c.fetch_add(rx_len as u64, Ordering::Relaxed);
                    }
                    Err(_) => {
                        drp_c.fetch_add(1, Ordering::Relaxed);
                        conn = None;
                    }
                }
            }
        }));
    }

    // 1 concurrent GET stream worker sharing the SAME RadioChannelState to induce bufferbloat
    {
        let stop = Arc::clone(&stop_flag);
        let tx_c = Arc::clone(&tx_bytes);
        let rx_c = Arc::clone(&rx_bytes);
        let c_tok = local_cancel.clone();
        let host_s = host.to_string();
        handles.push(eng_rt.spawn(async move {
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let Ok(mut tls) =
                    live_tls_connect(dpi_relay, &host_s, true, Duration::from_millis(4000)).await
                else {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    continue;
                };
                tx_c.fetch_add(110, Ordering::Relaxed);
                if let Ok(got) =
                    live_http_get_once(&mut tls, &host_s, 64 * 1024, Duration::from_millis(4000))
                        .await
                {
                    rx_c.fetch_add(got as u64, Ordering::Relaxed);
                }
            }
        }));
    }

    let mut timeseries = Vec::new();
    let sample_step = Duration::from_millis(250).min(load_dur / 2).max(Duration::from_millis(80));
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + load_dur;

    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(sample_step.min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let now_rx = rx_bytes.load(Ordering::Relaxed);
        let d_rx = now_rx.saturating_sub(prev_rx);
        prev_rx = now_rx;
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();

        let mbps = (d_rx as f64 * 8.0) / dt / 1_000_000.0;
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let lsnap = chat_rec.lock().summary();
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;
        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps,
            rps: packets_verified.load(Ordering::Relaxed) as f64 / (elapsed_ms.max(1) as f64 / 1000.0),
            cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: lsnap.p99_ms,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / load_dur.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb(
                &profile.id,
                phase_idx,
                phase_total,
                pct,
                mbps,
                lsnap.count as f64,
                lsnap.p50_ms,
                lsnap.p99_ms,
                cpu_pct,
            );
        }
    }

    // 4. Handover TTR & CGNAT Silent-Zombie Survival against live server
    let handover_ttr_ms = eng_rt.block_on(async {
        let t0 = Instant::now();
        relay.trigger_handover();
        let mut recovered = false;
        for _ in 0..4 {
            if let Ok(mut tls) =
                live_tls_connect(dpi_relay, host, true, Duration::from_millis(3500)).await
            {
                if live_http_head_once(&mut tls, host, Duration::from_millis(3000))
                    .await
                    .is_ok()
                {
                    recovered = true;
                    break;
                }
            }
        }
        if recovered {
            t0.elapsed().as_secs_f64() * 1000.0
        } else {
            4000.0
        }
    });

    stop_flag.store(true, Ordering::Release);
    eng_rt.block_on(async {
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    });

    let cgnat_recovery_pct = eng_rt.block_on(async {
        let mut recovered_trials = 0u32;
        let total_trials = 2u32;
        for _ in 0..total_trials {
            let Ok(mut tls) =
                live_tls_connect(cgnat_relay, host, true, Duration::from_millis(3500)).await
            else {
                continue;
            };
            if live_http_head_once(&mut tls, host, Duration::from_millis(3000))
                .await
                .is_err()
            {
                continue;
            }
            tokio::time::sleep(Duration::from_millis(980)).await;
            let stale = live_http_head_once(&mut tls, host, Duration::from_millis(350)).await;
            drop(tls);
            if stale.is_err() {
                if let Ok(mut fresh) =
                    live_tls_connect(cgnat_relay, host, true, Duration::from_millis(5500)).await
                {
                    if live_http_head_once(&mut fresh, host, Duration::from_millis(4000))
                        .await
                        .is_ok()
                    {
                        recovered_trials += 1;
                    }
                }
            }
        }
        (recovered_trials as f64 / total_trials as f64) * 100.0
    });

    local_cancel.cancel();
    let active_radio_ms = relay.active_radio_ms();
    let cgnat_zombies = relay.counters.cgnat_zombies_injected.load(Ordering::Relaxed);
    let rrc_wakeups = relay.counters.rrc_wakeups.load(Ordering::Relaxed);
    let faults_injected = relay.counters.faults_injected.load(Ordering::Relaxed);
    drop(relay);

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let total_tx = tx_bytes.load(Ordering::Relaxed);
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let total_mb = (total_tx + total_rx) as f64 / (1024.0 * 1024.0);
    let mbps = ((total_tx + total_rx) as f64 * 8.0) / wall_secs / 1_000_000.0;

    let lsnap = chat_rec.lock().summary();
    let sent = packets_sent.load(Ordering::Relaxed);
    let verified = packets_verified.load(Ordering::Relaxed);
    let dropped = packets_dropped.load(Ordering::Relaxed);
    let delivery_pct = if sent > 0 {
        ((verified as f64 / sent as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let loaded_p99_ms = lsnap.p99_ms.max(lsnap.p50_ms);
    let bufferbloat_ratio = (loaded_p99_ms / baseline_p50_ms.max(1.0)).max(1.0);
    let duty = (active_radio_ms / wall_ms as f64).clamp(0.05, 1.0);
    let modem_radio_tail_mw =
        profile.rrc_tail_power_mw * duty + (rrc_wakeups as f64 / wall_secs) * 6.5;

    let mut score_f = 0.0_f64;
    score_f += (delivery_pct / 100.0) * 350.0;
    score_f += if dpi_evasion_pass { 250.0 } else { 0.0 };
    score_f += (cgnat_recovery_pct / 100.0) * 150.0;
    let ttr_pts = (150.0 / (1.0 + handover_ttr_ms / 400.0)).clamp(0.0, 150.0);
    score_f += ttr_pts;
    let bloat_pts = (100.0 / (1.0 + ((bufferbloat_ratio - 1.0).max(0.0)) * 0.12)).clamp(0.0, 100.0);
    score_f += bloat_pts;
    let survival_score = score_f.round().clamp(0.0, 1000.0) as u32;

    let verdict = if survival_score >= 800 && dpi_evasion_pass && delivery_pct >= 95.0 {
        "PASS"
    } else if survival_score >= 600 && dpi_evasion_pass {
        "WARN"
    } else {
        "FAIL"
    }
    .to_string();

    let rss_mb = current_rss_mb();
    let scenario = finalize_scenario(
        ScenarioResult {
            id: format!("{}_live", profile.id),
            label: format!("RU {} Live Wi-Fi ({})", profile.name, verdict),
            transport: "tls13_split_live".to_string(),
            uplink: format!("live_wifi:{host}"),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: true,
            optimistic: false,
            duration_ms: wall_ms,
            bytes_tx: total_tx,
            bytes_rx: total_rx,
            throughput_mbps: mbps,
            rps: verified as f64 / wall_secs,
            latency_p50_ms: lsnap.p50_ms,
            latency_p95_ms: lsnap.p95_ms,
            latency_p99_ms: lsnap.p99_ms,
            latency_p999_ms: lsnap.p999_ms,
            latency_max_ms: lsnap.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_mb > 0.01 {
                cpu_ms / total_mb
            } else {
                0.0
            },
            wakeups,
            errors: dropped,
            recovery_ttr_ms: Some(handover_ttr_ms),
            pool_hits: verified,
            pool_misses: dropped,
            rss_mb,
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        0,
    );

    let metrics = CarrierRunMetrics {
        id: profile.id.clone(),
        name: profile.name.clone(),
        operator_group: profile.operator_group.clone(),
        survival_score,
        verdict,
        packet_delivery_pct: delivery_pct,
        packets_sent: sent,
        packets_verified: verified,
        packets_dropped: dropped,
        baseline_p50_ms,
        loaded_p99_ms,
        bufferbloat_ratio,
        throughput_mbps: mbps,
        dpi_unsplit_blocked,
        dpi_split_bypassed,
        dpi_evasion_pass,
        cgnat_zombies_injected: cgnat_zombies,
        cgnat_recovery_pct,
        ipv6_failover_ms,
        handover_ttr_ms,
        rrc_wakeups,
        modem_radio_tail_mw,
        engine_cpu_pct: cpu_pct,
        rss_mb,
        faults_injected,
    };

    (scenario, metrics)
}

#[allow(clippy::too_many_arguments)]
pub fn run_ru_carriers_live_suite(
    cfg: &BenchConfig,
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    start_phase: usize,
    total_phases: usize,
    progress: Option<&ProgressSink>,
) -> Result<(Vec<ScenarioResult>, CarrierSimReport), String> {
    if cfg.device_offline_confirmed {
        return Err("ru_carriers_live cannot run with --offline".to_string());
    }
    let profiles = resolve_carrier_profiles(cfg.carrier_profile.as_deref())?;
    let (host, port, connect_addr, wifi_baseline_rtt_ms) =
        io_rt.block_on(resolve_reachable_live_target(cfg))?;

    let total_secs = cfg.duration_secs.unwrap_or(60).clamp(15, 600);
    let per_carrier_secs = (total_secs as f64 / profiles.len().max(1) as f64).clamp(4.0, 20.0);
    let load_dur = Duration::from_secs_f64((per_carrier_secs * 0.55).clamp(2.5, 10.0));

    let mut scenarios = Vec::with_capacity(profiles.len());
    let mut carriers = Vec::with_capacity(profiles.len());

    for (idx, profile) in profiles.iter().enumerate() {
        if cancel_global.is_cancelled() {
            break;
        }
        let (sc, cm) = run_single_carrier_live(
            profile,
            &host,
            connect_addr,
            wifi_baseline_rtt_ms,
            load_dur,
            eng_rt,
            io_rt,
            tls_mat,
            cpu_tracker,
            cancel_global,
            start_phase + idx,
            total_phases,
            progress,
        );
        scenarios.push(sc);
        carriers.push(cm);
    }

    let carriers_passed = carriers.iter().filter(|c| c.verdict == "PASS").count();
    let carriers_warn = carriers.iter().filter(|c| c.verdict == "WARN").count();
    let carriers_failed = carriers.iter().filter(|c| c.verdict == "FAIL").count();
    let overall_survival_score = if carriers.is_empty() {
        0
    } else {
        (carriers.iter().map(|c| c.survival_score as u64).sum::<u64>() / carriers.len() as u64)
            as u32
    };

    let report = CarrierSimReport {
        profile_filter: cfg
            .carrier_profile
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "all".to_string()),
        mode_kind: "live_wifi".to_string(),
        live_target: Some(format!("{host}:{port}")),
        live_wifi_baseline_rtt_ms: wifi_baseline_rtt_ms,
        overall_survival_score,
        carriers_passed,
        carriers_warn,
        carriers_failed,
        carriers,
    };

    Ok((scenarios, report))
}

pub fn run_interactive_carrier_relay(
    profile_id: &str,
    upstream_spec: &str,
    listen_port: u16,
    sni_override: Option<&str>,
    duration_secs: Option<u64>,
) -> Result<(), String> {
    let profiles = resolve_carrier_profiles(Some(profile_id))?;
    let profile = profiles
        .into_iter()
        .next()
        .ok_or_else(|| format!("unknown carrier profile '{profile_id}'"))?;
    let (host, port) = parse_host_port(upstream_spec, 443)?;
    let sni_match = sni_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host.clone());

    let rt = crate::bench::mock_upstream::build_io_runtime(2)?;
    let (connect_addr, wifi_baseline_rtt_ms) = rt.block_on(async {
        let addr = resolve_ipv4_first(&host, port).await?;
        let mut rtts = Vec::new();
        for _ in 0..3 {
            let t0 = Instant::now();
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(2000), TcpStream::connect(addr)).await
            {
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
        rtts.sort_by(|a, b| a.total_cmp(b));
        let median = if rtts.is_empty() {
            0.0
        } else {
            rtts[rtts.len() / 2]
        };
        Ok::<(SocketAddr, f64), String>((addr, median))
    })?;

    let cgnat_real_ms = profile.cgnat_idle_real_secs.saturating_mul(1000).max(5000);
    let relay = CarrierSimRelay::new_with_options(
        profile.clone(),
        1.0,
        wifi_baseline_rtt_ms.round().max(0.0) as u64,
        Some(cgnat_real_ms),
    );
    let bound = relay.spawn_listener_on_port(
        rt.handle(),
        listen_port,
        RelayUpstreamTarget::LiveTcp {
            connect_addr,
            sni_match: sni_match.clone(),
        },
        true,
        true,
    )?;

    println!(
        "CarrierSimRelay active: listen=127.0.0.1:{} -> upstream={} ({}) | profile={} ({}) | sni='{}' | wifi_baseline_rtt={:.1}ms | cgnat={}s",
        bound.port(),
        connect_addr,
        upstream_spec,
        profile.id,
        profile.name,
        sni_match,
        wifi_baseline_rtt_ms,
        profile.cgnat_idle_real_secs
    );
    if let Some(d) = duration_secs {
        println!("Running for {d}s (local loopback relay only)...");
    } else {
        println!("Running indefinitely on 127.0.0.1 (press Ctrl+C to stop)...");
    }

    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let conns = relay.counters.accepted_conns.load(Ordering::Relaxed);
        let active = relay.counters.active_conns.load(Ordering::Relaxed);
        let blk = relay.counters.dpi_blocked_unsplit.load(Ordering::Relaxed);
        let pass = relay.counters.dpi_passed_split.load(Ordering::Relaxed);
        let zmb = relay.counters.cgnat_zombies_injected.load(Ordering::Relaxed);
        let rrc = relay.counters.rrc_wakeups.load(Ordering::Relaxed);
        let up_kb = relay.counters.bytes_uplink.load(Ordering::Relaxed) as f64 / 1024.0;
        let dn_kb = relay.counters.bytes_downlink.load(Ordering::Relaxed) as f64 / 1024.0;
        println!(
            "[relay {:>4}s] conns={} active={} dpi_block={} dpi_pass={} cgnat_zombies={} rrc_wakes={} up={:.1}KB dn={:.1}KB",
            started.elapsed().as_secs(),
            conns,
            active,
            blk,
            pass,
            zmb,
            rrc,
            up_kb,
            dn_kb
        );
        if let Some(d) = duration_secs {
            if started.elapsed() >= Duration::from_secs(d) {
                break;
            }
        }
    }

    drop(relay);
    Ok(())
}
