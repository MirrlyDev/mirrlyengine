#[cfg(feature = "bench-cli")]
pub mod bin_harness;
pub mod carrier_sim;
#[cfg(feature = "bench-cli")]
pub mod external_engine;
pub mod energy_survival;
pub mod metrics;
pub mod mock_upstream;
pub mod scenarios;
pub mod tls_cert;

use crate::bench::carrier_sim::{run_ru_carriers_live_suite, run_ru_carriers_suite};
pub use crate::bench::carrier_sim::{CarrierRunMetrics, CarrierSimReport};
use crate::bench::energy_survival::run_energy_survival_suite;
use crate::bench::metrics::{capture_process_resources, process_rss_bytes, EngineCpuTracker};
use crate::bench::mock_upstream::build_io_runtime;
use crate::bench::scenarios::{
    build_ab_comparison, compute_dial_budget_concurrency, run_chaos_recovery_scenario,
    run_chat_burst_scenario, run_cold_start_stampede, run_dirty_cellular_scenario,
    run_generation_churn_scenario, run_idle_wakeup_scenario, run_live_probes,
    run_media_flood_scenario, run_micro_suite, run_mixed_stampede_scenario,
    run_offline_battery_scenario, run_tspu_torture_scenario, IsolatedPipelineSpec, ProgressSink,
};
use crate::bench::tls_cert::IsolatedTlsMaterial;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BenchConfig {
    /// "quick" | "ab_compare" | "energy_soak" | "gauntlet" | "offline_battery" | "energy_survival" | "ru_carriers" | "ru_carriers_live" | "full"
    pub mode: String,
    pub duration_secs: Option<u64>,
    pub concurrency: Option<usize>,
    pub worker_threads: Option<usize>,
    pub inject_rtt_ms: u64,
    pub include_micro: bool,
    pub include_live_probe: bool,
    pub live_probe_domain: Option<String>,
    pub device_label: Option<String>,
    #[serde(default)]
    pub device_offline_confirmed: bool,
    #[serde(default)]
    pub engine_config_json: Option<String>,
    #[serde(default)]
    pub carrier_profile: Option<String>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            mode: "quick".to_string(),
            duration_secs: None,
            concurrency: None,
            worker_threads: None,
            inject_rtt_ms: 4,
            include_micro: true,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: None,
            device_offline_confirmed: false,
            engine_config_json: None,
            carrier_profile: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub worker_threads: usize,
    pub is_android: bool,
    pub device_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TimePoint {
    pub t_ms: u64,
    pub mbps: f64,
    pub rps: f64,
    pub cpu_pct: f64,
    pub rss_mb: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroBenchResult {
    pub name: String,
    pub category: String,
    pub iters: u64,
    pub ns_per_op: f64,
    pub p50_ns: f64,
    pub p99_ns: f64,
    pub throughput_mbps: f64,
    pub ops_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: String,
    pub label: String,
    pub transport: String,
    pub uplink: String,
    pub tls_enabled: bool,
    pub padding_enabled: bool,
    pub split_enabled: bool,
    pub optimistic: bool,
    pub duration_ms: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub throughput_mbps: f64,
    pub rps: f64,
    pub latency_p50_ms: f64,
    pub latency_p95_ms: f64,
    pub latency_p99_ms: f64,
    pub latency_p999_ms: f64,
    pub latency_max_ms: f64,
    pub engine_cpu_ms: f64,
    pub engine_cpu_pct: f64,
    pub cpu_ms_per_mb: f64,
    pub wakeups: u64,
    pub errors: u64,
    pub recovery_ttr_ms: Option<f64>,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub rss_mb: f64,
    #[serde(default)]
    pub rss_delta_mb: f64,
    #[serde(default)]
    pub active_tasks_leaked: u64,
    #[serde(default)]
    pub wakeup_rate_per_sec: f64,
    pub timeseries: Vec<TimePoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbComparison {
    pub title: String,
    pub baseline_id: String,
    pub variant_id: String,
    pub speed_delta_pct: f64,
    pub p99_delta_pct: f64,
    pub cpu_per_mb_delta_pct: f64,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveProbeSnapshot {
    pub mode: i32,
    pub domain: String,
    pub alive: bool,
    pub rtt_ms: i64,
    pub colo: String,
    pub stage: String,
    pub failure: String,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default)]
    pub success_count: usize,
    #[serde(default)]
    pub min_rtt_ms: i64,
    #[serde(default)]
    pub max_rtt_ms: i64,
    #[serde(default)]
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeakSpotDiagnostic {
    pub id: String,
    /// "pass" | "warn" | "fail"
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub metric_value: f64,
    pub threshold: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BenchSummary {
    pub score: u32,
    pub peak_mbps: f64,
    pub sustained_mbps: f64,
    pub chat_rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub avg_engine_cpu_pct: f64,
    pub cpu_ms_per_mb: f64,
    pub cpu_ms_per_1k_rpc: f64,
    pub peak_rss_mb: f64,
    pub recovery_ttr_ms: f64,
    pub pool_hit_ratio: f64,
    pub throttling_ratio: f64,
    pub total_errors: u64,
    pub total_wakeups: u64,
    #[serde(default)]
    pub offline_wakeups_per_sec: f64,
    #[serde(default)]
    pub chat_starvation_ratio: f64,
    #[serde(default)]
    pub max_rss_delta_mb: f64,
    #[serde(default)]
    pub zombie_sockets_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BinaryArtifactMeta {
    pub path: String,
    pub sha256: String,
    pub harness_mode: String,
    pub exported_cffi_count: usize,
    pub supports_internal_bench: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessResourceMetrics {
    pub os_cpu_user_ms: f64,
    pub os_cpu_kernel_ms: f64,
    pub os_cpu_total_ms: f64,
    pub peak_rss_mb: f64,
    pub voluntary_ctxt_switches: u64,
    pub nonvoluntary_ctxt_switches: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceHardwareMetrics {
    pub soc_temp_start_c: f64,
    pub soc_temp_end_c: f64,
    pub soc_temp_delta_c: f64,
    pub modem_temp_start_c: f64,
    pub modem_temp_end_c: f64,
    pub modem_temp_delta_c: f64,
    pub pmic_temp_start_c: f64,
    pub pmic_temp_end_c: f64,
    pub pmic_temp_delta_c: f64,
    pub battery_temp_start_c: f64,
    pub battery_temp_end_c: f64,
    pub battery_temp_delta_c: f64,
    pub avg_cpu_freq_start_mhz: f64,
    pub avg_cpu_freq_end_mhz: f64,
    pub charge_counter_start_uah: i64,
    pub charge_counter_end_uah: i64,
    pub charge_delta_uah: i64,
    pub battery_voltage_mv: i32,
    pub battery_level_pct: i32,
    pub is_charging: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QosTierSnapshot {
    pub qos_level: i32,
    pub label: String,
    pub throughput_mbps: f64,
    pub rps: f64,
    pub p99_ms: f64,
    pub cpu_pct: f64,
    pub cpu_ms_per_mb: f64,
    pub wakeups_per_sec: f64,
    pub est_power_mw: f64,
    pub delivery_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DomainFlowMetrics {
    pub domain: String,
    pub role: String,
    pub packets_ok: u64,
    pub faults_injected: u64,
    pub failovers: u64,
    pub avg_rtt_ms: f64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnergyBreakdown {
    pub active_crypto_io_mj: f64,
    pub wakeup_overhead_mj: f64,
    pub handshake_churn_mj: f64,
    pub idle_sleep_mj: f64,
    pub total_mj: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnergySurvivalReport {
    pub energy_score: u32,
    pub survival_score: u32,
    pub energy_mj_per_mb: f64,
    pub energy_mj_per_1k_rpc: f64,
    pub est_mah_per_100mb: f64,
    pub idle_sleep_power_mw: f64,
    pub active_power_mw: f64,
    pub sleep_wakeups_per_sec: f64,
    pub sleep_cpu_pct: f64,
    pub packet_delivery_pct: f64,
    pub packets_sent: u64,
    pub packets_verified: u64,
    pub packets_dropped: u64,
    pub screen_wake_survival_pct: f64,
    pub wake_first_byte_p50_ms: f64,
    pub wake_first_byte_p99_ms: f64,
    pub zombie_sockets_caught: u64,
    pub zombie_stalls_hit: u64,
    pub flowseal_4domain_balance_pct: f64,
    pub qos_cpu_reduction_pct: f64,
    pub qos_power_reduction_pct: f64,
    pub thermal_headroom_score: u32,
    #[serde(default)]
    pub thermal_heat_index: f64,
    #[serde(default)]
    pub modem_radio_tail_mw: f64,
    #[serde(default)]
    pub autonomous_qos_level_at_42c: i32,
    #[serde(default)]
    pub crypto_cpu_ns_per_kb: f64,
    #[serde(default)]
    pub ctx_switches_per_sec: f64,
    pub energy_breakdown: EnergyBreakdown,
    pub domain_flows: Vec<DomainFlowMetrics>,
    pub qos_tiers: Vec<QosTierSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub schema_version: u32,
    pub engine_version: String,
    pub platform: PlatformInfo,
    pub config: BenchConfig,
    pub started_at_unix_ms: u64,
    pub total_duration_ms: u64,
    pub summary: BenchSummary,
    pub micro_results: Vec<MicroBenchResult>,
    pub scenarios: Vec<ScenarioResult>,
    pub ab_comparisons: Vec<AbComparison>,
    pub live_probes: Vec<LiveProbeSnapshot>,
    #[serde(default)]
    pub diagnostics: Vec<WeakSpotDiagnostic>,
    #[serde(default)]
    pub hardware_offline_verified: bool,
    #[serde(default)]
    pub binary_meta: Option<BinaryArtifactMeta>,
    #[serde(default)]
    pub process_metrics: Option<ProcessResourceMetrics>,
    #[serde(default)]
    pub energy_survival: Option<EnergySurvivalReport>,
    #[serde(default)]
    pub carrier_sim: Option<CarrierSimReport>,
    #[serde(default)]
    pub device_hardware: Option<DeviceHardwareMetrics>,
    #[serde(default)]
    pub effective_settings: Option<serde_json::Value>,
    #[serde(default)]
    pub autopilot_snapshot: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchStatus {
    pub state: String,
    pub run_id: u64,
    pub mode: String,
    pub phase: String,
    pub phase_index: usize,
    pub phase_total: usize,
    pub progress_percent: f64,
    pub elapsed_ms: u64,
    pub live_throughput_mbps: f64,
    pub live_rps: f64,
    pub live_p50_ms: f64,
    pub live_p99_ms: f64,
    pub live_engine_cpu_pct: f64,
    pub live_rss_mb: f64,
    pub error: Option<String>,
    pub report: Option<BenchReport>,
}

impl Default for BenchStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            run_id: 0,
            mode: "quick".to_string(),
            phase: "idle".to_string(),
            phase_index: 0,
            phase_total: 0,
            progress_percent: 0.0,
            elapsed_ms: 0,
            live_throughput_mbps: 0.0,
            live_rps: 0.0,
            live_p50_ms: 0.0,
            live_p99_ms: 0.0,
            live_engine_cpu_pct: 0.0,
            live_rss_mb: 0.0,
            error: None,
            report: None,
        }
    }
}

struct ActiveBenchControl {
    run_id: u64,
    cancel: CancellationToken,
}

static BENCH_STATUS: Lazy<Mutex<BenchStatus>> = Lazy::new(|| Mutex::new(BenchStatus::default()));
static ACTIVE_CONTROL: Lazy<Mutex<Option<ActiveBenchControl>>> = Lazy::new(|| Mutex::new(None));
static NEXT_RUN_ID: AtomicU64 = AtomicU64::new(1);

pub fn get_status_snapshot() -> BenchStatus {
    BENCH_STATUS.lock().clone()
}

pub fn get_status_json() -> String {
    serde_json::to_string(&get_status_snapshot()).unwrap_or_else(|_| "{}".to_string())
}

pub fn stop_benchmark() -> i32 {
    let mut ctrl = ACTIVE_CONTROL.lock();
    if let Some(active) = ctrl.take() {
        active.cancel.cancel();
        let mut st = BENCH_STATUS.lock();
        if st.run_id == active.run_id && st.state == "running" {
            st.state = "cancelled".to_string();
        }
        return 0;
    }
    0
}

pub fn start_benchmark_from_json(config_json: &str) -> i32 {
    let cfg: BenchConfig = if config_json.trim().is_empty() {
        BenchConfig::default()
    } else {
        match serde_json::from_str(config_json) {
            Ok(c) => c,
            Err(e) => {
                let mut st = BENCH_STATUS.lock();
                st.state = "error".to_string();
                st.error = Some(format!("invalid bench config: {e}"));
                return -1;
            }
        }
    };

    // Cancel any existing run before launching a new one
    stop_benchmark();

    let run_id = NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed);
    let cancel = CancellationToken::new();
    {
        let mut ctrl = ACTIVE_CONTROL.lock();
        *ctrl = Some(ActiveBenchControl {
            run_id,
            cancel: cancel.clone(),
        });
    }
    {
        let mut st = BENCH_STATUS.lock();
        *st = BenchStatus {
            state: "running".to_string(),
            run_id,
            mode: cfg.mode.clone(),
            phase: "initializing".to_string(),
            phase_index: 0,
            phase_total: 1,
            progress_percent: 0.0,
            elapsed_ms: 0,
            live_throughput_mbps: 0.0,
            live_rps: 0.0,
            live_p50_ms: 0.0,
            live_p99_ms: 0.0,
            live_engine_cpu_pct: 0.0,
            live_rss_mb: process_rss_bytes() as f64 / (1024.0 * 1024.0),
            error: None,
            report: None,
        };
    }

    let started = Instant::now();
    std::thread::Builder::new()
        .name("mirrly-bench-ctrl".to_string())
        .spawn(move || {
            let sink: ProgressSink = Arc::new(
                move |phase, idx, total, pct, mbps, rps, p50, p99, cpu_pct| {
                    let mut st = BENCH_STATUS.lock();
                    if st.run_id != run_id || st.state != "running" {
                        return;
                    }
                    st.phase = phase.to_string();
                    st.phase_index = idx;
                    st.phase_total = total;
                    st.progress_percent = pct.clamp(0.0, 99.5);
                    st.elapsed_ms = started.elapsed().as_millis() as u64;
                    st.live_throughput_mbps = mbps;
                    st.live_rps = rps;
                    st.live_p50_ms = p50;
                    st.live_p99_ms = p99;
                    st.live_engine_cpu_pct = cpu_pct;
                    st.live_rss_mb = process_rss_bytes() as f64 / (1024.0 * 1024.0);
                },
            );

            let res = run_blocking(cfg, cancel.clone(), Some(sink));
            {
                let mut ctrl = ACTIVE_CONTROL.lock();
                if ctrl.as_ref().is_some_and(|a| a.run_id == run_id) {
                    *ctrl = None;
                }
            }
            let mut st = BENCH_STATUS.lock();
            if st.run_id != run_id {
                return;
            }
            match res {
                Ok(report) => {
                    st.state = if cancel.is_cancelled() {
                        "cancelled".to_string()
                    } else {
                        "completed".to_string()
                    };
                    st.phase = "done".to_string();
                    st.progress_percent = 100.0;
                    st.elapsed_ms = report.total_duration_ms;
                    st.live_throughput_mbps = report.summary.sustained_mbps;
                    st.live_rps = report.summary.chat_rps;
                    st.live_p50_ms = report.summary.p50_ms;
                    st.live_p99_ms = report.summary.p99_ms;
                    st.live_engine_cpu_pct = report.summary.avg_engine_cpu_pct;
                    st.live_rss_mb = report.summary.peak_rss_mb;
                    st.report = Some(report);
                }
                Err(e) => {
                    st.state = "error".to_string();
                    st.error = Some(e);
                }
            }
        })
        .map_err(|e| {
            let mut st = BENCH_STATUS.lock();
            st.state = "error".to_string();
            st.error = Some(format!("failed to spawn bench controller: {e}"));
        })
        .ok();

    0
}

fn spec_socks5_worker_chat(optimistic: bool) -> IsolatedPipelineSpec {
    IsolatedPipelineSpec {
        id: if optimistic {
            "chat_socks5_opt"
        } else {
            "chat_socks5_safe"
        },
        label: if optimistic {
            "SOCKS5 Chat (Opt)"
        } else {
            "SOCKS5 Chat (Safe)"
        },
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: optimistic,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    }
}

fn spec_mtproto_faketls_chat(padding: bool, split: bool, id: &'static str, label: &'static str) -> IsolatedPipelineSpec {
    IsolatedPipelineSpec {
        id,
        label,
        is_socks5: false,
        is_flowseal: true,
        is_faketls: true,
        optimistic_socks5: false,
        use_tls: true,
        tls_padding: padding,
        tls_split: split,
        warm_pool: true,
        is_media: false,
    }
}

fn evaluate_weak_spots(
    cfg: &BenchConfig,
    summary: &BenchSummary,
    scenarios: &[ScenarioResult],
    energy: Option<&EnergySurvivalReport>,
    carrier_sim: Option<&CarrierSimReport>,
) -> Vec<WeakSpotDiagnostic> {
    let mut diags = Vec::new();

    // 1. Offline / Dead-Net Spin-Loop check
    if let Some(off) = scenarios.iter().find(|s| s.id == "offline_battery") {
        let wu_s = off.wakeup_rate_per_sec;
        let sev = if wu_s > 25.0 || off.engine_cpu_pct > 2.5 {
            "fail"
        } else if wu_s > 8.0 || off.engine_cpu_pct > 1.0 {
            "warn"
        } else {
            "pass"
        };
        let detail = format!(
            "{:.1}/s wakeups, {:.2}% CPU, cooldown blocked {} dials, tunnel TTR {:.0} ms",
            wu_s, off.engine_cpu_pct, off.pool_hits, off.recovery_ttr_ms.unwrap_or(0.0)
        );
        diags.push(WeakSpotDiagnostic {
            id: "offline_spin_loop".to_string(),
            severity: sev.to_string(),
            title: "Offline Spin-Loop".to_string(),
            detail,
            metric_value: wu_s,
            threshold: 25.0,
        });

        let ttr = off.recovery_ttr_ms.unwrap_or(0.0);
        let ttr_sev = if ttr > 1500.0 {
            "fail"
        } else if ttr > 600.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "tunnel_recovery".to_string(),
            severity: ttr_sev.to_string(),
            title: "Tunnel Exit Recovery".to_string(),
            detail: format!("First byte after offline: {:.1} ms (target < 600 ms)", ttr),
            metric_value: ttr,
            threshold: 600.0,
        });
    }

    // 2. Chat Starvation under Mixed Media + Cancel Storm
    if scenarios.iter().any(|s| s.id == "mixed_stampede") {
        let ratio = summary.chat_starvation_ratio;
        let sev = if ratio > 6.0 {
            "fail"
        } else if ratio > 3.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "chat_starvation".to_string(),
            severity: sev.to_string(),
            title: "Chat Priority / DialBudget".to_string(),
            detail: format!("Chat p99 multiplier under storm: {:.2}x (limit < 3.0x)", ratio),
            metric_value: ratio,
            threshold: 3.0,
        });
    }

    // 3. TSPU / DPI Resilience & Bounded Failover
    if let Some(tspu) = scenarios.iter().find(|s| s.id == "tspu_torture") {
        let ttr = tspu.recovery_ttr_ms.unwrap_or(0.0);
        let sev = if tspu.active_tasks_leaked > 2 || ttr > 1500.0 {
            "fail"
        } else if tspu.active_tasks_leaked > 0 || ttr > 750.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "tspu_failover".to_string(),
            severity: sev.to_string(),
            title: "TSPU RST & Blackhole".to_string(),
            detail: format!(
                "Failover TTR {:.0} ms, leaked sockets: {}, handled faults: {}",
                ttr, tspu.active_tasks_leaked, tspu.errors
            ),
            metric_value: ttr,
            threshold: 750.0,
        });
    }

    // 4. Dirty Cellular Micro-Chunk Overhead (13B fragments + jitter)
    if let Some(dirty) = scenarios.iter().find(|s| s.id == "dirty_cellular") {
        let sev = if dirty.cpu_ms_per_mb > 2500.0 || dirty.errors > 2 || dirty.latency_p99_ms > 1500.0 {
            "fail"
        } else if dirty.cpu_ms_per_mb > 750.0 || dirty.latency_p99_ms > 800.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "dirty_cellular_frag".to_string(),
            severity: sev.to_string(),
            title: "13B Fragment Overhead".to_string(),
            detail: format!(
                "{:.1} ms CPU/MB under 13B fragments, p99 {:.1} ms",
                dirty.cpu_ms_per_mb, dirty.latency_p99_ms
            ),
            metric_value: dirty.cpu_ms_per_mb,
            threshold: 750.0,
        });
    }

    // 5. Cold Start Stampede
    if let Some(cold) = scenarios.iter().find(|s| s.id == "cold_start_stampede") {
        let sev = if cold.errors > 1 || cold.latency_p99_ms > 1000.0 {
            "fail"
        } else if cold.latency_p99_ms > 450.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "cold_start_stampede".to_string(),
            severity: sev.to_string(),
            title: "Cold TLS Stampede".to_string(),
            detail: format!(
                "12-16 concurrent cold handshakes: p99 {:.1} ms, errors {}",
                cold.latency_p99_ms, cold.errors
            ),
            metric_value: cold.latency_p99_ms,
            threshold: 450.0,
        });
    }

    // 6. RSS Memory Bloat & Zombie Socket Leak
    if summary.zombie_sockets_total > 0 || summary.max_rss_delta_mb > 1.0 {
        let z = summary.zombie_sockets_total;
        let rss_d = summary.max_rss_delta_mb;
        let sev = if z > 3 || rss_d > 40.0 {
            "fail"
        } else if z > 0 || rss_d > 20.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "memory_and_zombies".to_string(),
            severity: sev.to_string(),
            title: "Memory & Zombie Sockets".to_string(),
            detail: format!("Max RSS growth +{:.1} MB, lingering sockets: {}", rss_d, z),
            metric_value: rss_d,
            threshold: 20.0,
        });
    }

    // 7. Thermal Throttling & Stability (when media/soak ran)
    if scenarios.iter().any(|s| s.id.contains("media") || s.id.contains("soak") || s.id == "mixed_stampede") {
        let tr = summary.throttling_ratio;
        let sev = if tr < 0.55 {
            "fail"
        } else if tr < 0.80 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "thermal_stability".to_string(),
            severity: sev.to_string(),
            title: "Throughput Stability".to_string(),
            detail: format!("Tail/head ratio {:.0}%, sustained {:.1} Mbps", tr * 100.0, summary.sustained_mbps),
            metric_value: tr * 100.0,
            threshold: 80.0,
        });
    }

    if cfg.mode.eq_ignore_ascii_case("offline_battery") && !cfg.device_offline_confirmed {
        diags.push(WeakSpotDiagnostic {
            id: "os_network_online_warning".to_string(),
            severity: "warn".to_string(),
            title: "OS Network Still Online".to_string(),
            detail: "Used software blackhole; disable Wi-Fi/LTE for pure radio drain audit".to_string(),
            metric_value: 0.0,
            threshold: 1.0,
        });
    }

    if let Some(es) = energy {
        let del_sev = if es.packet_delivery_pct < 95.0 {
            "fail"
        } else if es.packet_delivery_pct < 99.5 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "es_packet_delivery".to_string(),
            severity: del_sev.to_string(),
            title: "4-Domain Packet Delivery".to_string(),
            detail: format!(
                "{:.2}% verified ({}/{} ok, {} dropped), 4-domain balance {:.0}%",
                es.packet_delivery_pct,
                es.packets_verified,
                es.packets_sent,
                es.packets_dropped,
                es.flowseal_4domain_balance_pct
            ),
            metric_value: es.packet_delivery_pct,
            threshold: 99.5,
        });

        let wake_sev = if es.screen_wake_survival_pct < 85.0 {
            "fail"
        } else if es.screen_wake_survival_pct < 95.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "es_screen_wake_survival".to_string(),
            severity: wake_sev.to_string(),
            title: "Screen OFF/ON Wake Survival".to_string(),
            detail: format!(
                "{:.1}% 1st-try survival, p99 {:.1} ms, evicted {} zombie sockets",
                es.screen_wake_survival_pct, es.wake_first_byte_p99_ms, es.zombie_sockets_caught
            ),
            metric_value: es.screen_wake_survival_pct,
            threshold: 95.0,
        });

        let sleep_sev = if es.sleep_wakeups_per_sec > 20.0 || es.sleep_cpu_pct > 1.5 {
            "fail"
        } else if es.sleep_wakeups_per_sec > 6.0 || es.sleep_cpu_pct > 0.5 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "es_sleep_quiescence".to_string(),
            severity: sleep_sev.to_string(),
            title: "Screen-OFF Standby Drain".to_string(),
            detail: format!(
                "{:.2} mW est, {:.1}/s wakeups, {:.2}% CPU during dormancy",
                es.idle_sleep_power_mw, es.sleep_wakeups_per_sec, es.sleep_cpu_pct
            ),
            metric_value: es.sleep_wakeups_per_sec,
            threshold: 6.0,
        });

        let qos_sev = if es.qos_tiers.len() >= 3 && es.qos_power_reduction_pct < 0.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "es_thermal_qos_scaling".to_string(),
            severity: qos_sev.to_string(),
            title: "Adaptive Thermal QoS".to_string(),
            detail: format!(
                "Power delta {:+.1}%, CPU delta {:+.1}%, thermal score {}/100",
                -es.qos_power_reduction_pct, -es.qos_cpu_reduction_pct, es.thermal_headroom_score
            ),
            metric_value: es.thermal_headroom_score as f64,
            threshold: 60.0,
        });
    }

    if let Some(cs) = carrier_sim {
        let all_dpi_ok = cs.carriers.iter().all(|c| c.dpi_evasion_pass);
        let dpi_passed_cnt = cs.carriers.iter().filter(|c| c.dpi_evasion_pass).count();
        diags.push(WeakSpotDiagnostic {
            id: "ru_carriers_dpi_evasion".to_string(),
            severity: if all_dpi_ok { "pass" } else { "fail" }.to_string(),
            title: "RU Carriers Reactive TSPU DPI".to_string(),
            detail: format!(
                "{}/{} carriers passed unsplit-block + split-bypass check",
                dpi_passed_cnt,
                cs.carriers.len()
            ),
            metric_value: dpi_passed_cnt as f64,
            threshold: cs.carriers.len() as f64,
        });

        let overall_sev = if cs.carriers_failed > 0 {
            "fail"
        } else if cs.carriers_warn > 0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "ru_carriers_survival".to_string(),
            severity: overall_sev.to_string(),
            title: "RU Carriers Survival Matrix".to_string(),
            detail: format!(
                "Overall {}/1000 ({} PASS, {} WARN, {} FAIL)",
                cs.overall_survival_score, cs.carriers_passed, cs.carriers_warn, cs.carriers_failed
            ),
            metric_value: cs.overall_survival_score as f64,
            threshold: 800.0,
        });
    }

    diags
}

pub struct OpenScoreInputs {
    pub is_micro_traffic: bool,
    pub unmeasured_attach: bool,
    pub energy_mj_per_mb: f64,
    pub energy_mj_per_1k_rpc: f64,
    pub idle_sleep_power_mw: f64,
    pub sleep_wakeups_per_sec: f64,
    pub sleep_cpu_pct: f64,
    pub thermal_headroom_score: u32,
    pub wake_pct: f64,
    pub delivery_pct: f64,
    pub sustained_mbps: f64,
    pub rps: f64,
    pub p50_ms: f64,
}

/// Open-ended Reference-1000 energy & efficiency score (1000 = Reference Baseline, uncapped
/// above 1000 with logarithmic overdrive for low mJ/MB, high speed, fast TTFB, and silent sleep).
pub fn compute_open_energy_score(inp: &OpenScoreInputs) -> u32 {
    let eff_base = if inp.unmeasured_attach {
        150.0
    } else if !inp.is_micro_traffic && inp.energy_mj_per_mb > 0.0 {
        let base = 300.0 / (1.0 + inp.energy_mj_per_mb / 12.0);
        let overdrive = if inp.energy_mj_per_mb < 10.0 {
            120.0 * (10.0 / inp.energy_mj_per_mb.max(0.05)).ln()
        } else {
            0.0
        };
        base + overdrive
    } else if inp.energy_mj_per_1k_rpc > 0.0 {
        let base = 300.0 / (1.0 + inp.energy_mj_per_1k_rpc / 600.0);
        let overdrive = if inp.energy_mj_per_1k_rpc < 600.0 {
            90.0 * (600.0 / inp.energy_mj_per_1k_rpc.max(1.0)).ln()
        } else {
            0.0
        };
        base + overdrive
    } else {
        150.0
    };

    let sleep_base = 250.0 / (1.0 + (inp.idle_sleep_power_mw - 0.45).max(0.0) * 0.12);
    let silent_bonus = if inp.sleep_wakeups_per_sec <= 0.1 && inp.sleep_cpu_pct <= 0.01 {
        40.0
    } else {
        0.0
    };
    let sleep_pts = sleep_base + silent_bonus;

    let thermal_pts = (inp.thermal_headroom_score as f64 / 100.0) * 200.0;
    let reliability_pts = inp.wake_pct * 1.5 + inp.delivery_pct;

    let speed_overdrive = if inp.delivery_pct >= 95.0 {
        if !inp.is_micro_traffic && inp.sustained_mbps > 500.0 {
            85.0 * (inp.sustained_mbps / 500.0).ln()
        } else if inp.is_micro_traffic {
            let lat_bonus = if inp.p50_ms > 0.0 && inp.p50_ms < 200.0 {
                70.0 * (200.0 / inp.p50_ms.max(1.0)).ln()
            } else {
                0.0
            };
            let rps_bonus = if inp.rps > 8.0 {
                55.0 * (inp.rps / 8.0).ln()
            } else {
                0.0
            };
            lat_bonus + rps_bonus
        } else {
            0.0
        }
    } else {
        0.0
    };

    let delivery_gate = if inp.delivery_pct < 50.0 {
        (inp.delivery_pct / 50.0).clamp(0.05, 1.0)
    } else {
        1.0
    };

    ((eff_base + sleep_pts + thermal_pts + reliability_pts + speed_overdrive) * delivery_gate)
        .round()
        .max(0.0) as u32
}

fn compute_summary(
    micro: &[MicroBenchResult],
    scenarios: &[ScenarioResult],
    chat_starvation_ratio: f64,
) -> BenchSummary {
    let mut peak_mbps: f64 = 0.0;
    let mut media_mbps_sum = 0.0;
    let mut media_cnt = 0usize;
    let mut chat_rps_sum = 0.0;
    let mut chat_cnt = 0usize;
    let mut chat_p50_sum = 0.0;
    let mut chat_p95_sum = 0.0;
    let mut chat_p99_sum = 0.0;
    let mut chat_lat_cnt = 0usize;
    let mut any_p50_sum = 0.0;
    let mut any_p95_sum = 0.0;
    let mut any_p99_sum = 0.0;
    let mut any_lat_cnt = 0usize;
    let mut cpu_pct_sum = 0.0;
    let mut cpu_ms_total = 0.0;
    let mut mb_total = 0.0;
    let mut media_cpu_ms = 0.0;
    let mut media_mb_total = 0.0;
    let mut rpc_total = 0u64;
    let mut chat_cpu_ms = 0.0;
    let mut peak_rss_mb: f64 = 0.0;
    let mut max_rss_delta_mb: f64 = 0.0;
    let mut zombie_sockets_total: u64 = 0;
    let mut recovery_ttr_ms = 0.0;
    let mut hits = 0u64;
    let mut misses = 0u64;
    let mut errors = 0u64;
    let mut wakeups = 0u64;
    let mut throttling_ratio = 1.0f64;

    for s in scenarios {
        for tp in &s.timeseries {
            if tp.mbps > peak_mbps {
                peak_mbps = tp.mbps;
            }
            if tp.rss_mb > peak_rss_mb {
                peak_rss_mb = tp.rss_mb;
            }
        }
        if s.throughput_mbps > peak_mbps {
            peak_mbps = s.throughput_mbps;
        }
        if s.rss_mb > peak_rss_mb {
            peak_rss_mb = s.rss_mb;
        }
        if s.rss_delta_mb > max_rss_delta_mb {
            max_rss_delta_mb = s.rss_delta_mb;
        }
        zombie_sockets_total = zombie_sockets_total.saturating_add(s.active_tasks_leaked);
        let s_mb = (s.bytes_rx + s.bytes_tx) as f64 / (1024.0 * 1024.0);
        if s.id.contains("media")
            || s.id.contains("soak")
            || s.id == "mixed_stampede"
            || s.id == "es_4domain_delivery"
            || s.id == "es_qos_thermal"
        {
            media_mbps_sum += s.throughput_mbps;
            media_cnt += 1;
            media_cpu_ms += s.engine_cpu_ms;
            media_mb_total += s_mb;
            if s.timeseries.len() >= 4 {
                let q = s.timeseries.len() / 4;
                let head: f64 = s.timeseries[..q].iter().map(|t| t.mbps).sum::<f64>() / q as f64;
                let tail: f64 = s.timeseries[s.timeseries.len() - q..]
                    .iter()
                    .map(|t| t.mbps)
                    .sum::<f64>()
                    / q as f64;
                if head > 1.0 {
                    throttling_ratio = (tail / head).clamp(0.05, 2.0);
                }
            }
        }
        if s.id.contains("chat")
            || s.id == "cold_start_stampede"
            || s.id == "mixed_stampede"
            || s.id == "es_4domain_delivery"
            || s.id == "es_screen_lifecycle"
        {
            chat_rps_sum += s.rps;
            chat_cnt += 1;
            rpc_total += (s.rps * (s.duration_ms as f64 / 1000.0)).round() as u64;
            chat_cpu_ms += s.engine_cpu_ms;
            if s.latency_p50_ms > 0.0 {
                chat_p50_sum += s.latency_p50_ms;
                chat_p95_sum += s.latency_p95_ms;
                chat_p99_sum += s.latency_p99_ms;
                chat_lat_cnt += 1;
            }
        }
        if s.latency_p50_ms > 0.0 {
            any_p50_sum += s.latency_p50_ms;
            any_p95_sum += s.latency_p95_ms;
            any_p99_sum += s.latency_p99_ms;
            any_lat_cnt += 1;
        }
        if let Some(ttr) = s.recovery_ttr_ms {
            recovery_ttr_ms = ttr;
        }
        cpu_pct_sum += s.engine_cpu_pct;
        cpu_ms_total += s.engine_cpu_ms;
        mb_total += s_mb;
        hits += s.pool_hits;
        misses += s.pool_misses;
        errors += s.errors;
        wakeups += s.wakeups;
    }

    let sustained_mbps = if media_cnt > 0 {
        media_mbps_sum / media_cnt as f64
    } else if !scenarios.is_empty() {
        scenarios.iter().map(|s| s.throughput_mbps).sum::<f64>() / scenarios.len() as f64
    } else {
        0.0
    };
    let chat_rps = if chat_cnt > 0 {
        chat_rps_sum / chat_cnt as f64
    } else {
        0.0
    };
    let (p50_ms, p95_ms, p99_ms) = if chat_lat_cnt > 0 {
        (
            chat_p50_sum / chat_lat_cnt as f64,
            chat_p95_sum / chat_lat_cnt as f64,
            chat_p99_sum / chat_lat_cnt as f64,
        )
    } else if any_lat_cnt > 0 {
        (
            any_p50_sum / any_lat_cnt as f64,
            any_p95_sum / any_lat_cnt as f64,
            any_p99_sum / any_lat_cnt as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    let avg_engine_cpu_pct = if !scenarios.is_empty() {
        cpu_pct_sum / scenarios.len() as f64
    } else {
        0.0
    };
    let cpu_ms_per_mb = if media_mb_total > 0.1 {
        media_cpu_ms / media_mb_total
    } else if mb_total > 0.01 {
        cpu_ms_total / mb_total
    } else {
        0.0
    };
    let cpu_ms_per_1k_rpc = if rpc_total > 0 {
        (chat_cpu_ms * 1000.0) / rpc_total as f64
    } else {
        0.0
    };
    let pool_hit_ratio = if hits + misses > 0 {
        (hits as f64 / (hits + misses) as f64) * 100.0
    } else {
        0.0
    };

    // Composite engineering score (Reference-1000 scale with open overdrive above reference):
    // Throughput (450 ref) + Chat RPS (220 ref) + Chat Latency (160) + Thermal Stability (110)
    // + Crypto micro-kernel speed (120 ref) + smooth log overdrive beyond reference saturation.
    let throughput_pts = if sustained_mbps > 530.0 {
        450.0 + 75.0 * (sustained_mbps / 530.0).ln()
    } else {
        (sustained_mbps * 0.85).max(0.0)
    };
    let chat_pts = if chat_rps > 1467.0 {
        220.0 + 45.0 * (chat_rps / 1467.0).ln()
    } else {
        (chat_rps * 0.15).max(0.0)
    };
    let latency_pts = if p99_ms > 0.0 {
        160.0 / (1.0 + p99_ms * 0.05)
    } else {
        100.0
    };
    let stability_pts = (throttling_ratio * 100.0).clamp(0.0, 110.0);
    let micro_bonus = micro
        .first()
        .map(|m| {
            if m.throughput_mbps > 18_000.0 {
                120.0 + 35.0 * (m.throughput_mbps / 18_000.0).ln()
            } else {
                (m.throughput_mbps / 150.0).max(0.0)
            }
        })
        .unwrap_or(0.0);
    let score_f = throughput_pts + chat_pts + latency_pts + stability_pts + micro_bonus;

    let offline_wakeups_per_sec = scenarios
        .iter()
        .find(|s| s.id == "offline_battery")
        .map(|s| s.wakeup_rate_per_sec)
        .unwrap_or(0.0);

    BenchSummary {
        score: score_f.round().max(0.0) as u32,
        peak_mbps,
        sustained_mbps,
        chat_rps,
        p50_ms,
        p95_ms,
        p99_ms,
        avg_engine_cpu_pct,
        cpu_ms_per_mb,
        cpu_ms_per_1k_rpc,
        peak_rss_mb,
        recovery_ttr_ms,
        pool_hit_ratio,
        throttling_ratio,
        total_errors: errors,
        total_wakeups: wakeups,
        offline_wakeups_per_sec,
        chat_starvation_ratio,
        max_rss_delta_mb,
        zombie_sockets_total,
    }
}

pub fn run_blocking(
    cfg: BenchConfig,
    cancel: CancellationToken,
    progress: Option<ProgressSink>,
) -> Result<BenchReport, String> {
    let started_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Some(ref cfg_json) = cfg.engine_config_json {
        if !cfg_json.trim().is_empty() {
            let _ = crate::apply_engine_settings_json(cfg_json);
        }
    }
    let proc_start = capture_process_resources();
    let hw_start = metrics::capture_device_hardware_snapshot();
    let t_start = Instant::now();

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let worker_threads = cfg
        .worker_threads
        .unwrap_or_else(|| {
            let requested = crate::requested_runtime_threads();
            if requested > 0 {
                requested
            } else {
                let (min_t, max_t) = crate::platform::default_runtime_thread_bounds();
                cpu_cores.clamp(min_t, max_t)
            }
        })
        .clamp(1, 16);

    let cpu_tracker = EngineCpuTracker::new();
    let eng_rt = cpu_tracker.build_engine_runtime(worker_threads)?;
    let io_rt = build_io_runtime(worker_threads.min(4))?;
    let tls_mat = Arc::new(IsolatedTlsMaterial::generate()?);
    let conc = compute_dial_budget_concurrency(&cfg);

    let mode = cfg.mode.trim().to_ascii_lowercase();
    let quick = mode == "quick";
    let is_ab = mode == "ab_compare" || mode == "full";
    let is_soak = mode == "energy_soak";
    let is_gauntlet = mode == "gauntlet";
    let is_offline_battery = mode == "offline_battery";
    let is_energy_survival =
        mode == "energy_survival" || mode == "proxy_thermal_audit" || mode == "blackbox_thermal";
    let is_ru_carriers = mode == "ru_carriers" || mode == "carriers";
    let is_ru_carriers_live = mode == "ru_carriers_live" || mode == "carriers_live";

    if is_ru_carriers_live && cfg.device_offline_confirmed {
        return Err("ru_carriers_live cannot run with --offline".to_string());
    }

    let total_phases = match mode.as_str() {
        "ab_compare" | "full" => 8,
        "energy_soak" => 3,
        "energy_survival" | "proxy_thermal_audit" | "blackbox_thermal" => 5,
        "ru_carriers" | "carriers" | "ru_carriers_live" | "carriers_live" => {
            let cnt = crate::bench::carrier_sim::resolve_carrier_profiles(cfg.carrier_profile.as_deref())
                .map(|v| v.len())
                .unwrap_or(6);
            1 + cnt
        }
        "gauntlet" => {
            if cfg.include_live_probe {
                8
            } else {
                7
            }
        }
        "offline_battery" => {
            if cfg.include_live_probe && !cfg.device_offline_confirmed {
                3
            } else {
                2
            }
        }
        _ => 6,
    };

    let report_phase = |phase: &str, idx: usize| {
        if let Some(ref cb) = progress {
            cb(
                phase,
                idx,
                total_phases,
                (idx as f64 / total_phases as f64) * 100.0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
            );
        }
    };

    let micro_results = if cfg.include_micro && !cancel.is_cancelled() {
        report_phase("micro_crypto", 0);
        run_micro_suite(quick)
    } else {
        Vec::new()
    };

    let mut scenarios = Vec::new();
    let mut ab_comparisons = Vec::new();
    let mut chat_starvation_ratio = 1.0_f64;
    let mut energy_survival: Option<EnergySurvivalReport> = None;
    let mut carrier_sim: Option<CarrierSimReport> = None;

    if is_ru_carriers_live {
        if !cancel.is_cancelled() {
            let (cs_scenarios, cs_report) = run_ru_carriers_live_suite(
                &cfg,
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            )?;
            scenarios.extend(cs_scenarios);
            carrier_sim = Some(cs_report);
        }
    } else if is_ru_carriers {
        if !cancel.is_cancelled() {
            let (cs_scenarios, cs_report) = run_ru_carriers_suite(
                &cfg,
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            )?;
            scenarios.extend(cs_scenarios);
            carrier_sim = Some(cs_report);
        }
    } else if is_energy_survival {
        if !cancel.is_cancelled() {
            let (es_scenarios, es_report) = run_energy_survival_suite(
                &cfg,
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            );
            scenarios.extend(es_scenarios);
            energy_survival = Some(es_report);
        }
    } else if is_offline_battery {
        let offline_secs = cfg.duration_secs.unwrap_or(90).clamp(2, 7200);
        if !cancel.is_cancelled() {
            scenarios.push(run_offline_battery_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(offline_secs),
                cfg.device_offline_confirmed,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            ));
        }
    } else if is_gauntlet {
        let raw_dur = cfg.duration_secs;
        let long_budget = raw_dur.filter(|&d| d > 30).map(|d| d.min(7200));
        let (dirty_secs, mixed_secs, churn_rounds, offline_secs) = if let Some(b) = long_budget {
            (
                ((b * 25) / 100).max(15),
                ((b * 35) / 100).max(20),
                (b / 45).clamp(6, 40) as usize,
                ((b * 30) / 100).max(15),
            )
        } else {
            (
                raw_dur.map(|d| if d <= 3 { d } else { d.clamp(4, 45) }).unwrap_or(14),
                raw_dur.map(|d| if d <= 3 { d } else { ((d * 5) / 4).clamp(4, 60) }).unwrap_or(18),
                raw_dur.map(|d| if d <= 3 { 2 } else { (d / 3).clamp(3, 12) as usize }).unwrap_or(6),
                raw_dur.map(|d| if d <= 3 { d } else { d.clamp(4, 60) }).unwrap_or(16),
            )
        };

        if !cancel.is_cancelled() {
            scenarios.push(run_cold_start_stampede(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_tspu_torture_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                2,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_dirty_cellular_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(dirty_secs),
                &cancel,
                3,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            let (mixed_res, starvation) = run_mixed_stampede_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(mixed_secs),
                &cancel,
                4,
                total_phases,
                progress.as_ref(),
            );
            chat_starvation_ratio = starvation;
            scenarios.push(mixed_res);
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_generation_churn_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                churn_rounds,
                &cancel,
                5,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_offline_battery_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(offline_secs),
                cfg.device_offline_confirmed,
                &cancel,
                6,
                total_phases,
                progress.as_ref(),
            ));
        }
    } else if is_soak {
        let raw_soak = cfg.duration_secs.unwrap_or(45);
        let (chat_soak_secs, media_soak_secs) = if raw_soak > 30 {
            let b = raw_soak.min(7200);
            (((b * 40) / 100).clamp(10, 2880), ((b * 60) / 100).clamp(15, 4320))
        } else {
            let soak_secs = raw_soak.clamp(10, 30);
            (((soak_secs * 2) / 5).clamp(4, 15), ((soak_secs * 3) / 5).clamp(5, 22))
        };
        if !cancel.is_cancelled() {
            scenarios.push(run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_socks5_worker_chat(true),
                Duration::from_secs(chat_soak_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            let media_mb = if cfg!(target_os = "android") { 4 } else { 8 };
            scenarios.push(run_media_flood_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                IsolatedPipelineSpec {
                    id: "soak_media_mtproto",
                    label: "Soak Media (MTProto)",
                    is_socks5: false,
                    is_flowseal: true,
                    is_faketls: true,
                    optimistic_socks5: false,
                    use_tls: true,
                    tls_padding: true,
                    tls_split: true,
                    warm_pool: true,
                    is_media: true,
                },
                4,
                media_mb * 1024 * 1024,
                Some(Duration::from_secs(media_soak_secs)),
                &cancel,
                2,
                total_phases,
                progress.as_ref(),
            ));
        }
    } else {
        let long_budget = cfg.duration_secs.filter(|&d| d > 30).map(|d| d.min(7200));
        let step_secs = if let Some(b) = long_budget {
            (b / total_phases.max(1) as u64).clamp(15, 900)
        } else {
            cfg.duration_secs
                .unwrap_or(if quick { 2 } else { 4 })
                .clamp(1, 30)
        };
        let media_min_dur = long_budget.map(|_| Duration::from_secs(step_secs));
        let idle_dur = long_budget
            .map(|b| Duration::from_secs(((b * 10) / 100).clamp(2, 300)))
            .unwrap_or_else(|| Duration::from_millis(800));
        let media_mb = if cfg!(debug_assertions) {
            (step_secs as usize * 2).clamp(2, 4)
        } else if long_budget.is_some() {
            (step_secs as usize * 2).clamp(4, 16)
        } else {
            (step_secs as usize * 2).clamp(4, 10)
        };
        let media_streams = if cfg!(target_os = "android") { 4 } else { 6 };

        // 1. SOCKS5 Worker Chat Burst
        if !cancel.is_cancelled() {
            let s5 = run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_socks5_worker_chat(true),
                Duration::from_secs(step_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            );
            scenarios.push(s5);
        }

        // 2. MTProto FakeTLS + Padding + Split Chat Burst
        if !cancel.is_cancelled() {
            let mtp = run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_mtproto_faketls_chat(
                    true,
                    true,
                    "chat_mtproto_faketls",
                    "MTProto FakeTLS + Pad",
                ),
                Duration::from_secs(step_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                2,
                total_phases,
                progress.as_ref(),
            );
            scenarios.push(mtp);
        }

        // 3. SOCKS5 Worker Media Flood
        if !cancel.is_cancelled() {
            scenarios.push(run_media_flood_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                IsolatedPipelineSpec {
                    id: "media_socks5",
                    label: "SOCKS5 Media (L4)",
                    is_socks5: true,
                    is_flowseal: false,
                    is_faketls: false,
                    optimistic_socks5: true,
                    use_tls: true,
                    tls_padding: true,
                    tls_split: false,
                    warm_pool: true,
                    is_media: true,
                },
                media_streams,
                media_mb * 1024 * 1024,
                media_min_dur,
                &cancel,
                3,
                total_phases,
                progress.as_ref(),
            ));
        }

        // 4. MTProto Flowseal Media Flood
        if !cancel.is_cancelled() {
            scenarios.push(run_media_flood_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                IsolatedPipelineSpec {
                    id: "media_mtproto",
                    label: "MTProto Flowseal Media",
                    is_socks5: false,
                    is_flowseal: true,
                    is_faketls: true,
                    optimistic_socks5: false,
                    use_tls: true,
                    tls_padding: true,
                    tls_split: true,
                    warm_pool: true,
                    is_media: true,
                },
                media_streams,
                media_mb * 1024 * 1024,
                media_min_dur,
                &cancel,
                4,
                total_phases,
                progress.as_ref(),
            ));
        }

        // 5. Chaos / TSPU Recovery + Idle Wakeup
        if !cancel.is_cancelled() {
            report_phase("chaos_recovery", 4);
            scenarios.push(run_chaos_recovery_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
            ));
        }
        if !cancel.is_cancelled() {
            report_phase("idle_wakeup", 5);
            scenarios.push(run_idle_wakeup_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                idle_dur,
                &cancel,
            ));
        }

        // 6. Optional A/B feature duels (Padding/Split cost, Optimistic SOCKS5 impact)
        if is_ab && !cancel.is_cancelled() {
            let plain_mtp = run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_mtproto_faketls_chat(
                    false,
                    false,
                    "chat_mtproto_unpadded",
                    "MTProto FakeTLS (Plain)",
                ),
                Duration::from_secs(step_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                6,
                total_phases,
                progress.as_ref(),
            );
            if let Some(padded) = scenarios.iter().find(|s| s.id == "chat_mtproto_faketls") {
                ab_comparisons.push(build_ab_comparison(
                    "TLS Pad+Split vs Plain",
                    &plain_mtp,
                    padded,
                ));
            }
            scenarios.push(plain_mtp);

            if !cancel.is_cancelled() {
                let s5_safe = run_chat_burst_scenario(
                    &eng_rt,
                    &io_rt,
                    &tls_mat,
                    &cpu_tracker,
                    spec_socks5_worker_chat(false),
                    Duration::from_secs(step_secs),
                    conc,
                    cfg.inject_rtt_ms,
                    &cancel,
                    7,
                    total_phases,
                    progress.as_ref(),
                );
                if let Some(opt) = scenarios.iter().find(|s| s.id == "chat_socks5_opt") {
                    ab_comparisons.push(build_ab_comparison(
                        "SOCKS5 Opt ON vs OFF",
                        &s5_safe,
                        opt,
                    ));
                }
                scenarios.push(s5_safe);
            }
        }
    }

    // Always emit SOCKS5 vs MTProto comparison if both ran
    if let (Some(s5), Some(mtp)) = (
        scenarios.iter().find(|s| s.id == "media_socks5"),
        scenarios.iter().find(|s| s.id == "media_mtproto"),
    ) {
        ab_comparisons.push(build_ab_comparison(
            "Media: MTProto vs SOCKS5",
            s5,
            mtp,
        ));
    }

    let live_probes = if cfg.include_live_probe
        && !(is_offline_battery && cfg.device_offline_confirmed)
        && !cancel.is_cancelled()
    {
        report_phase("live_probe", total_phases.saturating_sub(1));
        run_live_probes(&io_rt, &cfg)
    } else {
        Vec::new()
    };

    let summary = compute_summary(&micro_results, &scenarios, chat_starvation_ratio);
    let diagnostics = evaluate_weak_spots(
        &cfg,
        &summary,
        &scenarios,
        energy_survival.as_ref(),
        carrier_sim.as_ref(),
    );
    let total_duration_ms = t_start.elapsed().as_millis() as u64;
    let hardware_offline_verified = cfg.device_offline_confirmed;
    let proc_end = capture_process_resources();
    let hw_end = metrics::capture_device_hardware_snapshot();
    let device_hardware = metrics::diff_device_hardware(&hw_start, &hw_end);
    let os_cpu_user_ms = (proc_end.user_cpu_ms - proc_start.user_cpu_ms).max(0.0);
    let os_cpu_kernel_ms = (proc_end.kernel_cpu_ms - proc_start.kernel_cpu_ms).max(0.0);
    let process_metrics = Some(ProcessResourceMetrics {
        os_cpu_user_ms,
        os_cpu_kernel_ms,
        os_cpu_total_ms: os_cpu_user_ms + os_cpu_kernel_ms,
        peak_rss_mb: proc_end.peak_rss_mb.max(summary.peak_rss_mb),
        voluntary_ctxt_switches: proc_end
            .voluntary_ctxt_switches
            .saturating_sub(proc_start.voluntary_ctxt_switches),
        nonvoluntary_ctxt_switches: proc_end
            .nonvoluntary_ctxt_switches
            .saturating_sub(proc_start.nonvoluntary_ctxt_switches),
    });

    let device_label = sanitize_benchmark_label(
        &cfg.device_label
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)),
    );

    Ok(BenchReport {
        schema_version: 3,
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores,
            worker_threads,
            is_android: cfg!(target_os = "android"),
            device_label,
        },
        config: cfg,
        started_at_unix_ms,
        total_duration_ms,
        summary,
        micro_results,
        scenarios,
        ab_comparisons,
        live_probes,
        diagnostics,
        hardware_offline_verified,
        binary_meta: None,
        process_metrics,
        energy_survival,
        carrier_sim,
        device_hardware,
        effective_settings: serde_json::from_str(&crate::build_engine_settings_json()).ok(),
        autopilot_snapshot: serde_json::from_str(&crate::autopilot::get_auto_calibration_status_json()).ok(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_isolated_benchmark_runs_cleanly_in_isolation() {
        let cfg = BenchConfig {
            mode: "ab_compare".to_string(),
            duration_secs: Some(1),
            concurrency: Some(2),
            worker_threads: Some(2),
            inject_rtt_ms: 0,
            include_micro: true,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-pc".to_string()),
            device_offline_confirmed: false,
            engine_config_json: None,
            carrier_profile: None,
        };

        let report = run_blocking(cfg, CancellationToken::new(), None).expect("bench succeeds");
        assert_eq!(report.schema_version, 3);
        assert!(!report.micro_results.is_empty());
        assert!(report.scenarios.len() >= 6);
        assert!(!report.ab_comparisons.is_empty());
        assert!(report.summary.sustained_mbps > 0.0);
        assert!(report.summary.chat_rps > 0.0);
    }

    #[test]
    fn gauntlet_and_offline_battery_produce_diagnostics() {
        let g_cfg = BenchConfig {
            mode: "gauntlet".to_string(),
            duration_secs: Some(2),
            concurrency: Some(4),
            worker_threads: Some(2),
            inject_rtt_ms: 2,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-gauntlet".to_string()),
            device_offline_confirmed: false,
            engine_config_json: None,
            carrier_profile: None,
        };
        let g_report = run_blocking(g_cfg, CancellationToken::new(), None).expect("gauntlet succeeds");
        assert_eq!(g_report.schema_version, 3);
        assert_eq!(g_report.scenarios.len(), 6);
        assert!(
            g_report.diagnostics.iter().any(|d| d.id == "chat_starvation")
                && g_report.diagnostics.iter().any(|d| d.id == "tspu_failover")
                && g_report.diagnostics.iter().any(|d| d.id == "dirty_cellular_frag")
                && g_report.diagnostics.iter().any(|d| d.id == "cold_start_stampede")
                && g_report.diagnostics.iter().any(|d| d.id == "offline_spin_loop"),
            "missing expected gauntlet diagnostics: {:?}",
            g_report.diagnostics
        );

        let o_cfg = BenchConfig {
            mode: "offline_battery".to_string(),
            duration_secs: Some(2),
            concurrency: Some(2),
            worker_threads: Some(2),
            inject_rtt_ms: 0,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-offline".to_string()),
            device_offline_confirmed: true,
            engine_config_json: None,
            carrier_profile: None,
        };
        let o_report = run_blocking(o_cfg, CancellationToken::new(), None).expect("offline succeeds");
        assert!(o_report.hardware_offline_verified);
        assert_eq!(o_report.scenarios.len(), 1);
        assert_eq!(o_report.scenarios[0].id, "offline_battery");
        assert!(o_report.diagnostics.iter().any(|d| d.id == "offline_spin_loop"));
        assert!(o_report.diagnostics.iter().any(|d| d.id == "tunnel_recovery"));
    }

    #[test]
    fn energy_survival_mode_tracks_4domains_screen_lifecycle_and_qos() {
        let cfg = BenchConfig {
            mode: "energy_survival".to_string(),
            duration_secs: Some(2),
            concurrency: Some(2),
            worker_threads: Some(2),
            inject_rtt_ms: 2,
            include_micro: true,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-energy".to_string()),
            device_offline_confirmed: false,
            engine_config_json: None,
            carrier_profile: None,
        };

        let report = run_blocking(cfg, CancellationToken::new(), None).expect("energy_survival succeeds");
        assert_eq!(report.scenarios.len(), 4);
        let es = report.energy_survival.expect("energy_survival summary populated");
        assert!(es.energy_score > 0);
        assert!(es.survival_score > 0);
        assert_eq!(es.domain_flows.len(), 4);
        assert_eq!(es.qos_tiers.len(), 3);
        assert!(es.packets_verified > 0);
        assert!(es.packet_delivery_pct >= 90.0);
        assert!(es.zombie_sockets_caught > 0);
        assert!(report.diagnostics.iter().any(|d| d.id == "es_packet_delivery"));
        assert!(report.diagnostics.iter().any(|d| d.id == "es_screen_wake_survival"));
        assert!(report.diagnostics.iter().any(|d| d.id == "es_sleep_quiescence"));
    }

    #[test]
    fn adaptive_sample_interval_bounds_long_soak_timeseries() {
        use crate::bench::metrics::adaptive_sample_interval;
        assert_eq!(adaptive_sample_interval(std::time::Duration::from_secs(4)), std::time::Duration::from_millis(200));
        assert_eq!(adaptive_sample_interval(std::time::Duration::from_secs(1800)), std::time::Duration::from_millis(10_000));
        assert_eq!(adaptive_sample_interval(std::time::Duration::from_secs(3600)), std::time::Duration::from_millis(10_000));
    }

    #[test]
    fn long_run_budgets_scale_proportional_for_5_to_60_minutes() {
        for &mins_sec in &[300u64, 900, 1800, 3600] {
            let (flow, cycles, sleep_ms, tier, deep) =
                energy_survival::compute_energy_survival_budgets(Some(mins_sec));
            let total_secs = flow.as_secs()
                + (cycles as u64 * sleep_ms) / 1000
                + (tier.as_secs() * 3)
                + deep.as_secs();
            assert!(
                total_secs >= (mins_sec * 85) / 100 && total_secs <= (mins_sec * 110) / 100,
                "budget {mins_sec}s produced out-of-range total {total_secs}s"
            );
        }
    }

    #[test]
    fn sanitize_artifact_display_path_strips_antigravity_and_host_dirs() {
        assert_eq!(
            sanitize_artifact_display_path(
                r"C:\Users\iplii\.gemini\antigravity\brain\abc-123\scratch\mirrlyengine.dll"
            ),
            "mirrlyengine.dll"
        );
        assert_eq!(
            sanitize_artifact_display_path(
                "/data/user/0/com.mirrly.bench/files/engines/libtgwsproxy.so"
            ),
            "libtgwsproxy.so"
        );
        assert_eq!(
            sanitize_artifact_display_path("attach:127.0.0.1:10808@pid=42"),
            "attach:127.0.0.1:10808@pid=42"
        );
        assert_eq!(
            sanitize_artifact_display_path("/tmp/antigravity_gemini_neural_engine.so"),
            "engine.so"
        );
    }

    #[test]
    fn test_open_energy_score_exceeds_1000_above_reference() {
        let baseline = compute_open_energy_score(&OpenScoreInputs {
            is_micro_traffic: false,
            unmeasured_attach: false,
            energy_mj_per_mb: 12.0,
            energy_mj_per_1k_rpc: 0.0,
            idle_sleep_power_mw: 0.5,
            sleep_wakeups_per_sec: 0.0,
            sleep_cpu_pct: 0.0,
            thermal_headroom_score: 85,
            wake_pct: 100.0,
            delivery_pct: 100.0,
            sustained_mbps: 450.0,
            rps: 1000.0,
            p50_ms: 1.0,
        });
        let elite = compute_open_energy_score(&OpenScoreInputs {
            is_micro_traffic: false,
            unmeasured_attach: false,
            energy_mj_per_mb: 3.5,
            energy_mj_per_1k_rpc: 0.0,
            idle_sleep_power_mw: 0.45,
            sleep_wakeups_per_sec: 0.0,
            sleep_cpu_pct: 0.0,
            thermal_headroom_score: 90,
            wake_pct: 100.0,
            delivery_pct: 100.0,
            sustained_mbps: 4200.0,
            rps: 35000.0,
            p50_ms: 0.1,
        });
        assert!(baseline > 750 && baseline < 980, "baseline={baseline}");
        assert!(elite > 1100, "expected elite uncapped score > 1100, got {elite}");
    }

    #[test]
    fn sanitize_report_for_output_redacts_paths_and_ai_tokens() {
        let cfg = BenchConfig {
            mode: "ab_compare".to_string(),
            duration_secs: Some(1),
            concurrency: Some(1),
            worker_threads: Some(2),
            inject_rtt_ms: 0,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("Antigravity Neural Claude Gemini Host".to_string()),
            device_offline_confirmed: false,
            engine_config_json: None,
            carrier_profile: None,
        };
        let mut rep = run_blocking(cfg, CancellationToken::new(), None).expect("bench succeeds");
        rep.binary_meta = Some(BinaryArtifactMeta {
            path: r"C:\Users\iplii\.gemini\antigravity\brain\x\mirrlyengine.dll".to_string(),
            sha256: "abc".to_string(),
            harness_mode: "internal".to_string(),
            exported_cffi_count: 1,
            supports_internal_bench: true,
        });
        sanitize_report_for_output(&mut rep);
        assert_eq!(rep.platform.device_label, "Host");
        assert_eq!(rep.binary_meta.unwrap().path, "mirrlyengine.dll");
    }

    #[test]
    fn engine_config_json_worker_threads_is_honored_in_internal_bench() {
        let prev_req = crate::requested_runtime_threads();
        let prev_ap = crate::autopilot::get_auto_pilot_mode();
        let cfg = BenchConfig {
            mode: "quick".to_string(),
            duration_secs: Some(1),
            concurrency: Some(2),
            worker_threads: None,
            inject_rtt_ms: 0,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("worker-threads-test".to_string()),
            device_offline_confirmed: false,
            engine_config_json: Some(r#"{"worker_threads":3,"autopilot_mode":0}"#.to_string()),
            carrier_profile: None,
        };
        let rep = run_blocking(cfg, CancellationToken::new(), None).expect("quick bench succeeds");
        assert_eq!(rep.platform.worker_threads, 3);
        let eff = rep.effective_settings.expect("effective_settings present");
        assert_eq!(eff["worker_threads"].as_i64(), Some(3));
        assert_eq!(eff["autopilot_mode"].as_i64(), Some(0));

        let _ = crate::SetRuntimeWorkerThreads(prev_req as std::os::raw::c_int);
        crate::autopilot::set_auto_pilot_mode(prev_ap);
    }

    #[test]
    fn ru_carriers_suite_exercises_russian_profiles() {
        let cfg = BenchConfig {
            mode: "ru_carriers".to_string(),
            duration_secs: Some(2),
            concurrency: Some(2),
            worker_threads: Some(2),
            inject_rtt_ms: 0,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-ru-carriers".to_string()),
            device_offline_confirmed: false,
            engine_config_json: None,
            carrier_profile: Some("all".to_string()),
        };
        let rep = run_blocking(cfg, CancellationToken::new(), None).expect("ru_carriers succeeds");
        assert_eq!(rep.scenarios.len(), 6);
        let cs = rep.carrier_sim.expect("carrier_sim populated");
        assert_eq!(cs.mode_kind, "local_mock");
        assert_eq!(cs.carriers.len(), 6);
        for c in &cs.carriers {
            assert!(c.dpi_evasion_pass, "carrier {} failed reactive DPI probe", c.id);
            assert!(c.packets_verified > 0, "carrier {} verified 0 packets", c.id);
            assert!(c.survival_score > 0, "carrier {} survival_score is 0", c.id);
        }
        assert!(rep.diagnostics.iter().any(|d| d.id == "ru_carriers_dpi_evasion"));
        assert!(rep.diagnostics.iter().any(|d| d.id == "ru_carriers_survival"));
    }

    #[test]
    fn carrier_sim_live_tcp_target_and_wifi_calibration() {
        use crate::bench::carrier_sim::{
            resolve_carrier_profiles, CarrierSimRelay, RelayUpstreamTarget,
        };
        use crate::bench::mock_upstream::{
            bench_dial_upstream_ws, spawn_mock_upstream, FaultInjection, UpstreamBehavior,
        };
        use tokio_rustls::TlsAcceptor;

        let io_rt = build_io_runtime(2).expect("io runtime");
        let tls_mat = Arc::new(IsolatedTlsMaterial::generate().expect("tls mat"));
        let mock = spawn_mock_upstream(
            io_rt.handle(),
            Some(TlsAcceptor::from(tls_mat.server_config.clone())),
            UpstreamBehavior::Socks5Echo { skip_init_64: true },
            FaultInjection::default(),
        )
        .expect("spawn mock");

        let profile = resolve_carrier_profiles(Some("ru_mts"))
            .expect("resolve ru_mts")
            .into_iter()
            .next()
            .expect("ru_mts profile");

        let relay = CarrierSimRelay::new_with_options(profile, 0.15, 25, None);
        let relay_addr = relay
            .spawn_listener_for(
                io_rt.handle(),
                RelayUpstreamTarget::LiveTcp {
                    connect_addr: mock.addr,
                    sni_match: "bench.mirrly.local".to_string(),
                },
                true,
                false,
            )
            .expect("spawn LiveTcp relay");

        io_rt.block_on(async {
            let unsplit = tokio::time::timeout(
                Duration::from_millis(600),
                bench_dial_upstream_ws(relay_addr, Some(&tls_mat), true, false, false, None),
            )
            .await;
            assert!(
                !matches!(unsplit, Ok(Ok(_))),
                "unsplit ClientHello should be blocked by LiveTcp DPI inspector"
            );

            let ws = tokio::time::timeout(
                Duration::from_millis(1200),
                bench_dial_upstream_ws(relay_addr, Some(&tls_mat), true, true, true, None),
            )
            .await
            .expect("split dial timeout")
            .expect("split dial ok");
            let _ = ws.close().await;
        });

        assert!(relay.counters.dpi_blocked_unsplit.load(Ordering::Relaxed) >= 1);
        assert!(relay.counters.dpi_passed_split.load(Ordering::Relaxed) >= 1);
        drop(relay);
        mock.cancel.cancel();
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(mock.active_conns.load(Ordering::Relaxed), 0);
    }
}

fn strip_case_insensitive(haystack: &str, needle_lower: &str) -> String {
    let needle_chars: Vec<char> = needle_lower.chars().collect();
    if needle_chars.is_empty() {
        return haystack.to_string();
    }
    let h_chars: Vec<char> = haystack.chars().collect();
    let h_lower: Vec<char> = h_chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < h_chars.len() {
        if i + needle_chars.len() <= h_lower.len()
            && h_lower[i..i + needle_chars.len()] == needle_chars[..]
        {
            i += needle_chars.len();
        } else {
            out.push(h_chars[i]);
            i += 1;
        }
    }
    out
}

fn looks_like_host_or_tooling_path(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let is_attach = lower.starts_with("attach:");
    if is_attach {
        return false;
    }
    token.contains('\\')
        || token.contains(":\\")
        || lower.starts_with("/users/")
        || lower.starts_with("/home/")
        || lower.starts_with("/data/")
        || lower.starts_with("/sdcard/")
        || lower.starts_with("/storage/")
        || lower.starts_with("/tmp/")
        || lower.starts_with("/var/")
        || lower.starts_with("/etc/")
        || lower.starts_with("/usr/")
        || lower.contains(".gemini")
        || lower.contains("antigravity")
        || lower.contains("/brain/")
}

/// Scrubs host filesystem paths and tooling/AI terms from benchmark labels.
pub fn sanitize_benchmark_label(raw: &str) -> String {
    const FORBIDDEN: &[&str] = &[
        "antigravity",
        ".gemini",
        "gemini",
        "claude",
        "codex",
        "openai",
        "chatgpt",
        "anthropic",
        "deepseek",
        "neural",
        "нейросети",
        "нейросеть",
        "нейросет",
        "искусственный интеллект",
    ];
    let mut cleaned_tokens = Vec::new();
    for tok in raw.split_whitespace() {
        let kept = if looks_like_host_or_tooling_path(tok) {
            tok.rsplit(['/', '\\']).next().unwrap_or("")
        } else {
            tok
        };
        if !kept.is_empty() {
            cleaned_tokens.push(kept);
        }
    }
    let mut s = cleaned_tokens.join(" ");
    for pat in FORBIDDEN {
        s = strip_case_insensitive(&s, pat);
    }
    // Collapse repeated punctuation left around removed substrings (e.g. "__engine" or "Host · ")
    while s.contains("__") {
        s = s.replace("__", "_");
    }
    s = s
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_matches(|c: char| matches!(c, ' ' | '-' | '_' | '·' | '|' | ':'))
        .trim()
        .to_string();
    if s.starts_with('.') {
        s = format!("engine{s}");
    }
    s
}

/// Reduces artifact paths in benchmark reports to safe display basenames (`attach:` specs preserved).
pub fn sanitize_artifact_display_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("attach:") {
        return sanitize_benchmark_label(trimmed);
    }
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let cleaned = sanitize_benchmark_label(base);
    if cleaned.is_empty() {
        "engine-binary".to_string()
    } else {
        cleaned
    }
}

/// Ensures emitted benchmark reports contain no host paths, tooling paths, or AI terms.
pub fn sanitize_report_for_output(report: &mut BenchReport) {
    let cleaned_lbl = sanitize_benchmark_label(&report.platform.device_label);
    if !cleaned_lbl.is_empty() {
        report.platform.device_label = cleaned_lbl;
    } else if report.platform.device_label.trim().is_empty() {
        report.platform.device_label =
            format!("{} {}", report.platform.os, report.platform.arch);
    }
    if let Some(ref mut cfg_lbl) = report.config.device_label {
        *cfg_lbl = sanitize_benchmark_label(cfg_lbl);
    }
    if let Some(ref mut meta) = report.binary_meta {
        meta.path = sanitize_artifact_display_path(&meta.path);
    }
}
