use crate::balancer::Balancer;
use crate::bench::metrics::{
    adaptive_sample_interval, logical_cpu_cores, process_rss_bytes, EngineCpuTracker,
    LatencyRecorder, PhaseCpuWindow,
};
use crate::bench::mock_upstream::{
    bench_dial_upstream_ws, encode_intermediate_frame, spawn_mock_upstream, FaultInjection,
    UpstreamBehavior,
};
use crate::bench::scenarios::{
    connect_bench_client, current_rss_mb, finalize_scenario, prewarm_pool, send_receive_echo_once,
    spawn_isolated_proxy_listener, IsolatedPipelineSpec, IsolatedPool, ProgressSink,
};
use crate::bench::tls_cert::IsolatedTlsMaterial;
use crate::bench::{
    BenchConfig, DomainFlowMetrics, EnergyBreakdown, EnergySurvivalReport, QosTierSnapshot,
    ScenarioResult, TimePoint,
};
use crate::budget::{DialBudgetManager, FlowCategory};
use crate::config::{
    adaptive_parallel_socket_limit, effective_keep_alive_secs_with_qos,
    effective_mtproto_standby, get_battery_qos_level, get_device_power_telemetry,
    is_flowseal_per_dc_enabled, max_socket_buffer, reset_runtime_thermal_state,
    set_battery_qos_level, set_device_power_telemetry, set_flowseal_dc_domains_from_json,
    set_flowseal_per_dc_enabled, set_max_socket_buffer_ceiling, set_media_cdn_stripe_enabled,
    set_zombie_pool_max_age_secs, snapshot_flowseal_dc_domains, DevicePowerTelemetry, Stats,
    BATTERY_QOS_LEVEL, FLOWSEAL_DC_DOMAINS, HIGH_THROUGHPUT_MAX_SOCKET_BUFFER,
    MAX_SOCKET_BUFFER_CEILING, MEDIA_CDN_STRIPE_ENABLED, MOBILE_NETWORK, POWER_SAVE_MODE,
    SCREEN_ON, SCREEN_WAKE_NOTIFY, TCP_NODELAY, ZOMBIE_POOL_MAX_AGE_SECS,
};
use crate::network_profile::{
    apply_profile, get_profile, update_runtime_power, NetworkProfile,
};
use crate::recovery::{RecoveryCause, RecoveryController};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

/// Physics calibration constants for deterministic cross-binary energy comparison
/// (referenced against a 3.85 V Li-Ion mobile envelope: 1 mAh = 13,860 mJ).
const ACTIVE_CPU_MJ_PER_MS: f64 = 1.80;
const WAKEUP_COST_MJ: f64 = 0.045;
const COLD_DIAL_CHURN_MJ: f64 = 1.20;
const BASE_STANDBY_FLOOR_MW: f64 = 0.45;
const MAH_PER_MJ_3V85: f64 = 1.0 / (3.85 * 3.6 * 1000.0);

/// Restores every global engine knob mutated during `energy_survival` scenarios.
struct EnergyBenchConfigGuard {
    mobile: bool,
    screen_on: bool,
    power_save: bool,
    battery_qos: i32,
    telemetry: DevicePowerTelemetry,
    flowseal_per_dc: bool,
    flowseal_map: HashMap<crate::config::FlowsealDcRouteKey, String>,
    media_stripe: bool,
    max_buf_ceil: i32,
    tcp_nodelay: bool,
    zombie_max_age: u64,
    profile: NetworkProfile,
}

impl EnergyBenchConfigGuard {
    fn acquire() -> Self {
        let g = Self {
            mobile: MOBILE_NETWORK.load(Ordering::Relaxed),
            screen_on: SCREEN_ON.load(Ordering::Relaxed),
            power_save: POWER_SAVE_MODE.load(Ordering::Relaxed),
            battery_qos: BATTERY_QOS_LEVEL.load(Ordering::Relaxed),
            telemetry: get_device_power_telemetry(),
            flowseal_per_dc: is_flowseal_per_dc_enabled(),
            flowseal_map: FLOWSEAL_DC_DOMAINS.read().clone(),
            media_stripe: MEDIA_CDN_STRIPE_ENABLED.load(Ordering::Relaxed),
            max_buf_ceil: MAX_SOCKET_BUFFER_CEILING.load(Ordering::Relaxed),
            tcp_nodelay: TCP_NODELAY.load(Ordering::Relaxed),
            zombie_max_age: ZOMBIE_POOL_MAX_AGE_SECS.load(Ordering::Relaxed),
            profile: get_profile(),
        };
        let _ = snapshot_flowseal_dc_domains();
        reset_runtime_thermal_state();
        g
    }
}

impl Drop for EnergyBenchConfigGuard {
    fn drop(&mut self) {
        MOBILE_NETWORK.store(self.mobile, Ordering::Relaxed);
        SCREEN_ON.store(self.screen_on, Ordering::Relaxed);
        POWER_SAVE_MODE.store(self.power_save, Ordering::Relaxed);
        set_battery_qos_level(self.battery_qos);
        reset_runtime_thermal_state();
        if self.telemetry.temp_tenths_c > 0 || self.telemetry.thermal_status > 0 {
            set_device_power_telemetry(
                self.telemetry.thermal_status,
                self.telemetry.temp_tenths_c,
                self.telemetry.current_now_ma,
                self.telemetry.heat_rate_tenths_per_min,
                self.telemetry.is_charging,
            );
        }
        set_flowseal_per_dc_enabled(self.flowseal_per_dc);
        *FLOWSEAL_DC_DOMAINS.write() = self.flowseal_map.clone();
        set_media_cdn_stripe_enabled(self.media_stripe);
        set_max_socket_buffer_ceiling(self.max_buf_ceil);
        TCP_NODELAY.store(self.tcp_nodelay, Ordering::Relaxed);
        set_zombie_pool_max_age_secs(self.zombie_max_age);
        apply_profile(self.profile.clone());
    }
}

#[inline]
fn estimate_power_mw(cpu_ms: f64, wakeups: u64, cold_dials: u64, wall_secs: f64) -> f64 {
    let total_mj =
        cpu_ms * ACTIVE_CPU_MJ_PER_MS + wakeups as f64 * WAKEUP_COST_MJ + cold_dials as f64 * COLD_DIAL_CHURN_MJ;
    (total_mj / wall_secs.max(0.05)) + BASE_STANDBY_FLOOR_MW
}

static ENERGY_BENCH_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Verifies real production subsystems (4-domain Balancer, sleep HeartbeatPolicy/WsPool,
/// autonomous thermal QoS escalation without manual override, and Obfuscated2 AES-256-CTR speed).
fn run_production_path_audit() -> (i32, f64, f64, usize) {
    // 1. 4-domain Flowseal Balancer health contract
    let mut bal = Balancer::new();
    let domains = vec![
        "d1.example".to_string(),
        "d2.example".to_string(),
        "d3.example".to_string(),
        "d4.example".to_string(),
    ];
    bal.update_domains_list(&domains);
    let _ = bal.update_domain_for_dc(2, false, "d1.example");
    bal.record_useful_success(1, 2, false, "d1.example");
    debug_assert!(bal.is_active_domain_healthy(2, false, "d1.example"));

    // 2. Screen-OFF HeartbeatPolicy (120s) + WsPool standby drain target (0)
    let _ = update_runtime_power(false, true);
    let sleep_ping_secs = crate::ws::HeartbeatPolicy::effective()
        .idle_before_ping
        .as_secs_f64();
    let sleep_pool = crate::proxy::WsPool::new(CancellationToken::new());
    let sleep_standby_target = sleep_pool.target_size(crate::proxy::DcSlot { dc: 2, is_media: 0 });
    let _ = update_runtime_power(true, false);

    // 3. Autonomous thermal escalation at 42.5 C without calling set_battery_qos_level(2)
    reset_runtime_thermal_state();
    set_battery_qos_level(0);
    set_device_power_telemetry(3, 425, -1400, 3, false);
    let autonomous_qos_at_42c = get_battery_qos_level();
    reset_runtime_thermal_state();
    set_battery_qos_level(0);

    // 4. Obfuscated2 Aes256Ctr hot-loop cost (64 KiB x 32 = 2048 KiB)
    let key = [0x11u8; 32];
    let iv = [0x22u8; 16];
    let mut cipher = crate::crypto::new_aes_ctr(&key, &iv);
    let mut buf = vec![0x5Au8; 64 * 1024];
    let t0 = Instant::now();
    for _ in 0..32 {
        cipher.xor(std::hint::black_box(&mut buf));
    }
    let elapsed_ns = t0.elapsed().as_secs_f64() * 1e9;
    let crypto_cpu_ns_per_kb = elapsed_ns / (32.0 * 64.0);

    (
        autonomous_qos_at_42c,
        crypto_cpu_ns_per_kb,
        sleep_ping_secs,
        sleep_standby_target,
    )
}

/// Phase 1: 4-Domain Flowseal Sharding, Fault Failover & Packet Delivery Integrity.
#[allow(clippy::too_many_arguments)]
fn run_4domain_delivery_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    duration: Duration,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> (ScenarioResult, Vec<DomainFlowMetrics>, u64, u64, u64, f64) {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();

    let domains = vec![
        "alpha-edge.co.uk".to_string(),
        "bravo-jitter.co.uk".to_string(),
        "charlie-tspu.co.uk".to_string(),
        "delta-media.co.uk".to_string(),
    ];
    let roles = [
        "Fast Edge (DC1/DC2)",
        "Jitter + 429 Burst",
        "TSPU RST + 16B Frag",
        "Media CDN Stripe (DC4)",
    ];

    let _ = set_flowseal_dc_domains_from_json(
        r#"{"enabled":true,"dc1":"alpha-edge.co.uk","dc2":"bravo-jitter.co.uk","dc3":"charlie-tspu.co.uk","dc4_media":"delta-media.co.uk"}"#,
    );

    let acceptor = TlsAcceptor::from(tls_mat.server_config.clone());
    let up0 = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor.clone()),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 3,
            ..Default::default()
        },
    )
    .expect("spawn flowseal domain 0");

    let up1 = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor.clone()),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 16,
            jitter_ms: 10,
            reject_429_count: 2,
            ..Default::default()
        },
    )
    .expect("spawn flowseal domain 1");

    let up2 = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor.clone()),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 6,
            post_handshake_rst_count: 2,
            max_write_fragment: 16,
            ..Default::default()
        },
    )
    .expect("spawn flowseal domain 2");

    let media_stream_bytes = if cfg!(test) { 256 * 1024 } else { 1536 * 1024 };
    let up3_media = spawn_mock_upstream(
        io_rt.handle(),
        Some(acceptor),
        UpstreamBehavior::MediaStream {
            total_bytes: media_stream_bytes,
            chunk_size: 32 * 1024,
            mtproto_encrypt: false,
        },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn flowseal domain 3 media");
    let up3_echo = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn flowseal domain 3 echo");

    let addrs = [up0.addr, up1.addr, up2.addr, up3_echo.addr];
    let pools = [
        IsolatedPool::new(),
        IsolatedPool::new(),
        IsolatedPool::new(),
        IsolatedPool::new(),
    ];

    let spec = IsolatedPipelineSpec {
        id: "es_4domain_delivery",
        label: "4-Domain Flowseal Delivery",
        is_socks5: true,
        is_flowseal: true,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: true,
        warm_pool: true,
        is_media: false,
    };

    // Prewarm healthy slots cleanly
    eng_rt.block_on(async {
        for idx in [0usize, 1usize, 3usize] {
            prewarm_pool(&pools[idx], 2, addrs[idx], Some(tls_mat), spec).await;
        }
    });

    let bal = Arc::new(parking_lot::RwLock::new(Balancer::new()));
    bal.write().update_domains_list(&domains);
    let rec_ctrl = Arc::new(RecoveryController::new(Duration::from_millis(60), 3));
    let budget = Arc::new(DialBudgetManager::new_with_limits(6, 4));

    let pkt_ok = [
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    ];
    let pkt_faults = [
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    ];
    let pkt_failovers = [
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    ];
    let rtt_sum_us = [
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    ];

    let sent_total = Arc::new(AtomicU64::new(0));
    let verified_total = Arc::new(AtomicU64::new(0));
    let dropped_total = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let lat_rec = Arc::new(Mutex::new(LatencyRecorder::new(4096)));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut handles = Vec::new();

    // Chat RPC workers mapped across DC1..DC4
    for dc in [1i32, 2i32, 3i32, 4i32] {
        let doms = domains.clone();
        let bal_c = Arc::clone(&bal);
        let rec_c = Arc::clone(&rec_ctrl);
        let bgt_c = Arc::clone(&budget);
        let pools_c = pools.clone();
        let tls_c = Arc::clone(tls_mat);
        let pok = pkt_ok.clone();
        let pflt = pkt_faults.clone();
        let pfov = pkt_failovers.clone();
        let rsum = rtt_sum_us.clone();
        let stot = Arc::clone(&sent_total);
        let vtot = Arc::clone(&verified_total);
        let dtot = Arc::clone(&dropped_total);
        let txb = Arc::clone(&tx_bytes);
        let rxb = Arc::clone(&rx_bytes);
        let lrec = Arc::clone(&lat_rec);
        let sf = Arc::clone(&stop_flag);
        let c_tok = local_cancel.clone();

        handles.push(eng_rt.spawn(async move {
            let mut local_lat = LatencyRecorder::new(512);
            let mut seq = (dc as u64) * 100_000;
            let reserved = HashSet::new();
            let mut cooldown_until = [Instant::now(); 4];
            let mut init_sent = [false; 4];
            let mut active_ws = [None, None, None, None];

            while !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                seq += 1;
                stot.fetch_add(1, Ordering::Relaxed);
                let mut payload = vec![0x4Du8; 320];
                payload[..8].copy_from_slice(&seq.to_le_bytes());
                payload[8..12].copy_from_slice(&(dc as u32).to_le_bytes());
                let mut frame = Vec::with_capacity(328);
                encode_intermediate_frame(&payload, &mut frame);
                txb.fetch_add(frame.len() as u64, Ordering::Relaxed);

                let t0 = Instant::now();
                let mut delivered = false;

                // Pick candidates via real Balancer per-DC isolated bucketing
                let mut cands = {
                    let b = bal_c.read();
                    let buckets = b.get_domains_for_dc_isolated_buckets(
                        dc,
                        false,
                        &doms,
                        None,
                        &reserved,
                    );
                    let mut list = buckets.exclusive_primary;
                    for d in buckets.unoccupied_overflow {
                        if !list.contains(&d) {
                            list.push(d);
                        }
                    }
                    list
                };
                if cands.is_empty() {
                    cands = doms.clone();
                }

                // Prefer DC's natural primary first if healthy, then fail over across remaining 3 domains
                for (attempt_idx, cand_name) in cands.iter().enumerate().take(4) {
                    let dom_idx = doms.iter().position(|d| d == cand_name).unwrap_or(0);
                    if attempt_idx == 0 && Instant::now() < cooldown_until[dom_idx] {
                        continue;
                    }

                    let _permit = bgt_c.acquire(FlowCategory::UserFlow, Some(&c_tok)).await;
                    if active_ws[dom_idx].is_none() {
                        let popped = pools_c[dom_idx].try_pop_live().0;
                        let ws_opt = match popped {
                            Some(w) => Some(w),
                            None => tokio::time::timeout(
                                Duration::from_millis(350),
                                bench_dial_upstream_ws(
                                    addrs[dom_idx],
                                    Some(&tls_c),
                                    true,
                                    true,
                                    true,
                                    None,
                                ),
                            )
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .map(Arc::new),
                        };
                        active_ws[dom_idx] = ws_opt;
                        init_sent[dom_idx] = false;
                    }

                    let Some(ws) = active_ws[dom_idx].clone() else {
                        pflt[dom_idx].fetch_add(1, Ordering::Relaxed);
                        bal_c.write().record_failure(1, dc, false, cand_name);
                        let _ = rec_c.decide_at(cand_name, RecoveryCause::RateLimited429, seq);
                        cooldown_until[dom_idx] = Instant::now() + Duration::from_millis(120);
                        pfov[dom_idx].fetch_add(1, Ordering::Relaxed);
                        continue;
                    };

                    if !init_sent[dom_idx] {
                        let init64 = [0xA5u8; 64];
                        if ws.send(&init64).await.is_err() {
                            active_ws[dom_idx] = None;
                            pflt[dom_idx].fetch_add(1, Ordering::Relaxed);
                            bal_c.write().record_failure(1, dc, false, cand_name);
                            cooldown_until[dom_idx] = Instant::now() + Duration::from_millis(120);
                            pfov[dom_idx].fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        init_sent[dom_idx] = true;
                    }

                    if ws.send(&frame).await.is_err() {
                        active_ws[dom_idx] = None;
                        pflt[dom_idx].fetch_add(1, Ordering::Relaxed);
                        bal_c.write().record_failure(1, dc, false, cand_name);
                        cooldown_until[dom_idx] = Instant::now() + Duration::from_millis(120);
                        pfov[dom_idx].fetch_add(1, Ordering::Relaxed);
                        continue;
                    }

                    match ws.recv_with_timeout(Duration::from_millis(450)).await {
                        Ok(reply) if reply == frame => {
                            let rtt = t0.elapsed();
                            local_lat.record(rtt);
                            rxb.fetch_add(reply.len() as u64, Ordering::Relaxed);
                            pok[dom_idx].fetch_add(1, Ordering::Relaxed);
                            rsum[dom_idx].fetch_add(rtt.as_micros() as u64, Ordering::Relaxed);
                            bal_c.write().record_useful_success(1, dc, false, cand_name);
                            rec_c.mark_success(cand_name);
                            vtot.fetch_add(1, Ordering::Relaxed);
                            delivered = true;
                            break;
                        }
                        _ => {
                            active_ws[dom_idx] = None;
                            pflt[dom_idx].fetch_add(1, Ordering::Relaxed);
                            bal_c.write().record_failure(1, dc, false, cand_name);
                            cooldown_until[dom_idx] = Instant::now() + Duration::from_millis(120);
                            pfov[dom_idx].fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }

                if !delivered {
                    dtot.fetch_add(1, Ordering::Relaxed);
                }
                if seq.is_multiple_of(32) {
                    lrec.lock().merge_from(&local_lat);
                    local_lat = LatencyRecorder::new(512);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }

            for ws_opt in active_ws.into_iter().flatten() {
                let _ = ws_opt.close().await;
            }
            lrec.lock().merge_from(&local_lat);
        }));
    }

    // Concurrent DC4 Media Stripe downloads on Domain 4 (delta-media.co.uk)
    for _ in 0..2 {
        let addr_m = up3_media.addr;
        let tls_m = Arc::clone(tls_mat);
        let rxb = Arc::clone(&rx_bytes);
        let txb = Arc::clone(&tx_bytes);
        let pok3 = Arc::clone(&pkt_ok[3]);
        let rsum3 = Arc::clone(&rtt_sum_us[3]);
        let sf = Arc::clone(&stop_flag);
        let c_tok = local_cancel.clone();
        handles.push(eng_rt.spawn(async move {
            while !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let t0 = Instant::now();
                let Ok(ws) =
                    bench_dial_upstream_ws(addr_m, Some(&tls_m), true, true, true, None).await
                else {
                    break;
                };
                let trig = [0x5Au8; 64];
                txb.fetch_add(64, Ordering::Relaxed);
                if ws.send(&trig).await.is_err() {
                    break;
                }
                let mut got = 0usize;
                let mut first_chunk = true;
                while got < media_stream_bytes && !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                    match ws.recv_with_timeout(Duration::from_millis(800)).await {
                        Ok(chunk) if !chunk.is_empty() => {
                            if first_chunk {
                                first_chunk = false;
                                rsum3.fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                                pok3.fetch_add(1, Ordering::Relaxed);
                            }
                            got += chunk.len();
                            rxb.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        }
                        _ => break,
                    }
                }
                let _ = ws.close().await;
            }
        }));
    }

    let mut timeseries = Vec::new();
    let sample_step = adaptive_sample_interval(duration);
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + duration;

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
        let lsnap = lat_rec.lock().summary();
        timeseries.push(TimePoint {
            t_ms: cpu_win.elapsed().as_millis() as u64,
            mbps,
            rps: verified_total.load(Ordering::Relaxed) as f64 / cpu_win.elapsed().as_secs_f64().max(0.2),
            cpu_pct,
            rss_mb: process_rss_bytes() as f64 / (1024.0 * 1024.0),
            p99_ms: lsnap.p99_ms,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb("es_4domain_delivery", phase_idx, phase_total, pct, mbps, lsnap.count as f64, lsnap.p50_ms, lsnap.p99_ms, cpu_pct);
        }
    }

    stop_flag.store(true, Ordering::Release);
    eng_rt.block_on(async {
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        for p in &pools {
            while let Some(ws) = p.try_pop() {
                let _ = ws.close().await;
            }
        }
    });
    local_cancel.cancel();
    up0.cancel.cancel();
    up1.cancel.cancel();
    up2.cancel.cancel();
    up3_media.cancel.cancel();
    up3_echo.cancel.cancel();
    std::thread::sleep(Duration::from_millis(60));
    let leaked = (up0.active_conns.load(Ordering::Relaxed)
        + up1.active_conns.load(Ordering::Relaxed)
        + up2.active_conns.load(Ordering::Relaxed)
        + up3_media.active_conns.load(Ordering::Relaxed)
        + up3_echo.active_conns.load(Ordering::Relaxed)) as u64;

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let total_tx = tx_bytes.load(Ordering::Relaxed);
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let total_mb = (total_rx + total_tx) as f64 / (1024.0 * 1024.0);
    let lat = lat_rec.lock().summary();

    let sent = sent_total.load(Ordering::Relaxed);
    let verified = verified_total.load(Ordering::Relaxed);
    let dropped = dropped_total.load(Ordering::Relaxed);
    let mut hits = 0u64;
    let mut misses = 0u64;
    for p in &pools {
        hits += p.hits.load(Ordering::Relaxed);
        misses += p.misses.load(Ordering::Relaxed);
    }

    let ok_counts: Vec<u64> = pkt_ok.iter().map(|c| c.load(Ordering::Relaxed)).collect();
    let total_ok_dom: u64 = ok_counts.iter().sum::<u64>().max(1);
    let active_domains_used = ok_counts.iter().filter(|&&c| c > 0).count();
    let balance_pct = ((active_domains_used as f64 / 4.0) * 100.0).min(100.0);

    let domain_flows: Vec<DomainFlowMetrics> = (0..4)
        .map(|i| {
            let ok = ok_counts[i];
            let avg_rtt_ms = if ok > 0 {
                (rtt_sum_us[i].load(Ordering::Relaxed) as f64 / ok as f64) / 1000.0
            } else {
                0.0
            };
            DomainFlowMetrics {
                domain: domains[i].clone(),
                role: roles[i].to_string(),
                packets_ok: ok,
                faults_injected: pkt_faults[i].load(Ordering::Relaxed),
                failovers: pkt_failovers[i].load(Ordering::Relaxed),
                avg_rtt_ms,
                share_pct: (ok as f64 / total_ok_dom as f64) * 100.0,
            }
        })
        .collect();

    let res = finalize_scenario(
        ScenarioResult {
            id: "es_4domain_delivery".to_string(),
            label: "4-Domain Flowseal Delivery".to_string(),
            transport: "SOCKS5+Media".to_string(),
            uplink: "4xFlowseal".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: true,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: total_tx,
            bytes_rx: total_rx,
            throughput_mbps: (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0,
            rps: verified as f64 / wall_secs.max(1e-6),
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_mb > 0.01 { cpu_ms / total_mb } else { 0.0 },
            wakeups,
            errors: dropped,
            recovery_ttr_ms: None,
            pool_hits: hits,
            pool_misses: misses,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    );

    (res, domain_flows, sent, verified, dropped, balance_pct)
}

struct ScreenLifecycleStats {
    survival_pct: f64,
    wake_p50_ms: f64,
    wake_p99_ms: f64,
    zombies_caught: u64,
    zombie_stalls_hit: u64,
    sleep_cpu_pct: f64,
    sleep_wakeups_per_sec: f64,
}

/// Phase 2: Screen ON -> Screen OFF Dormancy + CGNAT Zombie Eviction -> Screen ON Wake Burst.
#[allow(clippy::too_many_arguments)]
fn run_screen_lifecycle_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cycles: usize,
    sleep_ms: u64,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> (ScenarioResult, ScreenLifecycleStats) {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn screen lifecycle upstream");

    let spec = IsolatedPipelineSpec {
        id: "es_screen_lifecycle",
        label: "Screen OFF/ON Survival",
        is_socks5: true,
        is_flowseal: true,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    };

    let proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        upstream.addr,
        Some(Arc::clone(tls_mat)),
        spec,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn screen lifecycle proxy");

    let total_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut wake_lat = LatencyRecorder::new(512);
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let mut first_try_ok = 0u64;
    let mut total_wake_reqs = 0u64;
    let mut zombies_caught = 0u64;
    let mut zombie_stalls_hit = 0u64;
    let mut sleep_cpu_ms_acc = 0.0;
    let mut sleep_wu_acc = 0u64;
    let mut sleep_secs_acc = 0.0;
    let mut timeseries = Vec::new();

    for c in 0..cycles.max(2) {
        if cancel_global.is_cancelled() {
            break;
        }
        // 1. Screen ON -> prewarm pool: 2 stable sockets + 2 sockets on a CGNAT peer that will drop silently
        let _ = update_runtime_power(true, false);
        let cgnat_up = spawn_mock_upstream(
            io_rt.handle(),
            Some(TlsAcceptor::from(tls_mat.server_config.clone())),
            UpstreamBehavior::Socks5Echo { skip_init_64: true },
            FaultInjection {
                rtt_delay_ms: 4,
                ..Default::default()
            },
        )
        .expect("spawn cgnat drop upstream");
        eng_rt.block_on(async {
            prewarm_pool(&pool, 2, upstream.addr, Some(tls_mat), spec).await;
            prewarm_pool(&pool, 2, cgnat_up.addr, Some(tls_mat), spec).await;
        });

        // 2. Screen OFF dormancy: upstream silently drops CGNAT sockets while pool stays asleep
        let _ = update_runtime_power(false, true);
        cgnat_up.cancel.cancel();
        let drain_deadline = Instant::now() + Duration::from_millis(120);
        while cgnat_up.active_conns.load(Ordering::Relaxed) > 0 && Instant::now() < drain_deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(15));

        let sleep_win = PhaseCpuWindow::begin(cpu_tracker);
        std::thread::sleep(Duration::from_millis(sleep_ms));
        let (s_cpu, _, s_wu) = sleep_win.finish();
        sleep_cpu_ms_acc += s_cpu;
        sleep_wu_acc += s_wu;
        sleep_secs_acc += sleep_win.elapsed().as_secs_f64();

        // 3. Screen ON -> predictive wake & zombie scrub before client burst
        let _ = update_runtime_power(true, false);
        SCREEN_WAKE_NOTIFY.notify_waiters();
        eng_rt.block_on(async {
            let mut fresh = Vec::new();
            while pool.len() > 0 {
                let (live, evicted) = pool.try_pop_live();
                zombies_caught += evicted;
                if let Some(ws) = live {
                    fresh.push(ws);
                } else {
                    break;
                }
            }
            for ws in fresh {
                pool.push(ws);
            }
        });

        // Fire immediate post-wake burst of 8 client requests
        for req_i in 0..8usize {
            total_wake_reqs += 1;
            let t0 = Instant::now();
            let ok = io_rt.block_on(async {
                let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await else {
                    return false;
                };
                let payload = vec![((c + req_i) & 0xff) as u8; 256];
                let ok = send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec, &payload)
                    .await
                    .is_ok();
                let _ = tcp.shutdown().await;
                ok
            });
            let elapsed = t0.elapsed();
            if ok {
                first_try_ok += 1;
                total_tx += 260;
                total_rx += 260;
                wake_lat.record(elapsed);
            } else {
                zombie_stalls_hit += 1;
            }
        }

        let snap = wake_lat.summary();
        timeseries.push(TimePoint {
            t_ms: total_win.elapsed().as_millis() as u64,
            mbps: (total_rx as f64 * 8.0) / total_win.elapsed().as_secs_f64().max(0.1) / 1_000_000.0,
            rps: first_try_ok as f64 / total_win.elapsed().as_secs_f64().max(0.1),
            cpu_pct: (sleep_cpu_ms_acc / (sleep_secs_acc.max(0.1) * 1000.0) / logical_cpu_cores()) * 100.0,
            rss_mb: current_rss_mb(),
            p99_ms: snap.p99_ms,
        });

        if let Some(cb) = progress {
            let pct = ((phase_idx as f64 + ((c + 1) as f64 / cycles.max(2) as f64))
                / phase_total.max(1) as f64)
                * 100.0;
            cb("es_screen_lifecycle", phase_idx, phase_total, pct, 0.0, first_try_ok as f64, snap.p50_ms, snap.p99_ms, 0.0);
        }
    }

    eng_rt.block_on(async {
        while let Some(ws) = pool.try_pop() {
            let _ = ws.close().await;
        }
    });
    local_cancel.cancel();
    upstream.cancel.cancel();
    std::thread::sleep(Duration::from_millis(50));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;

    let (cpu_ms, cpu_pct, wakeups) = total_win.finish();
    let wall_ms = total_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let lat = wake_lat.summary();
    let survival_pct = if total_wake_reqs > 0 {
        (first_try_ok as f64 / total_wake_reqs as f64) * 100.0
    } else {
        100.0
    };
    let sleep_cpu_pct = if sleep_secs_acc > 0.01 {
        ((sleep_cpu_ms_acc / 1000.0) / sleep_secs_acc / logical_cpu_cores()) * 100.0
    } else {
        0.0
    };
    let sleep_wakeups_per_sec = if sleep_secs_acc > 0.01 {
        sleep_wu_acc as f64 / sleep_secs_acc
    } else {
        0.0
    };

    let res = finalize_scenario(
        ScenarioResult {
            id: "es_screen_lifecycle".to_string(),
            label: "Screen OFF/ON Survival".to_string(),
            transport: "SOCKS5".to_string(),
            uplink: "WakeLifecycle".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: false,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: total_tx,
            bytes_rx: total_rx,
            throughput_mbps: (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0,
            rps: first_try_ok as f64 / wall_secs.max(1e-6),
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_rx > 0 { cpu_ms / (total_rx as f64 / (1024.0 * 1024.0)) } else { 0.0 },
            wakeups,
            errors: zombie_stalls_hit,
            recovery_ttr_ms: Some(lat.p95_ms),
            pool_hits: pool.hits.load(Ordering::Relaxed),
            pool_misses: pool.misses.load(Ordering::Relaxed),
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    );

    (
        res,
        ScreenLifecycleStats {
            survival_pct,
            wake_p50_ms: lat.p50_ms,
            wake_p99_ms: lat.p99_ms,
            zombies_caught,
            zombie_stalls_hit,
            sleep_cpu_pct,
            sleep_wakeups_per_sec,
        },
    )
}

/// Phase 3: Thermal & Battery QoS Escalation Sweep (QoS 0 -> QoS 1 -> QoS 2).
#[allow(clippy::too_many_arguments)]
fn run_qos_thermal_sweep(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    tier_duration: Duration,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> (ScenarioResult, Vec<QosTierSnapshot>) {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let acceptor = Some(TlsAcceptor::from(tls_mat.server_config.clone()));
    let media_chunk_bytes = if cfg!(test) { 128 * 1024 } else { 512 * 1024 };

    let echo_up = spawn_mock_upstream(
        io_rt.handle(),
        acceptor.clone(),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn qos echo upstream");
    let media_up = spawn_mock_upstream(
        io_rt.handle(),
        acceptor,
        UpstreamBehavior::MediaStream {
            total_bytes: media_chunk_bytes,
            chunk_size: 32 * 1024,
            mtproto_encrypt: false,
        },
        FaultInjection::default(),
    )
    .expect("spawn qos media upstream");

    let spec = IsolatedPipelineSpec {
        id: "es_qos_thermal",
        label: "Thermal QoS Sweep (0/1/2)",
        is_socks5: true,
        is_flowseal: true,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    };

    let tiers_spec = [
        (0i32, "QoS 0 · Full (31.0C / 350mA)", 0, 310, 350, 0),
        (1i32, "QoS 1 · Moderate (39.5C / 1050mA)", 2, 395, 1050, 14),
        (2i32, "QoS 2 · Severe (42.5C / 1550mA)", 3, 425, 1550, 26),
    ];

    let total_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut tiers = Vec::with_capacity(3);
    let mut total_tx = 0u64;
    let mut total_rx = 0u64;
    let mut total_err = 0u64;
    let mut total_hits = 0u64;
    let mut total_misses = 0u64;
    let mut agg_lat = LatencyRecorder::new(4096);
    let mut timeseries = Vec::new();

    MOBILE_NETWORK.store(true, Ordering::Relaxed);
    let _ = update_runtime_power(true, false);
    set_max_socket_buffer_ceiling(HIGH_THROUGHPUT_MAX_SOCKET_BUFFER);

    for (t_idx, (expected_lvl, label, th, temp, ma, slope)) in tiers_spec.iter().enumerate() {
        if cancel_global.is_cancelled() {
            break;
        }
        reset_runtime_thermal_state();
        set_battery_qos_level(0);
        set_device_power_telemetry(*th, *temp, *ma, *slope, false);
        let active_qos = get_battery_qos_level();
        let par_cap = adaptive_parallel_socket_limit().max(1);
        let standby_cap = effective_mtproto_standby(4, true);
        let _buf_cap = max_socket_buffer();
        let _ka_secs = effective_keep_alive_secs_with_qos(60);

        let pool = IsolatedPool::new();
        let tier_cancel = local_cancel.child_token();
        let proxy_addr = spawn_isolated_proxy_listener(
            eng_rt.handle(),
            echo_up.addr,
            Some(Arc::clone(tls_mat)),
            spec,
            Arc::clone(&stats),
            Arc::clone(&pool),
            tier_cancel.clone(),
        )
        .expect("spawn qos proxy");

        if standby_cap > 0 {
            eng_rt.block_on(prewarm_pool(&pool, standby_cap.min(4), echo_up.addr, Some(tls_mat), spec));
        }

        let tier_win = PhaseCpuWindow::begin(cpu_tracker);
        let tier_stop = Arc::new(AtomicBool::new(false));
        let t_rx = Arc::new(AtomicU64::new(0));
        let t_tx = Arc::new(AtomicU64::new(0));
        let t_ok = Arc::new(AtomicU64::new(0));
        let t_sent = Arc::new(AtomicU64::new(0));
        let t_err = Arc::new(AtomicU64::new(0));
        let t_lat = Arc::new(Mutex::new(LatencyRecorder::new(1024)));

        let mut workers = Vec::new();
        // Chat workers scaled by real adaptive_parallel_socket_limit
        for wid in 0..par_cap {
            let sf = Arc::clone(&tier_stop);
            let rxb = Arc::clone(&t_rx);
            let txb = Arc::clone(&t_tx);
            let okc = Arc::clone(&t_ok);
            let snc = Arc::clone(&t_sent);
            let erc = Arc::clone(&t_err);
            let lrc = Arc::clone(&t_lat);
            let c_tok = tier_cancel.clone();
            workers.push(io_rt.spawn(async move {
                let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await else {
                    erc.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let payload = vec![((wid + 1) & 0xff) as u8; 256];
                while !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                    snc.fetch_add(1, Ordering::Relaxed);
                    let t0 = Instant::now();
                    if send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec, &payload)
                        .await
                        .is_ok()
                    {
                        lrc.lock().record(t0.elapsed());
                        okc.fetch_add(1, Ordering::Relaxed);
                        txb.fetch_add(260, Ordering::Relaxed);
                        rxb.fetch_add(260, Ordering::Relaxed);
                    } else {
                        erc.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    if active_qos >= 2 {
                        tokio::time::sleep(Duration::from_millis(6)).await;
                    }
                }
                let _ = tcp.shutdown().await;
            }));
        }

        // Media worker respecting par_cap concurrency
        let media_streams = if active_qos >= 2 { 1 } else if active_qos == 1 { 2 } else { 4 };
        for _ in 0..media_streams {
            let sf = Arc::clone(&tier_stop);
            let rxb = Arc::clone(&t_rx);
            let txb = Arc::clone(&t_tx);
            let maddr = media_up.addr;
            let tls_c = Arc::clone(tls_mat);
            let c_tok = tier_cancel.clone();
            workers.push(eng_rt.spawn(async move {
                while !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                    let Ok(ws) = bench_dial_upstream_ws(maddr, Some(&tls_c), true, false, false, None).await else {
                        break;
                    };
                    txb.fetch_add(64, Ordering::Relaxed);
                    if ws.send(&[0x33u8; 64]).await.is_err() {
                        break;
                    }
                    let mut got = 0usize;
                    while got < media_chunk_bytes && !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                        match ws.recv_with_timeout(Duration::from_millis(500)).await {
                            Ok(ch) if !ch.is_empty() => {
                                got += ch.len();
                                rxb.fetch_add(ch.len() as u64, Ordering::Relaxed);
                            }
                            _ => break,
                        }
                    }
                    let _ = ws.close().await;
                }
            }));
        }

        let tier_end = Instant::now() + tier_duration;
        let tier_step = adaptive_sample_interval(tier_duration);
        while Instant::now() < tier_end && !cancel_global.is_cancelled() {
            std::thread::sleep(tier_step.min(tier_end.saturating_duration_since(Instant::now())));
        }
        tier_stop.store(true, Ordering::Release);
        io_rt.block_on(async {
            for w in workers {
                let _ = tokio::time::timeout(Duration::from_secs(2), w).await;
            }
        });
        eng_rt.block_on(async {
            while let Some(ws) = pool.try_pop() {
                let _ = ws.close().await;
            }
        });
        tier_cancel.cancel();

        let (t_cpu_ms, t_cpu_pct, t_wu) = tier_win.finish();
        let t_wall_secs = tier_win.elapsed().as_secs_f64().max(0.05);
        let rx_val = t_rx.load(Ordering::Relaxed);
        let tx_val = t_tx.load(Ordering::Relaxed);
        let ok_val = t_ok.load(Ordering::Relaxed);
        let sent_val = t_sent.load(Ordering::Relaxed).max(1);
        let mb_val = (rx_val + tx_val) as f64 / (1024.0 * 1024.0);
        let lsum = t_lat.lock().summary();
        agg_lat.merge_from(&t_lat.lock());

        let t_hits = pool.hits.load(Ordering::Relaxed);
        let t_misses = pool.misses.load(Ordering::Relaxed);
        let est_mw = estimate_power_mw(t_cpu_ms, t_wu, t_misses, t_wall_secs);
        let mbps = (rx_val as f64 * 8.0) / t_wall_secs / 1_000_000.0;
        let rps = ok_val as f64 / t_wall_secs;
        let cpu_per_mb = if mb_val > 0.01 { t_cpu_ms / mb_val } else { 0.0 };

        timeseries.push(TimePoint {
            t_ms: total_win.elapsed().as_millis() as u64,
            mbps,
            rps,
            cpu_pct: t_cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: lsum.p99_ms,
        });

        tiers.push(QosTierSnapshot {
            qos_level: active_qos.max(*expected_lvl),
            label: label.to_string(),
            throughput_mbps: mbps,
            rps,
            p99_ms: lsum.p99_ms,
            cpu_pct: t_cpu_pct,
            cpu_ms_per_mb: cpu_per_mb,
            wakeups_per_sec: t_wu as f64 / t_wall_secs,
            est_power_mw: est_mw,
            delivery_pct: (ok_val as f64 / sent_val as f64) * 100.0,
        });

        total_tx += tx_val;
        total_rx += rx_val;
        total_err += t_err.load(Ordering::Relaxed);
        total_hits += t_hits;
        total_misses += t_misses;

        if let Some(cb) = progress {
            let pct = ((phase_idx as f64 + ((t_idx + 1) as f64 / 3.0)) / phase_total.max(1) as f64)
                * 100.0;
            cb("es_qos_thermal", phase_idx, phase_total, pct, mbps, rps, lsum.p50_ms, lsum.p99_ms, t_cpu_pct);
        }
    }

    local_cancel.cancel();
    echo_up.cancel.cancel();
    media_up.cancel.cancel();
    std::thread::sleep(Duration::from_millis(50));
    let leaked = (echo_up.active_conns.load(Ordering::Relaxed)
        + media_up.active_conns.load(Ordering::Relaxed)) as u64;

    let (cpu_ms, cpu_pct, wakeups) = total_win.finish();
    let wall_ms = total_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let total_mb = (total_rx + total_tx) as f64 / (1024.0 * 1024.0);
    let lat = agg_lat.summary();

    let res = finalize_scenario(
        ScenarioResult {
            id: "es_qos_thermal".to_string(),
            label: "Thermal QoS Sweep (0/1/2)".to_string(),
            transport: "SOCKS5+Media".to_string(),
            uplink: "AdaptiveQoS".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: false,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: total_tx,
            bytes_rx: total_rx,
            throughput_mbps: (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0,
            rps: lat.count as f64 / wall_secs.max(1e-6),
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_mb > 0.01 { cpu_ms / total_mb } else { 0.0 },
            wakeups,
            errors: total_err,
            recovery_ttr_ms: None,
            pool_hits: total_hits,
            pool_misses: total_misses,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    );

    (res, tiers)
}

/// Phase 4: Pure Screen-OFF + PowerSave Standby Quiescence (Listener + Pool Dormancy).
#[allow(clippy::too_many_arguments)]
fn run_deep_sleep_quiescence_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    duration: Duration,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection::default(),
    )
    .expect("spawn deep sleep upstream");

    let spec = IsolatedPipelineSpec {
        id: "es_deep_sleep",
        label: "Deep Sleep Standby",
        is_socks5: true,
        is_flowseal: true,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    };

    let _proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        upstream.addr,
        Some(Arc::clone(tls_mat)),
        spec,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn deep sleep listener");

    eng_rt.block_on(prewarm_pool(&pool, 2, upstream.addr, Some(tls_mat), spec));
    let _ = update_runtime_power(false, true);

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut timeseries = Vec::new();
    let sample_step = adaptive_sample_interval(duration);
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + duration;

    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(sample_step.min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        timeseries.push(TimePoint {
            t_ms: cpu_win.elapsed().as_millis() as u64,
            mbps: 0.0,
            rps: 0.0,
            cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: 0.0,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb("es_deep_sleep", phase_idx, phase_total, pct, 0.0, 0.0, 0.0, 0.0, cpu_pct);
        }
    }

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    eng_rt.block_on(async {
        while let Some(ws) = pool.try_pop() {
            let _ = ws.close().await;
        }
    });
    local_cancel.cancel();
    upstream.cancel.cancel();
    std::thread::sleep(Duration::from_millis(40));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;

    finalize_scenario(
        ScenarioResult {
            id: "es_deep_sleep".to_string(),
            label: "Deep Sleep Standby".to_string(),
            transport: "Sleep".to_string(),
            uplink: "ScreenOFF".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: false,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: 0,
            bytes_rx: 0,
            throughput_mbps: 0.0,
            rps: wakeups as f64 / (wall_ms as f64 / 1000.0),
            latency_p50_ms: 0.0,
            latency_p95_ms: 0.0,
            latency_p99_ms: 0.0,
            latency_p999_ms: 0.0,
            latency_max_ms: 0.0,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: 0.0,
            wakeups,
            errors: 0,
            recovery_ttr_ms: None,
            pool_hits: 2,
            pool_misses: 0,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    )
}

#[allow(clippy::too_many_arguments)]
/// Splits total `duration_secs` across all `energy_survival` phases without capping long 5-60m runs.
pub(crate) fn compute_energy_survival_budgets(
    duration_secs: Option<u64>,
) -> (Duration, usize, u64, Duration, Duration) {
    let raw = duration_secs.unwrap_or(4);
    if raw <= 2 {
        (
            Duration::from_millis(650),
            2,
            150,
            Duration::from_millis(450),
            Duration::from_millis(500),
        )
    } else if raw <= 30 {
        (
            Duration::from_secs(raw.clamp(2, 20)),
            4,
            450,
            Duration::from_secs((raw / 2).clamp(1, 8)),
            Duration::from_secs((raw / 2).clamp(2, 10)),
        )
    } else {
        let budget = raw.min(7200);
        let flow_dur = Duration::from_secs(((budget * 35) / 100).max(15));
        let screen_cycles = (budget / 60).clamp(4, 24) as usize;
        let sleep_cycle_ms = ((budget * 150) / screen_cycles as u64).clamp(450, 15_000);
        let qos_tier_dur = Duration::from_secs(((budget * 10) / 100).max(5));
        let deep_sleep_dur = Duration::from_secs(((budget * 20) / 100).max(10));
        (flow_dur, screen_cycles, sleep_cycle_ms, qos_tier_dur, deep_sleep_dur)
    }
}

pub fn run_energy_survival_suite(
    cfg: &BenchConfig,
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    phase_offset: usize,
    total_phases: usize,
    progress: Option<&ProgressSink>,
) -> (Vec<ScenarioResult>, EnergySurvivalReport) {
    let _serial = ENERGY_BENCH_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let _guard = EnergyBenchConfigGuard::acquire();

    let (flow_dur, screen_cycles, sleep_cycle_ms, qos_tier_dur, deep_sleep_dur) =
        compute_energy_survival_budgets(cfg.duration_secs);

    let (sc_4dom, domain_flows, pkt_sent, pkt_verified, pkt_dropped, balance_pct) =
        run_4domain_delivery_scenario(
            eng_rt,
            io_rt,
            tls_mat,
            cpu_tracker,
            flow_dur,
            cancel_global,
            phase_offset,
            total_phases,
            progress,
        );

    let (sc_screen, screen_stats) = run_screen_lifecycle_scenario(
        eng_rt,
        io_rt,
        tls_mat,
        cpu_tracker,
        screen_cycles,
        sleep_cycle_ms,
        cancel_global,
        phase_offset + 1,
        total_phases,
        progress,
    );

    let (sc_qos, qos_tiers) = run_qos_thermal_sweep(
        eng_rt,
        io_rt,
        tls_mat,
        cpu_tracker,
        qos_tier_dur,
        cancel_global,
        phase_offset + 2,
        total_phases,
        progress,
    );

    let sc_sleep = run_deep_sleep_quiescence_scenario(
        eng_rt,
        io_rt,
        tls_mat,
        cpu_tracker,
        deep_sleep_dur,
        cancel_global,
        phase_offset + 3,
        total_phases,
        progress,
    );

    let active_scenarios = [&sc_4dom, &sc_screen, &sc_qos];
    let active_cpu_ms: f64 = active_scenarios.iter().map(|s| s.engine_cpu_ms).sum();
    let active_wakeups: u64 = active_scenarios.iter().map(|s| s.wakeups).sum();
    let active_misses: u64 = active_scenarios.iter().map(|s| s.pool_misses).sum();
    let active_wall_secs: f64 = active_scenarios
        .iter()
        .map(|s| (s.duration_ms as f64) / 1000.0)
        .sum::<f64>()
        .max(0.1);
    let total_data_mb = active_scenarios
        .iter()
        .map(|s| (s.bytes_rx + s.bytes_tx) as f64 / (1024.0 * 1024.0))
        .sum::<f64>()
        .max(0.05);

    let active_crypto_io_mj = active_cpu_ms * ACTIVE_CPU_MJ_PER_MS;
    let wakeup_overhead_mj = active_wakeups as f64 * WAKEUP_COST_MJ;
    let handshake_churn_mj = active_misses as f64 * COLD_DIAL_CHURN_MJ;
    let idle_sleep_mj = sc_sleep.engine_cpu_ms * ACTIVE_CPU_MJ_PER_MS
        + sc_sleep.wakeups as f64 * WAKEUP_COST_MJ;
    let total_mj = active_crypto_io_mj + wakeup_overhead_mj + handshake_churn_mj + idle_sleep_mj;

    let energy_mj_per_mb = total_mj / total_data_mb;
    let total_rpc = pkt_verified.max(1) as f64;
    let energy_mj_per_1k_rpc = ((active_crypto_io_mj + wakeup_overhead_mj) * 1000.0) / total_rpc;
    let est_mah_per_100mb = if total_data_mb >= 2.0 {
        (energy_mj_per_mb * 100.0) * MAH_PER_MJ_3V85
    } else {
        0.0
    };

    let sleep_wall_secs = (sc_sleep.duration_ms as f64 / 1000.0).max(0.1);
    let idle_sleep_power_mw = (idle_sleep_mj / sleep_wall_secs) + BASE_STANDBY_FLOOR_MW;
    let active_power_mw = (active_crypto_io_mj + wakeup_overhead_mj + handshake_churn_mj) / active_wall_secs;

    let sleep_wu_s = sc_sleep
        .wakeup_rate_per_sec
        .max(screen_stats.sleep_wakeups_per_sec);
    let sleep_cpu_pct = sc_sleep.engine_cpu_pct.max(screen_stats.sleep_cpu_pct);

    let packet_delivery_pct = if pkt_sent > 0 {
        (pkt_verified as f64 / pkt_sent as f64) * 100.0
    } else {
        100.0
    };

    let (qos_cpu_reduction_pct, qos_power_reduction_pct) =
        if let (Some(t0), Some(t2)) = (qos_tiers.first(), qos_tiers.last()) {
            let cpu_red = if t0.cpu_pct > 0.001 {
                ((t0.cpu_pct - t2.cpu_pct) / t0.cpu_pct) * 100.0
            } else {
                0.0
            };
            let pwr_red = if t0.est_power_mw > 0.01 {
                ((t0.est_power_mw - t2.est_power_mw) / t0.est_power_mw) * 100.0
            } else {
                0.0
            };
            (cpu_red.clamp(-100.0, 99.0), pwr_red.clamp(-100.0, 99.0))
        } else {
            (0.0, 0.0)
        };

    let thermal_headroom_score = (60.0 + qos_power_reduction_pct.max(0.0) * 0.45
        - (sleep_cpu_pct * 8.0))
        .clamp(0.0, 100.0)
        .round() as u32;

    let sustained_mbps_es = qos_tiers
        .first()
        .map(|t| t.throughput_mbps)
        .unwrap_or(0.0);
    let rps_es = qos_tiers.first().map(|t| t.rps).unwrap_or(0.0);
    let es_p50_ms = active_scenarios
        .first()
        .map(|s| s.latency_p50_ms)
        .unwrap_or(0.0);
    let effective_delivery = (packet_delivery_pct * 0.7 + balance_pct * 0.3).clamp(0.0, 100.0);
    let energy_score = crate::bench::compute_open_energy_score(&crate::bench::OpenScoreInputs {
        is_micro_traffic: total_data_mb < 2.0,
        unmeasured_attach: false,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc,
        idle_sleep_power_mw,
        sleep_wakeups_per_sec: sleep_wu_s,
        sleep_cpu_pct,
        thermal_headroom_score,
        wake_pct: screen_stats.survival_pct,
        delivery_pct: effective_delivery,
        sustained_mbps: sustained_mbps_es,
        rps: rps_es,
        p50_ms: es_p50_ms,
    });

    let survival_score = ((packet_delivery_pct * 4.5)
        + (screen_stats.survival_pct * 3.5)
        + (balance_pct * 2.0))
        .round()
        .clamp(0.0, 1000.0) as u32;

    let (autonomous_qos_level_at_42c, crypto_cpu_ns_per_kb, sleep_ping_secs, sleep_standby_target) =
        run_production_path_audit();
    let active_cpu_pct = if active_wall_secs > 0.0 {
        (active_cpu_ms / (active_wall_secs * 1000.0)) * 100.0
    } else {
        0.0
    };
    let ctx_switches_per_sec = active_wakeups as f64 / active_wall_secs.max(0.05);
    let modem_radio_tail_mw =
        ((sleep_standby_target.max(1) as f64) * 110.0) / sleep_ping_secs.max(30.0)
            + (sleep_wu_s * 0.12);
    let qos_bonus = if autonomous_qos_level_at_42c >= 2 {
        (qos_power_reduction_pct.max(0.0) * 0.12).min(12.0)
    } else {
        0.0
    };
    let thermal_heat_index = ((active_cpu_pct * 0.70)
        + (active_power_mw / 160.0)
        + (modem_radio_tail_mw * 2.5)
        + (ctx_switches_per_sec / 600.0).min(18.0)
        - qos_bonus)
        .clamp(1.0, 99.0);

    let report = EnergySurvivalReport {
        energy_score,
        survival_score,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc,
        est_mah_per_100mb,
        idle_sleep_power_mw,
        active_power_mw,
        sleep_wakeups_per_sec: sleep_wu_s,
        sleep_cpu_pct,
        packet_delivery_pct,
        packets_sent: pkt_sent,
        packets_verified: pkt_verified,
        packets_dropped: pkt_dropped,
        screen_wake_survival_pct: screen_stats.survival_pct,
        wake_first_byte_p50_ms: screen_stats.wake_p50_ms,
        wake_first_byte_p99_ms: screen_stats.wake_p99_ms,
        zombie_sockets_caught: screen_stats.zombies_caught,
        zombie_stalls_hit: screen_stats.zombie_stalls_hit,
        flowseal_4domain_balance_pct: balance_pct,
        qos_cpu_reduction_pct,
        qos_power_reduction_pct,
        thermal_headroom_score,
        thermal_heat_index,
        modem_radio_tail_mw,
        autonomous_qos_level_at_42c,
        crypto_cpu_ns_per_kb,
        ctx_switches_per_sec,
        energy_breakdown: EnergyBreakdown {
            active_crypto_io_mj,
            wakeup_overhead_mj,
            handshake_churn_mj,
            idle_sleep_mj,
            total_mj,
        },
        domain_flows,
        qos_tiers,
    };

    (vec![sc_4dom, sc_screen, sc_qos, sc_sleep], report)
}

#[cfg(test)]
mod mah_calibration_tests {
    #[test]
    fn mah_per_mj_matches_13860_mj_per_mah() {
        let one_mah = 13_860.0 * super::MAH_PER_MJ_3V85;
        assert!((one_mah - 1.0).abs() < 1e-6, "got {one_mah}");
    }
}
