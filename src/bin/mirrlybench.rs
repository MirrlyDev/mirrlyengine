use mirrlyengine::bench::bin_harness::run_external_binary_worker;
use mirrlyengine::bench::external_engine::{
    parse_external_target, run_external_engine_benchmark, run_mirrly_so_server,
    ExternalEngineOptions, ExternalProto,
};
use mirrlyengine::bench::{run_blocking, BenchConfig, BenchReport};
use mirrlyengine::bench::scenarios::ProgressSink;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const VIEWER_HTML: &str = include_str!("../../tools/bench_viewer.html");

fn print_help() {
    println!(
        "mirrlybench - Isolated Cross-Platform Benchmark for mirrlyengine\n\
         \n\
         USAGE:\n\
           mirrlybench [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --mode <quick|ab_compare|energy_soak|energy_survival|ru_carriers|ru_carriers_live|proxy_thermal_audit|gauntlet|offline_battery|full>\n\
                                                       Benchmark profile (default: quick)\n\
           --carrier <all|ru_mts|ru_megafon|ru_yota|ru_beeline|ru_t2|ru_metro_edge>\n\
                                                       Carrier profile filter for ru_carriers / ru_carriers_live\n\
           --carrier-relay <profile>                   Run interactive 127.0.0.1 carrier relay over Wi-Fi\n\
           --upstream <host:port>                      Upstream host:port for --carrier-relay (default: cloudflare.com:443)\n\
           --sni <host>                                Optional SNI match override for --carrier-relay\n\
           --duration <secs>                           Duration override (min 60s; default 60s, live-session 300s)\n\
           --concurrency <n>                           Concurrent client streams\n\
           --threads <n>                               Tokio worker threads (1..16)\n\
           --rtt <ms>                                  Simulated upstream RTT ms (default: 4)\n\
           --offline                                   Mark OS network as physically offline\n\
           --no-micro                                  Skip zero-I/O microbenchmarks\n\
           --live                                      Also run real-network transport probe\n\
           --domain <host>                             Optional Cloudflare Worker domain for --live\n\
           --label <name>                              Device/build label saved in report\n\
           --bin <path>                                Benchmark a compiled .dll/.so/.dylib in isolation\n\
           --bin-a <path>                              Baseline compiled binary A for A-vs-B comparison\n\
           --bin-b <path>                              Candidate compiled binary B for A-vs-B comparison\n\
           --engine <spec>                             Benchmark any proxy engine in an isolated PID\n\
           --engine-a <spec>                           Engine A spec for head-to-head cross-engine comparison\n\
           --engine-b <spec>                           Engine B spec for head-to-head cross-engine comparison\n\
           --proto <socks5|socks5-live|live-socks5|mtproto|mtproto-faketls|mtproto-live|live-mtproto>\n\
                                                       Protocol driver for --engine (default: socks5)\n\
           --listen-port <port>                        Local port for live-socks5 / live-mtproto tap\n\
           --secret <hex>                              MTProto dd/ee secret hex for --engine\n\
           --socks-auth <user:pass>                    Optional SOCKS5 credentials for --engine\n\
           --engine-config-json <json|@path>           Engine settings JSON or @file overrides\n\
           --inspect-settings <so_path>                Print GetEngineSettingsSchemaJson + current JSON\n\
           --label-a <name>                            Override label for binary/engine A\n\
           --label-b <name>                            Override label for binary/engine B\n\
           --compare <a.json> <b.json>                 Compare two saved JSON reports visually & in CLI\n\
           --out <path>                                Output JSON report path\n\
           --out-a <path>                              Output JSON path for A in A-vs-B mode\n\
           --out-b <path>                              Output JSON path for B in A-vs-B mode\n\
           --viewer <path>                             Write self-contained HTML report\n\
           --serve [port]                              Start local HTTP dashboard server\n\
           --worker-bin <path>                         Run binary harness directly in current process\n\
           -h, --help                                  Show this help\n\
         \n\
         ENGINE SPEC FORMATS (--engine / --engine-a / --engine-b):\n\
           mirrly-so:<path>                            mirrlyengine .so/.dll/.dylib in clean child PID\n\
           tg-ws-proxy:<path>                          tg-ws-proxy / tg-ws-proxy-rs binary\n\
           mtg:<path>                                  Go mtg v2 binary\n\
           telemt:<path>                               Rust telemt binary\n\
           cmd:\"<cmd {{host}} {{port}} {{secret}} ...>\"  Custom command template\n\
           attach:<host:port>[@<pid>|@proc:<name>]     Already-running proxy process"
    );
}

fn build_embedded_html(report_a_json: &str, report_b_json: Option<&str>) -> String {
    let escaped_a = report_a_json.replace("</", "<\\/");
    let inject_a = format!(
        "<script id=\"embedded-report\" type=\"application/json\">{}</script>",
        escaped_a
    );
    let mut html = VIEWER_HTML.replace("<!--EMBEDDED_REPORT_SLOT-->", &inject_a);
    if let Some(json_b) = report_b_json {
        let escaped_b = json_b.replace("</", "<\\/");
        let inject_b = format!(
            "<script id=\"embedded-report-b\" type=\"application/json\">{}</script>",
            escaped_b
        );
        html = html.replace("<!--EMBEDDED_REPORT_B_SLOT-->", &inject_b);
    }
    html
}

fn serve_dashboard(port: u16, report_a_json: String, report_b_json: Option<String>) {
    let addr = format!("127.0.0.1:{port}");
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind dashboard server on {addr}: {e}");
            return;
        }
    };
    let bound = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    println!("Dashboard listening at http://127.0.0.1:{bound}/ (Ctrl+C to exit)");
    let html = build_embedded_html(&report_a_json, report_b_json.as_deref());
    for stream in listener.incoming().flatten() {
        let mut s = stream;
        let mut req_buf = [0u8; 2048];
        let n = s.read(&mut req_buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&req_buf[..n]);
        let path = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
        if path == "/report.json" {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                report_a_json.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(report_a_json.as_bytes());
        } else if path == "/report_b.json" {
            if let Some(ref b_json) = report_b_json {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    b_json.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(b_json.as_bytes());
            } else {
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        } else {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                html.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(html.as_bytes());
        }
    }
}

fn load_report_from_json_file(path: &Path) -> Result<(BenchReport, String), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    let report_val = if val.get("report").and_then(|r| r.get("scenarios")).is_some() {
        val["report"].clone()
    } else {
        val
    };
    let mut report: BenchReport = serde_json::from_value(report_val)
        .map_err(|e| format!("JSON in {} does not match BenchReport: {e}", path.display()))?;
    mirrlyengine::bench::sanitize_report_for_output(&mut report);
    let normalized = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("serialize normalized report: {e}"))?;
    Ok((report, normalized))
}

fn spawn_isolated_binary_worker(
    bin_path: &Path,
    cfg: &BenchConfig,
    label_override: Option<&str>,
    persist_out: Option<&Path>,
) -> Result<(BenchReport, String), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed to resolve mirrlybench executable path: {e}"))?;
    let temp_file = if persist_out.is_none() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Some(std::env::temp_dir().join(format!("mirrlybench_worker_{}_{}.json", std::process::id(), ts)))
    } else {
        None
    };
    let out_file = persist_out
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| temp_file.as_ref().unwrap().clone());

    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    let mut cmd = Command::new(exe);
    cmd.arg("--worker-bin")
        .arg(bin_path)
        .arg("--mode")
        .arg(&cfg.mode)
        .arg("--rtt")
        .arg(cfg.inject_rtt_ms.to_string())
        .arg("--out")
        .arg(&out_file);

    if let Some(dur) = cfg.duration_secs {
        cmd.arg("--duration").arg(dur.to_string());
    }
    if let Some(conc) = cfg.concurrency {
        cmd.arg("--concurrency").arg(conc.to_string());
    }
    if let Some(threads) = cfg.worker_threads {
        cmd.arg("--threads").arg(threads.to_string());
    }
    if cfg.device_offline_confirmed {
        cmd.arg("--offline");
    }
    if !cfg.include_micro {
        cmd.arg("--no-micro");
    }
    if cfg.include_live_probe {
        cmd.arg("--live");
    }
    if let Some(ref domain) = cfg.live_probe_domain {
        cmd.arg("--domain").arg(domain);
    }
    if let Some(ref carrier) = cfg.carrier_profile {
        if !carrier.trim().is_empty() {
            cmd.arg("--carrier").arg(carrier);
        }
    }
    if let Some(ref cfg_json) = cfg.engine_config_json {
        if !cfg_json.trim().is_empty() {
            cmd.arg("--engine-config-json").arg(cfg_json);
        }
    }
    if let Some(lbl) = label_override.or(cfg.device_label.as_deref()) {
        cmd.arg("--label").arg(lbl);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn isolated worker for {}: {e}", bin_path.display()))?;

    let result = if status.success() {
        load_report_from_json_file(&out_file)
    } else {
        Err(format!(
            "isolated binary worker for {} exited with {}",
            bin_path.display(),
            status
        ))
    };

    if let Some(ref tf) = temp_file {
        let _ = std::fs::remove_file(tf);
    }
    result
}

fn write_text_file(path: &Path, content: &str, desc: &str) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    if let Err(e) = std::fs::write(path, content) {
        eprintln!("Failed to write {desc} to {}: {e}", path.display());
    } else {
        println!("Saved {desc}: {}", path.display());
    }
}

fn print_report_summary(report: &BenchReport) {
    if let Some(ref meta) = report.binary_meta {
        println!(
            "\n=== Binary Artifact ({}) ===",
            meta.harness_mode
        );
        println!(
            "Path: {} | C-FFI Exports: {} | Internal Bench: {}",
            mirrlyengine::bench::sanitize_artifact_display_path(&meta.path),
            meta.exported_cffi_count,
            meta.supports_internal_bench
        );
        println!("SHA-256: {}", meta.sha256);
    }
    if let Some(ref pm) = report.process_metrics {
        let ctx_label = if report.platform.os.eq_ignore_ascii_case("windows")
            && pm.voluntary_ctxt_switches == 0
            && pm.nonvoluntary_ctxt_switches == 0
        {
            "n/a (Win)".to_string()
        } else {
            format!("{}/{}", pm.voluntary_ctxt_switches, pm.nonvoluntary_ctxt_switches)
        };
        println!(
            "OS Process: cpu_total={:.1}ms (user={:.1}ms kernel={:.1}ms) | peak_rss={:.1} MB | ctxt_sw={}",
            pm.os_cpu_total_ms,
            pm.os_cpu_user_ms,
            pm.os_cpu_kernel_ms,
            pm.peak_rss_mb,
            ctx_label
        );
    }
    if let Some(ref hw) = report.device_hardware {
        println!(
            "Hardware Sensors: SoC={:.1}->{:.1}C ({:+.2}C) | Modem={:.1}->{:.1}C ({:+.2}C) | PMIC={:.1}->{:.1}C | Batt={:.1}->{:.1}C | CPUfreq={:.0}->{:.0}MHz",
            hw.soc_temp_start_c,
            hw.soc_temp_end_c,
            hw.soc_temp_delta_c,
            hw.modem_temp_start_c,
            hw.modem_temp_end_c,
            hw.modem_temp_delta_c,
            hw.pmic_temp_start_c,
            hw.pmic_temp_end_c,
            hw.battery_temp_start_c,
            hw.battery_temp_end_c,
            hw.avg_cpu_freq_start_mhz,
            hw.avg_cpu_freq_end_mhz,
        );
        if hw.charge_counter_start_uah > 0 || hw.battery_voltage_mv > 0 {
            println!(
                "Battery Live     : level={}% | volt={}mV | charging={} | charge_counter={}->{} uAh (delta={} uAh)",
                hw.battery_level_pct,
                hw.battery_voltage_mv,
                hw.is_charging,
                hw.charge_counter_start_uah,
                hw.charge_counter_end_uah,
                hw.charge_delta_uah,
            );
        }
    }

    println!("\n=== Summary (Score: {}) ===", report.summary.score);
    println!(
        "Sustained: {:.1} Mbps (Peak: {:.1} Mbps) | Chat: {:.0} rps | p50: {:.2} ms | p99: {:.2} ms",
        report.summary.sustained_mbps,
        report.summary.peak_mbps,
        report.summary.chat_rps,
        report.summary.p50_ms,
        report.summary.p99_ms
    );
    println!(
        "Engine CPU: {:.1}% ({:.2} ms/MB, {:.2} ms/1k RPC) | RSS: {:.1} MB (+{:.1} MB) | TTR: {:.2} ms | Throttle: {:.2}",
        report.summary.avg_engine_cpu_pct,
        report.summary.cpu_ms_per_mb,
        report.summary.cpu_ms_per_1k_rpc,
        report.summary.peak_rss_mb,
        report.summary.max_rss_delta_mb,
        report.summary.recovery_ttr_ms,
        report.summary.throttling_ratio
    );
    if report.summary.offline_wakeups_per_sec > 0.0
        || report.summary.chat_starvation_ratio > 1.01
        || report.summary.zombie_sockets_total > 0
        || report.hardware_offline_verified
    {
        println!(
            "Resilience: offline={:.1} wakeups/s | chat_starvation={:.2}x | zombies={} | os_offline_verified={}",
            report.summary.offline_wakeups_per_sec,
            report.summary.chat_starvation_ratio,
            report.summary.zombie_sockets_total,
            report.hardware_offline_verified
        );
    }

    if let Some(ref es) = report.energy_survival {
        println!(
            "\n=== Energy & Survival Report (Energy: {} [ref 1000] | Survival: {}/1000) ===",
            es.energy_score, es.survival_score
        );
        let mah_str = if es.est_mah_per_100mb > 0.0 {
            format!("{:.2} mAh/100MB", es.est_mah_per_100mb)
        } else {
            "n/a (<2 MB)".to_string()
        };
        println!(
            "Cost: {:.2} mJ/MB | {:.2} mJ/1k RPC | {} | Active={:.0} mW | Sleep={:.1} mW ({:.2} wakeups/s, {:.2}% CPU)",
            es.energy_mj_per_mb,
            es.energy_mj_per_1k_rpc,
            mah_str,
            es.active_power_mw,
            es.idle_sleep_power_mw,
            es.sleep_wakeups_per_sec,
            es.sleep_cpu_pct
        );
        println!(
            "Breakdown (mJ): total={:.2} [crypto_io={:.2} | wakeups={:.2} | handshakes={:.2} | sleep={:.2}]",
            es.energy_breakdown.total_mj,
            es.energy_breakdown.active_crypto_io_mj,
            es.energy_breakdown.wakeup_overhead_mj,
            es.energy_breakdown.handshake_churn_mj,
            es.energy_breakdown.idle_sleep_mj
        );
        println!(
            "4-Domain Delivery: {:.2}% ({}/{} verified, dropped={}) | Flowseal Balance: {:.1}%",
            es.packet_delivery_pct,
            es.packets_verified,
            es.packets_sent,
            es.packets_dropped,
            es.flowseal_4domain_balance_pct
        );
        println!(
            "Screen OFF->ON: survival={:.1}% | wake_TTR p50={:.1}ms p99={:.1}ms | zombies_caught={} | stale_stalls={}",
            es.screen_wake_survival_pct,
            es.wake_first_byte_p50_ms,
            es.wake_first_byte_p99_ms,
            es.zombie_sockets_caught,
            es.zombie_stalls_hit
        );
        println!(
            "Adaptive QoS 0->2: cpu_reduction={:.1}% | power_reduction={:.1}% | thermal_headroom={}/100",
            es.qos_cpu_reduction_pct,
            es.qos_power_reduction_pct,
            es.thermal_headroom_score
        );
        if !es.domain_flows.is_empty() {
            println!("  4-Domain Breakdown:");
            for d in &es.domain_flows {
                println!(
                    "    {:<30} [{}] ok={:<4} faults={:<2} share={:5.1}% rtt={:5.1}ms failovers={}",
                    d.domain, d.role, d.packets_ok, d.faults_injected, d.share_pct, d.avg_rtt_ms, d.failovers
                );
            }
        }
        if !es.qos_tiers.is_empty() {
            println!("  QoS Tiers:");
            for q in &es.qos_tiers {
                println!(
                    "    QoS {} ({:<10}) {:>6.1} Mbps | {:>6.0} rps | CPU={:>5.1}% ({:.2} ms/MB) | Power={:>6.0} mW | wakeups/s={:.1}",
                    q.qos_level,
                    q.label,
                    q.throughput_mbps,
                    q.rps,
                    q.cpu_pct,
                    q.cpu_ms_per_mb,
                    q.est_power_mw,
                    q.wakeups_per_sec
                );
            }
        }
    }

    if let Some(ref cs) = report.carrier_sim {
        println!(
            "\n=== RU Mobile Carrier Simulator ({}) — Overall Survival: {}/1000 (PASS={}, WARN={}, FAIL={}) ===",
            cs.mode_kind, cs.overall_survival_score, cs.carriers_passed, cs.carriers_warn, cs.carriers_failed
        );
        if let Some(ref tgt) = cs.live_target {
            println!(
                "  Live Wi-Fi Target: {} | Wi-Fi Baseline RTT: {:.1} ms",
                tgt, cs.live_wifi_baseline_rtt_ms
            );
        }
        println!(
            "  {:<14} {:<6} {:<5} {:>7} {:>7} {:>7} {:>6} {:>5} {:>7} {:>8} {:>7}",
            "Carrier", "Verdict", "Score", "Deliv%", "p50ms", "p99ms", "Bloat", "DPI", "CGNAT%", "HandTTR", "Tail mW"
        );
        for c in &cs.carriers {
            println!(
                "  {:<14} {:<6} {:>5} {:>6.1}% {:>7.1} {:>7.1} {:>5.2}x {:<5} {:>6.1}% {:>6.1}ms {:>7.1}",
                c.id,
                c.verdict,
                c.survival_score,
                c.packet_delivery_pct,
                c.baseline_p50_ms,
                c.loaded_p99_ms,
                c.bufferbloat_ratio,
                if c.dpi_evasion_pass { "PASS" } else { "FAIL" },
                c.cgnat_recovery_pct,
                c.handover_ttr_ms,
                c.modem_radio_tail_mw
            );
        }
    }

    if !report.diagnostics.is_empty() {
        println!("\n=== Weak Spots & Diagnostics ===");
        for d in &report.diagnostics {
            let tag = match d.severity.as_str() {
                "fail" => "[FAIL]",
                "warn" => "[WARN]",
                _ => "[PASS]",
            };
            println!("  {:<6} {:<26} {}", tag, d.title, d.detail);
        }
    }

    if !report.micro_results.is_empty() {
        println!("\n--- Microbenchmarks ---");
        for m in &report.micro_results {
            println!(
                "  {:<36} {:>9.1} ns/op  (p99={:>8.1} ns) | {:>8.1} Mbps | {:>10.0} op/s",
                m.name, m.ns_per_op, m.p99_ns, m.throughput_mbps, m.ops_per_sec
            );
        }
    }

    println!("\n--- Scenarios ---");
    for s in &report.scenarios {
        println!(
            "  {:<34} {:>7.1} Mbps | {:>7.0} rps | p50={:>5.2}ms p99={:>6.2}ms | CPU={:>5.1}% ({:>5.2} ms/MB) | wakeups={}",
            s.label,
            s.throughput_mbps,
            s.rps,
            s.latency_p50_ms,
            s.latency_p99_ms,
            s.engine_cpu_pct,
            s.cpu_ms_per_mb,
            s.wakeups
        );
    }

    if !report.ab_comparisons.is_empty() {
        println!("\n--- A/B Comparisons ---");
        for ab in &report.ab_comparisons {
            println!("  {}: {}", ab.title, ab.verdict);
        }
    }

    if !report.live_probes.is_empty() {
        println!("\n--- Live Probes ---");
        for p in &report.live_probes {
            let status = if p.alive { "ALIVE" } else { "FAIL" };
            println!(
                "  {:<28} {} avg={}ms (min={} max={} jitter={}ms {}/{}) colo={} stage={}",
                p.domain,
                status,
                p.rtt_ms,
                p.min_rtt_ms,
                p.max_rtt_ms,
                p.jitter_ms,
                p.success_count,
                p.sample_count,
                p.colo,
                if p.alive { &p.stage } else { &p.failure }
            );
        }
    }
}

fn pct_delta(a: f64, b: f64) -> f64 {
    if a.abs() <= 1e-9 {
        0.0
    } else {
        ((b - a) / a) * 100.0
    }
}

fn print_binary_comparison(a: &BenchReport, b: &BenchReport) {
    let lbl_a = if a.platform.device_label.is_empty() {
        "Binary A"
    } else {
        &a.platform.device_label
    };
    let lbl_b = if b.platform.device_label.is_empty() {
        "Binary B"
    } else {
        &b.platform.device_label
    };
    println!("\n============================================================");
    println!("BINARY COMPARISON: [A] {}  vs  [B] {}", lbl_a, lbl_b);
    println!("============================================================");
    if let (Some(ma), Some(mb)) = (&a.binary_meta, &b.binary_meta) {
        println!(
            "A: {} (sha256: {}.. | mode={})",
            mirrlyengine::bench::sanitize_artifact_display_path(&ma.path),
            &ma.sha256[..12.min(ma.sha256.len())],
            ma.harness_mode
        );
        println!(
            "B: {} (sha256: {}.. | mode={})",
            mirrlyengine::bench::sanitize_artifact_display_path(&mb.path),
            &mb.sha256[..12.min(mb.sha256.len())],
            mb.harness_mode
        );
    }

    let score_a = a.summary.score as f64;
    let score_b = b.summary.score as f64;
    let score_pts = b.summary.score as i64 - a.summary.score as i64;
    println!("\n--- [1/4] Battery, Power & Energy (% Delta & Points) ---");
    if let (Some(ea), Some(eb)) = (&a.energy_survival, &b.energy_survival) {
        let e_pts = eb.energy_score as i64 - ea.energy_score as i64;
        println!(
            "Energy Score     : A={} | B={} | {:+} pts | {:+.1}% ({})",
            ea.energy_score,
            eb.energy_score,
            e_pts,
            pct_delta(ea.energy_score as f64, eb.energy_score as f64),
            if e_pts > 0 { "Winner: B" } else if e_pts < 0 { "Winner: A" } else { "Tie" }
        );
        println!(
            "Energy mJ / MB   : A={:.2} | B={:.2} | delta={:+.1}% (lower better)",
            ea.energy_mj_per_mb,
            eb.energy_mj_per_mb,
            pct_delta(ea.energy_mj_per_mb, eb.energy_mj_per_mb)
        );
        if ea.est_mah_per_100mb > 0.0 || eb.est_mah_per_100mb > 0.0 {
            println!(
                "Battery mAh/100MB: A={:.2} | B={:.2} | delta={:+.1}% (lower better)",
                ea.est_mah_per_100mb,
                eb.est_mah_per_100mb,
                pct_delta(ea.est_mah_per_100mb, eb.est_mah_per_100mb)
            );
        }
        println!(
            "Energy mJ/1k RPC : A={:.1} | B={:.1} | delta={:+.1}% (lower better)",
            ea.energy_mj_per_1k_rpc,
            eb.energy_mj_per_1k_rpc,
            pct_delta(ea.energy_mj_per_1k_rpc, eb.energy_mj_per_1k_rpc)
        );
        println!(
            "Active Power mW  : A={:.0} | B={:.0} | delta={:+.1}% (lower better)",
            ea.active_power_mw,
            eb.active_power_mw,
            pct_delta(ea.active_power_mw, eb.active_power_mw)
        );
        println!(
            "Idle Sleep mW    : A={:.1} | B={:.1} | delta={:+.1}% | wakeups/s: {:.2}->{:.2} ({:+.1}%)",
            ea.idle_sleep_power_mw,
            eb.idle_sleep_power_mw,
            pct_delta(ea.idle_sleep_power_mw, eb.idle_sleep_power_mw),
            ea.sleep_wakeups_per_sec,
            eb.sleep_wakeups_per_sec,
            pct_delta(ea.sleep_wakeups_per_sec, eb.sleep_wakeups_per_sec)
        );
        println!(
            "Modem Tail mW    : A={:.2} | B={:.2} | delta={:+.1}% (lower better)",
            ea.modem_radio_tail_mw,
            eb.modem_radio_tail_mw,
            pct_delta(ea.modem_radio_tail_mw, eb.modem_radio_tail_mw)
        );
    }

    println!("\n--- [2/4] Thermal & Heat Protection (% Delta & Points) ---");
    if let (Some(ea), Some(eb)) = (&a.energy_survival, &b.energy_survival) {
        let th_pts = eb.thermal_headroom_score as i64 - ea.thermal_headroom_score as i64;
        println!(
            "Thermal Heat Idx : A={:.1} | B={:.1} | delta={:+.1}% (lower better)",
            ea.thermal_heat_index,
            eb.thermal_heat_index,
            pct_delta(ea.thermal_heat_index, eb.thermal_heat_index)
        );
        println!(
            "Thermal Headroom : A={}/100 | B={}/100 | {:+} pts | {:+.1}%",
            ea.thermal_headroom_score,
            eb.thermal_headroom_score,
            th_pts,
            pct_delta(ea.thermal_headroom_score as f64, eb.thermal_headroom_score as f64)
        );
        println!(
            "QoS Power Cut    : A={:.1}% | B={:.1}% | {:+.1} pp | delta={:+.1}%",
            ea.qos_power_reduction_pct,
            eb.qos_power_reduction_pct,
            eb.qos_power_reduction_pct - ea.qos_power_reduction_pct,
            pct_delta(ea.qos_power_reduction_pct, eb.qos_power_reduction_pct)
        );
        println!(
            "QoS CPU Cut      : A={:.1}% | B={:.1}% | {:+.1} pp | delta={:+.1}% | AutoQoS@42C: A={} B={}",
            ea.qos_cpu_reduction_pct,
            eb.qos_cpu_reduction_pct,
            eb.qos_cpu_reduction_pct - ea.qos_cpu_reduction_pct,
            pct_delta(ea.qos_cpu_reduction_pct, eb.qos_cpu_reduction_pct),
            ea.autonomous_qos_level_at_42c,
            eb.autonomous_qos_level_at_42c
        );
    }
    if let (Some(ha), Some(hb)) = (&a.device_hardware, &b.device_hardware) {
        println!(
            "Phone SoC Temp dC: A={:+.2}C | B={:+.2}C | delta={:+.1}% (SoC {:.1}C vs {:.1}C)",
            ha.soc_temp_delta_c,
            hb.soc_temp_delta_c,
            pct_delta(ha.soc_temp_delta_c, hb.soc_temp_delta_c),
            ha.soc_temp_end_c,
            hb.soc_temp_end_c
        );
        println!(
            "Phone Modem dC   : A={:+.2}C | B={:+.2}C | delta={:+.1}% | PMIC: {:+.2}C vs {:+.2}C",
            ha.modem_temp_delta_c,
            hb.modem_temp_delta_c,
            pct_delta(ha.modem_temp_delta_c, hb.modem_temp_delta_c),
            ha.pmic_temp_delta_c,
            hb.pmic_temp_delta_c
        );
        println!(
            "Phone Batt dC/uAh: Batt={:+.2}C vs {:+.2}C | Charge={:+} vs {:+} uAh",
            ha.battery_temp_delta_c,
            hb.battery_temp_delta_c,
            ha.charge_delta_uah,
            hb.charge_delta_uah
        );
    }

    println!("\n--- [3/4] CPU, Kernel Syscalls & Memory Load (% Delta) ---");
    println!(
        "CPU ms / MB      : A={:.2} | B={:.2} | delta={:+.1}% (lower better)",
        a.summary.cpu_ms_per_mb,
        b.summary.cpu_ms_per_mb,
        pct_delta(a.summary.cpu_ms_per_mb, b.summary.cpu_ms_per_mb)
    );
    if let (Some(pa), Some(pb)) = (&a.process_metrics, &b.process_metrics) {
        println!(
            "OS CPU Total ms  : A={:.1} | B={:.1} | delta={:+.1}% (lower better)",
            pa.os_cpu_total_ms,
            pb.os_cpu_total_ms,
            pct_delta(pa.os_cpu_total_ms, pb.os_cpu_total_ms)
        );
        println!(
            "OS Kernel CPU ms : A={:.1} | B={:.1} | delta={:+.1}% (user {:.1}->{:.1} ms, {:+.1}%)",
            pa.os_cpu_kernel_ms,
            pb.os_cpu_kernel_ms,
            pct_delta(pa.os_cpu_kernel_ms, pb.os_cpu_kernel_ms),
            pa.os_cpu_user_ms,
            pb.os_cpu_user_ms,
            pct_delta(pa.os_cpu_user_ms, pb.os_cpu_user_ms)
        );
        let ctxt_a = pa.voluntary_ctxt_switches + pa.nonvoluntary_ctxt_switches;
        let ctxt_b = pb.voluntary_ctxt_switches + pb.nonvoluntary_ctxt_switches;
        if ctxt_a > 0 || ctxt_b > 0 {
            println!(
                "OS Ctxt Switches : A={} | B={} | delta={:+.1}% (vol {}->{}, nonvol {}->{})",
                ctxt_a,
                ctxt_b,
                pct_delta(ctxt_a as f64, ctxt_b as f64),
                pa.voluntary_ctxt_switches,
                pb.voluntary_ctxt_switches,
                pa.nonvoluntary_ctxt_switches,
                pb.nonvoluntary_ctxt_switches
            );
        } else {
            println!("OS Ctxt Switches : n/a (not exposed on {})", a.platform.os);
        }
    }
    println!(
        "Peak RSS MB      : A={:.1} | B={:.1} | delta={:+.1}%",
        a.summary.peak_rss_mb,
        b.summary.peak_rss_mb,
        pct_delta(a.summary.peak_rss_mb, b.summary.peak_rss_mb)
    );
    if let (Some(ea), Some(eb)) = (&a.energy_survival, &b.energy_survival) {
        if ea.crypto_cpu_ns_per_kb > 0.0 || eb.crypto_cpu_ns_per_kb > 0.0 {
            println!(
                "AES-CTR ns / KB  : A={:.1} | B={:.1} | delta={:+.1}% (lower better)",
                ea.crypto_cpu_ns_per_kb,
                eb.crypto_cpu_ns_per_kb,
                pct_delta(ea.crypto_cpu_ns_per_kb, eb.crypto_cpu_ns_per_kb)
            );
        }
    }
    if let (Some(ma), Some(mb)) = (
        a.micro_results.iter().find(|m| m.name.contains("MsgSplitter")),
        b.micro_results.iter().find(|m| m.name.contains("MsgSplitter")),
    ) {
        println!(
            "MsgSplitter ns/op: A={:.1} | B={:.1} | delta={:+.1}% ({:.1}->{:.1} Mbps)",
            ma.ns_per_op,
            mb.ns_per_op,
            pct_delta(ma.ns_per_op, mb.ns_per_op),
            ma.throughput_mbps,
            mb.throughput_mbps
        );
    }

    println!("\n--- [4/4] Proxy Throughput, Delivery & Wake Survival (% Delta & Points) ---");
    println!(
        "Overall Score    : A={} | B={} | {:+} pts | {:+.1}% ({})",
        a.summary.score,
        b.summary.score,
        score_pts,
        pct_delta(score_a, score_b),
        if score_pts > 0 { "Winner: B" } else if score_pts < 0 { "Winner: A" } else { "Tie" }
    );
    println!(
        "Sustained Mbps   : A={:.1} | B={:.1} | delta={:+.1}% (Peak {:.1}->{:.1} Mbps, {:+.1}%)",
        a.summary.sustained_mbps,
        b.summary.sustained_mbps,
        pct_delta(a.summary.sustained_mbps, b.summary.sustained_mbps),
        a.summary.peak_mbps,
        b.summary.peak_mbps,
        pct_delta(a.summary.peak_mbps, b.summary.peak_mbps)
    );
    println!(
        "Chat RPS         : A={:.0} | B={:.0} | delta={:+.1}%",
        a.summary.chat_rps,
        b.summary.chat_rps,
        pct_delta(a.summary.chat_rps, b.summary.chat_rps)
    );
    println!(
        "Latency p50/p99  : p50 {:.2}->{:.2}ms ({:+.1}%) | p99 {:.2}->{:.2}ms ({:+.1}%)",
        a.summary.p50_ms,
        b.summary.p50_ms,
        pct_delta(a.summary.p50_ms, b.summary.p50_ms),
        a.summary.p99_ms,
        b.summary.p99_ms,
        pct_delta(a.summary.p99_ms, b.summary.p99_ms)
    );
    if let (Some(ea), Some(eb)) = (&a.energy_survival, &b.energy_survival) {
        let surv_pts = eb.survival_score as i64 - ea.survival_score as i64;
        println!(
            "Survival Score   : A={} | B={} | {:+} pts | {:+.1}%",
            ea.survival_score,
            eb.survival_score,
            surv_pts,
            pct_delta(ea.survival_score as f64, eb.survival_score as f64)
        );
        println!(
            "Delivery & Bal %% : Del {:.2}%->{:.2}% ({:+.2}%) | Bal {:.1}%->{:.1}% ({:+.1}%)",
            ea.packet_delivery_pct,
            eb.packet_delivery_pct,
            pct_delta(ea.packet_delivery_pct, eb.packet_delivery_pct),
            ea.flowseal_4domain_balance_pct,
            eb.flowseal_4domain_balance_pct,
            pct_delta(ea.flowseal_4domain_balance_pct, eb.flowseal_4domain_balance_pct)
        );
        println!(
            "Screen Wake %%    : {:.1}%->{:.1}% ({:+.1}%) | Wake TTR p99 {:.1}->{:.1}ms ({:+.1}%)",
            ea.screen_wake_survival_pct,
            eb.screen_wake_survival_pct,
            pct_delta(ea.screen_wake_survival_pct, eb.screen_wake_survival_pct),
            ea.wake_first_byte_p99_ms,
            eb.wake_first_byte_p99_ms,
            pct_delta(ea.wake_first_byte_p99_ms, eb.wake_first_byte_p99_ms)
        );
    }
    if let (Some(ca), Some(cb)) = (&a.carrier_sim, &b.carrier_sim) {
        let cs_pts = cb.overall_survival_score as i64 - ca.overall_survival_score as i64;
        println!(
            "\nRU Carriers Score: A={} | B={} | {:+} pts | {:+.1}%",
            ca.overall_survival_score,
            cb.overall_survival_score,
            cs_pts,
            pct_delta(ca.overall_survival_score as f64, cb.overall_survival_score as f64)
        );
        for ac in &ca.carriers {
            if let Some(bc) = cb.carriers.iter().find(|x| x.id == ac.id) {
                println!(
                    "  {:<14}: A={} ({}) -> B={} ({}) | delta={:+} pts | p99 {:.1}->{:.1}ms",
                    ac.id,
                    ac.survival_score,
                    ac.verdict,
                    bc.survival_score,
                    bc.verdict,
                    bc.survival_score as i64 - ac.survival_score as i64,
                    ac.loaded_p99_ms,
                    bc.loaded_p99_ms
                );
            }
        }
    }
}

fn main() {
    let mut cfg = BenchConfig::default();
    let mut out_path: Option<PathBuf> = None;
    let mut out_a_path: Option<PathBuf> = None;
    let mut out_b_path: Option<PathBuf> = None;
    let mut viewer_path: Option<PathBuf> = None;
    let mut serve_port: Option<u16> = None;
    let mut single_bin: Option<PathBuf> = None;
    let mut worker_bin: Option<PathBuf> = None;
    let mut bin_a: Option<PathBuf> = None;
    let mut bin_b: Option<PathBuf> = None;
    let mut label_a: Option<String> = None;
    let mut label_b: Option<String> = None;
    let mut compare_jsons: Option<(PathBuf, PathBuf)> = None;
    let mut single_engine: Option<String> = None;
    let mut engine_a: Option<String> = None;
    let mut engine_b: Option<String> = None;
    let mut proto = ExternalProto::Socks5;
    let mut secret: Option<String> = None;
    let mut socks_auth: Option<(String, String)> = None;
    let mut listen_port: Option<u16> = None;
    let mut serve_mirrly_so: Option<PathBuf> = None;
    let mut serve_port_bind: u16 = 0;
    let mut serve_dc_ips: Option<String> = None;
    let mut inspect_settings_so: Option<PathBuf> = None;
    let mut engine_config_json: Option<String> = None;
    let mut carrier_relay_profile: Option<String> = None;
    let mut relay_upstream: Option<String> = None;
    let mut relay_sni: Option<String> = None;
    let mut explicit_duration: Option<u64> = None;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "--mode" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.mode = v.clone();
                }
            }
            "--duration" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.duration_secs = Some(v);
                    explicit_duration = Some(v);
                }
            }
            "--concurrency" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.concurrency = Some(v);
                }
            }
            "--threads" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.worker_threads = Some(v);
                }
            }
            "--rtt" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.inject_rtt_ms = v;
                }
            }
            "--offline" => cfg.device_offline_confirmed = true,
            "--no-micro" => cfg.include_micro = false,
            "--live" => cfg.include_live_probe = true,
            "--domain" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.live_probe_domain = Some(v.clone());
                }
            }
            "--carrier" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.carrier_profile = Some(v.clone());
                }
            }
            "--carrier-relay" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    carrier_relay_profile = Some(v.clone());
                }
            }
            "--upstream" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    relay_upstream = Some(v.clone());
                }
            }
            "--sni" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    relay_sni = Some(v.clone());
                }
            }
            "--label" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.device_label = Some(v.clone());
                }
            }
            "--label-a" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    label_a = Some(v.clone());
                }
            }
            "--label-b" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    label_b = Some(v.clone());
                }
            }
            "--bin" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    single_bin = Some(PathBuf::from(v));
                }
            }
            "--worker-bin" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    worker_bin = Some(PathBuf::from(v));
                }
            }
            "--bin-a" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    bin_a = Some(PathBuf::from(v));
                }
            }
            "--bin-b" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    bin_b = Some(PathBuf::from(v));
                }
            }
            "--engine" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    single_engine = Some(v.clone());
                }
            }
            "--engine-a" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    engine_a = Some(v.clone());
                }
            }
            "--engine-b" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    engine_b = Some(v.clone());
                }
            }
            "--proto" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    match ExternalProto::parse(v) {
                        Ok(p) => proto = p,
                        Err(e) => {
                            eprintln!("{e}");
                            std::process::exit(2);
                        }
                    }
                }
            }
            "--secret" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    secret = Some(v.clone());
                }
            }
            "--listen-port" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u16>().ok()) {
                    listen_port = Some(v);
                }
            }
            "--socks-auth" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    let Some((u, p)) = v.split_once(':') else {
                        eprintln!("--socks-auth must be formatted as user:pass");
                        std::process::exit(2);
                    };
                    socks_auth = Some((u.to_string(), p.to_string()));
                }
            }
            "--serve-mirrly-so" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    serve_mirrly_so = Some(PathBuf::from(v));
                }
            }
            "--serve-port" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u16>().ok()) {
                    serve_port_bind = v;
                }
            }
            "--serve-dc-ips" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    serve_dc_ips = Some(v.clone());
                }
            }
            "--engine-config-json" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    let resolved = if let Some(path) = v.strip_prefix('@') {
                        std::fs::read_to_string(path).unwrap_or_else(|e| {
                            eprintln!("Failed to read --engine-config-json file '{path}': {e}");
                            std::process::exit(2);
                        })
                    } else {
                        v.clone()
                    };
                    engine_config_json = Some(resolved.clone());
                    cfg.engine_config_json = Some(resolved);
                }
            }
            "--inspect-settings" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    inspect_settings_so = Some(PathBuf::from(v));
                }
            }
            "--compare" => {
                let Some(a) = args.get(i + 1) else {
                    eprintln!("--compare requires two JSON file paths: --compare <a.json> <b.json>");
                    std::process::exit(2);
                };
                let Some(b) = args.get(i + 2) else {
                    eprintln!("--compare requires two JSON file paths: --compare <a.json> <b.json>");
                    std::process::exit(2);
                };
                compare_jsons = Some((PathBuf::from(a), PathBuf::from(b)));
                i += 2;
            }
            "--out" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_path = Some(PathBuf::from(v));
                }
            }
            "--out-a" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_a_path = Some(PathBuf::from(v));
                }
            }
            "--out-b" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_b_path = Some(PathBuf::from(v));
                }
            }
            "--viewer" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    viewer_path = Some(PathBuf::from(v));
                }
            }
            "--serve" => {
                let next_port = args
                    .get(i + 1)
                    .filter(|s| !s.starts_with('-'))
                    .and_then(|s| s.parse::<u16>().ok());
                if let Some(p) = next_port {
                    i += 1;
                    serve_port = Some(p);
                } else {
                    serve_port = Some(18080);
                }
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_help();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if (bin_a.is_some() && bin_b.is_none()) || (bin_b.is_some() && bin_a.is_none()) {
        eprintln!("Both --bin-a and --bin-b must be provided together (or use --bin for a single library).");
        std::process::exit(2);
    }
    if (engine_a.is_some() && engine_b.is_none()) || (engine_b.is_some() && engine_a.is_none()) {
        eprintln!("Both --engine-a and --engine-b must be provided together (or use --engine for a single proxy).");
        std::process::exit(2);
    }

    if let Some(ref so_path) = inspect_settings_so {
        match mirrlyengine::bench::bin_harness::inspect_mirrly_so_settings(so_path) {
            Ok(json) => {
                println!("{json}");
                return;
            }
            Err(e) => {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": e})
                );
                std::process::exit(1);
            }
        }
    }

    // Internal helper server mode (--serve-mirrly-so <path>) for isolated PID comparison
    if let Some(ref so_path) = serve_mirrly_so {
        if let Err(e) = run_mirrly_so_server(
            so_path,
            proto,
            serve_port_bind,
            secret.as_deref(),
            serve_dc_ips.as_deref(),
            engine_config_json.as_deref(),
        ) {
            eprintln!("mirrly-so server error: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(ref relay_prof) = carrier_relay_profile {
        let upstream = relay_upstream
            .as_deref()
            .or(cfg.live_probe_domain.as_deref())
            .unwrap_or("cloudflare.com:443");
        let port = listen_port.unwrap_or(18443);
        if let Err(e) = mirrlyengine::bench::carrier_sim::run_interactive_carrier_relay(
            relay_prof,
            upstream,
            port,
            relay_sni.as_deref(),
            explicit_duration,
        ) {
            eprintln!("carrier-relay error: {e}");
            std::process::exit(1);
        }
        return;
    }

    const MIN_CLI_DURATION_SECS: u64 = 60;
    if let Some(v) = cfg.duration_secs {
        if v < MIN_CLI_DURATION_SECS {
            eprintln!(
                "[warn] --duration {v}s is below the {MIN_CLI_DURATION_SECS}s accuracy floor; clamping to {MIN_CLI_DURATION_SECS}s"
            );
            cfg.duration_secs = Some(MIN_CLI_DURATION_SECS);
        }
    } else if !proto.is_live_session() {
        cfg.duration_secs = Some(MIN_CLI_DURATION_SECS);
    }

    // Cross-engine A-vs-B mode (--engine-a ... --engine-b ...)
    if let (Some(ref spec_a), Some(ref spec_b)) = (&engine_a, &engine_b) {
        let tgt_a = parse_external_target(spec_a).unwrap_or_else(|e| {
            eprintln!("Invalid --engine-a '{spec_a}': {e}");
            std::process::exit(2);
        });
        let tgt_b = parse_external_target(spec_b).unwrap_or_else(|e| {
            eprintln!("Invalid --engine-b '{spec_b}': {e}");
            std::process::exit(2);
        });
        println!(
            "mirrlybench: cross-engine A-vs-B proto={} os={} arch={}",
            proto.as_str(),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let opts_a = ExternalEngineOptions {
            proto,
            secret: secret.clone(),
            socks_auth: socks_auth.clone(),
            label: label_a.clone().or_else(|| cfg.device_label.clone()),
            listen_port,
            engine_config_json: engine_config_json.clone(),
        };
        println!(
            "[1/2] Benchmarking Engine A: {}",
            mirrlyengine::bench::sanitize_benchmark_label(spec_a)
        );
        let mut rep_a = match run_external_engine_benchmark(&tgt_a, &cfg, &opts_a) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Engine A failed: {e}");
                std::process::exit(1);
            }
        };
        mirrlyengine::bench::sanitize_report_for_output(&mut rep_a);
        let json_a = serde_json::to_string_pretty(&rep_a).unwrap_or_else(|_| "{}".to_string());
        if let Some(ref p) = out_a_path {
            write_text_file(p, &json_a, "engine A JSON report");
        }

        let opts_b = ExternalEngineOptions {
            proto,
            secret: secret.clone(),
            socks_auth: socks_auth.clone(),
            label: label_b.clone().or_else(|| cfg.device_label.clone()),
            listen_port,
            engine_config_json: engine_config_json.clone(),
        };
        println!(
            "[2/2] Benchmarking Engine B: {}",
            mirrlyengine::bench::sanitize_benchmark_label(spec_b)
        );
        let mut rep_b = match run_external_engine_benchmark(&tgt_b, &cfg, &opts_b) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Engine B failed: {e}");
                std::process::exit(1);
            }
        };
        mirrlyengine::bench::sanitize_report_for_output(&mut rep_b);
        let json_b = serde_json::to_string_pretty(&rep_b).unwrap_or_else(|_| "{}".to_string());
        if let Some(ref p) = out_b_path {
            write_text_file(p, &json_b, "engine B JSON report");
        }

        print_report_summary(&rep_a);
        print_report_summary(&rep_b);
        print_binary_comparison(&rep_a, &rep_b);

        if let Some(ref p) = out_path {
            let combined = serde_json::json!({
                "mode": "cross_engine_compare",
                "proto": proto.as_str(),
                "report_a": rep_a,
                "report_b": rep_b,
            });
            let pretty = serde_json::to_string_pretty(&combined).unwrap_or_else(|_| "{}".to_string());
            write_text_file(p, &pretty, "comparison JSON envelope");
        }
        if let Some(ref vp) = viewer_path {
            let html = build_embedded_html(&json_a, Some(&json_b));
            write_text_file(vp, &html, "comparative HTML viewer");
        }
        if let Some(port) = serve_port {
            serve_dashboard(port, json_a, Some(json_b));
        }
        return;
    }

    // Single external engine benchmark (--engine <spec>)
    if let Some(ref spec) = single_engine {
        let tgt = parse_external_target(spec).unwrap_or_else(|e| {
            eprintln!("Invalid --engine '{spec}': {e}");
            std::process::exit(2);
        });
        println!(
            "mirrlybench: external-engine proto={} target={} os={} arch={}",
            proto.as_str(),
            mirrlyengine::bench::sanitize_benchmark_label(spec),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let _ = std::io::stdout().flush();
        let opts = ExternalEngineOptions {
            proto,
            secret: secret.clone(),
            socks_auth: socks_auth.clone(),
            label: cfg.device_label.clone(),
            listen_port,
            engine_config_json: engine_config_json.clone(),
        };
        let mut report = match run_external_engine_benchmark(&tgt, &cfg, &opts) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("External engine benchmark failed: {e}");
                std::process::exit(1);
            }
        };
        mirrlyengine::bench::sanitize_report_for_output(&mut report);
        print_report_summary(&report);
        let json = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
        if let Some(ref p) = out_path {
            write_text_file(p, &json, "JSON report");
        }
        if let Some(ref vp) = viewer_path {
            let html = build_embedded_html(&json, None);
            write_text_file(vp, &html, "interactive HTML viewer");
        }
        if let Some(port) = serve_port {
            serve_dashboard(port, json, None);
        }
        return;
    }

    // Mode 0: Direct isolated worker process (--worker-bin <path>)
    if let Some(ref wbin) = worker_bin {
        let mut report = match run_external_binary_worker(wbin, &cfg) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Binary harness worker failed for {}: {e}", wbin.display());
                std::process::exit(1);
            }
        };
        mirrlyengine::bench::sanitize_report_for_output(&mut report);
        let json = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
        if let Some(ref p) = out_path {
            write_text_file(p, &json, "worker JSON report");
        }
        if let Some(ref vp) = viewer_path {
            let html = build_embedded_html(&json, None);
            write_text_file(vp, &html, "interactive HTML viewer");
        }
        if out_path.is_none() {
            print_report_summary(&report);
        }
        return;
    }

    // Mode 1: Compare two already-saved JSON reports
    if let Some((ref path_a, ref path_b)) = compare_jsons {
        let (rep_a, json_a) = match load_report_from_json_file(path_a) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        };
        let (rep_b, json_b) = match load_report_from_json_file(path_b) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        };
        print_binary_comparison(&rep_a, &rep_b);
        if let Some(ref p) = out_path {
            let combined = serde_json::json!({
                "mode": "compare_json",
                "report_a": rep_a,
                "report_b": rep_b,
            });
            let pretty = serde_json::to_string_pretty(&combined).unwrap_or_else(|_| "{}".to_string());
            write_text_file(p, &pretty, "comparison JSON envelope");
        }
        if let Some(ref vp) = viewer_path {
            let html = build_embedded_html(&json_a, Some(&json_b));
            write_text_file(vp, &html, "comparative HTML viewer");
        }
        if let Some(port) = serve_port {
            serve_dashboard(port, json_a, Some(json_b));
        }
        return;
    }

    // Mode 2: Compare two compiled binaries sequentially in isolated subprocesses
    if let (Some(ref path_a), Some(ref path_b)) = (&bin_a, &bin_b) {
        println!(
            "mirrlybench: binary A-vs-B mode={} os={} arch={} rtt={}ms",
            cfg.mode,
            std::env::consts::OS,
            std::env::consts::ARCH,
            cfg.inject_rtt_ms
        );
        println!(
            "[1/2] Benchmarking Binary A: {}",
            mirrlyengine::bench::sanitize_artifact_display_path(&path_a.to_string_lossy())
        );
        let (rep_a, json_a) = match spawn_isolated_binary_worker(
            path_a,
            &cfg,
            label_a.as_deref(),
            out_a_path.as_deref(),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Binary A failed: {e}");
                std::process::exit(1);
            }
        };

        println!(
            "[2/2] Benchmarking Binary B: {}",
            mirrlyengine::bench::sanitize_artifact_display_path(&path_b.to_string_lossy())
        );
        let (rep_b, json_b) = match spawn_isolated_binary_worker(
            path_b,
            &cfg,
            label_b.as_deref(),
            out_b_path.as_deref(),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Binary B failed: {e}");
                std::process::exit(1);
            }
        };

        print_report_summary(&rep_a);
        print_report_summary(&rep_b);
        print_binary_comparison(&rep_a, &rep_b);

        if let Some(ref p) = out_path {
            let combined = serde_json::json!({
                "mode": "binary_compare",
                "report_a": rep_a,
                "report_b": rep_b,
            });
            let pretty = serde_json::to_string_pretty(&combined).unwrap_or_else(|_| "{}".to_string());
            write_text_file(p, &pretty, "comparison JSON envelope");
        }
        if let Some(ref vp) = viewer_path {
            let html = build_embedded_html(&json_a, Some(&json_b));
            write_text_file(vp, &html, "comparative HTML viewer");
        }
        if let Some(port) = serve_port {
            serve_dashboard(port, json_a, Some(json_b));
        }
        return;
    }

    // Mode 3: Single compiled binary benchmark in isolated subprocess
    if let Some(ref bin_path) = single_bin {
        println!(
            "mirrlybench: single-binary mode={} bin={} os={} arch={} rtt={}ms",
            cfg.mode,
            mirrlyengine::bench::sanitize_artifact_display_path(&bin_path.to_string_lossy()),
            std::env::consts::OS,
            std::env::consts::ARCH,
            cfg.inject_rtt_ms
        );
        let _ = std::io::stdout().flush();
        let (report, json) = match spawn_isolated_binary_worker(
            bin_path,
            &cfg,
            cfg.device_label.as_deref(),
            out_path.as_deref(),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Single binary benchmark failed: {e}");
                std::process::exit(1);
            }
        };
        print_report_summary(&report);
        if let Some(ref vp) = viewer_path {
            let html = build_embedded_html(&json, None);
            write_text_file(vp, &html, "interactive HTML viewer");
        }
        if let Some(port) = serve_port {
            serve_dashboard(port, json, None);
        }
        return;
    }

    println!(
        "mirrlybench: mode={} os={} arch={} rtt={}ms",
        cfg.mode,
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg.inject_rtt_ms
    );
    let _ = std::io::stdout().flush();

    let progress: ProgressSink = Arc::new(|phase, idx, total, pct, mbps, rps, p50, p99, cpu| {
        if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
            eprint!(
                "\r[{}/{} {:5.1}%] {:<24} {:6.1} Mbps | {:6.0} rps | p50={:5.2}ms p99={:5.2}ms | eng_cpu={:5.1}%   ",
                idx + 1,
                total,
                pct,
                phase,
                mbps,
                rps,
                p50,
                p99,
                cpu
            );
            let _ = std::io::stderr().flush();
        } else {
            println!(
                "[progress] pct={:.1} phase={phase} ({mbps:.1} Mbps)",
                pct.clamp(0.0, 100.0)
            );
            let _ = std::io::stdout().flush();
        }
    });

    let mut report = match run_blocking(cfg, CancellationToken::new(), Some(progress)) {
        Ok(r) => {
            eprintln!();
            r
        }
        Err(e) => {
            eprintln!("\nBenchmark failed: {e}");
            std::process::exit(1);
        }
    };
    mirrlyengine::bench::sanitize_report_for_output(&mut report);

    print_report_summary(&report);

    let json = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
    if let Some(ref p) = out_path {
        write_text_file(p, &json, "JSON report");
    }

    if let Some(ref vp) = viewer_path {
        let html = build_embedded_html(&json, None);
        write_text_file(vp, &html, "interactive HTML viewer");
    }

    if let Some(port) = serve_port {
        serve_dashboard(port, json, None);
    }
}
