use mirrlyengine::config::{
    DEFAULT_MAX_SOCKET_BUFFER, HIGH_THROUGHPUT_MAX_SOCKET_BUFFER, RECV_BUF, REQUESTED_RECV_BUF,
    REQUESTED_SEND_BUF, SEND_BUF, TCP_NODELAY,
};
use mirrlyengine::network_profile::NetworkProfile;
use mirrlyengine::ws::{connect_outbound_tcp, set_client_sock_opts, set_sock_opts};
use mirrlyengine::{
    FreeString, GetLastStartError, GetMtprotoListenPort, GetSecretWithPrefix, GetSocks5ListenPort,
    GetStatsJson, GetTlsFingerprintProfile, GetUsefulRxSliJson, IsSocks5Optimistic, IsTlsEnabled,
    IsTlsRecordPaddingEnabled, PingHost, PingWorker, SetLogCallback, SetMaxSocketBufferCeiling,
    SetNetworkProfileJson, SetRuntimeWorkerThreads, SetSecret, SetSocketBufferSizes,
    SetSocks5Auth, SetSocks5Optimistic, SetTcpMss, SetTcpNoDelay, SetTlsEnabled,
    SetTlsFingerprintProfile, SetTlsRecordPaddingEnabled, SetTlsSplitOptions, SetDohMode,
    SetZombiePoolMaxAgeSecs, StartProxy, StartSocks5Proxy, StopMtprotoProxy, StopProxy,
    StopSocks5Proxy, SetAutoPilotEnabled, IsAutoPilotEnabled, StartAutoCalibration,
    CancelAutoCalibration, GetAutoCalibrationStatusJson, ResetAutoCalibrationCache, GetTcpMss,
    GetDialBudgetStatsJson, GetDohMode, SetBatteryQoSLevel, GetBatteryQoSLevel, SetDevicePowerTelemetry, SetAutoPilotMode,
    GetAutoPilotMode, GetEngineSettingsSchemaJson, GetEngineSettingsJson,
    ApplyEngineSettingsJson, SetCfProxyConfig, SoftHandoverReconnect,
    SetAutoPilotAutoBootstrapEnabled, SetAutoPilotDeferredApply, ApplyCalibratedProfileNow,
    GetDiagnosticLogJson,
};
use parking_lot::Mutex;
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::Ordering;
use tokio::net::TcpStream;

static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());

struct ProxyCleanupGuard;
impl Drop for ProxyCleanupGuard {
    fn drop(&mut self) {
        StopProxy();
    }
}

#[test]
fn ephemeral_ports_and_restart_and_conflict_work_cross_platform() {
    let _lock = FFI_TEST_LOCK.lock();
    let _cleanup = ProxyCleanupGuard;

    let host = CString::new("127.0.0.1").unwrap();
    let empty = CString::new("").unwrap();
    let secret = CString::new("00000000000000000000000000000000").unwrap();

    // 1. Start SOCKS5 with ephemeral port 0 and verify port discovery.
    let rc_s5 = unsafe { StartSocks5Proxy(host.as_ptr(), 0, 0) };
    assert_eq!(rc_s5, 0);
    let s5_port = GetSocks5ListenPort();
    assert!(s5_port > 0, "expected ephemeral SOCKS5 port > 0, got {s5_port}");

    // 2. Start MTProto with ephemeral port 0 and verify port discovery.
    let rc_mtp = unsafe { StartProxy(host.as_ptr(), 0, empty.as_ptr(), secret.as_ptr(), 0) };
    assert_eq!(rc_mtp, 0);
    let mtp_port = GetMtprotoListenPort();
    assert!(mtp_port > 0, "expected ephemeral MTProto port > 0, got {mtp_port}");

    // 3. Stats JSON must report both active ports.
    let raw_stats = GetStatsJson();
    assert!(!raw_stats.is_null());
    let stats_str = unsafe { CStr::from_ptr(raw_stats) }.to_string_lossy().into_owned();
    unsafe { FreeString(raw_stats) };
    let parsed: serde_json::Value = serde_json::from_str(&stats_str).expect("valid stats JSON");
    assert_eq!(parsed["socks5_running"], true);
    assert_eq!(parsed["mtproto_running"], true);
    assert_eq!(parsed["socks5_port"], s5_port);
    assert_eq!(parsed["mtproto_port"], mtp_port);

    // 4. Stop one listener independently (must keep the other running and zero stopped warm targets),
    //    then immediately restart on the exact same ports without AddrInUse race.
    assert_eq!(StopSocks5Proxy(), 0);
    assert_eq!(GetSocks5ListenPort(), 0);
    let raw_after_s5_stop = GetStatsJson();
    let stats_after_s5_stop: serde_json::Value =
        serde_json::from_str(&unsafe { CStr::from_ptr(raw_after_s5_stop) }.to_string_lossy())
            .expect("valid stats JSON");
    unsafe { FreeString(raw_after_s5_stop) };
    assert_eq!(stats_after_s5_stop["socks5_running"], false);
    assert_eq!(stats_after_s5_stop["socks5_warm_target"], 0);
    assert_eq!(stats_after_s5_stop["mtproto_running"], true);
    assert_eq!(GetMtprotoListenPort(), mtp_port);

    assert_eq!(unsafe { StartSocks5Proxy(host.as_ptr(), s5_port, 0) }, 0);
    assert_eq!(GetSocks5ListenPort(), s5_port);

    assert_eq!(StopMtprotoProxy(), 0);
    assert_eq!(GetMtprotoListenPort(), 0);
    let raw_after_mtp_stop = GetStatsJson();
    let stats_after_mtp_stop: serde_json::Value =
        serde_json::from_str(&unsafe { CStr::from_ptr(raw_after_mtp_stop) }.to_string_lossy())
            .expect("valid stats JSON");
    unsafe { FreeString(raw_after_mtp_stop) };
    assert_eq!(stats_after_mtp_stop["mtproto_running"], false);
    assert_eq!(stats_after_mtp_stop["socks5_running"], true);
    assert_eq!(GetSocks5ListenPort(), s5_port);

    assert_eq!(
        unsafe { StartProxy(host.as_ptr(), mtp_port, empty.as_ptr(), secret.as_ptr(), 0) },
        0
    );
    assert_eq!(GetMtprotoListenPort(), mtp_port);

    // 5. Attempting to bind to an already occupied local port must return -3 (START_ERR_ADDR_IN_USE).
    assert_eq!(StopSocks5Proxy(), 0);
    let occupant = TcpListener::bind("127.0.0.1:0").expect("bind occupant");
    let occupied_port = occupant.local_addr().unwrap().port() as c_int;
    let busy_rc = unsafe { StartSocks5Proxy(host.as_ptr(), occupied_port, 0) };
    assert_eq!(
        busy_rc, -3,
        "occupied port must fail with -3 (START_ERR_ADDR_IN_USE)"
    );
    assert_eq!(GetSocks5ListenPort(), 0);

    assert_eq!(StopMtprotoProxy(), 0);
    let busy_mtp_rc =
        unsafe { StartProxy(host.as_ptr(), occupied_port, empty.as_ptr(), secret.as_ptr(), 0) };
    assert_eq!(
        busy_mtp_rc, -3,
        "occupied MTProto port must fail with -3 (START_ERR_ADDR_IN_USE)"
    );
    assert_eq!(GetMtprotoListenPort(), 0);
    drop(occupant);

    // 6. Invalid ports or invalid bind hosts must fail cleanly with -5 (START_ERR_OTHER).
    assert_eq!(unsafe { StartSocks5Proxy(host.as_ptr(), -1, 0) }, -5);
    assert_eq!(unsafe { StartSocks5Proxy(host.as_ptr(), 70_000, 0) }, -5);
    assert_eq!(
        unsafe { StartProxy(host.as_ptr(), -1, empty.as_ptr(), secret.as_ptr(), 0) },
        -5
    );
    assert_eq!(
        unsafe { StartProxy(host.as_ptr(), 70_000, empty.as_ptr(), secret.as_ptr(), 0) },
        -5
    );
    let bad_host = CString::new("256.256.256.256").unwrap();
    assert_eq!(unsafe { StartSocks5Proxy(bad_host.as_ptr(), 0, 0) }, -5);
    assert_eq!(
        unsafe { StartProxy(bad_host.as_ptr(), 0, empty.as_ptr(), secret.as_ptr(), 0) },
        -5
    );
}

#[test]
fn log_callback_receives_engine_logs_and_unregisters_cleanly() {
    let _lock = FFI_TEST_LOCK.lock();

    unsafe extern "C" fn capture_log(
        level: c_int,
        message: *const c_char,
        user_data: *mut c_void,
    ) {
        if message.is_null() || user_data.is_null() {
            return;
        }
        let sink = &*(user_data as *const Mutex<Vec<(c_int, String)>>);
        let text = CStr::from_ptr(message).to_string_lossy().into_owned();
        sink.lock().push((level, text));
    }

    struct LogCallbackResetGuard;
    impl Drop for LogCallbackResetGuard {
        fn drop(&mut self) {
            unsafe { SetLogCallback(None, std::ptr::null_mut()) };
        }
    }

    let logs: Mutex<Vec<(c_int, String)>> = Mutex::new(Vec::new());
    let ptr = (&logs as *const Mutex<Vec<(c_int, String)>>) as *mut c_void;

    unsafe { SetLogCallback(Some(capture_log), ptr) };
    let _reset_guard = LogCallbackResetGuard;
    mirrlyengine::linfo!("cross-platform-test-info");
    mirrlyengine::lwarn!("cross-platform-test-warn");
    unsafe { SetLogCallback(None, std::ptr::null_mut()) };
    mirrlyengine::linfo!("after-unregister-should-not-capture");

    let captured = logs.lock();
    assert!(
        captured
            .iter()
            .any(|(lvl, msg)| *lvl == 0 && msg.contains("cross-platform-test-info")),
        "expected info log in callback, got {:?}",
        *captured
    );
    assert!(
        captured
            .iter()
            .any(|(lvl, msg)| *lvl == 1 && msg.contains("cross-platform-test-warn")),
        "expected warn log in callback, got {:?}",
        *captured
    );
    assert!(
        !captured
            .iter()
            .any(|(_, msg)| msg.contains("after-unregister-should-not-capture")),
        "callback fired after unregistering"
    );
}

#[test]
fn default_network_profile_is_ready_without_android_observer() {
    let profile = NetworkProfile::default();
    assert!(profile.validated);
    assert!(!profile.suspended);
    assert_eq!(profile.power_mode, "ACTIVE");
    assert_eq!(profile.ip_family_preference, "DUAL_STACK");
    assert_eq!(profile.websocket_keep_alive_seconds, 60);
}

#[test]
fn runtime_worker_threads_respects_bounds() {
    let _lock = FFI_TEST_LOCK.lock();
    // Ensure runtime exists or check return semantics:
    // before runtime init returns clamped value (1..=16), after runtime init returns -1.
    let res = SetRuntimeWorkerThreads(2);
    assert!(res == 2 || res == -1);
    let reset_res = SetRuntimeWorkerThreads(0);
    assert!(reset_res > 0 || reset_res == -1);
}

#[tokio::test(flavor = "current_thread")]
async fn socket_buffer_ceiling_applies_beyond_default_2mb_on_real_socket() {
    let _lock = FFI_TEST_LOCK.lock();
    struct RestoreBuffers {
        req_r: i32,
        req_s: i32,
        r: i32,
        s: i32,
    }
    impl Drop for RestoreBuffers {
        fn drop(&mut self) {
            SetMaxSocketBufferCeiling(DEFAULT_MAX_SOCKET_BUFFER);
            REQUESTED_RECV_BUF.store(self.req_r, Ordering::Relaxed);
            REQUESTED_SEND_BUF.store(self.req_s, Ordering::Relaxed);
            RECV_BUF.store(self.r, Ordering::Relaxed);
            SEND_BUF.store(self.s, Ordering::Relaxed);
        }
    }
    let _restore = RestoreBuffers {
        req_r: REQUESTED_RECV_BUF.load(Ordering::Relaxed),
        req_s: REQUESTED_SEND_BUF.load(Ordering::Relaxed),
        r: RECV_BUF.load(Ordering::Relaxed),
        s: SEND_BUF.load(Ordering::Relaxed),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Baseline 64 KiB socket buffers
    SetMaxSocketBufferCeiling(DEFAULT_MAX_SOCKET_BUFFER);
    SetSocketBufferSizes(64 * 1024, 64 * 1024);
    let small_stream = TcpStream::connect(addr).await.unwrap();
    let (_p1, _) = listener.accept().await.unwrap();
    set_sock_opts(&small_stream);
    let small_sock = socket2::SockRef::from(&small_stream);
    let small_recv = small_sock.recv_buffer_size().unwrap() as i32;

    // Raised 8 MiB ceiling with 4 MiB requested buffers
    SetMaxSocketBufferCeiling(HIGH_THROUGHPUT_MAX_SOCKET_BUFFER);
    SetSocketBufferSizes(4 * 1024 * 1024, 4 * 1024 * 1024);
    let status = mirrlyengine::config::get_socket_buffer_status();
    assert_eq!(status.clamped_recv_bytes, 4 * 1024 * 1024);
    assert_eq!(status.clamped_send_bytes, 4 * 1024 * 1024);

    let stream = TcpStream::connect(addr).await.unwrap();
    let (_p2, _) = listener.accept().await.unwrap();
    set_sock_opts(&stream);

    let sock_ref = socket2::SockRef::from(&stream);
    let os_recv = sock_ref.recv_buffer_size().unwrap() as i32;
    let os_send = sock_ref.send_buffer_size().unwrap() as i32;
    assert!(
        os_recv > small_recv && os_send > 0,
        "expected OS buffers to grow past 64 KiB baseline: small_recv={small_recv}, os_recv={os_recv}, os_send={os_send}"
    );
    #[cfg(windows)]
    assert!(
        os_recv > DEFAULT_MAX_SOCKET_BUFFER && os_send > DEFAULT_MAX_SOCKET_BUFFER,
        "expected Windows OS buffers to exceed 2 MiB default ceiling: recv={os_recv}, send={os_send}"
    );
}

#[test]
fn useful_sli_json_and_last_start_error_and_probers_work_cross_platform() {
    let _lock = FFI_TEST_LOCK.lock();
    let _cleanup = ProxyCleanupGuard;

    struct RestoreTls(c_int);
    impl Drop for RestoreTls {
        fn drop(&mut self) {
            SetTlsEnabled(self.0);
        }
    }
    let _tls_guard = RestoreTls(IsTlsEnabled());

    // 1. GetUsefulRxSliJson exposes all expected cross-platform SLI keys.
    let raw_sli = GetUsefulRxSliJson();
    assert!(!raw_sli.is_null());
    let sli_str = unsafe { CStr::from_ptr(raw_sli) }.to_string_lossy().into_owned();
    unsafe { FreeString(raw_sli) };
    let sli: serde_json::Value = serde_json::from_str(&sli_str).expect("valid SLI JSON");
    for key in [
        "transport",
        "tls_enabled",
        "active_conns",
        "connections_total",
        "warm_ready",
        "warm_target",
        "balancer_healthy_domains",
        "balancer_total_domains",
        "rx_bytes",
        "tx_bytes",
    ] {
        assert!(sli.get(key).is_some(), "missing SLI key '{key}'");
    }

    // 2. GetLastStartError reports OS bind details on port conflict and clears on success.
    let occupant = TcpListener::bind("127.0.0.1:0").expect("bind occupant");
    let occupied_port = occupant.local_addr().unwrap().port() as c_int;
    let host = CString::new("127.0.0.1").unwrap();
    let busy_rc = unsafe { StartSocks5Proxy(host.as_ptr(), occupied_port, 0) };
    assert_eq!(busy_rc, -3);

    let err_ptr = GetLastStartError();
    assert!(!err_ptr.is_null());
    let err_msg = unsafe { CStr::from_ptr(err_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(err_ptr) };
    assert!(
        err_msg.contains(&occupied_port.to_string()),
        "expected occupied port in GetLastStartError, got '{err_msg}'"
    );
    drop(occupant);

    assert_eq!(unsafe { StartSocks5Proxy(host.as_ptr(), 0, 0) }, 0);
    let cleared_ptr = GetLastStartError();
    let cleared_msg = unsafe { CStr::from_ptr(cleared_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { FreeString(cleared_ptr) };
    assert!(
        cleared_msg.is_empty(),
        "expected cleared start error on success, got '{cleared_msg}'"
    );

    // 3. PingHost succeeds against a local listening socket.
    let ping_listener = TcpListener::bind("127.0.0.1:0").expect("bind ping target");
    let ping_port = ping_listener.local_addr().unwrap().port() as c_int;
    let ping_json_ptr = unsafe { PingHost(host.as_ptr(), ping_port, 1000) };
    let ping_json = unsafe { CStr::from_ptr(ping_json_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { FreeString(ping_json_ptr) };
    let ping_val: serde_json::Value = serde_json::from_str(&ping_json).expect("valid PingHost JSON");
    assert_eq!(ping_val["success"], true);
    assert!(ping_val["rtt_ms"].as_i64().unwrap_or(-1) >= 1);
    drop(ping_listener);

    // 4. PingWorker accurately parses HTTP 200 and HTTP 429 in plain WS (no-TLS) mode.
    SetTlsEnabled(0);
    for (status_line, expected_status) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "ONLINE"),
        ("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n", "RATE_LIMITED_429"),
    ] {
        let srv = TcpListener::bind("127.0.0.1:0").expect("bind worker mock");
        let port = srv.local_addr().unwrap().port();
        let response = status_line.to_string();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = srv.accept() {
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let target = CString::new(format!("127.0.0.1:{port}")).unwrap();
        let worker_ptr = unsafe { PingWorker(target.as_ptr(), 1500) };
        let worker_json = unsafe { CStr::from_ptr(worker_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { FreeString(worker_ptr) };
        let _ = handle.join();

        let worker_val: serde_json::Value =
            serde_json::from_str(&worker_json).expect("valid PingWorker JSON");
        assert_eq!(worker_val["status"], expected_status, "got {worker_json}");
        assert!(worker_val["rtt_ms"].as_i64().unwrap_or(-1) >= 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tcp_nodelay_defaults_to_true_and_toggles_across_client_sock_and_outbound_sockets() {
    let _lock = FFI_TEST_LOCK.lock();
    struct RestoreNoDelay(bool);
    impl Drop for RestoreNoDelay {
        fn drop(&mut self) {
            SetTcpNoDelay(if self.0 { 1 } else { 0 });
        }
    }
    let initial_nodelay = TCP_NODELAY.load(Ordering::Relaxed);
    assert!(initial_nodelay, "TCP_NODELAY should default to true");
    let _restore = RestoreNoDelay(initial_nodelay);

    SetTcpNoDelay(0);
    assert!(!TCP_NODELAY.load(Ordering::Relaxed));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let client1 = TcpStream::connect(addr).await.unwrap();
    let (accepted1, _) = listener.accept().await.unwrap();
    set_client_sock_opts(&accepted1);
    set_sock_opts(&client1);
    assert_eq!(accepted1.nodelay().unwrap(), false);
    assert_eq!(client1.nodelay().unwrap(), false);

    let outbound1 = connect_outbound_tcp(&addr, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let (_acc_out1, _) = listener.accept().await.unwrap();
    assert_eq!(outbound1.nodelay().unwrap(), false);

    SetTcpNoDelay(1);
    assert!(TCP_NODELAY.load(Ordering::Relaxed));

    let client2 = TcpStream::connect(addr).await.unwrap();
    let (accepted2, _) = listener.accept().await.unwrap();
    set_client_sock_opts(&accepted2);
    set_sock_opts(&client2);
    assert_eq!(accepted2.nodelay().unwrap(), true);
    assert_eq!(client2.nodelay().unwrap(), true);

    let outbound2 = connect_outbound_tcp(&addr, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let (_acc_out2, _) = listener.accept().await.unwrap();
    assert_eq!(outbound2.nodelay().unwrap(), true);
}

#[test]
fn get_secret_with_prefix_respects_tls_and_faketls_domain_and_flags() {
    let _lock = FFI_TEST_LOCK.lock();
    struct RestoreState {
        tls: c_int,
        padding: c_int,
        optimistic: c_int,
    }
    impl Drop for RestoreState {
        fn drop(&mut self) {
            SetTlsEnabled(self.tls);
            SetTlsRecordPaddingEnabled(self.padding);
            SetSocks5Optimistic(self.optimistic);
        }
    }
    let _guard = RestoreState {
        tls: IsTlsEnabled(),
        padding: IsTlsRecordPaddingEnabled(),
        optimistic: IsSocks5Optimistic(),
    };

    let read_secret = || -> String {
        let ptr = GetSecretWithPrefix();
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        unsafe { FreeString(ptr) };
        s
    };

    let raw32 = "0123456789abcdef0123456789abcdef";
    let c_raw = CString::new(raw32).unwrap();
    unsafe { SetSecret(c_raw.as_ptr()) };

    // When TLS is disabled -> dd{32_hex}
    SetTlsEnabled(0);
    assert_eq!(read_secret(), format!("dd{raw32}"));

    // When TLS is enabled -> ee{32_hex}{default_google_hex}
    SetTlsEnabled(1);
    assert_eq!(
        read_secret(),
        format!("ee{raw32}7777772e676f6f676c652e636f6d")
    );

    // Passing ee<32><custom_domain_hex> to SetSecret updates stored FakeTLS domain
    let custom_domain_hex = hex::encode("cloudflare.com");
    let c_ee_custom = CString::new(format!("ee{raw32}{custom_domain_hex}")).unwrap();
    unsafe { SetSecret(c_ee_custom.as_ptr()) };
    SetTlsEnabled(1);
    assert_eq!(read_secret(), format!("ee{raw32}{custom_domain_hex}"));
    SetTlsEnabled(0);
    assert_eq!(read_secret(), format!("dd{raw32}"));

    // Restore default domain via bare secret
    unsafe { SetSecret(c_raw.as_ptr()) };

    // Verify SetTlsRecordPaddingEnabled / IsTlsRecordPaddingEnabled
    SetTlsRecordPaddingEnabled(0);
    assert_eq!(IsTlsRecordPaddingEnabled(), 0);
    SetTlsRecordPaddingEnabled(1);
    assert_eq!(IsTlsRecordPaddingEnabled(), 1);

    // Verify SetSocks5Optimistic / IsSocks5Optimistic
    SetSocks5Optimistic(0);
    assert_eq!(IsSocks5Optimistic(), 0);
    SetSocks5Optimistic(1);
    assert_eq!(IsSocks5Optimistic(), 1);

    // Verify SetNetworkProfileJson accepts websocket_keep_alive_seconds = 120
    let profile_json = CString::new(
        r#"{"transport":"WIFI","validated":true,"metered":false,"CaptivePortal":false,"suspended":false,"mtu":1500,"power_mode":"ACTIVE","websocket_keep_alive_seconds":120}"#,
    )
    .unwrap();
    assert_eq!(unsafe { SetNetworkProfileJson(profile_json.as_ptr()) }, 0);
    assert_eq!(
        mirrlyengine::network_profile::get_profile().websocket_keep_alive_seconds,
        120
    );
}

#[test]
fn secret_validation_prevents_invalid_start_and_preserves_previous_secret() {
    let _lock = FFI_TEST_LOCK.lock();
    let _cleanup = ProxyCleanupGuard;

    struct RestoreSecret {
        prev_secret: String,
        prev_domain: String,
        prev_tls: c_int,
    }
    impl Drop for RestoreSecret {
        fn drop(&mut self) {
            *mirrlyengine::config::PROXY_SECRET.write() = self.prev_secret.clone();
            *mirrlyengine::config::FAKETLS_DOMAIN.write() = self.prev_domain.clone();
            SetTlsEnabled(self.prev_tls);
        }
    }
    let _restore = RestoreSecret {
        prev_secret: mirrlyengine::config::PROXY_SECRET.read().clone(),
        prev_domain: mirrlyengine::config::FAKETLS_DOMAIN.read().clone(),
        prev_tls: IsTlsEnabled(),
    };

    let read_secret = || -> String {
        let ptr = GetSecretWithPrefix();
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        unsafe { FreeString(ptr) };
        s
    };

    // Simulate fresh unconfigured state
    mirrlyengine::config::PROXY_SECRET.write().clear();
    assert!(read_secret().is_empty());

    let host = CString::new("127.0.0.1").unwrap();
    let empty = CString::new("").unwrap();
    assert_eq!(
        unsafe { StartProxy(host.as_ptr(), 0, empty.as_ptr(), empty.as_ptr(), 0) },
        -5
    );
    assert_eq!(GetMtprotoListenPort(), 0);

    let bad = CString::new("not-a-valid-secret").unwrap();
    assert_eq!(unsafe { SetSecret(bad.as_ptr()) }, -1);
    let bad_ee_domain =
        CString::new("ee0123456789abcdef0123456789abcdefzzzz").unwrap();
    assert_eq!(unsafe { SetSecret(bad_ee_domain.as_ptr()) }, -1);
    assert_eq!(unsafe { SetSecret(std::ptr::null()) }, -1);
    assert!(read_secret().is_empty());

    let valid_hex = "0123456789abcdef0123456789abcdef";
    let c_valid = CString::new(valid_hex).unwrap();
    assert_eq!(unsafe { SetSecret(c_valid.as_ptr()) }, 0);
    SetTlsEnabled(0);
    assert_eq!(read_secret(), format!("dd{valid_hex}"));

    // Invalid secret passed to StartProxy must fail without starting listener or clobbering existing secret
    assert_eq!(
        unsafe { StartProxy(host.as_ptr(), 0, empty.as_ptr(), bad.as_ptr(), 0) },
        -5
    );
    assert_eq!(GetMtprotoListenPort(), 0);
    assert_eq!(read_secret(), format!("dd{valid_hex}"));
}

#[test]
fn tls_fingerprint_profile_c_ffi_roundtrip_and_rejection() {
    let _lock = FFI_TEST_LOCK.lock();
    struct RestoreProfile(&'static str);
    impl Drop for RestoreProfile {
        fn drop(&mut self) {
            mirrlyengine::config::set_tls_fingerprint_profile(self.0);
        }
    }
    let _restore = RestoreProfile(mirrlyengine::config::get_tls_fingerprint_profile());

    let read_fp = || -> String {
        let ptr = GetTlsFingerprintProfile();
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        unsafe { FreeString(ptr) };
        s
    };

    let ff = CString::new("firefox").unwrap();
    assert_eq!(unsafe { SetTlsFingerprintProfile(ff.as_ptr()) }, 0);
    assert_eq!(read_fp(), "firefox");

    let chrome124 = CString::new("chrome124").unwrap();
    assert_eq!(unsafe { SetTlsFingerprintProfile(chrome124.as_ptr()) }, 0);
    assert_eq!(read_fp(), "chrome");

    let unknown = CString::new("unknown_fingerprint_xyz").unwrap();
    assert_eq!(unsafe { SetTlsFingerprintProfile(unknown.as_ptr()) }, -1);
    assert_eq!(read_fp(), "chrome");

    let empty = CString::new("").unwrap();
    assert_eq!(unsafe { SetTlsFingerprintProfile(empty.as_ptr()) }, -1);
    assert_eq!(unsafe { SetTlsFingerprintProfile(std::ptr::null()) }, -1);
}

#[test]
fn socks5_auth_failure_logs_no_credentials_or_lengths() {
    let _lock = FFI_TEST_LOCK.lock();
    let _cleanup = ProxyCleanupGuard;

    unsafe extern "C" fn capture_log(
        level: c_int,
        message: *const c_char,
        user_data: *mut c_void,
    ) {
        if message.is_null() || user_data.is_null() {
            return;
        }
        let sink = &*(user_data as *const Mutex<Vec<(c_int, String)>>);
        let text = CStr::from_ptr(message).to_string_lossy().into_owned();
        sink.lock().push((level, text));
    }

    struct AuthCleanup;
    impl Drop for AuthCleanup {
        fn drop(&mut self) {
            unsafe { SetLogCallback(None, std::ptr::null_mut()) };
            let empty = CString::new("").unwrap();
            unsafe { SetSocks5Auth(empty.as_ptr(), empty.as_ptr()) };
        }
    }
    let _auth_cleanup = AuthCleanup;

    let logs: Mutex<Vec<(c_int, String)>> = Mutex::new(Vec::new());
    let ptr = (&logs as *const Mutex<Vec<(c_int, String)>>) as *mut c_void;
    unsafe { SetLogCallback(Some(capture_log), ptr) };

    let expected_user = "alice_secret_user";
    let expected_pass = "very_secret_password_42";
    let c_user = CString::new(expected_user).unwrap();
    let c_pass = CString::new(expected_pass).unwrap();
    unsafe { SetSocks5Auth(c_user.as_ptr(), c_pass.as_ptr()) };

    let host = CString::new("127.0.0.1").unwrap();
    assert_eq!(unsafe { StartSocks5Proxy(host.as_ptr(), 0, 0) }, 0);
    let port = GetSocks5ListenPort();
    assert!(port > 0);

    let prev_failures = mirrlyengine::config::STATS
        .socks5_auth_failures
        .load(Ordering::Relaxed);

    let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    stream.write_all(&[0x05, 0x01, 0x02]).unwrap();
    let mut method_sel = [0u8; 2];
    stream.read_exact(&mut method_sel).unwrap();
    assert_eq!(method_sel, [0x05, 0x02]);

    let bad_user = b"wrong_bob_name";
    let bad_pass = b"wrong_pw";
    let mut auth_req = vec![0x01, bad_user.len() as u8];
    auth_req.extend_from_slice(bad_user);
    auth_req.push(bad_pass.len() as u8);
    auth_req.extend_from_slice(bad_pass);
    stream.write_all(&auth_req).unwrap();

    let mut auth_rep = [0u8; 2];
    stream.read_exact(&mut auth_rep).unwrap();
    assert_eq!(auth_rep, [0x01, 0xFF]);
    drop(stream);

    unsafe { SetLogCallback(None, std::ptr::null_mut()) };
    assert_eq!(
        mirrlyengine::config::STATS
            .socks5_auth_failures
            .load(Ordering::Relaxed),
        prev_failures + 1
    );

    let captured = logs.lock();
    let mismatch_logs: Vec<&String> = captured
        .iter()
        .filter(|(_, msg)| msg.contains("SOCKS5 auth rejected"))
        .map(|(_, msg)| msg)
        .collect();
    assert!(!mismatch_logs.is_empty(), "expected anonymized SOCKS5 auth failure warning");
    for msg in mismatch_logs {
        assert!(!msg.contains(expected_user), "expected username leaked: {msg}");
        assert!(!msg.contains("wrong_bob_name"), "submitted username leaked: {msg}");
        assert!(!msg.contains(expected_pass), "expected password leaked: {msg}");
        assert!(!msg.contains("wrong_pw"), "submitted password leaked: {msg}");
        assert!(!msg.contains("len="), "credential length leaked: {msg}");
        assert!(msg.contains("failures="), "expected anonymized failure counter: {msg}");
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn protect_socket_callback_failure_aborts_connect_and_probers() {
    use mirrlyengine::SetProtectSocketCallback;
    let _lock = FFI_TEST_LOCK.lock();
    extern "C" fn deny_protect(_fd: c_int) -> c_int {
        0
    }
    struct RestoreProtect;
    impl Drop for RestoreProtect {
        fn drop(&mut self) {
            unsafe { SetProtectSocketCallback(None) };
        }
    }
    let _restore = RestoreProtect;
    unsafe { SetProtectSocketCallback(Some(deny_protect)) };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let res = connect_outbound_tcp(&addr, std::time::Duration::from_millis(500)).await;
    assert!(
        matches!(res, Err(mirrlyengine::ws::WsError::Io(ref e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "expected PermissionDenied when protect callback returns 0, got {:?}",
        res
    );

    let host = CString::new("127.0.0.1").unwrap();
    let ping_ptr = unsafe { PingHost(host.as_ptr(), addr.port() as c_int, 500) };
    let ping_json = unsafe { CStr::from_ptr(ping_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(ping_ptr) };
    let ping_val: serde_json::Value = serde_json::from_str(&ping_json).unwrap();
    assert_eq!(ping_val["success"], false);

    // Listener must never have accepted an unprotected connection.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[test]
fn autopilot_ffi_toggle_status_and_reset_roundtrip() {
    let _lock = FFI_TEST_LOCK.lock();
    struct RestoreAutoPilot(bool);
    impl Drop for RestoreAutoPilot {
        fn drop(&mut self) {
            CancelAutoCalibration();
            SetAutoPilotEnabled(i32::from(self.0));
        }
    }
    let _restore = RestoreAutoPilot(IsAutoPilotEnabled() != 0);

    SetAutoPilotEnabled(0);
    assert_eq!(IsAutoPilotEnabled(), 0);

    let key = CString::new("ffi-test-net").unwrap();
    let mode = CString::new("socks5").unwrap();
    let disabled_rc = unsafe { StartAutoCalibration(key.as_ptr(), mode.as_ptr(), 0, 3000) };
    assert_eq!(disabled_rc, -1, "disabled autopilot must return -1");

    SetAutoPilotEnabled(1);
    assert_eq!(IsAutoPilotEnabled(), 1);
    ResetAutoCalibrationCache();

    let status_ptr = GetAutoCalibrationStatusJson();
    assert!(!status_ptr.is_null());
    let status_json = unsafe { CStr::from_ptr(status_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { FreeString(status_ptr) };
    let val: serde_json::Value = serde_json::from_str(&status_json).expect("valid status JSON");
    assert_eq!(val["enabled"], true);

    CancelAutoCalibration();

    let split_mode = CString::new("multisplit").unwrap();
    unsafe { SetTlsSplitOptions(split_mode.as_ptr(), 15, 1) };
    SetTcpMss(1360);
    assert_eq!(GetTcpMss(), 1360);
    SetTcpMss(0);
    assert_eq!(GetTcpMss(), 0);
    let doh_mode = CString::new("yandex").unwrap();
    unsafe { SetDohMode(doh_mode.as_ptr()) };
    let got_doh = GetDohMode();
    let got_doh_str = unsafe { CStr::from_ptr(got_doh) }.to_string_lossy().into_owned();
    unsafe { FreeString(got_doh) };
    assert_eq!(got_doh_str, "yandex");
    let doh_auto = CString::new("auto").unwrap();
    unsafe { SetDohMode(doh_auto.as_ptr()) };
    SetZombiePoolMaxAgeSecs(22);
    SetZombiePoolMaxAgeSecs(0);

    let prev_qos = GetBatteryQoSLevel();
    mirrlyengine::config::reset_runtime_thermal_state();
    SetBatteryQoSLevel(2);
    assert_eq!(GetBatteryQoSLevel(), 2);
    SetBatteryQoSLevel(0);
    assert_eq!(GetBatteryQoSLevel(), 0);
    SetDevicePowerTelemetry(3, 425, 1550, 28, 0);
    let telem = mirrlyengine::config::get_device_power_telemetry();
    assert_eq!(telem.thermal_status, 3);
    assert_eq!(telem.temp_tenths_c, 425);
    assert_eq!(telem.current_now_ma, 1550);
    assert_eq!(telem.heat_rate_tenths_per_min, 28);
    assert!(!telem.is_charging);
    assert_eq!(GetBatteryQoSLevel(), 2);
    assert_eq!(mirrlyengine::config::get_effective_qos_reason(), "thermal_severe");
    assert!(mirrlyengine::config::max_socket_buffer() <= 128 * 1024);
    assert_eq!(mirrlyengine::config::adaptive_parallel_socket_limit(), 1);
    mirrlyengine::config::reset_runtime_thermal_state();
    SetBatteryQoSLevel(prev_qos);
}

#[test]
fn autopilot_three_modes_and_unified_settings_json_contract() {
    let _lock = FFI_TEST_LOCK.lock();
    struct RestoreAll {
        ap_mode: c_int,
        settings_json: String,
    }
    impl Drop for RestoreAll {
        fn drop(&mut self) {
            if let Ok(cs) = CString::new(self.settings_json.as_str()) {
                unsafe { ApplyEngineSettingsJson(cs.as_ptr()) };
            }
            SetAutoPilotMode(self.ap_mode);
        }
    }

    let orig_ptr = GetEngineSettingsJson();
    assert!(!orig_ptr.is_null());
    let orig_json = unsafe { CStr::from_ptr(orig_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(orig_ptr) };
    let _restore = RestoreAll {
        ap_mode: GetAutoPilotMode(),
        settings_json: orig_json,
    };

    // 1. 3-mode AutoPilot parity + SetAutoPilotEnabled(2) compatibility
    SetAutoPilotMode(2);
    assert_eq!(GetAutoPilotMode(), 2);
    assert_eq!(IsAutoPilotEnabled(), 0);
    SetAutoPilotMode(0);
    assert_eq!(GetAutoPilotMode(), 0);
    assert_eq!(IsAutoPilotEnabled(), 0);
    SetAutoPilotEnabled(2);
    assert_eq!(GetAutoPilotMode(), 2);
    SetAutoPilotMode(1);
    assert_eq!(GetAutoPilotMode(), 1);
    assert_eq!(IsAutoPilotEnabled(), 1);

    // 2. Schema JSON check
    let schema_ptr = GetEngineSettingsSchemaJson();
    assert!(!schema_ptr.is_null());
    let schema_str = unsafe { CStr::from_ptr(schema_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(schema_ptr) };
    let schema: serde_json::Value = serde_json::from_str(&schema_str).expect("valid schema JSON");
    assert_eq!(schema["schema_version"], 1);
    let knobs = schema["knobs"].as_array().expect("knobs array");
    assert!(knobs.len() >= 30);
    let tls_knob = knobs.iter().find(|k| k["key"] == "tls_enabled").expect("tls_enabled knob");
    assert_eq!(tls_knob["default"], false);
    for expected_key in [
        "ip_family_preference",
        "happy_eyeballs_delay_ms",
        "websocket_keep_alive_seconds",
        "transport_alpn_mode",
    ] {
        assert!(
            knobs.iter().any(|k| k["key"] == expected_key),
            "missing schema knob {expected_key}"
        );
    }

    // 3. ApplyEngineSettingsJson exact count + new Auto-Pilot knobs roundtrip & invalid input handling
    let patch = CString::new(
        r#"{"autopilot_mode":0,"tls_fingerprint":"firefox","transport_alpn_mode":"http80","doh_mode":"adguard","ip_family_preference":"IPV4_ONLY","happy_eyeballs_delay_ms":150,"websocket_keep_alive_seconds":45,"tcp_mss":1360,"socks5_optimistic":false}"#,
    )
    .unwrap();
    let count = unsafe { ApplyEngineSettingsJson(patch.as_ptr()) };
    assert_eq!(count, 9, "expected exact 9 keys applied, got {count}");
    assert_eq!(GetAutoPilotMode(), 0);
    assert_eq!(GetTcpMss(), 1360);
    assert_eq!(IsSocks5Optimistic(), 0);

    let got_ptr = GetEngineSettingsJson();
    let got_str = unsafe { CStr::from_ptr(got_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(got_ptr) };
    let got: serde_json::Value = serde_json::from_str(&got_str).expect("valid settings JSON");
    assert_eq!(got["autopilot_mode"], 0);
    assert_eq!(got["tls_fingerprint"], "firefox");
    assert_eq!(got["transport_alpn_mode"], "http80");
    assert_eq!(got["doh_mode"], "adguard");
    assert_eq!(got["ip_family_preference"], "IPV4_ONLY");
    assert_eq!(got["happy_eyeballs_delay_ms"], 150);
    assert_eq!(got["websocket_keep_alive_seconds"], 45);
    assert_eq!(got["tcp_mss"], 1360);
    assert_eq!(got["socks5_optimistic"], false);

    // 4. Stats JSON exposes 3-plane + emergency rescue telemetry
    let stats_ptr = GetStatsJson();
    assert!(!stats_ptr.is_null());
    let stats_str = unsafe { CStr::from_ptr(stats_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(stats_ptr) };
    let stats_val: serde_json::Value = serde_json::from_str(&stats_str).expect("valid stats JSON");
    assert!(stats_val["emergency_rescue_actions"].is_array());
    assert!(stats_val["emergency_rescue_recovered"].is_boolean());
    assert!(stats_val["plane_chats_alive"].is_u64());
    assert!(stats_val["plane_media_alive"].is_u64());
    assert!(stats_val["runtime_escalation_attempts"].is_u64());
    assert!(stats_val["device_temp_tenths_c"].is_i64());
    assert!(stats_val["current_draw_ma"].is_i64());

    let bad = CString::new("not valid json").unwrap();
    assert_eq!(unsafe { ApplyEngineSettingsJson(bad.as_ptr()) }, -1);
    assert_eq!(unsafe { ApplyEngineSettingsJson(std::ptr::null()) }, -1);
}

#[test]
fn stop_proxy_cancels_active_autopilot_calibration() {
    let _lock = FFI_TEST_LOCK.lock();
    let _cleanup = ProxyCleanupGuard;
    let prev_mode = GetAutoPilotMode();
    SetAutoPilotMode(1);

    let host = CString::new("127.0.0.1").unwrap();
    let rc = unsafe { StartSocks5Proxy(host.as_ptr(), 0, 0) };
    assert_eq!(rc, 0, "ephemeral SOCKS5 start failed");

    let key = CString::new("stop-cancel-test").unwrap();
    let mode = CString::new("socks5").unwrap();
    let cal_rc = unsafe { StartAutoCalibration(key.as_ptr(), mode.as_ptr(), 1, 30_000) };
    assert_eq!(cal_rc, 0);

    StopProxy();
    let status_ptr = GetAutoCalibrationStatusJson();
    assert!(!status_ptr.is_null());
    let status_str = unsafe { CStr::from_ptr(status_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(status_ptr) };
    let status_val: serde_json::Value = serde_json::from_str(&status_str).expect("valid status");
    assert_ne!(status_val["state"], "running", "StopProxy must cancel running calibration");

    SetAutoPilotMode(prev_mode);
}

#[tokio::test(flavor = "current_thread")]
async fn blocking_ffi_probers_do_not_panic_inside_tokio_runtime() {
    let _lock = FFI_TEST_LOCK.lock();

    let budget_ptr = GetDialBudgetStatsJson();
    assert!(!budget_ptr.is_null());
    let budget_str = unsafe { CStr::from_ptr(budget_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { FreeString(budget_ptr) };
    let _: serde_json::Value =
        serde_json::from_str(&budget_str).expect("valid dial budget stats JSON");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port() as c_int;
    let host = CString::new("127.0.0.1").unwrap();
    let ping_ptr = unsafe { PingHost(host.as_ptr(), port, 500) };
    assert!(!ping_ptr.is_null());
    let ping_str = unsafe { CStr::from_ptr(ping_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { FreeString(ping_ptr) };
    let ping_val: serde_json::Value =
        serde_json::from_str(&ping_str).expect("valid PingHost JSON");
    assert_eq!(ping_val["success"], true);
}

#[test]
fn set_cf_proxy_config_is_idempotent_and_soft_handover_reconnect_is_safe() {
    let _lock = FFI_TEST_LOCK.lock();

    let prev_enabled = mirrlyengine::config::CFPROXY_ENABLED.load(Ordering::Relaxed);
    let prev_domain = mirrlyengine::config::CFPROXY.read().user_domain.clone();

    let dom_a = CString::new("worker-a.example.workers.dev").unwrap();
    let dom_b = CString::new("worker-b.example.workers.dev").unwrap();
    let restore_dom = CString::new(prev_domain).unwrap();

    unsafe { SetCfProxyConfig(1, dom_a.as_ptr()) };
    let stamp_after_first = mirrlyengine::generation_guard::snapshot().config;

    // Repeating identical config must NOT bump config generation or reset active pools.
    unsafe { SetCfProxyConfig(1, dom_a.as_ptr()) };
    assert_eq!(
        mirrlyengine::generation_guard::snapshot().config,
        stamp_after_first,
        "identical SetCfProxyConfig must be a no-op"
    );

    // Changing domain MUST bump config generation.
    unsafe { SetCfProxyConfig(1, dom_b.as_ptr()) };
    assert!(
        mirrlyengine::generation_guard::snapshot().config > stamp_after_first,
        "changed SetCfProxyConfig must bump config generation"
    );

    // SoftHandoverReconnect runs cleanly without panicking.
    SoftHandoverReconnect();

    unsafe { SetCfProxyConfig(i32::from(prev_enabled), restore_dom.as_ptr()) };
}

#[test]
fn diagnostic_ring_sanitizes_and_bounds_and_deferred_autopilot_exports_work() {
    let _lock = FFI_TEST_LOCK.lock();

    let raw = "route=v4:192.168.31.27|v6:fe80::1 secret=ee0123456789abcdef0123456789abcdef777777 dc=149.154.167.220 local=10.0.0.5 cgnat=100.64.1.2 ula=fd12:3456::1";
    let clean = mirrlyengine::config::sanitize_diag_text(raw);
    assert!(!clean.contains("192.168.31.27"), "route ipv4 leaked: {clean}");
    assert!(!clean.contains("fe80::1"), "link-local ipv6 leaked: {clean}");
    assert!(!clean.contains("ee0123456789"), "secret leaked: {clean}");
    assert!(!clean.contains("10.0.0.5"), "private ipv4 leaked: {clean}");
    assert!(!clean.contains("100.64.1.2"), "cgnat ipv4 leaked: {clean}");
    assert!(!clean.contains("fd12:3456::1"), "ula ipv6 leaked: {clean}");
    assert!(clean.contains("149.154.167.220"), "public Telegram DC IP should remain readable: {clean}");
    assert!(clean.contains("<secret>"), "secret placeholder missing: {clean}");

    for idx in 0..220 {
        mirrlyengine::config::record_connect_stage("probe", &format!("step-{idx}"));
    }
    mirrlyengine::config::record_dns_error("dns timeout 192.168.1.1");
    mirrlyengine::config::record_packet_error("tx", "broken pipe");

    let ptr = GetDiagnosticLogJson();
    assert!(!ptr.is_null());
    let json_str = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(ptr) };
    let v: serde_json::Value = serde_json::from_str(&json_str).expect("valid diagnostic JSON");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["last_connect_stage"], "dns");
    assert!(v["last_dns_error"].as_str().unwrap_or("").contains("<local-ip>"));
    assert!(v["last_packet_error"].as_str().unwrap_or("").contains("broken pipe"));
    let entries = v["entries"].as_array().expect("entries array");
    assert!(entries.len() <= 180, "diagnostic ring must stay bounded at <= 180 entries, got {}", entries.len());

    // Deferred apply & auto-bootstrap toggles + safe cache rejection
    SetAutoPilotAutoBootstrapEnabled(0);
    SetAutoPilotDeferredApply(1);
    assert!(!mirrlyengine::autopilot::is_auto_bootstrap_enabled());
    assert!(mirrlyengine::autopilot::is_deferred_apply());

    // Stats JSON exposes new diagnostic and mode flags
    let stats_ptr = GetStatsJson();
    let stats_str = unsafe { CStr::from_ptr(stats_ptr) }.to_string_lossy().into_owned();
    unsafe { FreeString(stats_ptr) };
    let stats: serde_json::Value = serde_json::from_str(&stats_str).expect("valid stats JSON");
    assert_eq!(stats["autopilot_deferred_apply"], true);
    assert_eq!(stats["autopilot_auto_bootstrap"], false);
    assert_eq!(stats["last_connect_stage"], "dns");

    // ApplyCalibratedProfileNow returns 0 or -1 when no healthy staged profile exists (never panics).
    let rc = ApplyCalibratedProfileNow();
    assert!(rc == 0 || rc == -1 || rc == 1);

    // Offline / Whitelist / partial profiles must never be saved to 7-day cache.
    let tmp_dir = std::env::temp_dir().join(format!("mirrly_ap_reject_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let prev_dir = {
        let mut cfg = mirrlyengine::config::CFPROXY.write();
        let p = cfg.cache_dir.clone();
        cfg.cache_dir = tmp_dir.to_string_lossy().to_string();
        p
    };
    ResetAutoCalibrationCache();
    let offline_prof = mirrlyengine::autopilot::CalibratedProfile {
        network_key: "test-off".to_string(),
        local_mode: "socks5".to_string(),
        diagnosis_code: "OFFLINE".to_string(),
        chats_ok: false,
        media_ok: false,
        ..mirrlyengine::autopilot::CalibratedProfile::default()
    };
    mirrlyengine::autopilot::save_cached_profile(offline_prof);
    assert!(mirrlyengine::autopilot::lookup_cached_profile("test-off", "socks5").is_none());

    let whitelist_prof = mirrlyengine::autopilot::CalibratedProfile {
        network_key: "test-wl".to_string(),
        local_mode: "socks5".to_string(),
        diagnosis_code: "REGIONAL_WHITELIST".to_string(),
        chats_ok: true,
        ..mirrlyengine::autopilot::CalibratedProfile::default()
    };
    mirrlyengine::autopilot::save_cached_profile(whitelist_prof);
    assert!(mirrlyengine::autopilot::lookup_cached_profile("test-wl", "socks5").is_none());

    let http80_degraded = mirrlyengine::autopilot::CalibratedProfile {
        network_key: "test-h80-deg".to_string(),
        local_mode: "socks5".to_string(),
        tls_enabled: false,
        diagnosis_code: "DEGRADED_OR_RATE_LIMITED".to_string(),
        chats_ok: true,
        ..mirrlyengine::autopilot::CalibratedProfile::default()
    };
    mirrlyengine::autopilot::save_cached_profile(http80_degraded);
    assert!(mirrlyengine::autopilot::lookup_cached_profile("test-h80-deg", "socks5").is_none());

    mirrlyengine::config::CFPROXY.write().cache_dir = prev_dir;
    let _ = std::fs::remove_dir_all(&tmp_dir);

    SetAutoPilotDeferredApply(0);
    SetAutoPilotAutoBootstrapEnabled(1);
}

#[test]
fn diag_stage_preservation_json_quotes_offline_guard_and_ws_recovery_mapping() {
    let _lock = FFI_TEST_LOCK.lock();

    // 1. sanitize_diag_text must preserve JSON closing quotes around route_fingerprint.
    let raw_json = r#"{"route_fingerprint":"v4:192.168.1.10|v6:","ok":true}"#;
    let clean_json = mirrlyengine::config::sanitize_diag_text(raw_json);
    assert_eq!(clean_json, r#"{"route_fingerprint":"v4:<ip>|v6:","ok":true}"#);

    // 2. tcp_ok must not mask an active ws_upgrade_fail stage; ws_101 clears stale errors.
    mirrlyengine::config::clear_diag_connect_errors();
    mirrlyengine::config::record_connect_error("ws_upgrade_fail", "kws2.example.org: Timeout");
    mirrlyengine::config::record_connect_stage("tcp_ok", "kws2.example.org 65ms");
    let (stage, err, _dns, _pkt) = mirrlyengine::config::get_diag_stage_snapshot();
    assert_eq!(stage, "ws_upgrade_fail");
    assert!(err.contains("Timeout"));

    mirrlyengine::config::record_connect_stage("ws_101", "kws2.example.org colo=HEL");
    let (stage_ok, err_ok, dns_ok, pkt_ok) = mirrlyengine::config::get_diag_stage_snapshot();
    assert_eq!(stage_ok, "ws_101");
    assert!(err_ok.is_empty());
    assert!(dns_ok.is_empty());
    assert!(pkt_ok.is_empty());

    // 3. Stale errors clear cleanly on network generation change.
    mirrlyengine::config::record_dns_error("kws2.example.org system+doh failed (mode=adguard)");
    mirrlyengine::config::clear_diag_connect_errors();
    let (_s2, e2, d2, _p2) = mirrlyengine::config::get_diag_stage_snapshot();
    assert!(e2.is_empty());
    assert!(d2.is_empty());

    // 4. Offline-skipped DC probes must report OFFLINE rather than false REGIONAL_WHITELIST.
    let (code_off, _) = mirrlyengine::autopilot::classify_network_diagnosis_with_offline_guard(
        0, false, true, 3, false, -1, 0, false,
    );
    assert_eq!(code_off, "OFFLINE");
    let (code_wl, _) = mirrlyengine::autopilot::classify_network_diagnosis_with_offline_guard(
        0, true, false, 3, false, -1, 0, false,
    );
    assert_eq!(code_wl, "REGIONAL_WHITELIST");

    // 5. WS upgrade timeouts must map to TcpTimeout (not OpenWorkerCircuit / HttpUpgradeRejected).
    use mirrlyengine::recovery::RecoveryCause;
    use mirrlyengine::ws::{ws_upgrade_error_recovery_cause, WsError, WsHandshakeError};
    assert_eq!(ws_upgrade_error_recovery_cause(&WsError::Canceled), None);
    assert_eq!(
        ws_upgrade_error_recovery_cause(&WsError::Timeout),
        Some(RecoveryCause::TcpTimeout)
    );
    assert_eq!(
        ws_upgrade_error_recovery_cause(&WsError::Handshake(WsHandshakeError {
            status_code: 429,
            status_line: "HTTP/1.1 429 Too Many Requests".to_string(),
            headers: std::collections::HashMap::new(),
            location: String::new(),
        })),
        Some(RecoveryCause::RateLimited429)
    );
    assert_eq!(
        ws_upgrade_error_recovery_cause(&WsError::Handshake(WsHandshakeError {
            status_code: 403,
            status_line: "HTTP/1.1 403 Forbidden".to_string(),
            headers: std::collections::HashMap::new(),
            location: String::new(),
        })),
        Some(RecoveryCause::HttpUpgradeRejected)
    );
}
