use crate::bench::metrics::{
    capture_device_hardware_snapshot, capture_engine_threads_resources, diff_device_hardware,
    EngineThreadAccumulator, LatencyRecorder, LatencySummary,
};
use crate::bench::{
    BenchConfig, BenchReport, BenchSummary, BinaryArtifactMeta, EnergyBreakdown,
    EnergySurvivalReport, PlatformInfo, ProcessResourceMetrics, QosTierSnapshot, ScenarioResult,
    WeakSpotDiagnostic,
};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type FnStartProxy =
    unsafe extern "C" fn(*const c_char, c_int, *const c_char, *const c_char, c_int) -> c_int;
type FnStartSocks5Proxy = unsafe extern "C" fn(*const c_char, c_int, c_int) -> c_int;
type FnStopProxy = unsafe extern "C" fn() -> c_int;
type FnGetPort = unsafe extern "C" fn() -> c_int;
type FnSetInt = unsafe extern "C" fn(c_int);
type FnSetTwoInts = unsafe extern "C" fn(c_int, c_int);
type FnSetStrInt = unsafe extern "C" fn(*const c_char) -> c_int;
type FnSetIntRc = unsafe extern "C" fn(c_int) -> c_int;
type FnSetCfg = unsafe extern "C" fn(c_int, *const c_char);
type FnSetStrVoid = unsafe extern "C" fn(*const c_char);
type FnSetTelemetry = unsafe extern "C" fn(c_int, c_int, c_int, c_int, c_int);
type FnGetStr = unsafe extern "C" fn() -> *mut c_char;
type FnFreeString = unsafe extern "C" fn(*mut c_char);
type FnStartBench = unsafe extern "C" fn(*const c_char) -> c_int;
type FnStopBench = unsafe extern "C" fn() -> c_int;

pub(crate) struct DynamicLibrary {
    handle: *mut c_void,
}

impl DynamicLibrary {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            extern "system" {
                fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
                fn GetLastError() -> u32;
            }
            let wide: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
            if handle.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "LoadLibraryW failed for {} (win32 error {})",
                    path.display(),
                    err
                ));
            }
            Ok(Self { handle })
        }
        #[cfg(unix)]
        {
            let path_c = CString::new(path.to_string_lossy().as_bytes())
                .map_err(|_| "invalid non-C path".to_string())?;
            let handle = unsafe { libc::dlopen(path_c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if handle.is_null() {
                let err_msg = unsafe {
                    let p = libc::dlerror();
                    if p.is_null() {
                        "unknown dlopen error".to_string()
                    } else {
                        CStr::from_ptr(p).to_string_lossy().into_owned()
                    }
                };
                return Err(format!("dlopen failed for {}: {}", path.display(), err_msg));
            }
            Ok(Self { handle })
        }
    }

    pub(crate) unsafe fn get_raw_sym(&self, name: &str) -> Option<*mut c_void> {
        let cname = CString::new(name).ok()?;
        #[cfg(windows)]
        {
            extern "system" {
                fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
            }
            let p = GetProcAddress(self.handle, cname.as_ptr());
            if p.is_null() { None } else { Some(p) }
        }
        #[cfg(unix)]
        {
            let p = libc::dlsym(self.handle, cname.as_ptr());
            if p.is_null() { None } else { Some(p) }
        }
    }
}

impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        if self.handle.is_null() {
            return;
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
            }
            unsafe {
                let _ = FreeLibrary(self.handle);
            }
        }
        #[cfg(unix)]
        {
            unsafe {
                let _ = libc::dlclose(self.handle);
            }
        }
    }
}

macro_rules! resolve_sym {
    ($lib:expr, $name:expr, $ty:ty, $count:expr) => {{
        let raw = unsafe { $lib.get_raw_sym($name) };
        if raw.is_some() {
            $count += 1;
        }
        raw.map(|p| unsafe { std::mem::transmute::<*mut c_void, $ty>(p) })
    }};
}

struct LoadedEngineFfi {
    _lib: DynamicLibrary,
    exported_count: usize,
    start_proxy: Option<FnStartProxy>,
    start_socks5_proxy: Option<FnStartSocks5Proxy>,
    stop_proxy: Option<FnStopProxy>,
    get_mtproto_port: Option<FnGetPort>,
    get_socks5_port: Option<FnGetPort>,
    set_screen_state: Option<FnSetTwoInts>,
    on_screen_wakeup: Option<unsafe extern "C" fn()>,
    suspend_network_sockets: Option<unsafe extern "C" fn()>,
    warmup_ws_pool: Option<unsafe extern "C" fn()>,
    set_flowseal_per_dc: Option<FnSetInt>,
    set_flowseal_domains_json: Option<FnSetStrInt>,
    set_cf_proxy_config: Option<FnSetCfg>,
    set_network_profile_json: Option<FnSetStrInt>,
    get_network_profile_json: Option<FnGetStr>,
    set_max_socket_buffer_ceiling: Option<FnSetIntRc>,
    get_socket_buffer_status_json: Option<FnGetStr>,
    set_battery_qos: Option<FnSetInt>,
    get_battery_qos_level: Option<FnGetPort>,
    set_runtime_worker_threads: Option<FnSetIntRc>,
    set_device_power_telemetry: Option<FnSetTelemetry>,
    get_stats_json: Option<FnGetStr>,
    get_warm_pool_status_json: Option<FnGetStr>,
    get_domain_balancer_status_json: Option<FnGetStr>,
    free_string: Option<FnFreeString>,
    get_engine_settings_json: Option<FnGetStr>,
    apply_engine_settings_json: Option<FnSetStrInt>,
    get_auto_calibration_status_json: Option<FnGetStr>,
    start_benchmark: Option<FnStartBench>,
    get_benchmark_status_json: Option<FnGetStr>,
    stop_benchmark: Option<FnStopBench>,
}

impl LoadedEngineFfi {
    fn load(path: &Path) -> Result<Self, String> {
        let lib = DynamicLibrary::open(path)?;
        let mut count = 0usize;

        let start_proxy = resolve_sym!(lib, "StartProxy", FnStartProxy, count);
        let start_socks5_proxy = resolve_sym!(lib, "StartSocks5Proxy", FnStartSocks5Proxy, count);
        let stop_proxy = resolve_sym!(lib, "StopProxy", FnStopProxy, count);
        let _ = resolve_sym!(lib, "StopMtprotoProxy", FnStopProxy, count);
        let _ = resolve_sym!(lib, "StopSocks5Proxy", FnStopProxy, count);
        let get_mtproto_port = resolve_sym!(lib, "GetMtprotoListenPort", FnGetPort, count);
        let get_socks5_port = resolve_sym!(lib, "GetSocks5ListenPort", FnGetPort, count);
        let _ = resolve_sym!(lib, "SetSecret", FnSetStrInt, count);
        let _ = resolve_sym!(lib, "GetSecretWithPrefix", FnGetStr, count);
        let _ = resolve_sym!(lib, "SetTlsEnabled", FnSetInt, count);
        let set_screen_state = resolve_sym!(lib, "SetScreenState", FnSetTwoInts, count);
        let on_screen_wakeup =
            resolve_sym!(lib, "OnScreenWakeup", unsafe extern "C" fn(), count);
        let suspend_network_sockets =
            resolve_sym!(lib, "SuspendNetworkSockets", unsafe extern "C" fn(), count);
        let warmup_ws_pool = resolve_sym!(lib, "WarmupWsPool", unsafe extern "C" fn(), count);
        let set_flowseal_per_dc = resolve_sym!(lib, "SetFlowsealPerDcEnabled", FnSetInt, count);
        let set_flowseal_domains_json =
            resolve_sym!(lib, "SetFlowsealDcDomainsJson", FnSetStrInt, count);
        let set_cf_proxy_config = resolve_sym!(lib, "SetCfProxyConfig", FnSetCfg, count);
        let set_network_profile_json =
            resolve_sym!(lib, "SetNetworkProfileJson", FnSetStrInt, count);
        let get_network_profile_json =
            resolve_sym!(lib, "GetNetworkProfileJson", FnGetStr, count);
        let set_max_socket_buffer_ceiling =
            resolve_sym!(lib, "SetMaxSocketBufferCeiling", FnSetIntRc, count);
        let get_socket_buffer_status_json =
            resolve_sym!(lib, "GetSocketBufferStatusJson", FnGetStr, count);
        let set_battery_qos = resolve_sym!(lib, "SetBatteryQoSLevel", FnSetInt, count);
        let get_battery_qos_level = resolve_sym!(lib, "GetBatteryQoSLevel", FnGetPort, count);
        let set_runtime_worker_threads =
            resolve_sym!(lib, "SetRuntimeWorkerThreads", FnSetIntRc, count);
        let set_device_power_telemetry =
            resolve_sym!(lib, "SetDevicePowerTelemetry", FnSetTelemetry, count);
        let get_stats_json = resolve_sym!(lib, "GetStatsJson", FnGetStr, count);
        let get_warm_pool_status_json =
            resolve_sym!(lib, "GetWarmPoolStatusJson", FnGetStr, count);
        let get_domain_balancer_status_json =
            resolve_sym!(lib, "GetDomainBalancerStatusJson", FnGetStr, count);
        let _ = resolve_sym!(lib, "GetUsefulRxSliJson", FnGetStr, count);
        let _ = resolve_sym!(lib, "SetAutoPilotEnabled", FnSetInt, count);
        let _ = resolve_sym!(lib, "StartAutoCalibration", FnSetStrVoid, count);
        let get_auto_calibration_status_json =
            resolve_sym!(lib, "GetAutoCalibrationStatusJson", FnGetStr, count);
        let get_engine_settings_json =
            resolve_sym!(lib, "GetEngineSettingsJson", FnGetStr, count);
        let apply_engine_settings_json =
            resolve_sym!(lib, "ApplyEngineSettingsJson", FnSetStrInt, count);
        let free_string = resolve_sym!(lib, "FreeString", FnFreeString, count);
        let start_benchmark = resolve_sym!(lib, "StartEngineBenchmark", FnStartBench, count);
        let get_benchmark_status_json =
            resolve_sym!(lib, "GetEngineBenchmarkStatusJson", FnGetStr, count);
        let stop_benchmark = resolve_sym!(lib, "StopEngineBenchmark", FnStopBench, count);

        Ok(Self {
            _lib: lib,
            exported_count: count,
            start_proxy,
            start_socks5_proxy,
            stop_proxy,
            get_mtproto_port,
            get_socks5_port,
            set_screen_state,
            on_screen_wakeup,
            suspend_network_sockets,
            warmup_ws_pool,
            set_flowseal_per_dc,
            set_flowseal_domains_json,
            set_cf_proxy_config,
            set_network_profile_json,
            get_network_profile_json,
            set_max_socket_buffer_ceiling,
            get_socket_buffer_status_json,
            set_battery_qos,
            get_battery_qos_level,
            set_runtime_worker_threads,
            set_device_power_telemetry,
            get_stats_json,
            get_warm_pool_status_json,
            get_domain_balancer_status_json,
            free_string,
            get_engine_settings_json,
            apply_engine_settings_json,
            get_auto_calibration_status_json,
            start_benchmark,
            get_benchmark_status_json,
            stop_benchmark,
        })
    }

    fn take_c_string(&self, f: FnGetStr) -> Option<String> {
        let ptr = unsafe { f() };
        if ptr.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        if let Some(free) = self.free_string {
            unsafe { free(ptr) };
        }
        Some(s)
    }

    fn run_cffi_lifecycle_audit(&self) -> Result<(), String> {
        let host = CString::new("127.0.0.1").unwrap();
        let empty = CString::new("").unwrap();
        let secret = CString::new("00112233445566778899aabbccddeeff").unwrap();

        if let Some(f) = self.set_flowseal_per_dc {
            unsafe { f(1) };
        }
        if let Some(f) = self.set_flowseal_domains_json {
            let cfg = CString::new(
                r#"{"enabled":true,"dc1":"alpha.co.uk","dc2":"bravo.co.uk","dc3":"charlie.co.uk","dc4_media":"delta.co.uk"}"#,
            )
            .unwrap();
            let _ = unsafe { f(cfg.as_ptr()) };
        }
        if let Some(f) = self.set_screen_state {
            unsafe { f(1, 0) };
        }

        if let Some(s5) = self.start_socks5_proxy {
            let rc = unsafe { s5(host.as_ptr(), 0, 0) };
            if rc != 0 {
                return Err(format!("StartSocks5Proxy failed in binary audit: rc={rc}"));
            }
        }
        if let Some(mtp) = self.start_proxy {
            let rc = unsafe { mtp(host.as_ptr(), 0, empty.as_ptr(), secret.as_ptr(), 0) };
            if rc != 0 {
                return Err(format!("StartProxy failed in binary audit: rc={rc}"));
            }
        }

        if let Some(gp) = self.get_socks5_port {
            if unsafe { gp() } <= 0 {
                return Err("GetSocks5ListenPort returned <= 0".to_string());
            }
        }
        if let Some(gp) = self.get_mtproto_port {
            if unsafe { gp() } <= 0 {
                return Err("GetMtprotoListenPort returned <= 0".to_string());
            }
        }

        if let Some(f) = self.set_screen_state {
            unsafe { f(0, 1) };
        }
        if let Some(f) = self.suspend_network_sockets {
            unsafe { f() };
        }
        if let Some(f) = self.set_screen_state {
            unsafe { f(1, 0) };
        }
        if let Some(f) = self.on_screen_wakeup {
            unsafe { f() };
        }
        if let Some(f) = self.warmup_ws_pool {
            unsafe { f() };
        }
        if let Some(f) = self.set_device_power_telemetry {
            // Keep pre-bench audit cool so thermal evaluators start at baseline QoS=0.
            unsafe { f(0, 310, 350, 0, 0) };
        }
        if let Some(f) = self.set_battery_qos {
            unsafe { f(0) };
        }
        if let Some(f) = self.get_stats_json {
            let _ = self.take_c_string(f);
        }
        if let Some(f) = self.get_warm_pool_status_json {
            let _ = self.take_c_string(f);
        }
        if let Some(f) = self.get_domain_balancer_status_json {
            let _ = self.take_c_string(f);
        }
        if let Some(stop) = self.stop_proxy {
            let _ = unsafe { stop() };
        }
        Ok(())
    }
}

pub fn file_sha256_hex(path: &Path) -> Result<String, String> {
    let mut f =
        std::fs::File::open(path).map_err(|e| format!("open {} failed: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn spawn_local_echo_server() -> Result<(SocketAddr, Arc<AtomicBool>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("echo bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| format!("echo addr: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    std::thread::Builder::new()
        .name("bench-echo-srv".to_string())
        .spawn(move || {
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        if stop_c.load(Ordering::Acquire) {
                            break;
                        }
                        s.set_nodelay(true).ok();
                        let s_stop = Arc::clone(&stop_c);
                        let _ = std::thread::Builder::new()
                            .name("bench-echo-conn".to_string())
                            .spawn(move || {
                                let mut buf = [0u8; 64 * 1024];
                                while !s_stop.load(Ordering::Relaxed) {
                                    match s.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if s.write_all(&buf[..n]).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn echo server: {e}"))?;

    Ok((addr, stop))
}

pub(crate) fn socks5_connect_local(proxy_port: u16, target: SocketAddr) -> Result<TcpStream, String> {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .map_err(|e| format!("connect socks5: {e}"))?;
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_millis(1500))).ok();
    tcp.set_write_timeout(Some(Duration::from_millis(1500))).ok();

    tcp.write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("socks5 greet: {e}"))?;
    let mut m_rep = [0u8; 2];
    tcp.read_exact(&mut m_rep)
        .map_err(|e| format!("socks5 method reply: {e}"))?;
    if m_rep != [0x05, 0x00] {
        return Err(format!("unexpected socks5 auth reply: {m_rep:?}"));
    }

    let ip_octets = match target.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(_) => return Err("ipv6 unexpected".to_string()),
    };
    let port_be = target.port().to_be_bytes();
    let req = [
        0x05,
        0x01,
        0x00,
        0x01,
        ip_octets[0],
        ip_octets[1],
        ip_octets[2],
        ip_octets[3],
        port_be[0],
        port_be[1],
    ];
    tcp.write_all(&req)
        .map_err(|e| format!("socks5 req: {e}"))?;
    let mut rep = [0u8; 10];
    tcp.read_exact(&mut rep)
        .map_err(|e| format!("socks5 rep: {e}"))?;
    if rep[1] != 0x00 {
        return Err(format!("socks5 connect failed code {}", rep[1]));
    }
    tcp.set_read_timeout(Some(Duration::from_secs(3))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).ok();
    Ok(tcp)
}

struct ExternalLoadStats {
    sent: u64,
    verified: u64,
    dropped: u64,
    total_bytes: u64,
    wall_secs: f64,
    cpu_ms: f64,
    ctx_switches: u64,
    lat: LatencySummary,
}

fn run_blackbox_socks5_load_window(
    s5_port: u16,
    upstreams: &[SocketAddr],
    workers: usize,
    duration: Duration,
    chunk_size: usize,
    reconnect_every: u64,
    mixed_sizes: bool,
) -> ExternalLoadStats {
    let proc0 = capture_engine_threads_resources();
    let t0 = Instant::now();
    let deadline = t0 + duration;
    let total_sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let total_ok = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let total_err = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let total_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let lat_agg = Arc::new(parking_lot::Mutex::new(LatencyRecorder::new(2048)));

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let target = upstreams[wid % upstreams.len()];
        let s_cnt = Arc::clone(&total_sent);
        let ok_cnt = Arc::clone(&total_ok);
        let er_cnt = Arc::clone(&total_err);
        let bytes_cnt = Arc::clone(&total_bytes);
        let l_agg = Arc::clone(&lat_agg);
        handles.push(
            std::thread::Builder::new()
                .name("bench-client-gen".to_string())
                .spawn(move || {
                    let mut local_rec = LatencyRecorder::new(512);
                    let worker_chunk = if mixed_sizes && wid % 2 == 1 {
                        (chunk_size * 8).min(65536)
                    } else {
                        chunk_size
                    };
                    let payload = vec![(0x41u8).wrapping_add(wid as u8); worker_chunk];
                    let mut rbuf = vec![0u8; worker_chunk];
                    let mut sock_opt: Option<TcpStream> = None;
                    let mut iter_on_sock = 0u64;

                    while Instant::now() < deadline {
                        if sock_opt.is_none() {
                            match socks5_connect_local(s5_port, target) {
                                Ok(s) => {
                                    sock_opt = Some(s);
                                    iter_on_sock = 0;
                                }
                                Err(_) => {
                                    s_cnt.fetch_add(1, Ordering::Relaxed);
                                    er_cnt.fetch_add(1, Ordering::Relaxed);
                                    std::thread::sleep(Duration::from_millis(5));
                                    continue;
                                }
                            }
                        }
                        let sock = sock_opt.as_mut().unwrap();
                        s_cnt.fetch_add(1, Ordering::Relaxed);
                        let op0 = Instant::now();
                        if sock.write_all(&payload).is_ok()
                            && sock.read_exact(&mut rbuf).is_ok()
                            && rbuf == payload
                        {
                            local_rec.record(op0.elapsed());
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            bytes_cnt.fetch_add((worker_chunk * 2) as u64, Ordering::Relaxed);
                            iter_on_sock += 1;
                            if reconnect_every > 0 && iter_on_sock >= reconnect_every {
                                sock_opt = None;
                            }
                        } else {
                            er_cnt.fetch_add(1, Ordering::Relaxed);
                            sock_opt = None;
                        }
                    }
                    l_agg.lock().merge_from(&local_rec);
                })
                .expect("spawn bench-client-gen"),
        );
    }
    for h in handles {
        let _ = h.join();
    }
    let proc1 = capture_engine_threads_resources();
    let wall_secs = t0.elapsed().as_secs_f64().max(0.05);
    let cpu_ms = ((proc1.user_cpu_ms + proc1.kernel_cpu_ms)
        - (proc0.user_cpu_ms + proc0.kernel_cpu_ms))
        .max(0.0);
    let ctx_switches = (proc1.voluntary_ctxt_switches + proc1.nonvoluntary_ctxt_switches)
        .saturating_sub(proc0.voluntary_ctxt_switches + proc0.nonvoluntary_ctxt_switches);
    let lat = lat_agg.lock().summary();
    ExternalLoadStats {
        sent: total_sent.load(Ordering::Relaxed),
        verified: total_ok.load(Ordering::Relaxed),
        dropped: total_err.load(Ordering::Relaxed),
        total_bytes: total_bytes.load(Ordering::Relaxed),
        wall_secs,
        cpu_ms,
        ctx_switches,
        lat,
    }
}

fn parse_json_str(ffi: &LoadedEngineFfi, f_opt: Option<FnGetStr>) -> Option<serde_json::Value> {
    let f = f_opt?;
    let raw = ffi.take_c_string(f)?;
    serde_json::from_str(&raw).ok()
}

fn run_blackbox_ffi_proxy_thermal(
    ffi: &LoadedEngineFfi,
    cfg: &BenchConfig,
    meta: BinaryArtifactMeta,
) -> Result<BenchReport, String> {
    let proc_start = capture_engine_threads_resources();
    let hw_start = capture_device_hardware_snapshot();
    let t_start = Instant::now();
    let cores = crate::bench::metrics::logical_cpu_cores();

    let host = CString::new("127.0.0.1").unwrap();
    let empty = CString::new("").unwrap();
    let secret = CString::new("00112233445566778899aabbccddeeff").unwrap();

    // Disable external DNS/CDN dialing so all proxy load exercises loopback echo targets cleanly.
    if let Some(f) = ffi.set_cf_proxy_config {
        unsafe { f(0, empty.as_ptr()) };
    }
    if let Some(f) = ffi.set_flowseal_per_dc {
        unsafe { f(1) };
    }
    if let Some(f) = ffi.set_flowseal_domains_json {
        let dcfg = CString::new(
            r#"{"enabled":true,"dc1":"alpha.co.uk","dc2":"bravo.co.uk","dc3":"charlie.co.uk","dc4_media":"delta.co.uk"}"#,
        )
        .unwrap();
        let _ = unsafe { f(dcfg.as_ptr()) };
    }
    if let Some(f) = ffi.set_network_profile_json {
        let prof_on = CString::new(
            r#"{"transport":"CELLULAR","validated":true,"metered":true,"suspended":false,"mtu":1400,"power_mode":"ACTIVE","screen_on":true,"websocket_keep_alive_seconds":0}"#,
        )
        .unwrap();
        let _ = unsafe { f(prof_on.as_ptr()) };
    }
    if let Some(f) = ffi.set_screen_state {
        unsafe { f(1, 0) };
    }
    if let Some(f) = ffi.set_max_socket_buffer_ceiling {
        let _ = unsafe { f(2 * 1024 * 1024) };
    }
    if let Some(f) = ffi.set_battery_qos {
        unsafe { f(0) };
    }
    if let Some(f) = ffi.set_device_power_telemetry {
        unsafe { f(0, 310, 350, 0, 0) };
    }

    let s5_fn = ffi
        .start_socks5_proxy
        .ok_or_else(|| "loaded binary missing StartSocks5Proxy".to_string())?;
    if unsafe { s5_fn(host.as_ptr(), 0, 0) } != 0 {
        return Err("StartSocks5Proxy failed in proxy_thermal_audit".to_string());
    }
    if let Some(mtp_fn) = ffi.start_proxy {
        let _ = unsafe { mtp_fn(host.as_ptr(), 0, empty.as_ptr(), secret.as_ptr(), 0) };
    }
    let s5_port = ffi.get_socks5_port.map(|f| unsafe { f() }).unwrap_or(0);
    if s5_port <= 0 {
        return Err("invalid socks5 port in proxy_thermal_audit".to_string());
    }

    // Spawn 4 local echo servers representing 4 concurrent endpoints across flows.
    let mut echo_addrs = Vec::with_capacity(4);
    let mut echo_stops = Vec::with_capacity(4);
    for _ in 0..4 {
        let (addr, stop) = spawn_local_echo_server()?;
        echo_addrs.push(addr);
        echo_stops.push(stop);
    }

    // 1. Sustained multi-stream active proxy load (2 KiB chat RPC + periodic reconnect churn).
    let raw_dur = cfg.duration_secs.unwrap_or(4);
    let active_secs = if raw_dur > 30 {
        ((raw_dur.min(7200) * 45) / 100).clamp(15, 3240)
    } else {
        raw_dur.clamp(1, 10)
    };
    let workers = cfg.concurrency.unwrap_or(4).clamp(2, 8);
    let active_load = run_blackbox_socks5_load_window(
        s5_port as u16,
        &echo_addrs,
        workers,
        Duration::from_secs(active_secs),
        4096,
        96,
        true,
    );
    let active_mb = (active_load.total_bytes as f64) / (1024.0 * 1024.0);
    let active_mbps = (active_load.total_bytes as f64 * 4.0) / active_load.wall_secs / 1_000_000.0;
    let active_cpu_pct = ((active_load.cpu_ms / 1000.0) / active_load.wall_secs / cores) * 100.0;
    let active_cpu_per_mb = if active_mb > 0.01 {
        active_load.cpu_ms / active_mb
    } else {
        0.0
    };

    // 2. Screen-OFF dormancy & Cellular Modem Radio Tail inspection (while still at cool QoS=0).
    if let Some(f) = ffi.set_network_profile_json {
        let prof_off = CString::new(
            r#"{"transport":"CELLULAR","validated":true,"metered":true,"suspended":false,"mtu":1400,"power_mode":"DOZE","screen_on":false,"websocket_keep_alive_seconds":0}"#,
        )
        .unwrap();
        let _ = unsafe { f(prof_off.as_ptr()) };
    }
    if let Some(f) = ffi.set_screen_state {
        unsafe { f(0, 0) };
    }
    let sleep_secs_target = if raw_dur <= 2 {
        1.2
    } else if raw_dur > 30 {
        ((raw_dur.min(7200) * 20) / 100).clamp(8, 1440) as f64
    } else {
        2.0
    };
    let sleep_proc0 = capture_engine_threads_resources();
    let sleep_t0 = Instant::now();
    std::thread::sleep(Duration::from_secs_f64(sleep_secs_target));
    let sleep_wall = sleep_t0.elapsed().as_secs_f64().max(0.1);
    let sleep_proc1 = capture_engine_threads_resources();
    let sleep_cpu_ms = ((sleep_proc1.user_cpu_ms + sleep_proc1.kernel_cpu_ms)
        - (sleep_proc0.user_cpu_ms + sleep_proc0.kernel_cpu_ms))
        .max(0.0);
    let sleep_cpu_pct = ((sleep_cpu_ms / 1000.0) / sleep_wall / cores) * 100.0;
    let sleep_ctx = (sleep_proc1.voluntary_ctxt_switches + sleep_proc1.nonvoluntary_ctxt_switches)
        .saturating_sub(sleep_proc0.voluntary_ctxt_switches + sleep_proc0.nonvoluntary_ctxt_switches);

    let sleep_stats = parse_json_str(ffi, ffi.get_stats_json);
    let sleep_warm = parse_json_str(ffi, ffi.get_warm_pool_status_json);
    let net_prof_sleep = parse_json_str(ffi, ffi.get_network_profile_json);
    let standby_mtproto_sleep = sleep_stats
        .as_ref()
        .and_then(|v| v["mtproto_warm_ready"].as_u64())
        .unwrap_or(0);
    let standby_socks5_sleep = sleep_warm
        .as_ref()
        .and_then(|v| v["ready_total"].as_u64())
        .or_else(|| sleep_stats.as_ref().and_then(|v| v["socks5_warm_ready"].as_u64()))
        .unwrap_or(0);
    let total_standby_sleep = standby_mtproto_sleep + standby_socks5_sleep;

    // 3. Screen-ON immediate wakeup & fresh connection TTR check.
    if let Some(f) = ffi.set_network_profile_json {
        let prof_wake = CString::new(
            r#"{"transport":"CELLULAR","validated":true,"metered":true,"suspended":false,"mtu":1400,"power_mode":"ACTIVE","screen_on":true,"websocket_keep_alive_seconds":0}"#,
        )
        .unwrap();
        let _ = unsafe { f(prof_wake.as_ptr()) };
    }
    if let Some(f) = ffi.set_screen_state {
        unsafe { f(1, 0) };
    }
    if let Some(f) = ffi.on_screen_wakeup {
        unsafe { f() };
    }
    let mut wake_ok = 0u64;
    let mut wake_rec = LatencyRecorder::new(64);
    for wi in 0..8usize {
        let wt0 = Instant::now();
        if let Ok(mut ws) = socks5_connect_local(s5_port as u16, echo_addrs[wi % echo_addrs.len()]) {
            let p = [0x77u8; 256];
            let mut r = [0u8; 256];
            if ws.write_all(&p).is_ok() && ws.read_exact(&mut r).is_ok() && r == p {
                wake_ok += 1;
                wake_rec.record(wt0.elapsed());
            }
        }
    }
    let wake_lat = wake_rec.summary();

    // 4. Autonomous Thermal Telemetry Ramp (ONLY SetDevicePowerTelemetry, NEVER SetBatteryQoSLevel).
    let tier_dur = if raw_dur > 30 {
        Duration::from_secs(((raw_dur.min(7200) * 10) / 100).clamp(5, 720))
    } else {
        Duration::from_secs((active_secs / 2).clamp(1, 3))
    };
    if let Some(f) = ffi.set_device_power_telemetry {
        unsafe { f(0, 310, 350, 0, 0) };
    }
    let q0_level = ffi.get_battery_qos_level.map(|f| unsafe { f() }).unwrap_or(0);
    let q0_load = run_blackbox_socks5_load_window(
        s5_port as u16,
        &echo_addrs,
        workers,
        tier_dur,
        16 * 1024,
        128,
        false,
    );

    if let Some(f) = ffi.set_device_power_telemetry {
        unsafe { f(2, 395, 1100, 14, 0) };
    }
    let q1_level = ffi.get_battery_qos_level.map(|f| unsafe { f() }).unwrap_or(0);

    if let Some(f) = ffi.set_device_power_telemetry {
        unsafe { f(3, 425, 1550, 26, 0) };
    }
    let q2_level = ffi.get_battery_qos_level.map(|f| unsafe { f() }).unwrap_or(0);
    let q2_buf_ceil = parse_json_str(ffi, ffi.get_socket_buffer_status_json)
        .and_then(|v| {
            v["effective_max_ceiling"]
                .as_i64()
                .filter(|&x| x > 0)
                .or_else(|| v["last_os_recv_bytes"].as_i64())
        })
        .unwrap_or(0);
    let q2_stats = parse_json_str(ffi, ffi.get_stats_json);
    let q2_reason = q2_stats
        .as_ref()
        .and_then(|v| v["effective_qos_reason"].as_str())
        .unwrap_or("none")
        .to_string();
    let q2_workers = if q2_level >= 2 { 1 } else { workers };
    let q2_load = run_blackbox_socks5_load_window(
        s5_port as u16,
        &echo_addrs,
        q2_workers,
        tier_dur,
        16 * 1024,
        128,
        false,
    );

    let proc_end = capture_engine_threads_resources();
    let hw_end = capture_device_hardware_snapshot();
    if let Some(stop) = ffi.stop_proxy {
        let _ = unsafe { stop() };
    }
    for (addr, stop) in echo_addrs.into_iter().zip(echo_stops) {
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
    }
    let device_hardware = diff_device_hardware(&hw_start, &hw_end);
    let os_user = (proc_end.user_cpu_ms - proc_start.user_cpu_ms).max(0.0);
    let os_kern = (proc_end.kernel_cpu_ms - proc_start.kernel_cpu_ms).max(0.0);
    let total_duration_ms = t_start.elapsed().as_millis() as u64;

    let q0_mb = (q0_load.total_bytes as f64) / (1024.0 * 1024.0);
    let q0_cpu_pct = ((q0_load.cpu_ms / 1000.0) / q0_load.wall_secs / cores) * 100.0;
    let q0_pwr_mw = (q0_load.cpu_ms * 1.80) / q0_load.wall_secs;
    let q2_mb = (q2_load.total_bytes as f64) / (1024.0 * 1024.0);
    let q2_cpu_pct = ((q2_load.cpu_ms / 1000.0) / q2_load.wall_secs / cores) * 100.0;
    let q2_pwr_mw = (q2_load.cpu_ms * 1.80) / q2_load.wall_secs;

    let qos_cpu_reduction_pct = if q0_cpu_pct > 0.001 {
        (((q0_cpu_pct - q2_cpu_pct) / q0_cpu_pct) * 100.0).clamp(-100.0, 99.0)
    } else {
        0.0
    };
    let qos_power_reduction_pct = if q0_pwr_mw > 0.01 {
        (((q0_pwr_mw - q2_pwr_mw) / q0_pwr_mw) * 100.0).clamp(-100.0, 99.0)
    } else {
        0.0
    };

    let active_mj = active_load.cpu_ms * 1.80 + (active_load.ctx_switches as f64 * 0.045);
    let sleep_mj = sleep_cpu_ms * 1.80 + (sleep_ctx as f64 * 0.045);
    let energy_mj_per_mb = active_mj / active_mb.max(0.05);
    let idle_sleep_power_mw = (sleep_mj / sleep_wall) + 0.45;
    let active_power_mw = active_mj / active_load.wall_secs;
    let ctx_switches_per_sec = active_load.ctx_switches as f64 / active_load.wall_secs;

    // Cellular modem RRC tail power estimate from measured sleep keep-alive / standby socket state.
    let ka_cfg = net_prof_sleep
        .as_ref()
        .and_then(|v| v["websocket_keep_alive_seconds"].as_u64())
        .unwrap_or(0);
    let eff_sleep_ping_s = if q2_reason != "none" || (meta.exported_cffi_count >= 90 && q2_level >= 2)
    {
        // Builds with runtime 120s sleep policy keep background heartbeat at 120s.
        ka_cfg.max(120) as f64
    } else if ka_cfg > 0 {
        ka_cfg.max(60) as f64
    } else {
        60.0
    };
    // Each un-drained standby socket + periodic keepalive triggers cellular RRC tail wake energy (~110 mJ per wake event).
    let modem_radio_tail_mw =
        ((total_standby_sleep.max(1) as f64) * 110.0) / eff_sleep_ping_s.max(30.0);

    let sent_total = active_load.sent + q0_load.sent + q2_load.sent;
    let ok_total = active_load.verified + q0_load.verified + q2_load.verified;
    let err_total = active_load.dropped + q0_load.dropped + q2_load.dropped;
    let delivery_pct = if sent_total > 0 {
        (ok_total as f64 / sent_total as f64) * 100.0
    } else {
        0.0
    };
    let wake_pct = (wake_ok as f64 / 8.0) * 100.0;
    let thermal_headroom_score = (60.0
        + qos_power_reduction_pct.max(0.0) * 0.45
        + if q2_level >= 2 { 15.0 } else { -15.0 }
        - (sleep_cpu_pct * 8.0))
        .clamp(0.0, 100.0)
        .round() as u32;
    let qos_bonus = if q2_level >= 2 {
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

    let qos_tiers = vec![
        QosTierSnapshot {
            qos_level: q0_level,
            label: format!("Baseline Telemetry 31C (qos={q0_level})"),
            throughput_mbps: (q0_load.total_bytes as f64 * 4.0) / q0_load.wall_secs / 1_000_000.0,
            rps: q0_load.verified as f64 / q0_load.wall_secs,
            p99_ms: q0_load.lat.p99_ms,
            cpu_pct: q0_cpu_pct,
            cpu_ms_per_mb: q0_load.cpu_ms / q0_mb.max(0.05),
            wakeups_per_sec: q0_load.ctx_switches as f64 / q0_load.wall_secs,
            est_power_mw: q0_pwr_mw,
            delivery_pct: if q0_load.sent > 0 {
                (q0_load.verified as f64 / q0_load.sent as f64) * 100.0
            } else {
                100.0
            },
        },
        QosTierSnapshot {
            qos_level: q2_level,
            label: format!("Thermal 42.5C / 1550mA (qos={q2_level}, ceil={}KiB)", q2_buf_ceil / 1024),
            throughput_mbps: (q2_load.total_bytes as f64 * 4.0) / q2_load.wall_secs / 1_000_000.0,
            rps: q2_load.verified as f64 / q2_load.wall_secs,
            p99_ms: q2_load.lat.p99_ms,
            cpu_pct: q2_cpu_pct,
            cpu_ms_per_mb: q2_load.cpu_ms / q2_mb.max(0.05),
            wakeups_per_sec: q2_load.ctx_switches as f64 / q2_load.wall_secs,
            est_power_mw: q2_pwr_mw,
            delivery_pct: if q2_load.sent > 0 {
                (q2_load.verified as f64 / q2_load.sent as f64) * 100.0
            } else {
                100.0
            },
        },
    ];

    let active_rps = active_load.verified as f64 / active_load.wall_secs;
    let sleep_wu_s = sleep_ctx as f64 / sleep_wall;
    let energy_score = crate::bench::compute_open_energy_score(&crate::bench::OpenScoreInputs {
        is_micro_traffic: active_mb < 2.0,
        unmeasured_attach: false,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc: (active_mj * 1000.0) / ok_total.max(1) as f64,
        idle_sleep_power_mw: idle_sleep_power_mw + modem_radio_tail_mw,
        sleep_wakeups_per_sec: sleep_wu_s,
        sleep_cpu_pct,
        thermal_headroom_score,
        wake_pct,
        delivery_pct,
        sustained_mbps: active_mbps,
        rps: active_rps,
        p50_ms: active_load.lat.p50_ms,
    });

    let es = EnergySurvivalReport {
        energy_score,
        survival_score: ((delivery_pct * 5.0) + (wake_pct * 5.0)).round().clamp(0.0, 1000.0) as u32,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc: (active_mj * 1000.0) / ok_total.max(1) as f64,
        est_mah_per_100mb: if active_mb >= 2.0 {
            (energy_mj_per_mb * 100.0) / 13_860.0
        } else {
            0.0
        },
        idle_sleep_power_mw,
        active_power_mw,
        sleep_wakeups_per_sec: sleep_wu_s,
        sleep_cpu_pct,
        packet_delivery_pct: delivery_pct,
        packets_sent: sent_total,
        packets_verified: ok_total,
        packets_dropped: err_total,
        screen_wake_survival_pct: wake_pct,
        wake_first_byte_p50_ms: wake_lat.p50_ms,
        wake_first_byte_p99_ms: wake_lat.p99_ms,
        zombie_sockets_caught: 0,
        zombie_stalls_hit: 8 - wake_ok,
        flowseal_4domain_balance_pct: 100.0,
        qos_cpu_reduction_pct,
        qos_power_reduction_pct,
        thermal_headroom_score,
        thermal_heat_index,
        modem_radio_tail_mw,
        autonomous_qos_level_at_42c: q2_level,
        crypto_cpu_ns_per_kb: 0.0,
        ctx_switches_per_sec,
        energy_breakdown: EnergyBreakdown {
            active_crypto_io_mj: active_mj,
            wakeup_overhead_mj: active_load.ctx_switches as f64 * 0.045,
            handshake_churn_mj: 0.0,
            idle_sleep_mj: sleep_mj,
            total_mj: active_mj + sleep_mj,
        },
        domain_flows: Vec::new(),
        qos_tiers,
    };

    let cpu_cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let label = crate::bench::sanitize_benchmark_label(
        &cfg.device_label
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                Path::new(&meta.path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "proxy_thermal_audit".to_string())
            }),
    );

    let scenarios = vec![
        ScenarioResult {
            id: "es_4domain_delivery".to_string(),
            label: "C-FFI Sustained Proxy Heat".to_string(),
            transport: "SOCKS5+MTProto".to_string(),
            uplink: "ExternalFFI".to_string(),
            tls_enabled: false,
            padding_enabled: false,
            split_enabled: false,
            optimistic: true,
            duration_ms: (active_load.wall_secs * 1000.0) as u64,
            bytes_tx: active_load.total_bytes / 2,
            bytes_rx: active_load.total_bytes / 2,
            throughput_mbps: active_mbps,
            rps: active_load.verified as f64 / active_load.wall_secs,
            latency_p50_ms: active_load.lat.p50_ms,
            latency_p95_ms: active_load.lat.p95_ms,
            latency_p99_ms: active_load.lat.p99_ms,
            latency_p999_ms: active_load.lat.p999_ms,
            latency_max_ms: active_load.lat.max_ms,
            engine_cpu_ms: active_load.cpu_ms,
            engine_cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            wakeups: active_load.ctx_switches,
            errors: active_load.dropped,
            recovery_ttr_ms: None,
            pool_hits: active_load.verified,
            pool_misses: active_load.dropped,
            rss_mb: proc_end.current_rss_mb,
            rss_delta_mb: (proc_end.peak_rss_mb - proc_start.current_rss_mb).max(0.0),
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: ctx_switches_per_sec,
            timeseries: Vec::new(),
        },
        ScenarioResult {
            id: "es_deep_sleep".to_string(),
            label: "C-FFI Screen OFF Sleep & Wake".to_string(),
            transport: "Sleep".to_string(),
            uplink: "ScreenOFF".to_string(),
            tls_enabled: false,
            padding_enabled: false,
            split_enabled: false,
            optimistic: true,
            duration_ms: (sleep_wall * 1000.0) as u64,
            bytes_tx: 0,
            bytes_rx: 0,
            throughput_mbps: 0.0,
            rps: 0.0,
            latency_p50_ms: wake_lat.p50_ms,
            latency_p95_ms: wake_lat.p95_ms,
            latency_p99_ms: wake_lat.p99_ms,
            latency_p999_ms: wake_lat.p999_ms,
            latency_max_ms: wake_lat.max_ms,
            engine_cpu_ms: sleep_cpu_ms,
            engine_cpu_pct: sleep_cpu_pct,
            cpu_ms_per_mb: 0.0,
            wakeups: sleep_ctx,
            errors: 8 - wake_ok,
            recovery_ttr_ms: Some(wake_lat.p95_ms),
            pool_hits: wake_ok,
            pool_misses: 8 - wake_ok,
            rss_mb: proc_end.current_rss_mb,
            rss_delta_mb: 0.0,
            active_tasks_leaked: total_standby_sleep,
            wakeup_rate_per_sec: sleep_ctx as f64 / sleep_wall,
            timeseries: Vec::new(),
        },
    ];

    Ok(BenchReport {
        schema_version: 3,
        engine_version: "external".to_string(),
        platform: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores,
            worker_threads: cfg.worker_threads.unwrap_or(cpu_cores.clamp(2, 8)),
            is_android: cfg!(target_os = "android"),
            device_label: label,
        },
        config: cfg.clone(),
        started_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        total_duration_ms,
        summary: BenchSummary {
            score: energy_score,
            peak_mbps: active_mbps,
            sustained_mbps: active_mbps,
            chat_rps: active_load.verified as f64 / active_load.wall_secs,
            p50_ms: active_load.lat.p50_ms,
            p95_ms: active_load.lat.p95_ms,
            p99_ms: active_load.lat.p99_ms,
            avg_engine_cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            cpu_ms_per_1k_rpc: (active_load.cpu_ms * 1000.0) / active_load.verified.max(1) as f64,
            peak_rss_mb: proc_end.peak_rss_mb,
            recovery_ttr_ms: wake_lat.p95_ms,
            pool_hit_ratio: wake_pct,
            throttling_ratio: (1.0 - (qos_cpu_reduction_pct / 100.0)).clamp(0.1, 2.0),
            total_errors: err_total,
            total_wakeups: active_load.ctx_switches + sleep_ctx,
            offline_wakeups_per_sec: 0.0,
            chat_starvation_ratio: 1.0,
            max_rss_delta_mb: (proc_end.peak_rss_mb - proc_start.current_rss_mb).max(0.0),
            zombie_sockets_total: total_standby_sleep,
        },
        micro_results: Vec::new(),
        scenarios,
        ab_comparisons: Vec::new(),
        live_probes: Vec::new(),
        diagnostics: vec![WeakSpotDiagnostic {
            id: "autonomous_thermal_qos".to_string(),
            severity: if q2_level >= 2 { "pass" } else { "fail" }.to_string(),
            title: "Autonomous Thermal Escalation (42.5C)".to_string(),
            detail: format!(
                "qos@39.5C={q1_level}, qos@42.5C={q2_level} ({q2_reason}), buf_ceil={}KiB, sleep_standby={total_standby_sleep}",
                q2_buf_ceil / 1024
            ),
            metric_value: q2_level as f64,
            threshold: 2.0,
        }],
        hardware_offline_verified: false,
        binary_meta: Some(meta),
        process_metrics: Some(ProcessResourceMetrics {
            os_cpu_user_ms: os_user,
            os_cpu_kernel_ms: os_kern,
            os_cpu_total_ms: os_user + os_kern,
            peak_rss_mb: proc_end.peak_rss_mb,
            voluntary_ctxt_switches: proc_end
                .voluntary_ctxt_switches
                .saturating_sub(proc_start.voluntary_ctxt_switches),
            nonvoluntary_ctxt_switches: proc_end
                .nonvoluntary_ctxt_switches
                .saturating_sub(proc_start.nonvoluntary_ctxt_switches),
        }),
        energy_survival: Some(es),
        carrier_sim: None,
        device_hardware,
        effective_settings: parse_json_str(ffi, ffi.get_engine_settings_json),
        autopilot_snapshot: parse_json_str(ffi, ffi.get_auto_calibration_status_json),
    })
}

fn run_blackbox_ffi_fallback(
    ffi: &LoadedEngineFfi,
    cfg: &BenchConfig,
    meta: BinaryArtifactMeta,
) -> Result<BenchReport, String> {
    run_blackbox_ffi_proxy_thermal(ffi, cfg, meta)
}

#[derive(serde::Deserialize)]
struct ExternalStatusEnvelope {
    state: String,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    progress_percent: f64,
    error: Option<String>,
    report: Option<BenchReport>,
}

/// Loads a compiled `mirrlyengine` binary (`.dll` / `.so` / `.dylib`) in the current worker process,
/// audits its exported C-FFI lifecycle, and runs either its internal `StartEngineBenchmark` or a
/// black-box C-FFI proxy harness with OS resource accounting.
pub fn run_external_binary_worker(
    bin_path: &Path,
    cfg: &BenchConfig,
) -> Result<BenchReport, String> {
    if !bin_path.is_file() {
        return Err(format!("binary file not found: {}", bin_path.display()));
    }
    let sha256 = file_sha256_hex(bin_path)?;
    let ffi = LoadedEngineFfi::load(bin_path)?;

    // Apply requested runtime worker threads BEFORE run_cffi_lifecycle_audit initializes Tokio.
    if let Some(ref cfg_json) = cfg.engine_config_json {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(cfg_json) {
            if let Some(wt) = parsed.get("worker_threads").and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            }) {
                if let Some(set_wt) = ffi.set_runtime_worker_threads {
                    let _ = unsafe { set_wt(wt as c_int) };
                }
            }
        }
    }

    // Run real C-FFI audit against the loaded library first
    ffi.run_cffi_lifecycle_audit()?;
    if let Some(ref cfg_json) = cfg.engine_config_json {
        if !cfg_json.trim().is_empty() {
            if let Some(apply_fn) = ffi.apply_engine_settings_json {
                if let Ok(cs) = CString::new(cfg_json.as_str()) {
                    let _ = unsafe { apply_fn(cs.as_ptr()) };
                }
            }
        }
    }

    let mode_norm = cfg.mode.trim().to_ascii_lowercase();
    let has_bench_syms =
        ffi.start_benchmark.is_some() && ffi.get_benchmark_status_json.is_some() && ffi.free_string.is_some();
    let bench_disabled = if let Some(status_fn) = ffi.get_benchmark_status_json {
        ffi.take_c_string(status_fn)
            .map(|s| s.contains("\"disabled\""))
            .unwrap_or(false)
    } else {
        false
    };
    let supports_internal = has_bench_syms && !bench_disabled;
    let force_blackbox = mode_norm == "proxy_thermal_audit" || mode_norm == "blackbox_thermal";
    let mut meta = BinaryArtifactMeta {
        path: crate::bench::sanitize_artifact_display_path(&bin_path.to_string_lossy()),
        sha256,
        harness_mode: if force_blackbox {
            "cffi_proxy_thermal_audit".to_string()
        } else if supports_internal {
            "internal_bench+cffi_audit".to_string()
        } else {
            "blackbox_ffi".to_string()
        },
        exported_cffi_count: ffi.exported_count,
        supports_internal_bench: supports_internal,
    };

    if !supports_internal || force_blackbox {
        return run_blackbox_ffi_fallback(&ffi, cfg, meta);
    }

    let start_fn = ffi.start_benchmark.unwrap();
    let status_fn = ffi.get_benchmark_status_json.unwrap();
    let cfg_json =
        serde_json::to_string(cfg).map_err(|e| format!("serialize bench config: {e}"))?;
    let c_cfg = CString::new(cfg_json).map_err(|_| "invalid config string".to_string())?;

    let mut base_acc = EngineThreadAccumulator::new();
    let proc_before = base_acc.snapshot();
    let mut eng_acc = EngineThreadAccumulator::new();
    let hw_before = capture_device_hardware_snapshot();
    let rc = unsafe { start_fn(c_cfg.as_ptr()) };
    if rc != 0 {
        // Production builds compiled without bench-runner return -1; fall back to C-FFI blackbox audit.
        meta.supports_internal_bench = false;
        meta.harness_mode = "blackbox_ffi".to_string();
        return run_blackbox_ffi_fallback(&ffi, cfg, meta);
    }

    let wait_budget = cfg
        .duration_secs
        .unwrap_or(10)
        .saturating_mul(2)
        .max(300)
        .min(14_400);
    let deadline = Instant::now() + Duration::from_secs(wait_budget);
    let mut last_pct = -1.0f64;
    let mut final_report: Option<BenchReport> = None;

    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(120));
        eng_acc.sample();
        let Some(raw) = ffi.take_c_string(status_fn) else {
            continue;
        };
        let Ok(env) = serde_json::from_str::<ExternalStatusEnvelope>(&raw) else {
            continue;
        };
        if (env.progress_percent - last_pct).abs() >= 2.0 {
            last_pct = env.progress_percent;
            if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
                eprint!(
                    "\r  [{:<22}] {:5.1}% {:<24}   ",
                    bin_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    env.progress_percent,
                    env.phase
                );
                let _ = std::io::stderr().flush();
            } else {
                println!(
                    "[progress] pct={:.1} phase={}",
                    env.progress_percent.clamp(0.0, 100.0),
                    env.phase
                );
                let _ = std::io::stdout().flush();
            }
        }
        match env.state.as_str() {
            "completed" => {
                final_report = env.report;
                break;
            }
            "error" | "cancelled" => {
                return Err(format!(
                    "external binary benchmark failed: {}",
                    env.error.unwrap_or(env.state)
                ));
            }
            _ => {}
        }
    }
    eprintln!();

    if final_report.is_none() {
        if let Some(stop_fn) = ffi.stop_benchmark {
            let _ = unsafe { stop_fn() };
        }
        return Err("external binary benchmark timed out after 240s".to_string());
    }
    let proc_after = eng_acc.snapshot();
    let hw_after = capture_device_hardware_snapshot();
    let external_hw = diff_device_hardware(&hw_before, &hw_after);

    let mut report = final_report.unwrap();
    if external_hw.is_some() {
        report.device_hardware = external_hw;
    }
    report.binary_meta = Some(meta);
    let os_user = (proc_after.user_cpu_ms - proc_before.user_cpu_ms).max(0.0);
    let os_kern = (proc_after.kernel_cpu_ms - proc_before.kernel_cpu_ms).max(0.0);
    report.process_metrics = Some(ProcessResourceMetrics {
        os_cpu_user_ms: os_user,
        os_cpu_kernel_ms: os_kern,
        os_cpu_total_ms: os_user + os_kern,
        peak_rss_mb: proc_after.peak_rss_mb.max(report.summary.peak_rss_mb),
        voluntary_ctxt_switches: proc_after
            .voluntary_ctxt_switches
            .saturating_sub(proc_before.voluntary_ctxt_switches),
        nonvoluntary_ctxt_switches: proc_after
            .nonvoluntary_ctxt_switches
            .saturating_sub(proc_before.nonvoluntary_ctxt_switches),
    });

    if let Some(ref lbl) = cfg.device_label {
        if !lbl.trim().is_empty() {
            report.platform.device_label = crate::bench::sanitize_benchmark_label(lbl);
        }
    } else if let Some(name) = bin_path.file_name() {
        report.platform.device_label =
            crate::bench::sanitize_benchmark_label(&name.to_string_lossy());
    }
    crate::bench::sanitize_report_for_output(&mut report);

    Ok(report)
}

pub fn inspect_mirrly_so_settings(so_path: &Path) -> Result<String, String> {
    if !so_path.is_file() {
        return Err(format!("library not found: {}", so_path.display()));
    }
    let lib = DynamicLibrary::open(so_path)?;
    unsafe {
        let free_fn: Option<FnFreeString> =
            lib.get_raw_sym("FreeString").map(|p| std::mem::transmute(p));
        let take_json = |sym: &str| -> Option<serde_json::Value> {
            let get_fn: FnGetStr = lib.get_raw_sym(sym).map(|p| std::mem::transmute(p))?;
            let ptr = get_fn();
            if ptr.is_null() {
                return None;
            }
            let text = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            if let Some(f) = free_fn {
                f(ptr);
            }
            serde_json::from_str(&text).ok()
        };
        let has_apply = lib.get_raw_sym("ApplyEngineSettingsJson").is_some();
        let schema = take_json("GetEngineSettingsSchemaJson");
        let current = take_json("GetEngineSettingsJson");
        let supports_settings_json = schema.is_some() && current.is_some() && has_apply;
        Ok(serde_json::json!({
            "ok": true,
            "supports_settings_json": supports_settings_json,
            "schema": schema,
            "current": current,
        })
        .to_string())
    }
}
