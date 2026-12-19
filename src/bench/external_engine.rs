use crate::bench::bin_harness::{
    file_sha256_hex, socks5_connect_local, spawn_local_echo_server, DynamicLibrary,
};
use crate::bench::metrics::{
    adaptive_sample_interval, capture_device_hardware_snapshot, capture_pid_resources,
    count_pid_threads, diff_device_hardware, logical_cpu_cores, resolve_pid_by_name,
    LatencyRecorder, LatencySummary, ProcessResourceSnapshot, diff_process_cpu_ms,
};
use crate::bench::{
    BenchConfig, BenchReport, BenchSummary, BinaryArtifactMeta, EnergyBreakdown,
    EnergySurvivalReport, PlatformInfo, ProcessResourceMetrics, QosTierSnapshot, ScenarioResult,
    TimePoint, WeakSpotDiagnostic,
};
use crate::crypto::{new_aes_ctr, TrackedStream};
use crate::faketls::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, MAX_TLS_RECORD_PAYLOAD, TLS_RECORD_HEADER_LEN,
};
use byteorder::{ByteOrder, LittleEndian};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::raw::{c_char, c_int};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_PLAIN_SECRET: &str = "dd00112233445566778899aabbccddeeff";
// "google.com" = 676f6f676c652e636f6d
const DEFAULT_FAKETLS_SECRET: &str = "ee00112233445566778899aabbccddeeff676f6f676c652e636f6d";
const DEFAULT_EXT_DC_IPS: &str =
    "1:149.154.175.50,2:149.154.167.220,3:149.154.175.100,4:149.154.167.220,5:91.108.56.130";

const TL_REQ_PQ_MULTI: u32 = 0xbe7e_8ef1;
const TL_RES_PQ: u32 = 0x0516_2463;

const LIVE_TG_DC_TARGETS: &[(i16, &str)] = &[
    (2, "149.154.167.50:443"),  // DC2 chat
    (4, "149.154.167.91:443"),  // DC4 chat/media
    (1, "149.154.175.53:443"),  // DC1 chat
    (5, "91.108.56.130:443"),   // DC5 chat
    (-2, "149.154.167.50:443"), // DC2 media
    (-4, "149.154.167.91:443"), // DC4 media
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalProto {
    Socks5,
    Socks5Live,
    Mtproto,
    MtprotoFakeTls,
    MtprotoLive,
    LiveSocks5,
    LiveMtproto,
}

impl ExternalProto {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "socks5" | "socks" => Ok(Self::Socks5),
            "socks5-live" | "socks-live" | "tg-socks5" => Ok(Self::Socks5Live),
            "mtproto" | "mtproto-obfs2" | "obfs2" => Ok(Self::Mtproto),
            "mtproto-faketls" | "faketls" | "ee" => Ok(Self::MtprotoFakeTls),
            "mtproto-live" | "live" => Ok(Self::MtprotoLive),
            "live-socks5" | "session-socks5" | "monitor-socks5" => Ok(Self::LiveSocks5),
            "live-mtproto" | "session-mtproto" | "monitor-mtproto" => Ok(Self::LiveMtproto),
            other => Err(format!(
                "unsupported --proto '{other}' (expected socks5, socks5-live, mtproto, mtproto-faketls, mtproto-live, live-socks5, live-mtproto)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Socks5Live => "socks5-live",
            Self::Mtproto => "mtproto",
            Self::MtprotoFakeTls => "mtproto-faketls",
            Self::MtprotoLive => "mtproto-live",
            Self::LiveSocks5 => "live-socks5",
            Self::LiveMtproto => "live-mtproto",
        }
    }

    #[inline]
    pub fn is_socks5(self) -> bool {
        matches!(self, Self::Socks5 | Self::Socks5Live | Self::LiveSocks5)
    }

    #[inline]
    pub fn is_live_telegram(self) -> bool {
        matches!(
            self,
            Self::Socks5Live | Self::MtprotoLive | Self::LiveSocks5 | Self::LiveMtproto
        )
    }

    #[inline]
    pub fn is_live_session(self) -> bool {
        matches!(self, Self::LiveSocks5 | Self::LiveMtproto)
    }
}

#[derive(Debug, Clone)]
pub struct ExternalEngineOptions {
    pub proto: ExternalProto,
    pub secret: Option<String>,
    pub socks_auth: Option<(String, String)>,
    pub label: Option<String>,
    pub listen_port: Option<u16>,
    pub engine_config_json: Option<String>,
}

impl Default for ExternalEngineOptions {
    fn default() -> Self {
        Self {
            proto: ExternalProto::Socks5,
            secret: None,
            socks_auth: None,
            label: None,
            listen_port: None,
            engine_config_json: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalEngineTarget {
    MirrlySo(PathBuf),
    Preset {
        kind: String,
        path: PathBuf,
    },
    Command(String),
    Attach {
        addr: SocketAddr,
        pid: Option<u32>,
        proc_name: Option<String>,
    },
}

/// Parses an external target specification such as `mirrly-so:<path>`,
/// `tg-ws-proxy:<path>`, `mtg:<path>`, `telemt:<path>`, `cmd:<template>`,
/// or `attach:<host:port>[@<pid>|@proc:<name>]`.
pub fn parse_external_target(spec: &str) -> Result<ExternalEngineTarget, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty external engine target".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("mirrly-so:") {
        return Ok(ExternalEngineTarget::MirrlySo(PathBuf::from(rest.trim())));
    }
    if let Some(rest) = trimmed.strip_prefix("cmd:") {
        let cmd = rest.trim();
        if cmd.is_empty() {
            return Err("empty cmd: template".to_string());
        }
        return Ok(ExternalEngineTarget::Command(cmd.to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix("attach:") {
        return parse_attach_spec(rest.trim());
    }
    for (prefix, kind) in [
        ("tg-ws-proxy-rs:", "tg-ws-proxy"),
        ("tg-ws-proxy:", "tg-ws-proxy"),
        ("mtg:", "mtg"),
        ("telemt:", "telemt"),
        ("custom:", "custom"),
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return Ok(ExternalEngineTarget::Preset {
                kind: kind.to_string(),
                path: PathBuf::from(rest.trim()),
            });
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".so") || lower.ends_with(".dll") || lower.ends_with(".dylib") {
        return Ok(ExternalEngineTarget::MirrlySo(PathBuf::from(trimmed)));
    }
    if trimmed.contains('@')
        || trimmed
            .parse::<SocketAddr>()
            .is_ok()
    {
        return parse_attach_spec(trimmed);
    }

    Ok(ExternalEngineTarget::Preset {
        kind: "custom".to_string(),
        path: PathBuf::from(trimmed),
    })
}

fn parse_attach_spec(raw: &str) -> Result<ExternalEngineTarget, String> {
    if let Some((addr_part, pid_part)) = raw.split_once('@') {
        let addr: SocketAddr = addr_part
            .trim()
            .parse()
            .map_err(|e| format!("invalid attach address '{addr_part}': {e}"))?;
        let pid_str = pid_part.trim();
        if let Some(pname) = pid_str.strip_prefix("proc:") {
            return Ok(ExternalEngineTarget::Attach {
                addr,
                pid: None,
                proc_name: Some(pname.trim().to_string()),
            });
        }
        let pid: u32 = pid_str
            .parse()
            .map_err(|e| format!("invalid attach PID '{pid_str}': {e}"))?;
        return Ok(ExternalEngineTarget::Attach {
            addr,
            pid: Some(pid),
            proc_name: None,
        });
    }
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid attach address '{raw}': {e}"))?;
    Ok(ExternalEngineTarget::Attach {
        addr,
        pid: None,
        proc_name: None,
    })
}

/// Splits a shell-like command template while preserving single- and double-quoted arguments.
pub fn split_command_line(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            '\\' if in_double => {
                if let Some(&next) = chars.peek() {
                    if next == '"' || next == '\\' {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push(c);
                    }
                } else {
                    cur.push(c);
                }
                has_token = true;
            }
            ch if ch.is_whitespace() && !in_single && !in_double => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            ch => {
                cur.push(ch);
                has_token = true;
            }
        }
    }

    if in_single || in_double {
        return Err("unterminated quote in command template".to_string());
    }
    if has_token {
        out.push(cur);
    }
    if out.is_empty() {
        return Err("empty command after parsing".to_string());
    }
    Ok(out)
}

unsafe fn apply_json_overrides_to_loaded_so(lib: &DynamicLibrary, raw_json: &str) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return;
    };
    if let Some(p) = lib.get_raw_sym("ApplyEngineSettingsJson") {
        let f: unsafe extern "C" fn(*const c_char) -> c_int = std::mem::transmute(p);
        if let Ok(cs) = CString::new(raw_json) {
            let _ = f(cs.as_ptr());
        }
        return;
    }
    let Some(obj) = val.as_object() else {
        return;
    };
    type FnSetInt = unsafe extern "C" fn(c_int);
    let as_bool_int = |key: &str| -> Option<c_int> {
        let v = obj.get(key)?;
        if let Some(b) = v.as_bool() {
            Some(i32::from(b))
        } else if let Some(n) = v.as_i64() {
            Some(i32::from(n != 0))
        } else if let Some(s) = v.as_str() {
            match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "on" => Some(1),
                "0" | "false" | "off" => Some(0),
                _ => None,
            }
        } else {
            None
        }
    };
    let as_int = |key: &str| -> Option<c_int> {
        let v = obj.get(key)?;
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            .map(|n| n as c_int)
    };
    if let Some(m) = as_int("autopilot_mode") {
        if let Some(p) = lib.get_raw_sym("SetAutoPilotEnabled") {
            let f: FnSetInt = std::mem::transmute(p);
            f(m);
        }
    }
    for (key, sym) in [
        ("tls_enabled", "SetTlsEnabled"),
        ("flowseal_per_dc_enabled", "SetFlowsealPerDcEnabled"),
        ("tls_split_all_domains", "SetTlsSplitAllDomainsEnabled"),
        ("ws_http_fallback", "SetWsHttpFallbackEnabled"),
        ("tls_record_padding", "SetTlsRecordPaddingEnabled"),
        ("tls_client_hello_split", "SetTlsClientHelloSplitEnabled"),
        ("socks5_optimistic", "SetSocks5Optimistic"),
        ("tcp_nodelay", "SetTcpNoDelay"),
        ("dial_throttling", "SetDialThrottlingEnabled"),
        ("media_cdn_stripe", "SetMediaCdnStripeEnabled"),
        ("socks5_safe_media_handshake", "SetSocks5SafeMediaHandshakeEnabled"),
        ("cf_h2_media", "SetCfH2Media"),
        ("cellular_network", "SetCellularNetwork"),
    ] {
        if let Some(v) = as_bool_int(key) {
            if let Some(p) = lib.get_raw_sym(sym) {
                let f: FnSetInt = std::mem::transmute(p);
                f(v);
            }
        }
    }
    for (key, sym) in [
        ("worker_threads", "SetRuntimeWorkerThreads"),
        ("socks5_uplink_mode", "SetSocks5UplinkMode"),
        ("media_gateway_mode", "SetMediaGatewayMode"),
        ("battery_qos_level", "SetBatteryQoSLevel"),
        ("tcp_mss", "SetTcpMss"),
        ("zombie_pool_max_age_secs", "SetZombiePoolMaxAgeSecs"),
        ("mtproto_pool_size", "SetPoolSize"),
        ("pool_size", "SetPoolSize"),
        ("proxy_protocol", "SetProxyProtocol"),
    ] {
        if let Some(v) = as_int(key) {
            if let Some(p) = lib.get_raw_sym(sym) {
                let f: FnSetInt = std::mem::transmute(p);
                f(v);
            }
        }
    }
    type FnSetStr = unsafe extern "C" fn(*const c_char);
    for (key, sym) in [
        ("doh_mode", "SetDohMode"),
        ("tls_fingerprint", "SetTlsFingerprintProfile"),
    ] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            if let Ok(cs) = CString::new(s.trim()) {
                if let Some(p) = lib.get_raw_sym(sym) {
                    let f: FnSetStr = std::mem::transmute(p);
                    f(cs.as_ptr());
                }
            }
        }
    }
}

unsafe fn query_loaded_so_json_sym(lib: &DynamicLibrary, sym: &str) -> serde_json::Value {
    type FnGetStr = unsafe extern "C" fn() -> *mut c_char;
    type FnFreeStr = unsafe extern "C" fn(*mut c_char);
    let Some(p) = lib.get_raw_sym(sym) else {
        return serde_json::Value::Null;
    };
    let get_fn: FnGetStr = std::mem::transmute(p);
    let ptr = get_fn();
    if ptr.is_null() {
        return serde_json::Value::Null;
    }
    let text = std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
    if let Some(fp) = lib.get_raw_sym("FreeString").or_else(|| lib.get_raw_sym("FreeEngineString")) {
        let free_fn: FnFreeStr = std::mem::transmute(fp);
        free_fn(ptr);
    }
    serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
}

/// Runs a compiled `mirrlyengine` shared library in an isolated helper server process,
/// printing `MIRRLY_SERVE_READY <port>` once bound so the parent benchmark measures solely
/// this child OS PID.
pub fn run_mirrly_so_server(
    so_path: &Path,
    proto: ExternalProto,
    port: u16,
    secret: Option<&str>,
    dc_ips: Option<&str>,
    engine_config_json: Option<&str>,
) -> Result<(), String> {
    if !so_path.is_file() {
        return Err(format!("library not found: {}", so_path.display()));
    }
    let lib = DynamicLibrary::open(so_path)?;

    type FnStartProxy =
        unsafe extern "C" fn(*const c_char, c_int, *const c_char, *const c_char, c_int) -> c_int;
    type FnStartSocks5Proxy = unsafe extern "C" fn(*const c_char, c_int, c_int) -> c_int;
    type FnGetPort = unsafe extern "C" fn() -> c_int;
    type FnSetInt = unsafe extern "C" fn(c_int);
    type FnSetTwoInts = unsafe extern "C" fn(c_int, c_int);
    type FnSetCfg = unsafe extern "C" fn(c_int, *const c_char);
    type FnSetTelemetry = unsafe extern "C" fn(c_int, c_int, c_int, c_int, c_int);

    unsafe {
        if let Some(raw_cfg) = engine_config_json {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_cfg) {
                if let Some(wt) = val
                    .get("worker_threads")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                {
                    if let Some(p) = lib.get_raw_sym("SetRuntimeWorkerThreads") {
                        let f: unsafe extern "C" fn(c_int) -> c_int = std::mem::transmute(p);
                        let _ = f(wt as c_int);
                    }
                }
            }
        }
        if let Some(p) = lib.get_raw_sym("SetScreenState") {
            let f: FnSetTwoInts = std::mem::transmute(p);
            f(1, 0);
        }
        if let Some(p) = lib.get_raw_sym("SetDevicePowerTelemetry") {
            let f: FnSetTelemetry = std::mem::transmute(p);
            f(0, 310, 350, 0, 0);
        }
        if let Some(p) = lib.get_raw_sym("SetBatteryQoSLevel") {
            let f: FnSetInt = std::mem::transmute(p);
            f(0);
        }
        if let Some(p) = lib.get_raw_sym("SetCfProxyCacheDir") {
            let f: unsafe extern "C" fn(*const c_char) = std::mem::transmute(p);
            if let Ok(c_dir) = CString::new(std::env::temp_dir().to_string_lossy().as_ref()) {
                f(c_dir.as_ptr());
            }
        }

        let host = CString::new("127.0.0.1").unwrap();
        let empty = CString::new("").unwrap();

        let bound_port = match proto {
            ExternalProto::Socks5 | ExternalProto::Socks5Live | ExternalProto::LiveSocks5 => {
                let is_live = matches!(proto, ExternalProto::Socks5Live | ExternalProto::LiveSocks5);
                let enable_cf = i32::from(is_live);
                if let Some(p) = lib.get_raw_sym("SetCfProxyConfig") {
                    let f: FnSetCfg = std::mem::transmute(p);
                    f(enable_cf, empty.as_ptr());
                }
                if is_live {
                    if let Some(p) = lib.get_raw_sym("SetFlowsealPerDcEnabled") {
                        let f: FnSetInt = std::mem::transmute(p);
                        f(1);
                    }
                    if let Some(p) = lib.get_raw_sym("SetTlsEnabled") {
                        let f: FnSetInt = std::mem::transmute(p);
                        f(1);
                    }
                }
                if let Some(raw_cfg) = engine_config_json {
                    if !raw_cfg.trim().is_empty() {
                        apply_json_overrides_to_loaded_so(&lib, raw_cfg);
                    }
                }
                let raw_start = lib
                    .get_raw_sym("StartSocks5Proxy")
                    .ok_or_else(|| "missing StartSocks5Proxy".to_string())?;
                let start: FnStartSocks5Proxy = std::mem::transmute(raw_start);
                let rc = start(host.as_ptr(), port as c_int, 0);
                if rc != 0 {
                    return Err(format!("StartSocks5Proxy failed with rc={rc}"));
                }
                let raw_port = lib
                    .get_raw_sym("GetSocks5ListenPort")
                    .ok_or_else(|| "missing GetSocks5ListenPort".to_string())?;
                let gp: FnGetPort = std::mem::transmute(raw_port);
                gp()
            }
            ExternalProto::MtprotoLive | ExternalProto::LiveMtproto => {
                let sec_str = secret.unwrap_or(DEFAULT_PLAIN_SECRET);
                let (_raw_hex, domain_opt) = crate::config::parse_proxy_secret_input(sec_str)
                    .ok_or_else(|| format!("invalid MTProto secret '{sec_str}'"))?;
                let has_listen_port = lib.get_raw_sym("GetMtprotoListenPort").is_some();

                if has_listen_port {
                    if let Some(p) = lib.get_raw_sym("SetCfProxyConfig") {
                        let f: FnSetCfg = std::mem::transmute(p);
                        f(1, empty.as_ptr());
                    }
                    if let Some(p) = lib.get_raw_sym("SetFlowsealPerDcEnabled") {
                        let f: FnSetInt = std::mem::transmute(p);
                        f(1);
                    }
                    if let Some(p) = lib.get_raw_sym("SetTlsEnabled") {
                        let f: FnSetInt = std::mem::transmute(p);
                        f(1);
                    }
                    if let Some(raw_cfg) = engine_config_json {
                        if !raw_cfg.trim().is_empty() {
                            apply_json_overrides_to_loaded_so(&lib, raw_cfg);
                        }
                    }
                    let c_sec = CString::new(sec_str).map_err(|_| "invalid secret string")?;
                    let c_dc = CString::new(dc_ips.unwrap_or("")).map_err(|_| "invalid dc_ips")?;
                    let raw_start = lib
                        .get_raw_sym("StartProxy")
                        .ok_or_else(|| "missing StartProxy".to_string())?;
                    let start: FnStartProxy = std::mem::transmute(raw_start);
                    let rc = start(host.as_ptr(), port as c_int, c_dc.as_ptr(), c_sec.as_ptr(), 0);
                    if rc != 0 {
                        return Err(format!("StartProxy failed with rc={rc}"));
                    }
                    if let Some(p) = lib.get_raw_sym("WarmupWsPool") {
                        let f: unsafe extern "C" fn() = std::mem::transmute(p);
                        f();
                    }
                    let raw_port = lib
                        .get_raw_sym("GetMtprotoListenPort")
                        .ok_or_else(|| "missing GetMtprotoListenPort".to_string())?;
                    let gp: FnGetPort = std::mem::transmute(raw_port);
                    gp()
                } else {
                    let bind_port = if port == 0 {
                        pick_ephemeral_port()?
                    } else {
                        port
                    };
                    if let Some(p) = lib.get_raw_sym("SetFakeTlsDomain") {
                        let f: unsafe extern "C" fn(*const c_char) = std::mem::transmute(p);
                        let dom = domain_opt.as_deref().unwrap_or("");
                        let c_dom = CString::new(dom).map_err(|_| "invalid FakeTLS domain")?;
                        f(c_dom.as_ptr());
                    } else if domain_opt.is_some() {
                        return Err("external C-FFI engine does not support ee FakeTLS secrets (missing SetFakeTlsDomain); use a dd secret".to_string());
                    }
                    if let Some(raw_cfg) = engine_config_json {
                        if !raw_cfg.trim().is_empty() {
                            apply_json_overrides_to_loaded_so(&lib, raw_cfg);
                        }
                    }
                    let eff_dc_ips = dc_ips
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(DEFAULT_EXT_DC_IPS);
                    let c_raw = CString::new(_raw_hex.as_str())
                        .map_err(|_| "invalid raw hex secret string")?;
                    let c_dc = CString::new(eff_dc_ips).map_err(|_| "invalid dc_ips")?;
                    let raw_start = lib
                        .get_raw_sym("StartProxy")
                        .ok_or_else(|| "missing StartProxy".to_string())?;
                    let start: FnStartProxy = std::mem::transmute(raw_start);
                    let rc = start(
                        host.as_ptr(),
                        bind_port as c_int,
                        c_dc.as_ptr(),
                        c_raw.as_ptr(),
                        0,
                    );
                    if rc != 0 {
                        return Err(format!("external StartProxy failed with rc={rc}"));
                    }
                    let target_addr: SocketAddr = format!("127.0.0.1:{bind_port}").parse().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut ready = false;
                    while Instant::now() < deadline {
                        if TcpStream::connect_timeout(&target_addr, Duration::from_millis(60)).is_ok()
                        {
                            ready = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    if !ready {
                        return Err(format!(
                            "timed out waiting for external C-FFI proxy on {target_addr}"
                        ));
                    }
                    bind_port as c_int
                }
            }
            ExternalProto::Mtproto | ExternalProto::MtprotoFakeTls => {
                return Err(
                    "mirrly-so StartProxy disallows direct TCP DC fallback by design; test mirrlyengine offline with --proto socks5 or online with --proto mtproto-live".to_string()
                );
            }
        };

        if bound_port <= 0 {
            return Err(format!("invalid bound port returned: {bound_port}"));
        }
        println!("MIRRLY_SERVE_READY {bound_port}");
        let _ = std::io::stdout().flush();
    }

    // Stay parked until parent requests a snapshot, sends quit, or closes stdin.
    let mut stdin_reader = BufReader::new(std::io::stdin());
    let mut line = String::new();
    while let Ok(n) = stdin_reader.read_line(&mut line) {
        if n == 0 {
            break;
        }
        let cmd = line.trim();
        if cmd.eq_ignore_ascii_case("snapshot") {
            unsafe {
                let settings = query_loaded_so_json_sym(&lib, "GetEngineSettingsJson");
                let autopilot = query_loaded_so_json_sym(&lib, "GetAutoCalibrationStatusJson");
                let stats = query_loaded_so_json_sym(&lib, "GetStatsJson");
                let snap = serde_json::json!({
                    "settings": settings,
                    "autopilot": autopilot,
                    "stats": stats,
                });
                println!("MIRRLY_SERVE_SNAPSHOT {}", snap);
                let _ = std::io::stdout().flush();
            }
        } else if cmd.eq_ignore_ascii_case("quit") {
            break;
        }
        line.clear();
    }
    unsafe {
        if let Some(p) = lib.get_raw_sym("StopProxy") {
            let stop: extern "C" fn() -> c_int = std::mem::transmute(p);
            let _ = stop();
        }
    }
    Ok(())
}

fn attach_parent_death_signal(cmd: &mut Command) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = cmd;
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RunningTarget {
    addr: SocketAddr,
    pid: Option<u32>,
    artifact_path: String,
    sha256: String,
    stdout_reader: Option<BufReader<std::process::ChildStdout>>,
    _guard: Option<ChildGuard>,
}

fn capture_running_target_snapshot(
    running: &mut RunningTarget,
) -> (Option<serde_json::Value>, Option<serde_json::Value>) {
    let Some(mut reader) = running.stdout_reader.take() else {
        return (None, None);
    };
    let Some(ref mut guard) = running._guard else {
        return (None, None);
    };
    let Some(ref mut stdin) = guard.child.stdin else {
        return (None, None);
    };
    if stdin.write_all(b"snapshot\n").is_err() || stdin.flush().is_err() {
        return (None, None);
    }
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if let Some(rest) = line.trim().strip_prefix("MIRRLY_SERVE_SNAPSHOT ") {
                let _ = tx.try_send(rest.to_string());
                break;
            }
            line.clear();
        }
    });
    let Ok(raw) = rx.recv_timeout(Duration::from_millis(500)) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (None, None);
    };
    let settings = val.get("settings").filter(|v| !v.is_null()).cloned();
    let autopilot = val.get("autopilot").filter(|v| !v.is_null()).cloned();
    (settings, autopilot)
}

fn pick_ephemeral_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind ephemeral port: {e}"))?;
    Ok(l.local_addr().map_err(|e| format!("local_addr: {e}"))?.port())
}

fn resolve_secret_parts(
    proto: ExternalProto,
    secret_opt: Option<&str>,
) -> Result<(String, [u8; 16], String), String> {
    let default_sec = match proto {
        ExternalProto::MtprotoFakeTls => DEFAULT_FAKETLS_SECRET,
        _ => DEFAULT_PLAIN_SECRET,
    };
    let full = secret_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sec)
        .to_string();

    let (raw_hex, domain_opt) = crate::config::parse_proxy_secret_input(&full)
        .ok_or_else(|| format!("invalid MTProto proxy secret '{full}'"))?;
    let bytes = hex::decode(&raw_hex).map_err(|e| format!("decode secret hex: {e}"))?;
    if bytes.len() != 16 {
        return Err(format!("expected 16-byte MTProto secret, got {}", bytes.len()));
    }
    let mut secret_16 = [0u8; 16];
    secret_16.copy_from_slice(&bytes);
    let domain = domain_opt.unwrap_or_else(|| "google.com".to_string());
    Ok((full, secret_16, domain))
}

fn wait_for_tcp_ready(addr: SocketAddr, child: &mut Child, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let mut err_txt = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut err_txt);
            }
            return Err(format!(
                "engine process exited prematurely ({status}): {}",
                err_txt.trim()
            ));
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(format!("timed out waiting for engine to listen on {addr}"))
}

fn start_target(
    target: &ExternalEngineTarget,
    proto: ExternalProto,
    secret_full: &str,
    raw_secret_hex: &str,
    domain: &str,
    upstream_addr: Option<SocketAddr>,
    engine_config_json: Option<&str>,
) -> Result<RunningTarget, String> {
    match target {
        ExternalEngineTarget::MirrlySo(so_path) => {
            if !so_path.is_file() {
                return Err(format!("shared library not found: {}", so_path.display()));
            }
            let sha256 = file_sha256_hex(so_path)?;
            let exe = std::env::current_exe()
                .map_err(|e| format!("resolve mirrlybench path: {e}"))?;
            let mut cmd = Command::new(exe);
            cmd.arg("--serve-mirrly-so")
                .arg(so_path)
                .arg("--proto")
                .arg(proto.as_str())
                .arg("--serve-port")
                .arg("0")
                .arg("--secret")
                .arg(secret_full);
            if let Some(raw_cfg) = engine_config_json {
                if !raw_cfg.trim().is_empty() {
                    cmd.arg("--engine-config-json").arg(raw_cfg);
                }
            }
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            attach_parent_death_signal(&mut cmd);

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn mirrly-so helper: {e}"))?;
            let pid = Some(child.id());

            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "missing stdout pipe".to_string())?;
            let mut reader = BufReader::new(stdout);
            let wait_deadline = Instant::now() + Duration::from_secs(12);
            let mut bound_port: Option<u16> = None;
            let mut seen_lines = Vec::new();
            while Instant::now() < wait_deadline {
                let mut line = String::new();
                let n = reader
                    .read_line(&mut line)
                    .map_err(|e| format!("read helper readiness: {e}"))?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                if let Some(p) = trimmed
                    .strip_prefix("MIRRLY_SERVE_READY ")
                    .and_then(|rest| rest.trim().parse::<u16>().ok())
                {
                    bound_port = Some(p);
                    break;
                }
                if !trimmed.is_empty() && seen_lines.len() < 8 {
                    seen_lines.push(trimmed.to_string());
                }
            }
            let bound_port = match bound_port {
                Some(p) => p,
                None => {
                    let _ = child.kill();
                    let mut err_txt = String::new();
                    if let Some(mut se) = child.stderr.take() {
                        let _ = se.read_to_string(&mut err_txt);
                    }
                    let _ = child.wait();
                    let detail = err_txt.trim();
                    return Err(if detail.is_empty() && !seen_lines.is_empty() {
                        format!("unexpected helper output: {}", seen_lines.join(" | "))
                    } else if detail.is_empty() {
                        "mirrly-so helper exited or timed out before ready".to_string()
                    } else {
                        format!("mirrly-so helper failed: {detail}")
                    });
                }
            };

            let addr: SocketAddr = format!("127.0.0.1:{bound_port}").parse().unwrap();
            Ok(RunningTarget {
                addr,
                pid,
                artifact_path: so_path.to_string_lossy().into_owned(),
                sha256,
                stdout_reader: Some(reader),
                _guard: Some(ChildGuard { child }),
            })
        }
        ExternalEngineTarget::Preset { kind, path } => {
            if !path.is_file() {
                return Err(format!("engine binary not found: {}", path.display()));
            }
            let sha256 = file_sha256_hex(path)?;
            let port = pick_ephemeral_port()?;
            let mut cmd = Command::new(path);
            match kind.as_str() {
                "tg-ws-proxy" => {
                    cmd.arg("--host")
                        .arg("127.0.0.1")
                        .arg("--port")
                        .arg(port.to_string())
                        .arg("--secret")
                        .arg(raw_secret_hex);
                    if let Some(up) = upstream_addr {
                        cmd.arg("--dc-ip").arg(format!("2={up}"));
                    }
                }
                "mtg" => {
                    cmd.arg("simple-run")
                        .arg(format!("127.0.0.1:{port}"))
                        .arg(secret_full);
                }
                "telemt" => {
                    cmd.arg("--listen")
                        .arg(format!("127.0.0.1:{port}"))
                        .arg("--secret")
                        .arg(secret_full);
                }
                _ => {
                    cmd.arg("--host")
                        .arg("127.0.0.1")
                        .arg("--port")
                        .arg(port.to_string());
                }
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            attach_parent_death_signal(&mut cmd);
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn {} failed: {e}", path.display()))?;
            let pid = Some(child.id());
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            if let Err(e) = wait_for_tcp_ready(addr, &mut child, Duration::from_secs(6)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
            Ok(RunningTarget {
                addr,
                pid,
                artifact_path: path.to_string_lossy().into_owned(),
                sha256,
                stdout_reader: None,
                _guard: Some(ChildGuard { child }),
            })
        }
        ExternalEngineTarget::Command(template) => {
            let port = pick_ephemeral_port()?;
            let up_port_str = upstream_addr.map(|u| u.port().to_string()).unwrap_or_default();
            let up_addr_str = upstream_addr.map(|u| u.to_string()).unwrap_or_default();
            let expanded = template
                .replace("{host}", "127.0.0.1")
                .replace("{port}", &port.to_string())
                .replace("{secret}", secret_full)
                .replace("{raw_secret}", raw_secret_hex)
                .replace("{domain}", domain)
                .replace("{upstream_port}", &up_port_str)
                .replace("{upstream_addr}", &up_addr_str);
            let tokens = split_command_line(&expanded)?;
            let bin = Path::new(&tokens[0]);
            let sha256 = if bin.is_file() {
                file_sha256_hex(bin).unwrap_or_default()
            } else {
                String::new()
            };
            let mut cmd = Command::new(&tokens[0]);
            cmd.args(&tokens[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            attach_parent_death_signal(&mut cmd);
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn command '{}': {e}", tokens[0]))?;
            let pid = Some(child.id());
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            if let Err(e) = wait_for_tcp_ready(addr, &mut child, Duration::from_secs(6)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
            Ok(RunningTarget {
                addr,
                pid,
                artifact_path: tokens[0].clone(),
                sha256,
                stdout_reader: None,
                _guard: Some(ChildGuard { child }),
            })
        }
        ExternalEngineTarget::Attach {
            addr,
            pid,
            proc_name,
        } => {
            let resolved_pid = pid.or_else(|| proc_name.as_deref().and_then(resolve_pid_by_name));
            if let Some(p) = resolved_pid {
                if capture_pid_resources(p).is_none() {
                    return Err(format!("attached PID {p} is not readable"));
                }
            }
            TcpStream::connect_timeout(addr, Duration::from_secs(2))
                .map_err(|e| format!("cannot connect to attached proxy {addr}: {e}"))?;
            Ok(RunningTarget {
                addr: *addr,
                pid: resolved_pid,
                artifact_path: format!(
                    "attach:{}{}",
                    addr,
                    resolved_pid
                        .map(|p| format!("@pid={p}"))
                        .unwrap_or_default()
                ),
                sha256: String::new(),
                stdout_reader: None,
                _guard: None,
            })
        }
    }
}

fn preflight_socks5_ready(
    proxy_addr: SocketAddr,
    auth: Option<&(String, String)>,
) -> Result<(), String> {
    let mut tcp = TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(800))
        .map_err(|e| format!("SOCKS5 preflight connect {proxy_addr} failed: {e}"))?;
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_millis(800))).ok();
    tcp.set_write_timeout(Some(Duration::from_millis(800))).ok();
    let greet: &[u8] = if auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    tcp.write_all(greet).map_err(|_| {
        format!("proxy on {proxy_addr} closed SOCKS5 greeting (it may be running in MTProto mode)")
    })?;
    let mut rep = [0u8; 2];
    tcp.read_exact(&mut rep).map_err(|_| {
        format!("proxy on {proxy_addr} did not respond to SOCKS5 greeting (it may be running in MTProto mode)")
    })?;
    if rep[0] != 0x05 {
        return Err(format!(
            "proxy on {proxy_addr} did not respond to SOCKS5 greeting (got 0x{:02x})",
            rep[0]
        ));
    }
    Ok(())
}

fn socks5_connect_with_auth(
    proxy_addr: SocketAddr,
    target: SocketAddr,
    auth: Option<&(String, String)>,
) -> Result<TcpStream, String> {
    let Some((user, pass)) = auth else {
        if proxy_addr.ip().is_loopback() {
            return socks5_connect_local(proxy_addr.port(), target);
        }
        let mut tcp =
            TcpStream::connect(proxy_addr).map_err(|e| format!("connect socks5: {e}"))?;
        tcp.set_nodelay(true).ok();
        tcp.set_read_timeout(Some(Duration::from_millis(1500))).ok();
        tcp.set_write_timeout(Some(Duration::from_millis(1500))).ok();
        tcp.write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("socks5 greet: {e}"))?;
        let mut rep = [0u8; 2];
        tcp.read_exact(&mut rep)
            .map_err(|e| format!("socks5 method reply: {e}"))?;
        if rep != [0x05, 0x00] {
            return Err(format!("unexpected socks5 method reply: {rep:?}"));
        }
        send_socks5_connect(&mut tcp, target)?;
        tcp.set_read_timeout(Some(Duration::from_secs(4))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(4))).ok();
        return Ok(tcp);
    };

    let mut tcp = TcpStream::connect(proxy_addr).map_err(|e| format!("connect socks5: {e}"))?;
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_millis(1500))).ok();
    tcp.set_write_timeout(Some(Duration::from_millis(1500))).ok();
    tcp.write_all(&[0x05, 0x02, 0x00, 0x02])
        .map_err(|e| format!("socks5 auth greet: {e}"))?;
    let mut m_rep = [0u8; 2];
    tcp.read_exact(&mut m_rep)
        .map_err(|e| format!("socks5 auth method reply: {e}"))?;
    if m_rep[0] != 0x05 {
        return Err(format!("invalid socks5 version: {}", m_rep[0]));
    }
    if m_rep[1] == 0x02 {
        let u = user.as_bytes();
        let p = pass.as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err("SOCKS5 username/password exceeds 255 bytes".to_string());
        }
        let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
        auth_pkt.push(0x01);
        auth_pkt.push(u.len() as u8);
        auth_pkt.extend_from_slice(u);
        auth_pkt.push(p.len() as u8);
        auth_pkt.extend_from_slice(p);
        tcp.write_all(&auth_pkt)
            .map_err(|e| format!("socks5 user/pass send: {e}"))?;
        let mut a_rep = [0u8; 2];
        tcp.read_exact(&mut a_rep)
            .map_err(|e| format!("socks5 user/pass reply: {e}"))?;
        if a_rep[1] != 0x00 {
            return Err(format!("socks5 auth rejected code {}", a_rep[1]));
        }
    } else if m_rep[1] != 0x00 {
        return Err(format!("socks5 unsupported auth method {}", m_rep[1]));
    }
    send_socks5_connect(&mut tcp, target)?;
    tcp.set_read_timeout(Some(Duration::from_secs(4))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(4))).ok();
    Ok(tcp)
}

fn send_socks5_connect(tcp: &mut TcpStream, target: SocketAddr) -> Result<(), String> {
    let ip_octets = match target.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(_) => return Err("ipv6 upstream unsupported in harness".to_string()),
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
        .map_err(|e| format!("socks5 connect req: {e}"))?;
    let mut rep = [0u8; 10];
    tcp.read_exact(&mut rep)
        .map_err(|e| format!("socks5 connect rep: {e}"))?;
    if rep[1] != 0x00 {
        return Err(format!("socks5 connect failed code {}", rep[1]));
    }
    Ok(())
}

/// Constructs a Telegram MTProxy FakeTLS ClientHello stamped with HMAC-SHA256 + timestamp.
pub fn build_fake_tls_client_hello(
    secret_16: &[u8; 16],
    domain: &str,
    now_secs: u64,
) -> (Vec<u8>, [u8; 32], [u8; 32]) {
    let mut rng = rand::thread_rng();
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);

    let dom_bytes = domain.as_bytes();
    // ServerName extension: type(2) + ext_len(2) + list_len(2) + name_type(1) + name_len(2) + domain
    let sni_ext_len = 5 + dom_bytes.len();
    let mut exts = Vec::with_capacity(4 + sni_ext_len + 16);
    // SNI (0x0000)
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&((dom_bytes.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(dom_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(dom_bytes);
    // supported_versions (0x002b): TLS 1.3 + TLS 1.2
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    let mut body = Vec::with_capacity(128 + exts.len());
    body.push(0x01); // HandshakeType::ClientHello
    body.extend_from_slice(&[0x00, 0x00, 0x00]); // placeholder 24-bit handshake length
    body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    let random_body_offset = body.len();
    body.extend_from_slice(&[0u8; 32]); // zeroed client_random for HMAC calculation
    body.push(0x20);
    body.extend_from_slice(&session_id);
    // cipher_suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x03]);
    // compression_methods: null
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = (body.len() - 4) as u32;
    body[1] = ((hs_len >> 16) & 0xff) as u8;
    body[2] = ((hs_len >> 8) & 0xff) as u8;
    body[3] = (hs_len & 0xff) as u8;

    let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + body.len());
    record.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);

    let mut mac = HmacSha256::new_from_slice(secret_16).expect("16-byte HMAC key");
    mac.update(&record);
    let digest = mac.finalize().into_bytes();

    let ts_le = (now_secs as u32).to_le_bytes();
    let mut client_random = [0u8; 32];
    client_random[..28].copy_from_slice(&digest[..28]);
    for i in 0..4 {
        client_random[28 + i] = digest[28 + i] ^ ts_le[i];
    }
    let rec_random_off = TLS_RECORD_HEADER_LEN + random_body_offset;
    record[rec_random_off..rec_random_off + 32].copy_from_slice(&client_random);

    (record, client_random, session_id)
}

fn read_tls_record(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("read TLS header: {e}"))?;
    let ct = hdr[0];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_RECORD_PAYLOAD + 2048 {
        return Err(format!("TLS record too large: {len}"));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("read TLS payload: {e}"))?;
    Ok((ct, payload))
}

fn client_faketls_handshake(
    stream: &mut TcpStream,
    secret_16: &[u8; 16],
    domain: &str,
) -> Result<(), String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (hello, _, _) = build_fake_tls_client_hello(secret_16, domain, now_secs);
    stream
        .write_all(&hello)
        .map_err(|e| format!("write FakeTLS ClientHello: {e}"))?;

    let mut saw_server_hello = false;
    for _ in 0..8 {
        let (ct, _) = read_tls_record(stream)?;
        match ct {
            CONTENT_TYPE_HANDSHAKE => saw_server_hello = true,
            CONTENT_TYPE_CHANGE_CIPHER_SPEC => {}
            CONTENT_TYPE_APPLICATION_DATA => {
                if saw_server_hello {
                    return Ok(());
                }
            }
            CONTENT_TYPE_ALERT => return Err("FakeTLS server returned TLS alert".to_string()),
            other => return Err(format!("unexpected TLS record type 0x{other:02x}")),
        }
    }
    Err("FakeTLS handshake did not complete within 8 records".to_string())
}

/// Builds a client Obfuscated2 64-byte handshake targeting Intermediate (`0xEEEEEEEE`)
/// and `dc_id`, returning `(init_wire, client_encryptor, client_decryptor)`.
pub fn build_obfuscated2_init(
    dc_id: i16,
    secret_16: Option<&[u8; 16]>,
) -> ([u8; 64], TrackedStream, TrackedStream) {
    let mut rng = rand::thread_rng();
    let mut init = [0u8; 64];
    loop {
        rng.fill_bytes(&mut init);
        if init[0] == 0xEF {
            continue;
        }
        let s = &init[..4];
        if s == b"HEAD"
            || s == b"POST"
            || s == b"GET "
            || s == [0xee, 0xee, 0xee, 0xee]
            || s == [0xdd, 0xdd, 0xdd, 0xdd]
        {
            continue;
        }
        if init[0] == 0x16 && init[1] == 0x03 && init[2] == 0x01 && init[3] == 0x02 {
            continue;
        }
        if init[4] == 0 && init[5] == 0 && init[6] == 0 && init[7] == 0 {
            continue;
        }
        break;
    }

    init[56..60].copy_from_slice(&0xEEEE_EEEEu32.to_le_bytes());
    init[60..62].copy_from_slice(&dc_id.to_le_bytes());

    let enc_iv = &init[40..56];
    let mut enc = if let Some(sec) = secret_16 {
        let mut h = Sha256::new();
        h.update(&init[8..40]);
        h.update(sec);
        new_aes_ctr(&h.finalize(), enc_iv)
    } else {
        new_aes_ctr(&init[8..40], enc_iv)
    };

    let mut dec_rev = [0u8; 48];
    for i in 0..48 {
        dec_rev[i] = init[8 + 47 - i];
    }
    let dec = if let Some(sec) = secret_16 {
        let mut h = Sha256::new();
        h.update(&dec_rev[..32]);
        h.update(sec);
        new_aes_ctr(&h.finalize(), &dec_rev[32..])
    } else {
        new_aes_ctr(&dec_rev[..32], &dec_rev[32..])
    };

    let mut enc_init = init;
    enc.xor(&mut enc_init);
    init[56..64].copy_from_slice(&enc_init[56..64]);

    (init, enc, dec)
}

enum MtprotoClientStream {
    Plain(TcpStream),
    FakeTls {
        stream: TcpStream,
        rx_buf: Vec<u8>,
        rx_pos: usize,
    },
}

impl MtprotoClientStream {
    fn write_encrypted(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Self::Plain(s) => s
                .write_all(data)
                .map_err(|e| format!("write obfs2: {e}")),
            Self::FakeTls { stream, .. } => {
                let mut framed = Vec::new();
                crate::faketls::pack_tls_app_data_into(data, &mut framed);
                stream
                    .write_all(&framed)
                    .map_err(|e| format!("write FakeTLS app data: {e}"))
            }
        }
    }

    fn read_exact_encrypted(&mut self, out: &mut [u8]) -> Result<(), String> {
        match self {
            Self::Plain(s) => s
                .read_exact(out)
                .map_err(|e| format!("read obfs2: {e}")),
            Self::FakeTls {
                stream,
                rx_buf,
                rx_pos,
            } => {
                let mut filled = 0usize;
                while filled < out.len() {
                    if *rx_pos < rx_buf.len() {
                        let take = (rx_buf.len() - *rx_pos).min(out.len() - filled);
                        out[filled..filled + take]
                            .copy_from_slice(&rx_buf[*rx_pos..*rx_pos + take]);
                        *rx_pos += take;
                        filled += take;
                        continue;
                    }
                    let (ct, payload) = read_tls_record(stream)?;
                    if ct == CONTENT_TYPE_APPLICATION_DATA {
                        *rx_buf = payload;
                        *rx_pos = 0;
                    } else if ct == CONTENT_TYPE_ALERT {
                        return Err("FakeTLS server closed with TLS alert".to_string());
                    }
                }
                Ok(())
            }
        }
    }
}

struct MtprotoConn {
    io: MtprotoClientStream,
    enc: TrackedStream,
    dec: TrackedStream,
}

impl MtprotoConn {
    fn connect(
        proxy_addr: SocketAddr,
        dc_id: i16,
        use_faketls: bool,
        secret_16: &[u8; 16],
        domain: &str,
    ) -> Result<Self, String> {
        let mut tcp = TcpStream::connect(proxy_addr)
            .map_err(|e| format!("connect MTProto proxy {proxy_addr}: {e}"))?;
        tcp.set_nodelay(true).ok();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).ok();

        let (init, enc, dec) = build_obfuscated2_init(dc_id, Some(secret_16));
        let mut io = if use_faketls {
            client_faketls_handshake(&mut tcp, secret_16, domain)?;
            MtprotoClientStream::FakeTls {
                stream: tcp,
                rx_buf: Vec::new(),
                rx_pos: 0,
            }
        } else {
            MtprotoClientStream::Plain(tcp)
        };
        io.write_encrypted(&init)?;
        Ok(Self { io, enc, dec })
    }

    fn connect_over_socks5(
        proxy_addr: SocketAddr,
        target_dc_addr: SocketAddr,
        dc_id: i16,
        auth: Option<&(String, String)>,
    ) -> Result<Self, String> {
        let tcp = socks5_connect_with_auth(proxy_addr, target_dc_addr, auth)?;
        tcp.set_nodelay(true).ok();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).ok();
        let (init, enc, dec) = build_obfuscated2_init(dc_id, None);
        let mut io = MtprotoClientStream::Plain(tcp);
        io.write_encrypted(&init)?;
        Ok(Self { io, enc, dec })
    }

    fn send_intermediate_frame(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        self.enc.xor(&mut frame);
        self.io.write_encrypted(&frame)
    }

    fn recv_intermediate_frame(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        let mut len_buf = [0u8; 4];
        self.io.read_exact_encrypted(&mut len_buf)?;
        self.dec.xor(&mut len_buf);
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > 4 * 1024 * 1024 {
            return Err(format!("invalid MTProto Intermediate frame len: {len}"));
        }
        out.resize(len, 0);
        self.io.read_exact_encrypted(out)?;
        self.dec.xor(out);
        Ok(())
    }
}

/// Spawns a local mock Telegram DC accepting Obfuscated2 Intermediate connections
/// and echoing every decrypted payload back for offline proxy benchmarking.
pub fn spawn_mock_mtproto_dc() -> Result<(SocketAddr, Arc<AtomicBool>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("mock dc bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| format!("mock dc addr: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    std::thread::Builder::new()
        .name("bench-mock-dc".to_string())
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
                            .name("bench-mock-dc-conn".to_string())
                            .spawn(move || {
                                let mut hdr = [0u8; 64];
                                if s.read_exact(&mut hdr).is_err() {
                                    return;
                                }
                                let mut dec = new_aes_ctr(&hdr[8..40], &hdr[40..56]);
                                let mut dec_hdr = hdr;
                                dec.xor(&mut dec_hdr);
                                let proto = LittleEndian::read_u32(&dec_hdr[56..60]);
                                if proto != 0xEEEE_EEEE {
                                    return;
                                }
                                let mut enc_rev = [0u8; 48];
                                for i in 0..48 {
                                    enc_rev[i] = hdr[8 + 47 - i];
                                }
                                let mut enc = new_aes_ctr(&enc_rev[..32], &enc_rev[32..]);

                                let mut len_buf = [0u8; 4];
                                let mut buf = Vec::with_capacity(64 * 1024);
                                while !s_stop.load(Ordering::Relaxed) {
                                    if s.read_exact(&mut len_buf).is_err() {
                                        break;
                                    }
                                    dec.xor(&mut len_buf);
                                    let len = LittleEndian::read_u32(&len_buf) as usize;
                                    if len == 0 || len > 4 * 1024 * 1024 {
                                        break;
                                    }
                                    buf.resize(4 + len, 0);
                                    buf[..4].copy_from_slice(&(len as u32).to_le_bytes());
                                    if s.read_exact(&mut buf[4..]).is_err() {
                                        break;
                                    }
                                    dec.xor(&mut buf[4..]);
                                    enc.xor(&mut buf);
                                    if s.write_all(&buf).is_err() {
                                        break;
                                    }
                                }
                            });
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn mock dc: {e}"))?;

    Ok((addr, stop))
}

/// Encodes an unencrypted MTProto `req_pq_multi` packet (`auth_key_id=0`).
pub fn encode_req_pq_multi(nonce: &[u8; 16]) -> Vec<u8> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let msg_id = now_secs << 32;
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&0u64.to_le_bytes()); // auth_key_id = 0
    pkt.extend_from_slice(&msg_id.to_le_bytes());
    pkt.extend_from_slice(&20u32.to_le_bytes()); // body len = 4 + 16
    pkt.extend_from_slice(&TL_REQ_PQ_MULTI.to_le_bytes());
    pkt.extend_from_slice(nonce);
    pkt
}

/// Validates an unencrypted MTProto `resPQ` packet and confirms `nonce` echo.
pub fn verify_res_pq_packet(pkt: &[u8], expected_nonce: &[u8; 16]) -> Result<(), String> {
    if pkt.len() < 40 {
        return Err(format!("truncated MTProto resPQ packet ({} bytes)", pkt.len()));
    }
    let auth_key_id = LittleEndian::read_u64(&pkt[0..8]);
    if auth_key_id != 0 {
        return Err(format!("expected auth_key_id=0, got {auth_key_id}"));
    }
    let msg_len = LittleEndian::read_u32(&pkt[16..20]) as usize;
    if msg_len < 20 || 20 + msg_len > pkt.len() {
        return Err(format!("invalid resPQ msg_len={msg_len}"));
    }
    let ctor = LittleEndian::read_u32(&pkt[20..24]);
    if ctor != TL_RES_PQ {
        return Err(format!("expected resPQ ctor 0x{TL_RES_PQ:08x}, got 0x{ctor:08x}"));
    }
    if &pkt[24..40] != expected_nonce {
        return Err("resPQ nonce mismatch".to_string());
    }
    Ok(())
}

struct WindowLoad {
    sent: u64,
    verified: u64,
    dropped: u64,
    total_bytes: u64,
    wall_secs: f64,
    cpu_ms: f64,
    ctx_switches: u64,
    lat: LatencySummary,
    timeseries: Vec<TimePoint>,
}

/// Samples throughput, verified RPS, target-PID CPU/RSS, and latency over `duration`
/// while emitting periodic progress percentages for UI tracking on long runs.
#[allow(clippy::too_many_arguments)]
fn sample_external_window(
    phase_tag: &str,
    pct_start: f64,
    pct_span: f64,
    duration: Duration,
    deadline: Instant,
    target_pid: Option<u32>,
    initial_pid_res: Option<&ProcessResourceSnapshot>,
    total_ok: &AtomicU64,
    total_bytes: &AtomicU64,
    lat_agg: &parking_lot::Mutex<LatencyRecorder>,
) -> Vec<TimePoint> {
    let mut timeseries = Vec::new();
    let sample_step = adaptive_sample_interval(duration);
    let cores = logical_cpu_cores();
    let t0 = Instant::now();
    let mut prev_t = t0;
    let mut prev_bytes = 0u64;
    let mut prev_ok = 0u64;
    let mut prev_res = initial_pid_res.copied();
    let mut last_print = Instant::now();

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        std::thread::sleep(sample_step.min(rem));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        prev_t = Instant::now();

        let now_bytes = total_bytes.load(Ordering::Relaxed);
        let d_bytes = now_bytes.saturating_sub(prev_bytes);
        prev_bytes = now_bytes;

        let now_ok = total_ok.load(Ordering::Relaxed);
        let d_ok = now_ok.saturating_sub(prev_ok);
        prev_ok = now_ok;

        let cur_res = target_pid.and_then(capture_pid_resources);
        let d_cpu_ms = match (&prev_res, &cur_res) {
            (Some(p0), Some(p1)) => diff_process_cpu_ms(p0, p1),
            _ => 0.0,
        };
        if let Some(c) = cur_res {
            prev_res = Some(c);
        }

        let rss_mb = cur_res.as_ref().map(|p| p.current_rss_mb).unwrap_or(0.0);
        let mbps = (d_bytes as f64 * 4.0) / dt / 1_000_000.0;
        let rps = d_ok as f64 / dt;
        let cpu_pct = (((d_cpu_ms / 1000.0) / dt) / cores) * 100.0;
        let lat_snap = lat_agg.lock().summary();

        timeseries.push(TimePoint {
            t_ms: t0.elapsed().as_millis() as u64,
            mbps,
            rps,
            cpu_pct,
            rss_mb,
            p99_ms: lat_snap.p99_ms,
        });

        if last_print.elapsed() >= Duration::from_millis(1000) {
            last_print = Instant::now();
            let frac = (t0.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).clamp(0.0, 1.0);
            let pct = (pct_start + frac * pct_span).clamp(0.0, 99.0);
            emit_progress(pct, phase_tag, &format!("({mbps:.1} Mbps)"));
        }
    }
    timeseries
}

fn emit_progress(pct: f64, phase: &str, detail: &str) {
    println!("[progress] pct={:.1} phase={phase} {detail}", pct.clamp(0.0, 100.0));
    let _ = std::io::stdout().flush();
}

fn diff_pid_res(a: Option<ProcessResourceSnapshot>, b: Option<ProcessResourceSnapshot>) -> (f64, u64) {
    match (a, b) {
        (Some(p0), Some(p1)) => {
            let cpu = diff_process_cpu_ms(&p0, &p1);
            let ctx = (p1.voluntary_ctxt_switches + p1.nonvoluntary_ctxt_switches)
                .saturating_sub(p0.voluntary_ctxt_switches + p0.nonvoluntary_ctxt_switches);
            (cpu, ctx)
        }
        _ => (0.0, 0),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_socks5_window(
    proxy_addr: SocketAddr,
    upstreams: &[SocketAddr],
    auth: Option<&(String, String)>,
    workers: usize,
    duration: Duration,
    base_chunk: usize,
    mixed_sizes: bool,
    reconnect_every: u64,
    target_pid: Option<u32>,
    phase_tag: &str,
    pct_start: f64,
    pct_span: f64,
) -> WindowLoad {
    let p0 = target_pid.and_then(capture_pid_resources);
    let t0 = Instant::now();
    let deadline = t0 + duration;
    let total_sent = Arc::new(AtomicU64::new(0));
    let total_ok = Arc::new(AtomicU64::new(0));
    let total_err = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let lat_agg = Arc::new(parking_lot::Mutex::new(LatencyRecorder::new(2048)));
    let auth_owned = auth.cloned();

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let up = upstreams[wid % upstreams.len()];
        let s_cnt = Arc::clone(&total_sent);
        let ok_cnt = Arc::clone(&total_ok);
        let er_cnt = Arc::clone(&total_err);
        let bytes_cnt = Arc::clone(&total_bytes);
        let l_agg = Arc::clone(&lat_agg);
        let auth_w = auth_owned.clone();
        handles.push(
            std::thread::Builder::new()
                .name("bench-ext-socks5".to_string())
                .spawn(move || {
                    let mut local_rec = LatencyRecorder::new(512);
                    let chunk = if mixed_sizes && wid % 2 == 1 {
                        (base_chunk * 8).min(65536)
                    } else {
                        base_chunk
                    };
                    let payload = vec![(0x41u8).wrapping_add(wid as u8); chunk];
                    let mut rbuf = vec![0u8; chunk];
                    let mut sock_opt: Option<TcpStream> = None;
                    let mut iters = 0u64;

                    while Instant::now() < deadline {
                        if sock_opt.is_none() {
                            match socks5_connect_with_auth(proxy_addr, up, auth_w.as_ref()) {
                                Ok(s) => {
                                    sock_opt = Some(s);
                                    iters = 0;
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
                            bytes_cnt.fetch_add((chunk * 2) as u64, Ordering::Relaxed);
                            iters += 1;
                            if reconnect_every > 0 && iters >= reconnect_every {
                                sock_opt = None;
                            }
                        } else {
                            er_cnt.fetch_add(1, Ordering::Relaxed);
                            sock_opt = None;
                        }
                    }
                    l_agg.lock().merge_from(&local_rec);
                })
                .expect("spawn bench-ext-socks5"),
        );
    }
    let timeseries = sample_external_window(
        phase_tag,
        pct_start,
        pct_span,
        duration,
        deadline,
        target_pid,
        p0.as_ref(),
        &total_ok,
        &total_bytes,
        &lat_agg,
    );
    for h in handles {
        let _ = h.join();
    }
    let wall_secs = t0.elapsed().as_secs_f64().max(0.05);
    let p1 = target_pid.and_then(capture_pid_resources);
    let (cpu_ms, ctx_switches) = diff_pid_res(p0, p1);
    let lat = lat_agg.lock().summary();
    WindowLoad {
        sent: total_sent.load(Ordering::Relaxed),
        verified: total_ok.load(Ordering::Relaxed),
        dropped: total_err.load(Ordering::Relaxed),
        total_bytes: total_bytes.load(Ordering::Relaxed),
        wall_secs,
        cpu_ms,
        ctx_switches,
        lat,
        timeseries,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_socks5_live_window(
    proxy_addr: SocketAddr,
    auth: Option<&(String, String)>,
    dc_targets: &'static [(i16, &'static str)],
    workers: usize,
    duration: Duration,
    reconnect_every: u64,
    target_pid: Option<u32>,
    phase_tag: &str,
    pct_start: f64,
    pct_span: f64,
) -> WindowLoad {
    let p0 = target_pid.and_then(capture_pid_resources);
    let t0 = Instant::now();
    let deadline = t0 + duration;
    let total_sent = Arc::new(AtomicU64::new(0));
    let total_ok = Arc::new(AtomicU64::new(0));
    let total_err = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let lat_agg = Arc::new(parking_lot::Mutex::new(LatencyRecorder::new(2048)));
    let auth_owned = auth.cloned();

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let a_opt = auth_owned.clone();
        let s_cnt = Arc::clone(&total_sent);
        let ok_cnt = Arc::clone(&total_ok);
        let er_cnt = Arc::clone(&total_err);
        let bytes_cnt = Arc::clone(&total_bytes);
        let l_agg = Arc::clone(&lat_agg);
        handles.push(
            std::thread::Builder::new()
                .name("bench-ext-socks5-live".to_string())
                .spawn(move || {
                    let mut local_rec = LatencyRecorder::new(512);
                    let mut rbuf = Vec::with_capacity(128);
                    let mut conn_opt: Option<MtprotoConn> = None;
                    let mut iters = 0u64;
                    let mut dc_cycle = wid;

                    while Instant::now() < deadline {
                        if conn_opt.is_none() {
                            let (dc_id, addr_str) = dc_targets[dc_cycle % dc_targets.len()];
                            dc_cycle = dc_cycle.wrapping_add(1);
                            let dc_addr: SocketAddr = addr_str.parse().expect("valid DC target");
                            match MtprotoConn::connect_over_socks5(
                                proxy_addr,
                                dc_addr,
                                dc_id,
                                a_opt.as_ref(),
                            ) {
                                Ok(c) => {
                                    conn_opt = Some(c);
                                    iters = 0;
                                }
                                Err(_) => {
                                    s_cnt.fetch_add(1, Ordering::Relaxed);
                                    er_cnt.fetch_add(1, Ordering::Relaxed);
                                    std::thread::sleep(Duration::from_millis(20));
                                    continue;
                                }
                            }
                        }
                        let conn = conn_opt.as_mut().unwrap();
                        s_cnt.fetch_add(1, Ordering::Relaxed);
                        let op0 = Instant::now();
                        let mut nonce = [0u8; 16];
                        rand::thread_rng().fill_bytes(&mut nonce);
                        let req = encode_req_pq_multi(&nonce);
                        if conn.send_intermediate_frame(&req).is_ok()
                            && conn.recv_intermediate_frame(&mut rbuf).is_ok()
                            && verify_res_pq_packet(&rbuf, &nonce).is_ok()
                        {
                            local_rec.record(op0.elapsed());
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            bytes_cnt.fetch_add((req.len() + rbuf.len()) as u64, Ordering::Relaxed);
                            iters += 1;
                            if reconnect_every > 0 && iters >= reconnect_every {
                                conn_opt = None;
                            }
                        } else {
                            er_cnt.fetch_add(1, Ordering::Relaxed);
                            conn_opt = None;
                        }
                    }
                    l_agg.lock().merge_from(&local_rec);
                })
                .expect("spawn bench-ext-socks5-live"),
        );
    }
    let timeseries = sample_external_window(
        phase_tag,
        pct_start,
        pct_span,
        duration,
        deadline,
        target_pid,
        p0.as_ref(),
        &total_ok,
        &total_bytes,
        &lat_agg,
    );
    for h in handles {
        let _ = h.join();
    }
    let wall_secs = t0.elapsed().as_secs_f64().max(0.05);
    let p1 = target_pid.and_then(capture_pid_resources);
    let (cpu_ms, ctx_switches) = diff_pid_res(p0, p1);
    let lat = lat_agg.lock().summary();
    WindowLoad {
        sent: total_sent.load(Ordering::Relaxed),
        verified: total_ok.load(Ordering::Relaxed),
        dropped: total_err.load(Ordering::Relaxed),
        total_bytes: total_bytes.load(Ordering::Relaxed),
        wall_secs,
        cpu_ms,
        ctx_switches,
        lat,
        timeseries,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_mtproto_window(
    proxy_addr: SocketAddr,
    use_faketls: bool,
    secret_16: [u8; 16],
    domain: String,
    live_mode: bool,
    workers: usize,
    duration: Duration,
    base_chunk: usize,
    mixed_sizes: bool,
    reconnect_every: u64,
    target_pid: Option<u32>,
    phase_tag: &str,
    pct_start: f64,
    pct_span: f64,
) -> WindowLoad {
    let p0 = target_pid.and_then(capture_pid_resources);
    let t0 = Instant::now();
    let deadline = t0 + duration;
    let total_sent = Arc::new(AtomicU64::new(0));
    let total_ok = Arc::new(AtomicU64::new(0));
    let total_err = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let lat_agg = Arc::new(parking_lot::Mutex::new(LatencyRecorder::new(2048)));

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let dom = domain.clone();
        let s_cnt = Arc::clone(&total_sent);
        let ok_cnt = Arc::clone(&total_ok);
        let er_cnt = Arc::clone(&total_err);
        let bytes_cnt = Arc::clone(&total_bytes);
        let l_agg = Arc::clone(&lat_agg);
        handles.push(
            std::thread::Builder::new()
                .name("bench-ext-mtproto".to_string())
                .spawn(move || {
                    let mut local_rec = LatencyRecorder::new(512);
                    let chunk = if mixed_sizes && wid % 2 == 1 {
                        (base_chunk * 8).min(65536)
                    } else {
                        base_chunk
                    };
                    let mut payload = vec![(0x5Au8).wrapping_add(wid as u8); chunk];
                    if payload.len() >= 4 {
                        // Ensure payload doesn't start with 0x00000000 length confusion.
                        payload[0] = 0x7E;
                    }
                    let mut rbuf = Vec::with_capacity(chunk.max(128));
                    let mut conn_opt: Option<MtprotoConn> = None;
                    let mut iters = 0u64;
                    let mut dc_cycle = wid;
                    let live_dcs: &[i16] = if reconnect_every > 10 {
                        &[2, 4, 1, 5, -2, -4]
                    } else {
                        &[2, 4]
                    };

                    while Instant::now() < deadline {
                        if conn_opt.is_none() {
                            let target_dc = if live_mode {
                                let d = live_dcs[dc_cycle % live_dcs.len()];
                                dc_cycle = dc_cycle.wrapping_add(1);
                                d
                            } else {
                                2
                            };
                            match MtprotoConn::connect(proxy_addr, target_dc, use_faketls, &secret_16, &dom) {
                                Ok(c) => {
                                    conn_opt = Some(c);
                                    iters = 0;
                                }
                                Err(_) => {
                                    s_cnt.fetch_add(1, Ordering::Relaxed);
                                    er_cnt.fetch_add(1, Ordering::Relaxed);
                                    std::thread::sleep(Duration::from_millis(15));
                                    continue;
                                }
                            }
                        }
                        let conn = conn_opt.as_mut().unwrap();
                        s_cnt.fetch_add(1, Ordering::Relaxed);
                        let op0 = Instant::now();
                        if live_mode {
                            let mut nonce = [0u8; 16];
                            rand::thread_rng().fill_bytes(&mut nonce);
                            let req = encode_req_pq_multi(&nonce);
                            if conn.send_intermediate_frame(&req).is_ok()
                                && conn.recv_intermediate_frame(&mut rbuf).is_ok()
                                && verify_res_pq_packet(&rbuf, &nonce).is_ok()
                            {
                                local_rec.record(op0.elapsed());
                                ok_cnt.fetch_add(1, Ordering::Relaxed);
                                bytes_cnt.fetch_add((req.len() + rbuf.len()) as u64, Ordering::Relaxed);
                                iters += 1;
                                if reconnect_every > 0 && iters >= reconnect_every {
                                    conn_opt = None;
                                }
                            } else {
                                er_cnt.fetch_add(1, Ordering::Relaxed);
                                conn_opt = None;
                            }
                        } else if conn.send_intermediate_frame(&payload).is_ok()
                            && conn.recv_intermediate_frame(&mut rbuf).is_ok()
                            && rbuf == payload
                        {
                            local_rec.record(op0.elapsed());
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                            bytes_cnt.fetch_add((payload.len() * 2) as u64, Ordering::Relaxed);
                            iters += 1;
                            if reconnect_every > 0 && iters >= reconnect_every {
                                conn_opt = None;
                            }
                        } else {
                            er_cnt.fetch_add(1, Ordering::Relaxed);
                            conn_opt = None;
                        }
                    }
                    l_agg.lock().merge_from(&local_rec);
                })
                .expect("spawn bench-ext-mtproto"),
        );
    }
    let timeseries = sample_external_window(
        phase_tag,
        pct_start,
        pct_span,
        duration,
        deadline,
        target_pid,
        p0.as_ref(),
        &total_ok,
        &total_bytes,
        &lat_agg,
    );
    for h in handles {
        let _ = h.join();
    }
    let wall_secs = t0.elapsed().as_secs_f64().max(0.05);
    let p1 = target_pid.and_then(capture_pid_resources);
    let (cpu_ms, ctx_switches) = diff_pid_res(p0, p1);
    let lat = lat_agg.lock().summary();
    WindowLoad {
        sent: total_sent.load(Ordering::Relaxed),
        verified: total_ok.load(Ordering::Relaxed),
        dropped: total_err.load(Ordering::Relaxed),
        total_bytes: total_bytes.load(Ordering::Relaxed),
        wall_secs,
        cpu_ms,
        ctx_switches,
        lat,
        timeseries,
    }
}

struct LiveTapCounters {
    active_conns: AtomicU64,
    total_conns: AtomicU64,
    failed_conns: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    ttfb_rec: parking_lot::Mutex<LatencyRecorder>,
}

impl LiveTapCounters {
    fn new() -> Self {
        Self {
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            failed_conns: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            ttfb_rec: parking_lot::Mutex::new(LatencyRecorder::new(1024)),
        }
    }
}

fn percent_encode_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            other => {
                out.push('%');
                out.push_str(&format!("{other:02X}"));
            }
        }
    }
    out
}

fn format_tg_deep_link(
    proto: ExternalProto,
    port: u16,
    secret_full: &str,
    auth: Option<&(String, String)>,
) -> String {
    if proto.is_socks5() {
        let mut link = format!("tg://socks?server=127.0.0.1&port={port}");
        if let Some((u, p)) = auth {
            link.push_str("&user=");
            link.push_str(&percent_encode_param(u));
            link.push_str("&pass=");
            link.push_str(&percent_encode_param(p));
        }
        link
    } else {
        format!(
            "tg://proxy?server=127.0.0.1&port={port}&secret={}",
            percent_encode_param(secret_full)
        )
    }
}

fn spawn_live_tcp_tap(
    preferred_port: u16,
    upstream_addr: SocketAddr,
) -> Result<(SocketAddr, Arc<LiveTapCounters>, tokio_util::sync::CancellationToken, std::thread::JoinHandle<()>), String> {
    let std_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], preferred_port)))
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .map_err(|e| format!("live tap bind failed: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("live tap set_nonblocking: {e}"))?;
    let listen_addr = std_listener
        .local_addr()
        .map_err(|e| format!("live tap local_addr: {e}"))?;

    let counters = Arc::new(LiveTapCounters::new());
    let counters_rt = Arc::clone(&counters);
    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_rt = cancel.clone();

    let handle = std::thread::Builder::new()
        .name("bench-live-tap".to_string())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) else {
                    return;
                };
                let session_t0 = Instant::now();
                loop {
                    tokio::select! {
                        _ = cancel_rt.cancelled() => break,
                        acc = listener.accept() => {
                            let Ok((client, _)) = acc else {
                                break;
                            };
                            let _ = client.set_nodelay(true);
                            let cnt = Arc::clone(&counters_rt);
                            let c_tok = cancel_rt.clone();
                            tokio::spawn(async move {
                                cnt.total_conns.fetch_add(1, Ordering::Relaxed);
                                cnt.active_conns.fetch_add(1, Ordering::Relaxed);
                                let up_res = tokio::select! {
                                    _ = c_tok.cancelled() => {
                                        cnt.active_conns.fetch_sub(1, Ordering::Relaxed);
                                        return;
                                    }
                                    r = tokio::net::TcpStream::connect(upstream_addr) => r,
                                };
                                let upstream = match up_res {
                                    Ok(s) => {
                                        let _ = s.set_nodelay(true);
                                        s
                                    }
                                    Err(_) => {
                                        cnt.failed_conns.fetch_add(1, Ordering::Relaxed);
                                        cnt.active_conns.fetch_sub(1, Ordering::Relaxed);
                                        return;
                                    }
                                };

                                let (mut cr, mut cw) = client.into_split();
                                let (mut ur, mut uw) = upstream.into_split();
                                let first_up_us = Arc::new(AtomicU64::new(0));
                                let got_down = Arc::new(AtomicBool::new(false));

                                let first_up_c2u = Arc::clone(&first_up_us);
                                let cnt_c2u = Arc::clone(&cnt);
                                let tok_c2u = c_tok.clone();
                                let c2u = tokio::spawn(async move {
                                    let mut buf = vec![0u8; 64 * 1024];
                                    loop {
                                        let n = tokio::select! {
                                            _ = tok_c2u.cancelled() => break,
                                            r = cr.read(&mut buf) => match r {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => n,
                                            }
                                        };
                                        if first_up_c2u.load(Ordering::Relaxed) == 0 {
                                            let now_us = session_t0.elapsed().as_micros().max(1) as u64;
                                            let _ = first_up_c2u.compare_exchange(
                                                0,
                                                now_us,
                                                Ordering::Relaxed,
                                                Ordering::Relaxed,
                                            );
                                        }
                                        if uw.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                        cnt_c2u.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                                    }
                                    let _ = uw.shutdown().await;
                                });

                                let first_up_u2c = Arc::clone(&first_up_us);
                                let got_down_u2c = Arc::clone(&got_down);
                                let cnt_u2c = Arc::clone(&cnt);
                                let tok_u2c = c_tok.clone();
                                let u2c = tokio::spawn(async move {
                                    let mut buf = vec![0u8; 64 * 1024];
                                    loop {
                                        let n = tokio::select! {
                                            _ = tok_u2c.cancelled() => break,
                                            r = ur.read(&mut buf) => match r {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => n,
                                            }
                                        };
                                        if !got_down_u2c.swap(true, Ordering::Relaxed) {
                                            let up_us = first_up_u2c.load(Ordering::Relaxed);
                                            if up_us > 0 {
                                                let now_us = session_t0.elapsed().as_micros() as u64;
                                                let dt_us = now_us.saturating_sub(up_us).max(50);
                                                cnt_u2c.ttfb_rec.lock().record(Duration::from_micros(dt_us));
                                            }
                                        }
                                        if cw.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                        cnt_u2c.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                                    }
                                    let _ = cw.shutdown().await;
                                });

                                let _ = tokio::join!(c2u, u2c);
                                if !c_tok.is_cancelled()
                                    && first_up_us.load(Ordering::Relaxed) > 0
                                    && !got_down.load(Ordering::Relaxed)
                                {
                                    cnt.failed_conns.fetch_add(1, Ordering::Relaxed);
                                }
                                cnt.active_conns.fetch_sub(1, Ordering::Relaxed);
                            });
                        }
                    }
                }
            });
        })
        .map_err(|e| format!("spawn live tap thread: {e}"))?;

    Ok((listen_addr, counters, cancel, handle))
}

fn run_live_session_monitor(
    target: &ExternalEngineTarget,
    cfg: &BenchConfig,
    opts: &ExternalEngineOptions,
    secret_full: &str,
    raw_secret_hex: &str,
    domain: &str,
) -> Result<BenchReport, String> {
    let mut running = start_target(
        target,
        opts.proto,
        secret_full,
        raw_secret_hex,
        domain,
        None,
        opts.engine_config_json.as_deref(),
    )?;
    if opts.proto.is_socks5() {
        if let Err(err) = preflight_socks5_ready(running.addr, opts.socks_auth.as_ref()) {
            drop(running._guard);
            return Err(err);
        }
    }

    let preferred_port = opts.listen_port.unwrap_or(if opts.proto.is_socks5() {
        10809
    } else {
        10810
    });
    let (tap_addr, counters, tap_cancel, tap_handle) =
        spawn_live_tcp_tap(preferred_port, running.addr)?;

    let proto_tag = if opts.proto.is_socks5() {
        "socks5"
    } else {
        "mtproto"
    };
    let secret_display = if opts.proto.is_socks5() {
        ""
    } else {
        secret_full
    };
    let tg_link = format_tg_deep_link(
        opts.proto,
        tap_addr.port(),
        secret_full,
        opts.socks_auth.as_ref(),
    );
    println!(
        "[live-session] READY proto={proto_tag} host=127.0.0.1 port={} secret={secret_display} link={tg_link}",
        tap_addr.port()
    );
    let _ = std::io::stdout().flush();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_stdin = Arc::clone(&stop_flag);
    let _ = std::thread::Builder::new()
        .name("bench-live-stdin".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            while let Ok(n) = stdin.read_line(&mut line) {
                if n == 0 {
                    break;
                }
                let cmd = line.trim().to_ascii_lowercase();
                if matches!(cmd.as_str(), "stop" | "finish" | "quit" | "exit") {
                    stop_stdin.store(true, Ordering::Release);
                    break;
                }
                line.clear();
            }
        });

    let max_secs = cfg.duration_secs.unwrap_or(300).clamp(5, 7200);
    let sample_step = adaptive_sample_interval(Duration::from_secs(max_secs));
    let hw_start = capture_device_hardware_snapshot();
    let proc_start = running.pid.and_then(capture_pid_resources);
    let cores = logical_cpu_cores();
    let t_start = Instant::now();
    let deadline = t_start + Duration::from_secs(max_secs);

    let mut prev_res = proc_start;
    let mut prev_bytes = 0u64;
    let mut prev_t = Instant::now();
    let mut last_ts_t = Instant::now() - sample_step;

    let mut active_secs = 0.0f64;
    let mut active_cpu_ms = 0.0f64;
    let mut active_ctx = 0u64;
    let mut idle_secs = 0.0f64;
    let mut idle_cpu_ms = 0.0f64;
    let mut idle_ctx = 0u64;
    let mut peak_mbps = 0.0f64;
    let mut active_timeseries = Vec::new();

    while Instant::now() < deadline && !stop_flag.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(500));
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        let dt = prev_t.elapsed().as_secs_f64().max(0.05);
        prev_t = now;

        let cur_res = running.pid.and_then(capture_pid_resources);
        let (d_cpu_ms, d_ctx) = diff_pid_res(prev_res, cur_res);
        if let Some(c) = cur_res {
            prev_res = Some(c);
        }

        let up_now = counters.bytes_up.load(Ordering::Relaxed);
        let dn_now = counters.bytes_down.load(Ordering::Relaxed);
        let cur_bytes = up_now + dn_now;
        let d_bytes = cur_bytes.saturating_sub(prev_bytes);
        prev_bytes = cur_bytes;

        let act_c = counters.active_conns.load(Ordering::Relaxed);
        let tot_c = counters.total_conns.load(Ordering::Relaxed);
        let inst_mbps = (d_bytes as f64 * 8.0) / dt / 1_000_000.0;
        if inst_mbps > peak_mbps {
            peak_mbps = inst_mbps;
        }
        let cpu_pct = (((d_cpu_ms / 1000.0) / dt) / cores) * 100.0;
        let rss_mb = cur_res.as_ref().map(|p| p.current_rss_mb).unwrap_or(0.0);
        let lat_snap = counters.ttfb_rec.lock().summary();

        if d_bytes > 0 || act_c > 0 {
            active_secs += dt;
            active_cpu_ms += d_cpu_ms;
            active_ctx = active_ctx.saturating_add(d_ctx);
        } else {
            idle_secs += dt;
            idle_cpu_ms += d_cpu_ms;
            idle_ctx = idle_ctx.saturating_add(d_ctx);
        }

        if last_ts_t.elapsed() >= sample_step {
            last_ts_t = now;
            active_timeseries.push(TimePoint {
                t_ms: t_start.elapsed().as_millis() as u64,
                mbps: inst_mbps,
                rps: tot_c as f64 / t_start.elapsed().as_secs_f64().max(0.5),
                cpu_pct,
                rss_mb,
                p99_ms: lat_snap.p99_ms,
            });
        }

        let elapsed_s = t_start.elapsed().as_secs();
        let pct = ((t_start.elapsed().as_secs_f64() / max_secs as f64) * 100.0).clamp(0.0, 99.0);
        println!(
            "[live-session] TICK pct={pct:.1}% elapsed={elapsed_s}s total={max_secs}s up={:.2}MB down={:.2}MB mbps={inst_mbps:.2} conns={act_c}/{tot_c} cpu={cpu_pct:.1}% rss={rss_mb:.1}MB p50={:.0}ms",
            up_now as f64 / (1024.0 * 1024.0),
            dn_now as f64 / (1024.0 * 1024.0),
            lat_snap.p50_ms
        );
        let _ = std::io::stdout().flush();
    }

    tap_cancel.cancel();
    let _ = tap_handle.join();
    let proc_end = running.pid.and_then(capture_pid_resources);
    let thread_count = running.pid.map(count_pid_threads).unwrap_or(0);
    let hw_end = capture_device_hardware_snapshot();
    let device_hardware = diff_device_hardware(&hw_start, &hw_end);
    let total_duration_ms = t_start.elapsed().as_millis().max(100) as u64;
    let (effective_settings, autopilot_snapshot) = capture_running_target_snapshot(&mut running);
    drop(running._guard);

    let (os_user, os_kern, peak_rss_mb, current_rss_mb, vol_ctx, nonvol_ctx) =
        match (proc_start, proc_end) {
            (Some(p0), Some(p1)) => {
                let mut du = (p1.user_cpu_ms - p0.user_cpu_ms).max(0.0);
                let mut dk = (p1.kernel_cpu_ms - p0.kernel_cpu_ms).max(0.0);
                let sub_total = diff_process_cpu_ms(&p0, &p1);
                if (du + dk) < 1.0 && sub_total > 0.0 {
                    du = sub_total * 0.68;
                    dk = sub_total * 0.32;
                }
                (
                    du,
                    dk,
                    p1.peak_rss_mb.max(p0.peak_rss_mb),
                    p1.current_rss_mb,
                    p1.voluntary_ctxt_switches
                        .saturating_sub(p0.voluntary_ctxt_switches),
                    p1.nonvoluntary_ctxt_switches
                        .saturating_sub(p0.nonvoluntary_ctxt_switches),
                )
            }
            (None, Some(p1)) => (
                p1.user_cpu_ms,
                p1.kernel_cpu_ms,
                p1.peak_rss_mb,
                p1.current_rss_mb,
                p1.voluntary_ctxt_switches,
                p1.nonvoluntary_ctxt_switches,
            ),
            _ => (0.0, 0.0, 0.0, 0.0, 0, 0),
        };
    let rss_delta_mb = proc_start
        .map(|p0| (peak_rss_mb - p0.current_rss_mb).max(0.0))
        .unwrap_or(0.0);

    let bytes_up = counters.bytes_up.load(Ordering::Relaxed);
    let bytes_down = counters.bytes_down.load(Ordering::Relaxed);
    let total_bytes = bytes_up + bytes_down;
    let total_conns = counters.total_conns.load(Ordering::Relaxed);
    let failed_conns = counters.failed_conns.load(Ordering::Relaxed);
    let ok_conns = total_conns.saturating_sub(failed_conns);
    let ttfb_lat = counters.ttfb_rec.lock().summary();

    let eff_active_secs = active_secs.max(0.2);
    let eff_idle_secs = idle_secs.max(0.5);
    let active_mb = total_bytes as f64 / (1024.0 * 1024.0);
    let active_mbps = (total_bytes as f64 * 8.0) / eff_active_secs / 1_000_000.0;
    let active_cpu_pct = ((active_cpu_ms / 1000.0) / eff_active_secs / cores) * 100.0;
    let active_cpu_per_mb = if active_mb > 0.05 {
        active_cpu_ms / active_mb
    } else {
        0.0
    };
    let active_mj = active_cpu_ms * 1.80 + (active_ctx as f64 * 0.045);
    let idle_mj = idle_cpu_ms * 1.80 + (idle_ctx as f64 * 0.045);
    let is_micro_traffic = active_mb < 2.0;
    let energy_mj_per_mb = if !is_micro_traffic {
        active_mj / active_mb.max(0.05)
    } else {
        0.0
    };
    let active_power_mw = active_mj / eff_active_secs;
    let idle_sleep_power_mw = (idle_mj / eff_idle_secs) + 0.45;
    let sleep_cpu_pct = ((idle_cpu_ms / 1000.0) / eff_idle_secs / cores) * 100.0;
    let ctx_per_sec = active_ctx as f64 / eff_active_secs;
    let idle_wakeups_per_sec = idle_ctx as f64 / eff_idle_secs;

    let delivery_pct = if total_conns > 0 {
        (ok_conns as f64 / total_conns as f64) * 100.0
    } else {
        0.0
    };
    let no_traffic = total_bytes == 0 && total_conns == 0;
    let conn_rps = ok_conns as f64 / eff_active_secs;
    let energy_mj_per_1k_rpc = (active_mj * 1000.0) / ok_conns.max(1) as f64;
    let est_mah_per_100mb = if !is_micro_traffic {
        (energy_mj_per_mb * 100.0) / 13_860.0
    } else {
        0.0
    };
    let thermal_headroom_score = (85.0 - (sleep_cpu_pct * 10.0) - (idle_wakeups_per_sec * 0.25))
        .clamp(0.0, 100.0)
        .round() as u32;
    let thermal_heat_index = ((active_cpu_pct * 0.70)
        + (active_power_mw / 160.0)
        + (ctx_per_sec / 600.0).min(18.0))
        .clamp(1.0, 99.0);

    let energy_score = if no_traffic {
        0
    } else {
        crate::bench::compute_open_energy_score(&crate::bench::OpenScoreInputs {
            is_micro_traffic,
            unmeasured_attach: running.pid.is_none()
                && (os_user + os_kern) <= 0.0
                && active_cpu_ms <= 0.0,
            energy_mj_per_mb,
            energy_mj_per_1k_rpc,
            idle_sleep_power_mw,
            sleep_wakeups_per_sec: idle_wakeups_per_sec,
            sleep_cpu_pct,
            thermal_headroom_score,
            wake_pct: delivery_pct,
            delivery_pct,
            sustained_mbps: active_mbps,
            rps: conn_rps,
            p50_ms: ttfb_lat.p50_ms,
        })
    };

    let pid_tag = running
        .pid
        .map(|p| format!("pid={p}, thr={}", thread_count.max(1)))
        .unwrap_or_else(|| "pid=external".to_string());
    let label = crate::bench::sanitize_benchmark_label(
        &opts
            .label
            .clone()
            .or_else(|| cfg.device_label.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                Path::new(&running.artifact_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| running.artifact_path.clone())
            }),
    );

    let mut diagnostics = vec![WeakSpotDiagnostic {
        id: "external_pid_isolation".to_string(),
        severity: if no_traffic {
            "warn"
        } else if running.pid.is_some() {
            "pass"
        } else {
            "warn"
        }
        .to_string(),
        title: "Live Session Monitor".to_string(),
        detail: format!(
            "proto={}, {pid_tag}, conns={ok_conns}/{total_conns}, traffic={:.2}MB, delivery={delivery_pct:.1}%",
            opts.proto.as_str(),
            active_mb
        ),
        metric_value: delivery_pct,
        threshold: 95.0,
    }];
    if no_traffic {
        diagnostics.push(WeakSpotDiagnostic {
            id: "live_session_no_traffic".to_string(),
            severity: "warn".to_string(),
            title: "No Telegram traffic captured".to_string(),
            detail: format!(
                "Connect Telegram to 127.0.0.1:{} during the session to measure real chats and media.",
                tap_addr.port()
            ),
            metric_value: 0.0,
            threshold: 1.0,
        });
    }

    let es = EnergySurvivalReport {
        energy_score,
        survival_score: (delivery_pct * 10.0).round().clamp(0.0, 1000.0) as u32,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc,
        est_mah_per_100mb,
        idle_sleep_power_mw,
        active_power_mw,
        sleep_wakeups_per_sec: idle_wakeups_per_sec,
        sleep_cpu_pct,
        packet_delivery_pct: delivery_pct,
        packets_sent: total_conns,
        packets_verified: ok_conns,
        packets_dropped: failed_conns,
        screen_wake_survival_pct: delivery_pct,
        wake_first_byte_p50_ms: ttfb_lat.p50_ms,
        wake_first_byte_p99_ms: ttfb_lat.p99_ms,
        zombie_sockets_caught: 0,
        zombie_stalls_hit: failed_conns,
        flowseal_4domain_balance_pct: 100.0,
        qos_cpu_reduction_pct: 0.0,
        qos_power_reduction_pct: 0.0,
        thermal_headroom_score,
        thermal_heat_index,
        modem_radio_tail_mw: 0.0,
        autonomous_qos_level_at_42c: 0,
        crypto_cpu_ns_per_kb: 0.0,
        ctx_switches_per_sec: ctx_per_sec,
        energy_breakdown: EnergyBreakdown {
            active_crypto_io_mj: active_mj,
            wakeup_overhead_mj: (active_ctx as f64) * 0.045,
            handshake_churn_mj: 0.0,
            idle_sleep_mj: idle_mj,
            total_mj: active_mj + idle_mj,
        },
        domain_flows: Vec::new(),
        qos_tiers: vec![QosTierSnapshot {
            qos_level: 0,
            label: format!("Live Session ({}, {pid_tag})", opts.proto.as_str()),
            throughput_mbps: active_mbps,
            rps: conn_rps,
            p99_ms: ttfb_lat.p99_ms,
            cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            wakeups_per_sec: ctx_per_sec,
            est_power_mw: active_power_mw,
            delivery_pct,
        }],
    };

    let transport_name = opts.proto.as_str().to_string();
    let scenarios = vec![
        ScenarioResult {
            id: "ext_live_session_active".to_string(),
            label: format!("Live {} Active Traffic", opts.proto.as_str()),
            transport: transport_name.clone(),
            uplink: pid_tag.clone(),
            tls_enabled: true,
            padding_enabled: false,
            split_enabled: false,
            optimistic: false,
            duration_ms: (eff_active_secs * 1000.0) as u64,
            bytes_tx: bytes_up,
            bytes_rx: bytes_down,
            throughput_mbps: active_mbps,
            rps: conn_rps,
            latency_p50_ms: ttfb_lat.p50_ms,
            latency_p95_ms: ttfb_lat.p95_ms,
            latency_p99_ms: ttfb_lat.p99_ms,
            latency_p999_ms: ttfb_lat.p999_ms,
            latency_max_ms: ttfb_lat.max_ms,
            engine_cpu_ms: active_cpu_ms,
            engine_cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            wakeups: active_ctx,
            errors: failed_conns,
            recovery_ttr_ms: Some(ttfb_lat.p95_ms),
            pool_hits: ok_conns,
            pool_misses: failed_conns,
            rss_mb: current_rss_mb,
            rss_delta_mb,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: ctx_per_sec,
            timeseries: active_timeseries,
        },
        ScenarioResult {
            id: "ext_live_session_idle".to_string(),
            label: format!("Live {} Idle Phases", opts.proto.as_str()),
            transport: transport_name,
            uplink: "Idle".to_string(),
            tls_enabled: false,
            padding_enabled: false,
            split_enabled: false,
            optimistic: false,
            duration_ms: (eff_idle_secs * 1000.0) as u64,
            bytes_tx: 0,
            bytes_rx: 0,
            throughput_mbps: 0.0,
            rps: 0.0,
            latency_p50_ms: 0.0,
            latency_p95_ms: 0.0,
            latency_p99_ms: 0.0,
            latency_p999_ms: 0.0,
            latency_max_ms: 0.0,
            engine_cpu_ms: idle_cpu_ms,
            engine_cpu_pct: sleep_cpu_pct,
            cpu_ms_per_mb: 0.0,
            wakeups: idle_ctx,
            errors: 0,
            recovery_ttr_ms: None,
            pool_hits: 0,
            pool_misses: 0,
            rss_mb: current_rss_mb,
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: idle_wakeups_per_sec,
            timeseries: Vec::new(),
        },
    ];

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    Ok(BenchReport {
        schema_version: 3,
        engine_version: format!("external-{}", opts.proto.as_str()),
        platform: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores,
            worker_threads: thread_count.max(1),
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
            peak_mbps,
            sustained_mbps: active_mbps,
            chat_rps: conn_rps,
            p50_ms: ttfb_lat.p50_ms,
            p95_ms: ttfb_lat.p95_ms,
            p99_ms: ttfb_lat.p99_ms,
            avg_engine_cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            cpu_ms_per_1k_rpc: (active_cpu_ms * 1000.0) / ok_conns.max(1) as f64,
            peak_rss_mb,
            recovery_ttr_ms: ttfb_lat.p95_ms,
            pool_hit_ratio: delivery_pct,
            throttling_ratio: 1.0,
            total_errors: failed_conns,
            total_wakeups: active_ctx + idle_ctx,
            offline_wakeups_per_sec: idle_wakeups_per_sec,
            chat_starvation_ratio: 1.0,
            max_rss_delta_mb: rss_delta_mb,
            zombie_sockets_total: 0,
        },
        micro_results: Vec::new(),
        scenarios,
        ab_comparisons: Vec::new(),
        live_probes: Vec::new(),
        diagnostics,
        hardware_offline_verified: false,
        binary_meta: Some(BinaryArtifactMeta {
            path: crate::bench::sanitize_artifact_display_path(&running.artifact_path),
            sha256: running.sha256,
            harness_mode: format!("external_pid_{}", opts.proto.as_str()),
            exported_cffi_count: 0,
            supports_internal_bench: false,
        }),
        process_metrics: Some(ProcessResourceMetrics {
            os_cpu_user_ms: os_user,
            os_cpu_kernel_ms: os_kern,
            os_cpu_total_ms: os_user + os_kern,
            peak_rss_mb,
            voluntary_ctxt_switches: vol_ctx,
            nonvoluntary_ctxt_switches: nonvol_ctx,
        }),
        energy_survival: Some(es),
        carrier_sim: None,
        device_hardware,
        effective_settings,
        autopilot_snapshot,
    })
}

/// Benchmarks an arbitrary external Telegram proxy engine (Rust, Go, C, or `mirrlyengine` in a
/// separate OS PID) across SOCKS5 or MTProto (Obfuscated2 / FakeTLS / live `req_pq_multi`),
/// measuring CPU, kernel sys time, RSS, context switches, and hardware sensors strictly on the
/// target proxy's PID.
pub fn run_external_engine_benchmark(
    target: &ExternalEngineTarget,
    cfg: &BenchConfig,
    opts: &ExternalEngineOptions,
) -> Result<BenchReport, String> {
    let (secret_full, secret_16, domain) =
        resolve_secret_parts(opts.proto, opts.secret.as_deref())?;
    let raw_secret_hex = hex::encode(secret_16);

    if opts.proto.is_live_session() {
        return run_live_session_monitor(
            target,
            cfg,
            opts,
            &secret_full,
            &raw_secret_hex,
            &domain,
        );
    }

    let mut echo_addrs = Vec::new();
    let mut echo_stops = Vec::new();
    let mut mock_dc: Option<(SocketAddr, Arc<AtomicBool>)> = None;
    let upstream_hint: Option<SocketAddr> = match opts.proto {
        ExternalProto::Socks5 => {
            for _ in 0..4 {
                let (a, stop) = spawn_local_echo_server()?;
                echo_addrs.push(a);
                echo_stops.push(stop);
            }
            Some(echo_addrs[0])
        }
        ExternalProto::Mtproto | ExternalProto::MtprotoFakeTls => {
            let (a, stop) = spawn_mock_mtproto_dc()?;
            mock_dc = Some((a, stop));
            Some(a)
        }
        ExternalProto::MtprotoLive
        | ExternalProto::Socks5Live
        | ExternalProto::LiveSocks5
        | ExternalProto::LiveMtproto => None,
    };

    let mut running = start_target(
        target,
        opts.proto,
        &secret_full,
        &raw_secret_hex,
        &domain,
        upstream_hint,
        opts.engine_config_json.as_deref(),
    )?;

    if opts.proto.is_socks5() {
        if let Err(err) = preflight_socks5_ready(running.addr, opts.socks_auth.as_ref()) {
            drop(running._guard);
            for (addr, stop) in echo_addrs.into_iter().zip(echo_stops) {
                stop.store(true, Ordering::Release);
                let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
            }
            return Err(err);
        }
    }

    let live_use_faketls = secret_full.to_ascii_lowercase().starts_with("ee");
    if opts.proto.is_live_telegram() {
        emit_progress(3.0, "warmup", "connecting");
        let warm_deadline = Instant::now() + Duration::from_millis(3200);
        for _ in 0..3 {
            if Instant::now() >= warm_deadline {
                break;
            }
            let probe = if opts.proto == ExternalProto::Socks5Live {
                let dc2: SocketAddr = LIVE_TG_DC_TARGETS[0].1.parse().unwrap();
                MtprotoConn::connect_over_socks5(running.addr, dc2, 2, opts.socks_auth.as_ref())
            } else {
                MtprotoConn::connect(running.addr, 2, live_use_faketls, &secret_16, &domain)
            };
            if let Ok(mut c) = probe {
                let mut nonce = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut nonce);
                let req = encode_req_pq_multi(&nonce);
                let mut r = Vec::new();
                if c.send_intermediate_frame(&req).is_ok()
                    && c.recv_intermediate_frame(&mut r).is_ok()
                    && verify_res_pq_packet(&r, &nonce).is_ok()
                {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    let hw_start = capture_device_hardware_snapshot();
    let t_start = Instant::now();
    let proc_start = running.pid.and_then(capture_pid_resources);
    let cores = logical_cpu_cores();

    let raw_dur = cfg.duration_secs.unwrap_or(4);
    let (active_secs, chat_secs, idle_secs) = if raw_dur > 30 {
        let b = raw_dur.min(7200);
        (
            ((b * 50) / 100).clamp(15, 3600),
            ((b * 30) / 100).clamp(10, 2160),
            ((b * 20) / 100).clamp(8, 1440) as f64,
        )
    } else {
        let a = raw_dur.clamp(1, 30);
        let c = (a / 2).clamp(1, 5);
        let i = if raw_dur <= 2 { 1.5 } else { 3.0 };
        (a, c, i)
    };
    let workers = cfg
        .concurrency
        .unwrap_or(if opts.proto.is_live_telegram() { 2 } else { 4 })
        .clamp(1, 8);

    let live_use_faketls = secret_full.to_ascii_lowercase().starts_with("ee");

    // 1. Sustained mixed-stream load
    let active_load = match opts.proto {
        ExternalProto::Socks5 => run_socks5_window(
            running.addr,
            &echo_addrs,
            opts.socks_auth.as_ref(),
            workers,
            Duration::from_secs(active_secs),
            4096,
            true,
            96,
            running.pid,
            "active_load",
            5.0,
            50.0,
        ),
        ExternalProto::Socks5Live => run_socks5_live_window(
            running.addr,
            opts.socks_auth.as_ref(),
            LIVE_TG_DC_TARGETS,
            workers,
            Duration::from_secs(active_secs),
            12,
            running.pid,
            "active_load",
            5.0,
            50.0,
        ),
        ExternalProto::Mtproto => run_mtproto_window(
            running.addr,
            false,
            secret_16,
            domain.clone(),
            false,
            workers,
            Duration::from_secs(active_secs),
            4096,
            true,
            96,
            running.pid,
            "active_load",
            5.0,
            50.0,
        ),
        ExternalProto::MtprotoFakeTls => run_mtproto_window(
            running.addr,
            true,
            secret_16,
            domain.clone(),
            false,
            workers,
            Duration::from_secs(active_secs),
            4096,
            true,
            96,
            running.pid,
            "active_load",
            5.0,
            50.0,
        ),
        ExternalProto::MtprotoLive => run_mtproto_window(
            running.addr,
            live_use_faketls,
            secret_16,
            domain.clone(),
            true,
            workers,
            Duration::from_secs(active_secs),
            64,
            false,
            16,
            running.pid,
            "active_load",
            5.0,
            50.0,
        ),
        ExternalProto::LiveMtproto | ExternalProto::LiveSocks5 => {
            unreachable!("live session protocols return before active_load")
        }
    };

    // 2. Small Chat RPC burst (256 B)
    let chat_load = match opts.proto {
        ExternalProto::Socks5 => run_socks5_window(
            running.addr,
            &echo_addrs,
            opts.socks_auth.as_ref(),
            workers,
            Duration::from_secs(chat_secs),
            256,
            false,
            256,
            running.pid,
            "chat_rpc",
            55.0,
            28.0,
        ),
        ExternalProto::Socks5Live => run_socks5_live_window(
            running.addr,
            opts.socks_auth.as_ref(),
            &LIVE_TG_DC_TARGETS[..2],
            1,
            Duration::from_secs(chat_secs),
            8,
            running.pid,
            "chat_rpc",
            55.0,
            28.0,
        ),
        ExternalProto::Mtproto | ExternalProto::MtprotoFakeTls => run_mtproto_window(
            running.addr,
            opts.proto == ExternalProto::MtprotoFakeTls,
            secret_16,
            domain.clone(),
            false,
            workers,
            Duration::from_secs(chat_secs),
            256,
            false,
            256,
            running.pid,
            "chat_rpc",
            55.0,
            28.0,
        ),
        ExternalProto::MtprotoLive => run_mtproto_window(
            running.addr,
            live_use_faketls,
            secret_16,
            domain.clone(),
            true,
            1,
            Duration::from_secs(chat_secs),
            64,
            false,
            8,
            running.pid,
            "chat_rpc",
            55.0,
            28.0,
        ),
        ExternalProto::LiveMtproto | ExternalProto::LiveSocks5 => {
            unreachable!("live session protocols return before chat_load")
        }
    };

    // 3. Idle dormancy (catches GC cycles, background timers, keepalive ticks)
    let idle_p0 = running.pid.and_then(capture_pid_resources);
    let idle_t0 = Instant::now();
    let idle_target = Duration::from_secs_f64(idle_secs);
    emit_progress(83.0, "idle_sleep", &format!("0/{:.0}s", idle_secs));
    while idle_t0.elapsed() < idle_target {
        let rem = idle_target.saturating_sub(idle_t0.elapsed());
        std::thread::sleep(Duration::from_secs(1).min(rem));
        let el = idle_t0.elapsed().as_secs_f64().min(idle_secs);
        let frac = (el / idle_secs.max(0.1)).clamp(0.0, 1.0);
        emit_progress(83.0 + 11.0 * frac, "idle_sleep", &format!("{:.0}/{:.0}s", el, idle_secs));
    }
    let idle_wall = idle_t0.elapsed().as_secs_f64().max(0.1);
    let idle_p1 = running.pid.and_then(capture_pid_resources);
    let (idle_cpu_ms, idle_ctx) = diff_pid_res(idle_p0, idle_p1);

    // 4. Post-idle wake reconnect (8 fresh handshakes or 4 live multi-DC checks)
    let wake_target_count = if opts.proto.is_live_telegram() {
        4usize
    } else {
        8usize
    };
    let wake_live_dcs: &[i16] = &[2, 4, 1, -2];
    let mut wake_ok = 0u64;
    let mut wake_rec = LatencyRecorder::new(64);
    for wi in 0..wake_target_count {
        emit_progress(
            94.0 + 5.0 * ((wi + 1) as f64 / wake_target_count.max(1) as f64),
            "wake_reconnect",
            &format!("{}/{}", wi + 1, wake_target_count),
        );
        let wt0 = Instant::now();
        let ok = match opts.proto {
            ExternalProto::Socks5 => {
                if let Ok(mut ws) = socks5_connect_with_auth(
                    running.addr,
                    echo_addrs[wi % echo_addrs.len()],
                    opts.socks_auth.as_ref(),
                ) {
                    let p = [0x77u8; 256];
                    let mut r = [0u8; 256];
                    ws.write_all(&p).is_ok() && ws.read_exact(&mut r).is_ok() && r == p
                } else {
                    false
                }
            }
            ExternalProto::Socks5Live => {
                let (dc_id, addr_str) = match wi {
                    0 => LIVE_TG_DC_TARGETS[0],
                    1 => LIVE_TG_DC_TARGETS[1],
                    2 => LIVE_TG_DC_TARGETS[2],
                    _ => LIVE_TG_DC_TARGETS[4],
                };
                let dc_addr: SocketAddr = addr_str.parse().unwrap();
                if let Ok(mut c) = MtprotoConn::connect_over_socks5(
                    running.addr,
                    dc_addr,
                    dc_id,
                    opts.socks_auth.as_ref(),
                ) {
                    let mut nonce = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut nonce);
                    let req = encode_req_pq_multi(&nonce);
                    let mut r = Vec::new();
                    c.send_intermediate_frame(&req).is_ok()
                        && c.recv_intermediate_frame(&mut r).is_ok()
                        && verify_res_pq_packet(&r, &nonce).is_ok()
                } else {
                    false
                }
            }
            ExternalProto::Mtproto | ExternalProto::MtprotoFakeTls => {
                if let Ok(mut c) = MtprotoConn::connect(
                    running.addr,
                    2,
                    opts.proto == ExternalProto::MtprotoFakeTls,
                    &secret_16,
                    &domain,
                ) {
                    let p = vec![0x77u8; 256];
                    let mut r = Vec::new();
                    c.send_intermediate_frame(&p).is_ok()
                        && c.recv_intermediate_frame(&mut r).is_ok()
                        && r == p
                } else {
                    false
                }
            }
            ExternalProto::MtprotoLive | ExternalProto::LiveMtproto | ExternalProto::LiveSocks5 => {
                let dc_id = wake_live_dcs[wi % wake_live_dcs.len()];
                if let Ok(mut c) = MtprotoConn::connect(
                    running.addr,
                    dc_id,
                    live_use_faketls,
                    &secret_16,
                    &domain,
                ) {
                    let mut nonce = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut nonce);
                    let req = encode_req_pq_multi(&nonce);
                    let mut r = Vec::new();
                    c.send_intermediate_frame(&req).is_ok()
                        && c.recv_intermediate_frame(&mut r).is_ok()
                        && verify_res_pq_packet(&r, &nonce).is_ok()
                } else {
                    false
                }
            }
        };
        if ok {
            wake_ok += 1;
            wake_rec.record(wt0.elapsed());
        }
    }
    let wake_lat = wake_rec.summary();

    let proc_end = running.pid.and_then(capture_pid_resources);
    let thread_count = running.pid.map(count_pid_threads).unwrap_or(0);
    let hw_end = capture_device_hardware_snapshot();
    let device_hardware = diff_device_hardware(&hw_start, &hw_end);
    let total_duration_ms = t_start.elapsed().as_millis() as u64;

    // Tear down mock upstreams and child engine process cleanly.
    let (effective_settings, autopilot_snapshot) = capture_running_target_snapshot(&mut running);
    drop(running._guard);
    for (addr, stop) in echo_addrs.into_iter().zip(echo_stops) {
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
    }
    if let Some((addr, stop)) = mock_dc {
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
    }

    let (os_user, os_kern, peak_rss_mb, current_rss_mb, vol_ctx, nonvol_ctx) =
        match (proc_start, proc_end) {
            (Some(p0), Some(p1)) => {
                let mut du = (p1.user_cpu_ms - p0.user_cpu_ms).max(0.0);
                let mut dk = (p1.kernel_cpu_ms - p0.kernel_cpu_ms).max(0.0);
                let sub_total = diff_process_cpu_ms(&p0, &p1);
                if (du + dk) < 1.0 && sub_total > 0.0 {
                    du = sub_total * 0.68;
                    dk = sub_total * 0.32;
                }
                (
                    du,
                    dk,
                    p1.peak_rss_mb.max(p0.peak_rss_mb),
                    p1.current_rss_mb,
                    p1.voluntary_ctxt_switches
                        .saturating_sub(p0.voluntary_ctxt_switches),
                    p1.nonvoluntary_ctxt_switches
                        .saturating_sub(p0.nonvoluntary_ctxt_switches),
                )
            }
            (None, Some(p1)) => (
                p1.user_cpu_ms,
                p1.kernel_cpu_ms,
                p1.peak_rss_mb,
                p1.current_rss_mb,
                p1.voluntary_ctxt_switches,
                p1.nonvoluntary_ctxt_switches,
            ),
            _ => (0.0, 0.0, 0.0, 0.0, 0, 0),
        };
    let rss_delta_mb = proc_start
        .map(|p0| (peak_rss_mb - p0.current_rss_mb).max(0.0))
        .unwrap_or(0.0);

    let active_mb = (active_load.total_bytes as f64) / (1024.0 * 1024.0);
    let active_mbps = (active_load.total_bytes as f64 * 4.0) / active_load.wall_secs / 1_000_000.0;
    let active_cpu_pct = ((active_load.cpu_ms / 1000.0) / active_load.wall_secs / cores) * 100.0;
    let active_cpu_per_mb = if active_mb > 0.01 {
        active_load.cpu_ms / active_mb
    } else {
        0.0
    };
    let active_mj = active_load.cpu_ms * 1.80 + (active_load.ctx_switches as f64 * 0.045);
    let chat_mj = chat_load.cpu_ms * 1.80 + (chat_load.ctx_switches as f64 * 0.045);
    let idle_mj = idle_cpu_ms * 1.80 + (idle_ctx as f64 * 0.045);

    let is_micro_traffic = active_mb < 2.0 || opts.proto.is_live_telegram();
    let energy_mj_per_mb = if !is_micro_traffic {
        active_mj / active_mb.max(0.05)
    } else {
        0.0
    };
    let active_power_mw = active_mj / active_load.wall_secs;
    let idle_sleep_power_mw = (idle_mj / idle_wall) + 0.45;
    let sleep_cpu_pct = ((idle_cpu_ms / 1000.0) / idle_wall / cores) * 100.0;
    let ctx_per_sec = active_load.ctx_switches as f64 / active_load.wall_secs;
    let idle_wakeups_per_sec = idle_ctx as f64 / idle_wall;

    let sent_total = active_load.sent + chat_load.sent;
    let ok_total = active_load.verified + chat_load.verified;
    let err_total = active_load.dropped + chat_load.dropped;
    let delivery_pct = if sent_total > 0 {
        (ok_total as f64 / sent_total as f64) * 100.0
    } else {
        0.0
    };
    let energy_mj_per_1k_rpc = ((active_mj + chat_mj) * 1000.0) / ok_total.max(1) as f64;
    let est_mah_per_100mb = if !is_micro_traffic {
        (energy_mj_per_mb * 100.0) / 13_860.0
    } else {
        0.0
    };
    let wake_pct = (wake_ok as f64 / wake_target_count as f64) * 100.0;
    let thermal_headroom_score = (85.0 - (sleep_cpu_pct * 10.0) - (idle_wakeups_per_sec * 0.25))
        .clamp(0.0, 100.0)
        .round() as u32;
    let thermal_heat_index = ((active_cpu_pct * 0.70)
        + (active_power_mw / 160.0)
        + (ctx_per_sec / 600.0).min(18.0))
        .clamp(1.0, 99.0);

    let unmeasured_attach =
        running.pid.is_none() && (os_user + os_kern) <= 0.0 && active_load.cpu_ms <= 0.0;
    let chat_rps_for_score = chat_load.verified as f64 / chat_load.wall_secs;
    let energy_score = crate::bench::compute_open_energy_score(&crate::bench::OpenScoreInputs {
        is_micro_traffic,
        unmeasured_attach,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc,
        idle_sleep_power_mw,
        sleep_wakeups_per_sec: idle_wakeups_per_sec,
        sleep_cpu_pct,
        thermal_headroom_score,
        wake_pct,
        delivery_pct,
        sustained_mbps: active_mbps,
        rps: chat_rps_for_score,
        p50_ms: active_load.lat.p50_ms,
    });

    let label = crate::bench::sanitize_benchmark_label(
        &opts
            .label
            .clone()
            .or_else(|| cfg.device_label.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                Path::new(&running.artifact_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| running.artifact_path.clone())
            }),
    );

    let pid_tag = running
        .pid
        .map(|p| format!("pid={p}, thr={}", thread_count.max(1)))
        .unwrap_or_else(|| "pid=external".to_string());

    let es = EnergySurvivalReport {
        energy_score,
        survival_score: ((delivery_pct * 5.0) + (wake_pct * 5.0))
            .round()
            .clamp(0.0, 1000.0) as u32,
        energy_mj_per_mb,
        energy_mj_per_1k_rpc,
        est_mah_per_100mb,
        idle_sleep_power_mw,
        active_power_mw,
        sleep_wakeups_per_sec: idle_wakeups_per_sec,
        sleep_cpu_pct,
        packet_delivery_pct: delivery_pct,
        packets_sent: sent_total,
        packets_verified: ok_total,
        packets_dropped: err_total,
        screen_wake_survival_pct: wake_pct,
        wake_first_byte_p50_ms: wake_lat.p50_ms,
        wake_first_byte_p99_ms: wake_lat.p99_ms,
        zombie_sockets_caught: 0,
        zombie_stalls_hit: (wake_target_count as u64).saturating_sub(wake_ok),
        flowseal_4domain_balance_pct: 100.0,
        qos_cpu_reduction_pct: 0.0,
        qos_power_reduction_pct: 0.0,
        thermal_headroom_score,
        thermal_heat_index,
        modem_radio_tail_mw: 0.0,
        autonomous_qos_level_at_42c: 0,
        crypto_cpu_ns_per_kb: 0.0,
        ctx_switches_per_sec: ctx_per_sec,
        energy_breakdown: EnergyBreakdown {
            active_crypto_io_mj: active_mj + chat_mj,
            wakeup_overhead_mj: ((active_load.ctx_switches + chat_load.ctx_switches) as f64) * 0.045,
            handshake_churn_mj: 0.0,
            idle_sleep_mj: idle_mj,
            total_mj: active_mj + chat_mj + idle_mj,
        },
        domain_flows: Vec::new(),
        qos_tiers: vec![QosTierSnapshot {
            qos_level: 0,
            label: format!("External Engine ({}, {pid_tag})", opts.proto.as_str()),
            throughput_mbps: active_mbps,
            rps: active_load.verified as f64 / active_load.wall_secs,
            p99_ms: active_load.lat.p99_ms,
            cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            wakeups_per_sec: ctx_per_sec,
            est_power_mw: active_power_mw,
            delivery_pct,
        }],
    };

    let transport_name = opts.proto.as_str().to_string();
    let scenarios = vec![
        ScenarioResult {
            id: "ext_sustained_stream".to_string(),
            label: format!("External {} Sustained", opts.proto.as_str()),
            transport: transport_name.clone(),
            uplink: pid_tag.clone(),
            tls_enabled: matches!(
                opts.proto,
                ExternalProto::Socks5Live | ExternalProto::MtprotoFakeTls | ExternalProto::MtprotoLive
            ),
            padding_enabled: false,
            split_enabled: false,
            optimistic: false,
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
            recovery_ttr_ms: Some(wake_lat.p95_ms),
            pool_hits: active_load.verified,
            pool_misses: active_load.dropped,
            rss_mb: current_rss_mb,
            rss_delta_mb,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: ctx_per_sec,
            timeseries: active_load.timeseries,
        },
        ScenarioResult {
            id: "ext_chat_rpc".to_string(),
            label: format!("External {} Chat RPC Burst", opts.proto.as_str()),
            transport: transport_name.clone(),
            uplink: pid_tag.clone(),
            tls_enabled: matches!(
                opts.proto,
                ExternalProto::Socks5Live | ExternalProto::MtprotoFakeTls | ExternalProto::MtprotoLive
            ),
            padding_enabled: false,
            split_enabled: false,
            optimistic: false,
            duration_ms: (chat_load.wall_secs * 1000.0) as u64,
            bytes_tx: chat_load.total_bytes / 2,
            bytes_rx: chat_load.total_bytes / 2,
            throughput_mbps: (chat_load.total_bytes as f64 * 4.0) / chat_load.wall_secs / 1_000_000.0,
            rps: chat_load.verified as f64 / chat_load.wall_secs,
            latency_p50_ms: chat_load.lat.p50_ms,
            latency_p95_ms: chat_load.lat.p95_ms,
            latency_p99_ms: chat_load.lat.p99_ms,
            latency_p999_ms: chat_load.lat.p999_ms,
            latency_max_ms: chat_load.lat.max_ms,
            engine_cpu_ms: chat_load.cpu_ms,
            engine_cpu_pct: ((chat_load.cpu_ms / 1000.0) / chat_load.wall_secs / cores) * 100.0,
            cpu_ms_per_mb: chat_load.cpu_ms / ((chat_load.total_bytes as f64 / (1024.0 * 1024.0)).max(0.05)),
            wakeups: chat_load.ctx_switches,
            errors: chat_load.dropped,
            recovery_ttr_ms: None,
            pool_hits: chat_load.verified,
            pool_misses: chat_load.dropped,
            rss_mb: current_rss_mb,
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: chat_load.ctx_switches as f64 / chat_load.wall_secs,
            timeseries: chat_load.timeseries,
        },
        ScenarioResult {
            id: "ext_idle_wake".to_string(),
            label: "External Idle & Wake Reconnect".to_string(),
            transport: transport_name,
            uplink: "Idle".to_string(),
            tls_enabled: false,
            padding_enabled: false,
            split_enabled: false,
            optimistic: false,
            duration_ms: (idle_wall * 1000.0) as u64,
            bytes_tx: 0,
            bytes_rx: 0,
            throughput_mbps: 0.0,
            rps: 0.0,
            latency_p50_ms: wake_lat.p50_ms,
            latency_p95_ms: wake_lat.p95_ms,
            latency_p99_ms: wake_lat.p99_ms,
            latency_p999_ms: wake_lat.p999_ms,
            latency_max_ms: wake_lat.max_ms,
            engine_cpu_ms: idle_cpu_ms,
            engine_cpu_pct: sleep_cpu_pct,
            cpu_ms_per_mb: 0.0,
            wakeups: idle_ctx,
            errors: (wake_target_count as u64).saturating_sub(wake_ok),
            recovery_ttr_ms: Some(wake_lat.p95_ms),
            pool_hits: wake_ok,
            pool_misses: (wake_target_count as u64).saturating_sub(wake_ok),
            rss_mb: current_rss_mb,
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: idle_wakeups_per_sec,
            timeseries: Vec::new(),
        },
    ];

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let chat_rps = chat_load.verified as f64 / chat_load.wall_secs;

    Ok(BenchReport {
        schema_version: 3,
        engine_version: format!("external-{}", opts.proto.as_str()),
        platform: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores,
            worker_threads: thread_count.max(1),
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
            chat_rps,
            p50_ms: active_load.lat.p50_ms,
            p95_ms: active_load.lat.p95_ms,
            p99_ms: active_load.lat.p99_ms,
            avg_engine_cpu_pct: active_cpu_pct,
            cpu_ms_per_mb: active_cpu_per_mb,
            cpu_ms_per_1k_rpc: (chat_load.cpu_ms * 1000.0) / chat_load.verified.max(1) as f64,
            peak_rss_mb,
            recovery_ttr_ms: wake_lat.p95_ms,
            pool_hit_ratio: wake_pct,
            throttling_ratio: 1.0,
            total_errors: err_total,
            total_wakeups: active_load.ctx_switches + chat_load.ctx_switches + idle_ctx,
            offline_wakeups_per_sec: idle_wakeups_per_sec,
            chat_starvation_ratio: 1.0,
            max_rss_delta_mb: rss_delta_mb,
            zombie_sockets_total: 0,
        },
        micro_results: Vec::new(),
        scenarios,
        ab_comparisons: Vec::new(),
        live_probes: Vec::new(),
        diagnostics: vec![WeakSpotDiagnostic {
            id: "external_pid_isolation".to_string(),
            severity: if running.pid.is_some() { "pass" } else { "warn" }.to_string(),
            title: "External Process PID Isolation".to_string(),
            detail: format!(
                "proto={}, {pid_tag}, rss_peak={peak_rss_mb:.1}MB, delivery={delivery_pct:.2}%",
                opts.proto.as_str()
            ),
            metric_value: delivery_pct,
            threshold: 99.0,
        }],
        hardware_offline_verified: !opts.proto.is_live_telegram(),
        binary_meta: Some(BinaryArtifactMeta {
            path: crate::bench::sanitize_artifact_display_path(&running.artifact_path),
            sha256: running.sha256,
            harness_mode: format!("external_pid_{}", opts.proto.as_str()),
            exported_cffi_count: 0,
            supports_internal_bench: false,
        }),
        process_metrics: Some(ProcessResourceMetrics {
            os_cpu_user_ms: os_user,
            os_cpu_kernel_ms: os_kern,
            os_cpu_total_ms: os_user + os_kern,
            peak_rss_mb,
            voluntary_ctxt_switches: vol_ctx,
            nonvoluntary_ctxt_switches: nonvol_ctx,
        }),
        energy_survival: Some(es),
        carrier_sim: None,
        device_hardware,
        effective_settings,
        autopilot_snapshot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_external_target_variants() {
        assert_eq!(
            parse_external_target("mirrly-so:/tmp/libmirrlyengine.so").unwrap(),
            ExternalEngineTarget::MirrlySo(PathBuf::from("/tmp/libmirrlyengine.so"))
        );
        assert_eq!(
            parse_external_target("tg-ws-proxy:/usr/bin/tg-ws-proxy").unwrap(),
            ExternalEngineTarget::Preset {
                kind: "tg-ws-proxy".to_string(),
                path: PathBuf::from("/usr/bin/tg-ws-proxy"),
            }
        );
        assert_eq!(
            parse_external_target("mtg:./mtg").unwrap(),
            ExternalEngineTarget::Preset {
                kind: "mtg".to_string(),
                path: PathBuf::from("./mtg"),
            }
        );
        assert_eq!(
            parse_external_target("cmd:/tmp/proxy --port {port} \"my arg\"").unwrap(),
            ExternalEngineTarget::Command("/tmp/proxy --port {port} \"my arg\"".to_string())
        );
        assert_eq!(
            parse_external_target("attach:127.0.0.1:10808@12345").unwrap(),
            ExternalEngineTarget::Attach {
                addr: "127.0.0.1:10808".parse().unwrap(),
                pid: Some(12345),
                proc_name: None,
            }
        );
        assert_eq!(
            parse_external_target("attach:127.0.0.1:8443@proc:tg-ws-proxy").unwrap(),
            ExternalEngineTarget::Attach {
                addr: "127.0.0.1:8443".parse().unwrap(),
                pid: None,
                proc_name: Some("tg-ws-proxy".to_string()),
            }
        );

        let tokens = split_command_line(r#"/data/local/tmp/mtg simple-run "127.0.0.1:1443" ee1234"#).unwrap();
        assert_eq!(
            tokens,
            vec!["/data/local/tmp/mtg", "simple-run", "127.0.0.1:1443", "ee1234"]
        );
    }

    #[test]
    fn test_faketls_client_hello_passes_server_verifier() {
        let secret = [0x42u8; 16];
        let now_secs = 1_700_000_123u64;
        let (record, expected_rnd, expected_sid) =
            build_fake_tls_client_hello(&secret, "google.com", now_secs);
        let (got_rnd, got_sid) = crate::faketls::verify_fake_tls_client_hello_at(
            &record[..5],
            &record[5..],
            &secret,
            now_secs,
            false,
        )
        .expect("ClientHello must pass FakeTLS HMAC + timestamp check");
        assert_eq!(got_rnd, expected_rnd);
        assert_eq!(got_sid, expected_sid);
    }

    #[test]
    fn test_mock_mtproto_dc_obfuscated2_echo_roundtrip() {
        let (addr, stop) = spawn_mock_mtproto_dc().unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        let (init, mut enc, mut dec) = build_obfuscated2_init(2, None);
        s.write_all(&init).unwrap();

        let msg = b"hello-mtproto-intermediate-roundtrip";
        let mut frame = Vec::with_capacity(4 + msg.len());
        frame.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        frame.extend_from_slice(msg);
        enc.xor(&mut frame);
        s.write_all(&frame).unwrap();

        let mut len_buf = [0u8; 4];
        s.read_exact(&mut len_buf).unwrap();
        dec.xor(&mut len_buf);
        let len = u32::from_le_bytes(len_buf) as usize;
        assert_eq!(len, msg.len());
        let mut resp = vec![0u8; len];
        s.read_exact(&mut resp).unwrap();
        dec.xor(&mut resp);
        assert_eq!(resp, msg);

        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
    }

    #[test]
    fn test_req_pq_multi_and_res_pq_codec() {
        let nonce = [0x11u8; 16];
        let req = encode_req_pq_multi(&nonce);
        assert_eq!(req.len(), 40);
        assert_eq!(LittleEndian::read_u32(&req[20..24]), TL_REQ_PQ_MULTI);
        assert_eq!(&req[24..40], &nonce);

        let mut fake_res = req.clone();
        fake_res[20..24].copy_from_slice(&TL_RES_PQ.to_le_bytes());
        verify_res_pq_packet(&fake_res, &nonce).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    #[test]
    fn test_capture_pid_resources_self() {
        let snap = capture_pid_resources(std::process::id())
            .expect("capture_pid_resources(self) must succeed on Linux/Android/Windows");
        assert!(snap.current_rss_mb > 0.1 || snap.peak_rss_mb > 0.1);
    }

    #[test]
    fn test_socks5_live_proto_and_dc_targets() {
        assert_eq!(ExternalProto::parse("socks5-live").unwrap(), ExternalProto::Socks5Live);
        assert!(ExternalProto::Socks5Live.is_socks5());
        assert!(ExternalProto::Socks5Live.is_live_telegram());
        assert!(!ExternalProto::Socks5.is_live_telegram());
        assert_eq!(ExternalProto::parse("live-socks5").unwrap(), ExternalProto::LiveSocks5);
        assert_eq!(ExternalProto::parse("live-mtproto").unwrap(), ExternalProto::LiveMtproto);
        assert!(ExternalProto::LiveSocks5.is_live_session());
        assert!(ExternalProto::LiveMtproto.is_live_session());
        for &(dc_id, addr) in LIVE_TG_DC_TARGETS {
            assert!(dc_id != 0);
            assert!(addr.parse::<SocketAddr>().is_ok(), "invalid DC target {addr}");
        }
    }

    #[test]
    fn test_live_session_tcp_tap_counts_bytes_and_ttfb() {
        let (echo_addr, echo_stop) = spawn_local_echo_server().unwrap();
        let (tap_addr, counters, cancel, handle) = spawn_live_tcp_tap(0, echo_addr).unwrap();

        let mut cli = TcpStream::connect(tap_addr).unwrap();
        cli.set_nodelay(true).unwrap();
        let msg = b"live-session-tap-payload-1234";
        cli.write_all(msg).unwrap();
        let mut resp = vec![0u8; msg.len()];
        cli.read_exact(&mut resp).unwrap();
        assert_eq!(resp, msg);
        drop(cli);

        std::thread::sleep(Duration::from_millis(40));
        cancel.cancel();
        let _ = handle.join();
        echo_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&echo_addr, Duration::from_millis(50));

        assert_eq!(counters.total_conns.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_conns.load(Ordering::Relaxed), 0);
        assert_eq!(counters.bytes_up.load(Ordering::Relaxed), msg.len() as u64);
        assert_eq!(counters.bytes_down.load(Ordering::Relaxed), msg.len() as u64);
        let lat = counters.ttfb_rec.lock().summary();
        assert!(lat.p50_ms > 0.0, "expected recorded TTFB > 0, got {}", lat.p50_ms);
    }
}
