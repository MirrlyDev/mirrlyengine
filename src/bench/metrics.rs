use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LatencySummary {
    pub count: u64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

/// Bounded reservoir-sampling latency recorder with exact min/max/mean and quantile estimates.
pub struct LatencyRecorder {
    cap: usize,
    samples_ns: Vec<u64>,
    seen: u64,
    sum_ns: u128,
    min_ns: u64,
    max_ns: u64,
    rng_state: u64,
}

impl LatencyRecorder {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(64);
        Self {
            cap,
            samples_ns: Vec::with_capacity(cap.min(4096)),
            seen: 0,
            sum_ns: 0,
            min_ns: u64::MAX,
            max_ns: 0,
            rng_state: 0x9e37_79b9_7f4a_7c15,
        }
    }

    #[inline]
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }

    #[inline]
    pub fn record_ns(&mut self, ns: u64) {
        self.seen += 1;
        self.sum_ns += ns as u128;
        if ns < self.min_ns {
            self.min_ns = ns;
        }
        if ns > self.max_ns {
            self.max_ns = ns;
        }
        if self.samples_ns.len() < self.cap {
            self.samples_ns.push(ns);
        } else {
            let idx = (self.next_rand() % self.seen) as usize;
            if idx < self.cap {
                self.samples_ns[idx] = ns;
            }
        }
    }

    #[inline]
    pub fn record(&mut self, d: Duration) {
        self.record_ns(d.as_nanos().min(u64::MAX as u128) as u64);
    }

    pub fn merge_from(&mut self, other: &LatencyRecorder) {
        if other.seen == 0 {
            return;
        }
        self.seen += other.seen;
        self.sum_ns += other.sum_ns;
        self.min_ns = self.min_ns.min(other.min_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        for &s in &other.samples_ns {
            if self.samples_ns.len() < self.cap {
                self.samples_ns.push(s);
            } else {
                let idx = (self.next_rand() % self.seen) as usize;
                if idx < self.cap {
                    self.samples_ns[idx] = s;
                }
            }
        }
    }

    pub fn summary(&self) -> LatencySummary {
        if self.seen == 0 || self.samples_ns.is_empty() {
            return LatencySummary::default();
        }
        let mut sorted = self.samples_ns.clone();
        sorted.sort_unstable();
        let pct = |q: f64| -> f64 {
            let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
            sorted[idx.min(sorted.len() - 1)] as f64 / 1_000_000.0
        };
        LatencySummary {
            count: self.seen,
            min_ms: self.min_ns as f64 / 1_000_000.0,
            mean_ms: (self.sum_ns as f64 / self.seen as f64) / 1_000_000.0,
            p50_ms: pct(0.50),
            p95_ms: pct(0.95),
            p99_ms: pct(0.99),
            p999_ms: pct(0.999),
            max_ms: self.max_ns as f64 / 1_000_000.0,
        }
    }
}

/// Returns current process resident set size (RSS) in bytes, or 0 if unavailable.
pub fn process_rss_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages_str) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages_str.parse::<u64>() {
                    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                    if page_size > 0 {
                        return pages.saturating_mul(page_size as u64);
                    }
                }
            }
        }
        0
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ProcessMemoryCounters {
            cb: u32,
            PageFaultCount: u32,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
        }
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        unsafe {
            let mut pmc = std::mem::zeroed::<ProcessMemoryCounters>();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                return pmc.WorkingSetSize as u64;
            }
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    {
        0
    }
}

#[inline]
pub fn logical_cpu_cores() -> f64 {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1) as f64
}

#[inline]
pub fn current_thread_cpu_ns() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut ts = std::mem::zeroed::<libc::timespec>();
        if libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
        }
        0
    }
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetCurrentThread() -> *mut core::ffi::c_void;
            fn GetThreadTimes(
                h_thread: *mut core::ffi::c_void,
                lp_creation_time: *mut u64,
                lp_exit_time: *mut u64,
                lp_kernel_time: *mut u64,
                lp_user_time: *mut u64,
            ) -> i32;
        }
        let mut c = 0u64;
        let mut e = 0u64;
        let mut k = 0u64;
        let mut u = 0u64;
        if GetThreadTimes(GetCurrentThread(), &mut c, &mut e, &mut k, &mut u) != 0 {
            return k.saturating_add(u).saturating_mul(100);
        }
        0
    }
}

/// Cross-platform per-worker CPU time & Tokio park/unpark wakeup tracker attached
/// strictly to the isolated `mirrly-bench-eng` runtime, avoiding any contamination
/// from the load generator or mock upstream runtime (`mirrly-bench-io`).
pub struct EngineCpuTracker {
    wakeups: AtomicU64,
    exited_cpu_ns: AtomicU64,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    live_threads: Mutex<Vec<usize>>,
    #[cfg(windows)]
    live_handles: Mutex<Vec<usize>>,
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    parked_cpu_ns: AtomicU64,
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
std::thread_local! {
    static THREAD_CPU_ANCHOR_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl EngineCpuTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            wakeups: AtomicU64::new(0),
            exited_cpu_ns: AtomicU64::new(0),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            live_threads: Mutex::new(Vec::new()),
            #[cfg(windows)]
            live_handles: Mutex::new(Vec::new()),
            #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
            parked_cpu_ns: AtomicU64::new(0),
        })
    }

    pub fn build_engine_runtime(self: &Arc<Self>, threads: usize) -> Result<tokio::runtime::Runtime, String> {
        let t1 = Arc::clone(self);
        let t2 = Arc::clone(self);
        let t3 = Arc::clone(self);
        let t4 = Arc::clone(self);

        let (event_interval, global_interval) = if cfg!(any(target_os = "android", target_os = "ios")) {
            (127u32, 61u32)
        } else {
            (61u32, 31u32)
        };

        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads.clamp(1, 16))
            .thread_name("mirrly-bench-eng")
            .event_interval(event_interval)
            .global_queue_interval(global_interval)
            .max_blocking_threads(16)
            .enable_all()
            .on_thread_start(move || t1.on_worker_start())
            .on_thread_stop(move || t2.on_worker_stop())
            .on_thread_unpark(move || t3.on_worker_unpark())
            .on_thread_park(move || t4.on_worker_park())
            .build()
            .map_err(|e| format!("failed to build isolated bench engine runtime: {e}"))
    }

    fn on_worker_start(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let tid = unsafe { libc::pthread_self() as usize };
            self.live_threads.lock().push(tid);
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn GetCurrentProcess() -> *mut core::ffi::c_void;
                fn GetCurrentThread() -> *mut core::ffi::c_void;
                fn DuplicateHandle(
                    h_source_process: *mut core::ffi::c_void,
                    h_source_handle: *mut core::ffi::c_void,
                    h_target_process: *mut core::ffi::c_void,
                    lp_target_handle: *mut *mut core::ffi::c_void,
                    dw_desired_access: u32,
                    b_inherit_handle: i32,
                    dw_options: u32,
                ) -> i32;
            }
            unsafe {
                let mut dup: *mut core::ffi::c_void = std::ptr::null_mut();
                const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
                if DuplicateHandle(
                    GetCurrentProcess(),
                    GetCurrentThread(),
                    GetCurrentProcess(),
                    &mut dup,
                    THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    0,
                ) != 0
                    && !dup.is_null()
                {
                    self.live_handles.lock().push(dup as usize);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            THREAD_CPU_ANCHOR_NS.with(|c| c.set(current_thread_cpu_ns()));
        }
    }

    fn on_worker_stop(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let final_ns = current_thread_cpu_ns();
            let tid = unsafe { libc::pthread_self() as usize };
            let mut list = self.live_threads.lock();
            if let Some(pos) = list.iter().position(|&t| t == tid) {
                list.swap_remove(pos);
            }
            self.exited_cpu_ns.fetch_add(final_ns, Ordering::Relaxed);
        }
        #[cfg(windows)]
        {
            // Keep handle in `live_handles` until Drop so GetThreadTimes still reads
            // lifetime CPU of the exited thread without double-counting.
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let final_ns = current_thread_cpu_ns();
            let prev = THREAD_CPU_ANCHOR_NS.with(|c| c.replace(final_ns));
            self.parked_cpu_ns
                .fetch_add(final_ns.saturating_sub(prev), Ordering::Relaxed);
        }
    }

    fn on_worker_unpark(&self) {
        self.wakeups.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let now = current_thread_cpu_ns();
            THREAD_CPU_ANCHOR_NS.with(|c| c.set(now));
        }
    }

    fn on_worker_park(&self) {
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let now = current_thread_cpu_ns();
            let prev = THREAD_CPU_ANCHOR_NS.with(|c| c.replace(now));
            self.parked_cpu_ns
                .fetch_add(now.saturating_sub(prev), Ordering::Relaxed);
        }
    }

    /// Returns `(total_engine_cpu_ns, total_wakeups)`.
    pub fn snapshot(&self) -> (u64, u64) {
        let wakeups = self.wakeups.load(Ordering::Relaxed);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut total = self.exited_cpu_ns.load(Ordering::Relaxed);
            let list = self.live_threads.lock();
            for &tid_usize in list.iter() {
                unsafe {
                    let mut cid: libc::clockid_t = std::mem::zeroed();
                    if libc::pthread_getcpuclockid(tid_usize as libc::pthread_t, &mut cid) == 0 {
                        let mut ts = std::mem::zeroed::<libc::timespec>();
                        if libc::clock_gettime(cid, &mut ts) == 0 {
                            let ns = (ts.tv_sec as u64)
                                .saturating_mul(1_000_000_000)
                                .saturating_add(ts.tv_nsec as u64);
                            total = total.saturating_add(ns);
                        }
                    }
                }
            }
            (total, wakeups)
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn GetThreadTimes(
                    h_thread: *mut core::ffi::c_void,
                    lp_creation_time: *mut u64,
                    lp_exit_time: *mut u64,
                    lp_kernel_time: *mut u64,
                    lp_user_time: *mut u64,
                ) -> i32;
            }
            let mut total = self.exited_cpu_ns.load(Ordering::Relaxed);
            let list = self.live_handles.lock();
            for &h_usize in list.iter() {
                let mut c = 0u64;
                let mut e = 0u64;
                let mut k = 0u64;
                let mut u = 0u64;
                unsafe {
                    if GetThreadTimes(
                        h_usize as *mut core::ffi::c_void,
                        &mut c,
                        &mut e,
                        &mut k,
                        &mut u,
                    ) != 0
                    {
                        total = total.saturating_add(k.saturating_add(u).saturating_mul(100));
                    }
                }
            }
            (total, wakeups)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let total = self.parked_cpu_ns.load(Ordering::Relaxed);
            (total, wakeups)
        }
    }
}

#[cfg(windows)]
impl Drop for EngineCpuTracker {
    fn drop(&mut self) {
        extern "system" {
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        let handles = std::mem::take(&mut *self.live_handles.lock());
        for h in handles {
            unsafe {
                CloseHandle(h as *mut core::ffi::c_void);
            }
        }
    }
}

/// Captures start/end deltas across a single benchmark phase.
pub struct PhaseCpuWindow {
    tracker: Arc<EngineCpuTracker>,
    start_cpu_ns: u64,
    start_wakeups: u64,
    started_at: Instant,
}

impl PhaseCpuWindow {
    pub fn begin(tracker: &Arc<EngineCpuTracker>) -> Self {
        let (start_cpu_ns, start_wakeups) = tracker.snapshot();
        Self {
            tracker: Arc::clone(tracker),
            start_cpu_ns,
            start_wakeups,
            started_at: Instant::now(),
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Returns `(cpu_ms, cpu_pct_of_total_cores, delta_wakeups)`.
    pub fn finish(&self) -> (f64, f64, u64) {
        let wall_ns = self.started_at.elapsed().as_nanos().max(1) as f64;
        let (end_cpu_ns, end_wakeups) = self.tracker.snapshot();
        let delta_cpu_ns = end_cpu_ns.saturating_sub(self.start_cpu_ns) as f64;
        let cpu_ms = delta_cpu_ns / 1_000_000.0;
        let cpu_pct = ((delta_cpu_ns / wall_ns) / logical_cpu_cores()) * 100.0;
        (cpu_ms, cpu_pct, end_wakeups.saturating_sub(self.start_wakeups))
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ProcessResourceSnapshot {
    pub user_cpu_ms: f64,
    pub kernel_cpu_ms: f64,
    pub peak_rss_mb: f64,
    pub current_rss_mb: f64,
    pub voluntary_ctxt_switches: u64,
    pub nonvoluntary_ctxt_switches: u64,
    #[serde(default)]
    pub cpu_cycles: u64,
}

#[cfg(windows)]
pub fn windows_cycles_per_ms() -> f64 {
    static CYCLES_PER_MS: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *CYCLES_PER_MS.get_or_init(|| {
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn QueryProcessCycleTime(
                h_process: *mut core::ffi::c_void,
                cycle_time: *mut u64,
            ) -> i32;
        }
        unsafe {
            let proc_h = GetCurrentProcess();
            let mut c0 = 0u64;
            let _ = QueryProcessCycleTime(proc_h, &mut c0);
            let t0 = Instant::now();
            let mut acc = 0u64;
            while t0.elapsed() < Duration::from_millis(4) {
                acc = acc.wrapping_add(1);
                std::hint::black_box(acc);
            }
            let mut c1 = 0u64;
            let _ = QueryProcessCycleTime(proc_h, &mut c1);
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let d_cycles = c1.saturating_sub(c0) as f64;
            if d_cycles > 10_000.0 && elapsed_ms > 0.5 {
                (d_cycles / elapsed_ms).clamp(500_000.0, 8_000_000.0)
            } else {
                3_000_000.0
            }
        }
    })
}

/// Computes delta CPU time (ms) between two process snapshots, falling back to `QueryProcessCycleTime`
/// on Windows when coarse 15.6ms `GetProcessTimes` ticks underflow.
pub fn diff_process_cpu_ms(p0: &ProcessResourceSnapshot, p1: &ProcessResourceSnapshot) -> f64 {
    let tick_ms =
        ((p1.user_cpu_ms + p1.kernel_cpu_ms) - (p0.user_cpu_ms + p0.kernel_cpu_ms)).max(0.0);
    #[cfg(windows)]
    {
        if tick_ms < 32.0 && p1.cpu_cycles > p0.cpu_cycles {
            let d_cycles = (p1.cpu_cycles - p0.cpu_cycles) as f64;
            let sub_ms = (d_cycles / windows_cycles_per_ms()).max(0.0);
            return if tick_ms == 0.0 {
                sub_ms
            } else {
                sub_ms.max(tick_ms * 0.25)
            };
        }
    }
    tick_ms
}

/// Captures OS-level process CPU times, peak RSS, and scheduler context switches across all 5 OS families.
pub fn capture_process_resources() -> ProcessResourceSnapshot {
    let current_rss_mb = process_rss_bytes() as f64 / (1024.0 * 1024.0);

    #[cfg(windows)]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ProcessMemoryCounters {
            cb: u32,
            PageFaultCount: u32,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
        }
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
            fn GetProcessTimes(
                h_process: *mut core::ffi::c_void,
                lp_creation_time: *mut u64,
                lp_exit_time: *mut u64,
                lp_kernel_time: *mut u64,
                lp_user_time: *mut u64,
            ) -> i32;
            fn QueryProcessCycleTime(
                h_process: *mut core::ffi::c_void,
                cycle_time: *mut u64,
            ) -> i32;
        }
        let mut user_cpu_ms = 0.0;
        let mut kernel_cpu_ms = 0.0;
        let mut peak_rss_mb = current_rss_mb;
        let mut cpu_cycles = 0u64;
        unsafe {
            let proc_h = GetCurrentProcess();
            let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
            if GetProcessTimes(proc_h, &mut c, &mut e, &mut k, &mut u) != 0 {
                user_cpu_ms = (u as f64) / 10_000.0;
                kernel_cpu_ms = (k as f64) / 10_000.0;
            }
            let _ = QueryProcessCycleTime(proc_h, &mut cpu_cycles);
            let mut pmc = std::mem::zeroed::<ProcessMemoryCounters>();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            if K32GetProcessMemoryInfo(proc_h, &mut pmc, pmc.cb) != 0 {
                peak_rss_mb = (pmc.PeakWorkingSetSize as f64) / (1024.0 * 1024.0);
            }
        }
        ProcessResourceSnapshot {
            user_cpu_ms,
            kernel_cpu_ms,
            peak_rss_mb: peak_rss_mb.max(current_rss_mb),
            current_rss_mb,
            voluntary_ctxt_switches: 0,
            nonvoluntary_ctxt_switches: 0,
            cpu_cycles,
        }
    }

    #[cfg(unix)]
    {
        let mut user_cpu_ms = 0.0;
        let mut kernel_cpu_ms = 0.0;
        let mut peak_rss_mb = current_rss_mb;
        let mut voluntary = 0u64;
        let mut nonvoluntary = 0u64;
        unsafe {
            let mut ru = std::mem::zeroed::<libc::rusage>();
            if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
                user_cpu_ms =
                    (ru.ru_utime.tv_sec as f64) * 1000.0 + (ru.ru_utime.tv_usec as f64) / 1000.0;
                kernel_cpu_ms =
                    (ru.ru_stime.tv_sec as f64) * 1000.0 + (ru.ru_stime.tv_usec as f64) / 1000.0;
                voluntary = ru.ru_nvcsw.max(0) as u64;
                nonvoluntary = ru.ru_nivcsw.max(0) as u64;
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                {
                    peak_rss_mb = (ru.ru_maxrss.max(0) as f64) / (1024.0 * 1024.0);
                }
                #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                {
                    peak_rss_mb = (ru.ru_maxrss.max(0) as f64) / 1024.0;
                }
            }
        }
        ProcessResourceSnapshot {
            user_cpu_ms,
            kernel_cpu_ms,
            peak_rss_mb: peak_rss_mb.max(current_rss_mb),
            current_rss_mb,
            voluntary_ctxt_switches: voluntary,
            nonvoluntary_ctxt_switches: nonvoluntary,
            cpu_cycles: 0,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Clone, Copy, Default)]
struct ThreadCounterSample {
    user_cpu_ms: f64,
    kernel_cpu_ms: f64,
    voluntary_ctxt_switches: u64,
    nonvoluntary_ctxt_switches: u64,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline]
fn is_engine_worker_comm(comm: &str) -> bool {
    if comm.starts_with("bench-") || comm.starts_with("mirrly-bench-io") {
        return false;
    }
    comm.starts_with("mirrly-rt")
        || comm.starts_with("mirrly-bench-e")
        || comm.starts_with("tokio-runtime-w")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_linux_thread_counters(tid: u32) -> Option<ThreadCounterSample> {
    let tid_i32 = tid as i32;
    let total_clk: libc::clockid_t = ((!(tid_i32) << 3) | 6) as libc::clockid_t;
    let virt_clk: libc::clockid_t = ((!(tid_i32) << 3) | 5) as libc::clockid_t;
    let mut ts_total = unsafe { std::mem::zeroed::<libc::timespec>() };
    let mut ts_user = unsafe { std::mem::zeroed::<libc::timespec>() };
    let (user_cpu_ms, kernel_cpu_ms) = unsafe {
        if libc::clock_gettime(total_clk, &mut ts_total) == 0
            && libc::clock_gettime(virt_clk, &mut ts_user) == 0
        {
            let total_ns = (ts_total.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts_total.tv_nsec as u64);
            let user_ns = (ts_user.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts_user.tv_nsec as u64)
                .min(total_ns);
            let kern_ns = total_ns.saturating_sub(user_ns);
            (user_ns as f64 / 1_000_000.0, kern_ns as f64 / 1_000_000.0)
        } else {
            let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).ok()?;
            let rp = stat.rfind(')')?;
            let fields: Vec<&str> = stat[rp + 1..].split_whitespace().collect();
            let utime = fields.get(11)?.parse::<u64>().ok()?;
            let stime = fields.get(12)?.parse::<u64>().ok()?;
            let clk_tck = libc::sysconf(libc::_SC_CLK_TCK).max(1) as f64;
            (
                (utime as f64 * 1000.0) / clk_tck,
                (stime as f64 * 1000.0) / clk_tck,
            )
        }
    };

    let mut voluntary = 0u64;
    let mut nonvoluntary = 0u64;
    if let Ok(status) = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("voluntary_ctxt_switches:") {
                voluntary = rest.trim().parse::<u64>().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("nonvoluntary_ctxt_switches:") {
                nonvoluntary = rest.trim().parse::<u64>().unwrap_or(0);
            }
        }
    }

    Some(ThreadCounterSample {
        user_cpu_ms,
        kernel_cpu_ms,
        voluntary_ctxt_switches: voluntary,
        nonvoluntary_ctxt_switches: nonvoluntary,
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_linux_peak_rss_mb(current_rss_mb: f64) -> f64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kb_str = rest.split_whitespace().next().unwrap_or("");
                if let Ok(kb) = kb_str.parse::<u64>() {
                    return (kb as f64 / 1024.0).max(current_rss_mb);
                }
            }
        }
    }
    let mut ru = unsafe { std::mem::zeroed::<libc::rusage>() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } == 0 {
        return (ru.ru_maxrss.max(0) as f64 / 1024.0).max(current_rss_mb);
    }
    current_rss_mb
}

/// Tracks cumulative CPU time and scheduler context switches exclusively for `mirrlyengine`
/// worker threads (`mirrly-rt`, `mirrly-bench-eng`, baseline `tokio-runtime-w`), excluding
/// benchmark client generators, mock upstreams, `mirrly-bench-io`, and the main CLI thread.
pub struct EngineThreadAccumulator {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    main_tid: u32,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    seen: std::collections::HashMap<u32, ThreadCounterSample>,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    last: ProcessResourceSnapshot,
}

impl Default for EngineThreadAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineThreadAccumulator {
    pub fn new() -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Self {
                main_tid: std::process::id(),
                seen: std::collections::HashMap::new(),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Self {
                last: capture_process_resources(),
            }
        }
    }

    pub fn sample(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
                return;
            };
            for entry in entries.flatten() {
                let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if tid == self.main_tid {
                    continue;
                }
                let Ok(comm_raw) = std::fs::read_to_string(entry.path().join("comm")) else {
                    continue;
                };
                if !is_engine_worker_comm(comm_raw.trim()) {
                    continue;
                }
                let Some(sample) = read_linux_thread_counters(tid) else {
                    continue;
                };
                let prev = self.seen.entry(tid).or_default();
                prev.user_cpu_ms = prev.user_cpu_ms.max(sample.user_cpu_ms);
                prev.kernel_cpu_ms = prev.kernel_cpu_ms.max(sample.kernel_cpu_ms);
                prev.voluntary_ctxt_switches =
                    prev.voluntary_ctxt_switches.max(sample.voluntary_ctxt_switches);
                prev.nonvoluntary_ctxt_switches = prev
                    .nonvoluntary_ctxt_switches
                    .max(sample.nonvoluntary_ctxt_switches);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            self.last = capture_process_resources();
        }
    }

    pub fn snapshot(&mut self) -> ProcessResourceSnapshot {
        self.sample();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let current_rss_mb = process_rss_bytes() as f64 / (1024.0 * 1024.0);
            let peak_rss_mb = read_linux_peak_rss_mb(current_rss_mb);
            let mut out = ProcessResourceSnapshot {
                peak_rss_mb,
                current_rss_mb,
                ..Default::default()
            };
            for s in self.seen.values() {
                out.user_cpu_ms += s.user_cpu_ms;
                out.kernel_cpu_ms += s.kernel_cpu_ms;
                out.voluntary_ctxt_switches = out
                    .voluntary_ctxt_switches
                    .saturating_add(s.voluntary_ctxt_switches);
                out.nonvoluntary_ctxt_switches = out
                    .nonvoluntary_ctxt_switches
                    .saturating_add(s.nonvoluntary_ctxt_switches);
            }
            out
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            self.last
        }
    }
}

/// Captures CPU time and scheduler context switches strictly for `mirrlyengine` runtime
/// threads (`mirrly-rt`, `mirrly-bench-eng`, baseline `tokio-runtime-w`) on Linux/Android,
/// excluding benchmark client generators and echo servers in the same process.
pub fn capture_engine_threads_resources() -> ProcessResourceSnapshot {
    let mut acc = EngineThreadAccumulator::new();
    acc.snapshot()
}

/// Captures OS-level CPU times, RSS, and scheduler context switches for an arbitrary target PID.
pub fn capture_pid_resources(pid: u32) -> Option<ProcessResourceSnapshot> {
    if pid == 0 {
        return None;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rp = stat.rfind(')')?;
        let fields: Vec<&str> = stat[rp + 1..].split_whitespace().collect();
        let utime = fields.get(11)?.parse::<u64>().ok()?;
        let stime = fields.get(12)?.parse::<u64>().ok()?;
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK).max(1) as f64 };
        let user_cpu_ms = (utime as f64 * 1000.0) / clk_tck;
        let kernel_cpu_ms = (stime as f64 * 1000.0) / clk_tck;

        let mut current_rss_mb = 0.0;
        let mut peak_rss_mb = 0.0;
        if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                        current_rss_mb = kb as f64 / 1024.0;
                    }
                } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                        peak_rss_mb = kb as f64 / 1024.0;
                    }
                }
            }
        }

        let mut voluntary = 0u64;
        let mut nonvoluntary = 0u64;
        let mut saw_task = false;
        if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for entry in tasks.flatten() {
                if let Ok(ts) = std::fs::read_to_string(entry.path().join("status")) {
                    saw_task = true;
                    for line in ts.lines() {
                        if let Some(rest) = line.strip_prefix("voluntary_ctxt_switches:") {
                            voluntary = voluntary.saturating_add(rest.trim().parse::<u64>().unwrap_or(0));
                        } else if let Some(rest) = line.strip_prefix("nonvoluntary_ctxt_switches:") {
                            nonvoluntary = nonvoluntary.saturating_add(rest.trim().parse::<u64>().unwrap_or(0));
                        }
                    }
                }
            }
        }
        if !saw_task {
            if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("voluntary_ctxt_switches:") {
                        voluntary = voluntary.saturating_add(rest.trim().parse::<u64>().unwrap_or(0));
                    } else if let Some(rest) = line.strip_prefix("nonvoluntary_ctxt_switches:") {
                        nonvoluntary = nonvoluntary.saturating_add(rest.trim().parse::<u64>().unwrap_or(0));
                    }
                }
            }
        }

        Some(ProcessResourceSnapshot {
            user_cpu_ms,
            kernel_cpu_ms,
            peak_rss_mb: peak_rss_mb.max(current_rss_mb),
            current_rss_mb,
            voluntary_ctxt_switches: voluntary,
            nonvoluntary_ctxt_switches: nonvoluntary,
            cpu_cycles: 0,
        })
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ProcessMemoryCounters {
            cb: u32,
            PageFaultCount: u32,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
        }
        extern "system" {
            fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut core::ffi::c_void;
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
            fn GetProcessTimes(
                h_process: *mut core::ffi::c_void,
                lp_creation_time: *mut u64,
                lp_exit_time: *mut u64,
                lp_kernel_time: *mut u64,
                lp_user_time: *mut u64,
            ) -> i32;
            fn QueryProcessCycleTime(
                h_process: *mut core::ffi::c_void,
                cycle_time: *mut u64,
            ) -> i32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const PROCESS_VM_READ: u32 = 0x0010;
        unsafe {
            let mut proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
            if proc_h.is_null() {
                proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            }
            if proc_h.is_null() {
                return None;
            }
            let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
            let got_times = GetProcessTimes(proc_h, &mut c, &mut e, &mut k, &mut u) != 0;
            let mut cpu_cycles = 0u64;
            let got_cycles = QueryProcessCycleTime(proc_h, &mut cpu_cycles) != 0;
            let mut pmc = std::mem::zeroed::<ProcessMemoryCounters>();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            let got_mem = K32GetProcessMemoryInfo(proc_h, &mut pmc, pmc.cb) != 0;
            CloseHandle(proc_h);
            if !got_times && !got_cycles && !got_mem {
                return None;
            }
            let current_rss_mb = if got_mem {
                (pmc.WorkingSetSize as f64) / (1024.0 * 1024.0)
            } else {
                0.0
            };
            let peak_rss_mb = if got_mem {
                ((pmc.PeakWorkingSetSize as f64) / (1024.0 * 1024.0)).max(current_rss_mb)
            } else {
                current_rss_mb
            };
            Some(ProcessResourceSnapshot {
                user_cpu_ms: if got_times { (u as f64) / 10_000.0 } else { 0.0 },
                kernel_cpu_ms: if got_times { (k as f64) / 10_000.0 } else { 0.0 },
                peak_rss_mb,
                current_rss_mb,
                voluntary_ctxt_switches: 0,
                nonvoluntary_ctxt_switches: 0,
                cpu_cycles: if got_cycles { cpu_cycles } else { 0 },
            })
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    {
        let _ = pid;
        None
    }
}

/// Counts live OS threads belonging to `pid` across Linux, Android, and Windows.
pub fn count_pid_threads(pid: u32) -> usize {
    if pid == 0 {
        return 0;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .map(|rd| rd.count())
            .unwrap_or(0)
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ThreadEntry32 {
            dwSize: u32,
            cntUsage: u32,
            th32ThreadID: u32,
            th32OwnerProcessID: u32,
            tpBasePri: i32,
            tpDeltaPri: i32,
            dwFlags: u32,
        }
        extern "system" {
            fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut core::ffi::c_void;
            fn Thread32First(h_snapshot: *mut core::ffi::c_void, lpte: *mut ThreadEntry32) -> i32;
            fn Thread32Next(h_snapshot: *mut core::ffi::c_void, lpte: *mut ThreadEntry32) -> i32;
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
        let invalid = (-1isize) as *mut core::ffi::c_void;
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap.is_null() || snap == invalid {
                return 0;
            }
            let mut te = std::mem::zeroed::<ThreadEntry32>();
            te.dwSize = std::mem::size_of::<ThreadEntry32>() as u32;
            let mut count = 0usize;
            let mut ok = Thread32First(snap, &mut te);
            while ok != 0 {
                if te.th32OwnerProcessID == pid {
                    count += 1;
                }
                te.dwSize = std::mem::size_of::<ThreadEntry32>() as u32;
                ok = Thread32Next(snap, &mut te);
            }
            CloseHandle(snap);
            count
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    {
        0
    }
}

/// Resolves a running process PID by exact process/package name, basename, or `comm`.
pub fn resolve_pid_by_name(name: &str) -> Option<u32> {
    let needle = name.trim();
    if needle.is_empty() {
        return None;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return None;
        };
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Ok(cmd) = std::fs::read(entry.path().join("cmdline")) {
                if let Some(first) = cmd.split(|&b| b == 0).next() {
                    let arg0 = String::from_utf8_lossy(first);
                    let base = std::path::Path::new(arg0.as_ref())
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if arg0 == needle || base == needle {
                        return Some(pid);
                    }
                }
            }
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                if comm.trim() == needle {
                    return Some(pid);
                }
            }
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = needle;
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct DeviceHardwareSnapshot {
    pub soc_temp_c: f64,
    pub modem_temp_c: f64,
    pub pmic_temp_c: f64,
    pub battery_temp_c: f64,
    pub avg_cpu_freq_mhz: f64,
    pub charge_counter_uah: i64,
    pub battery_voltage_mv: i32,
    pub battery_level_pct: i32,
    pub is_charging: bool,
}

#[cfg(target_os = "android")]
fn parse_thermal_millicelsius(raw: &str) -> Option<f64> {
    let val = raw.trim().parse::<i64>().ok()?;
    let c = if val > 1000 {
        val as f64 / 1000.0
    } else if val > 120 {
        val as f64 / 10.0
    } else {
        val as f64
    };
    if (5.0..=140.0).contains(&c) {
        Some(c)
    } else {
        None
    }
}

pub fn capture_device_hardware_snapshot() -> DeviceHardwareSnapshot {
    #[cfg(target_os = "android")]
    {
        let mut snap = DeviceHardwareSnapshot::default();
        let mut soc_sum = 0.0;
        let mut soc_cnt = 0usize;
        let mut modem_sum = 0.0;
        let mut modem_cnt = 0usize;
        let mut pmic_sum = 0.0;
        let mut pmic_cnt = 0usize;

        if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !name.to_string_lossy().starts_with("thermal_zone") {
                    continue;
                }
                let p = entry.path();
                let Ok(ty) = std::fs::read_to_string(p.join("type")) else {
                    continue;
                };
                let ty = ty.trim();
                let Ok(val_str) = std::fs::read_to_string(p.join("temp")) else {
                    continue;
                };
                let Some(temp_c) = parse_thermal_millicelsius(&val_str) else {
                    continue;
                };
                if ty.starts_with("cpuss-") || ty.starts_with("cpu-0-0") || ty.starts_with("cpu-1-0") {
                    soc_sum += temp_c;
                    soc_cnt += 1;
                } else if ty.starts_with("mdmss") {
                    modem_sum += temp_c;
                    modem_cnt += 1;
                } else if ty.starts_with("pa_therm") || ty == "quiet_therm" || ty == "xo_therm" {
                    pmic_sum += temp_c;
                    pmic_cnt += 1;
                } else if ty == "battery" {
                    snap.battery_temp_c = temp_c;
                }
            }
        }
        if soc_cnt > 0 {
            snap.soc_temp_c = soc_sum / soc_cnt as f64;
        }
        if modem_cnt > 0 {
            snap.modem_temp_c = modem_sum / modem_cnt as f64;
        }
        if pmic_cnt > 0 {
            snap.pmic_temp_c = pmic_sum / pmic_cnt as f64;
        }

        let mut khz_sum = 0u64;
        let mut khz_cnt = 0usize;
        for cpu in 0..16 {
            let p = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_cur_freq");
            if let Ok(raw) = std::fs::read_to_string(p) {
                if let Ok(khz) = raw.trim().parse::<u64>() {
                    khz_sum = khz_sum.saturating_add(khz);
                    khz_cnt += 1;
                }
            }
        }
        if khz_cnt > 0 {
            snap.avg_cpu_freq_mhz = (khz_sum as f64 / khz_cnt as f64) / 1000.0;
        }

        #[cfg(feature = "bench-cli")]
        if let Ok(out) = std::process::Command::new("dumpsys").arg("battery").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let tr = line.trim();
                    if let Some(v) = tr.strip_prefix("Charge counter:") {
                        snap.charge_counter_uah = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = tr.strip_prefix("voltage:") {
                        snap.battery_voltage_mv = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = tr.strip_prefix("level:") {
                        snap.battery_level_pct = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = tr.strip_prefix("temperature:") {
                        if snap.battery_temp_c <= 0.0 {
                            if let Ok(t) = v.trim().parse::<f64>() {
                                snap.battery_temp_c = t / 10.0;
                            }
                        }
                    } else if (tr.starts_with("AC powered:")
                        || tr.starts_with("USB powered:")
                        || tr.starts_with("Wireless powered:"))
                        && tr.ends_with("true")
                    {
                        snap.is_charging = true;
                    }
                }
            }
        }

        snap
    }
    #[cfg(not(target_os = "android"))]
    {
        DeviceHardwareSnapshot::default()
    }
}

pub fn diff_device_hardware(
    start: &DeviceHardwareSnapshot,
    end: &DeviceHardwareSnapshot,
) -> Option<crate::bench::DeviceHardwareMetrics> {
    let has_any = start.soc_temp_c > 0.0
        || end.soc_temp_c > 0.0
        || start.battery_temp_c > 0.0
        || end.battery_temp_c > 0.0
        || start.charge_counter_uah > 0
        || end.charge_counter_uah > 0;
    if !has_any {
        return None;
    }
    Some(crate::bench::DeviceHardwareMetrics {
        soc_temp_start_c: start.soc_temp_c,
        soc_temp_end_c: end.soc_temp_c,
        soc_temp_delta_c: end.soc_temp_c - start.soc_temp_c,
        modem_temp_start_c: start.modem_temp_c,
        modem_temp_end_c: end.modem_temp_c,
        modem_temp_delta_c: end.modem_temp_c - start.modem_temp_c,
        pmic_temp_start_c: start.pmic_temp_c,
        pmic_temp_end_c: end.pmic_temp_c,
        pmic_temp_delta_c: end.pmic_temp_c - start.pmic_temp_c,
        battery_temp_start_c: start.battery_temp_c,
        battery_temp_end_c: end.battery_temp_c,
        battery_temp_delta_c: end.battery_temp_c - start.battery_temp_c,
        avg_cpu_freq_start_mhz: start.avg_cpu_freq_mhz,
        avg_cpu_freq_end_mhz: end.avg_cpu_freq_mhz,
        charge_counter_start_uah: start.charge_counter_uah,
        charge_counter_end_uah: end.charge_counter_uah,
        charge_delta_uah: end.charge_counter_uah - start.charge_counter_uah,
        battery_voltage_mv: end.battery_voltage_mv,
        battery_level_pct: end.battery_level_pct,
        is_charging: end.is_charging || start.is_charging,
    })
}

/// Computes an adaptive sampling step so short phases keep high-resolution 200ms samples
/// while long 5-60 minute soak runs remain bounded (~180-360 points per phase).
pub fn adaptive_sample_interval(phase_dur: Duration) -> Duration {
    let ms = phase_dur.as_millis() as u64;
    Duration::from_millis((ms / 180).clamp(200, 10_000))
}

#[cfg(test)]
mod metrics_tests {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    #[test]
    fn count_pid_threads_reports_live_process_threads() {
        let count = super::count_pid_threads(std::process::id());
        assert!(count >= 1, "expected >= 1 live thread, got {count}");
    }
}
