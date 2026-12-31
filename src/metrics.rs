use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---- global counters ----

pub struct Metrics {
    // Directional I/O
    pub pkts_in_local: AtomicU64,
    pub pkts_in_wire: AtomicU64,
    pub pkts_out_wire: AtomicU64,
    pub pkts_out_local: AtomicU64,

    // Aggregates
    pub pkts_in: AtomicU64,
    pub pkts_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub frags_sent: AtomicU64,

    // Drops
    pub drop_filter: AtomicU64,
    pub drop_parse: AtomicU64,
    pub drop_pool: AtomicU64,
    pub drop_send: AtomicU64,
    pub drop_oversize: AtomicU64,

    // Per-errno send breakdown
    pub drop_send_enobufs: AtomicU64,
    pub drop_send_eagain: AtomicU64,
    pub drop_send_emsgsize: AtomicU64,
    pub drop_send_enetdown: AtomicU64,
    pub drop_send_eperm: AtomicU64,
    pub drop_send_other: AtomicU64,

    // Congestion
    pub drop_recv_backpressure: AtomicU64,
    pub congestion_events: AtomicU64,

    // Syscalls
    pub recvmmsg_calls: AtomicU64,
    pub sendmmsg_calls: AtomicU64,
    pub sendto_calls: AtomicU64,

    // Reloads
    pub reloads_hot: AtomicU64,
    pub reloads_hard: AtomicU64,

    // Probe control channel
    pub probe_tx: AtomicU64,
    pub probe_rx: AtomicU64,
    pub probe_failovers: AtomicU64,
    pub probe_drop_sig: AtomicU64,

    // Start time as UNIX nanos (kept for legacy callers; snapshot uses monotonic START_INSTANT)
    pub uptime_start_ns: AtomicU64,
}

impl Metrics {
    const fn new_zeroed() -> Self {
        macro_rules! zero {
            () => {
                AtomicU64::new(0)
            };
        }
        Self {
            pkts_in_local: zero!(),
            pkts_in_wire: zero!(),
            pkts_out_wire: zero!(),
            pkts_out_local: zero!(),
            pkts_in: zero!(),
            pkts_out: zero!(),
            bytes_in: zero!(),
            bytes_out: zero!(),
            frags_sent: zero!(),
            drop_filter: zero!(),
            drop_parse: zero!(),
            drop_pool: zero!(),
            drop_send: zero!(),
            drop_oversize: zero!(),
            drop_send_enobufs: zero!(),
            drop_send_eagain: zero!(),
            drop_send_emsgsize: zero!(),
            drop_send_enetdown: zero!(),
            drop_send_eperm: zero!(),
            drop_send_other: zero!(),
            drop_recv_backpressure: zero!(),
            congestion_events: zero!(),
            recvmmsg_calls: zero!(),
            sendmmsg_calls: zero!(),
            sendto_calls: zero!(),
            reloads_hot: zero!(),
            reloads_hard: zero!(),
            probe_tx: zero!(),
            probe_rx: zero!(),
            probe_failovers: zero!(),
            probe_drop_sig: zero!(),
            uptime_start_ns: AtomicU64::new(0),
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub fn inc(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[allow(dead_code)]
    #[inline]
    pub fn add(&self, counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Snapshot {
            pkts_in_local: load(&self.pkts_in_local),
            pkts_in_wire: load(&self.pkts_in_wire),
            pkts_out_wire: load(&self.pkts_out_wire),
            pkts_out_local: load(&self.pkts_out_local),
            pkts_in: load(&self.pkts_in),
            pkts_out: load(&self.pkts_out),
            bytes_in: load(&self.bytes_in),
            bytes_out: load(&self.bytes_out),
            frags_sent: load(&self.frags_sent),
            drop_filter: load(&self.drop_filter),
            drop_parse: load(&self.drop_parse),
            drop_pool: load(&self.drop_pool),
            drop_send: load(&self.drop_send),
            drop_oversize: load(&self.drop_oversize),
            drop_send_enobufs: load(&self.drop_send_enobufs),
            drop_send_eagain: load(&self.drop_send_eagain),
            drop_send_emsgsize: load(&self.drop_send_emsgsize),
            drop_send_enetdown: load(&self.drop_send_enetdown),
            drop_send_eperm: load(&self.drop_send_eperm),
            drop_send_other: load(&self.drop_send_other),
            drop_recv_backpressure: load(&self.drop_recv_backpressure),
            congestion_events: load(&self.congestion_events),
            recvmmsg_calls: load(&self.recvmmsg_calls),
            sendmmsg_calls: load(&self.sendmmsg_calls),
            sendto_calls: load(&self.sendto_calls),
            reloads_hot: load(&self.reloads_hot),
            reloads_hard: load(&self.reloads_hard),
            probe_tx: load(&self.probe_tx),
            probe_rx: load(&self.probe_rx),
            probe_failovers: load(&self.probe_failovers),
            probe_drop_sig: load(&self.probe_drop_sig),
            uptime_ns: START_INSTANT
                .get()
                .map(|t| t.elapsed().as_nanos() as u64)
                .unwrap_or(0),
            log_emitted: crate::logger::G_EMITTED.load(Ordering::Relaxed),
            log_dropped: crate::logger::G_DROPPED.load(Ordering::Relaxed),
        }
    }

    pub fn account_send_errno(&self, errno: i32) {
        self.drop_send.fetch_add(1, Ordering::Relaxed);
        match errno {
            libc::ENOBUFS => {
                self.drop_send_enobufs.fetch_add(1, Ordering::Relaxed);
            }
            libc::EAGAIN => {
                self.drop_send_eagain.fetch_add(1, Ordering::Relaxed);
            }
            libc::EMSGSIZE => {
                self.drop_send_emsgsize.fetch_add(1, Ordering::Relaxed);
            }
            libc::ENETDOWN => {
                self.drop_send_enetdown.fetch_add(1, Ordering::Relaxed);
            }
            libc::EPERM => {
                self.drop_send_eperm.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.drop_send_other.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

// Global singleton
static METRICS: Metrics = Metrics::new_zeroed();
static START_INSTANT: OnceLock<Instant> = OnceLock::new();

pub fn global() -> &'static Metrics {
    &METRICS
}

/// Call once at startup to record the process start time.
pub fn init() {
    let _ = START_INSTANT.set(Instant::now());
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    METRICS.uptime_start_ns.store(now_ns, Ordering::Relaxed);
}

// ---- snapshot (plain struct for serialisation) ----

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Snapshot {
    pub pkts_in_local: u64,
    pub pkts_in_wire: u64,
    pub pkts_out_wire: u64,
    pub pkts_out_local: u64,
    pub pkts_in: u64,
    pub pkts_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub frags_sent: u64,
    pub drop_filter: u64,
    pub drop_parse: u64,
    pub drop_pool: u64,
    pub drop_send: u64,
    pub drop_oversize: u64,
    pub drop_send_enobufs: u64,
    pub drop_send_eagain: u64,
    pub drop_send_emsgsize: u64,
    pub drop_send_enetdown: u64,
    pub drop_send_eperm: u64,
    pub drop_send_other: u64,
    pub drop_recv_backpressure: u64,
    pub congestion_events: u64,
    pub recvmmsg_calls: u64,
    pub sendmmsg_calls: u64,
    pub sendto_calls: u64,
    pub reloads_hot: u64,
    pub reloads_hard: u64,
    pub probe_tx: u64,
    pub probe_rx: u64,
    pub probe_failovers: u64,
    pub probe_drop_sig: u64,
    pub uptime_ns: u64,
    pub log_emitted: u64,
    pub log_dropped: u64,
}

impl Snapshot {
    #[allow(dead_code)]
    pub fn uptime_secs(&self) -> f64 {
        self.uptime_ns as f64 / 1e9
    }

    pub fn to_prometheus(&self) -> String {
        macro_rules! gauge {
            ($name:ident) => {
                format!("evasion_{} {}\n", stringify!($name), self.$name)
            };
        }
        let mut out = String::with_capacity(2048);
        out.push_str(&gauge!(pkts_in_local));
        out.push_str(&gauge!(pkts_in_wire));
        out.push_str(&gauge!(pkts_out_wire));
        out.push_str(&gauge!(pkts_out_local));
        out.push_str(&gauge!(bytes_in));
        out.push_str(&gauge!(bytes_out));
        out.push_str(&gauge!(frags_sent));
        out.push_str(&gauge!(drop_filter));
        out.push_str(&gauge!(drop_parse));
        out.push_str(&gauge!(drop_pool));
        out.push_str(&gauge!(drop_send));
        out.push_str(&gauge!(drop_oversize));
        out.push_str(&gauge!(drop_send_enobufs));
        out.push_str(&gauge!(drop_send_eagain));
        out.push_str(&gauge!(drop_send_emsgsize));
        out.push_str(&gauge!(drop_send_enetdown));
        out.push_str(&gauge!(drop_send_eperm));
        out.push_str(&gauge!(drop_send_other));
        out.push_str(&gauge!(recvmmsg_calls));
        out.push_str(&gauge!(sendmmsg_calls));
        out.push_str(&gauge!(reloads_hot));
        out.push_str(&gauge!(reloads_hard));
        out.push_str(&gauge!(probe_tx));
        out.push_str(&gauge!(probe_rx));
        out.push_str(&gauge!(probe_failovers));
        out.push_str(&gauge!(probe_drop_sig));
        out.push_str(&gauge!(log_emitted));
        out.push_str(&gauge!(log_dropped));
        out
    }
}

// ---- periodic reporter ----

pub struct Reporter {
    last_emit: Instant,
    last_snap: Snapshot,
}

impl Default for Reporter {
    fn default() -> Self {
        Self::new()
    }
}

impl Reporter {
    pub fn new() -> Self {
        Self {
            last_emit: Instant::now(),
            last_snap: Snapshot::default(),
        }
    }

    pub fn tick(&mut self, who: &str, interval: Duration) -> bool {
        if self.last_emit.elapsed() < interval {
            return false;
        }
        let snap = global().snapshot();
        let dt = self.last_emit.elapsed().as_secs_f64().max(0.001);
        let in_pps = (snap
            .pkts_in_wire
            .saturating_sub(self.last_snap.pkts_in_wire)) as f64
            / dt;
        let out_pps = (snap
            .pkts_out_wire
            .saturating_sub(self.last_snap.pkts_out_wire)) as f64
            / dt;
        let in_bps = (snap.bytes_in.saturating_sub(self.last_snap.bytes_in)) as f64 / dt;
        let out_bps = (snap.bytes_out.saturating_sub(self.last_snap.bytes_out)) as f64 / dt;

        log_info!(
            "[{}] in={} ({}) out={} ({}) frags={} drop_f={} drop_p={} drop_pool={} drop_send={}",
            who,
            format_rate(in_pps),
            format_bytes_rate(in_bps),
            format_rate(out_pps),
            format_bytes_rate(out_bps),
            snap.frags_sent,
            snap.drop_filter,
            snap.drop_parse,
            snap.drop_pool,
            snap.drop_send
        );

        self.last_emit = Instant::now();
        self.last_snap = snap;
        true
    }
}

// ---- formatting helpers ----

#[allow(dead_code)]
pub fn format_bytes(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2} GB", n as f64 / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.2} MB", n as f64 / 1e6)
    } else if n >= 1_000 {
        format!("{:.2} KB", n as f64 / 1e3)
    } else {
        format!("{} B", n)
    }
}

pub fn format_bytes_rate(bps: f64) -> String {
    if bps >= 1e9 {
        format!("{:.2} GB/s", bps / 1e9)
    } else if bps >= 1e6 {
        format!("{:.2} MB/s", bps / 1e6)
    } else if bps >= 1e3 {
        format!("{:.2} KB/s", bps / 1e3)
    } else {
        format!("{:.0} B/s", bps)
    }
}

pub fn format_rate(pps: f64) -> String {
    if pps >= 1e6 {
        format!("{:.2}Mpps", pps / 1e6)
    } else if pps >= 1e3 {
        format!("{:.2}kpps", pps / 1e3)
    } else {
        format!("{:.0}pps", pps)
    }
}

#[allow(dead_code)]
pub fn format_duration(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_reads_logger_counters_and_monotonic_uptime() {
        init();
        std::thread::sleep(Duration::from_millis(2));
        crate::logger::G_EMITTED.fetch_add(1, Ordering::Relaxed);
        let snap = global().snapshot();
        assert!(snap.uptime_ns > 0, "monotonic uptime should be positive");
        assert!(
            snap.log_emitted >= 1,
            "snapshot must mirror logger::G_EMITTED"
        );
    }
}
