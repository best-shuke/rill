//! Process counters for the desktop controller. Fixed cardinality, no
//! destination labels, locks or allocations on the observation path.
use crate::atomic::{AtomicU, Uint};
use crate::RillError;
use std::{sync::atomic::Ordering::Relaxed, time::Duration};

pub const BOUNDS_MS: [u64; 17] = [
    1, 2, 4, 8, 16, 32, 50, 75, 100, 150, 250, 500, 1000, 2000, 5000, 10000, 30000,
];

pub struct Latency {
    buckets: [AtomicU; BOUNDS_MS.len() + 1],
    micros: AtomicU,
}

impl Latency {
    const fn empty() -> Self {
        Self {
            buckets: [const { AtomicU::new(0) }; BOUNDS_MS.len() + 1],
            micros: AtomicU::new(0),
        }
    }

    pub fn record(&self, elapsed: Duration) {
        let bucket = BOUNDS_MS.partition_point(|&ms| elapsed > Duration::from_millis(ms));
        self.buckets[bucket].fetch_add(1, Relaxed);
        self.micros.fetch_add(elapsed.as_micros() as Uint, Relaxed);
    }

    /// Cumulative counts, including +Inf, then elapsed microseconds.
    pub fn snapshot(&self) -> ([Uint; BOUNDS_MS.len() + 1], Uint) {
        let mut total: Uint = 0;
        let counts = std::array::from_fn(|i| {
            total = total.wrapping_add(self.buckets[i].load(Relaxed));
            total
        });
        (counts, self.micros.load(Relaxed))
    }
}

pub static DNS: Latency = Latency::empty();
pub static ROUTING: Latency = Latency::empty();
pub static DIAL: Latency = Latency::empty();
pub static TLS: Latency = Latency::empty();
pub static FIRST_DOWNLOAD: Latency = Latency::empty();
pub static NETWORK_REFRESH: Latency = Latency::empty();

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Event {
    CacheHit,
    CacheMiss,
    StaleHit,
    DnsError,
    DnsReused,
    DnsOpened,
    DnsRetry,
    DialTimeout,
    DialRefused,
    DialReset,
    DialDns,
    DialOther,
    DialRetry,
    TlsError,
    NetworkChange,
}

const LABELS: &[&str] = &[
    "cache_hit",
    "cache_miss",
    "stale_hit",
    "dns_error",
    "dns_reused",
    "dns_opened",
    "dns_retry",
    "dial_timeout",
    "dial_refused",
    "dial_reset",
    "dial_dns",
    "dial_other",
    "dial_retry",
    "tls_error",
    "network_change",
];
static COUNTS: [AtomicU; LABELS.len()] = [const { AtomicU::new(0) }; LABELS.len()];
impl Event {
    pub fn count(self) {
        COUNTS[self as usize].fetch_add(1, Relaxed);
    }
    pub fn dial_failure(e: &RillError) -> Self {
        use std::io::ErrorKind;
        match e {
            RillError::RelayHopFailed { source, .. } => Self::dial_failure(source),
            RillError::Dns(_) => Self::DialDns,
            RillError::Io(e) if e.kind() == ErrorKind::TimedOut => Self::DialTimeout,
            RillError::Io(e) if e.kind() == ErrorKind::ConnectionRefused => Self::DialRefused,
            RillError::Io(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                ) =>
            {
                Self::DialReset
            }
            _ => Self::DialOther,
        }
    }
}

pub fn events() -> impl Iterator<Item = (&'static str, Uint)> {
    LABELS
        .iter()
        .copied()
        .zip(COUNTS.iter().map(|c| c.load(Relaxed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cumulative_buckets_include_boundary_and_overflow() {
        let h = Latency::empty();
        for us in [1000, 1001, 31_000_000] {
            h.record(Duration::from_micros(us));
        }
        let (b, sum) = h.snapshot();
        assert_eq!(b[0], 1);
        assert_eq!(b[1], 2);
        assert_eq!(b[BOUNDS_MS.len()], 3);
        assert_eq!(sum, 31_002_001);
        assert_eq!(Event::NetworkChange as usize + 1, LABELS.len());
    }
}
