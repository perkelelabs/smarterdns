//! Pure upstream routing strategy (`race` / `hedge` / `failover`) and EWMA latency tracking.

use crate::dns::{RCODE_NOERROR, RCODE_NXDOMAIN};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Race,
    Hedge,
    Failover,
}

impl Strategy {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "hedge" => Self::Hedge,
            "failover" => Self::Failover,
            _ => Self::Race,
        }
    }
}

pub fn is_acceptable_rcode(rcode: u8) -> bool {
    rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN
}

#[derive(Debug, Clone)]
pub struct UpstreamHealth {
    pub name: String,
    pub ewma_ms: f64,
    pub successes: u64,
    pub failures: u64,
}

impl UpstreamHealth {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ewma_ms: 25.0,
            successes: 0,
            failures: 0,
        }
    }

    pub fn record_success(&mut self, rtt: Duration) {
        let ms = rtt.as_secs_f64() * 1000.0;
        if self.successes == 0 {
            self.ewma_ms = ms;
        } else {
            self.ewma_ms = self.ewma_ms * 0.75 + ms * 0.25;
        }
        self.successes += 1;
    }

    pub fn record_failure(&mut self) {
        self.failures += 1;
        self.ewma_ms = (self.ewma_ms + 50.0).min(2000.0);
    }
}

pub fn ordered_indices(health: &[UpstreamHealth]) -> Vec<usize> {
    let mut idxs: Vec<usize> = (0..health.len()).collect();
    idxs.sort_by(|&a, &b| health[a].ewma_ms.total_cmp(&health[b].ewma_ms));
    idxs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{RCODE_REFUSED, RCODE_SERVFAIL};

    #[test]
    fn accepts_noerror_and_nxdomain_only() {
        assert!(is_acceptable_rcode(RCODE_NOERROR));
        assert!(is_acceptable_rcode(RCODE_NXDOMAIN));
        assert!(!is_acceptable_rcode(RCODE_SERVFAIL));
        assert!(!is_acceptable_rcode(RCODE_REFUSED));
    }

    #[test]
    fn orders_upstreams_by_ewma_and_penalizes_failures() {
        let mut h = vec![
            UpstreamHealth::new("a"),
            UpstreamHealth::new("b"),
            UpstreamHealth::new("c"),
        ];
        h[0].record_success(Duration::from_millis(40));
        h[1].record_success(Duration::from_millis(8));
        h[2].record_success(Duration::from_millis(20));
        assert_eq!(ordered_indices(&h), vec![1, 2, 0]);

        h[1].record_failure();
        assert_eq!(ordered_indices(&h), vec![2, 0, 1]);
    }
}
