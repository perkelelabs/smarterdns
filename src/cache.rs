//! Pure TTL + negative + prefetch + serve-stale (RFC 8767) DNS cache.

use std::collections::HashMap;
use std::time::{Duration, Instant};

const MIN_TTL_SECS: u32 = 5;
const MAX_TTL_SECS: u32 = 3600;
const STALE_GRACE: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub qname: Box<str>,
    pub qtype: u16,
    pub qclass: u16,
}

impl CacheKey {
    pub fn new(qname: &str, qtype: u16, qclass: u16) -> Self {
        Self {
            qname: qname.into(),
            qtype,
            qclass,
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    packet: Box<[u8]>,
    ttl: Duration,
    inserted_at: Instant,
    expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheHit {
    Fresh {
        packet: Vec<u8>,
        remaining_ttl: u32,
        should_prefetch: bool,
    },
    Stale {
        packet: Vec<u8>,
    },
    Miss,
}

pub struct DnsCache {
    max_entries: usize,
    entries: HashMap<CacheKey, CacheEntry>,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            entries: HashMap::new(),
        }
    }

    pub fn get(&mut self, key: &CacheKey, now: Instant) -> CacheHit {
        let Some(entry) = self.entries.get(key) else {
            return CacheHit::Miss;
        };
        if now < entry.expires_at {
            let remaining = entry.expires_at.saturating_duration_since(now);
            let remaining_ttl = remaining.as_secs().max(1) as u32;
            let elapsed = now.saturating_duration_since(entry.inserted_at);
            let should_prefetch = entry.ttl >= Duration::from_secs(20)
                && elapsed.as_secs_f64() >= entry.ttl.as_secs_f64() * 0.9;
            return CacheHit::Fresh {
                packet: entry.packet.to_vec(),
                remaining_ttl,
                should_prefetch,
            };
        }
        if now.saturating_duration_since(entry.expires_at) <= STALE_GRACE {
            return CacheHit::Stale {
                packet: entry.packet.to_vec(),
            };
        }
        self.entries.remove(key);
        CacheHit::Miss
    }

    pub fn insert(&mut self, key: CacheKey, packet: &[u8], raw_ttl_secs: u32, now: Instant) {
        if self.entries.len() >= self.max_entries {
            self.evict(now);
        }
        let clamped = raw_ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        let ttl = Duration::from_secs(u64::from(clamped));
        self.entries.insert(
            key,
            CacheEntry {
                packet: packet.into(),
                ttl,
                inserted_at: now,
                expires_at: now + ttl,
            },
        );
    }

    fn evict(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.expires_at) <= STALE_GRACE);
        if self.entries.len() >= self.max_entries {
            let to_drop = self.max_entries / 4;
            let keys: Vec<CacheKey> = self.entries.keys().take(to_drop).cloned().collect();
            for k in keys {
                self.entries.remove(&k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_prefetch_stale_and_expiry_lifecycle() {
        let mut cache = DnsCache::new(100);
        let key = CacheKey::new("hs.fi", 1, 1);
        let t0 = Instant::now();
        assert_eq!(cache.get(&key, t0), CacheHit::Miss);

        cache.insert(key.clone(), &[1, 2, 3], 100, t0);
        match cache.get(&key, t0 + Duration::from_secs(50)) {
            CacheHit::Fresh {
                remaining_ttl,
                should_prefetch,
                ..
            } => {
                assert_eq!(remaining_ttl, 50);
                assert!(!should_prefetch);
            }
            other => panic!("expected fresh, got {other:?}"),
        }
        match cache.get(&key, t0 + Duration::from_secs(91)) {
            CacheHit::Fresh {
                should_prefetch, ..
            } => assert!(should_prefetch),
            other => panic!("expected prefetch fresh, got {other:?}"),
        }
        assert!(matches!(
            cache.get(&key, t0 + Duration::from_secs(120)),
            CacheHit::Stale { .. }
        ));
        assert_eq!(
            cache.get(&key, t0 + Duration::from_secs(100 + 3601)),
            CacheHit::Miss
        );
    }
}
