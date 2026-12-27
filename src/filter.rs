//! Pure domain filter with a compact packed-arena hash set for large blocklists.

use std::collections::{BTreeMap, HashSet};
use std::io::BufRead;
use std::net::Ipv4Addr;
use std::time::Instant;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_ARENA_LEN: usize = (1 << 28) - 1;
const OFFSET_MASK: u64 = (1 << 28) - 1;
const LEN_SHIFT: u32 = 28;
const LEN_MASK: u64 = 0xFF;
const TAG_SHIFT: u32 = 36;

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    // SplitMix64 finalizer to eliminate clustering with linear probing.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    h
}

#[inline]
fn fast_range(hash: u64, len: usize) -> usize {
    ((u128::from(hash) * (len as u128)) >> 64) as usize
}

#[inline]
fn pack_slot(offset: usize, len: usize, hash: u64) -> u64 {
    let tag = hash >> TAG_SHIFT;
    (offset as u64) | ((len as u64) << LEN_SHIFT) | (tag << TAG_SHIFT)
}

#[inline]
fn unpack_slot(slot: u64) -> (usize, usize, u64) {
    let offset = (slot & OFFSET_MASK) as usize;
    let len = ((slot >> LEN_SHIFT) & LEN_MASK) as usize;
    let tag = slot >> TAG_SHIFT;
    (offset, len, tag)
}

/// Immutable, zero-overhead packed-byte-arena open-addressed domain set.
/// Stores 239k domains in ~6-8 MB instead of ~35-45 MB with `HashSet<String>`.
#[derive(Debug, Default, Clone)]
pub struct CompactDomainSet {
    arena: Box<[u8]>,
    slots: Box<[u64]>,
    count: usize,
}

impl CompactDomainSet {
    pub fn len(&self) -> usize {
        self.count
    }

    #[cfg(test)]
    pub fn approx_bytes(&self) -> usize {
        self.arena.len() + self.slots.len() * std::mem::size_of::<u64>()
    }

    #[inline]
    pub fn contains(&self, domain: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let target = domain.as_bytes();
        if target.is_empty() || target.len() > MAX_DOMAIN_LEN {
            return false;
        }
        let h = hash_bytes(target);
        let tag = h >> TAG_SHIFT;
        let slen = self.slots.len();
        let mut idx = fast_range(h, slen);
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                return false;
            }
            let (off, len, slot_tag) = unpack_slot(slot);
            if slot_tag == tag && len == target.len() && &self.arena[off..off + len] == target {
                return true;
            }
            idx += 1;
            if idx == slen {
                idx = 0;
            }
        }
    }
}

/// Growing builder that deduplicates directly into a contiguous byte arena.
#[derive(Debug, Clone)]
struct CompactDomainSetBuilder {
    arena: Vec<u8>,
    slots: Vec<u64>,
    count: usize,
}

impl CompactDomainSetBuilder {
    fn new(initial_cap: usize) -> Self {
        Self {
            arena: Vec::new(),
            slots: vec![0u64; initial_cap.max(16)],
            count: 0,
        }
    }

    fn from_existing(existing: &CompactDomainSet) -> Self {
        if existing.count == 0 {
            return Self::new(1024);
        }
        let cap = ((existing.count.saturating_mul(10)) / 7).max(16);
        let mut b = Self {
            arena: existing.arena.to_vec(),
            slots: vec![0u64; cap],
            count: existing.count,
        };
        for &slot in existing.slots.iter() {
            if slot == 0 {
                continue;
            }
            let (off, len, _) = unpack_slot(slot);
            let h = hash_bytes(&b.arena[off..off + len]);
            let slen = b.slots.len();
            let mut idx = fast_range(h, slen);
            while b.slots[idx] != 0 {
                idx += 1;
                if idx == slen {
                    idx = 0;
                }
            }
            b.slots[idx] = slot;
        }
        b
    }

    fn rehash(&mut self, new_cap: usize) {
        let mut next = vec![0u64; new_cap.max(16)];
        for &slot in &self.slots {
            if slot == 0 {
                continue;
            }
            let (off, len, _) = unpack_slot(slot);
            let h = hash_bytes(&self.arena[off..off + len]);
            let mut idx = fast_range(h, new_cap);
            while next[idx] != 0 {
                idx += 1;
                if idx == new_cap {
                    idx = 0;
                }
            }
            next[idx] = slot;
        }
        self.slots = next;
    }

    fn insert(&mut self, domain: &str) -> bool {
        let bytes = domain.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
            return false;
        }
        if (self.count + 1) * 10 > self.slots.len() * 7 {
            let new_cap = (self.slots.len() * 2).max(16);
            self.rehash(new_cap);
        }
        let h = hash_bytes(bytes);
        let tag = h >> TAG_SHIFT;
        let slen = self.slots.len();
        let mut idx = fast_range(h, slen);
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                break;
            }
            let (off, len, slot_tag) = unpack_slot(slot);
            if slot_tag == tag && len == bytes.len() && &self.arena[off..off + len] == bytes {
                return false;
            }
            idx += 1;
            if idx == slen {
                idx = 0;
            }
        }
        let off = self.arena.len();
        if off + bytes.len() > MAX_ARENA_LEN {
            return false;
        }
        self.arena.extend_from_slice(bytes);
        self.slots[idx] = pack_slot(off, bytes.len(), h);
        self.count += 1;
        true
    }

    fn contains(&self, domain: &str) -> bool {
        let bytes = domain.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN || self.count == 0 {
            return false;
        }
        let h = hash_bytes(bytes);
        let tag = h >> TAG_SHIFT;
        let slen = self.slots.len();
        let mut idx = fast_range(h, slen);
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                return false;
            }
            let (off, len, slot_tag) = unpack_slot(slot);
            if slot_tag == tag && len == bytes.len() && &self.arena[off..off + len] == bytes {
                return true;
            }
            idx += 1;
            if idx == slen {
                idx = 0;
            }
        }
    }

    fn finish(self) -> CompactDomainSet {
        if self.count == 0 {
            return CompactDomainSet::default();
        }
        // Compact table to exact ~70% load factor (saves up to 50% slot memory vs power-of-2).
        let final_cap = ((self.count.saturating_mul(10)) / 7).max(16);
        let mut final_slots = vec![0u64; final_cap];
        for &slot in &self.slots {
            if slot == 0 {
                continue;
            }
            let (off, len, _) = unpack_slot(slot);
            let h = hash_bytes(&self.arena[off..off + len]);
            let mut idx = fast_range(h, final_cap);
            while final_slots[idx] != 0 {
                idx += 1;
                if idx == final_cap {
                    idx = 0;
                }
            }
            final_slots[idx] = slot;
        }
        CompactDomainSet {
            arena: self.arena.into_boxed_slice(),
            slots: final_slots.into_boxed_slice(),
            count: self.count,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Override(Ipv4Addr),
    Blocked,
    Allow,
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    exact_overrides: BTreeMap<Box<str>, Ipv4Addr>,
    wildcard_overrides: Vec<(Box<str>, Ipv4Addr)>,
    allowlist: HashSet<Box<str>>,
    manual_block: HashSet<Box<str>>,
    blocklist: CompactDomainSet,
    pending_block: Option<CompactDomainSetBuilder>,
    pause_until: Option<Instant>,
}

fn normalize_domain_into<'a>(raw: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.len() > buf.len() {
        return None;
    }
    for (dst, src) in buf.iter_mut().zip(trimmed.bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..trimmed.len()]).ok()
}

fn is_valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= MAX_DOMAIN_LEN
        && !d.contains('*')
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

impl Filter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn block_count(&self) -> usize {
        let bulk = self
            .pending_block
            .as_ref()
            .map_or(self.blocklist.len(), |b| b.count);
        bulk + self.manual_block.len()
    }

    pub fn pause_until(&self) -> Option<Instant> {
        self.pause_until
    }

    pub fn set_pause_until(&mut self, until: Option<Instant>) {
        self.pause_until = until;
    }

    pub fn add_override(&mut self, pattern: &str, ip: Ipv4Addr) {
        let mut buf = [0u8; 256];
        let owned;
        let norm = match normalize_domain_into(pattern, &mut buf) {
            Some(s) => s,
            None => {
                owned = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
                owned.as_str()
            }
        };
        if let Some(suffix) = norm.strip_prefix("*.") {
            if is_valid_domain(suffix) {
                self.wildcard_overrides
                    .retain(|(s, _)| s.as_ref() != suffix);
                self.wildcard_overrides.push((suffix.into(), ip));
                self.wildcard_overrides
                    .sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
            }
        } else if is_valid_domain(norm) {
            self.exact_overrides.insert(norm.into(), ip);
        }
    }

    pub fn allow_domain(&mut self, domain: &str) {
        let mut buf = [0u8; 256];
        let Some(norm) = normalize_domain_into(domain, &mut buf) else {
            return;
        };
        if is_valid_domain(norm) {
            self.manual_block.remove(norm);
            self.allowlist.insert(norm.into());
        }
    }

    pub fn block_domain(&mut self, domain: &str) {
        let mut buf = [0u8; 256];
        let Some(norm) = normalize_domain_into(domain, &mut buf) else {
            return;
        };
        if is_valid_domain(norm) {
            self.allowlist.remove(norm);
            let in_bulk = self
                .pending_block
                .as_ref()
                .map_or_else(|| self.blocklist.contains(norm), |b| b.contains(norm));
            if !in_bulk {
                self.manual_block.insert(norm.into());
            }
        }
    }

    /// Streams hosts, plain-domain, and AdBlock (`||domain^`, `@@||domain^`) rules into the builder.
    /// Call `finish_bulk_load()` once after all readers have been loaded.
    pub fn load_list_reader<R: BufRead>(&mut self, mut reader: R) {
        let mut builder = self
            .pending_block
            .take()
            .unwrap_or_else(|| CompactDomainSetBuilder::from_existing(&self.blocklist));
        let mut line_buf = String::with_capacity(256);
        let mut norm_buf = [0u8; 256];

        loop {
            line_buf.clear();
            let Ok(n) = reader.read_line(&mut line_buf) else {
                break;
            };
            if n == 0 {
                break;
            }
            let line = line_buf.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('!')
                || line.starts_with('[')
                || line.contains("##")
                || line.contains("#@#")
            {
                continue;
            }
            // Exception rule: @@||example.com^
            if let Some(rest) = line.strip_prefix("@@||") {
                let dom = rest.split(['^', '$', '/']).next().unwrap_or("");
                if let Some(norm) = normalize_domain_into(dom, &mut norm_buf)
                    && is_valid_domain(norm)
                {
                    self.allowlist.insert(norm.into());
                }
                continue;
            }
            // AdBlock domain rule: ||example.com^
            if let Some(rest) = line.strip_prefix("||") {
                if rest.contains('/') || rest.contains('*') {
                    continue;
                }
                let dom = rest.split(['^', '$']).next().unwrap_or("");
                if let Some(norm) = normalize_domain_into(dom, &mut norm_buf)
                    && is_valid_domain(norm)
                {
                    builder.insert(norm);
                }
                continue;
            }
            // Hosts line: 0.0.0.0 example.com or 127.0.0.1 example.com
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                if let Some(host) = parts.next()
                    && let Some(norm) = normalize_domain_into(host, &mut norm_buf)
                    && is_valid_domain(norm)
                    && norm != "localhost"
                    && norm != "localhost.localdomain"
                {
                    builder.insert(norm);
                }
                continue;
            }
            // Plain domain line (no whitespace or inline comments).
            if parts.next().is_none()
                && let Some(norm) = normalize_domain_into(first, &mut norm_buf)
                && is_valid_domain(norm)
                && norm.contains('.')
            {
                builder.insert(norm);
            }
        }

        self.pending_block = Some(builder);
    }

    pub fn finish_bulk_load(&mut self) {
        if let Some(builder) = self.pending_block.take() {
            self.blocklist = builder.finish();
        }
        self.allowlist.shrink_to_fit();
        self.manual_block.shrink_to_fit();
    }

    /// Parses hosts, plain-domain, and AdBlock (`||domain^`, `@@||domain^`) list text.
    #[cfg(test)]
    pub fn load_list_text(&mut self, text: &str) {
        self.load_list_reader(text.as_bytes());
        self.finish_bulk_load();
    }

    fn matches_box_set(set: &HashSet<Box<str>>, domain: &str) -> bool {
        if set.is_empty() {
            return false;
        }
        let mut cur = domain;
        loop {
            if set.contains(cur) {
                return true;
            }
            let Some((_, parent)) = cur.split_once('.') else {
                return false;
            };
            cur = parent;
        }
    }

    fn matches_blocked(&self, domain: &str) -> bool {
        let mut cur = domain;
        loop {
            if !self.manual_block.is_empty() && self.manual_block.contains(cur) {
                return true;
            }
            if let Some(ref pending) = self.pending_block {
                if pending.contains(cur) {
                    return true;
                }
            } else if self.blocklist.contains(cur) {
                return true;
            }
            let Some((_, parent)) = cur.split_once('.') else {
                return false;
            };
            cur = parent;
        }
    }

    /// Zero-allocation decision path for already-normalized lowercase domains without trailing dots.
    pub fn decide_normalized(&self, domain: &str, now: Instant) -> Decision {
        if let Some(&ip) = self.exact_overrides.get(domain) {
            return Decision::Override(ip);
        }
        for (suffix, ip) in &self.wildcard_overrides {
            let s = suffix.as_ref();
            if domain == s
                || (domain.len() > s.len()
                    && domain.ends_with(s)
                    && domain.as_bytes()[domain.len() - s.len() - 1] == b'.')
            {
                return Decision::Override(*ip);
            }
        }
        if Self::matches_box_set(&self.allowlist, domain) {
            return Decision::Allow;
        }
        if let Some(until) = self.pause_until
            && now < until
        {
            return Decision::Allow;
        }
        if self.matches_blocked(domain) {
            return Decision::Blocked;
        }
        Decision::Allow
    }

    #[cfg(test)]
    pub fn decide(&self, raw_domain: &str, now: Instant) -> Decision {
        let mut buf = [0u8; 256];
        if let Some(norm) = normalize_domain_into(raw_domain, &mut buf) {
            self.decide_normalized(norm, now)
        } else {
            let owned = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
            self.decide_normalized(&owned, now)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parses_hosts_adblock_and_exceptions() {
        let mut f = Filter::new();
        f.load_list_text(
            "! comment\n\
             # comment\n\
             ||doubleclick.net^\n\
             @@||safe.doubleclick.net^\n\
             0.0.0.0 tracker.example.com\n\
             ads.plain.fi\n\
             example.com##.banner\n\
             ||example.org/path^\n",
        );
        let now = Instant::now();
        assert_eq!(f.decide("doubleclick.net", now), Decision::Blocked);
        assert_eq!(f.decide("ad.doubleclick.net", now), Decision::Blocked);
        assert_eq!(f.decide("notdoubleclick.net", now), Decision::Allow);
        assert_eq!(f.decide("safe.doubleclick.net", now), Decision::Allow);
        assert_eq!(f.decide("tracker.example.com", now), Decision::Blocked);
        assert_eq!(f.decide("ads.plain.fi", now), Decision::Blocked);
        assert_eq!(f.decide("example.com", now), Decision::Allow);
        assert_eq!(f.decide("example.org", now), Decision::Allow);
        assert_eq!(f.block_count(), 3);
    }

    #[test]
    fn overrides_and_pause_precedence() {
        let mut f = Filter::new();
        f.add_override("x.wg", Ipv4Addr::new(10, 99, 0, 2));
        f.add_override("*.lan.wg", Ipv4Addr::new(10, 99, 0, 10));
        f.block_domain("doubleclick.net");

        let t0 = Instant::now();
        assert_eq!(
            f.decide("X.WG.", t0),
            Decision::Override(Ipv4Addr::new(10, 99, 0, 2))
        );
        assert_eq!(
            f.decide("box.lan.wg", t0),
            Decision::Override(Ipv4Addr::new(10, 99, 0, 10))
        );
        assert_eq!(f.decide("doubleclick.net", t0), Decision::Blocked);

        f.set_pause_until(Some(t0 + Duration::from_secs(60)));
        assert_eq!(
            f.decide("doubleclick.net", t0 + Duration::from_secs(10)),
            Decision::Allow
        );
        assert_eq!(
            f.decide("x.wg", t0 + Duration::from_secs(10)),
            Decision::Override(Ipv4Addr::new(10, 99, 0, 2))
        );
        assert_eq!(
            f.decide("doubleclick.net", t0 + Duration::from_secs(61)),
            Decision::Blocked
        );
    }

    #[test]
    fn allow_overrides_compact_blocklist_and_deduplicates() {
        let mut f = Filter::new();
        f.load_list_text("||ads.example.com^\n||ads.example.com^\n0.0.0.0 ads.example.com\n");
        assert_eq!(f.block_count(), 1);
        let now = Instant::now();
        assert_eq!(f.decide("ads.example.com", now), Decision::Blocked);
        f.allow_domain("ads.example.com");
        assert_eq!(f.decide("ads.example.com", now), Decision::Allow);
        f.block_domain("ads.example.com");
        assert_eq!(f.decide("ads.example.com", now), Decision::Blocked);
    }

    #[test]
    fn compact_domain_set_handles_50k_domains() {
        let mut b = CompactDomainSetBuilder::new(1024);
        for i in 0..50_000usize {
            let d = format!("sub{i}.tracker-{}.example.net", i % 97);
            assert!(b.insert(&d));
        }
        // Duplicate insert returns false.
        assert!(!b.insert("sub42.tracker-42.example.net"));
        let set = b.finish();
        assert_eq!(set.len(), 50_000);
        for i in 0..50_000usize {
            let d = format!("sub{i}.tracker-{}.example.net", i % 97);
            assert!(set.contains(&d), "missing {d}");
        }
        for i in 50_000..55_000usize {
            let d = format!("sub{i}.tracker-{}.example.net", i % 97);
            assert!(!set.contains(&d), "unexpected hit {d}");
        }
        // 50k domains (~29 bytes each) + ~71.4k u64 slots (~571 KB) < 2.5 MB total.
        assert!(
            set.approx_bytes() < 2_500_000,
            "bytes={}",
            set.approx_bytes()
        );
    }
}
