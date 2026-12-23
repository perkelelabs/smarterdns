//! Pure domain filter: local overrides (exact + wildcard), allowlist, blocklist, and pause timer.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Override(Ipv4Addr),
    Blocked,
    Allow,
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    exact_overrides: BTreeMap<String, Ipv4Addr>,
    wildcard_overrides: Vec<(String, Ipv4Addr)>,
    allowlist: HashSet<String>,
    blocklist: HashSet<String>,
    pause_until: Option<Instant>,
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && !d.contains('*')
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

impl Filter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn block_count(&self) -> usize {
        self.blocklist.len()
    }

    pub fn pause_until(&self) -> Option<Instant> {
        self.pause_until
    }

    pub fn set_pause_until(&mut self, until: Option<Instant>) {
        self.pause_until = until;
    }

    pub fn add_override(&mut self, pattern: &str, ip: Ipv4Addr) {
        let norm = normalize_domain(pattern);
        if let Some(suffix) = norm.strip_prefix("*.") {
            if is_valid_domain(suffix) {
                self.wildcard_overrides.retain(|(s, _)| s != suffix);
                self.wildcard_overrides.push((suffix.to_owned(), ip));
                self.wildcard_overrides
                    .sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
            }
        } else if is_valid_domain(&norm) {
            self.exact_overrides.insert(norm, ip);
        }
    }

    pub fn allow_domain(&mut self, domain: &str) {
        let norm = normalize_domain(domain);
        if is_valid_domain(&norm) {
            self.blocklist.remove(&norm);
            self.allowlist.insert(norm);
        }
    }

    pub fn block_domain(&mut self, domain: &str) {
        let norm = normalize_domain(domain);
        if is_valid_domain(&norm) {
            self.allowlist.remove(&norm);
            self.blocklist.insert(norm);
        }
    }

    /// Parses hosts, plain-domain, and AdBlock (`||domain^`, `@@||domain^`) list text.
    pub fn load_list_text(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = raw_line.trim();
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
                let norm = normalize_domain(dom);
                if is_valid_domain(&norm) {
                    self.allowlist.insert(norm);
                }
                continue;
            }
            // AdBlock domain rule: ||example.com^
            if let Some(rest) = line.strip_prefix("||") {
                if rest.contains('/') || rest.contains('*') {
                    continue;
                }
                let dom = rest.split(['^', '$']).next().unwrap_or("");
                let norm = normalize_domain(dom);
                if is_valid_domain(&norm) {
                    self.blocklist.insert(norm);
                }
                continue;
            }
            // Hosts line: 0.0.0.0 example.com or 127.0.0.1 example.com
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                if let Some(host) = parts.next() {
                    let norm = normalize_domain(host);
                    if is_valid_domain(&norm)
                        && norm != "localhost"
                        && norm != "localhost.localdomain"
                    {
                        self.blocklist.insert(norm);
                    }
                }
                continue;
            }
            // Plain domain line (no whitespace or inline comments).
            if parts.next().is_none() {
                let norm = normalize_domain(first);
                if is_valid_domain(&norm) && norm.contains('.') {
                    self.blocklist.insert(norm);
                }
            }
        }
    }

    fn matches_set(set: &HashSet<String>, domain: &str) -> bool {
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

    pub fn decide(&self, raw_domain: &str, now: Instant) -> Decision {
        let domain = normalize_domain(raw_domain);
        if let Some(&ip) = self.exact_overrides.get(&domain) {
            return Decision::Override(ip);
        }
        for (suffix, ip) in &self.wildcard_overrides {
            if domain == *suffix
                || (domain.len() > suffix.len()
                    && domain.ends_with(suffix.as_str())
                    && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
            {
                return Decision::Override(*ip);
            }
        }
        if Self::matches_set(&self.allowlist, &domain) {
            return Decision::Allow;
        }
        if let Some(until) = self.pause_until
            && now < until
        {
            return Decision::Allow;
        }
        if Self::matches_set(&self.blocklist, &domain) {
            return Decision::Blocked;
        }
        Decision::Allow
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
}
