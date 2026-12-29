//! Configuration (`smarterdns.toml`), persisted runtime state (`state.json`), and Apple `.mobileconfig`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamSpec {
    pub name: String,
    pub addr: String,
    pub sni: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub listen_udp: Option<String>,
    pub listen_tcp: Option<String>,
    pub listen_dot: Option<String>,
    pub listen_doh: Option<String>,
    pub listen_web: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub allowed_sni: Vec<String>,
    pub doh_path: Option<String>,
    pub strategy: String,
    pub cache_max_entries: usize,
    pub client_ttl_max: u32,
    pub block_ttl: u32,
    pub cache_dir: String,
    pub state_file: String,
    pub blocklists: Vec<String>,
    pub upstreams: Vec<UpstreamSpec>,
    pub overrides: BTreeMap<String, String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_udp: None,
            listen_tcp: None,
            listen_dot: Some("0.0.0.0:853".into()),
            listen_doh: Some("0.0.0.0:8443".into()),
            listen_web: Some("127.0.0.1:8053".into()),
            tls_cert: None,
            tls_key: None,
            allowed_sni: Vec::new(),
            doh_path: None,
            strategy: "race".into(),
            cache_max_entries: 10_000,
            client_ttl_max: 10,
            block_ttl: 2,
            cache_dir: "/var/lib/smarterdns/lists".into(),
            state_file: "/var/lib/smarterdns/state.json".into(),
            blocklists: vec![
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt".into(),
            ],
            upstreams: vec![
                UpstreamSpec {
                    name: "cloudflare".into(),
                    addr: "1.1.1.1:853".into(),
                    sni: "cloudflare-dns.com".into(),
                },
                UpstreamSpec {
                    name: "quad9".into(),
                    addr: "9.9.9.9:853".into(),
                    sni: "dns.quad9.net".into(),
                },
                UpstreamSpec {
                    name: "google".into(),
                    addr: "8.8.8.8:853".into(),
                    sni: "dns.google".into(),
                },
            ],
            overrides: BTreeMap::new(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        let cfg: Config =
            toml::from_str(&raw).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.upstreams.is_empty() {
            return Err("at least one upstream is required".into());
        }
        if (self.listen_dot.is_some() || self.listen_doh.is_some())
            && (self.tls_cert.is_none() || self.tls_key.is_none())
        {
            return Err(
                "tls_cert and tls_key are required when listen_dot or listen_doh is set".into(),
            );
        }
        if let Some(ref p) = self.doh_path
            && !p.starts_with('/')
        {
            return Err("doh_path must start with '/'".into());
        }
        for (domain, ip) in &self.overrides {
            ip.parse::<std::net::Ipv4Addr>()
                .map_err(|e| format!("invalid IPv4 override for {domain} ({ip}): {e}"))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeState {
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

impl RuntimeState {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize state failed: {e}"))?;
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn stable_uuid(seed: &str) -> String {
    // Simple deterministic FNV-1a based UUIDv4-formatted string (no extra crate).
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x9e3779b97f4a7c15;
    for &b in seed.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= u64::from(b).wrapping_add(0x55);
        h2 = h2.wrapping_mul(0xbf58476d1ce4e5b9);
    }
    format!(
        "{:08X}-{:04X}-4{:03X}-{:04X}-{:012X}",
        (h1 >> 32) as u32,
        ((h1 >> 16) & 0xFFFF) as u16,
        (h1 & 0x0FFF) as u16,
        (((h2 >> 48) & 0x3FFF) | 0x8000) as u16,
        h2 & 0xFFFF_FFFF_FFFF
    )
}

/// Renders `OnDemandRules` that leave the DNS of the network in use on `skip_ssids`, such as
/// Wi-Fi with a login portal, which blocks encrypted DNS before login.
fn render_on_demand_rules(skip_ssids: &[String]) -> String {
    if skip_ssids.is_empty() {
        return String::new();
    }
    let ssids = skip_ssids
        .iter()
        .map(|ssid| format!("            <string>{}</string>\n", xml_escape(ssid)))
        .collect::<String>();
    format!(
        r#"      <key>OnDemandRules</key>
      <array>
        <dict>
          <key>Action</key>
          <string>Disconnect</string>
          <key>SSIDMatch</key>
          <array>
{ssids}          </array>
        </dict>
        <dict>
          <key>Action</key>
          <string>Connect</string>
        </dict>
      </array>
"#
    )
}

/// Renders an Apple iOS/macOS `.mobileconfig` encrypted DNS (DoH) profile.
pub fn render_mobileconfig(
    server_url: &str,
    server_ips: &[String],
    display_name: &str,
    skip_ssids: &[String],
) -> String {
    let rules = render_on_demand_rules(skip_ssids);
    let profile_uuid = stable_uuid(&format!("profile:{server_url}"));
    let payload_uuid = stable_uuid(&format!("payload:{server_url}"));
    let esc_url = xml_escape(server_url);
    let esc_name = xml_escape(display_name);
    let addrs = server_ips
        .iter()
        .map(|ip| format!("          <string>{}</string>", xml_escape(ip.trim())))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>AllowFailover</key>
        <true/>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerAddresses</key>
        <array>
{addrs}
        </array>
        <key>ServerURL</key>
        <string>{esc_url}</string>
      </dict>
{rules}      <key>PayloadDescription</key>
      <string>Encrypted DNS-over-HTTPS with ad blocking and private .wg overrides via smarterdns.</string>
      <key>PayloadDisplayName</key>
      <string>{esc_name}</string>
      <key>PayloadIdentifier</key>
      <string>fi.ip0.smarterdns.dns</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{payload_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>{esc_name}</string>
  <key>PayloadIdentifier</key>
  <string>fi.ip0.smarterdns</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

/// Renders an Apple iOS/macOS `.mobileconfig` encrypted DNS (DoT, port 853) profile.
pub fn render_mobileconfig_dot(
    server_name: &str,
    server_ips: &[String],
    display_name: &str,
    skip_ssids: &[String],
) -> String {
    let rules = render_on_demand_rules(skip_ssids);
    let profile_uuid = stable_uuid(&format!("profile:dot:{server_name}"));
    let payload_uuid = stable_uuid(&format!("payload:dot:{server_name}"));
    let esc_sni = xml_escape(server_name.trim());
    let esc_name = xml_escape(display_name);
    let addrs = server_ips
        .iter()
        .map(|ip| format!("          <string>{}</string>", xml_escape(ip.trim())))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>AllowFailover</key>
        <true/>
        <key>DNSProtocol</key>
        <string>TLS</string>
        <key>ServerAddresses</key>
        <array>
{addrs}
        </array>
        <key>ServerName</key>
        <string>{esc_sni}</string>
      </dict>
{rules}      <key>PayloadDescription</key>
      <string>Encrypted DNS-over-TLS with ad blocking and private .wg overrides via smarterdns.</string>
      <key>PayloadDisplayName</key>
      <string>{esc_name}</string>
      <key>PayloadIdentifier</key>
      <string>fi.ip0.smarterdns.dns</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{payload_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>{esc_name}</string>
  <key>PayloadIdentifier</key>
  <string>fi.ip0.smarterdns</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_mobileconfig_xml() {
        let xml = render_mobileconfig(
            "https://dns.svc.ip0.fi:8443/deadbeef",
            &[
                "95.217.73.29".into(),
                "95.217.224.163".into(),
                "95.217.200.174".into(),
            ],
            "smarterdns (ip0.fi)",
            &[],
        );
        assert!(!xml.contains("OnDemandRules"));
        assert!(xml.contains("com.apple.dnsSettings.managed"));
        assert!(xml.contains("<key>AllowFailover</key>\n        <true/>"));
        assert!(xml.contains("<string>HTTPS</string>"));
        assert!(xml.contains("https://dns.svc.ip0.fi:8443/deadbeef"));
        assert!(xml.contains("95.217.73.29"));
        assert!(xml.contains("95.217.224.163"));
        assert!(xml.contains("95.217.200.174"));
    }

    #[test]
    fn renders_valid_dot_mobileconfig_xml() {
        let xml = render_mobileconfig_dot(
            "deadbeef.dns.svc.ip0.fi",
            &[
                "95.217.73.29".into(),
                "95.217.224.163".into(),
                "95.217.200.174".into(),
            ],
            "smarterdns (ip0.fi)",
            &[],
        );
        assert!(!xml.contains("OnDemandRules"));
        assert!(xml.contains("com.apple.dnsSettings.managed"));
        assert!(xml.contains("<key>AllowFailover</key>\n        <true/>"));
        assert!(xml.contains("<string>TLS</string>"));
        assert!(xml.contains("<key>ServerName</key>"));
        assert!(xml.contains("<string>deadbeef.dns.svc.ip0.fi</string>"));
        assert!(xml.contains("95.217.73.29"));
        assert!(xml.contains("95.217.224.163"));
        assert!(xml.contains("95.217.200.174"));
    }

    #[test]
    fn skipped_ssids_come_before_the_catch_all_rule() {
        let xml = render_mobileconfig_dot(
            "deadbeef.dns.svc.ip0.fi",
            &["95.217.73.29".into()],
            "smarterdns",
            &["Plane WiFi".into(), "A & B".into()],
        );
        let skip = xml.find("<string>Disconnect</string>").unwrap();
        let connect = xml.find("<string>Connect</string>").unwrap();
        assert!(skip < connect);
        assert!(xml[skip..connect].contains("<string>Plane WiFi</string>"));
        assert!(xml[skip..connect].contains("<string>A &amp; B</string>"));
    }

    #[test]
    fn validates_config_requirements() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_err()); // missing tls_cert/tls_key
        cfg.tls_cert = Some("/etc/cert.pem".into());
        cfg.tls_key = Some("/etc/key.pem".into());
        cfg.doh_path = Some("no-slash".into());
        assert!(cfg.validate().is_err());
        cfg.doh_path = Some("/secret".into());
        assert!(cfg.validate().is_ok());
    }
}
