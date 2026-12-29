# smarterdns

> **Status:** Architecture and implementation plan (`PLAN.md`). Implementation coming soon.

A fast, CGNAT-immune local and LAN DNS multiplexer with built-in ad blocking (Pi-hole replacement) in a single pure-Rust binary.

## Design Goals

- **Zero CGNAT UDP port exhaustion:** Persistent pipelined DNS-over-TLS (DoT on port 853 via `rustls`) per upstream, with automatic fallback when hotel or captive Wi-Fi blocks port 853.
- **Sub-millisecond browsing feel:** In-memory TTL + negative cache, short client TTLs for instant allow/pause changes, singleflight request deduplication, background prefetch, RFC 8767 serve-stale across Wi-Fi / 5G handovers, and racing/hedging upstream routers.
- **Built-in ad blocking and web UI:** Supports `hosts`, domain, and AdBlock (`||example.com^`) filter lists with atomic zero-downtime refreshes, split-DNS overrides, and an embedded dark web dashboard for live query logs, one-click Allow/Block, and temporary Pause.
- **Three deployment modes from one binary:** Linux laptop `systemd --user` upstream for `systemd-resolved`, home LAN DNS / Pi-hole server, and Podman/Docker sidecar.

See [PLAN.md](PLAN.md) for the full architecture and implementation specification.

## Apple DNS profile

`smarterdns mobileconfig` writes the profile for iOS and macOS. To install it on a phone from anywhere, `scripts/deploy-profile.sh` publishes a small Cloudflare Worker (`worker/`). `https://<host>/<access label>` then returns the profile, where the access label is the first part of a name in `allowed_sni`. The Worker does not store or check the label: a wrong one gives a profile that the servers refuse.

## License

MIT. See [LICENSE](LICENSE).
