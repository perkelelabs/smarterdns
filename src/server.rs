//! Shared DNS engine, auto-reloading TLS resolver, DoT (RFC 7858), DoH (RFC 8484), and optional UDP/TCP listeners.

use crate::blocklist_sync;
use crate::cache::{CacheHit, CacheKey, DnsCache};
use crate::config::{Config, RuntimeState};
use crate::dns::{
    QTYPE_A, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL, build_a_response,
    build_blocked_response, build_error_response, build_nodata_response, extract_min_ttl,
    extract_rcode, parse_question, qtype_name, rewrite_ttls, rewrite_txid,
};
use crate::filter::{Decision, Filter};
use crate::router::Strategy;
use crate::upstream::UpstreamPool;
use base64::Engine as _;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::ServerConfig;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Serialize;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, RwLock};
use tokio_rustls::TlsAcceptor;

const QUERY_LOG_CAP: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct QueryLogEntry {
    pub ts: String,
    pub client: String,
    pub domain: String,
    pub qtype: String,
    pub action: String,
    pub upstream: String,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamStat {
    pub name: String,
    pub ewma_ms: f64,
    pub successes: u64,
    pub failures: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cached_queries: u64,
    pub block_percent: f64,
    pub blocklist_rules: usize,
    pub paused: bool,
    pub pause_remaining_secs: u64,
    pub upstreams: Vec<UpstreamStat>,
}

pub struct Engine {
    cfg: Config,
    filter: Arc<RwLock<Filter>>,
    state: Arc<RwLock<RuntimeState>>,
    cache: Mutex<DnsCache>,
    pool: Arc<UpstreamPool>,
    total: AtomicU64,
    blocked: AtomicU64,
    cached: AtomicU64,
    log: Mutex<VecDeque<QueryLogEntry>>,
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Arc<Self>, String> {
        let state_data = RuntimeState::load(Path::new(&cfg.state_file));
        let initial_filter = blocklist_sync::load_initial_filter(&cfg, &state_data);
        let strategy = Strategy::parse(&cfg.strategy);
        let pool = Arc::new(UpstreamPool::new(&cfg.upstreams, strategy)?);

        let filter = Arc::new(RwLock::new(initial_filter));
        let state = Arc::new(RwLock::new(state_data));

        blocklist_sync::spawn_sync_task(cfg.clone(), Arc::clone(&filter), Arc::clone(&state));

        Ok(Arc::new(Self {
            cache: Mutex::new(DnsCache::new(cfg.cache_max_entries)),
            cfg,
            filter,
            state,
            pool,
            total: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            cached: AtomicU64::new(0),
            log: Mutex::new(VecDeque::with_capacity(QUERY_LOG_CAP)),
        }))
    }

    pub async fn allow_domain(&self, domain: &str) {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        self.filter.write().await.allow_domain(&norm);
        let mut st = self.state.write().await;
        st.block.retain(|d| d != &norm);
        if !st.allow.contains(&norm) {
            st.allow.push(norm);
        }
        let _ = st.save(Path::new(&self.cfg.state_file));
    }

    pub async fn block_domain(&self, domain: &str) {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        self.filter.write().await.block_domain(&norm);
        let mut st = self.state.write().await;
        st.allow.retain(|d| d != &norm);
        if !st.block.contains(&norm) {
            st.block.push(norm);
        }
        let _ = st.save(Path::new(&self.cfg.state_file));
    }

    pub async fn set_pause_minutes(&self, minutes: u64) {
        let until = if minutes == 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_secs(minutes * 60))
        };
        self.filter.write().await.set_pause_until(until);
    }

    pub async fn stats(&self) -> StatsSnapshot {
        let total = self.total.load(Ordering::Relaxed);
        let blocked = self.blocked.load(Ordering::Relaxed);
        let cached = self.cached.load(Ordering::Relaxed);
        let block_percent = if total == 0 {
            0.0
        } else {
            (blocked as f64 * 100.0) / total as f64
        };
        let (blocklist_rules, pause_until) = {
            let f = self.filter.read().await;
            (f.block_count(), f.pause_until())
        };
        let now = Instant::now();
        let (paused, pause_remaining_secs) = match pause_until {
            Some(until) if now < until => (true, until.saturating_duration_since(now).as_secs()),
            _ => (false, 0),
        };
        let upstreams = self
            .pool
            .health_snapshot()
            .await
            .into_iter()
            .map(|u| UpstreamStat {
                name: u.name,
                ewma_ms: u.ewma_ms,
                successes: u.successes,
                failures: u.failures,
            })
            .collect();

        StatsSnapshot {
            total_queries: total,
            blocked_queries: blocked,
            cached_queries: cached,
            block_percent,
            blocklist_rules,
            paused,
            pause_remaining_secs,
            upstreams,
        }
    }

    pub async fn recent_queries(&self) -> Vec<QueryLogEntry> {
        self.log.lock().await.iter().cloned().collect()
    }

    async fn push_log(&self, entry: QueryLogEntry) {
        let mut q = self.log.lock().await;
        if q.len() >= QUERY_LOG_CAP {
            q.pop_back();
        }
        q.push_front(entry);
    }

    pub async fn resolve(self: &Arc<Self>, raw_query: &[u8], client: &str) -> Vec<u8> {
        let start = Instant::now();
        let Some(question) = parse_question(raw_query) else {
            return build_error_response(raw_query, RCODE_SERVFAIL);
        };
        self.total.fetch_add(1, Ordering::Relaxed);

        let now = Instant::now();
        let decision = self.filter.read().await.decide(&question.qname, now);

        match decision {
            Decision::Override(ip) => {
                let resp = if question.qtype == QTYPE_A {
                    build_a_response(raw_query, &question, ip, self.cfg.client_ttl_max)
                } else {
                    build_nodata_response(raw_query, &question)
                };
                self.push_log(QueryLogEntry {
                    ts: format_utc_hms(),
                    client: client.to_owned(),
                    domain: question.qname,
                    qtype: qtype_name(question.qtype).to_owned(),
                    action: "override".into(),
                    upstream: "local".into(),
                    latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                })
                .await;
                return resp;
            }
            Decision::Blocked => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
                let resp = build_blocked_response(raw_query, &question, self.cfg.block_ttl);
                self.push_log(QueryLogEntry {
                    ts: format_utc_hms(),
                    client: client.to_owned(),
                    domain: question.qname,
                    qtype: qtype_name(question.qtype).to_owned(),
                    action: "blocked".into(),
                    upstream: "filter".into(),
                    latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                })
                .await;
                return resp;
            }
            Decision::Allow => {}
        }

        let key = CacheKey {
            qname: question.qname.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
        };
        let cached_hit = self.cache.lock().await.get(&key, now);
        let stale_fallback = match cached_hit {
            CacheHit::Fresh {
                mut packet,
                remaining_ttl,
                should_prefetch,
            } => {
                self.cached.fetch_add(1, Ordering::Relaxed);
                rewrite_txid(&mut packet, question.txid);
                let clamped = remaining_ttl.min(self.cfg.client_ttl_max);
                rewrite_ttls(&mut packet, clamped);
                if should_prefetch {
                    let eng = Arc::clone(self);
                    let q_clone = raw_query.to_vec();
                    let k_clone = key.clone();
                    tokio::spawn(async move {
                        if let Ok((resp, _)) = eng.pool.query(&q_clone).await {
                            let ttl = extract_min_ttl(&resp).unwrap_or(60);
                            eng.cache
                                .lock()
                                .await
                                .insert(k_clone, resp, ttl, Instant::now());
                        }
                    });
                }
                self.push_log(QueryLogEntry {
                    ts: format_utc_hms(),
                    client: client.to_owned(),
                    domain: question.qname,
                    qtype: qtype_name(question.qtype).to_owned(),
                    action: "cached".into(),
                    upstream: "cache".into(),
                    latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                })
                .await;
                return packet;
            }
            CacheHit::Stale { packet } => Some(packet),
            CacheHit::Miss => None,
        };

        match self.pool.query(raw_query).await {
            Ok((mut resp, upstream_name)) => {
                let rcode = extract_rcode(&resp).unwrap_or(RCODE_SERVFAIL);
                if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                    let ttl = extract_min_ttl(&resp).unwrap_or(if rcode == RCODE_NXDOMAIN {
                        30
                    } else {
                        60
                    });
                    self.cache
                        .lock()
                        .await
                        .insert(key, resp.clone(), ttl, Instant::now());
                }
                rewrite_txid(&mut resp, question.txid);
                if let Some(orig_ttl) = extract_min_ttl(&resp) {
                    rewrite_ttls(&mut resp, orig_ttl.min(self.cfg.client_ttl_max));
                }
                self.push_log(QueryLogEntry {
                    ts: format_utc_hms(),
                    client: client.to_owned(),
                    domain: question.qname,
                    qtype: qtype_name(question.qtype).to_owned(),
                    action: if rcode == RCODE_NXDOMAIN {
                        "nxdomain".into()
                    } else {
                        "forwarded".into()
                    },
                    upstream: upstream_name,
                    latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                })
                .await;
                resp
            }
            Err(_) => {
                if let Some(mut stale) = stale_fallback {
                    rewrite_txid(&mut stale, question.txid);
                    rewrite_ttls(&mut stale, 15);
                    self.push_log(QueryLogEntry {
                        ts: format_utc_hms(),
                        client: client.to_owned(),
                        domain: question.qname,
                        qtype: qtype_name(question.qtype).to_owned(),
                        action: "stale".into(),
                        upstream: "cache".into(),
                        latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                    })
                    .await;
                    stale
                } else {
                    self.push_log(QueryLogEntry {
                        ts: format_utc_hms(),
                        client: client.to_owned(),
                        domain: question.qname,
                        qtype: qtype_name(question.qtype).to_owned(),
                        action: "servfail".into(),
                        upstream: "none".into(),
                        latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                    })
                    .await;
                    build_error_response(raw_query, RCODE_SERVFAIL)
                }
            }
        }
    }
}

fn format_utc_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>, String> {
    let cert_file = File::open(cert_path)
        .map_err(|e| format!("failed to open cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("failed to parse cert PEM: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in TLS cert file".into());
    }

    let key_file = File::open(key_path)
        .map_err(|e| format!("failed to open key {}: {e}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key_der = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("failed to parse key PEM: {e}"))?
        .ok_or_else(|| "no private key found in TLS key file".to_string())?;
    let signing_key =
        any_supported_type(&key_der).map_err(|e| format!("unsupported TLS private key: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

#[derive(Debug)]
struct ReloadableCertResolver {
    current: StdRwLock<Arc<CertifiedKey>>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl ReloadableCertResolver {
    fn new(cert_path: PathBuf, key_path: PathBuf) -> Result<Arc<Self>, String> {
        let initial = load_certified_key(&cert_path, &key_path)?;
        let resolver = Arc::new(Self {
            current: StdRwLock::new(initial),
            cert_path,
            key_path,
        });

        let r_clone = Arc::clone(&resolver);
        tokio::spawn(async move {
            let mut last_mtime = file_mtime(&r_clone.cert_path);
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let cur_mtime = file_mtime(&r_clone.cert_path);
                if cur_mtime != last_mtime
                    && let Ok(ck) = load_certified_key(&r_clone.cert_path, &r_clone.key_path)
                {
                    if let Ok(mut guard) = r_clone.current.write() {
                        *guard = ck;
                    }
                    last_mtime = cur_mtime;
                    eprintln!("smarterdns: reloaded TLS certificate");
                }
            }
        });

        Ok(resolver)
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|g| Arc::clone(&*g))
    }
}

pub fn build_tls_acceptor(
    cert_path: &str,
    key_path: &str,
    alpn: Vec<Vec<u8>>,
) -> Result<TlsAcceptor, String> {
    let resolver = ReloadableCertResolver::new(PathBuf::from(cert_path), PathBuf::from(key_path))?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = alpn;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub async fn run_dot_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    allowed_sni: Vec<String>,
    engine: Arc<Engine>,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind DoT {addr}: {e}"))?;
    let allowed: Vec<String> = allowed_sni
        .into_iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    eprintln!("smarterdns: DoT listening on tls://{addr}");

    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let _ = tcp.set_nodelay(true);
        let acc = acceptor.clone();
        let eng = Arc::clone(&engine);
        let allowed_c = allowed.clone();
        tokio::spawn(async move {
            let Ok(Ok(mut tls)) =
                tokio::time::timeout(Duration::from_secs(5), acc.accept(tcp)).await
            else {
                return;
            };
            if !allowed_c.is_empty() {
                let sni = tls
                    .get_ref()
                    .1
                    .server_name()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !allowed_c.iter().any(|a| a == &sni) {
                    return;
                }
            }
            let client = peer.ip().to_string();
            loop {
                let mut len_buf = [0u8; 2];
                let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_secs(60), tls.read_exact(&mut len_buf))
                        .await
                else {
                    break;
                };
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                if qlen == 0 || qlen > 4096 {
                    break;
                }
                let mut query = vec![0u8; qlen];
                if tls.read_exact(&mut query).await.is_err() {
                    break;
                }
                let resp = eng.resolve(&query, &client).await;
                if resp.is_empty() || resp.len() > u16::MAX as usize {
                    continue;
                }
                let prefix = (resp.len() as u16).to_be_bytes();
                if tls.write_all(&prefix).await.is_err()
                    || tls.write_all(&resp).await.is_err()
                    || tls.flush().await.is_err()
                {
                    break;
                }
            }
        });
    }
}

fn extract_doh_dns_param(query: Option<&str>) -> Option<Vec<u8>> {
    let q = query?;
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("dns=") {
            return base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(val)
                .ok();
        }
    }
    None
}

async fn handle_doh(
    req: Request<Incoming>,
    expected_path: Option<String>,
    peer_ip: String,
    engine: Arc<Engine>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path();
    if let Some(ref want) = expected_path
        && path != want
    {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    let query_bytes = match *req.method() {
        Method::GET => extract_doh_dns_param(req.uri().query()),
        Method::POST => req
            .into_body()
            .collect()
            .await
            .ok()
            .map(|c| c.to_bytes().to_vec()),
        _ => {
            return Ok(Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Full::new(Bytes::new()))
                .unwrap());
        }
    };

    let Some(raw) = query_bytes.filter(|b| !b.is_empty() && b.len() <= 4096) else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::new()))
            .unwrap());
    };

    let resp = engine.resolve(&raw, &peer_ip).await;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/dns-message")
        .header("cache-control", "max-age=5")
        .body(Full::new(Bytes::from(resp)))
        .unwrap())
}

pub async fn run_doh_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    doh_path: Option<String>,
    engine: Arc<Engine>,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind DoH {addr}: {e}"))?;
    eprintln!("smarterdns: DoH listening on https://{addr}");

    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let _ = tcp.set_nodelay(true);
        let acc = acceptor.clone();
        let eng = Arc::clone(&engine);
        let path_c = doh_path.clone();
        tokio::spawn(async move {
            let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), acc.accept(tcp)).await
            else {
                return;
            };
            let io = TokioIo::new(tls);
            let peer_ip = peer.ip().to_string();
            let svc = service_fn(move |req| {
                handle_doh(req, path_c.clone(), peer_ip.clone(), Arc::clone(&eng))
            });
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

pub async fn run_udp_server(addr: SocketAddr, engine: Arc<Engine>) -> Result<(), String> {
    let sock = Arc::new(
        UdpSocket::bind(addr)
            .await
            .map_err(|e| format!("failed to bind UDP {addr}: {e}"))?,
    );
    eprintln!("smarterdns: UDP listening on {addr}");
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let query = buf[..n].to_vec();
        let s = Arc::clone(&sock);
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let resp = eng.resolve(&query, &peer.ip().to_string()).await;
            if !resp.is_empty() {
                let _ = s.send_to(&resp, peer).await;
            }
        });
    }
}

pub async fn run_tcp_server(addr: SocketAddr, engine: Arc<Engine>) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind TCP {addr}: {e}"))?;
    eprintln!("smarterdns: TCP listening on {addr}");
    loop {
        let Ok((mut tcp, peer)) = listener.accept().await else {
            continue;
        };
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let client = peer.ip().to_string();
            loop {
                let mut len_buf = [0u8; 2];
                if tcp.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                if qlen == 0 || qlen > 4096 {
                    break;
                }
                let mut query = vec![0u8; qlen];
                if tcp.read_exact(&mut query).await.is_err() {
                    break;
                }
                let resp = eng.resolve(&query, &client).await;
                if resp.is_empty() || resp.len() > u16::MAX as usize {
                    continue;
                }
                let prefix = (resp.len() as u16).to_be_bytes();
                if tcp.write_all(&prefix).await.is_err() || tcp.write_all(&resp).await.is_err() {
                    break;
                }
            }
        });
    }
}
