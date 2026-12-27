//! Persistent pipelined DNS-over-TLS (DoT, port 853) upstream pool with `race`/`hedge`/`failover`.

use crate::config::UpstreamSpec;
use crate::dns::{self, extract_rcode, rewrite_txid};
use crate::router::{Strategy, UpstreamHealth, is_acceptable_rcode, ordered_indices};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const HEDGE_DELAY: Duration = Duration::from_millis(40);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

#[derive(Debug)]
enum SendError {
    Stale,
    Failed(String),
}

type ReplySender = oneshot::Sender<Result<Vec<u8>, SendError>>;
type InflightMap = Arc<Mutex<HashMap<u16, ReplySender>>>;

struct PendingRequest {
    query: Vec<u8>,
    reply: ReplySender,
    retried: bool,
}

struct UpstreamClient {
    name: Arc<str>,
    tx: mpsc::Sender<PendingRequest>,
}

fn frame_message(pkt: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(2 + pkt.len());
    frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    frame.extend_from_slice(pkt);
    frame
}

impl UpstreamClient {
    fn spawn(spec: UpstreamSpec, connector: TlsConnector) -> Self {
        let (tx, mut rx) = mpsc::channel::<PendingRequest>(256);
        let name: Arc<str> = Arc::from(spec.name.as_str());
        let addr_str = spec.addr;
        let sni_str = spec.sni;

        tokio::spawn(async move {
            let mut retry_req: Option<PendingRequest> = None;
            let mut backoff = INITIAL_BACKOFF;

            loop {
                // Pre-connect eagerly on startup and reconnect immediately when a connection dies.
                let addr: SocketAddr = match addr_str.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        if let Some(req) = retry_req.take().or_else(|| rx.try_recv().ok()) {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed(format!("bad upstream addr: {e}"))));
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };
                let server_name = match ServerName::try_from(sni_str.clone()) {
                    Ok(s) => s,
                    Err(e) => {
                        if let Some(req) = retry_req.take().or_else(|| rx.try_recv().ok()) {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed(format!("bad upstream sni: {e}"))));
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };

                let tcp = match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        s
                    }
                    Ok(Err(e)) => {
                        if let Some(req) = retry_req.take() {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed(format!("connect failed: {e}"))));
                        }
                        if rx.is_closed() {
                            return;
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                    Err(_) => {
                        if let Some(req) = retry_req.take() {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed("connect timed out".into())));
                        }
                        if rx.is_closed() {
                            return;
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                };

                let tls = match timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp)).await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        if let Some(req) = retry_req.take() {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed(format!("tls failed: {e}"))));
                        }
                        if rx.is_closed() {
                            return;
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                    Err(_) => {
                        if let Some(req) = retry_req.take() {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed("tls timed out".into())));
                        }
                        if rx.is_closed() {
                            return;
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                };

                backoff = INITIAL_BACKOFF;
                let (mut reader, mut writer) = tokio::io::split(tls);
                let inflight: InflightMap = Arc::new(Mutex::new(HashMap::new()));
                let inflight_read = Arc::clone(&inflight);
                let closed = Arc::new(Notify::new());
                let closed_read = Arc::clone(&closed);

                let reader_task = tokio::spawn(async move {
                    loop {
                        let mut len_buf = [0u8; 2];
                        if reader.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let msg_len = usize::from(u16::from_be_bytes(len_buf));
                        if msg_len == 0 {
                            continue;
                        }
                        let mut body = vec![0u8; msg_len];
                        if reader.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        if let Some(txid) = dns::extract_txid(&body)
                            && let Some(sender) = inflight_read
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&txid)
                        {
                            let _ = sender.send(Ok(body));
                        }
                    }
                    let mut map = inflight_read.lock().unwrap_or_else(|e| e.into_inner());
                    for (_, sender) in map.drain() {
                        let _ = sender.send(Err(SendError::Stale));
                    }
                    closed_read.notify_waiters();
                });

                let mut next_txid: u16 = 1;
                let mut queries_on_conn: u64 = 0;

                loop {
                    let req = match retry_req.take() {
                        Some(r) => r,
                        None => {
                            let recv_opt = tokio::select! {
                                biased;
                                _ = closed.notified() => break,
                                r = rx.recv() => r,
                            };
                            match recv_opt {
                                Some(r) => r,
                                None => {
                                    reader_task.abort();
                                    return;
                                }
                            }
                        }
                    };

                    if reader_task.is_finished() {
                        if !req.retried {
                            retry_req = Some(PendingRequest {
                                query: req.query,
                                reply: req.reply,
                                retried: true,
                            });
                        } else {
                            let _ = req
                                .reply
                                .send(Err(SendError::Failed("upstream closed".into())));
                        }
                        break;
                    }

                    let wire_id = next_txid;
                    next_txid = next_txid.wrapping_add(1).max(1);
                    let mut pkt = req.query;
                    rewrite_txid(&mut pkt, wire_id);
                    if pkt.len() > u16::MAX as usize {
                        let _ = req
                            .reply
                            .send(Err(SendError::Failed("query too large".into())));
                        continue;
                    }

                    let frame = frame_message(&pkt);
                    inflight
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(wire_id, req.reply);

                    if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                        if let Some(reply) = inflight
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&wire_id)
                        {
                            if queries_on_conn > 0 && !req.retried {
                                retry_req = Some(PendingRequest {
                                    query: pkt,
                                    reply,
                                    retried: true,
                                });
                            } else {
                                let _ = reply
                                    .send(Err(SendError::Failed("upstream write failed".into())));
                            }
                        }
                        break;
                    }
                    queries_on_conn += 1;
                }

                reader_task.abort();
            }
        });

        Self { name, tx }
    }

    async fn send(&self, query: Vec<u8>) -> Result<Vec<u8>, String> {
        // Retry once transparently if a reused idle connection dropped mid-flight.
        for attempt in 0..2 {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(PendingRequest {
                    query: query.clone(),
                    reply: reply_tx,
                    retried: attempt > 0,
                })
                .await
                .map_err(|_| "upstream worker stopped".to_string())?;
            match timeout(QUERY_TIMEOUT, reply_rx).await {
                Ok(Ok(Ok(resp))) => return Ok(resp),
                Ok(Ok(Err(SendError::Stale))) if attempt == 0 => continue,
                Ok(Ok(Err(SendError::Stale))) => return Err("upstream disconnected".into()),
                Ok(Ok(Err(SendError::Failed(msg)))) => return Err(msg),
                Ok(Err(_)) if attempt == 0 => continue,
                Ok(Err(_)) => return Err("upstream dropped request".into()),
                Err(_) => return Err("upstream query timed out".into()),
            }
        }
        Err("upstream retry exhausted".into())
    }
}

pub struct UpstreamPool {
    clients: Vec<Arc<UpstreamClient>>,
    health: Arc<RwLock<Vec<UpstreamHealth>>>,
    strategy: Strategy,
}

impl UpstreamPool {
    pub fn new(specs: &[UpstreamSpec], strategy: Strategy) -> Result<Self, String> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS client config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"dot".to_vec()];
        let connector = TlsConnector::from(Arc::new(tls_cfg));

        let mut clients = Vec::with_capacity(specs.len());
        let mut health = Vec::with_capacity(specs.len());
        for spec in specs {
            health.push(UpstreamHealth::new(spec.name.clone()));
            clients.push(Arc::new(UpstreamClient::spawn(
                spec.clone(),
                connector.clone(),
            )));
        }

        Ok(Self {
            clients,
            health: Arc::new(RwLock::new(health)),
            strategy,
        })
    }

    pub fn health_snapshot(&self) -> Vec<UpstreamHealth> {
        self.health
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub async fn query(&self, wire_query: &[u8]) -> Result<(Vec<u8>, Arc<str>), String> {
        let order = {
            let h = self.health.read().unwrap_or_else(|e| e.into_inner());
            ordered_indices(&h)
        };
        if order.is_empty() {
            return Err("no upstreams configured".into());
        }

        match self.strategy {
            Strategy::Race => self.query_race(&order, wire_query).await,
            Strategy::Hedge => self.query_hedged(&order, wire_query).await,
            Strategy::Failover => self.query_failover(&order, wire_query).await,
        }
    }

    async fn query_race(
        &self,
        order: &[usize],
        wire_query: &[u8],
    ) -> Result<(Vec<u8>, Arc<str>), String> {
        let (done_tx, mut done_rx) =
            mpsc::channel::<(usize, Result<Vec<u8>, String>, Duration)>(order.len().max(1));
        for &idx in order {
            let client = Arc::clone(&self.clients[idx]);
            let tx = done_tx.clone();
            let q = wire_query.to_vec();
            tokio::spawn(async move {
                let start = Instant::now();
                let res = client.send(q).await;
                let _ = tx.send((idx, res, start.elapsed())).await;
            });
        }
        drop(done_tx);

        let mut fallback: Option<(Vec<u8>, Arc<str>)> = None;
        let mut last_err = String::from("all upstreams failed");

        while let Some((idx, res, rtt)) = done_rx.recv().await {
            let name = Arc::clone(&self.clients[idx].name);
            match res {
                Ok(resp) => {
                    let rcode = extract_rcode(&resp).unwrap_or(2);
                    if is_acceptable_rcode(rcode) {
                        self.health.write().unwrap_or_else(|e| e.into_inner())[idx]
                            .record_success(rtt);
                        return Ok((resp, name));
                    }
                    self.health.write().unwrap_or_else(|e| e.into_inner())[idx].record_failure();
                    fallback = Some((resp, name));
                }
                Err(err) => {
                    self.health.write().unwrap_or_else(|e| e.into_inner())[idx].record_failure();
                    last_err = err;
                }
            }
        }

        fallback.ok_or(last_err)
    }

    async fn query_hedged(
        &self,
        order: &[usize],
        wire_query: &[u8],
    ) -> Result<(Vec<u8>, Arc<str>), String> {
        let (tx, mut done_rx) =
            mpsc::channel::<(usize, Result<Vec<u8>, String>, Duration)>(order.len().max(1));
        let mut done_tx = Some(tx);
        let mut spawned = 0usize;
        let mut last_err = String::from("all upstreams failed");
        let mut fallback: Option<(Vec<u8>, Arc<str>)> = None;

        let first = order[0];
        if let Some(ref tx) = done_tx {
            spawn_one(&self.clients[first], first, wire_query.to_vec(), tx.clone());
        }
        spawned += 1;

        loop {
            let wait_res = if spawned < order.len() {
                timeout(HEDGE_DELAY, done_rx.recv()).await
            } else {
                Ok(done_rx.recv().await)
            };

            match wait_res {
                Ok(Some((idx, res, rtt))) => {
                    let name = Arc::clone(&self.clients[idx].name);
                    match res {
                        Ok(resp) => {
                            let rcode = extract_rcode(&resp).unwrap_or(2);
                            if is_acceptable_rcode(rcode) {
                                self.health.write().unwrap_or_else(|e| e.into_inner())[idx]
                                    .record_success(rtt);
                                return Ok((resp, name));
                            }
                            self.health.write().unwrap_or_else(|e| e.into_inner())[idx]
                                .record_failure();
                            fallback = Some((resp, name));
                        }
                        Err(err) => {
                            self.health.write().unwrap_or_else(|e| e.into_inner())[idx]
                                .record_failure();
                            last_err = err;
                        }
                    }
                    if spawned < order.len() {
                        let next = order[spawned];
                        if let Some(ref tx) = done_tx {
                            spawn_one(&self.clients[next], next, wire_query.to_vec(), tx.clone());
                        }
                        spawned += 1;
                    } else if done_rx.is_empty() && spawned == order.len() {
                        done_tx.take();
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    if spawned < order.len() {
                        let next = order[spawned];
                        if let Some(ref tx) = done_tx {
                            spawn_one(&self.clients[next], next, wire_query.to_vec(), tx.clone());
                        }
                        spawned += 1;
                        if spawned == order.len() {
                            done_tx.take();
                        }
                    }
                }
            }
        }

        fallback.ok_or(last_err)
    }

    async fn query_failover(
        &self,
        order: &[usize],
        wire_query: &[u8],
    ) -> Result<(Vec<u8>, Arc<str>), String> {
        let mut last_err = String::from("all upstreams failed");
        for &idx in order {
            let start = Instant::now();
            match self.clients[idx].send(wire_query.to_vec()).await {
                Ok(resp) => {
                    let rcode = extract_rcode(&resp).unwrap_or(2);
                    if is_acceptable_rcode(rcode) {
                        self.health.write().unwrap_or_else(|e| e.into_inner())[idx]
                            .record_success(start.elapsed());
                        return Ok((resp, Arc::clone(&self.clients[idx].name)));
                    }
                    self.health.write().unwrap_or_else(|e| e.into_inner())[idx].record_failure();
                    last_err =
                        format!("upstream {} returned rcode {rcode}", self.clients[idx].name);
                }
                Err(err) => {
                    self.health.write().unwrap_or_else(|e| e.into_inner())[idx].record_failure();
                    last_err = err;
                }
            }
        }
        Err(last_err)
    }
}

fn spawn_one(
    client: &Arc<UpstreamClient>,
    idx: usize,
    query: Vec<u8>,
    tx: mpsc::Sender<(usize, Result<Vec<u8>, String>, Duration)>,
) {
    let c = Arc::clone(client);
    tokio::spawn(async move {
        let start = Instant::now();
        let res = c.send(query).await;
        let _ = tx.send((idx, res, start.elapsed())).await;
    });
}
