//! Persistent pipelined DNS-over-TLS (DoT, port 853) upstream pool with `race`/`hedge`/`failover`.

use crate::config::UpstreamSpec;
use crate::dns::{self, extract_rcode, rewrite_txid};
use crate::router::{Strategy, UpstreamHealth, is_acceptable_rcode, ordered_indices};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const HEDGE_DELAY: Duration = Duration::from_millis(40);

type ReplySender = oneshot::Sender<Result<Vec<u8>, String>>;
type InflightMap = Arc<Mutex<HashMap<u16, ReplySender>>>;

struct PendingRequest {
    query: Vec<u8>,
    reply: ReplySender,
}

struct UpstreamClient {
    name: String,
    tx: mpsc::Sender<PendingRequest>,
}

impl UpstreamClient {
    fn spawn(spec: UpstreamSpec, connector: TlsConnector) -> Self {
        let (tx, mut rx) = mpsc::channel::<PendingRequest>(256);
        let name = spec.name.clone();
        let addr_str = spec.addr.clone();
        let sni_str = spec.sni.clone();

        tokio::spawn(async move {
            loop {
                let first_req = match rx.recv().await {
                    Some(req) => req,
                    None => return,
                };

                let addr: SocketAddr = match addr_str.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = first_req.reply.send(Err(format!("bad upstream addr: {e}")));
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let server_name = match ServerName::try_from(sni_str.clone()) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = first_req.reply.send(Err(format!("bad upstream sni: {e}")));
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };

                let tcp = match timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        s
                    }
                    Ok(Err(e)) => {
                        let _ = first_req.reply.send(Err(format!("connect failed: {e}")));
                        continue;
                    }
                    Err(_) => {
                        let _ = first_req.reply.send(Err("connect timed out".into()));
                        continue;
                    }
                };

                let tls = match timeout(Duration::from_secs(3), connector.connect(server_name, tcp))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let _ = first_req.reply.send(Err(format!("tls failed: {e}")));
                        continue;
                    }
                    Err(_) => {
                        let _ = first_req.reply.send(Err("tls timed out".into()));
                        continue;
                    }
                };

                let (mut reader, mut writer) = tokio::io::split(tls);
                let inflight: InflightMap = Arc::new(Mutex::new(HashMap::new()));
                let inflight_read = Arc::clone(&inflight);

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
                            && let Some(sender) = inflight_read.lock().await.remove(&txid)
                        {
                            let _ = sender.send(Ok(body));
                        }
                    }
                    let mut map = inflight_read.lock().await;
                    for (_, sender) in map.drain() {
                        let _ = sender.send(Err("upstream disconnected".into()));
                    }
                });

                let mut next_txid: u16 = 1;
                let mut pending_opt = Some(first_req);

                loop {
                    let req = match pending_opt.take() {
                        Some(r) => r,
                        None => match tokio::select! {
                            r = rx.recv() => r,
                            _ = tokio::time::sleep(Duration::from_secs(20)) => {
                                if reader_task.is_finished() {
                                    break;
                                }
                                continue;
                            }
                        } {
                            Some(r) => r,
                            None => return,
                        },
                    };

                    if reader_task.is_finished() {
                        let _ = req.reply.send(Err("upstream closed".into()));
                        break;
                    }

                    let wire_id = next_txid;
                    next_txid = next_txid.wrapping_add(1).max(1);
                    let mut pkt = req.query;
                    rewrite_txid(&mut pkt, wire_id);
                    if pkt.len() > u16::MAX as usize {
                        let _ = req.reply.send(Err("query too large".into()));
                        continue;
                    }

                    inflight.lock().await.insert(wire_id, req.reply);
                    let len_prefix = (pkt.len() as u16).to_be_bytes();
                    if writer.write_all(&len_prefix).await.is_err()
                        || writer.write_all(&pkt).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        if let Some(s) = inflight.lock().await.remove(&wire_id) {
                            let _ = s.send(Err("upstream write failed".into()));
                        }
                        break;
                    }
                }

                reader_task.abort();
            }
        });

        Self { name, tx }
    }

    async fn send(&self, query: Vec<u8>) -> Result<Vec<u8>, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(PendingRequest {
                query,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "upstream worker stopped".to_string())?;
        timeout(QUERY_TIMEOUT, reply_rx)
            .await
            .map_err(|_| "upstream query timed out".to_string())?
            .map_err(|_| "upstream dropped request".to_string())?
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
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS client config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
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

    pub async fn health_snapshot(&self) -> Vec<UpstreamHealth> {
        self.health.read().await.clone()
    }

    pub async fn query(&self, wire_query: &[u8]) -> Result<(Vec<u8>, String), String> {
        let order = {
            let h = self.health.read().await;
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
    ) -> Result<(Vec<u8>, String), String> {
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

        let mut fallback: Option<(Vec<u8>, String)> = None;
        let mut last_err = String::from("all upstreams failed");

        while let Some((idx, res, rtt)) = done_rx.recv().await {
            let name = self.clients[idx].name.clone();
            match res {
                Ok(resp) => {
                    let rcode = extract_rcode(&resp).unwrap_or(2);
                    if is_acceptable_rcode(rcode) {
                        self.health.write().await[idx].record_success(rtt);
                        return Ok((resp, name));
                    }
                    self.health.write().await[idx].record_failure();
                    fallback = Some((resp, name));
                }
                Err(err) => {
                    self.health.write().await[idx].record_failure();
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
    ) -> Result<(Vec<u8>, String), String> {
        let (tx, mut done_rx) =
            mpsc::channel::<(usize, Result<Vec<u8>, String>, Duration)>(order.len().max(1));
        let mut done_tx = Some(tx);
        let mut spawned = 0usize;
        let mut last_err = String::from("all upstreams failed");
        let mut fallback: Option<(Vec<u8>, String)> = None;

        // Spawn fastest immediately.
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
                    let name = self.clients[idx].name.clone();
                    match res {
                        Ok(resp) => {
                            let rcode = extract_rcode(&resp).unwrap_or(2);
                            if is_acceptable_rcode(rcode) {
                                self.health.write().await[idx].record_success(rtt);
                                return Ok((resp, name));
                            }
                            self.health.write().await[idx].record_failure();
                            fallback = Some((resp, name));
                        }
                        Err(err) => {
                            self.health.write().await[idx].record_failure();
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
    ) -> Result<(Vec<u8>, String), String> {
        let mut last_err = String::from("all upstreams failed");
        for &idx in order {
            let start = Instant::now();
            match self.clients[idx].send(wire_query.to_vec()).await {
                Ok(resp) => {
                    let rcode = extract_rcode(&resp).unwrap_or(2);
                    if is_acceptable_rcode(rcode) {
                        self.health.write().await[idx].record_success(start.elapsed());
                        return Ok((resp, self.clients[idx].name.clone()));
                    }
                    self.health.write().await[idx].record_failure();
                    last_err =
                        format!("upstream {} returned rcode {rcode}", self.clients[idx].name);
                }
                Err(err) => {
                    self.health.write().await[idx].record_failure();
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
