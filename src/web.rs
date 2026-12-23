//! Lightweight HTTP/1.1 admin API and embedded dark web UI (internal network only).

use crate::server::Engine;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>smarterdns</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: #131823;
    --border: #232b3b;
    --text: #e6edf6;
    --muted: #8b97ad;
    --accent: #38bdf8;
    --ok: #34d399;
    --block: #f87171;
    --override: #a78bfa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.45;
  }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding: 18px 24px; border-bottom: 1px solid var(--border);
    background: #0f141e;
  }
  h1 { margin: 0; font-size: 18px; letter-spacing: 0.02em; }
  h1 span { color: var(--accent); }
  .controls { display: flex; gap: 8px; flex-wrap: wrap; }
  button {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px;
  }
  button:hover { border-color: var(--accent); }
  button.warn { border-color: #7c3aed; color: #ddd6fe; }
  button.allow { border-color: #059669; color: #a7f3d0; padding: 3px 8px; font-size: 12px; }
  button.block { border-color: #dc2626; color: #fecaca; padding: 3px 8px; font-size: 12px; }
  main { max-width: 1180px; margin: 0 auto; padding: 20px 24px; }
  .grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 12px; margin-bottom: 18px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px 16px;
  }
  .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .value { font-size: 26px; font-weight: 650; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  table {
    width: 100%; border-collapse: collapse; background: var(--panel);
    border: 1px solid var(--border); border-radius: 10px; overflow: hidden;
  }
  th, td {
    text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border);
    font-size: 13px; font-variant-numeric: tabular-nums;
  }
  th { color: var(--muted); font-weight: 500; font-size: 12px; text-transform: uppercase; }
  tr:last-child td { border-bottom: 0; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600;
  }
  .badge-blocked { background: rgba(248,113,113,0.16); color: var(--block); }
  .badge-cached { background: rgba(56,189,248,0.16); color: var(--accent); }
  .badge-ok { background: rgba(52,211,153,0.16); color: var(--ok); }
  .badge-override { background: rgba(167,139,250,0.16); color: var(--override); }
  .upstreams { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; }
  .pill {
    background: var(--panel); border: 1px solid var(--border); border-radius: 999px;
    padding: 6px 12px; font-size: 12px; color: var(--muted);
  }
  .pill strong { color: var(--text); }
</style>
</head>
<body>
<header>
  <h1>smarter<span>dns</span></h1>
  <div class="controls">
    <button class="warn" onclick="pause(5)">Pause 5m</button>
    <button class="warn" onclick="pause(15)">Pause 15m</button>
    <button class="warn" onclick="pause(60)">Pause 1h</button>
    <button onclick="pause(0)">Resume</button>
  </div>
</header>
<main>
  <div class="grid">
    <div class="card"><div class="label">Total Queries</div><div class="value" id="s-total">0</div></div>
    <div class="card"><div class="label">Blocked</div><div class="value" id="s-blocked">0</div><div class="sub" id="s-pct">0.0%</div></div>
    <div class="card"><div class="label">Cache Hits</div><div class="value" id="s-cached">0</div></div>
    <div class="card"><div class="label">Blocklist Rules</div><div class="value" id="s-rules">0</div><div class="sub" id="s-pause">Filtering active</div></div>
  </div>
  <div class="upstreams" id="upstreams"></div>
  <table>
    <thead>
      <tr><th>Time</th><th>Domain</th><th>Type</th><th>Status</th><th>Upstream</th><th>RTT</th><th>Action</th></tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
</main>
<script>
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function refresh() {
  try {
    const [st, qs] = await Promise.all([
      fetch('/api/stats').then(r => r.json()),
      fetch('/api/queries').then(r => r.json())
    ]);
    document.getElementById('s-total').textContent = st.total_queries.toLocaleString();
    document.getElementById('s-blocked').textContent = st.blocked_queries.toLocaleString();
    document.getElementById('s-cached').textContent = st.cached_queries.toLocaleString();
    document.getElementById('s-pct').textContent = st.block_percent.toFixed(1) + '% blocked';
    document.getElementById('s-rules').textContent = st.blocklist_rules.toLocaleString();
    document.getElementById('s-pause').textContent = st.paused ? 'Paused (' + st.pause_remaining_secs + 's)' : 'Filtering active';
    document.getElementById('upstreams').innerHTML = st.upstreams.map(u =>
      `<div class="pill"><strong>${esc(u.name)}</strong> ${u.ewma_ms.toFixed(1)} ms (${u.successes} ok / ${u.failures} err)</div>`
    ).join('');
    document.getElementById('rows').innerHTML = qs.map(q => {
      const cls = q.action === 'blocked' ? 'badge-blocked' : (q.action === 'override' ? 'badge-override' : (q.action === 'cached' ? 'badge-cached' : 'badge-ok'));
      const d = esc(q.domain);
      return `<tr>
        <td>${esc(q.ts)}</td>
        <td>${d}</td>
        <td>${esc(q.qtype)}</td>
        <td><span class="badge ${cls}">${esc(q.action)}</span></td>
        <td>${esc(q.upstream)}</td>
        <td>${q.latency_ms.toFixed(1)} ms</td>
        <td>
          <button class="allow" data-action="allow" data-domain="${d}">Allow</button>
          <button class="block" data-action="block" data-domain="${d}">Block</button>
        </td>
      </tr>`;
    }).join('');
  } catch (_) {}
}
document.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-action][data-domain]');
  if (btn) rule(btn.dataset.action, btn.dataset.domain);
});
async function pause(mins) {
  await fetch('/api/pause', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({minutes: mins}) });
  refresh();
}
async function rule(kind, domain) {
  await fetch('/api/' + kind, { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({domain}) });
  refresh();
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"##;

#[derive(Deserialize)]
struct DomainReq {
    domain: String,
}

#[derive(Deserialize)]
struct PauseReq {
    minutes: u64,
}

fn json_resp(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

async fn handle_web(
    req: Request<Incoming>,
    engine: Arc<Engine>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    match (method, path.as_str()) {
        (Method::GET, "/") => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .body(Full::new(Bytes::from_static(DASHBOARD_HTML.as_bytes())))
            .unwrap()),
        (Method::GET, "/api/stats") => {
            let stats = engine.stats().await;
            let body = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".into());
            Ok(json_resp(StatusCode::OK, body))
        }
        (Method::GET, "/api/queries") => {
            let queries = engine.recent_queries().await;
            let body = serde_json::to_string(&queries).unwrap_or_else(|_| "[]".into());
            Ok(json_resp(StatusCode::OK, body))
        }
        (Method::POST, "/api/allow") => {
            let bytes = req
                .into_body()
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            if let Ok(parsed) = serde_json::from_slice::<DomainReq>(&bytes) {
                engine.allow_domain(&parsed.domain).await;
                Ok(json_resp(StatusCode::OK, r#"{"ok":true}"#.into()))
            } else {
                Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"invalid json"}"#.into(),
                ))
            }
        }
        (Method::POST, "/api/block") => {
            let bytes = req
                .into_body()
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            if let Ok(parsed) = serde_json::from_slice::<DomainReq>(&bytes) {
                engine.block_domain(&parsed.domain).await;
                Ok(json_resp(StatusCode::OK, r#"{"ok":true}"#.into()))
            } else {
                Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"invalid json"}"#.into(),
                ))
            }
        }
        (Method::POST, "/api/pause") => {
            let bytes = req
                .into_body()
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            if let Ok(parsed) = serde_json::from_slice::<PauseReq>(&bytes) {
                engine.set_pause_minutes(parsed.minutes).await;
                Ok(json_resp(StatusCode::OK, r#"{"ok":true}"#.into()))
            } else {
                Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"invalid json"}"#.into(),
                ))
            }
        }
        _ => Ok(json_resp(
            StatusCode::NOT_FOUND,
            r#"{"error":"not found"}"#.into(),
        )),
    }
}

pub async fn run_web_server(addr: SocketAddr, engine: Arc<Engine>) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind web {addr}: {e}"))?;
    eprintln!("smarterdns: web UI listening on http://{addr}");
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_web(req, Arc::clone(&eng)));
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });
    }
}
