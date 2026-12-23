//! Background blocklist fetcher and atomic filter swapper (0 ms reload downtime).

use crate::config::{Config, RuntimeState};
use crate::filter::Filter;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

const REFRESH_INTERVAL: Duration = Duration::from_secs(12 * 3600);

fn list_cache_path(cache_dir: &Path, idx: usize) -> PathBuf {
    cache_dir.join(format!("list-{idx}.txt"))
}

fn download_url(url: &str, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("tmp");
    let status = Command::new("/usr/bin/curl")
        .args([
            "-fsSL",
            "--max-time",
            "30",
            "--output",
            &tmp.to_string_lossy(),
            url,
        ])
        .status()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("curl exited with {status} for {url}"));
    }
    fs::rename(&tmp, dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;
    Ok(())
}

pub fn build_filter(cfg: &Config, state: &RuntimeState, list_texts: &[String]) -> Filter {
    let mut filter = Filter::new();
    for text in list_texts {
        filter.load_list_text(text);
    }
    for (domain, ip_str) in &cfg.overrides {
        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
            filter.add_override(domain, ip);
        }
    }
    for domain in &state.allow {
        filter.allow_domain(domain);
    }
    for domain in &state.block {
        filter.block_domain(domain);
    }
    filter
}

fn load_cached_lists(cache_dir: &Path, count: usize) -> Vec<String> {
    let mut texts = Vec::new();
    for i in 0..count {
        let path = list_cache_path(cache_dir, i);
        if let Ok(t) = fs::read_to_string(&path) {
            texts.push(t);
        }
    }
    texts
}

pub fn load_initial_filter(cfg: &Config, state: &RuntimeState) -> Filter {
    let cache_dir = Path::new(&cfg.cache_dir);
    let texts = load_cached_lists(cache_dir, cfg.blocklists.len());
    build_filter(cfg, state, &texts)
}

pub fn spawn_sync_task(cfg: Config, filter: Arc<RwLock<Filter>>, state: Arc<RwLock<RuntimeState>>) {
    if cfg.blocklists.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let cache_dir = PathBuf::from(&cfg.cache_dir);
        let _ = fs::create_dir_all(&cache_dir);

        loop {
            let urls = cfg.blocklists.clone();
            let dir = cache_dir.clone();
            let list_texts = tokio::task::spawn_blocking(move || {
                let mut texts = Vec::with_capacity(urls.len());
                for (idx, url) in urls.iter().enumerate() {
                    let dest = list_cache_path(&dir, idx);
                    if let Err(err) = download_url(url, &dest) {
                        eprintln!("smarterdns: blocklist sync warning ({err})");
                    }
                    if let Ok(content) = fs::read_to_string(&dest) {
                        texts.push(content);
                    }
                }
                texts
            })
            .await
            .unwrap_or_default();

            let runtime_state = state.read().await.clone();
            let mut next_filter = build_filter(&cfg, &runtime_state, &list_texts);
            let old_pause = filter.read().await.pause_until();
            next_filter.set_pause_until(old_pause);
            let count = next_filter.block_count();
            *filter.write().await = next_filter;
            eprintln!("smarterdns: loaded {count} blocked domain rule(s)");

            tokio::time::sleep(REFRESH_INTERVAL).await;
        }
    });
}
