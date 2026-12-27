//! Background blocklist fetcher and atomic filter swapper (0 ms reload downtime).

use crate::config::{Config, RuntimeState};
use crate::filter::Filter;
use std::fs::{self, File};
use std::io::BufReader;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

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

pub fn build_filter_from_paths(cfg: &Config, state: &RuntimeState, paths: &[PathBuf]) -> Filter {
    let mut filter = Filter::new();
    for path in paths {
        if let Ok(file) = File::open(path) {
            filter.load_list_reader(BufReader::with_capacity(64 * 1024, file));
        }
    }
    filter.finish_bulk_load();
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

fn cached_list_paths(cache_dir: &Path, count: usize) -> Vec<PathBuf> {
    (0..count)
        .map(|i| list_cache_path(cache_dir, i))
        .filter(|p| p.is_file())
        .collect()
}

fn remaining_initial_sleep(cache_dir: &Path, count: usize) -> Option<Duration> {
    if count == 0 {
        return None;
    }
    let now = SystemTime::now();
    let mut max_age = Duration::ZERO;
    for i in 0..count {
        let path = list_cache_path(cache_dir, i);
        let modified = fs::metadata(&path).ok()?.modified().ok()?;
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age >= REFRESH_INTERVAL {
            return None;
        }
        max_age = max_age.max(age);
    }
    Some(REFRESH_INTERVAL.saturating_sub(max_age))
}

pub fn load_initial_filter(cfg: &Config, state: &RuntimeState) -> Filter {
    let cache_dir = Path::new(&cfg.cache_dir);
    let paths = cached_list_paths(cache_dir, cfg.blocklists.len());
    build_filter_from_paths(cfg, state, &paths)
}

pub fn spawn_sync_task(cfg: Config, filter: Arc<RwLock<Filter>>, state: Arc<RwLock<RuntimeState>>) {
    if cfg.blocklists.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let cache_dir = PathBuf::from(&cfg.cache_dir);
        let _ = fs::create_dir_all(&cache_dir);

        if let Some(delay) = remaining_initial_sleep(&cache_dir, cfg.blocklists.len()) {
            let count = filter
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .block_count();
            eprintln!(
                "smarterdns: using cached blocklist ({count} rules), next sync in {}s",
                delay.as_secs()
            );
            tokio::time::sleep(delay).await;
        }

        loop {
            let urls = cfg.blocklists.clone();
            let dir = cache_dir.clone();
            let cfg_clone = cfg.clone();
            let runtime_state = state.read().unwrap_or_else(|e| e.into_inner()).clone();
            let next_filter_res = tokio::task::spawn_blocking(move || {
                let mut paths = Vec::with_capacity(urls.len());
                for (idx, url) in urls.iter().enumerate() {
                    let dest = list_cache_path(&dir, idx);
                    if let Err(err) = download_url(url, &dest) {
                        eprintln!("smarterdns: blocklist sync warning ({err})");
                    }
                    if dest.is_file() {
                        paths.push(dest);
                    }
                }
                build_filter_from_paths(&cfg_clone, &runtime_state, &paths)
            })
            .await;

            if let Ok(mut next_filter) = next_filter_res {
                let count = next_filter.block_count();
                {
                    let mut guard = filter.write().unwrap_or_else(|e| e.into_inner());
                    let old_pause = guard.pause_until();
                    next_filter.set_pause_until(old_pause);
                    *guard = next_filter;
                }
                eprintln!("smarterdns: loaded {count} blocked domain rule(s)");
            }

            tokio::time::sleep(REFRESH_INTERVAL).await;
        }
    });
}
