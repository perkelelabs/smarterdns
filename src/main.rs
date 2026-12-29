mod blocklist_sync;
mod cache;
mod config;
mod dns;
mod filter;
mod router;
mod server;
mod upstream;
mod web;

use config::Config;
use server::{
    Engine, build_tls_acceptor, run_doh_server, run_dot_server, run_tcp_server, run_udp_server,
};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use web::run_web_server;

fn usage() -> &'static str {
    "Usage:
  smarterdns run --config <PATH>
  smarterdns check-config --config <PATH>
  smarterdns mobileconfig (--sni <SERVER_NAME> | --url <DOH_URL>) --ips <IP1,IP2,...> --out <PATH> [--name <NAME>] [--skip-ssids <SSID1,SSID2,...>]"
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).map(String::as_str);
        }
        i += 1;
    }
    None
}

async fn cmd_run(config_path: &str) -> Result<(), String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = Config::load(Path::new(config_path))?;
    let engine = Engine::new(cfg.clone())?;
    let mut tasks = Vec::new();

    if let Some(ref addr_s) = cfg.listen_dot {
        let addr: SocketAddr = addr_s
            .parse()
            .map_err(|e| format!("invalid listen_dot '{addr_s}': {e}"))?;
        let cert = cfg.tls_cert.as_deref().ok_or("missing tls_cert")?;
        let key = cfg.tls_key.as_deref().ok_or("missing tls_key")?;
        let acceptor = build_tls_acceptor(cert, key, vec![b"dot".to_vec()])?;
        let allowed_sni = cfg.allowed_sni.clone();
        let eng = engine.clone();
        tasks.push(tokio::spawn(async move {
            run_dot_server(addr, acceptor, allowed_sni, eng).await
        }));
    }

    if let Some(ref addr_s) = cfg.listen_doh {
        let addr: SocketAddr = addr_s
            .parse()
            .map_err(|e| format!("invalid listen_doh '{addr_s}': {e}"))?;
        let cert = cfg.tls_cert.as_deref().ok_or("missing tls_cert")?;
        let key = cfg.tls_key.as_deref().ok_or("missing tls_key")?;
        let acceptor = build_tls_acceptor(cert, key, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        let doh_path = cfg.doh_path.clone();
        let eng = engine.clone();
        tasks.push(tokio::spawn(async move {
            run_doh_server(addr, acceptor, doh_path, eng).await
        }));
    }

    if let Some(ref addr_s) = cfg.listen_web {
        let addr: SocketAddr = addr_s
            .parse()
            .map_err(|e| format!("invalid listen_web '{addr_s}': {e}"))?;
        let eng = engine.clone();
        tasks.push(tokio::spawn(async move { run_web_server(addr, eng).await }));
    }

    if let Some(ref addr_s) = cfg.listen_udp {
        let addr: SocketAddr = addr_s
            .parse()
            .map_err(|e| format!("invalid listen_udp '{addr_s}': {e}"))?;
        let eng = engine.clone();
        tasks.push(tokio::spawn(async move { run_udp_server(addr, eng).await }));
    }

    if let Some(ref addr_s) = cfg.listen_tcp {
        let addr: SocketAddr = addr_s
            .parse()
            .map_err(|e| format!("invalid listen_tcp '{addr_s}': {e}"))?;
        let eng = engine.clone();
        tasks.push(tokio::spawn(async move { run_tcp_server(addr, eng).await }));
    }

    if tasks.is_empty() {
        return Err("no listeners configured".into());
    }

    for task in tasks {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(format!("task failed: {e}")),
        }
    }
    Ok(())
}

fn cmd_mobileconfig(args: &[String]) -> Result<(), String> {
    let url = flag_value(args, "--url");
    let sni = flag_value(args, "--sni");
    let ips_raw = flag_value(args, "--ips").ok_or("--ips is required")?;
    let out = flag_value(args, "--out").ok_or("--out is required")?;
    let name = flag_value(args, "--name").unwrap_or("smarterdns (tusby)");
    let ips: Vec<String> = ips_raw
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let skip_ssids: Vec<String> = flag_value(args, "--skip-ssids")
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let xml = match (sni, url) {
        (Some(s), None) => config::render_mobileconfig_dot(s, &ips, name, &skip_ssids),
        (None, Some(u)) => config::render_mobileconfig(u, &ips, name, &skip_ssids),
        _ => return Err("exactly one of --sni or --url is required".into()),
    };
    if let Some(parent) = Path::new(out).parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    fs::write(out, xml).map_err(|e| format!("failed to write {out}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out, fs::Permissions::from_mode(0o600));
    }
    println!("Wrote {out}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("run") => {
            let Some(cfg_path) = flag_value(&args[1..], "--config") else {
                eprintln!("error: --config <PATH> is required");
                return ExitCode::FAILURE;
            };
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .max_blocking_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(cmd_run(cfg_path))
        }
        Some("check-config") => {
            let Some(cfg_path) = flag_value(&args[1..], "--config") else {
                eprintln!("error: --config <PATH> is required");
                return ExitCode::FAILURE;
            };
            Config::load(Path::new(cfg_path)).map(|_| {
                println!("Config OK: {cfg_path}");
            })
        }
        Some("mobileconfig") => cmd_mobileconfig(&args[1..]),
        Some("-h" | "--help" | "help") => {
            println!("{}", usage());
            Ok(())
        }
        _ => Err(usage().to_string()),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
