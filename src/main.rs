#![allow(dead_code, unused_imports)]

mod config;
mod error;
#[macro_use]
mod logger;
mod api;
mod client;
mod fastpath;
mod metrics;
mod packet;
mod pool;
mod raw_socket;
mod rcu;
mod server;
mod spoof_test;

use clap::{Parser, Subcommand, ValueEnum};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::config::Mode;

// ── Subcommands ───────────────────────────────────────────────────────────────

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run as server or client (default when --mode is used)
    Run {
        #[arg(short, long, value_enum)]
        mode: CliMode,
        #[arg(short, long, default_value = "config.json")]
        config: String,
        #[arg(short, long)]
        log_level: Option<String>,
        #[arg(long)]
        fastpath_info: bool,
    },
    /// List all available network interfaces with index, MAC and flags
    ListIfaces,
    /// Generate a cryptographically random 10-char HID
    GenHid {
        /// How many HIDs to generate
        #[arg(short, long, default_value = "1")]
        count: u32,
    },
    /// Validate a config file and print a summary (does not start the daemon)
    CheckConfig {
        #[arg(short, long, default_value = "config.json")]
        config: String,
        #[arg(short, long, value_enum, default_value = "server")]
        mode: CliMode,
    },
    /// Show live metrics from a running evasion instance via its management API
    Status {
        /// Management API address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
        /// Bearer token
        #[arg(short, long)]
        token: String,
    },
    /// Show fastpath / XDP feature status
    FastpathInfo,
}

#[derive(Debug, Clone, ValueEnum)]
enum CliMode {
    Client,
    Server,
}

#[derive(Parser, Debug)]
#[command(
    name    = "evasion",
    version = env!("CARGO_PKG_VERSION"),
    about   = "Packet injection / tunneling tool",
    // keep legacy `--mode` working without a subcommand
    args_conflicts_with_subcommands = true,
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,

    // ── legacy flat flags (kept for backwards compat) ──────────────────────
    #[arg(short, long, value_enum, requires = "legacy")]
    mode: Option<CliMode>,
    #[arg(short, long, default_value = "config.json", id = "legacy")]
    config: String,
    #[arg(short, long)]
    log_level: Option<String>,
    #[arg(long)]
    fastpath_info: bool,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn cmd_list_ifaces() {
    let entries = match std::fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(e) => {
            eprintln!("cannot read /sys/class/net: {}", e);
            return;
        }
    };

    println!("{:<6} {:<20} {:<20} Flags", "Index", "Interface", "MAC");
    println!("{}", "─".repeat(70));

    let mut ifaces: Vec<(u32, String, String, String)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();

        let idx = std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", name))
            .unwrap_or_default()
            .trim()
            .parse::<u32>()
            .unwrap_or(0);

        let mac = std::fs::read_to_string(format!("/sys/class/net/{}/address", name))
            .unwrap_or_default()
            .trim()
            .to_string();

        let flags_raw = std::fs::read_to_string(format!("/sys/class/net/{}/flags", name))
            .unwrap_or_default()
            .trim()
            .to_string();
        let flags_num = u32::from_str_radix(flags_raw.trim_start_matches("0x"), 16).unwrap_or(0);
        let mut flag_names = Vec::new();
        if flags_num & 0x1 != 0 {
            flag_names.push("UP");
        }
        if flags_num & 0x8 != 0 {
            flag_names.push("LOOPBACK");
        }
        if flags_num & 0x10 != 0 {
            flag_names.push("RUNNING");
        }
        if flags_num & 0x1000 != 0 {
            flag_names.push("MULTICAST");
        }
        let flags_str = if flag_names.is_empty() {
            "DOWN".to_string()
        } else {
            flag_names.join(",")
        };

        let operstate = std::fs::read_to_string(format!("/sys/class/net/{}/operstate", name))
            .unwrap_or_default()
            .trim()
            .to_string();

        let mtu = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", name))
            .unwrap_or_default()
            .trim()
            .to_string();

        ifaces.push((
            idx,
            name,
            mac,
            format!("{} state={} mtu={}", flags_str, operstate, mtu),
        ));
    }

    ifaces.sort_by_key(|(i, _, _, _)| *i);
    for (idx, name, mac, flags) in ifaces {
        println!("{:<6} {:<20} {:<20} {}", idx, name, mac, flags);
    }
}

fn cmd_gen_hid(count: u32) {
    // HID charset: printable ASCII 33-126, avoiding ambiguous chars (0/O, 1/l/I)
    const CHARS: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ";
    let len = crate::config::HID_LEN;

    for _ in 0..count {
        let mut hid = String::with_capacity(len);
        for _ in 0..len {
            // use /dev/urandom for cryptographic randomness
            let rand_byte = {
                let mut b = [0u8; 1];
                unsafe {
                    loop {
                        let r = libc::syscall(
                            libc::SYS_getrandom,
                            b.as_mut_ptr() as *mut libc::c_void,
                            1usize,
                            0u32,
                        );
                        if r == 1 {
                            break;
                        }
                        if r < 0
                            && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                        {
                            break;
                        }
                    }
                }
                b[0]
            };
            hid.push(CHARS[rand_byte as usize % CHARS.len()] as char);
        }
        println!("{}", hid);
    }
}

fn cmd_check_config(path: &str, mode: &CliMode) {
    let cfg_mode = match mode {
        CliMode::Server => Mode::Server,
        CliMode::Client => Mode::Client,
    };
    match config::load(Path::new(path), cfg_mode) {
        Ok(cfg) => {
            println!("config: OK");
            config::dump(&cfg);
        }
        Err(e) => {
            eprintln!("config: ERROR — {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_status(addr: &str, token: &str) {
    let host = addr.to_string();
    let req = format!(
        "GET /status HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        host, token
    );

    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = match TcpStream::connect(&host) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot connect to {}: {}", host, e);
            std::process::exit(1);
        }
    };
    stream.write_all(req.as_bytes()).ok();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok();

    // strip HTTP headers
    if let Some(body_start) = resp.find("\r\n\r\n") {
        println!("{}", resp[body_start + 4..].trim());
    } else {
        println!("{}", resp.trim());
    }

    // also fetch metrics
    let req2 = format!(
        "GET /metrics HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        host, token
    );
    let mut stream2 = match TcpStream::connect(&host) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot connect for metrics: {}", e);
            return;
        }
    };
    stream2.write_all(req2.as_bytes()).ok();
    let mut resp2 = String::new();
    stream2.read_to_string(&mut resp2).ok();
    if let Some(b) = resp2.find("\r\n\r\n") {
        println!("\n{}", resp2[b + 4..].trim());
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() {
    let cli = Cli::parse();

    // Dispatch subcommands
    match cli.command {
        Some(Cmd::ListIfaces) => {
            cmd_list_ifaces();
            return;
        }
        Some(Cmd::GenHid { count }) => {
            cmd_gen_hid(count);
            return;
        }
        Some(Cmd::CheckConfig { config, mode }) => {
            cmd_check_config(&config, &mode);
            return;
        }
        Some(Cmd::Status { addr, token }) => {
            cmd_status(&addr, &token);
            return;
        }
        Some(Cmd::FastpathInfo) => {
            println!("fastpath: {}", fastpath::describe());
            return;
        }
        Some(Cmd::Run {
            mode,
            config,
            log_level,
            fastpath_info,
        }) => {
            if fastpath_info {
                println!("fastpath: {}", fastpath::describe());
                return;
            }
            run(mode, config, log_level);
            return;
        }
        None => {}
    }

    // Legacy flat-flag mode: evasion --mode server --config ...
    let mode = match cli.mode {
        Some(m) => m,
        None => {
            eprintln!("evasion: provide --mode <client|server> or a subcommand (try --help)");
            std::process::exit(1);
        }
    };
    run(mode, cli.config, cli.log_level);
}

fn run(mode: CliMode, config_path: String, log_level_override: Option<String>) {
    let (cfg_mode, mode_str) = match mode {
        CliMode::Client => (Mode::Client, "client"),
        CliMode::Server => (Mode::Server, "server"),
    };

    let cfg = match config::load(Path::new(&config_path), cfg_mode) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("evasion: config error: {}", e);
            std::process::exit(1);
        }
    };

    let mut log_settings = cfg.logger.clone();
    if let Some(ref level_str) = log_level_override {
        log_settings.level = level_str.clone();
    }
    logger::init(&log_settings);
    metrics::init();

    log_info!(
        "evasion v{} starting in {} mode",
        env!("CARGO_PKG_VERSION"),
        mode_str
    );
    log_info!("config: {}", config_path);
    if fastpath::available() {
        log_info!("{}", fastpath::describe());
    }
    config::dump(&cfg);

    let cfg = Arc::new(rcu::RcuCell::new(cfg));
    let running = Arc::new(AtomicBool::new(true));

    static SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);
    unsafe {
        extern "C" fn handler(_sig: libc::c_int) {
            SIGNAL_RECEIVED.store(true, Ordering::SeqCst);
        }
        libc::signal(libc::SIGINT, handler as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handler as *const () as libc::sighandler_t);
    }
    {
        let r = Arc::clone(&running);
        std::thread::spawn(move || loop {
            if SIGNAL_RECEIVED.load(Ordering::Acquire) {
                log_info!("evasion: shutdown signal received");
                r.store(false, Ordering::Release);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
    }

    {
        let r = Arc::clone(&running);
        std::thread::spawn(move || {
            while r.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
        });
    }

    // Hot-reload watcher (SIGHUP via flag)
    {
        let cfg2 = Arc::clone(&cfg);
        let path2 = config_path.clone();
        let r2 = Arc::clone(&running);
        static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
        unsafe {
            extern "C" fn sighup(_: libc::c_int) {
                RELOAD_FLAG.store(true, Ordering::SeqCst);
            }
            libc::signal(libc::SIGHUP, sighup as *const () as libc::sighandler_t);
        }
        std::thread::spawn(move || {
            while r2.load(Ordering::Acquire) {
                if RELOAD_FLAG.swap(false, Ordering::AcqRel) {
                    match config::load(Path::new(&path2), cfg_mode) {
                        Ok(new_cfg) => {
                            cfg2.swap(new_cfg);
                            metrics::global()
                                .reloads_hot
                                .fetch_add(1, Ordering::Relaxed);
                            log_info!("config hot-reloaded");
                        }
                        Err(e) => log_warn!("hot-reload failed: {}", e),
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
    }

    // Start management API server in background thread
    {
        let api_cfg = cfg.load();
        let api_addr = api_cfg.api.address.clone();
        let api_port = api_cfg.api.port;
        let api_token = api_cfg.api.token.clone();
        let (reload_tx, _reload_rx_api) = std::sync::mpsc::sync_channel(1);
        let r_api = Arc::clone(&running);
        match api::ApiServer::new(&api_addr, api_port, api_token, reload_tx) {
            Ok(srv) => {
                std::thread::spawn(move || srv.run(r_api));
            }
            Err(e) => log_warn!("api: failed to start: {}", e),
        }
    }

    // Start server or client
    match cfg_mode {
        Mode::Server => {
            if let Err(e) = server::run(Arc::clone(&cfg), Arc::clone(&running)) {
                eprintln!("evasion: server error: {}", e);
                std::process::exit(1);
            }
        }
        Mode::Client => {
            if let Err(e) = client::run(Arc::clone(&cfg), Arc::clone(&running)) {
                eprintln!("evasion: client error: {}", e);
                std::process::exit(1);
            }
        }
    }

    logger::shutdown();
}
