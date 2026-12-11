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

use clap::{Parser, ValueEnum};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::config::Mode;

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
)]
struct Cli {
    /// Run mode
    #[arg(short, long, value_enum)]
    mode: CliMode,

    /// Path to JSON config file
    #[arg(short, long, default_value = "config.json")]
    config: String,

    /// Override log level (trace|debug|info|warn|error)
    #[arg(short, long)]
    log_level: Option<String>,

    /// Show fastpath status and exit
    #[arg(long)]
    fastpath_info: bool,
}

fn main() {
    let cli = Cli::parse();

    if cli.fastpath_info {
        println!("fastpath: {}", fastpath::describe());
        std::process::exit(0);
    }

    let (cfg_mode, mode_str) = match cli.mode {
        CliMode::Client => (Mode::Client, "client"),
        CliMode::Server => (Mode::Server, "server"),
    };

    // Load config
    let cfg = match config::load(Path::new(&cli.config), cfg_mode) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("evasion: config error: {}", e);
            std::process::exit(1);
        }
    };

    // Init logger
    let mut log_settings = cfg.logger.clone();
    if let Some(ref level_str) = cli.log_level {
        log_settings.level = level_str.clone();
    }
    logger::init(&log_settings);

    metrics::init();

    log_info!(
        "evasion v{} starting in {} mode",
        env!("CARGO_PKG_VERSION"),
        mode_str
    );
    log_info!("config: {}", cli.config);
    if fastpath::available() {
        log_info!("{}", fastpath::describe());
    }

    config::dump(&cfg);

    let cfg = Arc::new(rcu::RcuCell::new(cfg));
    let running = Arc::new(AtomicBool::new(true));

    // Signal handling — static flag polled by a background thread
    static SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);
    unsafe {
        extern "C" fn handler(_sig: libc::c_int) {
            SIGNAL_RECEIVED.store(true, Ordering::SeqCst);
        }
        libc::signal(libc::SIGINT, handler as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handler as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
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

    // Hot-reload channel
    let (reload_tx, reload_rx) = std::sync::mpsc::sync_channel::<()>(1);

    // Metrics reporter
    {
        let r = Arc::clone(&running);
        std::thread::spawn(move || {
            let mut rep = metrics::Reporter::new();
            while r.load(Ordering::Acquire) {
                rep.tick("evasion", std::time::Duration::from_secs(60));
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
        });
    }

    // Management API
    {
        let snap = cfg.load();
        let api = &snap.api;
        if api.enabled && api.port > 0 {
            let token = api.token.clone();
            let bind = api.address.clone();
            let port = api.port;
            let r = Arc::clone(&running);
            let tx = reload_tx.clone();
            std::thread::spawn(move || match api::ApiServer::new(&bind, port, token, tx) {
                Ok(srv) => srv.run(r),
                Err(e) => log_error!("api: {}", e),
            });
        }
    }

    // Hot-reload watcher
    {
        let cfg_path = cli.config.clone();
        let r = Arc::clone(&running);
        let rcu = Arc::clone(&cfg);
        std::thread::spawn(move || {
            while r.load(Ordering::Acquire) {
                if reload_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .is_ok()
                {
                    log_info!("evasion: reloading config from {}", cfg_path);
                    match config::load(Path::new(&cfg_path), cfg_mode) {
                        Ok(new_cfg) => {
                            rcu.swap(new_cfg);
                            log_info!("evasion: config reloaded ok");
                        }
                        Err(e) => log_warn!("evasion: reload failed: {}", e),
                    }
                }
            }
        });
    }

    // Run main event loop
    let result = match cli.mode {
        CliMode::Client => client::run(Arc::clone(&cfg), Arc::clone(&running)),
        CliMode::Server => server::run(Arc::clone(&cfg), Arc::clone(&running)),
    };

    logger::shutdown();

    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("evasion: fatal: {}", e);
            std::process::exit(1);
        }
    }
}
mod spoof_test;
