use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};

use evasion::{
    api, client,
    config::{self, Mode, HID_LEN},
    fastpath, log_info, log_warn, logger, metrics,
    probe::{self, ProbeConfig},
    rcu, server,
};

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
        /// Path to a .txt file of candidate probe IPv4s, CIDRs, or ranges
        #[arg(long)]
        probe: Option<String>,
        /// Shared signature authenticating probe packets (required with --probe)
        #[arg(long)]
        signature: Option<String>,
        /// Read probe signature from file (alternative to --signature)
        #[arg(long)]
        signature_file: Option<String>,
    },
    /// List all available network interfaces with index, MAC and flags
    ListIfaces,
    /// Generate a cryptographically random 10-char HID
    GenHid {
        /// How many HIDs to generate
        #[arg(short, long, default_value = "1")]
        count: u32,
    },
    /// Generate a cryptographically random probe authentication signature
    GenSignature {
        /// How many signatures to generate
        #[arg(short, long, default_value = "1")]
        count: u32,
        /// Random entropy in bytes (16..=64; output is 2x hex characters)
        #[arg(short, long, default_value = "32")]
        bytes: usize,
    },
    /// Validate a config file and print a summary (does not start the daemon)
    CheckConfig {
        #[arg(short, long, default_value = "config.json")]
        config: String,
        #[arg(short, long, value_enum, default_value = "server")]
        mode: CliMode,
        /// Validate schema, options, policies, and forwards without probing local host NICs
        #[arg(long)]
        offline: bool,
        /// Treat configuration warnings as errors (non-zero exit code)
        #[arg(long)]
        strict: bool,
        /// Optionally validate a --probe IP/CIDR list file alongside the config
        #[arg(long)]
        probe: Option<String>,
        /// Shared probe signature (required when --probe is passed to check-config)
        #[arg(long)]
        signature: Option<String>,
        /// Read probe signature from file
        #[arg(long)]
        signature_file: Option<String>,
    },
    /// Show live metrics from a running evasion instance via its management API
    Status {
        /// Management API address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
        /// Bearer token (prefer EVASION_API_TOKEN or --token-file to avoid process-list exposure)
        #[arg(short, long)]
        token: Option<String>,
        /// Read Bearer token from file
        #[arg(long)]
        token_file: Option<String>,
        /// Fetch /metrics/json instead of Prometheus text
        #[arg(long)]
        json: bool,
    },
    /// Trigger a zero-downtime config hot-reload via the management API
    Reload {
        /// Management API address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
        /// Bearer token (prefer EVASION_API_TOKEN or --token-file)
        #[arg(short, long)]
        token: Option<String>,
        /// Read Bearer token from file
        #[arg(long)]
        token_file: Option<String>,
    },
    /// Change log level on a running instance via the management API
    Loglevel {
        /// Management API address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
        /// Bearer token (prefer EVASION_API_TOKEN or --token-file)
        #[arg(short, long)]
        token: Option<String>,
        /// Read Bearer token from file
        #[arg(long)]
        token_file: Option<String>,
        /// New level: trace | debug | info | warn | error | fatal
        #[arg(short, long)]
        level: String,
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
    /// Path to a .txt file of candidate probe IPv4s, CIDRs, or ranges
    #[arg(long)]
    probe: Option<String>,
    /// Shared signature authenticating probe packets (required with --probe)
    #[arg(long)]
    signature: Option<String>,
    /// Read probe signature from file (alternative to --signature)
    #[arg(long)]
    signature_file: Option<String>,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn format_iface_flags(flags_num: u32) -> String {
    let mut flag_names = Vec::new();
    if flags_num & (libc::IFF_UP as u32) != 0 {
        flag_names.push("UP");
    }
    if flags_num & (libc::IFF_LOOPBACK as u32) != 0 {
        flag_names.push("LOOPBACK");
    }
    if flags_num & (libc::IFF_POINTOPOINT as u32) != 0 {
        flag_names.push("POINTOPOINT");
    }
    if flags_num & (libc::IFF_RUNNING as u32) != 0 {
        flag_names.push("RUNNING");
    }
    if flags_num & (libc::IFF_MULTICAST as u32) != 0 {
        flag_names.push("MULTICAST");
    }
    if flag_names.is_empty() {
        "DOWN".to_string()
    } else {
        flag_names.join(",")
    }
}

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
        let flags_str = format_iface_flags(flags_num);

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

const HID_CHARS: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ";

fn getrandom_byte() -> std::io::Result<u8> {
    let mut b = [0u8; 1];
    loop {
        let r = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                b.as_mut_ptr() as *mut libc::c_void,
                1usize,
                0u32,
            )
        };
        if r == 1 {
            return Ok(b[0]);
        }
        if r == 0 {
            return Err(std::io::Error::other("getrandom returned 0 bytes"));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn generate_hid_from<F>(mut next_byte: F) -> std::io::Result<String>
where
    F: FnMut() -> std::io::Result<u8>,
{
    // Rejection sampling eliminates modulo bias: 256 - (256 % 54) = 216.
    let alphabet_len = HID_CHARS.len();
    let limit = (256 - (256 % alphabet_len)) as u8;
    let mut hid = String::with_capacity(HID_LEN);
    while hid.len() < HID_LEN {
        let b = next_byte()?;
        if b >= limit {
            continue;
        }
        hid.push(HID_CHARS[(b as usize) % alphabet_len] as char);
    }
    Ok(hid)
}

fn cmd_gen_hid(count: u32) {
    for _ in 0..count {
        match generate_hid_from(getrandom_byte) {
            Ok(hid) => println!("{}", hid),
            Err(e) => {
                eprintln!("evasion: getrandom failed: {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn cmd_gen_signature(count: u32, bytes: usize) {
    if !(16..=64).contains(&bytes) {
        eprintln!(
            "evasion: --bytes {} must be between 16 and 64 (default 32)",
            bytes
        );
        std::process::exit(1);
    }
    for _ in 0..count {
        match probe::generate_signature_hex(bytes) {
            Ok(sig) => println!("{}", sig),
            Err(e) => {
                eprintln!("evasion: getrandom failed: {}", e);
                std::process::exit(1);
            }
        }
    }
}

struct ProbeCliArgs {
    probe_file: Option<String>,
    signature: Option<String>,
    signature_file: Option<String>,
}

fn resolve_probe_args(
    args: &ProbeCliArgs,
) -> Result<Option<(String, String, ProbeConfig)>, String> {
    let Some(ref probe_path) = args.probe_file else {
        if args.signature.is_some() || args.signature_file.is_some() {
            return Err("--signature / --signature-file requires --probe <FILE>".into());
        }
        return Ok(None);
    };

    let secret = if let Some(ref sf) = args.signature_file {
        let raw = std::fs::read_to_string(sf)
            .map_err(|e| format!("cannot read signature file '{}': {}", sf, e))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("signature file '{}' is empty", sf));
        }
        trimmed
    } else if let Some(ref sig) = args.signature {
        let trimmed = sig.trim().to_string();
        if trimmed.is_empty() {
            return Err(
                "--signature must not be empty (generate one with: evasion gen-signature)".into(),
            );
        }
        trimmed
    } else if let Ok(env_sig) = std::env::var("EVASION_PROBE_SIGNATURE") {
        let trimmed = env_sig.trim().to_string();
        if trimmed.is_empty() {
            return Err(
                "EVASION_PROBE_SIGNATURE is empty (generate one with: evasion gen-signature)"
                    .into(),
            );
        }
        trimmed
    } else {
        return Err(
            "--probe requires --signature <SIG> (or --signature-file / EVASION_PROBE_SIGNATURE; generate one with: evasion gen-signature)".into(),
        );
    };

    let probe_cfg = ProbeConfig::load(Path::new(probe_path), &secret).map_err(|e| e.to_string())?;
    Ok(Some((probe_path.clone(), secret, probe_cfg)))
}

fn cmd_check_config(
    path: &str,
    mode: &CliMode,
    offline: bool,
    strict: bool,
    probe_args: &ProbeCliArgs,
) {
    let cfg_mode = match mode {
        CliMode::Server => Mode::Server,
        CliMode::Client => Mode::Client,
    };
    let (cfg_opt, mut report) = config::validate_file(Path::new(path), cfg_mode, !offline);

    let probe_resolved = match resolve_probe_args(probe_args) {
        Ok(Some((p_path, secret, p_cfg))) => {
            if secret.len() < 16 {
                report.warn(
                    "--signature",
                    format!("probe signature is short ({} chars)", secret.len()),
                    Some("generate a strong 64-char hex signature with: evasion gen-signature"),
                );
            }
            Some((p_path, p_cfg))
        }
        Ok(None) => None,
        Err(msg) => {
            report.error("--probe", msg, None);
            None
        }
    };

    let err_cnt = report.error_count();
    let warn_cnt = report.warning_count();

    if err_cnt > 0 {
        eprintln!(
            "config: INVALID ({} error{}, {} warning{})",
            err_cnt,
            if err_cnt == 1 { "" } else { "s" },
            warn_cnt,
            if warn_cnt == 1 { "" } else { "s" }
        );
        eprint!("{}", report.format_human());
        std::process::exit(1);
    }

    if warn_cnt > 0 {
        eprintln!(
            "config: {} ({} warning{})",
            if strict {
                "FAILED (--strict)"
            } else {
                "OK with warnings"
            },
            warn_cnt,
            if warn_cnt == 1 { "" } else { "s" }
        );
        eprint!("{}", report.format_human());
        if strict {
            std::process::exit(1);
        }
    } else {
        println!(
            "config: OK (0 errors, 0 warnings{})",
            if offline { ", offline mode" } else { "" }
        );
    }

    if let Some(cfg) = cfg_opt {
        println!(
            "  mode={:?} interfaces={} policy={} peers={}",
            cfg.mode,
            cfg.interfaces.len(),
            cfg.policy.len(),
            cfg.peers.len()
        );
        if let Some((ref p_path, ref p_cfg)) = probe_resolved {
            println!(
                "  probe: file='{}' blocks={} candidate_ips={} signature=<set>",
                p_path,
                p_cfg.pool.block_count(),
                p_cfg.pool.total_hosts()
            );
        }
        for iface in &cfg.interfaces {
            println!(
                "  interface '{}': in={} out={} frag={}",
                iface.tag, iface.incoming_name, iface.outgoing_name, iface.fragment_size
            );
        }
        for rule in &cfg.policy {
            let enc = if rule.encryption.enabled {
                let names: Vec<&str> = rule.encryption.ciphers.iter().map(|c| c.as_str()).collect();
                format!(
                    "on [{}] rekey={}s",
                    names.join(","),
                    rule.encryption.rekey_interval_secs
                )
            } else {
                "off".to_string()
            };
            println!(
                "  policy '{}': out={} in={} encryption={}",
                rule.tag,
                rule.outgoing_proto.mode,
                rule.incoming_modes_summary(),
                enc
            );
        }
        for peer in &cfg.peers {
            println!(
                "  peer '{}': addr={} policy='{}' iface='{}' forwards={}",
                peer.hid,
                peer.address,
                if peer.policy_tag.is_empty() {
                    "(default)"
                } else {
                    &peer.policy_tag
                },
                if peer.interface_tag.is_empty() {
                    "(default)"
                } else {
                    &peer.interface_tag
                },
                peer.forwards.len()
            );
            for fwd in &peer.forwards {
                println!(
                    "    forward {}:{} -> {}:{} ({})",
                    fwd.bind.address,
                    fwd.bind.port,
                    fwd.redirect.address,
                    fwd.redirect.port,
                    fwd.protocol.as_str()
                );
            }
        }
    }
}

fn has_crlf(s: &str) -> bool {
    s.contains('\r') || s.contains('\n')
}

fn resolve_cli_token(token: Option<String>, token_file: Option<String>) -> Result<String, String> {
    if let Some(path) = token_file {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read token file '{}': {}", path, e))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("token file '{}' is empty", path));
        }
        return Ok(trimmed);
    }
    if let Ok(env_tok) = std::env::var("EVASION_API_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    if let Some(tok) = token {
        if !tok.is_empty() {
            return Ok(tok);
        }
    }
    Err("missing Bearer token: pass --token-file, EVASION_API_TOKEN, or --token".into())
}

fn parse_http_response(raw: &str) -> Result<(u16, String), String> {
    let (head, body) = match raw.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b.trim().to_string()),
        None => (raw, String::new()),
    };
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response".to_string())?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: '{}'", status_line))?;
    Ok((code, body))
}

fn api_request(
    addr: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    if has_crlf(addr) || has_crlf(token) || has_crlf(path) {
        return Err("address, path, and token must not contain CR or LF".into());
    }

    let timeout = Duration::from_secs(5);
    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|e| format!("invalid address '{}': {}", addr, e))?
        .next()
        .ok_or_else(|| format!("could not resolve '{}'", addr))?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("cannot connect to {}: {}", addr, e))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set_read_timeout: {}", e))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set_write_timeout: {}", e))?;

    let req = match body {
        Some(b) => format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method,
            path,
            addr,
            token,
            b.len(),
            b
        ),
        None => format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            method, path, addr, token
        ),
    };

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write error: {}", e))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read error: {}", e))?;

    parse_http_response(&resp)
}

fn cmd_status(addr: &str, token: Option<String>, token_file: Option<String>, json: bool) {
    let tok = match resolve_cli_token(token, token_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    };

    match api_request(addr, &tok, "GET", "/status", None) {
        Ok((200, body)) => println!("{}", body),
        Ok((code, body)) => {
            eprintln!("status failed (HTTP {}): {}", code, body);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    }

    let metrics_path = if json { "/metrics/json" } else { "/metrics" };
    match api_request(addr, &tok, "GET", metrics_path, None) {
        Ok((200, body)) => println!("\n{}", body),
        Ok((code, body)) => {
            eprintln!("metrics failed (HTTP {}): {}", code, body);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_reload(addr: &str, token: Option<String>, token_file: Option<String>) {
    let tok = match resolve_cli_token(token, token_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    };
    match api_request(addr, &tok, "POST", "/reload", None) {
        Ok((200, body)) => println!("{}", body),
        Ok((code, body)) => {
            eprintln!("reload failed (HTTP {}): {}", code, body);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_loglevel(addr: &str, token: Option<String>, token_file: Option<String>, level: &str) {
    let Some(parsed) = logger::Level::parse_strict(level) else {
        eprintln!(
            "evasion: invalid log level '{}' (expected trace|debug|info|warn|error|fatal)",
            level
        );
        std::process::exit(1);
    };
    let tok = match resolve_cli_token(token, token_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    };
    let payload = serde_json::json!({ "level": parsed.canonical_name() }).to_string();
    match api_request(addr, &tok, "POST", "/loglevel", Some(&payload)) {
        Ok((200, body)) => println!("{}", body),
        Ok((code, body)) => {
            eprintln!("loglevel failed (HTTP {}): {}", code, body);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("evasion: {}", e);
            std::process::exit(1);
        }
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Cmd::ListIfaces) => {
            cmd_list_ifaces();
            return;
        }
        Some(Cmd::GenHid { count }) => {
            cmd_gen_hid(count);
            return;
        }
        Some(Cmd::GenSignature { count, bytes }) => {
            cmd_gen_signature(count, bytes);
            return;
        }
        Some(Cmd::CheckConfig {
            config,
            mode,
            offline,
            strict,
            probe,
            signature,
            signature_file,
        }) => {
            let probe_args = ProbeCliArgs {
                probe_file: probe,
                signature,
                signature_file,
            };
            cmd_check_config(&config, &mode, offline, strict, &probe_args);
            return;
        }
        Some(Cmd::Status {
            addr,
            token,
            token_file,
            json,
        }) => {
            cmd_status(&addr, token, token_file, json);
            return;
        }
        Some(Cmd::Reload {
            addr,
            token,
            token_file,
        }) => {
            cmd_reload(&addr, token, token_file);
            return;
        }
        Some(Cmd::Loglevel {
            addr,
            token,
            token_file,
            level,
        }) => {
            cmd_loglevel(&addr, token, token_file, &level);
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
            probe,
            signature,
            signature_file,
        }) => {
            if fastpath_info {
                println!("fastpath: {}", fastpath::describe());
                return;
            }
            let probe_args = ProbeCliArgs {
                probe_file: probe,
                signature,
                signature_file,
            };
            run(mode, config, log_level, probe_args);
            return;
        }
        None => {}
    }

    if cli.fastpath_info {
        println!("fastpath: {}", fastpath::describe());
        return;
    }

    // Legacy flat-flag mode: evasion --mode server --config ...
    let mode = match cli.mode {
        Some(m) => m,
        None => {
            eprintln!("evasion: provide --mode <client|server> or a subcommand (try --help)");
            std::process::exit(1);
        }
    };
    let probe_args = ProbeCliArgs {
        probe_file: cli.probe,
        signature: cli.signature,
        signature_file: cli.signature_file,
    };
    run(mode, cli.config, cli.log_level, probe_args);
}

fn run(
    mode: CliMode,
    config_path: String,
    log_level_override: Option<String>,
    probe_args: ProbeCliArgs,
) {
    let (cfg_mode, mode_str) = match mode {
        CliMode::Client => (Mode::Client, "client"),
        CliMode::Server => (Mode::Server, "server"),
    };

    if let Some(ref level_str) = log_level_override {
        if logger::Level::parse_strict(level_str).is_none() {
            eprintln!(
                "evasion: invalid --log-level '{}' (expected: trace | debug | info | warn | error | fatal)",
                level_str
            );
            std::process::exit(1);
        }
    }

    let resolved_probe = match resolve_probe_args(&probe_args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("evasion: {}", msg);
            std::process::exit(1);
        }
    };

    let (cfg_opt, report) = config::validate_file(Path::new(&config_path), cfg_mode, true);
    if report.has_errors() {
        eprintln!(
            "evasion: config validation failed ({} error{}):",
            report.error_count(),
            if report.error_count() == 1 { "" } else { "s" }
        );
        eprint!("{}", report.format_human());
        std::process::exit(1);
    }
    let mut cfg = match cfg_opt {
        Some(c) => c,
        None => {
            eprintln!("evasion: config validation failed");
            std::process::exit(1);
        }
    };

    let mut short_probe_sig_len: Option<usize> = None;
    let probe_reload_meta: Option<(String, String)> =
        if let Some((p_path, secret, p_cfg)) = resolved_probe {
            if secret.len() < 16 {
                short_probe_sig_len = Some(secret.len());
            }
            cfg.probe = Some(p_cfg);
            Some((p_path, secret))
        } else {
            None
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
    if let Some(sig_len) = short_probe_sig_len {
        log_warn!(
            "probe signature is short ({} chars); generate a stronger secret with 'evasion gen-signature'",
            sig_len
        );
    }
    for w in report.warnings() {
        if w.path.is_empty() {
            log_warn!("config warning: {}", w.message);
        } else {
            log_warn!("config warning ({}): {}", w.path, w.message);
        }
    }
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
            std::thread::sleep(Duration::from_millis(100));
        });
    }

    // Periodic metrics reporter (ticks every 10s; checks shutdown every 1s)
    {
        let r = Arc::clone(&running);
        let who = mode_str;
        std::thread::spawn(move || {
            let mut reporter = metrics::Reporter::new();
            let interval = Duration::from_secs(10);
            while r.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_secs(1));
                if !r.load(Ordering::Acquire) {
                    break;
                }
                reporter.tick(who, interval);
            }
        });
    }

    let (reload_tx, reload_rx_api) = std::sync::mpsc::sync_channel::<()>(1);

    // Hot-reload watcher (SIGHUP via flag + management API POST /reload)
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
                let sighup_triggered = RELOAD_FLAG.swap(false, Ordering::AcqRel);
                let api_triggered = reload_rx_api.try_recv().is_ok();
                if sighup_triggered || api_triggered {
                    let (new_cfg_opt, rep) =
                        config::validate_file(Path::new(&path2), cfg_mode, true);
                    if rep.has_errors() {
                        log_warn!("hot-reload failed: {}", rep.format_errors_compact());
                    } else if let Some(mut new_cfg) = new_cfg_opt {
                        for w in rep.warnings() {
                            log_warn!("hot-reload config warning ({}): {}", w.path, w.message);
                        }
                        if let Some((ref p_path, ref p_secret)) = probe_reload_meta {
                            match ProbeConfig::load(Path::new(p_path), p_secret) {
                                Ok(new_probe) => {
                                    new_cfg.probe = Some(new_probe);
                                }
                                Err(e) => {
                                    log_warn!(
                                        "hot-reload probe file '{}' failed ({}); keeping active probe list",
                                        p_path,
                                        e
                                    );
                                    new_cfg.probe = cfg2.load().probe.clone();
                                }
                            }
                        }
                        cfg2.swap(new_cfg);
                        metrics::global()
                            .reloads_hot
                            .fetch_add(1, Ordering::Relaxed);
                        log_info!("config hot-reloaded");
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
    }

    // Start management API server in background thread (only when api.enabled is true)
    {
        let api_cfg = cfg.load();
        if api_cfg.api.enabled {
            let api_addr = api_cfg.api.address.clone();
            let api_port = api_cfg.api.port;
            let r_api = Arc::clone(&running);
            match api::ApiServer::new(&api_addr, api_port, Arc::clone(&cfg), reload_tx) {
                Ok(srv) => {
                    std::thread::spawn(move || srv.run(r_api));
                }
                Err(e) => log_warn!("api: failed to start: {}", e),
            }
        } else {
            drop(reload_tx);
            log_info!("api: disabled by config");
        }
    }

    // Start server or client
    match cfg_mode {
        Mode::Server => {
            if let Err(e) = server::run(Arc::clone(&cfg), Arc::clone(&running)) {
                eprintln!("evasion: server error: {}", e);
                logger::shutdown();
                std::process::exit(1);
            }
        }
        Mode::Client => {
            if let Err(e) = client::run(Arc::clone(&cfg), Arc::clone(&running)) {
                eprintln!("evasion: client error: {}", e);
                logger::shutdown();
                std::process::exit(1);
            }
        }
    }

    logger::shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_iface_flags_uses_iff_running_0x40() {
        assert_eq!(format_iface_flags(0x10), "POINTOPOINT");
        assert_eq!(format_iface_flags(0x41), "UP,RUNNING");
        assert_eq!(format_iface_flags(0), "DOWN");
    }

    #[test]
    fn test_generate_hid_rejection_sampling_and_error_propagation() {
        let mut seq = [216u8, 255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9].into_iter();
        let hid = generate_hid_from(|| Ok(seq.next().unwrap())).unwrap();
        assert_eq!(hid.len(), HID_LEN);
        assert_eq!(hid.as_bytes(), &HID_CHARS[..HID_LEN]);

        let err = generate_hid_from(|| Err(std::io::Error::other("rng blocked")));
        assert!(err.is_err());
    }

    #[test]
    fn test_crlf_and_http_response_parser() {
        assert!(has_crlf("tok\r\nX-Injected: 1"));
        assert!(!has_crlf("clean-token"));

        assert_eq!(
            parse_http_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").unwrap(),
            (200, "OK".to_string())
        );
        assert_eq!(
            parse_http_response("HTTP/1.1 401 Unauthorized\r\n\r\nUnauthorized").unwrap(),
            (401, "Unauthorized".to_string())
        );
    }

    #[test]
    fn test_cli_parses_reload_loglevel_and_status_json() {
        let r = Cli::try_parse_from([
            "evasion",
            "reload",
            "--addr",
            "127.0.0.1:9090",
            "--token",
            "t",
        ]);
        assert!(r.is_ok());

        let l = Cli::try_parse_from(["evasion", "loglevel", "--level", "debug", "--token", "t"]);
        assert!(l.is_ok());

        let s = Cli::try_parse_from(["evasion", "status", "--json", "--token", "t"]);
        assert!(s.is_ok());

        let c = Cli::try_parse_from([
            "evasion",
            "check-config",
            "--config",
            "examples/client.json",
            "--mode",
            "client",
            "--offline",
            "--strict",
        ]);
        assert!(c.is_ok());
    }

    #[test]
    fn test_cli_parses_probe_signature_and_gen_signature() {
        let gs = Cli::try_parse_from(["evasion", "gen-signature", "--count", "3", "--bytes", "24"]);
        assert!(gs.is_ok());

        let run_probe = Cli::try_parse_from([
            "evasion",
            "run",
            "--mode",
            "client",
            "--config",
            "examples/client.json",
            "--probe",
            "ips.txt",
            "--signature",
            "0123456789abcdef0123456789abcdef",
        ]);
        assert!(run_probe.is_ok());

        let legacy_probe = Cli::try_parse_from([
            "evasion",
            "--mode",
            "server",
            "--config",
            "examples/server.json",
            "--probe",
            "ips.txt",
            "--signature",
            "0123456789abcdef0123456789abcdef",
        ]);
        assert!(legacy_probe.is_ok());

        let check_probe = Cli::try_parse_from([
            "evasion",
            "check-config",
            "--config",
            "examples/server.json",
            "--mode",
            "server",
            "--offline",
            "--probe",
            "ips.txt",
            "--signature",
            "0123456789abcdef0123456789abcdef",
        ]);
        assert!(check_probe.is_ok());

        // --signature without --probe must error cleanly
        let err = resolve_probe_args(&ProbeCliArgs {
            probe_file: None,
            signature: Some("abc".into()),
            signature_file: None,
        });
        assert!(err.is_err());

        // gen-signature output length check
        let hex = probe::generate_signature_hex(32).unwrap();
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
