use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use evasion::api::ApiServer;
use evasion::config::{self, JsonConfig, Mode};
use evasion::metrics;
use evasion::pool::Pool;
use evasion::rcu::RcuCell;

#[test]
fn test_example_configs_deserialize_as_valid_json_config() {
    let srv_raw = include_str!("../examples/server.json");
    let srv: JsonConfig = serde_json::from_str(srv_raw).expect("examples/server.json invalid");
    assert!(!srv.interfaces.unwrap_or_default().is_empty());
    assert!(!srv.peers.unwrap_or_default().is_empty());
    assert!(!srv.policy.unwrap_or_default().is_empty());

    let cli_raw = include_str!("../examples/client.json");
    let cli: JsonConfig = serde_json::from_str(cli_raw).expect("examples/client.json invalid");
    assert!(!cli.interfaces.unwrap_or_default().is_empty());
    assert!(!cli.peers.unwrap_or_default().is_empty());
    assert!(!cli.policy.unwrap_or_default().is_empty());
}

#[test]
fn test_config_load_loopback_end_to_end() {
    let path = std::env::temp_dir().join(format!("evasion_it_lo_{}.json", std::process::id()));
    let json = r#"{
        "api": { "enabled": true, "address": "127.0.0.1", "port": 0, "token": "it-token" },
        "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo", "fragment_size": 1400 }],
        "policy": [{ "tag": "default" }],
        "peers": [{ "hid": "servernode", "address": "10.0.0.2", "rule": "default", "interface": "loop" }]
    }"#;
    std::fs::write(&path, json).unwrap();

    let cfg = config::load(&path, Mode::Server).expect("config::load on lo failed");
    assert_eq!(cfg.interfaces.len(), 1);
    assert!(cfg.interfaces[0].incoming_index > 0);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.find_peer_by_hid("servernode"), Some(0));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_config_load_rejects_duplicate_hid_and_unknown_refs() {
    let base = std::env::temp_dir();
    let pid = std::process::id();

    let dup_path = base.join(format!("evasion_it_dup_{}.json", pid));
    std::fs::write(
        &dup_path,
        r#"{
            "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo" }],
            "peers": [
                { "hid": "samehid001", "address": "10.0.0.2", "interface": "loop" },
                { "hid": "samehid001", "address": "10.0.0.3", "interface": "loop" }
            ]
        }"#,
    )
    .unwrap();
    assert!(config::load(&dup_path, Mode::Server).is_err());
    let _ = std::fs::remove_file(&dup_path);

    let bad_ref_path = base.join(format!("evasion_it_badref_{}.json", pid));
    std::fs::write(
        &bad_ref_path,
        r#"{
            "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo" }],
            "peers": [
                { "hid": "validhid01", "address": "10.0.0.2", "rule": "missing", "interface": "loop" }
            ]
        }"#,
    )
    .unwrap();
    assert!(config::load(&bad_ref_path, Mode::Server).is_err());
    let _ = std::fs::remove_file(&bad_ref_path);
}

#[test]
fn test_metrics_snapshot_and_prometheus_output() {
    metrics::init();
    metrics::global()
        .pkts_in_wire
        .fetch_add(1, Ordering::Relaxed);
    let snap = metrics::global().snapshot();
    assert!(snap.to_prometheus().contains("evasion_pkts_in_wire"));
    assert!(serde_json::to_string(&snap).is_ok());
}

#[test]
fn test_rcu_cell_swap_integration() {
    let cell = RcuCell::new(1u64);
    assert_eq!(*cell.load(), 1);
    let old = cell.swap(2u64);
    assert_eq!(*old, 1);
    assert_eq!(*cell.load(), 2);
}

#[test]
fn test_pool_lifecycle_integration() {
    let pool = Pool::new(4, 128).unwrap();
    {
        let mut b = pool.alloc().unwrap();
        b.as_mut_slice()[..4].copy_from_slice(b"TEST");
        assert_eq!(&b.as_slice()[..4], b"TEST");
    }
    assert_eq!(pool.available(), 4);
}

#[test]
fn test_api_server_loopback_auth_status_and_metrics() {
    metrics::init();
    let cfg_path = std::env::temp_dir().join(format!("evasion_it_api_{}.json", std::process::id()));
    std::fs::write(
        &cfg_path,
        r#"{
            "api": { "enabled": true, "address": "127.0.0.1", "port": 0, "token": "int-secret" },
            "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo" }]
        }"#,
    )
    .unwrap();
    let cfg = config::load(&cfg_path, Mode::Server).unwrap();
    let _ = std::fs::remove_file(&cfg_path);

    let rcu = Arc::new(RcuCell::new(cfg));
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let srv = ApiServer::new("127.0.0.1", 0, Arc::clone(&rcu), tx).unwrap();
    let addr = srv.local_addr().unwrap();
    let running = Arc::new(AtomicBool::new(true));
    let r_bg = Arc::clone(&running);
    let handle = std::thread::spawn(move || srv.run(r_bg));

    let send = |req: &str| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };

    assert!(send("GET /status HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 401 Unauthorized"));

    let st = send("GET /status HTTP/1.1\r\nAuthorization: Bearer int-secret\r\n\r\n");
    assert!(st.starts_with("HTTP/1.1 200 OK"));
    assert!(st.contains("OK uptime="));

    let prom = send("GET /metrics HTTP/1.1\r\nAuthorization: Bearer int-secret\r\n\r\n");
    assert!(prom.starts_with("HTTP/1.1 200 OK"));
    assert!(prom.contains("evasion_pkts_in_wire"));

    let mj = send("GET /metrics/json HTTP/1.1\r\nAuthorization: Bearer int-secret\r\n\r\n");
    assert!(mj.starts_with("HTTP/1.1 200 OK"));
    let body = mj.split_once("\r\n\r\n").unwrap().1;
    let parsed: serde_json::Value = serde_json::from_str(body).expect("metrics/json invalid JSON");
    assert!(parsed.get("pkts_in_wire").is_some());

    running.store(false, Ordering::Release);
    let _ = TcpStream::connect(addr);
    handle.join().unwrap();
}
