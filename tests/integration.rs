use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use evasion::api::ApiServer;
use evasion::config::{self, ForwardProtocol, JsonConfig, Mode};
use evasion::crypto::CipherSuite;
use evasion::metrics;
use evasion::packet;
use evasion::pool::Pool;
use evasion::rcu::RcuCell;
use evasion::tunnel::{
    decode_wire_frame, DecodeOutcome, FragReassembler, MsgType, TunnelHeader, DIR_C2S, DIR_S2C,
};

#[test]
fn test_example_configs_deserialize_and_match_roles() {
    let srv_raw = include_str!("../examples/server.json");
    let srv: JsonConfig = serde_json::from_str(srv_raw).expect("examples/server.json invalid");
    assert!(!srv.interfaces.unwrap_or_default().is_empty());
    let srv_peers = srv.peers.unwrap_or_default();
    assert!(!srv_peers.is_empty());
    assert!(srv_peers.iter().all(|p| p.policy.is_some()));
    assert!(
        srv_peers
            .iter()
            .all(|p| p.forwards.as_ref().map(|f| f.is_empty()).unwrap_or(true)),
        "examples/server.json should not define client-side forwards"
    );
    assert!(!srv.policy.unwrap_or_default().is_empty());

    let cli_raw = include_str!("../examples/client.json");
    let cli: JsonConfig = serde_json::from_str(cli_raw).expect("examples/client.json invalid");
    assert!(!cli.interfaces.unwrap_or_default().is_empty());
    let cli_peers = cli.peers.unwrap_or_default();
    assert!(!cli_peers.is_empty());
    assert!(cli_peers.iter().all(|p| p.policy.is_some()));
    let forwards = cli_peers[0]
        .forwards
        .as_ref()
        .expect("client forwards missing");
    assert!(
        forwards.len() >= 3,
        "client example should cover udp/tcp/both"
    );
    let protos: Vec<String> = forwards
        .iter()
        .map(|f| f.protocol.clone().unwrap_or_else(|| "udp".into()))
        .collect();
    assert!(protos.contains(&"udp".to_string()));
    assert!(protos.contains(&"tcp".to_string()));
    assert!(protos.contains(&"both".to_string()));
    assert!(!cli.policy.unwrap_or_default().is_empty());

    // Strictly validate all starter & ready-to-use scenario pairs offline.
    let pairs: &[(&str, &str)] = &[
        ("examples/client.json", "examples/server.json"),
        (
            "examples/scenarios/wireguard-quic/client.json",
            "examples/scenarios/wireguard-quic/server.json",
        ),
        (
            "examples/scenarios/socks5-tls/client.json",
            "examples/scenarios/socks5-tls/server.json",
        ),
        (
            "examples/scenarios/site-to-site-gre/client.json",
            "examples/scenarios/site-to-site-gre/server.json",
        ),
        (
            "examples/scenarios/esp-aes-gcm/client.json",
            "examples/scenarios/esp-aes-gcm/server.json",
        ),
        (
            "examples/scenarios/dns-edns/client.json",
            "examples/scenarios/dns-edns/server.json",
        ),
        (
            "examples/scenarios/dual-nic-pool/client.json",
            "examples/scenarios/dual-nic-pool/server.json",
        ),
    ];

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for &(cli_rel, srv_rel) in pairs {
        let (cli_cfg, cli_rep) = config::validate_file(&root.join(cli_rel), Mode::Client, false);
        assert!(
            !cli_rep.has_errors(),
            "{} failed validation:\n{}",
            cli_rel,
            cli_rep.format_human()
        );
        for w in cli_rep.warnings() {
            assert_eq!(
                w.path,
                "api.token",
                "{} has unexpected warning:\n{}",
                cli_rel,
                cli_rep.format_human()
            );
        }
        let cli_cfg = cli_cfg.expect("valid client cfg");
        assert!(
            cli_cfg.peers.iter().any(|p| !p.forwards.is_empty()),
            "{} must define at least one forward",
            cli_rel
        );

        let (srv_cfg, srv_rep) = config::validate_file(&root.join(srv_rel), Mode::Server, false);
        assert!(
            !srv_rep.has_errors(),
            "{} failed validation:\n{}",
            srv_rel,
            srv_rep.format_human()
        );
        for w in srv_rep.warnings() {
            assert_eq!(
                w.path,
                "api.token",
                "{} has unexpected warning:\n{}",
                srv_rel,
                srv_rep.format_human()
            );
        }
        let srv_cfg = srv_cfg.expect("valid server cfg");
        assert!(
            srv_cfg.peers.iter().all(|p| p.forwards.is_empty()),
            "{} must not define forwards",
            srv_rel
        );

        // Client's first peer HID must exist on its paired server config
        let cli_hid = &cli_cfg.peers[0].hid;
        assert!(
            srv_cfg.find_peer_by_hid(cli_hid).is_some(),
            "client {} HID '{}' missing in paired server {}",
            cli_rel,
            cli_hid,
            srv_rel
        );
    }
}

#[test]
fn test_config_load_loopback_end_to_end() {
    let path = std::env::temp_dir().join(format!("evasion_it_lo_{}.json", std::process::id()));
    let json = r#"{
        "api": { "enabled": true, "address": "127.0.0.1", "port": 0, "token": "it-token" },
        "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo", "fragment_size": 1400 }],
        "policy": [{ "tag": "default" }],
        "peers": [{
            "hid": "servernode",
            "address": "10.0.0.2",
            "policy": "default",
            "interface": "loop",
            "forwards": [
                { "bind": "127.0.0.1:9000", "redirect": "10.0.0.10:9000" },
                { "bind": "127.0.0.1:8443", "redirect": "10.0.0.10:443", "protocol": "tcp" },
                { "bind": "127.0.0.1:5353", "redirect": "10.0.0.10:53", "protocol": "both" }
            ]
        }]
    }"#;
    std::fs::write(&path, json).unwrap();

    let cfg = config::load(&path, Mode::Client).expect("config::load on lo failed");
    assert_eq!(cfg.interfaces.len(), 1);
    assert!(cfg.interfaces[0].incoming_index > 0);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.find_peer_by_hid("servernode"), Some(0));
    assert_eq!(cfg.peers[0].policy_tag, "default");
    assert_eq!(cfg.peers[0].policy_index, 0);
    assert_eq!(cfg.peers[0].forwards.len(), 3);
    assert_eq!(cfg.peers[0].forwards[0].protocol, ForwardProtocol::Udp);
    assert_eq!(cfg.peers[0].forwards[1].protocol, ForwardProtocol::Tcp);
    assert_eq!(cfg.peers[0].forwards[2].protocol, ForwardProtocol::Both);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_config_load_rejects_duplicate_hid_unknown_policy_and_bad_protocol() {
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
                { "hid": "validhid01", "address": "10.0.0.2", "policy": "missing", "interface": "loop" }
            ]
        }"#,
    )
    .unwrap();
    assert!(config::load(&bad_ref_path, Mode::Server).is_err());
    let _ = std::fs::remove_file(&bad_ref_path);

    let bad_proto_path = base.join(format!("evasion_it_badproto_{}.json", pid));
    std::fs::write(
        &bad_proto_path,
        r#"{
            "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo" }],
            "peers": [{
                "hid": "validhid02",
                "address": "10.0.0.2",
                "interface": "loop",
                "forwards": [
                    { "bind": "127.0.0.1:9000", "redirect": "10.0.0.5:9000", "protocol": "icmp" }
                ]
            }]
        }"#,
    )
    .unwrap();
    assert!(config::load(&bad_proto_path, Mode::Client).is_err());
    let _ = std::fs::remove_file(&bad_proto_path);
}

#[test]
fn test_tunnel_wire_encode_fragment_and_decode_all_nine_protocols() {
    let path = std::env::temp_dir().join(format!("evasion_it_wire_{}.json", std::process::id()));
    std::fs::write(
        &path,
        r#"{
            "interfaces": [{ "tag": "loop", "incoming": "lo", "outgoing": "lo", "fragment_size": 120 }],
            "policy": [
                { "tag": "p_udp",  "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "udp" } } },
                { "tag": "p_tcp",  "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "tcp", "options": { "flags": "psh+ack" } } } },
                { "tag": "p_icmp", "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "icmp" } } },
                { "tag": "p_gre",  "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "gre", "options": { "gre_key": "0x11223344" } } } },
                { "tag": "p_ipip", "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "ipip" } } },
                { "tag": "p_esp",  "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "esp", "options": { "esp_spi": "0xaabbccdd" } } } },
                { "tag": "p_tls",  "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "tls", "options": { "flags": "psh+ack" } } } },
                { "tag": "p_quic", "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "quic", "options": { "quic_dcid": "0102030405060708090a0b0c" } } } },
                { "tag": "p_dns",  "incoming": { "source": { "subnets": ["0.0.0.0/0"] }, "protocol": { "name": "dns" } } }
            ],
            "peers": [
                { "hid": "peerudp001", "address": "10.0.0.2",  "policy": "p_udp",  "interface": "loop" },
                { "hid": "peertcp002", "address": "10.0.0.3",  "policy": "p_tcp",  "interface": "loop" },
                { "hid": "peericmp03", "address": "10.0.0.4",  "policy": "p_icmp", "interface": "loop" },
                { "hid": "peergre004", "address": "10.0.0.5",  "policy": "p_gre",  "interface": "loop" },
                { "hid": "peeripip05", "address": "10.0.0.6",  "policy": "p_ipip", "interface": "loop" },
                { "hid": "peeresp006", "address": "10.0.0.7",  "policy": "p_esp",  "interface": "loop" },
                { "hid": "peertls007", "address": "10.0.0.8",  "policy": "p_tls",  "interface": "loop" },
                { "hid": "peerquic08", "address": "10.0.0.9",  "policy": "p_quic", "interface": "loop" },
                { "hid": "peerdns009", "address": "10.0.0.10", "policy": "p_dns",  "interface": "loop" }
            ]
        }"#,
    )
    .unwrap();
    let cfg = config::load(&path, Mode::Server).unwrap();
    let _ = std::fs::remove_file(&path);

    let payload = vec![0x42u8; 200];
    let mut inner = vec![0u8; 512];
    let mut wrapped = Vec::new();
    let mut frames = vec![0u8; 8192];
    let mut reasm = FragReassembler::new();
    let mut reasm_buf = Vec::new();
    let now = Instant::now();
    let src_ip = u32::from(Ipv4Addr::new(198, 51, 100, 9));
    let dst_ip = u32::from(Ipv4Addr::new(10, 0, 0, 2));

    let make_hdr = |hid: &[u8; 10], dir: u8| TunnelHeader {
        hid: *hid,
        redirect_ip: [192, 168, 1, 50],
        redirect_port: 9000,
        direction: dir,
        msg_type: MsgType::UdpData,
        crypto_suite: CipherSuite::None,
        session_id: 77,
        seq: 0,
        payload_len: payload.len() as u16,
    };

    let verify_views = |frames: &[u8],
                        views: &[packet::FrameView],
                        expected_peer: usize,
                        expected_dir: u8,
                        expected_hdr: TunnelHeader,
                        reasm: &mut FragReassembler,
                        reasm_buf: &mut Vec<u8>| {
        let mut matched = false;
        for v in views {
            match decode_wire_frame(
                &frames[v.offset..v.offset + v.len],
                expected_dir,
                &cfg,
                reasm,
                reasm_buf,
                now,
            ) {
                DecodeOutcome::Matched {
                    peer_idx,
                    src_ip: decoded_src,
                    header,
                    payload: pl,
                } => {
                    assert_eq!(peer_idx, expected_peer);
                    assert_eq!(decoded_src, src_ip);
                    assert_eq!(header, expected_hdr);
                    assert_eq!(pl, payload.as_slice());
                    matched = true;
                }
                DecodeOutcome::Ignored => {}
                _ => panic!("unexpected drop for peer {}", expected_peer),
            }
        }
        assert!(matched, "failed to decode peer {}", expected_peer);
    };

    // 1. UDP fragmented
    let h = make_hdr(b"peerudp001", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let views = packet::build_udp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        12345,
        4500,
        &inner[..n],
        120,
    );
    assert!(views.len() >= 3);
    verify_views(&frames, &views, 0, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 2. TCP fragmented (PSH+ACK + options)
    let h = make_hdr(b"peertcp002", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let views = packet::build_tcp_fragments_ex(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        23456,
        443,
        packet::IpOptions::default(),
        packet::TcpHeaderOpts {
            mss: Some(1460),
            sack_perm: true,
            ..Default::default()
        },
        &inner[..n],
        120,
    );
    assert!(views.len() >= 3);
    verify_views(&frames, &views, 1, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 3. ICMP (direction check S2C)
    let h = make_hdr(b"peericmp03", DIR_S2C);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let views = packet::build_icmp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        8,
        0,
        &inner[..n],
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[views[0].offset..views[0].offset + views[0].len],
            DIR_C2S,
            &cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::Ignored
    ));
    verify_views(&frames, &views, 2, DIR_S2C, h, &mut reasm, &mut reasm_buf);

    // 4. GRE with key + seq (fragmented)
    let h = make_hdr(b"peergre004", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let views = packet::build_gre_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        packet::IpOptions::default(),
        0x0800,
        Some(0x1122_3344),
        Some(1),
        &inner[..n],
        120,
    );
    assert!(views.len() >= 3);
    verify_views(&frames, &views, 3, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 5. IPIP
    let h = make_hdr(b"peeripip05", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let views = packet::build_ipip_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        packet::IpOptions::default(),
        src_ip,
        dst_ip,
        5000,
        6000,
        64,
        &inner[..n],
        1400,
    );
    verify_views(&frames, &views, 4, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 6. ESP with SPI
    let h = make_hdr(b"peeresp006", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let views = packet::build_esp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        packet::IpOptions::default(),
        0xAABB_CCDD,
        5,
        &inner[..n],
        1400,
    );
    verify_views(&frames, &views, 5, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 7. TLS record over TCP
    let h = make_hdr(b"peertls007", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    assert!(packet::wrap_tls_record(
        0x17,
        0x0303,
        &inner[..n],
        &mut wrapped
    ));
    let views = packet::build_tcp_fragments_ex(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        44444,
        443,
        packet::IpOptions::default(),
        packet::TcpHeaderOpts::default(),
        &wrapped,
        1400,
    );
    verify_views(&frames, &views, 6, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 8. QUIC Short Header over UDP (12-byte custom DCID)
    let h = make_hdr(b"peerquic08", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    let dcid: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    assert!(packet::wrap_quic_short(
        true,
        &dcid,
        123,
        &inner[..n],
        &mut wrapped
    ));
    let views = packet::build_udp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        55555,
        443,
        &wrapped,
        1400,
    );
    verify_views(&frames, &views, 7, DIR_C2S, h, &mut reasm, &mut reasm_buf);

    // 9. DNS EDNS0 over UDP
    let h = make_hdr(b"peerdns009", DIR_C2S);
    let n = h.encode_into(&mut inner, &payload).unwrap();
    assert!(packet::wrap_dns_edns(
        0x1234,
        false,
        "cdn.example.com",
        16,
        &inner[..n],
        &mut wrapped
    ));
    let views = packet::build_udp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        33333,
        53,
        &wrapped,
        1400,
    );
    verify_views(&frames, &views, 8, DIR_C2S, h, &mut reasm, &mut reasm_buf);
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
