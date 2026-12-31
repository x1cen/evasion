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

#[test]
fn test_multi_protocol_incoming_list_and_wire_probe_handshake_failover() {
    use evasion::probe::{ProbeConfig, ProbeManager, ProbePool, ProbeSignature, ProbeTxAction};
    use std::collections::HashSet;

    // Client sends TLS, accepts [udp, quic(dcid)]
    let (cli_cfg_opt, cli_rep) = config::validate_str(
        r#"{
            "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
            "policy": [{
                "tag": "multi",
                "outgoing": {
                    "protocol": { "name": "tls", "options": { "flags": "psh+ack" } }
                },
                "incoming": {
                    "source": { "subnets": ["0.0.0.0/0"] },
                    "protocol": [
                        "udp",
                        { "name": "quic", "options": { "quic_dcid": "0102030405060708" } }
                    ]
                }
            }],
            "peers": [{
                "hid": "multiprobe",
                "address": "203.0.113.10",
                "policy": "multi",
                "interface": "wan",
                "forwards": [{ "bind": "127.0.0.1:1080", "redirect": "127.0.0.1:1080", "protocol": "tcp" }]
            }]
        }"#,
        Mode::Client,
        false,
    );
    assert!(!cli_rep.has_errors(), "{}", cli_rep.format_human());
    let cli_cfg = cli_cfg_opt.unwrap();

    // Server sends QUIC, accepts [udp, tls(psh+ack), quic(dcid)]
    let (srv_cfg_opt, srv_rep) = config::validate_str(
        r#"{
            "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:02" }],
            "policy": [{
                "tag": "multi",
                "outgoing": {
                    "protocol": { "name": "quic", "options": { "quic_dcid": "0102030405060708" } }
                },
                "incoming": {
                    "source": { "subnets": ["0.0.0.0/0"] },
                    "protocols": [
                        "udp",
                        { "name": "tls", "options": { "flags": "psh+ack" } },
                        { "name": "quic", "options": { "quic_dcid": "0102030405060708" } }
                    ]
                }
            }],
            "peers": [{
                "hid": "multiprobe",
                "address": "198.51.100.10",
                "policy": "multi",
                "interface": "wan"
            }]
        }"#,
        Mode::Server,
        false,
    );
    assert!(!srv_rep.has_errors(), "{}", srv_rep.format_human());
    let srv_cfg = srv_cfg_opt.unwrap();

    let mut reasm = FragReassembler::new();
    let mut reasm_buf = Vec::new();
    let mut inner = vec![0u8; 512];
    let mut wrapped = Vec::new();
    let mut frames = vec![0u8; 4096];
    let mut now = Instant::now();

    // 1. Verify multi-protocol incoming accepts UDP, TLS(PSH+ACK), and QUIC(matching DCID),
    //    while rejecting unlisted ICMP, TLS without PSH, and QUIC with mismatched DCID.
    let src_ip = u32::from(Ipv4Addr::new(198, 51, 100, 42));
    let dst_ip = u32::from(Ipv4Addr::new(203, 0, 113, 10));
    let data_hdr = TunnelHeader {
        hid: *b"multiprobe",
        redirect_ip: [127, 0, 0, 1],
        redirect_port: 1080,
        direction: DIR_C2S,
        msg_type: MsgType::UdpData,
        crypto_suite: CipherSuite::None,
        session_id: 1,
        seq: 0,
        payload_len: 5,
    };
    let inner_len = data_hdr.encode_into(&mut inner, b"hello").unwrap();

    // UDP accepted
    let v_udp = packet::build_udp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        12000,
        4500,
        &inner[..inner_len],
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[v_udp[0].offset..v_udp[0].offset + v_udp[0].len],
            DIR_C2S,
            &srv_cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::Matched { src_ip: s, .. } if s == src_ip
    ));

    // TLS with PSH+ACK accepted
    assert!(packet::wrap_tls_record(
        0x17,
        0x0303,
        &inner[..inner_len],
        &mut wrapped
    ));
    let v_tls_ok = packet::build_tcp_fragments_ex(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        22000,
        443,
        packet::IpOptions::default(),
        packet::TcpHeaderOpts {
            flags: packet::TCP_PSH | packet::TCP_ACK,
            ..Default::default()
        },
        &wrapped,
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[v_tls_ok[0].offset..v_tls_ok[0].offset + v_tls_ok[0].len],
            DIR_C2S,
            &srv_cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::Matched { src_ip: s, .. } if s == src_ip
    ));

    // TLS with only ACK (missing PSH) rejected by per-entry option filter
    let v_tls_bad = packet::build_tcp_fragments_ex(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        22000,
        443,
        packet::IpOptions::default(),
        packet::TcpHeaderOpts {
            flags: packet::TCP_ACK,
            ..Default::default()
        },
        &wrapped,
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[v_tls_bad[0].offset..v_tls_bad[0].offset + v_tls_bad[0].len],
            DIR_C2S,
            &srv_cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::DroppedFilter
    ));

    // QUIC with matching DCID accepted; wrong DCID rejected
    let good_dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    assert!(packet::wrap_quic_short(
        false,
        &good_dcid,
        1,
        &inner[..inner_len],
        &mut wrapped
    ));
    let v_quic_ok = packet::build_udp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        32000,
        443,
        &wrapped,
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[v_quic_ok[0].offset..v_quic_ok[0].offset + v_quic_ok[0].len],
            DIR_C2S,
            &srv_cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::Matched { .. }
    ));

    let bad_dcid = [9u8, 9, 9, 9, 9, 9, 9, 9];
    assert!(packet::wrap_quic_short(
        false,
        &bad_dcid,
        1,
        &inner[..inner_len],
        &mut wrapped
    ));
    let v_quic_bad = packet::build_udp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        32000,
        443,
        &wrapped,
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[v_quic_bad[0].offset..v_quic_bad[0].offset + v_quic_bad[0].len],
            DIR_C2S,
            &srv_cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::DroppedFilter
    ));

    // ICMP not in incoming list -> DroppedFilter
    let v_icmp = packet::build_icmp_fragments(
        &mut frames,
        &[1; 6],
        &[2; 6],
        src_ip,
        dst_ip,
        8,
        0,
        &inner[..inner_len],
        1400,
    );
    assert!(matches!(
        decode_wire_frame(
            &frames[v_icmp[0].offset..v_icmp[0].offset + v_icmp[0].len],
            DIR_C2S,
            &srv_cfg,
            &mut reasm,
            &mut reasm_buf,
            now
        ),
        DecodeOutcome::DroppedFilter
    ));

    // 2. End-to-end wire-framed probe discovery + backup + failover over TLS(C2S) / QUIC(S2C)
    let sig = ProbeSignature::from_secret("integration-probe-signature-0123456789").unwrap();
    let cli_pool =
        Arc::new(ProbePool::parse_str("198.51.100.1-198.51.100.10", "cli_probe.txt").unwrap());
    let srv_pool =
        Arc::new(ProbePool::parse_str("203.0.113.1-203.0.113.10", "srv_probe.txt").unwrap());

    let mut client = ProbeManager::new(
        Mode::Client,
        DIR_C2S,
        ProbeConfig {
            file_path: "cli_probe.txt".into(),
            pool: cli_pool,
            signature: sig.clone(),
        },
    );
    let mut server = ProbeManager::new(
        Mode::Server,
        DIR_S2C,
        ProbeConfig {
            file_path: "srv_probe.txt".into(),
            pool: srv_pool,
            signature: sig,
        },
    );

    let c_white1 = u32::from(Ipv4Addr::new(198, 51, 100, 3));
    let c_white2 = u32::from(Ipv4Addr::new(198, 51, 100, 8));
    let s_white1 = u32::from(Ipv4Addr::new(203, 0, 113, 2));
    let s_white2 = u32::from(Ipv4Addr::new(203, 0, 113, 9));
    let c2s_allow: HashSet<u32> = [c_white1, c_white2].into_iter().collect();
    let mut s2c_allow: HashSet<u32> = [s_white1, s_white2].into_iter().collect();

    let deliver_framed = |actions: Vec<ProbeTxAction>,
                          dir: u8,
                          use_tls: bool,
                          allow: &HashSet<u32>,
                          rx_pm: &mut ProbeManager,
                          rx_cfg: &config::Config,
                          now: Instant|
     -> Vec<ProbeTxAction> {
        let mut out_actions = Vec::new();
        let mut ibuf = vec![0u8; 512];
        let mut wbuf = Vec::new();
        let mut fbuf = vec![0u8; 4096];
        let mut r = FragReassembler::new();
        let mut rb = Vec::new();

        for act in actions {
            let hdr = TunnelHeader {
                hid: act.hid,
                redirect_ip: [0; 4],
                redirect_port: 0,
                direction: dir,
                msg_type: act.msg_type,
                crypto_suite: CipherSuite::None,
                session_id: 0,
                seq: 0,
                payload_len: act.payload.len() as u16,
            };
            let n = hdr.encode_into(&mut ibuf, &act.payload).unwrap();
            let views = if use_tls {
                assert!(packet::wrap_tls_record(0x17, 0x0303, &ibuf[..n], &mut wbuf));
                packet::build_tcp_fragments_ex(
                    &mut fbuf,
                    &[1; 6],
                    &[2; 6],
                    act.src_ip,
                    dst_ip,
                    40000,
                    443,
                    packet::IpOptions::default(),
                    packet::TcpHeaderOpts {
                        flags: packet::TCP_PSH | packet::TCP_ACK,
                        ..Default::default()
                    },
                    &wbuf,
                    1400,
                )
            } else {
                assert!(packet::wrap_quic_short(
                    false,
                    &good_dcid,
                    7,
                    &ibuf[..n],
                    &mut wbuf
                ));
                packet::build_udp_fragments(
                    &mut fbuf, &[2; 6], &[1; 6], act.src_ip, src_ip, 443, 41000, &wbuf, 1400,
                )
            };
            let frame = &fbuf[views[0].offset..views[0].offset + views[0].len];
            // Inspect outer IPv4 src_ip directly on the wire frame (firewall simulation)
            let wire_src = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
            if !allow.contains(&wire_src) {
                continue;
            }
            if let DecodeOutcome::Matched {
                peer_idx,
                src_ip: decoded_src,
                header,
                payload,
            } = decode_wire_frame(frame, dir, rx_cfg, &mut r, &mut rb, now)
            {
                assert_eq!(decoded_src, wire_src);
                let res = rx_pm.on_probe_rx(peer_idx, decoded_src, &header, payload, rx_cfg, now);
                out_actions.extend(res.actions);
            } else {
                panic!("allowed wire-framed probe packet failed decode_wire_frame");
            }
        }
        out_actions
    };

    let hid = *b"multiprobe";
    for _ in 0..40 {
        let ca = client.tick(&cli_cfg, now);
        let sr = deliver_framed(ca, DIR_C2S, true, &c2s_allow, &mut server, &srv_cfg, now);
        let cr = deliver_framed(sr, DIR_S2C, false, &s2c_allow, &mut client, &cli_cfg, now);
        let sr2 = deliver_framed(cr, DIR_C2S, true, &c2s_allow, &mut server, &srv_cfg, now);
        let _ = deliver_framed(sr2, DIR_S2C, false, &s2c_allow, &mut client, &cli_cfg, now);

        let sa = server.tick(&srv_cfg, now);
        let cr2 = deliver_framed(sa, DIR_S2C, false, &s2c_allow, &mut client, &cli_cfg, now);
        let _ = deliver_framed(cr2, DIR_C2S, true, &c2s_allow, &mut server, &srv_cfg, now);

        if client.is_established(&hid) && server.is_established(&hid) {
            break;
        }
        now += Duration::from_millis(60);
    }

    assert!(client.is_established(&hid));
    assert!(server.is_established(&hid));
    let active_c = client.active_src_ip(&hid).unwrap();
    let active_s = server.active_src_ip(&hid).unwrap();
    assert!(c2s_allow.contains(&active_c));
    assert!(s2c_allow.contains(&active_s));

    // Discover backup on server side while data flows, then block active_s -> failover!
    for _ in 0..25 {
        now += Duration::from_millis(1050);
        client.on_data_rx(&hid, active_s, now);
        server.on_data_rx(&hid, active_c, now);
        let sa = server.tick(&srv_cfg, now);
        let cr = deliver_framed(sa, DIR_S2C, false, &s2c_allow, &mut client, &cli_cfg, now);
        let _ = deliver_framed(cr, DIR_C2S, true, &c2s_allow, &mut server, &srv_cfg, now);
        if !server.peer_snapshot(&hid).unwrap().self_backups.is_empty() {
            break;
        }
    }
    assert!(!server.peer_snapshot(&hid).unwrap().self_backups.is_empty());

    // Block server's active IP and verify automatic failover via wire-framed suspect notification
    s2c_allow.remove(&active_s);
    for _ in 0..20 {
        now += Duration::from_millis(500);
        let ca = client.tick(&cli_cfg, now);
        let sr = deliver_framed(ca, DIR_C2S, true, &c2s_allow, &mut server, &srv_cfg, now);
        let cr = deliver_framed(sr, DIR_S2C, false, &s2c_allow, &mut client, &cli_cfg, now);
        let _ = deliver_framed(cr, DIR_C2S, true, &c2s_allow, &mut server, &srv_cfg, now);
        if server.active_src_ip(&hid) != Some(active_s)
            && server
                .active_src_ip(&hid)
                .is_some_and(|ip| s2c_allow.contains(&ip))
        {
            break;
        }
    }
    let failed_over_s = server.active_src_ip(&hid).unwrap();
    assert_ne!(failed_over_s, active_s);
    assert!(s2c_allow.contains(&failed_over_s));
}

#[test]
fn test_probe_massive_ip_list_no_overflow_and_fast_discovery() {
    use evasion::probe::{ProbeConfig, ProbeManager, ProbePool, ProbeSignature};
    use std::fmt::Write as _;

    // Build a huge mixed probe list: 25,000+ distinct entries including /8, /16, /24,
    // /31, single IPs, multi-entry lines, overlapping blocks, and a huge 4B-host range!
    let mut big_text = String::with_capacity(512 * 1024);
    big_text.push_str("# Massive synthetic probe list\n");
    big_text.push_str("10.0.0.0/8\n");
    big_text.push_str("100.64.0.0/12, 172.16.0.0/16; 198.51.100.77 # hidden single white IP\n");
    for a in 11u8..=60 {
        for b in 0u8..=249 {
            // 50 * 250 = 12,500 distinct /24s + 12,500 ranges = 25,000 entries
            let _ = writeln!(
                big_text,
                "{}.{}.0.0/24  {}.{}.128.1-{}.{}.128.20",
                a, b, a, b, a, b
            );
        }
    }
    let t0 = Instant::now();
    let pool = Arc::new(ProbePool::parse_str(&big_text, "huge.txt").unwrap());
    let parse_ms = t0.elapsed().as_millis();
    assert!(
        pool.block_count() >= 25_000,
        "blocks={}",
        pool.block_count()
    );
    assert!(
        pool.total_hosts() > 19_000_000,
        "hosts={}",
        pool.total_hosts()
    );
    assert!(
        parse_ms < 5_000,
        "parsing 25k entries took too long: {}ms",
        parse_ms
    );

    // Check extreme 4.29B-host range for zero u32/u64 arithmetic overflow
    let extreme = ProbePool::parse_str("0.0.0.1-255.255.255.254\n", "extreme.txt").unwrap();
    assert_eq!(extreme.total_hosts(), 0xFFFF_FFFE);
    assert!(extreme.contains(1));
    assert!(extreme.contains(0xFFFF_FFFE));
    assert!(!extreme.contains(0));
    assert!(!extreme.contains(0xFFFF_FFFF));

    // O(log B) contains() stress check across 50,000 queries
    let hidden_white = u32::from(Ipv4Addr::new(198, 51, 100, 77));
    assert!(pool.contains(hidden_white));
    assert!(pool.contains(u32::from(Ipv4Addr::new(10, 123, 45, 67))));
    assert!(pool.contains(u32::from(Ipv4Addr::new(60, 249, 128, 20))));
    assert!(!pool.contains(0));
    assert!(!pool.contains(u32::MAX));
    for i in 0u32..50_000 {
        let probe_ip = u32::from(Ipv4Addr::new(
            11 + (i % 50) as u8,
            (i / 50 % 250) as u8,
            0,
            1 + (i % 250) as u8,
        ));
        assert!(pool.contains(probe_ip));
    }

    // Verify ProbeManager samples smoothly across 25k blocks without panic or starvation
    let (cli_cfg_opt, rep) = config::validate_str(
        r#"{
            "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
            "policy": [{ "tag": "p", "outgoing": { "protocol": { "name": "udp" } }, "incoming": { "protocol": "any" } }],
            "peers": [{ "hid": "hugepeer01", "address": "203.0.113.1", "policy": "p", "interface": "wan",
                        "forwards": [{ "bind": "127.0.0.1:9000", "redirect": "127.0.0.1:9000", "protocol": "udp" }] }]
        }"#,
        Mode::Client,
        false,
    );
    assert!(!rep.has_errors());
    let cli_cfg = cli_cfg_opt.unwrap();
    let sig = ProbeSignature::from_secret("massive-pool-secret-key-0123456789").unwrap();
    let mut pm = ProbeManager::new(
        Mode::Client,
        DIR_C2S,
        ProbeConfig {
            file_path: "huge.txt".into(),
            pool: Arc::clone(&pool),
            signature: sig,
        },
    );

    let mut now = Instant::now();
    let mut sampled = 0usize;
    for _ in 0..2_000 {
        let acts = pm.tick(&cli_cfg, now);
        for a in acts {
            assert!(pool.contains(a.src_ip));
            sampled += 1;
        }
        now += Duration::from_millis(55);
    }
    assert_eq!(sampled, 2_000);
}

#[test]
fn test_high_load_encrypted_tcp_and_udp_survives_mid_stream_directional_failovers() {
    use evasion::crypto::PeerCryptoState;
    use evasion::probe::{ProbeConfig, ProbeManager, ProbePool, ProbeSignature, ProbeTxAction};
    use evasion::tunnel::{
        decrypt_if_needed, DecryptResult, PeerTxState, TcpStreamState, MAX_TCP_CHUNK,
        TCP_RETRANSMIT_INTERVAL,
    };
    use std::collections::HashSet;

    // Test all 4 encryption ciphers + plaintext across multi-protocol incoming
    let ciphers = [
        ("none", false),
        ("chacha20-poly1305", true),
        ("aes-128-gcm", true),
        ("ascon-128a", true),
        ("chacha20", true),
    ];

    for &(cipher_name, enc_enabled) in &ciphers {
        let enc_json = if enc_enabled {
            format!(r#"{{ "enabled": true, "ciphers": ["{}"] }}"#, cipher_name)
        } else {
            r#"{ "enabled": false }"#.to_string()
        };

        let cli_json = format!(
            r#"{{
                "interfaces": [{{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }}],
                "policy": [{{
                    "tag": "p",
                    "encryption": {},
                    "outgoing": {{ "protocol": {{ "name": "quic", "options": {{ "quic_dcid": "aabbccdd11223344" }} }} }},
                    "incoming": {{ "protocol": ["udp", "tls", {{ "name": "quic", "options": {{ "quic_dcid": "aabbccdd11223344" }} }}] }}
                }}],
                "peers": [{{
                    "hid": "stress0001",
                    "address": "203.0.113.10",
                    "policy": "p",
                    "interface": "wan",
                    "forwards": [{{ "bind": "127.0.0.1:1080", "redirect": "127.0.0.1:1080", "protocol": "both" }}]
                }}]
            }}"#,
            enc_json
        );
        let srv_json = format!(
            r#"{{
                "interfaces": [{{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:02" }}],
                "policy": [{{
                    "tag": "p",
                    "encryption": {},
                    "outgoing": {{ "protocol": {{ "name": "tls", "options": {{ "flags": "psh+ack" }} }} }},
                    "incoming": {{ "protocol": ["udp", "tcp", {{ "name": "quic", "options": {{ "quic_dcid": "aabbccdd11223344" }} }}] }}
                }}],
                "peers": [{{
                    "hid": "stress0001",
                    "address": "198.51.100.10",
                    "policy": "p",
                    "interface": "wan"
                }}]
            }}"#,
            enc_json
        );

        let cli_cfg = config::validate_str(&cli_json, Mode::Client, false)
            .0
            .unwrap();
        let srv_cfg = config::validate_str(&srv_json, Mode::Server, false)
            .0
            .unwrap();

        let sig = ProbeSignature::from_secret("high-load-stress-signature-9876543210").unwrap();
        let hid = *b"stress0001";
        let cli_pool = Arc::new(ProbePool::parse_str("198.51.100.1-198.51.100.12", "c").unwrap());
        let srv_pool = Arc::new(ProbePool::parse_str("203.0.113.1-203.0.113.12", "s").unwrap());

        let mut cli_pm = ProbeManager::new(
            Mode::Client,
            DIR_C2S,
            ProbeConfig {
                file_path: "c".into(),
                pool: cli_pool,
                signature: sig.clone(),
            },
        );
        let mut srv_pm = ProbeManager::new(
            Mode::Server,
            DIR_S2C,
            ProbeConfig {
                file_path: "s".into(),
                pool: srv_pool,
                signature: sig,
            },
        );

        let mut c2s_allow: HashSet<u32> = [
            u32::from(Ipv4Addr::new(198, 51, 100, 2)),
            u32::from(Ipv4Addr::new(198, 51, 100, 6)),
            u32::from(Ipv4Addr::new(198, 51, 100, 11)),
        ]
        .into_iter()
        .collect();
        let mut s2c_allow: HashSet<u32> = [
            u32::from(Ipv4Addr::new(203, 0, 113, 3)),
            u32::from(Ipv4Addr::new(203, 0, 113, 7)),
            u32::from(Ipv4Addr::new(203, 0, 113, 10)),
        ]
        .into_iter()
        .collect();

        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let mut now = Instant::now();

        let wrap_and_deliver_probe = |acts: Vec<ProbeTxAction>,
                                      dir: u8,
                                      allow: &HashSet<u32>,
                                      rx_pm: &mut ProbeManager,
                                      rx_cfg: &config::Config,
                                      now: Instant|
         -> Vec<ProbeTxAction> {
            let mut out = Vec::new();
            let mut ibuf = vec![0u8; 512];
            let mut wbuf = Vec::new();
            let mut fbuf = vec![0u8; 2048];
            let mut reasm = FragReassembler::new();
            let mut rbuf = Vec::new();

            for act in acts {
                if !allow.contains(&act.src_ip) {
                    continue;
                }
                let hdr = TunnelHeader {
                    hid: act.hid,
                    redirect_ip: [0; 4],
                    redirect_port: 0,
                    direction: dir,
                    msg_type: act.msg_type,
                    crypto_suite: CipherSuite::None,
                    session_id: 0,
                    seq: 0,
                    payload_len: act.payload.len() as u16,
                };
                let n = hdr.encode_into(&mut ibuf, &act.payload).unwrap();
                let views = if dir == DIR_C2S {
                    assert!(packet::wrap_quic_short(
                        false,
                        &dcid,
                        1,
                        &ibuf[..n],
                        &mut wbuf
                    ));
                    packet::build_udp_fragments(
                        &mut fbuf,
                        &[1; 6],
                        &[2; 6],
                        act.src_ip,
                        u32::from(Ipv4Addr::new(203, 0, 113, 10)),
                        40000,
                        443,
                        &wbuf,
                        1400,
                    )
                } else {
                    assert!(packet::wrap_tls_record(0x17, 0x0303, &ibuf[..n], &mut wbuf));
                    packet::build_tcp_fragments_ex(
                        &mut fbuf,
                        &[2; 6],
                        &[1; 6],
                        act.src_ip,
                        u32::from(Ipv4Addr::new(198, 51, 100, 10)),
                        443,
                        40000,
                        packet::IpOptions::default(),
                        packet::TcpHeaderOpts {
                            flags: packet::TCP_PSH | packet::TCP_ACK,
                            ..Default::default()
                        },
                        &wbuf,
                        1400,
                    )
                };
                let frame = &fbuf[views[0].offset..views[0].offset + views[0].len];
                if let DecodeOutcome::Matched {
                    peer_idx,
                    src_ip,
                    header,
                    payload,
                } = decode_wire_frame(frame, dir, rx_cfg, &mut reasm, &mut rbuf, now)
                {
                    out.extend(
                        rx_pm
                            .on_probe_rx(peer_idx, src_ip, &header, payload, rx_cfg, now)
                            .actions,
                    );
                } else {
                    panic!("probe frame failed decode for cipher={}", cipher_name);
                }
            }
            out
        };

        // 1. Establish control channel + discover backups on both sides
        for _ in 0..40 {
            let ca = cli_pm.tick(&cli_cfg, now);
            let sr = wrap_and_deliver_probe(ca, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            let cr = wrap_and_deliver_probe(sr, DIR_S2C, &s2c_allow, &mut cli_pm, &cli_cfg, now);
            let _ = wrap_and_deliver_probe(cr, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            let sa = srv_pm.tick(&srv_cfg, now);
            let cr2 = wrap_and_deliver_probe(sa, DIR_S2C, &s2c_allow, &mut cli_pm, &cli_cfg, now);
            let _ = wrap_and_deliver_probe(cr2, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            if cli_pm.is_established(&hid) && srv_pm.is_established(&hid) {
                break;
            }
            now += Duration::from_millis(60);
        }
        assert!(cli_pm.is_established(&hid));
        assert!(srv_pm.is_established(&hid));

        // Discover at least 2 backups each side while active data flows
        for _ in 0..30 {
            now += Duration::from_millis(1050);
            let ac = cli_pm.active_src_ip(&hid).unwrap();
            let as_ = srv_pm.active_src_ip(&hid).unwrap();
            cli_pm.on_data_rx(&hid, as_, now);
            srv_pm.on_data_rx(&hid, ac, now);
            let ca = cli_pm.tick(&cli_cfg, now);
            let sr = wrap_and_deliver_probe(ca, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            let cr = wrap_and_deliver_probe(sr, DIR_S2C, &s2c_allow, &mut cli_pm, &cli_cfg, now);
            let _ = wrap_and_deliver_probe(cr, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            let sa = srv_pm.tick(&srv_cfg, now);
            let cr2 = wrap_and_deliver_probe(sa, DIR_S2C, &s2c_allow, &mut cli_pm, &cli_cfg, now);
            let _ = wrap_and_deliver_probe(cr2, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            if cli_pm.peer_snapshot(&hid).unwrap().self_backups.len() >= 2
                && srv_pm.peer_snapshot(&hid).unwrap().self_backups.len() >= 2
            {
                break;
            }
        }
        assert!(cli_pm.peer_snapshot(&hid).unwrap().self_backups.len() >= 2);
        assert!(srv_pm.peer_snapshot(&hid).unwrap().self_backups.len() >= 2);

        // 2. Negotiate X25519 keys if encryption enabled
        let mut cli_tx = PeerTxState::new();
        let mut srv_tx = PeerTxState::new();
        if enc_enabled {
            let offered = cli_cfg.policy[0].encryption.ciphers.clone();
            let init = cli_tx.crypto.client_build_key_init(&offered, now);
            let (resp, chosen) = srv_tx
                .crypto
                .server_handle_key_init(&hid, &srv_cfg.policy[0].encryption.ciphers, &init, now)
                .expect("server kex failed");
            assert_eq!(chosen.as_str(), cipher_name);
            let chosen_cli = cli_tx
                .crypto
                .client_handle_key_resp(&hid, &resp, now)
                .expect("client kex failed");
            assert_eq!(chosen_cli, chosen);
        } else {
            let _ = PeerCryptoState::new();
        }

        // 3. Stream 256 KiB over reliable TcpStreamState with encryption + outer framing,
        //    blocking S2C active IP at chunk 60 and C2S active IP at chunk 140!
        //    The TCP stream must NEVER hit TCP_MAX_RETRIES and must arrive 100% intact!
        let total_chunks = 220usize;
        let expected_stream: Vec<u8> = (0..(total_chunks * MAX_TCP_CHUNK))
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
            .collect();

        let mut cli_tcp = TcpStreamState::new(true, now);
        let mut srv_tcp = TcpStreamState::new(true, now);
        let mut received_by_server: Vec<u8> = Vec::with_capacity(expected_stream.len());
        let mut next_chunk_idx = 0usize;
        let mut s2c_blocked_once = false;
        let mut c2s_blocked_once = false;

        let mut enc_buf = Vec::with_capacity(MAX_TCP_CHUNK + 64);
        let mut ibuf = vec![0u8; MAX_TCP_CHUNK + 256];
        let mut wbuf = Vec::with_capacity(MAX_TCP_CHUNK + 512);
        let mut fbuf = vec![0u8; 4096];
        let mut reasm_s = FragReassembler::new();
        let mut rbuf_s = Vec::new();
        let mut reasm_c = FragReassembler::new();
        let mut rbuf_c = Vec::new();

        for step in 0..400 {
            now += Duration::from_millis(50);

            // Inject directional failures right in the middle of the live TCP transfer!
            if !s2c_blocked_once && next_chunk_idx >= 60 {
                s2c_blocked_once = true;
                let dead_s = srv_pm.active_src_ip(&hid).unwrap();
                s2c_allow.remove(&dead_s);
            }
            if !c2s_blocked_once && next_chunk_idx >= 140 {
                c2s_blocked_once = true;
                let dead_c = cli_pm.active_src_ip(&hid).unwrap();
                c2s_allow.remove(&dead_c);
            }

            // Pump probe ticks (every 50ms just like real epoll loop)
            let ca = cli_pm.tick(&cli_cfg, now);
            let sr = wrap_and_deliver_probe(ca, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);
            let cr = wrap_and_deliver_probe(sr, DIR_S2C, &s2c_allow, &mut cli_pm, &cli_cfg, now);
            let _ = wrap_and_deliver_probe(cr, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);

            let sa = srv_pm.tick(&srv_cfg, now);
            let cr2 = wrap_and_deliver_probe(sa, DIR_S2C, &s2c_allow, &mut cli_pm, &cli_cfg, now);
            let _ = wrap_and_deliver_probe(cr2, DIR_C2S, &c2s_allow, &mut srv_pm, &srv_cfg, now);

            // Enqueue up to 8 new TCP chunks per 50ms tick
            let mut to_tx: Vec<(u32, Vec<u8>)> = Vec::new();
            for _ in 0..8 {
                if next_chunk_idx < total_chunks && cli_tcp.can_send_more() {
                    let start = next_chunk_idx * MAX_TCP_CHUNK;
                    let chunk = expected_stream[start..start + MAX_TCP_CHUNK].to_vec();
                    let seq = cli_tcp.push_outbound_chunk(chunk.clone(), now);
                    to_tx.push((seq, chunk));
                    next_chunk_idx += 1;
                }
            }

            // Retransmit unacked chunks per TCP_RETRANSMIT_INTERVAL (verify retries < TCP_MAX_RETRIES!)
            for chunk in cli_tcp.unacked.iter_mut() {
                if now.saturating_duration_since(chunk.last_sent) >= TCP_RETRANSMIT_INTERVAL {
                    assert!(
                        chunk.retries < evasion::tunnel::TCP_MAX_RETRIES,
                        "TCP stream timed out before probe failover completed (cipher={}, step={})",
                        cipher_name,
                        step
                    );
                    chunk.retries += 1;
                    chunk.last_sent = now;
                    to_tx.push((chunk.seq, chunk.data.clone()));
                }
            }

            // Transmit C2S TCP data packets over QUIC with active white IP + optional AEAD encryption
            let mut acks_to_client: Vec<u32> = Vec::new();
            if let Some(c_src) = cli_pm.active_src_ip(&hid) {
                for (seq, data) in to_tx {
                    let mut hdr = TunnelHeader {
                        hid,
                        redirect_ip: [127, 0, 0, 1],
                        redirect_port: 1080,
                        direction: DIR_C2S,
                        msg_type: MsgType::TcpData,
                        crypto_suite: CipherSuite::None,
                        session_id: 42,
                        seq,
                        payload_len: 0,
                    };
                    let wire_pl: &[u8] = if enc_enabled {
                        hdr.crypto_suite = cli_tx.crypto.active.as_ref().unwrap().cipher;
                        let aad = hdr.aad_bytes();
                        assert!(cli_tx.crypto.encrypt(&aad, &data, &mut enc_buf).is_some());
                        &enc_buf
                    } else {
                        &data
                    };
                    hdr.payload_len = wire_pl.len() as u16;
                    let n = hdr.encode_into(&mut ibuf, wire_pl).unwrap();
                    assert!(packet::wrap_quic_short(
                        false,
                        &dcid,
                        seq,
                        &ibuf[..n],
                        &mut wbuf
                    ));
                    let views = packet::build_udp_fragments(
                        &mut fbuf,
                        &[1; 6],
                        &[2; 6],
                        c_src,
                        u32::from(Ipv4Addr::new(203, 0, 113, 10)),
                        41000,
                        443,
                        &wbuf,
                        1400,
                    );
                    if !c2s_allow.contains(&c_src) {
                        continue; // dropped by firewall until failover completes
                    }
                    for v in &views {
                        if let DecodeOutcome::Matched {
                            src_ip,
                            header,
                            payload,
                            ..
                        } = decode_wire_frame(
                            &fbuf[v.offset..v.offset + v.len],
                            DIR_C2S,
                            &srv_cfg,
                            &mut reasm_s,
                            &mut rbuf_s,
                            now,
                        ) {
                            let pt = match decrypt_if_needed(
                                Some(&srv_cfg.policy[0]),
                                &header,
                                payload,
                                &mut srv_tx,
                                now,
                            ) {
                                DecryptResult::Plaintext => payload.to_vec(),
                                DecryptResult::Decrypted(d) => d,
                                _ => panic!("server decrypt failed for cipher={}", cipher_name),
                            };
                            srv_pm.on_data_rx(&hid, src_ip, now);
                            let (should_ack, ack_seq) = srv_tcp.on_data(header.seq, &pt, now);
                            while let Some(b) = srv_tcp.tx_local.pop_front() {
                                received_by_server.push(b);
                            }
                            if should_ack {
                                acks_to_client.push(ack_seq);
                            }
                        }
                    }
                }
            }

            // Deliver S2C TCP ACKs over TLS with server's active white IP
            if let Some(s_src) = srv_pm.active_src_ip(&hid) {
                for ack_seq in acks_to_client {
                    let mut hdr = TunnelHeader {
                        hid,
                        redirect_ip: [127, 0, 0, 1],
                        redirect_port: 1080,
                        direction: DIR_S2C,
                        msg_type: MsgType::TcpAck,
                        crypto_suite: CipherSuite::None,
                        session_id: 42,
                        seq: ack_seq,
                        payload_len: 0,
                    };
                    let wire_pl: &[u8] = if enc_enabled {
                        hdr.crypto_suite = srv_tx.crypto.active.as_ref().unwrap().cipher;
                        let aad = hdr.aad_bytes();
                        assert!(srv_tx.crypto.encrypt(&aad, &[], &mut enc_buf).is_some());
                        &enc_buf
                    } else {
                        &[]
                    };
                    hdr.payload_len = wire_pl.len() as u16;
                    let n = hdr.encode_into(&mut ibuf, wire_pl).unwrap();
                    assert!(packet::wrap_tls_record(0x17, 0x0303, &ibuf[..n], &mut wbuf));
                    let views = packet::build_tcp_fragments_ex(
                        &mut fbuf,
                        &[2; 6],
                        &[1; 6],
                        s_src,
                        u32::from(Ipv4Addr::new(198, 51, 100, 10)),
                        443,
                        41000,
                        packet::IpOptions::default(),
                        packet::TcpHeaderOpts {
                            flags: packet::TCP_PSH | packet::TCP_ACK,
                            ..Default::default()
                        },
                        &wbuf,
                        1400,
                    );
                    if !s2c_allow.contains(&s_src) {
                        continue;
                    }
                    if let DecodeOutcome::Matched {
                        src_ip,
                        header,
                        payload,
                        ..
                    } = decode_wire_frame(
                        &fbuf[views[0].offset..views[0].offset + views[0].len],
                        DIR_S2C,
                        &cli_cfg,
                        &mut reasm_c,
                        &mut rbuf_c,
                        now,
                    ) {
                        match decrypt_if_needed(
                            Some(&cli_cfg.policy[0]),
                            &header,
                            payload,
                            &mut cli_tx,
                            now,
                        ) {
                            DecryptResult::Plaintext | DecryptResult::Decrypted(_) => {}
                            _ => panic!("client ack decrypt failed for cipher={}", cipher_name),
                        }
                        cli_pm.on_data_rx(&hid, src_ip, now);
                        cli_tcp.on_ack(header.seq, now);
                    }
                }
            }

            if received_by_server.len() == expected_stream.len() && cli_tcp.unacked.is_empty() {
                break;
            }
        }

        assert!(s2c_blocked_once && c2s_blocked_once);
        assert_eq!(
            received_by_server, expected_stream,
            "TCP stream corrupted or incomplete across mid-stream failovers (cipher={})",
            cipher_name
        );
    }
}

#[test]
fn test_probe_flood_fuzz_restart_and_hot_reload_resilience() {
    use evasion::probe::{
        ProbeConfig, ProbeManager, ProbeMessage, ProbePool, ProbeSignature, ProbeTxAction,
    };
    use std::collections::HashSet;

    let (srv_cfg_opt, _) = config::validate_str(
        r#"{
            "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:02" }],
            "policy": [{ "tag": "p", "incoming": { "protocol": ["udp", "tcp", "tls", "quic"] } }],
            "peers": [{ "hid": "resil00001", "address": "198.51.100.1", "policy": "p", "interface": "wan" }]
        }"#,
        Mode::Server,
        false,
    );
    let srv_cfg = srv_cfg_opt.unwrap();
    let (cli_cfg_opt, _) = config::validate_str(
        r#"{
            "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
            "policy": [{ "tag": "p", "incoming": { "protocol": ["udp", "tcp", "tls", "quic"] } }],
            "peers": [{ "hid": "resil00001", "address": "203.0.113.1", "policy": "p", "interface": "wan",
                        "forwards": [{ "bind": "127.0.0.1:9000", "redirect": "127.0.0.1:9000", "protocol": "udp" }] }]
        }"#,
        Mode::Client,
        false,
    );
    let cli_cfg = cli_cfg_opt.unwrap();

    let sig = ProbeSignature::from_secret("resilience-secret-0123456789abcdef").unwrap();
    let cli_pool = Arc::new(ProbePool::parse_str("198.51.100.1-198.51.100.8", "c").unwrap());
    let srv_pool = Arc::new(ProbePool::parse_str("203.0.113.1-203.0.113.8", "s").unwrap());

    let mut srv = ProbeManager::new(
        Mode::Server,
        DIR_S2C,
        ProbeConfig {
            file_path: "s".into(),
            pool: Arc::clone(&srv_pool),
            signature: sig.clone(),
        },
    );

    // 1. Flood 10,000 malformed / forged / adversarial probe payloads -> 0 panics, 0 replies!
    let mut now = Instant::now();
    let mut state_rng: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    let hdr = TunnelHeader {
        hid: *b"resil00001",
        redirect_ip: [0; 4],
        redirect_port: 0,
        direction: DIR_C2S,
        msg_type: MsgType::ProbeReq,
        crypto_suite: CipherSuite::None,
        session_id: 0,
        seq: 0,
        payload_len: 0,
    };
    let mut junk = [0u8; 128];
    for i in 0..10_000usize {
        state_rng ^= state_rng << 13;
        state_rng ^= state_rng >> 7;
        state_rng ^= state_rng << 17;
        let len = (state_rng as usize) % junk.len();
        for (j, b) in junk[..len].iter_mut().enumerate() {
            *b = ((state_rng >> ((j % 8) * 8)) as u8).wrapping_add(i as u8);
        }
        if len > 24 {
            junk[0] = 1; // valid version, bogus backup_count or bogus MAC
        }
        assert!(ProbeMessage::decode_verified(&junk[..len], &hdr, &sig).is_none());
        let out = srv.on_probe_rx(
            0,
            (i as u32) | 0x0A00_0001,
            &hdr,
            &junk[..len],
            &srv_cfg,
            now,
        );
        assert!(out.actions.is_empty());
    }
    // Server stayed strictly idle (forged probes never polluted peer state)
    assert!(srv.peer_snapshot(b"resil00001").is_none());

    // 2. Establish link, then simulate SERVER RESTART and CLIENT RESTART recovery
    let mut cli = ProbeManager::new(
        Mode::Client,
        DIR_C2S,
        ProbeConfig {
            file_path: "c".into(),
            pool: Arc::clone(&cli_pool),
            signature: sig.clone(),
        },
    );
    let c_allow: HashSet<u32> = [u32::from(Ipv4Addr::new(198, 51, 100, 4))]
        .into_iter()
        .collect();
    let s_allow: HashSet<u32> = [u32::from(Ipv4Addr::new(203, 0, 113, 5))]
        .into_iter()
        .collect();
    let deliver = |acts: Vec<ProbeTxAction>,
                   dir: u8,
                   allow: &HashSet<u32>,
                   rx: &mut ProbeManager,
                   cfg: &config::Config,
                   now: Instant|
     -> Vec<ProbeTxAction> {
        let mut out = Vec::new();
        for a in acts {
            if !allow.contains(&a.src_ip) {
                continue;
            }
            let h = TunnelHeader {
                hid: a.hid,
                redirect_ip: [0; 4],
                redirect_port: 0,
                direction: dir,
                msg_type: a.msg_type,
                crypto_suite: CipherSuite::None,
                session_id: 0,
                seq: 0,
                payload_len: a.payload.len() as u16,
            };
            out.extend(
                rx.on_probe_rx(0, a.src_ip, &h, &a.payload, cfg, now)
                    .actions,
            );
        }
        out
    };

    let hid = *b"resil00001";
    let pump = |cli: &mut ProbeManager, srv: &mut ProbeManager, now: &mut Instant, steps: usize| {
        for _ in 0..steps {
            let ca = cli.tick(&cli_cfg, *now);
            let sr = deliver(ca, DIR_C2S, &c_allow, srv, &srv_cfg, *now);
            let cr = deliver(sr, DIR_S2C, &s_allow, cli, &cli_cfg, *now);
            let _ = deliver(cr, DIR_C2S, &c_allow, srv, &srv_cfg, *now);
            let sa = srv.tick(&srv_cfg, *now);
            let cr2 = deliver(sa, DIR_S2C, &s_allow, cli, &cli_cfg, *now);
            let _ = deliver(cr2, DIR_C2S, &c_allow, srv, &srv_cfg, *now);
            if cli.is_established(&hid) && srv.is_established(&hid) {
                break;
            }
            *now += Duration::from_millis(60);
        }
    };

    pump(&mut cli, &mut srv, &mut now, 30);
    assert!(cli.is_established(&hid) && srv.is_established(&hid));

    // Simulate SERVER RESTART while client remains Established!
    let mut srv_restarted = ProbeManager::new(
        Mode::Server,
        DIR_S2C,
        ProbeConfig {
            file_path: "s".into(),
            pool: Arc::clone(&srv_pool),
            signature: sig.clone(),
        },
    );
    // Advance past keepalive threshold so client sends keepalive -> server recovers automatically!
    now += Duration::from_millis(1200);
    pump(&mut cli, &mut srv_restarted, &mut now, 40);
    assert!(
        srv_restarted.is_established(&hid),
        "restarted server failed to re-establish with established client"
    );

    // Simulate CLIENT RESTART while server remains Established!
    let mut cli_restarted = ProbeManager::new(
        Mode::Client,
        DIR_C2S,
        ProbeConfig {
            file_path: "c".into(),
            pool: Arc::clone(&cli_pool),
            signature: sig.clone(),
        },
    );
    pump(&mut cli_restarted, &mut srv_restarted, &mut now, 40);
    assert!(
        cli_restarted.is_established(&hid) && srv_restarted.is_established(&hid),
        "restarted client failed to re-establish with established server"
    );

    // Simulate HOT-RELOAD rotating out active IP -> cleanly re-enters Discovering
    let new_pool = Arc::new(ProbePool::parse_str("198.51.100.20-198.51.100.25", "c2").unwrap());
    cli_restarted.update_config(ProbeConfig {
        file_path: "c2".into(),
        pool: new_pool,
        signature: sig,
    });
    assert!(!cli_restarted.is_established(&hid));
    assert_eq!(cli_restarted.active_src_ip(&hid), None);
}
