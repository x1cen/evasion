use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::crypto::CipherSuite;
use crate::error::{Error, Result};
pub use crate::packet::HID_HLEN;
use crate::rng::random_u32;

// ---- capacity constants ----
#[allow(dead_code)]
pub const MAX_SOURCE_BLOCKS: usize = 4096;
#[allow(dead_code)]
pub const MAX_SOURCE_PORTS: usize = 64;
#[allow(dead_code)]
pub const MAX_PROVIDERS: usize = 8;
#[allow(dead_code)]
pub const MAX_PEERS: usize = 4096;
#[allow(dead_code)]
pub const MAX_FORWARDERS_PER_PEER: usize = 16;
#[allow(dead_code)]
pub const MAX_FIREWALL_RULES: usize = 32;
#[allow(dead_code)]
pub const MAX_INTERFACES: usize = 16;
pub const HID_LEN: usize = 10;
#[allow(dead_code)]
pub const HID_HASH_SIZE: usize = 16384;
pub const DEFAULT_FRAGMENT_SIZE: u16 = 1400;

const MAX_PROVIDER_FILE_BYTES: u64 = 16 * 1024 * 1024;

// ---- mode ----
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Client,
    Server,
}

// ---- raw JSON shapes (serde) ----

#[allow(dead_code)]
#[derive(Debug, Deserialize, Clone)]
pub struct JsonEndpoint {
    pub address: String,
    pub port: Option<u16>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonProtocolOptions {
    // Common IPv4 & padding options
    pub ttl: Option<serde_json::Value>,
    pub dscp: Option<serde_json::Value>,
    pub tos: Option<serde_json::Value>,
    pub df: Option<bool>,
    pub ip_id: Option<String>,
    pub pad_min: Option<u16>,
    pub pad_max: Option<u16>,

    // UDP options
    pub udp_checksum: Option<bool>,

    // TCP options
    pub flags: Option<String>,
    pub seq: Option<String>,
    pub tcp_seq: Option<String>,
    pub tcp_seq_base: Option<serde_json::Value>,
    pub tcp_ack_base: Option<serde_json::Value>,
    #[serde(alias = "tcp_window")]
    pub window: Option<serde_json::Value>,
    pub tcp_mss: Option<u16>,
    pub tcp_wscale: Option<u8>,
    pub tcp_sack: Option<bool>,
    pub tcp_timestamps: Option<bool>,

    // ICMP options
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub icmp_id: Option<serde_json::Value>,
    pub icmp_seq: Option<String>,

    // GRE options
    pub gre_proto: Option<serde_json::Value>,
    pub gre_key: Option<serde_json::Value>,
    pub gre_seq: Option<bool>,

    // IPIP options
    pub inner_src: Option<String>,
    pub inner_dst: Option<String>,
    pub inner_ttl: Option<u8>,

    // ESP options
    pub esp_spi: Option<serde_json::Value>,
    pub esp_seq: Option<String>,

    // TLS record options
    pub tls_record_type: Option<u8>,
    pub tls_version: Option<serde_json::Value>,

    // QUIC short-header options
    pub quic_dcid: Option<String>,
    pub quic_dcid_len: Option<u8>,
    pub quic_spin: Option<bool>,

    // DNS EDNS0 options
    pub dns_domain: Option<String>,
    pub dns_qtype: Option<u16>,
    pub dns_mode: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonProtocol {
    pub name: Option<String>,
    pub mode: Option<String>,
    pub options: Option<JsonProtocolOptions>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonEncryption {
    pub enabled: Option<bool>,
    pub cipher: Option<String>,
    pub ciphers: Option<Vec<String>>,
    pub rekey_interval_secs: Option<u64>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum JsonProvider {
    Static { value: serde_json::Value },
    File { value: String },
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonSourceConfig {
    pub providers: Option<Vec<JsonProvider>>,
    pub subnets: Option<Vec<String>>,
    pub ports: Option<JsonPortSpec>,
    pub strategy: Option<String>,
    pub ip_strategy: Option<String>,
    pub port_strategy: Option<String>,
    pub deduplicate: Option<bool>,
    pub exclude_private: Option<bool>,
    pub exclude_reserved: Option<bool>,
    pub exclude_multicast: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum JsonPortSpec {
    List(Vec<u16>),
    Range {
        src: Option<Vec<u16>>,
        dst: Option<Vec<u16>>,
    },
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonFirewallSide {
    pub source: Option<JsonSourceConfig>,
    pub protocol: Option<JsonProtocol>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonFirewallRule {
    pub tag: String,
    pub outgoing: Option<JsonFirewallSide>,
    pub incoming: Option<JsonFirewallSide>,
    pub encryption: Option<JsonEncryption>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonForwarder {
    pub bind: String,
    pub redirect: String,
    pub protocol: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonPeer {
    pub hid: String,
    pub address: String,
    #[serde(alias = "rule")]
    pub policy: Option<String>,
    pub interface: Option<String>,
    pub forwards: Option<Vec<JsonForwarder>>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonInterface {
    pub tag: String,
    pub incoming: String,
    pub outgoing: String,
    pub gateway_mac: Option<String>,
    pub fragment_size: Option<u16>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonFastpath {
    pub mode: Option<String>,
    pub zero_copy: Option<bool>,
    pub busy_poll: Option<bool>,
    pub queues: Option<u32>,
}

/// Rotation sub-object inside "logger"
#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonLoggerRotate {
    pub max_size_mb: Option<u64>,
    pub keep: Option<u32>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonLogger {
    pub level: Option<String>,
    pub driver: Option<String>,
    pub file: Option<String>,
    pub format: Option<String>,
    pub rotate: Option<JsonLoggerRotate>,
    pub r#async: Option<bool>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonApi {
    pub address: Option<String>,
    pub port: Option<u16>,
    pub token: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonConfig {
    pub api: Option<JsonApi>,
    pub peers: Option<Vec<JsonPeer>>,
    pub policy: Option<Vec<JsonFirewallRule>>,
    pub interfaces: Option<Vec<JsonInterface>>,
    pub fastpath: Option<JsonFastpath>,
    pub logger: Option<JsonLogger>,
}

// ---- resolved config structs ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectStrategy {
    RoundRobin,
    Random,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpSeqMode {
    Fixed,
    Random,
    Sequential,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    pub first_ip: u32,
    pub last_ip: u32,
    pub host_count: u32,
}

#[derive(Debug)]
pub struct SourcePool {
    pub subnets: Vec<Cidr>,
    pub prefix_sum: Vec<u64>,
    pub total_hosts: u32,
    pub src_ports: Vec<u16>,
    pub dst_ports: Vec<u16>,
    pub ip_strategy: SelectStrategy,
    pub port_strategy: SelectStrategy,
    pub rr_ip_index: AtomicU32,
    pub rr_port_index: AtomicU32,
}

impl Default for SourcePool {
    fn default() -> Self {
        Self {
            subnets: Vec::new(),
            prefix_sum: Vec::new(),
            total_hosts: 0,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            ip_strategy: SelectStrategy::RoundRobin,
            port_strategy: SelectStrategy::RoundRobin,
            rr_ip_index: AtomicU32::new(0),
            rr_port_index: AtomicU32::new(0),
        }
    }
}

impl SourcePool {
    pub fn next_src_ip(&self) -> u32 {
        if self.subnets.is_empty() || self.total_hosts == 0 {
            return 0;
        }
        match self.ip_strategy {
            SelectStrategy::RoundRobin => {
                let idx = self.rr_ip_index.fetch_add(1, Ordering::Relaxed) as u64
                    % self.total_hosts as u64;
                self.ip_at_offset(idx)
            }
            SelectStrategy::Random => {
                let off = random_u32() as u64 % self.total_hosts as u64;
                self.ip_at_offset(off)
            }
        }
    }

    fn ip_at_offset(&self, offset: u64) -> u32 {
        let pos = self.prefix_sum.partition_point(|&s| s <= offset);
        if self.subnets.is_empty() {
            return 0;
        }
        let block = pos.min(self.subnets.len() - 1);
        let base = if block == 0 {
            0
        } else {
            self.prefix_sum[block - 1]
        };
        self.subnets[block].first_ip + (offset - base) as u32
    }

    pub fn next_src_port(&self) -> u16 {
        if self.src_ports.is_empty() {
            return random_ephemeral_port();
        }
        match self.port_strategy {
            SelectStrategy::RoundRobin => {
                let idx = self.rr_port_index.fetch_add(1, Ordering::Relaxed) as usize
                    % self.src_ports.len();
                self.src_ports[idx]
            }
            SelectStrategy::Random => self.src_ports[random_u32() as usize % self.src_ports.len()],
        }
    }

    pub fn next_dst_port(&self, default_port: u16) -> u16 {
        if self.dst_ports.is_empty() {
            return default_port;
        }
        match self.port_strategy {
            SelectStrategy::RoundRobin => {
                let idx = self.rr_port_index.fetch_add(1, Ordering::Relaxed) as usize
                    % self.dst_ports.len();
                self.dst_ports[idx]
            }
            SelectStrategy::Random => self.dst_ports[random_u32() as usize % self.dst_ports.len()],
        }
    }

    #[allow(dead_code)]
    pub fn matches(&self, src_ip_be: u32, src_port: u16) -> bool {
        self.matches_host(ipv4_be_to_host(src_ip_be), src_port)
    }

    pub fn matches_host(&self, src_ip_host: u32, src_port: u16) -> bool {
        let ip_ok = if self.subnets.is_empty() {
            true
        } else {
            self.subnets
                .iter()
                .any(|s| src_ip_host >= s.first_ip && src_ip_host <= s.last_ip)
        };
        if !ip_ok {
            return false;
        }
        if self.src_ports.is_empty() {
            true
        } else {
            self.src_ports.contains(&src_port)
        }
    }
}

impl Clone for SourcePool {
    fn clone(&self) -> Self {
        Self {
            subnets: self.subnets.clone(),
            prefix_sum: self.prefix_sum.clone(),
            total_hosts: self.total_hosts,
            src_ports: self.src_ports.clone(),
            dst_ports: self.dst_ports.clone(),
            ip_strategy: self.ip_strategy,
            port_strategy: self.port_strategy,
            rr_ip_index: AtomicU32::new(self.rr_ip_index.load(Ordering::Relaxed)),
            rr_port_index: AtomicU32::new(self.rr_port_index.load(Ordering::Relaxed)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EncryptionConfig {
    pub enabled: bool,
    pub ciphers: Vec<CipherSuite>,
    pub rekey_interval_secs: u64,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ciphers: Vec::new(),
            rekey_interval_secs: 3600,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Protocol {
    pub mode: String,

    // Common IPv4 & padding options
    pub ttl_min: u8,
    pub ttl_max: u8,
    pub dscp_tos: u8,
    pub dont_fragment: bool,
    pub ip_id_random: bool,
    pub pad_min: u16,
    pub pad_max: u16,

    // UDP options
    pub udp_checksum: bool,

    // TCP options
    pub flags: String,
    pub tcp_seq_mode: TcpSeqMode,
    pub tcp_seq_base: u32,
    pub tcp_ack_base: u32,
    pub tcp_win_min: u16,
    pub tcp_win_max: u16,
    pub tcp_mss: Option<u16>,
    pub tcp_wscale: Option<u8>,
    pub tcp_sack: bool,
    pub tcp_timestamps: bool,

    // ICMP options
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// Fixed ICMP identifier, or `None` for random per packet.
    pub icmp_id: Option<u16>,
    pub icmp_seq_mode: TcpSeqMode,

    // GRE options
    pub gre_proto: u16,
    pub gre_key: Option<u32>,
    pub gre_seq: bool,

    // IPIP options (host-order IPv4; `None` falls back to outer src/dst)
    pub inner_src: Option<u32>,
    pub inner_dst: Option<u32>,
    pub inner_ttl: u8,

    // ESP options (`None` for random SPI per packet)
    pub esp_spi: Option<u32>,
    pub esp_seq_random: bool,

    // TLS record options
    pub tls_record_type: u8,
    pub tls_version: u16,

    // QUIC short-header options
    pub quic_dcid: Option<Vec<u8>>,
    pub quic_dcid_len: usize,
    pub quic_spin: bool,

    // DNS EDNS0 options
    pub dns_domain: String,
    pub dns_qtype: u16,
    pub dns_is_response: bool,
}

impl Default for Protocol {
    fn default() -> Self {
        Self {
            mode: "udp".into(),
            ttl_min: 64,
            ttl_max: 64,
            dscp_tos: 0,
            dont_fragment: false,
            ip_id_random: false,
            pad_min: 0,
            pad_max: 0,
            udp_checksum: true,
            flags: String::new(),
            tcp_seq_mode: TcpSeqMode::Fixed,
            tcp_seq_base: 0x1234_5678,
            tcp_ack_base: 0x8765_4321,
            tcp_win_min: 8192,
            tcp_win_max: 8192,
            tcp_mss: None,
            tcp_wscale: None,
            tcp_sack: false,
            tcp_timestamps: false,
            icmp_type: 8,
            icmp_code: 0,
            icmp_id: Some(1),
            icmp_seq_mode: TcpSeqMode::Sequential,
            gre_proto: 0x0800,
            gre_key: None,
            gre_seq: false,
            inner_src: None,
            inner_dst: None,
            inner_ttl: 64,
            esp_spi: Some(0x0102_0304),
            esp_seq_random: false,
            tls_record_type: 0x17,
            tls_version: 0x0303,
            quic_dcid: None,
            quic_dcid_len: 8,
            quic_spin: false,
            dns_domain: "cdn.example.com".into(),
            dns_qtype: 16,
            dns_is_response: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub tag: String,
    pub outgoing_pool: SourcePool,
    pub outgoing_proto: Protocol,
    pub incoming_pool: SourcePool,
    pub incoming_proto: Protocol,
    pub encryption: EncryptionConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardProtocol {
    #[default]
    Udp,
    Tcp,
    Both,
}

impl ForwardProtocol {
    pub fn allows_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }

    pub fn allows_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Both => "both",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
    pub addr_be: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarder {
    pub bind: Endpoint,
    pub redirect: Endpoint,
    pub protocol: ForwardProtocol,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub hid: String,
    pub address: String,
    pub addr_be: u32,
    pub policy_tag: String,
    pub interface_tag: String,
    pub policy_index: i32,
    pub interface_index: i32,
    pub forwards: Vec<Forwarder>,
}

#[derive(Debug, Clone)]
pub struct Interface {
    pub tag: String,
    pub incoming_name: String,
    pub outgoing_name: String,
    pub outgoing_gateway_mac: [u8; 6],
    pub fragment_size: u16,
    pub incoming_index: i32,
    pub outgoing_index: i32,
    pub incoming_mac: [u8; 6],
    pub outgoing_mac: [u8; 6],
    /// Primary IPv4 address of `outgoing` NIC in host byte order (`0` if unassigned).
    pub outgoing_ip: u32,
}

#[derive(Debug, Clone, Default)]
pub struct FastpathSettings {
    pub mode: String,
    pub zero_copy: bool,
    pub busy_poll: bool,
    pub queues: u32,
}

#[derive(Debug, Clone)]
pub struct LoggerSettings {
    pub level: String,
    pub driver: String,
    pub file_path: String,
    pub format: String,
    pub rotate_size_mb: u64,
    pub rotate_keep: u32,
    pub r#async: bool,
}

impl Default for LoggerSettings {
    fn default() -> Self {
        Self {
            level: "info".into(),
            driver: "console".into(),
            file_path: String::new(),
            format: "text".into(),
            rotate_size_mb: 0,
            rotate_keep: 5,
            r#async: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApiEndpoint {
    pub address: String,
    pub port: u16,
    pub token: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    pub config_path: String,
    pub api: ApiEndpoint,
    pub peers: Vec<Peer>,
    pub hid_map: HashMap<[u8; HID_LEN], usize>,
    pub policy: Vec<FirewallRule>,
    pub interfaces: Vec<Interface>,
    pub fastpath: FastpathSettings,
    pub logger: LoggerSettings,
}

#[allow(dead_code)]
impl Config {
    pub fn find_peer_by_hid(&self, hid: &str) -> Option<usize> {
        let key: [u8; HID_LEN] = hid.as_bytes().try_into().ok()?;
        self.hid_map.get(&key).copied()
    }

    pub fn find_policy(&self, tag: &str) -> Option<usize> {
        self.policy.iter().position(|r| r.tag == tag)
    }

    pub fn find_interface(&self, tag: &str) -> Option<usize> {
        self.interfaces.iter().position(|i| i.tag == tag)
    }
}

// ---- loader ----

pub fn load(path: &Path, mode: Mode) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("cannot read '{}': {}", path.display(), e)))?;
    let json: JsonConfig = serde_json::from_str(&text)
        .map_err(|e| Error::Config(format!("JSON parse error: {}", e)))?;
    build_config(json, mode, path)
}

fn build_config(j: JsonConfig, mode: Mode, path: &Path) -> Result<Config> {
    // ---- api ----
    let api = build_api(j.api.unwrap_or_default())?;

    // ---- interfaces ----
    let interfaces = j
        .interfaces
        .unwrap_or_default()
        .into_iter()
        .map(build_interface)
        .collect::<Result<Vec<_>>>()?;
    if interfaces.is_empty() {
        return Err(Error::Config(
            "at least one interface must be configured".into(),
        ));
    }

    // ---- policy ----
    let policy = j
        .policy
        .unwrap_or_default()
        .into_iter()
        .map(build_policy_rule)
        .collect::<Result<Vec<_>>>()?;

    // ---- peers ----
    let mut peers = Vec::new();
    let mut hid_map: HashMap<[u8; HID_LEN], usize> = HashMap::new();
    for jp in j.peers.unwrap_or_default() {
        let idx = peers.len();
        let peer = build_peer(jp, &policy, &interfaces)?;
        if mode == Mode::Server && !peer.forwards.is_empty() {
            log_warn!(
                "config: server peer {}... defines {} forward(s); forwards belong in client config and are ignored on server",
                &peer.hid[..peer.hid.len().min(4)],
                peer.forwards.len()
            );
        }
        let hid_key: [u8; HID_LEN] = peer
            .hid
            .as_bytes()
            .try_into()
            .expect("peer.hid validated to HID_LEN");
        if hid_map.contains_key(&hid_key) {
            return Err(Error::Config(format!("duplicate peer hid '{}'", peer.hid)));
        }
        hid_map.insert(hid_key, idx);
        peers.push(peer);
    }

    // ---- fastpath ----
    let fastpath = build_fastpath(j.fastpath.unwrap_or_default());

    // ---- logger ----
    let logger = build_logger(j.logger.unwrap_or_default());

    Ok(Config {
        mode,
        config_path: path.to_string_lossy().into_owned(),
        api,
        peers,
        hid_map,
        policy,
        interfaces,
        fastpath,
        logger,
    })
}

fn build_api(j: JsonApi) -> Result<ApiEndpoint> {
    let enabled = j.enabled.unwrap_or(j.address.is_some());
    let address = j.address.unwrap_or_else(|| "127.0.0.1".into());
    let port = j.port.unwrap_or(9090);
    let token = if enabled {
        j.token
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Error::Config("api.token must not be empty".into()))?
    } else {
        j.token.unwrap_or_default()
    };
    Ok(ApiEndpoint {
        address,
        port,
        token,
        enabled,
    })
}

fn build_interface(j: JsonInterface) -> Result<Interface> {
    if j.incoming.is_empty() || j.incoming.len() >= libc::IFNAMSIZ {
        return Err(Error::Config(format!(
            "interface '{}' has invalid incoming name '{}'",
            j.tag, j.incoming
        )));
    }
    if j.outgoing.is_empty() || j.outgoing.len() >= libc::IFNAMSIZ {
        return Err(Error::Config(format!(
            "interface '{}' has invalid outgoing name '{}'",
            j.tag, j.outgoing
        )));
    }

    let fragment_size = j.fragment_size.unwrap_or(DEFAULT_FRAGMENT_SIZE);
    let min_frag = (crate::packet::ETH_HLEN + crate::packet::IP_HLEN + 8) as u16;
    if fragment_size < min_frag {
        return Err(Error::Config(format!(
            "interface '{}' fragment_size {} must be at least {}",
            j.tag, fragment_size, min_frag
        )));
    }

    let gw_mac = if let Some(ref s) = j.gateway_mac {
        parse_mac(s)?
    } else {
        [0u8; 6]
    };

    let incoming_index = detect_iface_index(&j.incoming).ok_or_else(|| {
        Error::Config(format!(
            "interface '{}' incoming NIC '{}' not found",
            j.tag, j.incoming
        ))
    })?;
    let outgoing_index = detect_iface_index(&j.outgoing).ok_or_else(|| {
        Error::Config(format!(
            "interface '{}' outgoing NIC '{}' not found",
            j.tag, j.outgoing
        ))
    })?;
    let incoming_mac = detect_iface_mac(&j.incoming).unwrap_or([0u8; 6]);
    let outgoing_mac = detect_iface_mac(&j.outgoing).unwrap_or([0u8; 6]);
    let outgoing_ip = detect_iface_ipv4(&j.outgoing).unwrap_or(0);

    Ok(Interface {
        tag: j.tag,
        incoming_name: j.incoming,
        outgoing_name: j.outgoing,
        outgoing_gateway_mac: gw_mac,
        fragment_size,
        incoming_index,
        outgoing_index,
        incoming_mac,
        outgoing_mac,
        outgoing_ip,
    })
}

fn build_policy_rule(j: JsonFirewallRule) -> Result<FirewallRule> {
    let (out_pool, out_proto) = if let Some(out) = j.outgoing {
        (
            build_source_pool(out.source.unwrap_or_default())?,
            build_protocol(out.protocol, false)?,
        )
    } else {
        (SourcePool::default(), Protocol::default())
    };

    let (in_pool, in_proto) = if let Some(inc) = j.incoming {
        (
            build_source_pool(inc.source.unwrap_or_default())?,
            build_protocol(inc.protocol, true)?,
        )
    } else {
        (SourcePool::default(), Protocol::default())
    };

    let encryption = build_encryption(j.encryption)?;

    Ok(FirewallRule {
        tag: j.tag,
        outgoing_pool: out_pool,
        outgoing_proto: out_proto,
        incoming_pool: in_pool,
        incoming_proto: in_proto,
        encryption,
    })
}

const PRIVATE_RANGES: &[(u32, u32)] = &[
    (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8
    (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12
    (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16
];

const RESERVED_RANGES: &[(u32, u32)] = &[
    (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
    (0x6440_0000, 0x647F_FFFF), // 100.64.0.0/10 (CGNAT)
    (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8
    (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16
    (0xC612_0000, 0xC613_FFFF), // 198.18.0.0/15
    (0xF000_0000, 0xFFFF_FFFF), // 240.0.0.0/4
];

const MULTICAST_RANGES: &[(u32, u32)] = &[
    (0xE000_0000, 0xEFFF_FFFF), // 224.0.0.0/4
];

fn cidr_overlaps_any(c: &Cidr, ranges: &[(u32, u32)]) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| c.first_ip <= end && c.last_ip >= start)
}

#[allow(clippy::field_reassign_with_default)]
fn build_source_pool(j: JsonSourceConfig) -> Result<SourcePool> {
    let mut pool = SourcePool::default();

    // Specific `ip_strategy` takes precedence over generic `strategy`.
    pool.ip_strategy = parse_strategy(j.ip_strategy.as_deref().or(j.strategy.as_deref()));
    pool.port_strategy = parse_strategy(j.port_strategy.as_deref());

    pool.subnets = match j.subnets {
        Some(ref v) => {
            let mut cidrs = Vec::with_capacity(v.len());
            for s in v {
                let c =
                    parse_cidr(s).ok_or_else(|| Error::Config(format!("invalid CIDR '{}'", s)))?;
                cidrs.push(c);
            }
            cidrs
        }
        None => Vec::new(),
    };

    if let Some(providers) = j.providers {
        for prov in providers {
            match prov {
                JsonProvider::Static { value } => {
                    if let Some(arr) = value.as_array() {
                        for v in arr {
                            let s = v.as_str().ok_or_else(|| {
                                Error::Config("static provider entries must be strings".into())
                            })?;
                            let c = parse_cidr(s)
                                .ok_or_else(|| Error::Config(format!("invalid CIDR '{}'", s)))?;
                            pool.subnets.push(c);
                        }
                    } else if let Some(s) = value.as_str() {
                        let c = parse_cidr(s)
                            .ok_or_else(|| Error::Config(format!("invalid CIDR '{}'", s)))?;
                        pool.subnets.push(c);
                    }
                }
                JsonProvider::File { value } => {
                    load_provider_file(&mut pool.subnets, &value)?;
                }
            }
        }
    }

    // Apply interval-overlap exclusion filters
    let exclude_private = j.exclude_private.unwrap_or(false);
    let exclude_reserved = j.exclude_reserved.unwrap_or(false);
    let exclude_multicast = j.exclude_multicast.unwrap_or(false);

    if exclude_private || exclude_reserved || exclude_multicast {
        pool.subnets.retain(|c| {
            if exclude_private && cidr_overlaps_any(c, PRIVATE_RANGES) {
                return false;
            }
            if exclude_reserved && cidr_overlaps_any(c, RESERVED_RANGES) {
                return false;
            }
            if exclude_multicast && cidr_overlaps_any(c, MULTICAST_RANGES) {
                return false;
            }
            true
        });
    }

    // Sort subnets by first_ip for binary search / BPF ordering
    pool.subnets.sort_unstable_by_key(|c| c.first_ip);

    // Deduplicate / merge overlapping or adjacent ranges when requested
    if j.deduplicate.unwrap_or(false) && pool.subnets.len() > 1 {
        let mut merged: Vec<Cidr> = Vec::with_capacity(pool.subnets.len());
        for cur in pool.subnets.drain(..) {
            if let Some(last) = merged.last_mut() {
                if cur.first_ip <= last.last_ip.saturating_add(1) {
                    if cur.last_ip > last.last_ip {
                        last.last_ip = cur.last_ip;
                    }
                    last.host_count = (last.last_ip - last.first_ip).saturating_add(1);
                    continue;
                }
            }
            merged.push(cur);
        }
        pool.subnets = merged;
    }

    // Build prefix sum
    let mut sum = 0u64;
    pool.prefix_sum = pool
        .subnets
        .iter()
        .map(|c| {
            sum += c.host_count as u64;
            sum
        })
        .collect();
    pool.total_hosts = sum.min(u32::MAX as u64) as u32;

    // Ports
    if let Some(ref ps) = j.ports {
        match ps {
            JsonPortSpec::List(v) => pool.src_ports = v.clone(),
            JsonPortSpec::Range { src, dst } => {
                if let Some(s) = src {
                    pool.src_ports = s.clone();
                }
                if let Some(d) = dst {
                    pool.dst_ports = d.clone();
                }
            }
        }
    }

    Ok(pool)
}

fn build_encryption(j: Option<JsonEncryption>) -> Result<EncryptionConfig> {
    let Some(j) = j else {
        return Ok(EncryptionConfig::default());
    };

    let mut parsed_ciphers: Vec<CipherSuite> = Vec::new();
    if let Some(ref list) = j.ciphers {
        for name in list {
            let suite = CipherSuite::parse(name).ok_or_else(|| {
                Error::Config(format!(
                    "encryption: unknown cipher '{}' (supported: none, chacha20-poly1305, aes-128-gcm, ascon-128a, chacha20)",
                    name
                ))
            })?;
            if suite != CipherSuite::None && !parsed_ciphers.contains(&suite) {
                parsed_ciphers.push(suite);
            }
        }
    }
    if let Some(ref single) = j.cipher {
        let suite = CipherSuite::parse(single).ok_or_else(|| {
            Error::Config(format!(
                "encryption: unknown cipher '{}' (supported: none, chacha20-poly1305, aes-128-gcm, ascon-128a, chacha20)",
                single
            ))
        })?;
        if suite != CipherSuite::None && !parsed_ciphers.contains(&suite) {
            parsed_ciphers.insert(0, suite);
        }
    }

    let explicit_none = j
        .cipher
        .as_deref()
        .and_then(CipherSuite::parse)
        .is_some_and(|c| c == CipherSuite::None)
        && parsed_ciphers.is_empty();

    let enabled = match j.enabled {
        Some(false) => false,
        Some(true) => {
            if explicit_none {
                return Err(Error::Config(
                    "encryption.enabled is true but cipher is 'none'".into(),
                ));
            }
            true
        }
        None => !parsed_ciphers.is_empty(),
    };

    let ciphers = if enabled {
        if parsed_ciphers.is_empty() {
            CipherSuite::default_negotiation_list()
        } else {
            parsed_ciphers
        }
    } else {
        Vec::new()
    };

    let rekey_interval_secs = j.rekey_interval_secs.unwrap_or(3600);
    if enabled && rekey_interval_secs < 10 {
        return Err(Error::Config(
            "encryption.rekey_interval_secs must be at least 10".into(),
        ));
    }

    Ok(EncryptionConfig {
        enabled,
        ciphers,
        rekey_interval_secs,
    })
}

fn parse_range_u8(v: &serde_json::Value, default_rand: (u8, u8)) -> Result<(u8, u8)> {
    if let Some(n) = v.as_u64() {
        let val =
            u8::try_from(n).map_err(|_| Error::Config(format!("u8 value {} out of range", n)))?;
        if val == 0 {
            return Err(Error::Config("TTL must be between 1 and 255".into()));
        }
        return Ok((val, val));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim().to_ascii_lowercase();
        if t == "random" {
            return Ok(default_rand);
        }
        if let Some((a, b)) = t.split_once('-') {
            let lo: u8 = a
                .trim()
                .parse()
                .map_err(|_| Error::Config(format!("invalid range '{}'", s)))?;
            let hi: u8 = b
                .trim()
                .parse()
                .map_err(|_| Error::Config(format!("invalid range '{}'", s)))?;
            if lo == 0 || lo > hi {
                return Err(Error::Config(format!("invalid TTL range '{}'", s)));
            }
            return Ok((lo, hi));
        }
        let val: u8 = t
            .parse()
            .map_err(|_| Error::Config(format!("invalid TTL '{}'", s)))?;
        if val == 0 {
            return Err(Error::Config("TTL must be between 1 and 255".into()));
        }
        return Ok((val, val));
    }
    Err(Error::Config(format!("invalid TTL value '{}'", v)))
}

fn parse_range_u16(v: &serde_json::Value, default_rand: (u16, u16)) -> Result<(u16, u16)> {
    if let Some(n) = v.as_u64() {
        let val =
            u16::try_from(n).map_err(|_| Error::Config(format!("u16 value {} out of range", n)))?;
        return Ok((val, val));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim().to_ascii_lowercase();
        if t == "random" {
            return Ok(default_rand);
        }
        if let Some((a, b)) = t.split_once('-') {
            let lo: u16 = a
                .trim()
                .parse()
                .map_err(|_| Error::Config(format!("invalid range '{}'", s)))?;
            let hi: u16 = b
                .trim()
                .parse()
                .map_err(|_| Error::Config(format!("invalid range '{}'", s)))?;
            if lo > hi {
                return Err(Error::Config(format!("invalid range '{}'", s)));
            }
            return Ok((lo, hi));
        }
        if let Some(n) = parse_u32_value(v).and_then(|x| u16::try_from(x).ok()) {
            return Ok((n, n));
        }
    }
    Err(Error::Config(format!("invalid u16/range value '{}'", v)))
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim())
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err(Error::Config(format!("invalid hex byte string '{}'", s)));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let b = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|_| Error::Config(format!("invalid hex byte string '{}'", s)))?;
        out.push(b);
    }
    Ok(out)
}

fn parse_tls_version(v: &serde_json::Value) -> Result<u16> {
    if let Some(s) = v.as_str() {
        match s.trim().to_ascii_lowercase().as_str() {
            "1.0" | "tls1.0" => return Ok(0x0301),
            "1.1" | "tls1.1" => return Ok(0x0302),
            "1.2" | "tls1.2" | "1.3" | "tls1.3" => return Ok(0x0303),
            _ => {}
        }
    }
    let val = parse_u32_value(v)
        .and_then(|x| u16::try_from(x).ok())
        .ok_or_else(|| Error::Config(format!("invalid tls_version '{}'", v)))?;
    if (val >> 8) != 0x03 {
        return Err(Error::Config(format!(
            "tls_version 0x{:04x} must have major byte 0x03",
            val
        )));
    }
    Ok(val)
}

fn build_protocol(j: Option<JsonProtocol>, is_incoming: bool) -> Result<Protocol> {
    let mut p = Protocol::default();
    if is_incoming {
        p.mode = "any".into();
    }
    let Some(j) = j else {
        return Ok(p);
    };

    if let Some(name) = j.name.or(j.mode) {
        let mode = name.trim().to_ascii_lowercase();
        let valid = matches!(
            mode.as_str(),
            "udp" | "tcp" | "icmp" | "gre" | "ipip" | "esp" | "tls" | "quic" | "dns"
        ) || (is_incoming && (mode.is_empty() || mode == "any"));
        if !valid {
            return Err(Error::Config(format!(
                "unsupported protocol '{}' (supported: udp, tcp, icmp, gre, ipip, esp, tls, quic, dns{})",
                name,
                if is_incoming { ", any" } else { "" }
            )));
        }
        p.mode = mode;
    }

    let opts = j.options.unwrap_or_default();

    // Common IPv4 & padding options
    if let Some(ref v) = opts.ttl {
        let (lo, hi) = parse_range_u8(v, (48, 128))?;
        p.ttl_min = lo;
        p.ttl_max = hi;
    }
    if let Some(ref v) = opts.dscp.or(opts.tos) {
        let val = parse_u32_value(v)
            .and_then(|x| u8::try_from(x).ok())
            .ok_or_else(|| Error::Config(format!("invalid dscp/tos '{}'", v)))?;
        p.dscp_tos = val;
    }
    if let Some(df) = opts.df {
        p.dont_fragment = df;
    }
    if let Some(ref id_mode) = opts.ip_id {
        p.ip_id_random = id_mode.trim().eq_ignore_ascii_case("random");
    }
    if let Some(min_p) = opts.pad_min {
        p.pad_min = min_p;
    }
    if let Some(max_p) = opts.pad_max {
        p.pad_max = max_p;
    } else if opts.pad_min.is_some() {
        p.pad_max = p.pad_min;
    }
    if p.pad_min > p.pad_max || p.pad_max > 256 {
        return Err(Error::Config(format!(
            "invalid padding bounds pad_min={} pad_max={} (must satisfy 0 <= pad_min <= pad_max <= 256)",
            p.pad_min, p.pad_max
        )));
    }

    // UDP options
    if let Some(csum) = opts.udp_checksum {
        p.udp_checksum = csum;
    }

    // TCP options
    if let Some(f) = opts.flags {
        p.flags = f;
    }
    let seq_str = opts.seq.or(opts.tcp_seq);
    if let Some(ref s) = seq_str {
        p.tcp_seq_mode = match s.trim().to_ascii_lowercase().as_str() {
            "random" => TcpSeqMode::Random,
            "sequential" => TcpSeqMode::Sequential,
            _ => TcpSeqMode::Fixed,
        };
    }
    if let Some(v) = opts.tcp_seq_base {
        p.tcp_seq_base = parse_u32_value(&v).unwrap_or(0x1234_5678);
    }
    if let Some(v) = opts.tcp_ack_base {
        p.tcp_ack_base = parse_u32_value(&v).unwrap_or(0x8765_4321);
    }
    if let Some(ref v) = opts.window {
        let (lo, hi) = parse_range_u16(v, (16384, 65535))?;
        p.tcp_win_min = lo;
        p.tcp_win_max = hi;
    }
    p.tcp_mss = opts.tcp_mss;
    p.tcp_wscale = opts.tcp_wscale.map(|w| w.min(14));
    p.tcp_sack = opts.tcp_sack.unwrap_or(false);
    p.tcp_timestamps = opts.tcp_timestamps.unwrap_or(false);

    // ICMP options
    if let Some(t) = opts.icmp_type {
        p.icmp_type = t;
    }
    if let Some(c) = opts.icmp_code {
        p.icmp_code = c;
    }
    if let Some(ref v) = opts.icmp_id {
        if v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("random"))
        {
            p.icmp_id = None;
        } else {
            let id = parse_u32_value(v)
                .and_then(|x| u16::try_from(x).ok())
                .ok_or_else(|| Error::Config(format!("invalid icmp_id '{}'", v)))?;
            p.icmp_id = Some(id);
        }
    }
    if let Some(ref s) = opts.icmp_seq {
        p.icmp_seq_mode = match s.trim().to_ascii_lowercase().as_str() {
            "random" => TcpSeqMode::Random,
            "fixed" => TcpSeqMode::Fixed,
            _ => TcpSeqMode::Sequential,
        };
    }

    // GRE options
    if let Some(ref v) = opts.gre_proto {
        p.gre_proto = parse_u32_value(v)
            .and_then(|x| u16::try_from(x).ok())
            .ok_or_else(|| Error::Config(format!("invalid gre_proto '{}'", v)))?;
    }
    if let Some(ref v) = opts.gre_key {
        p.gre_key = Some(
            parse_u32_value(v).ok_or_else(|| Error::Config(format!("invalid gre_key '{}'", v)))?,
        );
    }
    if let Some(seq) = opts.gre_seq {
        p.gre_seq = seq;
    }

    // IPIP options
    if let Some(ref s) = opts.inner_src {
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| Error::Config(format!("invalid inner_src IPv4 '{}'", s)))?;
        p.inner_src = Some(u32::from(ip));
    }
    if let Some(ref s) = opts.inner_dst {
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| Error::Config(format!("invalid inner_dst IPv4 '{}'", s)))?;
        p.inner_dst = Some(u32::from(ip));
    }
    if let Some(t) = opts.inner_ttl {
        p.inner_ttl = t.max(1);
    }

    // ESP options
    if let Some(ref v) = opts.esp_spi {
        if v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("random"))
        {
            p.esp_spi = None;
        } else {
            let spi = parse_u32_value(v)
                .ok_or_else(|| Error::Config(format!("invalid esp_spi '{}'", v)))?;
            p.esp_spi = Some(spi);
        }
    }
    if let Some(ref s) = opts.esp_seq {
        p.esp_seq_random = s.trim().eq_ignore_ascii_case("random");
    }

    // TLS record options
    if let Some(rt) = opts.tls_record_type {
        if !(0x14..=0x17).contains(&rt) {
            return Err(Error::Config(format!(
                "invalid tls_record_type {} (expected 20..=23 / 0x14..=0x17)",
                rt
            )));
        }
        p.tls_record_type = rt;
    }
    if let Some(ref v) = opts.tls_version {
        p.tls_version = parse_tls_version(v)?;
    }

    // QUIC short-header options
    if let Some(ref hex) = opts.quic_dcid {
        let bytes = parse_hex_bytes(hex)?;
        if !(4..=20).contains(&bytes.len()) {
            return Err(Error::Config(format!(
                "quic_dcid length {} must be between 4 and 20 bytes",
                bytes.len()
            )));
        }
        p.quic_dcid_len = bytes.len();
        p.quic_dcid = Some(bytes);
    } else if let Some(len) = opts.quic_dcid_len {
        if !(4..=20).contains(&len) {
            return Err(Error::Config(format!(
                "quic_dcid_len {} must be between 4 and 20",
                len
            )));
        }
        p.quic_dcid_len = len as usize;
    }
    if let Some(spin) = opts.quic_spin {
        p.quic_spin = spin;
    }

    // DNS EDNS0 options
    if let Some(ref dom) = opts.dns_domain {
        let trimmed = dom.trim();
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err(Error::Config(format!("invalid dns_domain '{}'", dom)));
        }
        p.dns_domain = trimmed.to_owned();
    }
    if let Some(qt) = opts.dns_qtype {
        p.dns_qtype = qt;
    }
    if let Some(ref m) = opts.dns_mode {
        p.dns_is_response = m.trim().eq_ignore_ascii_case("response");
    }

    Ok(p)
}

fn build_peer(j: JsonPeer, policy: &[FirewallRule], interfaces: &[Interface]) -> Result<Peer> {
    if j.hid.len() != HID_LEN {
        return Err(Error::Config(format!(
            "peer hid '{}' must be exactly {} bytes",
            j.hid, HID_LEN
        )));
    }
    if !j.hid.is_ascii() {
        return Err(Error::Config(format!(
            "peer hid '{}' must contain only ASCII characters",
            j.hid
        )));
    }

    let addr_be = parse_ipv4_be(&j.address)
        .ok_or_else(|| Error::Config(format!("invalid peer address '{}'", j.address)))?;

    let policy_tag = j.policy.clone().unwrap_or_default();
    let interface_tag = j.interface.clone().unwrap_or_default();
    let policy_index = if policy_tag.is_empty() {
        -1
    } else {
        policy
            .iter()
            .position(|r| r.tag == policy_tag)
            .map(|i| i as i32)
            .ok_or_else(|| {
                Error::Config(format!("peer references unknown policy '{}'", policy_tag))
            })?
    };
    let interface_index = if interface_tag.is_empty() {
        -1
    } else {
        interfaces
            .iter()
            .position(|i| i.tag == interface_tag)
            .map(|i| i as i32)
            .ok_or_else(|| {
                Error::Config(format!(
                    "peer references unknown interface '{}'",
                    interface_tag
                ))
            })?
    };

    let mut forwards = Vec::new();
    for jf in j.forwards.unwrap_or_default() {
        forwards.push(build_forwarder(jf)?);
    }

    Ok(Peer {
        hid: j.hid,
        address: j.address,
        addr_be,
        policy_tag,
        interface_tag,
        policy_index,
        interface_index,
        forwards,
    })
}

fn parse_forward_protocol(raw: Option<&str>) -> Result<ForwardProtocol> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("udp") => Ok(ForwardProtocol::Udp),
        Some("tcp") => Ok(ForwardProtocol::Tcp),
        Some("both") => Ok(ForwardProtocol::Both),
        Some(other) => Err(Error::Config(format!(
            "forwarder.protocol '{}' must be 'udp', 'tcp', or 'both'",
            other
        ))),
    }
}

fn build_forwarder(j: JsonForwarder) -> Result<Forwarder> {
    let bind = parse_host_port(&j.bind, "forwarder.bind")?;
    let redirect = parse_host_port(&j.redirect, "forwarder.redirect")?;
    if redirect.port == 0 {
        return Err(Error::Config(
            "forwarder.redirect port must be between 1 and 65535".into(),
        ));
    }
    let protocol = parse_forward_protocol(j.protocol.as_deref())?;
    Ok(Forwarder {
        bind,
        redirect,
        protocol,
    })
}

fn build_fastpath(j: JsonFastpath) -> FastpathSettings {
    FastpathSettings {
        mode: j.mode.unwrap_or_else(|| "auto".into()),
        zero_copy: j.zero_copy.unwrap_or(false),
        busy_poll: j.busy_poll.unwrap_or(false),
        queues: j.queues.unwrap_or(1),
    }
}

fn build_logger(j: JsonLogger) -> LoggerSettings {
    let (rotate_size_mb, rotate_keep) = if let Some(rot) = j.rotate {
        (rot.max_size_mb.unwrap_or(0), rot.keep.unwrap_or(5))
    } else {
        (0, 5)
    };
    LoggerSettings {
        level: j.level.unwrap_or_else(|| "info".into()),
        driver: j.driver.unwrap_or_else(|| "console".into()),
        file_path: j.file.unwrap_or_default(),
        format: j.format.unwrap_or_else(|| "text".into()),
        rotate_size_mb,
        rotate_keep,
        r#async: j.r#async.unwrap_or(true),
    }
}

// ---- helpers ----

fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(Error::Config(format!("invalid MAC '{}'", s)));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] =
            u8::from_str_radix(p, 16).map_err(|_| Error::Config(format!("invalid MAC '{}'", s)))?;
    }
    Ok(mac)
}

fn ioctl_ifreq(name: &str, request: libc::c_ulong) -> Option<libc::ifreq> {
    use std::ffi::CString;
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return None;
    }
    let cname = CString::new(name).ok()?;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return None;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let bytes = cname.as_bytes_with_nul();
        let len = bytes.len();
        ifr.ifr_name[..len].copy_from_slice(std::slice::from_raw_parts(
            bytes.as_ptr() as *const libc::c_char,
            len,
        ));
        let r = libc::ioctl(fd, request as _, &mut ifr as *mut _);
        libc::close(fd);
        if r < 0 {
            return None;
        }
        Some(ifr)
    }
}

fn detect_iface_mac(name: &str) -> Option<[u8; 6]> {
    let ifr = ioctl_ifreq(name, libc::SIOCGIFHWADDR as _)?;
    unsafe {
        let sa_data = &ifr.ifr_ifru.ifru_hwaddr.sa_data;
        let mut mac = [0u8; 6];
        for (i, b) in sa_data[..6].iter().enumerate() {
            mac[i] = *b as u8;
        }
        Some(mac)
    }
}

fn detect_iface_index(name: &str) -> Option<i32> {
    let ifr = ioctl_ifreq(name, libc::SIOCGIFINDEX as _)?;
    Some(unsafe { ifr.ifr_ifru.ifru_ifindex })
}

fn detect_iface_ipv4(name: &str) -> Option<u32> {
    let ifr = ioctl_ifreq(name, libc::SIOCGIFADDR as _)?;
    unsafe {
        let sa: libc::sockaddr = ifr.ifr_ifru.ifru_addr;
        if sa.sa_family != libc::AF_INET as libc::sa_family_t {
            return None;
        }
        let mut sin: libc::sockaddr_in = std::mem::zeroed();
        std::ptr::copy_nonoverlapping(
            &sa as *const libc::sockaddr as *const u8,
            &mut sin as *mut libc::sockaddr_in as *mut u8,
            std::mem::size_of::<libc::sockaddr>().min(std::mem::size_of::<libc::sockaddr_in>()),
        );
        Some(u32::from_be(sin.sin_addr.s_addr))
    }
}

pub fn parse_host_port(s: &str, what: &str) -> Result<Endpoint> {
    let colon = s
        .rfind(':')
        .ok_or_else(|| Error::Config(format!("{}: '{}' missing ':port'", what, s)))?;
    let host = &s[..colon];
    let port_str = &s[colon + 1..];
    let port = port_str
        .parse::<u16>()
        .map_err(|_| Error::Config(format!("{}: port '{}' out of range", what, port_str)))?;
    let addr_be = parse_ipv4_be(host)
        .ok_or_else(|| Error::Config(format!("{}: '{}' not a valid IPv4 address", what, host)))?;
    Ok(Endpoint {
        address: host.to_owned(),
        port,
        addr_be,
    })
}

fn parse_ipv4_be(s: &str) -> Option<u32> {
    s.parse::<Ipv4Addr>().ok().map(|a| u32::from(a).to_be())
}

/// Convert a network-byte-order IPv4 `u32` (as produced by `parse_ipv4_be`)
/// into its 4 wire-order octets `[a, b, c, d]`.
#[inline]
pub fn ipv4_be_to_bytes(addr_be: u32) -> [u8; 4] {
    addr_be.to_ne_bytes()
}

/// Convert a network-byte-order IPv4 `u32` (as produced by `parse_ipv4_be`)
/// into a host-byte-order `u32` matching `u32::from(Ipv4Addr)`.
#[inline]
pub fn ipv4_be_to_host(addr_be: u32) -> u32 {
    u32::from_be_bytes(ipv4_be_to_bytes(addr_be))
}

fn parse_cidr(s: &str) -> Option<Cidr> {
    let (ip_str, prefix) = if let Some(slash) = s.find('/') {
        let ip = &s[..slash];
        let pf: u32 = s[slash + 1..].parse().ok()?;
        (ip, pf)
    } else {
        (s, 32)
    };

    if prefix > 32 {
        return None;
    }

    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let base = u32::from(ip);
    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let network = base & mask;
    let broadcast = network | !mask;

    let cidr = if prefix == 32 {
        Cidr {
            first_ip: base,
            last_ip: base,
            host_count: 1,
        }
    } else if prefix == 31 {
        Cidr {
            first_ip: network,
            last_ip: broadcast,
            host_count: 2,
        }
    } else {
        Cidr {
            first_ip: network + 1,
            last_ip: broadcast - 1,
            host_count: (broadcast - network).saturating_sub(1),
        }
    };

    Some(cidr)
}

fn load_provider_file(subnets: &mut Vec<Cidr>, path: &str) -> Result<()> {
    let cwd =
        std::env::current_dir().map_err(|e| Error::Config(format!("cannot resolve cwd: {}", e)))?;
    load_provider_file_in(subnets, &cwd, path)
}

fn load_provider_file_in(subnets: &mut Vec<Cidr>, base_dir: &Path, path: &str) -> Result<()> {
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(Error::Config(format!(
            "provider file path must be relative and within working dir: '{}'",
            path
        )));
    }
    let canon_base = base_dir
        .canonicalize()
        .map_err(|e| Error::Config(format!("cannot canonicalize base dir: {}", e)))?;
    let canon_path = base_dir
        .join(p)
        .canonicalize()
        .map_err(|e| Error::Config(format!("cannot open provider file '{}': {}", path, e)))?;
    if !canon_path.starts_with(&canon_base) {
        return Err(Error::Config(format!(
            "provider file '{}' resolves outside working directory",
            path
        )));
    }
    let meta = std::fs::metadata(&canon_path)
        .map_err(|e| Error::Config(format!("cannot stat provider file '{}': {}", path, e)))?;
    if !meta.is_file() {
        return Err(Error::Config(format!(
            "provider file '{}' is not a regular file",
            path
        )));
    }
    if meta.len() > MAX_PROVIDER_FILE_BYTES {
        return Err(Error::Config(format!(
            "provider file '{}' exceeds 16 MiB limit",
            path
        )));
    }

    let text = std::fs::read_to_string(&canon_path)
        .map_err(|e| Error::Config(format!("cannot read provider file '{}': {}", path, e)))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let c = parse_cidr(trimmed).ok_or_else(|| {
            Error::Config(format!(
                "invalid CIDR '{}' in provider file '{}'",
                trimmed, path
            ))
        })?;
        subnets.push(c);
    }
    Ok(())
}

fn parse_strategy(s: Option<&str>) -> SelectStrategy {
    match s {
        Some("random") => SelectStrategy::Random,
        _ => SelectStrategy::RoundRobin,
    }
}

fn parse_u32_value(v: &serde_json::Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok();
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u32::from_str_radix(hex, 16).ok();
        }
        return trimmed.parse::<u32>().ok();
    }
    None
}

fn random_ephemeral_port() -> u16 {
    1024 + (random_u32() % (65535 - 1024 + 1)) as u16
}

pub fn dump(cfg: &Config) {
    log_info!(
        "config loaded: mode={:?} peers={} policy_rules={} interfaces={}",
        cfg.mode,
        cfg.peers.len(),
        cfg.policy.len(),
        cfg.interfaces.len()
    );
    for (i, iface) in cfg.interfaces.iter().enumerate() {
        log_debug!(
            "interface[{}]: tag={} in={} out={} frag={}",
            i,
            iface.tag,
            iface.incoming_name,
            iface.outgoing_name,
            iface.fragment_size
        );
    }
    for (i, peer) in cfg.peers.iter().enumerate() {
        log_debug!(
            "peer[{}]: hid={}... address={} policy={} forwards={}",
            i,
            &peer.hid[..peer.hid.len().min(4)],
            peer.address,
            peer.policy_tag,
            peer.forwards.len()
        );
        for (j, fwd) in peer.forwards.iter().enumerate() {
            log_debug!(
                "  forward[{}]: {}:{} -> {}:{} proto={}",
                j,
                fwd.bind.address,
                fwd.bind.port,
                fwd.redirect.address,
                fwd.redirect.port,
                fwd.protocol.as_str()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_api_disabled_vs_enabled_token_rules() {
        let def = build_api(JsonApi::default()).unwrap();
        assert!(!def.enabled);
        assert!(def.token.is_empty());

        let disabled = build_api(JsonApi {
            enabled: Some(false),
            token: None,
            ..Default::default()
        })
        .unwrap();
        assert!(!disabled.enabled);

        assert!(build_api(JsonApi {
            enabled: Some(true),
            token: None,
            ..Default::default()
        })
        .is_err());

        assert!(build_api(JsonApi {
            enabled: Some(true),
            token: Some(String::new()),
            ..Default::default()
        })
        .is_err());

        let ok = build_api(JsonApi {
            enabled: Some(true),
            token: Some("test-secret".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(ok.enabled);
        assert_eq!(ok.token, "test-secret");
    }

    #[test]
    fn test_ipv4_be_to_bytes_preserves_wire_order() {
        let be = parse_ipv4_be("192.168.1.100").unwrap();
        assert_eq!(ipv4_be_to_bytes(be), [192, 168, 1, 100]);
        let be2 = parse_ipv4_be("10.0.0.2").unwrap();
        assert_eq!(ipv4_be_to_bytes(be2), [10, 0, 0, 2]);
    }

    #[test]
    fn test_parse_u32_value_decimal_vs_hex() {
        assert_eq!(parse_u32_value(&serde_json::json!("1000")), Some(1000));
        assert_eq!(parse_u32_value(&serde_json::json!("0x1000")), Some(4096));
        assert_eq!(parse_u32_value(&serde_json::json!("0Xff")), Some(255));
        assert_eq!(parse_u32_value(&serde_json::json!(42u64)), Some(42));
        assert_eq!(parse_u32_value(&serde_json::json!(u64::MAX)), None);
    }

    #[test]
    fn test_source_pool_invalid_cidr_exclusions_dedup_and_strategy() {
        assert!(build_source_pool(JsonSourceConfig {
            subnets: Some(vec!["not-a-cidr".into()]),
            ..Default::default()
        })
        .is_err());

        // Supernet 8.0.0.0/5 spans 10.0.0.0/8 (private) and must be excluded.
        let filtered = build_source_pool(JsonSourceConfig {
            subnets: Some(vec!["8.0.0.0/5".into(), "203.0.113.0/24".into()]),
            exclude_private: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(filtered.subnets.len(), 1);
        assert_eq!(
            filtered.subnets[0].first_ip,
            u32::from(Ipv4Addr::new(203, 0, 113, 1))
        );

        // Deduplicate merges overlapping ranges without double-counting total_hosts.
        let dedup = build_source_pool(JsonSourceConfig {
            subnets: Some(vec!["203.0.113.0/25".into(), "203.0.113.0/24".into()]),
            deduplicate: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(dedup.subnets.len(), 1);
        assert_eq!(dedup.total_hosts, 254);

        // ip_strategy overrides generic strategy.
        let strat = build_source_pool(JsonSourceConfig {
            strategy: Some("round_robin".into()),
            ip_strategy: Some("random".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(strat.ip_strategy, SelectStrategy::Random);
    }

    #[test]
    fn test_build_config_rejects_empty_interfaces_and_long_iface_name() {
        let j = JsonConfig {
            api: None,
            peers: None,
            policy: None,
            interfaces: Some(vec![]),
            fastpath: None,
            logger: None,
        };
        assert!(build_config(j, Mode::Server, Path::new("test.json")).is_err());
        assert!(detect_iface_index("a_very_long_nic_name").is_none());
    }

    #[test]
    fn test_load_provider_file_rejects_symlink_escape() {
        let root = std::env::temp_dir().join(format!("evasion_prov_test_{}", std::process::id()));
        let workdir = root.join("work");
        let outside = root.join("outside.txt");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(&outside, "203.0.113.0/24\n").unwrap();
        let link = workdir.join("escape.txt");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let mut subnets = Vec::new();
        assert!(load_provider_file_in(&mut subnets, &workdir, "escape.txt").is_err());

        let inside = workdir.join("ranges..txt");
        std::fs::write(&inside, "203.0.113.0/24\n").unwrap();
        assert!(load_provider_file_in(&mut subnets, &workdir, "ranges..txt").is_ok());
        assert_eq!(subnets.len(), 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_forward_protocol_default_valid_and_invalid() {
        let def = build_forwarder(JsonForwarder {
            bind: "0.0.0.0:9000".into(),
            redirect: "192.168.1.100:9000".into(),
            protocol: None,
        })
        .unwrap();
        assert_eq!(def.protocol, ForwardProtocol::Udp);
        assert!(def.protocol.allows_udp());
        assert!(!def.protocol.allows_tcp());

        let tcp = build_forwarder(JsonForwarder {
            bind: "0.0.0.0:8443".into(),
            redirect: "192.168.1.100:443".into(),
            protocol: Some("TCP".into()),
        })
        .unwrap();
        assert_eq!(tcp.protocol, ForwardProtocol::Tcp);
        assert!(!tcp.protocol.allows_udp());
        assert!(tcp.protocol.allows_tcp());

        let both = build_forwarder(JsonForwarder {
            bind: "0.0.0.0:5353".into(),
            redirect: "192.168.1.100:53".into(),
            protocol: Some("both".into()),
        })
        .unwrap();
        assert_eq!(both.protocol, ForwardProtocol::Both);
        assert!(both.protocol.allows_udp());
        assert!(both.protocol.allows_tcp());

        assert!(build_forwarder(JsonForwarder {
            bind: "0.0.0.0:9000".into(),
            redirect: "192.168.1.100:9000".into(),
            protocol: Some("sctp".into()),
        })
        .is_err());

        assert!(build_forwarder(JsonForwarder {
            bind: "0.0.0.0:9000".into(),
            redirect: "192.168.1.100:0".into(),
            protocol: Some("udp".into()),
        })
        .is_err());
    }

    #[test]
    fn test_peer_policy_field_and_legacy_rule_alias() {
        let p_new: JsonPeer = serde_json::from_str(
            r#"{ "hid": "servernode", "address": "10.0.0.2", "policy": "default" }"#,
        )
        .unwrap();
        assert_eq!(p_new.policy.as_deref(), Some("default"));

        let p_legacy: JsonPeer = serde_json::from_str(
            r#"{ "hid": "servernode", "address": "10.0.0.2", "rule": "strict" }"#,
        )
        .unwrap();
        assert_eq!(p_legacy.policy.as_deref(), Some("strict"));
    }

    #[test]
    fn test_ipv4_be_to_host_and_detect_lo_ipv4() {
        let be = parse_ipv4_be("192.168.1.100").unwrap();
        assert_eq!(
            ipv4_be_to_host(be),
            u32::from(Ipv4Addr::new(192, 168, 1, 100))
        );
        assert_eq!(
            detect_iface_ipv4("lo"),
            Some(u32::from(Ipv4Addr::new(127, 0, 0, 1)))
        );
    }

    #[test]
    fn test_encryption_config_disabled_by_default_and_validation() {
        let def = build_encryption(None).unwrap();
        assert!(!def.enabled);
        assert!(def.ciphers.is_empty());

        let disabled = build_encryption(Some(JsonEncryption {
            enabled: Some(false),
            cipher: Some("chacha20-poly1305".into()),
            ..Default::default()
        }))
        .unwrap();
        assert!(!disabled.enabled);

        let enabled_default = build_encryption(Some(JsonEncryption {
            enabled: Some(true),
            ..Default::default()
        }))
        .unwrap();
        assert!(enabled_default.enabled);
        assert_eq!(enabled_default.ciphers.len(), 4);

        let enabled_custom = build_encryption(Some(JsonEncryption {
            enabled: Some(true),
            ciphers: Some(vec!["ascon-128a".into(), "chacha20".into()]),
            rekey_interval_secs: Some(60),
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            enabled_custom.ciphers,
            vec![CipherSuite::Ascon128a, CipherSuite::ChaCha20]
        );
        assert_eq!(enabled_custom.rekey_interval_secs, 60);

        // Unknown cipher rejected
        assert!(build_encryption(Some(JsonEncryption {
            enabled: Some(true),
            cipher: Some("rc4".into()),
            ..Default::default()
        }))
        .is_err());

        // Too-short rekey interval rejected
        assert!(build_encryption(Some(JsonEncryption {
            enabled: Some(true),
            rekey_interval_secs: Some(5),
            ..Default::default()
        }))
        .is_err());
    }

    #[test]
    fn test_extended_protocols_and_header_options_parsing() {
        for name in [
            "udp", "tcp", "icmp", "gre", "ipip", "esp", "tls", "quic", "dns",
        ] {
            let p = build_protocol(
                Some(JsonProtocol {
                    name: Some(name.into()),
                    mode: None,
                    options: Some(JsonProtocolOptions {
                        ttl: Some(serde_json::json!("48-128")),
                        dscp: Some(serde_json::json!(46)),
                        df: Some(true),
                        ip_id: Some("random".into()),
                        pad_min: Some(4),
                        pad_max: Some(32),
                        window: Some(serde_json::json!("16384-65535")),
                        tcp_mss: Some(1460),
                        tcp_wscale: Some(7),
                        tcp_sack: Some(true),
                        tcp_timestamps: Some(true),
                        gre_key: Some(serde_json::json!("0x12345678")),
                        gre_seq: Some(true),
                        esp_spi: Some(serde_json::json!("0xdeadbeef")),
                        tls_version: Some(serde_json::json!("1.3")),
                        quic_dcid: Some("0102030405060708".into()),
                        dns_domain: Some("static.example.org".into()),
                        ..Default::default()
                    }),
                }),
                false,
            )
            .unwrap();
            assert_eq!(p.mode, name);
            assert_eq!((p.ttl_min, p.ttl_max), (48, 128));
            assert_eq!((p.tcp_win_min, p.tcp_win_max), (16384, 65535));
            assert_eq!(p.gre_key, Some(0x1234_5678));
            assert_eq!(p.esp_spi, Some(0xDEAD_BEEF));
            assert_eq!(p.tls_version, 0x0303);
            assert_eq!(p.quic_dcid_len, 8);
        }

        // Unknown protocol rejected
        assert!(build_protocol(
            Some(JsonProtocol {
                name: Some("sctp".into()),
                mode: None,
                options: None,
            }),
            false,
        )
        .is_err());
    }
}
