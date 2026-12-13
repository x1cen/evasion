use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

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
    pub flags: Option<String>,
    pub seq: Option<String>,
    pub tcp_seq: Option<String>,
    pub tcp_seq_base: Option<serde_json::Value>,
    pub tcp_ack_base: Option<serde_json::Value>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonProtocol {
    pub name: Option<String>,
    pub mode: Option<String>,
    pub options: Option<JsonProtocolOptions>,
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
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonForwarder {
    pub bind: String,
    pub redirect: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JsonPeer {
    pub hid: String,
    pub address: String,
    pub rule: Option<String>,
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

#[allow(dead_code)]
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

    pub fn matches(&self, src_ip_be: u32, src_port: u16) -> bool {
        let ip_ok = if self.subnets.is_empty() {
            true
        } else {
            let h = u32::from_be(src_ip_be);
            self.subnets
                .iter()
                .any(|s| h >= s.first_ip && h <= s.last_ip)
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
pub struct Protocol {
    pub mode: String,
    pub flags: String,
    pub tcp_seq_mode: TcpSeqMode,
    pub tcp_seq_base: u32,
    pub tcp_ack_base: u32,
    pub icmp_type: u8,
    pub icmp_code: u8,
}

impl Default for Protocol {
    fn default() -> Self {
        Self {
            mode: "udp".into(),
            flags: String::new(),
            tcp_seq_mode: TcpSeqMode::Fixed,
            tcp_seq_base: 0x1234_5678,
            tcp_ack_base: 0x8765_4321,
            icmp_type: 8,
            icmp_code: 0,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub tag: String,
    pub outgoing_pool: SourcePool,
    pub outgoing_proto: Protocol,
    pub incoming_pool: SourcePool,
    pub incoming_proto: Protocol,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
    pub addr_be: u32,
}

#[derive(Debug, Clone)]
pub struct Forwarder {
    pub bind: Endpoint,
    pub redirect: Endpoint,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub hid: String,
    pub address: String,
    pub addr_be: u32,
    pub rule_tag: String,
    pub interface_tag: String,
    pub rule_index: i32,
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
    pub outgoing_mac: [u8; 6],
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
    let outgoing_mac = detect_iface_mac(&j.outgoing).unwrap_or([0u8; 6]);

    Ok(Interface {
        tag: j.tag,
        incoming_name: j.incoming,
        outgoing_name: j.outgoing,
        outgoing_gateway_mac: gw_mac,
        fragment_size,
        incoming_index,
        outgoing_index,
        outgoing_mac,
    })
}

fn build_policy_rule(j: JsonFirewallRule) -> Result<FirewallRule> {
    let (out_pool, out_proto) = if let Some(out) = j.outgoing {
        (
            build_source_pool(out.source.unwrap_or_default())?,
            build_protocol(out.protocol),
        )
    } else {
        (SourcePool::default(), Protocol::default())
    };

    let (in_pool, in_proto) = if let Some(inc) = j.incoming {
        (
            build_source_pool(inc.source.unwrap_or_default())?,
            build_protocol(inc.protocol),
        )
    } else {
        (SourcePool::default(), Protocol::default())
    };

    Ok(FirewallRule {
        tag: j.tag,
        outgoing_pool: out_pool,
        outgoing_proto: out_proto,
        incoming_pool: in_pool,
        incoming_proto: in_proto,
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

fn build_protocol(j: Option<JsonProtocol>) -> Protocol {
    let mut p = Protocol::default();
    let j = match j {
        Some(v) => v,
        None => return p,
    };

    if let Some(name) = j.name.or(j.mode) {
        p.mode = name.to_lowercase();
    }

    let opts = j.options.unwrap_or_default();

    if let Some(f) = opts.flags {
        p.flags = f;
    }

    let seq_str = opts.seq.or(opts.tcp_seq);
    if let Some(ref s) = seq_str {
        p.tcp_seq_mode = match s.to_lowercase().as_str() {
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
    if let Some(t) = opts.icmp_type {
        p.icmp_type = t;
    }
    if let Some(c) = opts.icmp_code {
        p.icmp_code = c;
    }

    p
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

    let rule_tag = j.rule.clone().unwrap_or_default();
    let interface_tag = j.interface.clone().unwrap_or_default();
    let rule_index = if rule_tag.is_empty() {
        -1
    } else {
        policy
            .iter()
            .position(|r| r.tag == rule_tag)
            .map(|i| i as i32)
            .ok_or_else(|| {
                Error::Config(format!(
                    "peer references unknown policy rule '{}'",
                    rule_tag
                ))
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
        rule_tag,
        interface_tag,
        rule_index,
        interface_index,
        forwards,
    })
}

fn build_forwarder(j: JsonForwarder) -> Result<Forwarder> {
    let bind = parse_host_port(&j.bind, "forwarder.bind")?;
    let redirect = parse_host_port(&j.redirect, "forwarder.redirect")?;
    Ok(Forwarder { bind, redirect })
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

#[allow(dead_code)]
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
            "peer[{}]: hid={}... address={} rule={} forwards={}",
            i,
            &peer.hid[..peer.hid.len().min(4)],
            peer.address,
            peer.rule_tag,
            peer.forwards.len()
        );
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
}
