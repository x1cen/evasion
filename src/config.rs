use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::error::{Error, Result};
use crate::{log_debug, log_info};

// ---- capacity constants ----
pub const MAX_SOURCE_BLOCKS: usize = 4096;
pub const MAX_SOURCE_PORTS: usize = 64;
pub const MAX_PROVIDERS: usize = 8;
pub const MAX_PEERS: usize = 4096;
pub const MAX_FORWARDERS_PER_PEER: usize = 16;
pub const MAX_FIREWALL_RULES: usize = 32;
pub const MAX_INTERFACES: usize = 16;
pub const HID_LEN: usize = 10;
pub const HID_HASH_SIZE: usize = 16384;
pub const DEFAULT_FRAGMENT_SIZE: u16 = 1400;
pub const HID_HLEN: usize = 16; // HID(10) + redirect_ip(4) + redirect_port(2)

// ---- mode ----
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Client,
    Server,
}

// ---- raw JSON shapes (serde) ----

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

/// Optimised JSON shape for the logger section:
/// ```json
/// "logger": {
///   "level":  "info",
///   "driver": "console",        // console | file | console+file
///   "file":   "/var/log/evasion.log",
///   "format": "text",           // text | json
///   "rotate": { "max_size_mb": 100, "keep": 5 },
///   "async":  true
/// }
/// ```
#[derive(Debug, Deserialize, Clone, Default)]
pub struct JsonLogger {
    pub level: Option<String>,
    pub driver: Option<String>,
    /// Output file path (only used when driver includes "file")
    pub file: Option<String>,
    /// "text" (default) or "json"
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

#[derive(Debug, Clone)]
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
        if self.subnets.is_empty() {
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
            tcp_seq_base: 0x12345678,
            tcp_ack_base: 0x87654321,
            icmp_type: 8,
            icmp_code: 0,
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
    /// Minimum level: trace/debug/info/warn/error
    pub level: String,
    /// Output target: console | file | console+file
    pub driver: String,
    /// File path (when driver includes "file")
    pub file_path: String,
    /// Output format: text | json
    pub format: String,
    /// Rotate file after this many bytes (0 = disabled)
    pub rotate_size_mb: u64,
    /// Number of rotated files to keep
    pub rotate_keep: u32,
    /// true = non-blocking ring-buffer writer thread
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
    pub hid_map: HashMap<String, usize>,
    pub policy: Vec<FirewallRule>,
    pub interfaces: Vec<Interface>,
    pub fastpath: FastpathSettings,
    pub logger: LoggerSettings,
}

impl Config {
    pub fn find_peer_by_hid(&self, hid: &str) -> Option<usize> {
        self.hid_map.get(hid).copied()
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

    // ---- policy ----
    let policy = j
        .policy
        .unwrap_or_default()
        .into_iter()
        .map(build_policy_rule)
        .collect::<Result<Vec<_>>>()?;

    // ---- peers ----
    let mut peers = Vec::new();
    let mut hid_map = HashMap::new();
    for jp in j.peers.unwrap_or_default() {
        let idx = peers.len();
        let peer = build_peer(jp, &policy, &interfaces)?;
        if hid_map.contains_key(&peer.hid) {
            return Err(Error::Config(format!("duplicate peer hid '{}'", peer.hid)));
        }
        hid_map.insert(peer.hid.clone(), idx);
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
    let token = j
        .token
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Error::Config("api.token must not be empty".into()))?;
    Ok(ApiEndpoint {
        address,
        port,
        token,
        enabled,
    })
}

fn build_interface(j: JsonInterface) -> Result<Interface> {
    let gw_mac = if let Some(ref s) = j.gateway_mac {
        parse_mac(s)?
    } else {
        [0u8; 6]
    };

    let outgoing_mac = detect_iface_mac(&j.outgoing).unwrap_or([0u8; 6]);
    let incoming_index = detect_iface_index(&j.incoming).unwrap_or(-1);
    let outgoing_index = detect_iface_index(&j.outgoing).unwrap_or(-1);

    Ok(Interface {
        tag: j.tag,
        incoming_name: j.incoming,
        outgoing_name: j.outgoing,
        outgoing_gateway_mac: gw_mac,
        fragment_size: j.fragment_size.unwrap_or(DEFAULT_FRAGMENT_SIZE),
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

#[allow(clippy::field_reassign_with_default)]
fn build_source_pool(j: JsonSourceConfig) -> Result<SourcePool> {
    let mut pool = SourcePool::default();

    pool.ip_strategy = parse_strategy(j.strategy.as_deref().or(j.ip_strategy.as_deref()));
    pool.port_strategy = parse_strategy(j.port_strategy.as_deref());

    pool.subnets = match j.subnets {
        Some(ref v) => {
            let mut cidrs = Vec::new();
            for s in v {
                if let Some(c) = parse_cidr(s) {
                    cidrs.push(c);
                }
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
                            if let Some(s) = v.as_str() {
                                if let Some(c) = parse_cidr(s) {
                                    pool.subnets.push(c);
                                }
                            }
                        }
                    } else if let Some(s) = value.as_str() {
                        if let Some(c) = parse_cidr(s) {
                            pool.subnets.push(c);
                        }
                    }
                }
                JsonProvider::File { value } => {
                    load_provider_file(&mut pool.subnets, &value)?;
                }
            }
        }
    }

    // Apply exclusion filters
    let exclude_private = j.exclude_private.unwrap_or(false);
    let exclude_reserved = j.exclude_reserved.unwrap_or(false);
    let exclude_multicast = j.exclude_multicast.unwrap_or(false);

    if exclude_private || exclude_reserved || exclude_multicast {
        pool.subnets.retain(|c| {
            if exclude_private && (ip_is_private(c.first_ip) || ip_is_private(c.last_ip)) {
                return false;
            }
            if exclude_reserved && (ip_is_reserved(c.first_ip) || ip_is_reserved(c.last_ip)) {
                return false;
            }
            if exclude_multicast && (ip_is_multicast(c.first_ip) || ip_is_multicast(c.last_ip)) {
                return false;
            }
            true
        });
    }

    // Sort subnets by first_ip for binary search / BPF ordering
    pool.subnets.sort_unstable_by_key(|c| c.first_ip);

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
        p.tcp_seq_base = parse_u32_value(&v).unwrap_or(0x12345678);
    }
    if let Some(v) = opts.tcp_ack_base {
        p.tcp_ack_base = parse_u32_value(&v).unwrap_or(0x87654321);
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

fn detect_iface_mac(name: &str) -> Option<[u8; 6]> {
    use std::ffi::CString;
    let cname = CString::new(name).ok()?;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return None;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let bytes = cname.as_bytes_with_nul();
        let len = bytes.len().min(libc::IFNAMSIZ);
        ifr.ifr_name[..len].copy_from_slice(std::slice::from_raw_parts(
            bytes.as_ptr() as *const libc::c_char,
            len,
        ));
        let r = libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut ifr as *mut _);
        libc::close(fd);
        if r < 0 {
            return None;
        }
        let sa_data = &ifr.ifr_ifru.ifru_hwaddr.sa_data;
        let mut mac = [0u8; 6];
        for (i, b) in sa_data[..6].iter().enumerate() {
            mac[i] = *b as u8;
        }
        Some(mac)
    }
}

fn detect_iface_index(name: &str) -> Option<i32> {
    use std::ffi::CString;
    let cname = CString::new(name).ok()?;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return None;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let bytes = cname.as_bytes_with_nul();
        let len = bytes.len().min(libc::IFNAMSIZ);
        ifr.ifr_name[..len].copy_from_slice(std::slice::from_raw_parts(
            bytes.as_ptr() as *const libc::c_char,
            len,
        ));
        let r = libc::ioctl(fd, libc::SIOCGIFINDEX as _, &mut ifr as *mut _);
        libc::close(fd);
        if r < 0 {
            return None;
        }
        Some(ifr.ifr_ifru.ifru_ifindex)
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
    let p = std::path::Path::new(path);
    if p.is_absolute() || path.contains("..") {
        return Err(Error::Config(format!(
            "provider file path must be relative and within working dir: '{}'",
            path
        )));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("cannot open provider file '{}': {}", path, e)))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(c) = parse_cidr(trimmed) {
            subnets.push(c);
        }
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
        return Some(n as u32);
    }
    if let Some(s) = v.as_str() {
        return u32::from_str_radix(s.trim_start_matches("0x"), 16)
            .or_else(|_| s.parse::<u32>())
            .ok();
    }
    None
}

fn ip_is_private(h: u32) -> bool {
    (h & 0xFF00_0000) == 0x0A00_0000
        || (h & 0xFFF0_0000) == 0xAC10_0000
        || (h & 0xFFFF_0000) == 0xC0A8_0000
}

fn ip_is_reserved(h: u32) -> bool {
    (h & 0xFF00_0000) == 0x0000_0000
        || (h & 0xFF00_0000) == 0x7F00_0000
        || (h & 0xFFFF_0000) == 0xA9FE_0000
        || (h & 0xFFFE_0000) == 0xC612_0000
        || (h & 0xF000_0000) == 0xF000_0000
}

fn ip_is_multicast(h: u32) -> bool {
    (h & 0xF000_0000) == 0xE000_0000
}

fn random_ephemeral_port() -> u16 {
    1024 + (random_u32() % (65535 - 1024 + 1)) as u16
}

pub fn random_u32() -> u32 {
    use std::cell::Cell;
    thread_local! {
        static STATE: Cell<u64> = const { Cell::new(0) };
    }
    STATE.with(|s| {
        let mut x = s.get();
        if x == 0 {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            x = ns.wrapping_mul(0x9E3779B97F4A7C15)
                ^ (std::process::id() as u64).wrapping_mul(0xBF58476D1CE4E5B9)
                // SAFETY: pthread_self() is always safe to call from any thread.
                ^ (unsafe { libc::pthread_self() } as u64).wrapping_mul(0x6C62272E07BB0142);
            if x == 0 {
                x = 0xDEAD_BEEF_CAFE_BABE;
            }
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        s.set(x);
        (x.wrapping_mul(0x2545F4914F6CDD1D) >> 32) as u32
    })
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
            "peer[{}]: hid={} address={} rule={} forwards={}",
            i,
            peer.hid,
            peer.address,
            peer.rule_tag,
            peer.forwards.len()
        );
    }
}
