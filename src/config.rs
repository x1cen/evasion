use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::crypto::CipherSuite;
use crate::error::{Error, Result};
pub use crate::packet::HID_HLEN;
use crate::probe::ProbeConfig;
use crate::rng::random_u32;

// ---- capacity constants ----
pub const MAX_SOURCE_BLOCKS: usize = 4096;
pub const MAX_SOURCE_PORTS: usize = 64;
#[allow(dead_code)]
pub const MAX_PROVIDERS: usize = 8;
pub const MAX_PEERS: usize = 4096;
pub const MAX_FORWARDERS_PER_PEER: usize = 16;
pub const MAX_FIREWALL_RULES: usize = 32;
pub const MAX_INTERFACES: usize = 16;
pub const HID_LEN: usize = 10;
#[allow(dead_code)]
pub const HID_HASH_SIZE: usize = 16384;
pub const DEFAULT_FRAGMENT_SIZE: u16 = 1400;

const MAX_PROVIDER_FILE_BYTES: u64 = 16 * 1024 * 1024;
const PLACEHOLDER_API_TOKEN: &str = "CHANGE_ME_STRONG_SECRET_TOKEN";

// ---- mode ----
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Client,
    Server,
}

// ---- structured validation diagnostics ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub severity: IssueSeverity,
    pub path: String,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ValidationReport {
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn error(
        &mut self,
        path: impl Into<String>,
        message: impl Into<String>,
        hint: Option<&str>,
    ) {
        self.issues.push(ValidationIssue {
            severity: IssueSeverity::Error,
            path: path.into(),
            message: message.into(),
            hint: hint.map(ToOwned::to_owned),
        });
    }

    pub fn warn(
        &mut self,
        path: impl Into<String>,
        message: impl Into<String>,
        hint: Option<&str>,
    ) {
        self.issues.push(ValidationIssue {
            severity: IssueSeverity::Warning,
            path: path.into(),
            message: message.into(),
            hint: hint.map(ToOwned::to_owned),
        });
    }

    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Warning)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    pub fn errors(&self) -> impl Iterator<Item = &ValidationIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &ValidationIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Warning)
    }

    /// Multi-line human-readable report suitable for CLI output (`check-config`).
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        for issue in &self.issues {
            let tag = match issue.severity {
                IssueSeverity::Error => "ERROR",
                IssueSeverity::Warning => "WARN ",
            };
            if issue.path.is_empty() {
                out.push_str(&format!("  [{}] {}\n", tag, issue.message));
            } else {
                out.push_str(&format!("  [{}] {}: {}\n", tag, issue.path, issue.message));
            }
            if let Some(ref hint) = issue.hint {
                out.push_str(&format!("          hint: {}\n", hint));
            }
        }
        out
    }

    /// Compact summary of errors for `Error::Config`.
    pub fn format_errors_compact(&self) -> String {
        let errs: Vec<String> = self
            .errors()
            .map(|e| {
                let head = if e.path.is_empty() {
                    e.message.clone()
                } else {
                    format!("{}: {}", e.path, e.message)
                };
                match &e.hint {
                    Some(h) => format!("{} (hint: {})", head, h),
                    None => head,
                }
            })
            .collect();
        if errs.len() == 1 {
            errs.into_iter().next().unwrap_or_default()
        } else {
            format!(
                "{} validation errors:\n  - {}",
                errs.len(),
                errs.join("\n  - ")
            )
        }
    }
}

// ---- raw JSON shapes (serde, strict unknown-field rejection) ----

#[allow(dead_code)]
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonEndpoint {
    pub address: String,
    pub port: Option<u16>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct JsonProtocol {
    pub name: Option<String>,
    pub mode: Option<String>,
    pub options: Option<JsonProtocolOptions>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonEncryption {
    pub enabled: Option<bool>,
    pub cipher: Option<String>,
    pub ciphers: Option<Vec<String>>,
    pub rekey_interval_secs: Option<u64>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum JsonProvider {
    Static { value: serde_json::Value },
    File { value: String },
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonPortRange {
    pub src: Option<Vec<u16>>,
    pub dst: Option<Vec<u16>>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum JsonPortSpec {
    List(Vec<u16>),
    Range(JsonPortRange),
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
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
pub enum JsonProtocolName {
    Single(String),
    List(Vec<String>),
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonIncomingProtocolObj {
    pub name: Option<JsonProtocolName>,
    pub mode: Option<JsonProtocolName>,
    pub options: Option<JsonProtocolOptions>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum JsonIncomingProtocolEntry {
    Name(String),
    Obj(Box<JsonIncomingProtocolObj>),
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum JsonIncomingProtocolSpec {
    Single(JsonIncomingProtocolEntry),
    List(Vec<JsonIncomingProtocolEntry>),
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonFirewallSide {
    pub source: Option<JsonSourceConfig>,
    pub protocol: Option<JsonProtocol>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonIncomingSide {
    pub source: Option<JsonSourceConfig>,
    #[serde(alias = "protocols")]
    pub protocol: Option<JsonIncomingProtocolSpec>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonFirewallRule {
    #[serde(default)]
    pub _comment: Option<String>,
    pub tag: String,
    pub outgoing: Option<JsonFirewallSide>,
    pub incoming: Option<JsonIncomingSide>,
    pub encryption: Option<JsonEncryption>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonForwarder {
    #[serde(default)]
    pub _comment: Option<String>,
    pub bind: String,
    pub redirect: String,
    pub protocol: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonPeer {
    #[serde(default)]
    pub _comment: Option<String>,
    pub hid: String,
    pub address: String,
    #[serde(alias = "rule")]
    pub policy: Option<String>,
    pub interface: Option<String>,
    pub forwards: Option<Vec<JsonForwarder>>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct JsonInterface {
    #[serde(default)]
    pub _comment: Option<String>,
    pub tag: String,
    pub incoming: String,
    pub outgoing: String,
    pub gateway_mac: Option<String>,
    pub fragment_size: Option<u16>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonFastpath {
    pub mode: Option<String>,
    pub zero_copy: Option<bool>,
    pub busy_poll: Option<bool>,
    pub queues: Option<u32>,
}

/// Rotation sub-object inside "logger"
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonLoggerRotate {
    pub max_size_mb: Option<u64>,
    pub keep: Option<u32>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonLogger {
    pub level: Option<String>,
    pub driver: Option<String>,
    pub file: Option<String>,
    pub format: Option<String>,
    pub rotate: Option<JsonLoggerRotate>,
    pub r#async: Option<bool>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonApi {
    pub address: Option<String>,
    pub port: Option<u16>,
    pub token: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct JsonConfig {
    #[serde(default)]
    pub _comment: Option<String>,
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
    pub incoming_protos: Vec<Protocol>,
    pub encryption: EncryptionConfig,
}

impl FirewallRule {
    /// Human-readable summary of allowed incoming outer protocol(s) (`"udp"` or `"[udp,tls,quic]"`).
    pub fn incoming_modes_summary(&self) -> String {
        if self.incoming_protos.is_empty() {
            return "any".into();
        }
        if self.incoming_protos.len() == 1 {
            return self.incoming_protos[0].mode.clone();
        }
        let modes: Vec<&str> = self
            .incoming_protos
            .iter()
            .map(|p| p.mode.as_str())
            .collect();
        format!("[{}]", modes.join(","))
    }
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
    pub probe: Option<ProbeConfig>,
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

// ---- loader & validator ----

pub fn load(path: &Path, mode: Mode) -> Result<Config> {
    let (cfg_opt, report) = validate_file(path, mode, true);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    cfg_opt.ok_or_else(|| Error::Config("config validation failed".into()))
}

/// Read, parse, and thoroughly validate a JSON config file, returning ALL
/// discovered errors and warnings in `ValidationReport`.
///
/// When `check_system_ifaces` is `false` (`--offline`), local NIC probing via
/// `ioctl` is skipped so configs can be validated on a workstation or in CI.
pub fn validate_file(
    path: &Path,
    mode: Mode,
    check_system_ifaces: bool,
) -> (Option<Config>, ValidationReport) {
    let mut report = ValidationReport::default();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            report.error(
                "",
                format!("cannot read '{}': {}", path.display(), e),
                Some("check that the config file path exists and is readable"),
            );
            return (None, report);
        }
    };
    validate_str_with_path(&text, mode, path, check_system_ifaces)
}

/// Parse and validate a JSON config string, collecting all errors and warnings.
pub fn validate_str(
    text: &str,
    mode: Mode,
    check_system_ifaces: bool,
) -> (Option<Config>, ValidationReport) {
    validate_str_with_path(text, mode, Path::new("<memory>"), check_system_ifaces)
}

fn validate_str_with_path(
    text: &str,
    mode: Mode,
    path: &Path,
    check_system_ifaces: bool,
) -> (Option<Config>, ValidationReport) {
    let mut report = ValidationReport::default();
    let json: JsonConfig = match serde_json::from_str(text) {
        Ok(j) => j,
        Err(e) => {
            let msg = e.to_string();
            let hint = if msg.contains("unknown field") {
                Some("check for typos or misplaced keys (e.g. put outer ports under source.ports, not protocol.options)")
            } else {
                Some("ensure the file is valid JSON matching the evasion config schema")
            };
            report.error("", format!("JSON parse error: {}", msg), hint);
            return (None, report);
        }
    };
    let cfg = build_config_with_report(json, mode, path, check_system_ifaces, &mut report);
    if report.has_errors() {
        (None, report)
    } else {
        (cfg, report)
    }
}

#[cfg(test)]
fn build_config(j: JsonConfig, mode: Mode, path: &Path) -> Result<Config> {
    let mut report = ValidationReport::default();
    let cfg = build_config_with_report(j, mode, path, true, &mut report);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    cfg.ok_or_else(|| Error::Config("config validation failed".into()))
}

fn build_config_with_report(
    j: JsonConfig,
    mode: Mode,
    path: &Path,
    check_system_ifaces: bool,
    report: &mut ValidationReport,
) -> Option<Config> {
    // ---- api ----
    let api = validate_api(j.api.unwrap_or_default(), report);

    // ---- logger ----
    let logger = validate_logger(j.logger.unwrap_or_default(), report);

    // ---- fastpath ----
    let fastpath = validate_fastpath(j.fastpath.unwrap_or_default(), report);

    // ---- interfaces ----
    let raw_ifaces = j.interfaces.unwrap_or_default();
    if raw_ifaces.is_empty() {
        report.error(
            "interfaces",
            "at least one interface must be configured",
            Some("add an entry under interfaces[] with tag, incoming, outgoing, and gateway_mac"),
        );
    } else if raw_ifaces.len() > MAX_INTERFACES {
        report.error(
            "interfaces",
            format!(
                "too many interfaces ({}, maximum is {})",
                raw_ifaces.len(),
                MAX_INTERFACES
            ),
            None,
        );
    }

    let mut interfaces = Vec::with_capacity(raw_ifaces.len());
    let mut seen_iface_tags: HashSet<String> = HashSet::new();
    for (idx, ji) in raw_ifaces.into_iter().enumerate() {
        let p = format!("interfaces[{}]", idx);
        let iface = validate_interface(ji, &p, check_system_ifaces, report);
        if !iface.tag.is_empty() && !seen_iface_tags.insert(iface.tag.clone()) {
            report.error(
                format!("{}.tag", p),
                format!("duplicate interface tag '{}'", iface.tag),
                Some("every interface tag must be unique"),
            );
        }
        interfaces.push(iface);
    }

    // ---- policy ----
    let raw_policy = j.policy.unwrap_or_default();
    if raw_policy.len() > MAX_FIREWALL_RULES {
        report.error(
            "policy",
            format!(
                "too many policy rules ({}, maximum is {})",
                raw_policy.len(),
                MAX_FIREWALL_RULES
            ),
            None,
        );
    }

    let mut policy = Vec::with_capacity(raw_policy.len());
    let mut seen_policy_tags: HashSet<String> = HashSet::new();
    for (idx, jr) in raw_policy.into_iter().enumerate() {
        let p = format!("policy[{}]", idx);
        let rule = validate_policy_rule(jr, &p, mode, report);
        if !rule.tag.is_empty() && !seen_policy_tags.insert(rule.tag.clone()) {
            report.error(
                format!("{}.tag", p),
                format!("duplicate policy tag '{}'", rule.tag),
                Some("every policy rule tag must be unique"),
            );
        }
        policy.push(rule);
    }

    // ---- peers ----
    let raw_peers = j.peers.unwrap_or_default();
    if raw_peers.is_empty() {
        report.warn(
            "peers",
            "no peers configured; daemon will not forward any traffic",
            Some("add at least one peer with a matching 10-char hid and remote IPv4 address"),
        );
    } else if raw_peers.len() > MAX_PEERS {
        report.error(
            "peers",
            format!(
                "too many peers ({}, maximum is {})",
                raw_peers.len(),
                MAX_PEERS
            ),
            None,
        );
    }

    let mut peers = Vec::with_capacity(raw_peers.len());
    let mut hid_map: HashMap<[u8; HID_LEN], usize> = HashMap::new();
    let mut used_policies: HashSet<usize> = HashSet::new();
    let mut used_ifaces: HashSet<usize> = HashSet::new();
    let mut bound_forwards: Vec<(String, Ipv4Addr, u16, ForwardProtocol)> = Vec::new();
    let mut total_forwards = 0usize;

    for (idx, jp) in raw_peers.into_iter().enumerate() {
        let p = format!("peers[{}]", idx);
        if let Some(peer) = validate_peer(jp, &p, mode, &policy, &interfaces, report) {
            if peer.policy_index >= 0 {
                used_policies.insert(peer.policy_index as usize);
            }
            if peer.interface_index >= 0 {
                used_ifaces.insert(peer.interface_index as usize);
            } else if !interfaces.is_empty() {
                used_ifaces.insert(0);
            }
            total_forwards += peer.forwards.len();

            if mode == Mode::Client {
                for (fidx, fwd) in peer.forwards.iter().enumerate() {
                    let fpath = format!("{}.forwards[{}].bind", p, fidx);
                    let bind_ip = Ipv4Addr::from(ipv4_be_to_host(fwd.bind.addr_be));
                    if fwd.bind.port != 0 {
                        for (prev_path, prev_ip, prev_port, prev_proto) in &bound_forwards {
                            let ip_overlap = bind_ip == *prev_ip
                                || bind_ip.is_unspecified()
                                || prev_ip.is_unspecified();
                            let proto_overlap = (fwd.protocol.allows_udp()
                                && prev_proto.allows_udp())
                                || (fwd.protocol.allows_tcp() && prev_proto.allows_tcp());
                            if fwd.bind.port == *prev_port && ip_overlap && proto_overlap {
                                report.error(
                                    &fpath,
                                    format!(
                                        "bind address {}:{} ({}) conflicts with {} ({}:{}, {})",
                                        bind_ip,
                                        fwd.bind.port,
                                        fwd.protocol.as_str(),
                                        prev_path,
                                        prev_ip,
                                        prev_port,
                                        prev_proto.as_str()
                                    ),
                                    Some("use a distinct local bind port or non-overlapping bind IP/protocol"),
                                );
                            }
                        }
                        bound_forwards.push((fpath, bind_ip, fwd.bind.port, fwd.protocol));
                    }
                }
            }

            if let Ok(hid_key) = <[u8; HID_LEN]>::try_from(peer.hid.as_bytes()) {
                if let std::collections::hash_map::Entry::Vacant(e) = hid_map.entry(hid_key) {
                    e.insert(peers.len());
                } else {
                    report.error(
                        format!("{}.hid", p),
                        format!("duplicate peer hid '{}'", peer.hid),
                        Some("generate a unique 10-char HID per peer with 'evasion gen-hid'"),
                    );
                }
            }
            peers.push(peer);
        }
    }

    if mode == Mode::Client && !peers.is_empty() && total_forwards == 0 {
        report.warn(
            "peers",
            "client config has no forwards defined; no local UDP/TCP ports will be bound",
            Some("add entries under peers[].forwards with bind, redirect, and protocol (udp|tcp|both)"),
        );
    }

    // Warn on unused policy rules / interfaces (common typo or stale config indicator)
    if !peers.is_empty() {
        for (i, rule) in policy.iter().enumerate() {
            if !rule.tag.is_empty() && !used_policies.contains(&i) {
                report.warn(
                    format!("policy[{}]", i),
                    format!(
                        "policy '{}' is defined but not referenced by any peer",
                        rule.tag
                    ),
                    Some("reference it via peers[].policy or remove the unused rule"),
                );
            }
        }
        if interfaces.len() > 1 {
            for (i, iface) in interfaces.iter().enumerate() {
                if !used_ifaces.contains(&i) {
                    report.warn(
                        format!("interfaces[{}]", i),
                        format!(
                            "interface '{}' is defined but not referenced by any peer",
                            iface.tag
                        ),
                        None,
                    );
                }
            }
        }
    }

    if report.has_errors() {
        return None;
    }

    Some(Config {
        mode,
        config_path: path.to_string_lossy().into_owned(),
        api,
        peers,
        hid_map,
        policy,
        interfaces,
        fastpath,
        logger,
        probe: None,
    })
}

fn validate_api(j: JsonApi, report: &mut ValidationReport) -> ApiEndpoint {
    let enabled = j.enabled.unwrap_or(j.address.is_some());
    let address = j.address.unwrap_or_else(|| "127.0.0.1".into());
    let port = j.port.unwrap_or(9090);
    let token = j.token.unwrap_or_default();

    if enabled {
        match address.parse::<IpAddr>() {
            Ok(ip) => {
                if !ip.is_loopback() {
                    report.warn(
                        "api.address",
                        format!("management API is bound to non-loopback address '{}'", address),
                        Some("prefer '127.0.0.1' unless you intentionally firewall remote API access"),
                    );
                }
            }
            Err(_) => {
                report.error(
                    "api.address",
                    format!("invalid IP address '{}'", address),
                    Some("set api.address to an IP like '127.0.0.1' (without ':port')"),
                );
            }
        }
        if port == 0 {
            report.warn(
                "api.port",
                "api.port is 0 (OS will pick an ephemeral port)",
                Some("set an explicit port such as 8080 or 9090 for production use"),
            );
        }
        if token.is_empty() {
            report.error(
                "api.token",
                "api.token must not be empty when api.enabled is true",
                Some("set a strong random Bearer token (>= 16 characters)"),
            );
        } else {
            if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
                report.error(
                    "api.token",
                    "api.token must not contain whitespace or control characters",
                    Some("use URL-safe ASCII characters without spaces or newlines"),
                );
            }
            if token == PLACEHOLDER_API_TOKEN {
                report.warn(
                    "api.token",
                    "api.token is still set to the example placeholder value",
                    Some("replace it with a unique random secret before deploying"),
                );
            } else if token.len() < 16 {
                report.warn(
                    "api.token",
                    format!("api.token is short ({} chars)", token.len()),
                    Some("use at least 16 random characters for Bearer authentication"),
                );
            }
        }
    }

    ApiEndpoint {
        address,
        port,
        token,
        enabled,
    }
}

fn validate_logger(j: JsonLogger, report: &mut ValidationReport) -> LoggerSettings {
    let level = j.level.unwrap_or_else(|| "info".into());
    if crate::logger::Level::parse_strict(&level).is_none() {
        report.error(
            "logger.level",
            format!("invalid log level '{}'", level),
            Some("use one of: trace, debug, info, warn, error, fatal"),
        );
    }

    let driver = j.driver.unwrap_or_else(|| "console".into());
    let driver_lc = driver.trim().to_ascii_lowercase();
    let uses_file = match driver_lc.as_str() {
        "console" => false,
        "file" | "console+file" | "file+console" => true,
        _ => {
            report.error(
                "logger.driver",
                format!("invalid log driver '{}'", driver),
                Some("use one of: console, file, console+file"),
            );
            false
        }
    };

    let file_path = j.file.unwrap_or_default();
    if uses_file && file_path.trim().is_empty() {
        report.error(
            "logger.file",
            format!("logger.file is required when logger.driver is '{}'", driver),
            Some("set logger.file to a writable log file path (e.g. '/var/log/evasion.log')"),
        );
    }

    let format = j.format.unwrap_or_else(|| "text".into());
    if !matches!(format.trim().to_ascii_lowercase().as_str(), "text" | "json") {
        report.error(
            "logger.format",
            format!("invalid log format '{}'", format),
            Some("use 'text' or 'json'"),
        );
    }

    let (rotate_size_mb, rotate_keep) = if let Some(rot) = j.rotate {
        let size = rot.max_size_mb.unwrap_or(0);
        let keep = rot.keep.unwrap_or(5);
        if size > 0 && keep == 0 {
            report.warn(
                "logger.rotate.keep",
                "rotate.keep is 0 while rotate.max_size_mb > 0",
                Some("set rotate.keep >= 1 to retain rotated log files"),
            );
        }
        (size, keep)
    } else {
        (0, 5)
    };

    LoggerSettings {
        level,
        driver,
        file_path,
        format,
        rotate_size_mb,
        rotate_keep,
        r#async: j.r#async.unwrap_or(true),
    }
}

fn validate_fastpath(j: JsonFastpath, report: &mut ValidationReport) -> FastpathSettings {
    let mode = j.mode.unwrap_or_else(|| "disabled".into());
    let mode_lc = mode.trim().to_ascii_lowercase();
    if !matches!(mode_lc.as_str(), "disabled" | "auto" | "xdp") {
        report.error(
            "fastpath.mode",
            format!("invalid fastpath mode '{}'", mode),
            Some("use one of: disabled, auto, xdp"),
        );
    } else if mode_lc == "xdp" && !crate::fastpath::available() {
        report.warn(
            "fastpath.mode",
            "fastpath.mode is 'xdp' but AF_XDP fastpath is not active in this build; will use AF_PACKET",
            None,
        );
    }

    let queues = j.queues.unwrap_or(1);
    if queues == 0 || queues > 256 {
        report.error(
            "fastpath.queues",
            format!("fastpath.queues {} must be between 1 and 256", queues),
            None,
        );
    }

    FastpathSettings {
        mode,
        zero_copy: j.zero_copy.unwrap_or(false),
        busy_poll: j.busy_poll.unwrap_or(false),
        queues,
    }
}

fn validate_interface(
    j: JsonInterface,
    prefix: &str,
    check_system_ifaces: bool,
    report: &mut ValidationReport,
) -> Interface {
    let mut ok = true;

    if j.tag.trim().is_empty() || j.tag.chars().any(char::is_whitespace) {
        report.error(
            format!("{}.tag", prefix),
            format!("invalid interface tag '{}'", j.tag),
            Some("use a non-empty identifier without spaces (e.g. 'wan')"),
        );
        ok = false;
    }

    if j.incoming.is_empty()
        || j.incoming.len() >= libc::IFNAMSIZ
        || j.incoming
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        report.error(
            format!("{}.incoming", prefix),
            format!(
                "interface '{}' has invalid incoming name '{}'",
                j.tag, j.incoming
            ),
            Some("Linux interface names must be 1..15 non-whitespace characters"),
        );
        ok = false;
    }

    if j.outgoing.is_empty()
        || j.outgoing.len() >= libc::IFNAMSIZ
        || j.outgoing
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        report.error(
            format!("{}.outgoing", prefix),
            format!(
                "interface '{}' has invalid outgoing name '{}'",
                j.tag, j.outgoing
            ),
            Some("Linux interface names must be 1..15 non-whitespace characters"),
        );
        ok = false;
    }

    let fragment_size = j.fragment_size.unwrap_or(DEFAULT_FRAGMENT_SIZE);
    let min_frag = (crate::packet::ETH_HLEN + crate::packet::IP_HLEN + 8) as u16;
    if fragment_size < min_frag {
        report.error(
            format!("{}.fragment_size", prefix),
            format!(
                "interface '{}' fragment_size {} must be at least {}",
                j.tag, fragment_size, min_frag
            ),
            Some("recommended value for Internet paths is 1400"),
        );
        ok = false;
    } else if fragment_size < 576 {
        report.warn(
            format!("{}.fragment_size", prefix),
            format!(
                "fragment_size {} is below IPv4 minimum MTU (576); excessive fragmentation may hurt performance",
                fragment_size
            ),
            Some("recommended value is 1280..1460 (default 1400)"),
        );
    } else if fragment_size > 1500 {
        report.warn(
            format!("{}.fragment_size", prefix),
            format!(
                "fragment_size {} exceeds standard 1500-byte Ethernet MTU",
                fragment_size
            ),
            Some("set fragment_size <= 1460 unless using jumbo frames end-to-end"),
        );
    }

    let is_loopback_iface = j.outgoing == "lo";
    let gw_mac = if let Some(ref s) = j.gateway_mac {
        match parse_mac(s) {
            Ok(mac) => {
                if mac == [0xff; 6] {
                    report.error(
                        format!("{}.gateway_mac", prefix),
                        "gateway_mac must not be the broadcast MAC ff:ff:ff:ff:ff:ff",
                        Some("find your gateway MAC with: ip neigh show"),
                    );
                    ok = false;
                } else if (mac[0] & 0x01) != 0 {
                    report.error(
                        format!("{}.gateway_mac", prefix),
                        format!(
                            "gateway_mac '{}' is a multicast MAC (LSB of first octet is 1)",
                            s
                        ),
                        Some("gateway_mac must be a unicast L2 MAC address"),
                    );
                    ok = false;
                } else if mac == [0u8; 6] && !is_loopback_iface {
                    report.warn(
                        format!("{}.gateway_mac", prefix),
                        "gateway_mac is 00:00:00:00:00:00 on a non-loopback interface",
                        Some("set gateway_mac to your next-hop router MAC (`ip neigh show`) so L2 switches/routers accept frames"),
                    );
                }
                mac
            }
            Err(e) => {
                report.error(
                    format!("{}.gateway_mac", prefix),
                    e.to_string(),
                    Some("format must be 6 hex octets separated by ':', e.g. 'aa:bb:cc:dd:ee:ff'"),
                );
                ok = false;
                [0u8; 6]
            }
        }
    } else {
        if !is_loopback_iface {
            report.warn(
                format!("{}.gateway_mac", prefix),
                "gateway_mac is omitted on a non-loopback interface (defaults to 00:00:00:00:00:00)",
                Some("set gateway_mac to your next-hop router MAC (`ip neigh show`)"),
            );
        }
        [0u8; 6]
    };

    let (incoming_index, outgoing_index, incoming_mac, outgoing_mac, outgoing_ip) =
        if check_system_ifaces && ok {
            let in_idx = match detect_iface_index(&j.incoming) {
                Some(i) => i,
                None => {
                    report.error(
                        format!("{}.incoming", prefix),
                        format!("interface '{}' incoming NIC '{}' not found on this host", j.tag, j.incoming),
                        Some("run 'evasion list-ifaces' to see available NICs, or use 'check-config --offline'"),
                    );
                    ok = false;
                    0
                }
            };
            let out_idx = match detect_iface_index(&j.outgoing) {
                Some(i) => i,
                None => {
                    report.error(
                        format!("{}.outgoing", prefix),
                        format!("interface '{}' outgoing NIC '{}' not found on this host", j.tag, j.outgoing),
                        Some("run 'evasion list-ifaces' to see available NICs, or use 'check-config --offline'"),
                    );
                    ok = false;
                    0
                }
            };
            if ok {
                if detect_iface_is_up(&j.incoming) == Some(false) {
                    report.warn(
                        format!("{}.incoming", prefix),
                        format!("incoming NIC '{}' is currently DOWN", j.incoming),
                        Some("bring it up with: ip link set <iface> up"),
                    );
                }
                if j.outgoing != j.incoming && detect_iface_is_up(&j.outgoing) == Some(false) {
                    report.warn(
                        format!("{}.outgoing", prefix),
                        format!("outgoing NIC '{}' is currently DOWN", j.outgoing),
                        Some("bring it up with: ip link set <iface> up"),
                    );
                }
                if let Some(mtu) = detect_iface_mtu(&j.outgoing) {
                    let max_frame = mtu.saturating_add(crate::packet::ETH_HLEN as u32);
                    if (fragment_size as u32) > max_frame {
                        report.warn(
                            format!("{}.fragment_size", prefix),
                            format!(
                                "fragment_size {} exceeds NIC '{}' max L2 frame {} (MTU {} + 14)",
                                fragment_size, j.outgoing, max_frame, mtu
                            ),
                            Some(
                                "reduce fragment_size to <= NIC MTU to avoid EMSGSIZE send errors",
                            ),
                        );
                    }
                }
            }
            let in_mac = detect_iface_mac(&j.incoming).unwrap_or([0u8; 6]);
            let out_mac = detect_iface_mac(&j.outgoing).unwrap_or([0u8; 6]);
            let out_ip = detect_iface_ipv4(&j.outgoing).unwrap_or(0);
            (in_idx, out_idx, in_mac, out_mac, out_ip)
        } else {
            (0, 0, [0u8; 6], [0u8; 6], 0)
        };

    Interface {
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
    }
}

fn validate_policy_rule(
    j: JsonFirewallRule,
    prefix: &str,
    mode: Mode,
    report: &mut ValidationReport,
) -> FirewallRule {
    if j.tag.trim().is_empty() || j.tag.chars().any(char::is_whitespace) {
        report.error(
            format!("{}.tag", prefix),
            format!("invalid policy tag '{}'", j.tag),
            Some("use a non-empty identifier without spaces (e.g. 'default')"),
        );
    }

    let (out_pool, out_proto) = if let Some(out) = j.outgoing {
        let out_prefix = format!("{}.outgoing", prefix);
        let pool = if let Some(src) = out.source {
            let p = validate_source_pool(src, &format!("{}.source", out_prefix), false, report);
            if p.subnets.is_empty() {
                report.warn(
                    format!("{}.source.subnets", out_prefix),
                    "outgoing source pool is empty; will fall back to outgoing interface IPv4 address",
                    None,
                );
            }
            p
        } else {
            SourcePool::default()
        };
        let proto = validate_protocol(
            out.protocol,
            false,
            &format!("{}.protocol", out_prefix),
            report,
        );
        (pool, proto)
    } else {
        (SourcePool::default(), Protocol::default())
    };

    let (in_pool, in_protos) = if let Some(inc) = j.incoming {
        let in_prefix = format!("{}.incoming", prefix);
        let pool = if let Some(src) = inc.source {
            validate_source_pool(src, &format!("{}.source", in_prefix), true, report)
        } else {
            SourcePool::default()
        };
        let protos =
            validate_incoming_protocols(inc.protocol, &format!("{}.protocol", in_prefix), report);
        (pool, protos)
    } else {
        let p = Protocol {
            mode: "any".into(),
            ..Default::default()
        };
        (SourcePool::default(), vec![p])
    };

    let encryption = validate_encryption(j.encryption, &format!("{}.encryption", prefix), report);

    // Helpful DNS direction check
    if out_proto.mode == "dns" {
        if mode == Mode::Server && !out_proto.dns_is_response {
            report.warn(
                format!("{}.outgoing.protocol.options.dns_mode", prefix),
                "server DNS outgoing uses dns_mode='query'",
                Some("set dns_mode to 'response' on the server so server->client packets look like DNS replies"),
            );
        } else if mode == Mode::Client && out_proto.dns_is_response {
            report.warn(
                format!("{}.outgoing.protocol.options.dns_mode", prefix),
                "client DNS outgoing uses dns_mode='response'",
                Some("set dns_mode to 'query' on the client so client->server packets look like DNS queries"),
            );
        }
    }

    FirewallRule {
        tag: j.tag,
        outgoing_pool: out_pool,
        outgoing_proto: out_proto,
        incoming_pool: in_pool,
        incoming_protos: in_protos,
        encryption,
    }
}

fn validate_incoming_protocol_entry(
    entry: JsonIncomingProtocolEntry,
    prefix: &str,
    report: &mut ValidationReport,
    out: &mut Vec<Protocol>,
) {
    match entry {
        JsonIncomingProtocolEntry::Name(name) => {
            let p = validate_protocol(
                Some(JsonProtocol {
                    name: Some(name),
                    mode: None,
                    options: None,
                }),
                true,
                prefix,
                report,
            );
            out.push(p);
        }
        JsonIncomingProtocolEntry::Obj(obj) => {
            let obj = *obj;
            if obj.name.is_some() && obj.mode.is_some() {
                report.warn(
                    prefix,
                    "both 'name' and legacy 'mode' are set on protocol; 'name' takes precedence",
                    Some("use only 'name'"),
                );
            }
            match obj.name.or(obj.mode) {
                None => {
                    let p = validate_protocol(
                        Some(JsonProtocol {
                            name: None,
                            mode: None,
                            options: obj.options,
                        }),
                        true,
                        prefix,
                        report,
                    );
                    out.push(p);
                }
                Some(JsonProtocolName::Single(single)) => {
                    let p = validate_protocol(
                        Some(JsonProtocol {
                            name: Some(single),
                            mode: None,
                            options: obj.options,
                        }),
                        true,
                        prefix,
                        report,
                    );
                    out.push(p);
                }
                Some(JsonProtocolName::List(names)) => {
                    if names.is_empty() {
                        report.error(
                            format!("{}.name", prefix),
                            "incoming protocol name list must not be empty",
                            Some("specify one or more protocols (e.g. [\"udp\", \"tls\", \"quic\"]) or \"any\""),
                        );
                        return;
                    }
                    for (idx, name) in names.into_iter().enumerate() {
                        let p = validate_protocol(
                            Some(JsonProtocol {
                                name: Some(name),
                                mode: None,
                                options: obj.options.clone(),
                            }),
                            true,
                            &format!("{}[{}]", prefix, idx),
                            report,
                        );
                        out.push(p);
                    }
                }
            }
        }
    }
}

fn validate_incoming_protocols(
    spec: Option<JsonIncomingProtocolSpec>,
    prefix: &str,
    report: &mut ValidationReport,
) -> Vec<Protocol> {
    let default_any = || {
        vec![Protocol {
            mode: "any".into(),
            ..Default::default()
        }]
    };
    let Some(spec) = spec else {
        return default_any();
    };

    let mut out = Vec::new();
    match spec {
        JsonIncomingProtocolSpec::Single(entry) => {
            validate_incoming_protocol_entry(entry, prefix, report, &mut out);
        }
        JsonIncomingProtocolSpec::List(entries) => {
            if entries.is_empty() {
                report.error(
                    prefix,
                    "incoming protocol list must not be empty",
                    Some("specify one or more protocols (e.g. [\"udp\", \"tls\", \"quic\"]) or omit protocol to accept any"),
                );
                return default_any();
            }
            for (idx, entry) in entries.into_iter().enumerate() {
                validate_incoming_protocol_entry(
                    entry,
                    &format!("{}[{}]", prefix, idx),
                    report,
                    &mut out,
                );
            }
        }
    }

    if out.len() > 1 {
        if out.iter().any(|p| p.mode == "any") {
            report.warn(
                prefix,
                "incoming protocol list contains 'any' alongside other protocols; 'any' already accepts all protocols",
                Some("remove redundant entries or replace with a specific list of allowed protocols"),
            );
        }
        let mut seen_plain: HashSet<&str> = HashSet::new();
        for p in &out {
            let has_selector_opts =
                !p.flags.is_empty() || p.gre_key.is_some() || p.quic_dcid.is_some();
            if !has_selector_opts && !seen_plain.insert(p.mode.as_str()) {
                report.warn(
                    prefix,
                    format!("duplicate incoming protocol '{}' in list", p.mode),
                    Some("remove the duplicate entry unless specifying distinct protocol options"),
                );
            }
        }
    }

    if out.is_empty() {
        default_any()
    } else {
        out
    }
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

#[cfg(test)]
fn build_source_pool(j: JsonSourceConfig) -> Result<SourcePool> {
    let mut report = ValidationReport::default();
    let pool = validate_source_pool(j, "source", false, &mut report);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    Ok(pool)
}

#[allow(clippy::field_reassign_with_default)]
fn validate_source_pool(
    j: JsonSourceConfig,
    prefix: &str,
    _is_incoming: bool,
    report: &mut ValidationReport,
) -> SourcePool {
    let mut pool = SourcePool::default();

    // Validate strategies strictly (no silent fallback on typos).
    if let Some(ref s) = j.strategy {
        if parse_strategy_strict(s).is_none() {
            report.error(
                format!("{}.strategy", prefix),
                format!("invalid selection strategy '{}'", s),
                Some("use 'round_robin' or 'random'"),
            );
        }
    }
    if let Some(ref s) = j.ip_strategy {
        if parse_strategy_strict(s).is_none() {
            report.error(
                format!("{}.ip_strategy", prefix),
                format!("invalid IP selection strategy '{}'", s),
                Some("use 'round_robin' or 'random'"),
            );
        }
    }
    if let Some(ref s) = j.port_strategy {
        if parse_strategy_strict(s).is_none() {
            report.error(
                format!("{}.port_strategy", prefix),
                format!("invalid port selection strategy '{}'", s),
                Some("use 'round_robin' or 'random'"),
            );
        }
    }

    // Specific `ip_strategy` takes precedence over generic `strategy`.
    pool.ip_strategy = j
        .ip_strategy
        .as_deref()
        .or(j.strategy.as_deref())
        .and_then(parse_strategy_strict)
        .unwrap_or(SelectStrategy::RoundRobin);
    pool.port_strategy = j
        .port_strategy
        .as_deref()
        .and_then(parse_strategy_strict)
        .unwrap_or(SelectStrategy::RoundRobin);

    if let Some(ref v) = j.subnets {
        for (idx, s) in v.iter().enumerate() {
            match parse_cidr(s) {
                Some(c) => pool.subnets.push(c),
                None => report.error(
                    format!("{}.subnets[{}]", prefix, idx),
                    format!("invalid CIDR '{}'", s),
                    Some("use IPv4 or IPv4/prefix notation, e.g. '198.51.100.0/24' or '0.0.0.0/0'"),
                ),
            }
        }
    }

    if let Some(providers) = j.providers {
        if providers.len() > MAX_PROVIDERS {
            report.error(
                format!("{}.providers", prefix),
                format!(
                    "too many providers ({}, maximum is {})",
                    providers.len(),
                    MAX_PROVIDERS
                ),
                None,
            );
        }
        for (idx, prov) in providers.into_iter().enumerate() {
            let ppath = format!("{}.providers[{}]", prefix, idx);
            match prov {
                JsonProvider::Static { value } => {
                    if let Some(arr) = value.as_array() {
                        for (ei, v) in arr.iter().enumerate() {
                            match v.as_str() {
                                Some(s) => match parse_cidr(s) {
                                    Some(c) => pool.subnets.push(c),
                                    None => report.error(
                                        format!("{}.value[{}]", ppath, ei),
                                        format!("invalid CIDR '{}'", s),
                                        None,
                                    ),
                                },
                                None => report.error(
                                    format!("{}.value[{}]", ppath, ei),
                                    "static provider entries must be strings",
                                    None,
                                ),
                            }
                        }
                    } else if let Some(s) = value.as_str() {
                        match parse_cidr(s) {
                            Some(c) => pool.subnets.push(c),
                            None => report.error(
                                format!("{}.value", ppath),
                                format!("invalid CIDR '{}'", s),
                                None,
                            ),
                        }
                    } else {
                        report.error(
                            format!("{}.value", ppath),
                            "static provider value must be a CIDR string or array of CIDR strings",
                            None,
                        );
                    }
                }
                JsonProvider::File { value } => {
                    if let Err(e) = load_provider_file(&mut pool.subnets, &value) {
                        report.error(format!("{}.value", ppath), e.to_string(), None);
                    }
                }
            }
        }
    }

    let had_input_subnets = !pool.subnets.is_empty();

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
        if had_input_subnets && pool.subnets.is_empty() {
            report.error(
                format!("{}.subnets", prefix),
                "all configured subnets were eliminated by exclude_private/exclude_reserved/exclude_multicast",
                Some("adjust subnets or relax the exclude_* flags"),
            );
        }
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

    if pool.subnets.len() > MAX_SOURCE_BLOCKS {
        report.error(
            format!("{}.subnets", prefix),
            format!(
                "source pool has {} CIDR blocks (maximum is {})",
                pool.subnets.len(),
                MAX_SOURCE_BLOCKS
            ),
            Some("enable deduplicate: true or consolidate subnets"),
        );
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
            JsonPortSpec::List(v) => {
                validate_port_list(v, &format!("{}.ports", prefix), report);
                pool.src_ports = v.clone();
            }
            JsonPortSpec::Range(r) => {
                if let Some(ref s) = r.src {
                    validate_port_list(s, &format!("{}.ports.src", prefix), report);
                    pool.src_ports = s.clone();
                }
                if let Some(ref d) = r.dst {
                    validate_port_list(d, &format!("{}.ports.dst", prefix), report);
                    pool.dst_ports = d.clone();
                }
            }
        }
    }

    pool
}

fn validate_port_list(ports: &[u16], path: &str, report: &mut ValidationReport) {
    if ports.len() > MAX_SOURCE_PORTS {
        report.error(
            path,
            format!(
                "too many ports ({}, maximum is {})",
                ports.len(),
                MAX_SOURCE_PORTS
            ),
            None,
        );
    }
    for (i, &p) in ports.iter().enumerate() {
        if p == 0 {
            report.error(
                format!("{}[{}]", path, i),
                "port 0 is invalid (must be between 1 and 65535)",
                None,
            );
        }
    }
}

#[cfg(test)]
fn build_encryption(j: Option<JsonEncryption>) -> Result<EncryptionConfig> {
    let mut report = ValidationReport::default();
    let cfg = validate_encryption(j, "encryption", &mut report);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    Ok(cfg)
}

fn validate_encryption(
    j: Option<JsonEncryption>,
    prefix: &str,
    report: &mut ValidationReport,
) -> EncryptionConfig {
    let Some(j) = j else {
        return EncryptionConfig::default();
    };

    let mut parsed_ciphers: Vec<CipherSuite> = Vec::new();
    let mut explicit_empty_list = false;

    if let Some(ref list) = j.ciphers {
        if list.is_empty() {
            explicit_empty_list = true;
        }
        for (idx, name) in list.iter().enumerate() {
            match CipherSuite::parse(name) {
                Some(suite) => {
                    if suite == CipherSuite::None {
                        report.warn(
                            format!("{}.ciphers[{}]", prefix, idx),
                            "'none' inside ciphers[] is ignored; set enabled: false to disable encryption",
                            None,
                        );
                    } else if parsed_ciphers.contains(&suite) {
                        report.warn(
                            format!("{}.ciphers[{}]", prefix, idx),
                            format!("duplicate cipher '{}' in preference list", name),
                            None,
                        );
                    } else {
                        parsed_ciphers.push(suite);
                    }
                }
                None => {
                    report.error(
                        format!("{}.ciphers[{}]", prefix, idx),
                        format!("unknown cipher '{}'", name),
                        Some("supported ciphers: none, chacha20-poly1305, aes-128-gcm, ascon-128a, chacha20"),
                    );
                }
            }
        }
    }

    if let Some(ref single) = j.cipher {
        match CipherSuite::parse(single) {
            Some(suite) => {
                if suite != CipherSuite::None && !parsed_ciphers.contains(&suite) {
                    parsed_ciphers.insert(0, suite);
                }
            }
            None => {
                report.error(
                    format!("{}.cipher", prefix),
                    format!("unknown cipher '{}'", single),
                    Some("supported ciphers: none, chacha20-poly1305, aes-128-gcm, ascon-128a, chacha20"),
                );
            }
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
                report.error(
                    prefix,
                    "encryption.enabled is true but cipher is 'none'",
                    Some("set enabled: false or select a cipher such as 'chacha20-poly1305', 'aes-128-gcm', 'ascon-128a', or 'chacha20'"),
                );
            } else if explicit_empty_list && j.cipher.is_none() {
                report.error(
                    format!("{}.ciphers", prefix),
                    "encryption.enabled is true but ciphers list is empty",
                    Some("omit ciphers to use the default list or specify at least one cipher"),
                );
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
    if j.rekey_interval_secs.is_some() && rekey_interval_secs < 10 {
        report.error(
            format!("{}.rekey_interval_secs", prefix),
            format!(
                "rekey_interval_secs {} must be at least 10",
                rekey_interval_secs
            ),
            Some("recommended value is 300..3600 seconds"),
        );
    }

    EncryptionConfig {
        enabled,
        ciphers,
        rekey_interval_secs,
    }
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
    if !(0x0301..=0x0304).contains(&val) {
        return Err(Error::Config(format!(
            "tls_version 0x{:04x} must be between 0x0301 and 0x0304 (or '1.0'..'1.3')",
            val
        )));
    }
    Ok(val)
}

fn validate_tcp_flags_strict(s: &str) -> std::result::Result<(), String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut any = false;
    for raw in trimmed.split(['+', ',', '|', ' ']) {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        match tok.to_ascii_lowercase().as_str() {
            "fin" | "syn" | "rst" | "psh" | "ack" | "urg" => any = true,
            other => {
                return Err(format!(
                    "unknown TCP flag '{}' (supported: fin, syn, rst, psh, ack, urg)",
                    other
                ));
            }
        }
    }
    if !any {
        return Err("flags contains no valid TCP flag tokens".into());
    }
    Ok(())
}

fn validate_dns_domain(dom: &str) -> std::result::Result<String, String> {
    let trimmed = dom.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("dns_domain '{}' must be 1..=253 characters", dom));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!(
                "dns_domain '{}' contains an empty or >63-char label",
                dom
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "dns_domain '{}' label '{}' contains invalid DNS characters",
                dom, label
            ));
        }
    }
    Ok(trimmed.to_owned())
}

fn check_protocol_option_compatibility(
    mode: &str,
    opts: &JsonProtocolOptions,
    opt_prefix: &str,
    report: &mut ValidationReport,
) {
    if mode.is_empty() || mode == "any" {
        return;
    }

    let mut disallow = |present: bool, opt_name: &str, allowed: &str| {
        if present {
            report.error(
                format!("{}.{}", opt_prefix, opt_name),
                format!(
                    "option '{}' is not applicable to protocol '{}'",
                    opt_name, mode
                ),
                Some(&format!(
                    "'{}' is only used with protocol {}",
                    opt_name, allowed
                )),
            );
        }
    };

    if !matches!(mode, "udp" | "quic" | "dns") {
        disallow(opts.udp_checksum.is_some(), "udp_checksum", "udp/quic/dns");
    }
    if !matches!(mode, "tcp" | "tls") {
        disallow(opts.flags.is_some(), "flags", "tcp/tls");
        disallow(opts.seq.is_some(), "seq", "tcp/tls");
        disallow(opts.tcp_seq.is_some(), "tcp_seq", "tcp/tls");
        disallow(opts.tcp_seq_base.is_some(), "tcp_seq_base", "tcp/tls");
        disallow(opts.tcp_ack_base.is_some(), "tcp_ack_base", "tcp/tls");
        disallow(opts.window.is_some(), "window", "tcp/tls");
        disallow(opts.tcp_mss.is_some(), "tcp_mss", "tcp/tls");
        disallow(opts.tcp_wscale.is_some(), "tcp_wscale", "tcp/tls");
        disallow(opts.tcp_sack.is_some(), "tcp_sack", "tcp/tls");
        disallow(opts.tcp_timestamps.is_some(), "tcp_timestamps", "tcp/tls");
    }
    if mode != "icmp" {
        disallow(opts.icmp_type.is_some(), "icmp_type", "icmp");
        disallow(opts.icmp_code.is_some(), "icmp_code", "icmp");
        disallow(opts.icmp_id.is_some(), "icmp_id", "icmp");
        disallow(opts.icmp_seq.is_some(), "icmp_seq", "icmp");
    }
    if mode != "gre" {
        disallow(opts.gre_proto.is_some(), "gre_proto", "gre");
        disallow(opts.gre_key.is_some(), "gre_key", "gre");
        disallow(opts.gre_seq.is_some(), "gre_seq", "gre");
    }
    if mode != "ipip" {
        disallow(opts.inner_src.is_some(), "inner_src", "ipip");
        disallow(opts.inner_dst.is_some(), "inner_dst", "ipip");
        disallow(opts.inner_ttl.is_some(), "inner_ttl", "ipip");
    }
    if mode != "esp" {
        disallow(opts.esp_spi.is_some(), "esp_spi", "esp");
        disallow(opts.esp_seq.is_some(), "esp_seq", "esp");
    }
    if mode != "tls" {
        disallow(opts.tls_record_type.is_some(), "tls_record_type", "tls");
        disallow(opts.tls_version.is_some(), "tls_version", "tls");
    }
    if mode != "quic" {
        disallow(opts.quic_dcid.is_some(), "quic_dcid", "quic");
        disallow(opts.quic_dcid_len.is_some(), "quic_dcid_len", "quic");
        disallow(opts.quic_spin.is_some(), "quic_spin", "quic");
    }
    if mode != "dns" {
        disallow(opts.dns_domain.is_some(), "dns_domain", "dns");
        disallow(opts.dns_qtype.is_some(), "dns_qtype", "dns");
        disallow(opts.dns_mode.is_some(), "dns_mode", "dns");
    }
}

#[cfg(test)]
fn build_protocol(j: Option<JsonProtocol>, is_incoming: bool) -> Result<Protocol> {
    let mut report = ValidationReport::default();
    let p = validate_protocol(j, is_incoming, "protocol", &mut report);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    Ok(p)
}

fn validate_protocol(
    j: Option<JsonProtocol>,
    is_incoming: bool,
    prefix: &str,
    report: &mut ValidationReport,
) -> Protocol {
    let mut p = Protocol::default();
    if is_incoming {
        p.mode = "any".into();
    }
    let Some(j) = j else {
        return p;
    };

    if j.name.is_some() && j.mode.is_some() {
        report.warn(
            prefix,
            "both 'name' and legacy 'mode' are set on protocol; 'name' takes precedence",
            Some("use only 'name'"),
        );
    }

    if let Some(name) = j.name.or(j.mode) {
        let mode = name.trim().to_ascii_lowercase();
        let valid = matches!(
            mode.as_str(),
            "udp" | "tcp" | "icmp" | "gre" | "ipip" | "esp" | "tls" | "quic" | "dns"
        ) || (is_incoming && (mode.is_empty() || mode == "any"));
        if !valid {
            report.error(
                format!("{}.name", prefix),
                format!("unsupported protocol '{}'", name),
                Some(if is_incoming {
                    "supported: udp, tcp, icmp, gre, ipip, esp, tls, quic, dns, any"
                } else {
                    "supported: udp, tcp, icmp, gre, ipip, esp, tls, quic, dns ('any' is only valid on incoming)"
                }),
            );
            return p;
        }
        p.mode = if mode.is_empty() { "any".into() } else { mode };
    }

    let opts = j.options.unwrap_or_default();
    let opt_prefix = format!("{}.options", prefix);

    // Reject options that don't belong to the selected protocol
    check_protocol_option_compatibility(&p.mode, &opts, &opt_prefix, report);

    // Common IPv4 & padding options
    if let Some(ref v) = opts.ttl {
        match parse_range_u8(v, (48, 128)) {
            Ok((lo, hi)) => {
                if lo == 1 {
                    report.warn(
                        format!("{}.ttl", opt_prefix),
                        "TTL=1 will be dropped by the first L3 router hop",
                        Some("use TTL >= 32 (e.g. '64' or '48-128') for routed networks"),
                    );
                }
                p.ttl_min = lo;
                p.ttl_max = hi;
            }
            Err(e) => report.error(
                format!("{}.ttl", opt_prefix),
                e.to_string(),
                Some("use 1..=255, 'min-max' (e.g. '48-128'), or 'random'"),
            ),
        }
    }

    if opts.dscp.is_some() && opts.tos.is_some() {
        report.error(
            &opt_prefix,
            "cannot specify both 'dscp' and 'tos' at the same time",
            Some("use 'dscp' (0..=63, shifted into upper 6 bits) OR raw 'tos' (0..=255)"),
        );
    } else if let Some(ref v) = opts.dscp {
        match parse_u32_value(v).and_then(|x| u8::try_from(x).ok()) {
            Some(d) if d <= 63 => p.dscp_tos = d << 2,
            _ => report.error(
                format!("{}.dscp", opt_prefix),
                format!("invalid dscp '{}' (must be 0..=63)", v),
                Some("DSCP is a 6-bit value (e.g. 0, 10, 46 for EF)"),
            ),
        }
    } else if let Some(ref v) = opts.tos {
        match parse_u32_value(v).and_then(|x| u8::try_from(x).ok()) {
            Some(t) => p.dscp_tos = t,
            None => report.error(
                format!("{}.tos", opt_prefix),
                format!("invalid tos '{}' (must be 0..=255)", v),
                None,
            ),
        }
    }

    if let Some(df) = opts.df {
        p.dont_fragment = df;
    }
    if let Some(ref id_mode) = opts.ip_id {
        match id_mode.trim().to_ascii_lowercase().as_str() {
            "random" => p.ip_id_random = true,
            "sequential" => p.ip_id_random = false,
            other => report.error(
                format!("{}.ip_id", opt_prefix),
                format!("invalid ip_id mode '{}'", other),
                Some("use 'sequential' or 'random'"),
            ),
        }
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
        report.error(
            format!("{}.pad_max", opt_prefix),
            format!(
                "invalid padding bounds pad_min={} pad_max={} (must satisfy 0 <= pad_min <= pad_max <= 256)",
                p.pad_min, p.pad_max
            ),
            None,
        );
    }

    // UDP options
    if let Some(csum) = opts.udp_checksum {
        p.udp_checksum = csum;
    }

    // TCP options
    if let Some(ref f) = opts.flags {
        if let Err(msg) = validate_tcp_flags_strict(f) {
            report.error(format!("{}.flags", opt_prefix), msg, None);
        } else {
            p.flags = f.clone();
        }
    }
    if opts.seq.is_some() && opts.tcp_seq.is_some() {
        report.warn(
            &opt_prefix,
            "both 'seq' and 'tcp_seq' are set; 'seq' takes precedence",
            Some("use only one of 'seq' or 'tcp_seq'"),
        );
    }
    let seq_str = opts.seq.as_deref().or(opts.tcp_seq.as_deref());
    if let Some(s) = seq_str {
        match s.trim().to_ascii_lowercase().as_str() {
            "random" => p.tcp_seq_mode = TcpSeqMode::Random,
            "sequential" => p.tcp_seq_mode = TcpSeqMode::Sequential,
            "fixed" => p.tcp_seq_mode = TcpSeqMode::Fixed,
            other => report.error(
                format!("{}.tcp_seq", opt_prefix),
                format!("invalid TCP seq mode '{}'", other),
                Some("use 'fixed', 'sequential', or 'random'"),
            ),
        }
    }
    if let Some(ref v) = opts.tcp_seq_base {
        match parse_u32_value(v) {
            Some(n) => p.tcp_seq_base = n,
            None => report.error(
                format!("{}.tcp_seq_base", opt_prefix),
                format!("invalid tcp_seq_base '{}'", v),
                Some("use a 32-bit decimal or hex integer (e.g. '0x12345678')"),
            ),
        }
    }
    if let Some(ref v) = opts.tcp_ack_base {
        match parse_u32_value(v) {
            Some(n) => p.tcp_ack_base = n,
            None => report.error(
                format!("{}.tcp_ack_base", opt_prefix),
                format!("invalid tcp_ack_base '{}'", v),
                Some("use a 32-bit decimal or hex integer"),
            ),
        }
    }
    if let Some(ref v) = opts.window {
        match parse_range_u16(v, (16384, 65535)) {
            Ok((lo, hi)) => {
                if lo == 0 {
                    report.error(
                        format!("{}.window", opt_prefix),
                        "TCP window must be >= 1",
                        Some("use e.g. 64240 or '16384-65535'"),
                    );
                } else {
                    p.tcp_win_min = lo;
                    p.tcp_win_max = hi;
                }
            }
            Err(e) => report.error(
                format!("{}.window", opt_prefix),
                e.to_string(),
                Some("use 1..=65535, 'min-max', or 'random'"),
            ),
        }
    }
    if let Some(mss) = opts.tcp_mss {
        if !(68..=65495).contains(&mss) {
            report.error(
                format!("{}.tcp_mss", opt_prefix),
                format!("tcp_mss {} must be between 68 and 65495", mss),
                Some("typical Ethernet MSS is 1460"),
            );
        } else {
            p.tcp_mss = Some(mss);
        }
    }
    if let Some(wscale) = opts.tcp_wscale {
        if wscale > 14 {
            report.error(
                format!("{}.tcp_wscale", opt_prefix),
                format!("tcp_wscale {} exceeds RFC 7323 maximum of 14", wscale),
                None,
            );
        } else {
            p.tcp_wscale = Some(wscale);
        }
    }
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
            match parse_u32_value(v).and_then(|x| u16::try_from(x).ok()) {
                Some(id) => p.icmp_id = Some(id),
                None => report.error(
                    format!("{}.icmp_id", opt_prefix),
                    format!("invalid icmp_id '{}'", v),
                    Some("use a u16 integer or 'random'"),
                ),
            }
        }
    }
    if let Some(ref s) = opts.icmp_seq {
        match s.trim().to_ascii_lowercase().as_str() {
            "random" => p.icmp_seq_mode = TcpSeqMode::Random,
            "fixed" => p.icmp_seq_mode = TcpSeqMode::Fixed,
            "sequential" => p.icmp_seq_mode = TcpSeqMode::Sequential,
            other => report.error(
                format!("{}.icmp_seq", opt_prefix),
                format!("invalid icmp_seq mode '{}'", other),
                Some("use 'sequential', 'random', or 'fixed'"),
            ),
        }
    }

    // GRE options
    if let Some(ref v) = opts.gre_proto {
        match parse_u32_value(v).and_then(|x| u16::try_from(x).ok()) {
            Some(0) => report.error(
                format!("{}.gre_proto", opt_prefix),
                "gre_proto must be non-zero",
                Some("use an EtherType like '0x0800' (IPv4) or '0x6558' (TEB)"),
            ),
            Some(gp) => p.gre_proto = gp,
            None => report.error(
                format!("{}.gre_proto", opt_prefix),
                format!("invalid gre_proto '{}'", v),
                Some("use a 16-bit EtherType such as '0x0800' or '0x6558'"),
            ),
        }
    }
    if let Some(ref v) = opts.gre_key {
        match parse_u32_value(v) {
            Some(k) => p.gre_key = Some(k),
            None => report.error(
                format!("{}.gre_key", opt_prefix),
                format!("invalid gre_key '{}'", v),
                Some("use a 32-bit decimal or hex integer (e.g. '0x11223344')"),
            ),
        }
    }
    if let Some(seq) = opts.gre_seq {
        p.gre_seq = seq;
    }

    // IPIP options
    if let Some(ref s) = opts.inner_src {
        match s.parse::<Ipv4Addr>() {
            Ok(ip) if !is_bad_unicast_ipv4(ip) => p.inner_src = Some(u32::from(ip)),
            Ok(_) => report.error(
                format!("{}.inner_src", opt_prefix),
                format!("inner_src '{}' must be a unicast IPv4 address", s),
                None,
            ),
            Err(_) => report.error(
                format!("{}.inner_src", opt_prefix),
                format!("invalid inner_src IPv4 '{}'", s),
                None,
            ),
        }
    }
    if let Some(ref s) = opts.inner_dst {
        match s.parse::<Ipv4Addr>() {
            Ok(ip) if !is_bad_unicast_ipv4(ip) => p.inner_dst = Some(u32::from(ip)),
            Ok(_) => report.error(
                format!("{}.inner_dst", opt_prefix),
                format!("inner_dst '{}' must be a unicast IPv4 address", s),
                None,
            ),
            Err(_) => report.error(
                format!("{}.inner_dst", opt_prefix),
                format!("invalid inner_dst IPv4 '{}'", s),
                None,
            ),
        }
    }
    if let Some(t) = opts.inner_ttl {
        if t == 0 {
            report.error(
                format!("{}.inner_ttl", opt_prefix),
                "inner_ttl must be between 1 and 255",
                None,
            );
        } else {
            p.inner_ttl = t;
        }
    }

    // ESP options
    if let Some(ref v) = opts.esp_spi {
        if v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("random"))
        {
            p.esp_spi = None;
        } else {
            match parse_u32_value(v) {
                Some(spi) => {
                    if spi < 256 {
                        report.warn(
                            format!("{}.esp_spi", opt_prefix),
                            format!("esp_spi {} is in the RFC 4303 reserved range (0..255)", spi),
                            Some("prefer a value >= 256 (e.g. '0x1234abcd')"),
                        );
                    }
                    p.esp_spi = Some(spi);
                }
                None => report.error(
                    format!("{}.esp_spi", opt_prefix),
                    format!("invalid esp_spi '{}'", v),
                    Some("use a 32-bit decimal/hex integer or 'random'"),
                ),
            }
        }
    }
    if let Some(ref s) = opts.esp_seq {
        match s.trim().to_ascii_lowercase().as_str() {
            "random" => p.esp_seq_random = true,
            "sequential" => p.esp_seq_random = false,
            other => report.error(
                format!("{}.esp_seq", opt_prefix),
                format!("invalid esp_seq mode '{}'", other),
                Some("use 'sequential' or 'random'"),
            ),
        }
    }

    // TLS record options
    if let Some(rt) = opts.tls_record_type {
        if !(0x14..=0x17).contains(&rt) {
            report.error(
                format!("{}.tls_record_type", opt_prefix),
                format!(
                    "invalid tls_record_type {} (expected 20..=23 / 0x14..=0x17)",
                    rt
                ),
                Some("use 23 (Application Data) for normal TLS traffic"),
            );
        } else {
            p.tls_record_type = rt;
        }
    }
    if let Some(ref v) = opts.tls_version {
        match parse_tls_version(v) {
            Ok(ver) => p.tls_version = ver,
            Err(e) => report.error(
                format!("{}.tls_version", opt_prefix),
                e.to_string(),
                Some("use '1.2', '1.3', or '0x0303'"),
            ),
        }
    }

    // QUIC short-header options
    if let Some(ref hex) = opts.quic_dcid {
        match parse_hex_bytes(hex) {
            Ok(bytes) => {
                if !(4..=20).contains(&bytes.len()) {
                    report.error(
                        format!("{}.quic_dcid", opt_prefix),
                        format!(
                            "quic_dcid length {} must be between 4 and 20 bytes",
                            bytes.len()
                        ),
                        Some("provide 8..40 hex characters (e.g. '0102030405060708')"),
                    );
                } else {
                    if let Some(explicit_len) = opts.quic_dcid_len {
                        if explicit_len as usize != bytes.len() {
                            report.error(
                                format!("{}.quic_dcid_len", opt_prefix),
                                format!(
                                    "quic_dcid_len ({}) disagrees with quic_dcid length ({} bytes)",
                                    explicit_len,
                                    bytes.len()
                                ),
                                Some("omit quic_dcid_len when specifying an explicit quic_dcid"),
                            );
                        }
                    }
                    p.quic_dcid_len = bytes.len();
                    p.quic_dcid = Some(bytes);
                }
            }
            Err(e) => report.error(
                format!("{}.quic_dcid", opt_prefix),
                e.to_string(),
                Some("provide an even-length hex string of 4..20 bytes"),
            ),
        }
    } else if let Some(len) = opts.quic_dcid_len {
        if !(4..=20).contains(&len) {
            report.error(
                format!("{}.quic_dcid_len", opt_prefix),
                format!("quic_dcid_len {} must be between 4 and 20", len),
                None,
            );
        } else {
            p.quic_dcid_len = len as usize;
        }
    }
    if let Some(spin) = opts.quic_spin {
        p.quic_spin = spin;
    }

    // DNS EDNS0 options
    if let Some(ref dom) = opts.dns_domain {
        match validate_dns_domain(dom) {
            Ok(clean) => p.dns_domain = clean,
            Err(msg) => report.error(
                format!("{}.dns_domain", opt_prefix),
                msg,
                Some("use a valid hostname such as 'cdn.example.com'"),
            ),
        }
    }
    if let Some(qt) = opts.dns_qtype {
        if qt == 0 {
            report.error(
                format!("{}.dns_qtype", opt_prefix),
                "dns_qtype must be >= 1 (e.g. 1=A, 16=TXT, 28=AAAA)",
                None,
            );
        } else {
            p.dns_qtype = qt;
        }
    }
    if let Some(ref m) = opts.dns_mode {
        match m.trim().to_ascii_lowercase().as_str() {
            "query" => p.dns_is_response = false,
            "response" => p.dns_is_response = true,
            other => report.error(
                format!("{}.dns_mode", opt_prefix),
                format!("invalid dns_mode '{}'", other),
                Some("use 'query' or 'response'"),
            ),
        }
    }

    p
}

fn is_bad_unicast_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast()
}

fn validate_peer(
    j: JsonPeer,
    prefix: &str,
    mode: Mode,
    policy: &[FirewallRule],
    interfaces: &[Interface],
    report: &mut ValidationReport,
) -> Option<Peer> {
    let mut ok = true;

    if j.hid.len() != HID_LEN {
        report.error(
            format!("{}.hid", prefix),
            format!("peer hid '{}' must be exactly {} bytes", j.hid, HID_LEN),
            Some("generate a valid 10-char HID with: evasion gen-hid"),
        );
        ok = false;
    } else if !j.hid.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        report.error(
            format!("{}.hid", prefix),
            format!(
                "peer hid '{}' must contain only printable ASCII characters without spaces",
                j.hid
            ),
            Some("generate a valid HID with: evasion gen-hid"),
        );
        ok = false;
    }

    let addr_be = match j.address.parse::<Ipv4Addr>() {
        Ok(ip) => {
            if is_bad_unicast_ipv4(ip) {
                report.error(
                    format!("{}.address", prefix),
                    format!(
                        "peer address '{}' must be a unicast IPv4 address",
                        j.address
                    ),
                    Some("set peers[].address to the remote node's IPv4 address"),
                );
                ok = false;
                0
            } else {
                u32::from(ip).to_be()
            }
        }
        Err(_) => {
            report.error(
                format!("{}.address", prefix),
                format!("invalid peer address '{}'", j.address),
                Some("set peers[].address to a valid IPv4 address (e.g. '198.51.100.1')"),
            );
            ok = false;
            0
        }
    };

    let policy_tag = j.policy.clone().unwrap_or_default();
    let policy_index = if policy_tag.is_empty() {
        if !policy.is_empty() {
            report.warn(
                format!("{}.policy", prefix),
                format!(
                    "peer '{}' has no policy set; default UDP behavior will be used",
                    j.hid
                ),
                Some("set peers[].policy to one of your configured policy[].tag names"),
            );
        }
        -1
    } else {
        match policy.iter().position(|r| r.tag == policy_tag) {
            Some(i) => i as i32,
            None => {
                let avail: Vec<&str> = policy.iter().map(|r| r.tag.as_str()).collect();
                let hint = if avail.is_empty() {
                    "define a matching rule under top-level policy[]".to_string()
                } else {
                    format!("available policy tags: {}", avail.join(", "))
                };
                report.error(
                    format!("{}.policy", prefix),
                    format!("peer references unknown policy '{}'", policy_tag),
                    Some(&hint),
                );
                ok = false;
                -1
            }
        }
    };

    let interface_tag = j.interface.clone().unwrap_or_default();
    let interface_index = if interface_tag.is_empty() {
        if interfaces.len() > 1 {
            report.warn(
                format!("{}.interface", prefix),
                format!(
                    "peer '{}' has no interface set; defaulting to interfaces[0] ('{}')",
                    j.hid, interfaces[0].tag
                ),
                Some("explicitly set peers[].interface when multiple interfaces are configured"),
            );
        }
        -1
    } else {
        match interfaces.iter().position(|i| i.tag == interface_tag) {
            Some(i) => i as i32,
            None => {
                let avail: Vec<&str> = interfaces.iter().map(|i| i.tag.as_str()).collect();
                let hint = if avail.is_empty() {
                    "define a matching interface under interfaces[]".to_string()
                } else {
                    format!("available interface tags: {}", avail.join(", "))
                };
                report.error(
                    format!("{}.interface", prefix),
                    format!("peer references unknown interface '{}'", interface_tag),
                    Some(&hint),
                );
                ok = false;
                -1
            }
        }
    };

    let raw_forwards = j.forwards.unwrap_or_default();
    if mode == Mode::Server && !raw_forwards.is_empty() {
        report.error(
            format!("{}.forwards", prefix),
            format!(
                "server peer '{}' defines {} forward(s), but forwards belong only in client config",
                j.hid,
                raw_forwards.len()
            ),
            Some("remove 'forwards' from server config and configure them on the client instead"),
        );
        ok = false;
    } else if raw_forwards.len() > MAX_FORWARDERS_PER_PEER {
        report.error(
            format!("{}.forwards", prefix),
            format!(
                "peer '{}' has {} forwards (maximum per peer is {})",
                j.hid,
                raw_forwards.len(),
                MAX_FORWARDERS_PER_PEER
            ),
            None,
        );
        ok = false;
    }

    let mut forwards = Vec::with_capacity(raw_forwards.len());
    for (fidx, jf) in raw_forwards.into_iter().enumerate() {
        let fpath = format!("{}.forwards[{}]", prefix, fidx);
        if let Some(fwd) = validate_forwarder(jf, &fpath, report) {
            forwards.push(fwd);
        } else {
            ok = false;
        }
    }

    if !ok {
        return None;
    }

    Some(Peer {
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

#[cfg(test)]
fn build_forwarder(j: JsonForwarder) -> Result<Forwarder> {
    let mut report = ValidationReport::default();
    let fwd = validate_forwarder(j, "forwarder", &mut report);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    fwd.ok_or_else(|| Error::Config("invalid forwarder".into()))
}

fn validate_forwarder(
    j: JsonForwarder,
    prefix: &str,
    report: &mut ValidationReport,
) -> Option<Forwarder> {
    let mut ok = true;

    let bind = match parse_host_port(&j.bind, "forwarder.bind") {
        Ok(ep) => {
            let ip = Ipv4Addr::from(ipv4_be_to_host(ep.addr_be));
            if ip.is_broadcast() || ip.is_multicast() {
                report.error(
                    format!("{}.bind", prefix),
                    format!(
                        "cannot bind forwarder to broadcast/multicast IP '{}'",
                        ep.address
                    ),
                    Some("use '127.0.0.1:<port>', '0.0.0.0:<port>', or a local interface IP"),
                );
                ok = false;
            }
            if ep.port == 0 {
                report.warn(
                    format!("{}.bind", prefix),
                    "forward bind port is 0 (OS will pick an ephemeral port)",
                    Some("set an explicit local listen port such as 1080 or 51820"),
                );
            }
            Some(ep)
        }
        Err(e) => {
            report.error(
                format!("{}.bind", prefix),
                e.to_string(),
                Some("format must be 'IPv4:port' (e.g. '127.0.0.1:1080' or '0.0.0.0:51820')"),
            );
            ok = false;
            None
        }
    };

    let redirect = match parse_host_port(&j.redirect, "forwarder.redirect") {
        Ok(ep) => {
            let ip = Ipv4Addr::from(ipv4_be_to_host(ep.addr_be));
            if is_bad_unicast_ipv4(ip) {
                report.error(
                    format!("{}.redirect", prefix),
                    format!(
                        "forwarder.redirect IP '{}' must be a reachable unicast IPv4 address",
                        ep.address
                    ),
                    Some("use the target service IP on the server side (e.g. '127.0.0.1:1080')"),
                );
                ok = false;
            }
            if ep.port == 0 {
                report.error(
                    format!("{}.redirect", prefix),
                    "forwarder.redirect port must be between 1 and 65535",
                    None,
                );
                ok = false;
            }
            Some(ep)
        }
        Err(e) => {
            report.error(
                format!("{}.redirect", prefix),
                e.to_string(),
                Some("format must be 'IPv4:port' (e.g. '127.0.0.1:51820')"),
            );
            ok = false;
            None
        }
    };

    let protocol = match parse_forward_protocol(j.protocol.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            report.error(
                format!("{}.protocol", prefix),
                e.to_string(),
                Some("use 'udp' (default), 'tcp', or 'both'"),
            );
            ok = false;
            ForwardProtocol::Udp
        }
    };

    if !ok {
        return None;
    }

    Some(Forwarder {
        bind: bind?,
        redirect: redirect?,
        protocol,
    })
}

#[cfg(test)]
fn build_api(j: JsonApi) -> Result<ApiEndpoint> {
    let mut report = ValidationReport::default();
    let api = validate_api(j, &mut report);
    if report.has_errors() {
        return Err(Error::Config(report.format_errors_compact()));
    }
    Ok(api)
}

// ---- helpers ----

fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(Error::Config(format!("invalid MAC '{}'", s)));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 2 {
            return Err(Error::Config(format!("invalid MAC '{}'", s)));
        }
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

fn detect_iface_mtu(name: &str) -> Option<u32> {
    let ifr = ioctl_ifreq(name, libc::SIOCGIFMTU as _)?;
    let mtu = unsafe { ifr.ifr_ifru.ifru_mtu };
    u32::try_from(mtu).ok()
}

fn detect_iface_is_up(name: &str) -> Option<bool> {
    let ifr = ioctl_ifreq(name, libc::SIOCGIFFLAGS as _)?;
    let flags = unsafe { ifr.ifr_ifru.ifru_flags as u32 };
    Some((flags & (libc::IFF_UP as u32)) != 0)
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

fn parse_strategy_strict(s: &str) -> Option<SelectStrategy> {
    match s.trim().to_ascii_lowercase().as_str() {
        "random" => Some(SelectStrategy::Random),
        "round_robin" => Some(SelectStrategy::RoundRobin),
        _ => None,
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
        "config loaded: mode={:?} peers={} policy_rules={} interfaces={} probe={}",
        cfg.mode,
        cfg.peers.len(),
        cfg.policy.len(),
        cfg.interfaces.len(),
        cfg.probe.is_some()
    );
    if let Some(ref probe) = cfg.probe {
        log_info!(
            "probe enabled: file='{}' blocks={} candidate_ips={} signature=<set>",
            probe.file_path,
            probe.pool.block_count(),
            probe.pool.total_hosts()
        );
    }
    for (i, rule) in cfg.policy.iter().enumerate() {
        log_debug!(
            "policy[{}]: tag={} out={} in={}",
            i,
            rule.tag,
            rule.outgoing_proto.mode,
            rule.incoming_modes_summary()
        );
    }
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
            interfaces: Some(vec![]),
            ..Default::default()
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
            _comment: None,
            bind: "0.0.0.0:9000".into(),
            redirect: "192.168.1.100:9000".into(),
            protocol: None,
        })
        .unwrap();
        assert_eq!(def.protocol, ForwardProtocol::Udp);
        assert!(def.protocol.allows_udp());
        assert!(!def.protocol.allows_tcp());

        let tcp = build_forwarder(JsonForwarder {
            _comment: None,
            bind: "0.0.0.0:8443".into(),
            redirect: "192.168.1.100:443".into(),
            protocol: Some("TCP".into()),
        })
        .unwrap();
        assert_eq!(tcp.protocol, ForwardProtocol::Tcp);
        assert!(!tcp.protocol.allows_udp());
        assert!(tcp.protocol.allows_tcp());

        let both = build_forwarder(JsonForwarder {
            _comment: None,
            bind: "0.0.0.0:5353".into(),
            redirect: "192.168.1.100:53".into(),
            protocol: Some("both".into()),
        })
        .unwrap();
        assert_eq!(both.protocol, ForwardProtocol::Both);
        assert!(both.protocol.allows_udp());
        assert!(both.protocol.allows_tcp());

        assert!(build_forwarder(JsonForwarder {
            _comment: None,
            bind: "0.0.0.0:9000".into(),
            redirect: "192.168.1.100:9000".into(),
            protocol: Some("sctp".into()),
        })
        .is_err());

        assert!(build_forwarder(JsonForwarder {
            _comment: None,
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

        // Explicitly empty ciphers list when enabled rejected
        assert!(build_encryption(Some(JsonEncryption {
            enabled: Some(true),
            ciphers: Some(vec![]),
            ..Default::default()
        }))
        .is_err());
    }

    #[test]
    fn test_extended_protocols_and_header_options_parsing() {
        // Common options work on all 9 protocols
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
                        ..Default::default()
                    }),
                }),
                false,
            )
            .unwrap();
            assert_eq!(p.mode, name);
            assert_eq!((p.ttl_min, p.ttl_max), (48, 128));
            // DSCP 46 (EF) is shifted into the upper 6 bits: 46 << 2 = 184 (0xB8).
            assert_eq!(p.dscp_tos, 46 << 2);
        }

        // Protocol-specific options succeed on their matching protocols
        let tcp = build_protocol(
            Some(JsonProtocol {
                name: Some("tcp".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    flags: Some("psh+ack".into()),
                    window: Some(serde_json::json!("16384-65535")),
                    tcp_mss: Some(1460),
                    tcp_wscale: Some(7),
                    tcp_sack: Some(true),
                    tcp_timestamps: Some(true),
                    ..Default::default()
                }),
            }),
            false,
        )
        .unwrap();
        assert_eq!((tcp.tcp_win_min, tcp.tcp_win_max), (16384, 65535));

        let gre = build_protocol(
            Some(JsonProtocol {
                name: Some("gre".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    gre_key: Some(serde_json::json!("0x12345678")),
                    gre_seq: Some(true),
                    ..Default::default()
                }),
            }),
            false,
        )
        .unwrap();
        assert_eq!(gre.gre_key, Some(0x1234_5678));

        let esp = build_protocol(
            Some(JsonProtocol {
                name: Some("esp".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    esp_spi: Some(serde_json::json!("0xdeadbeef")),
                    ..Default::default()
                }),
            }),
            false,
        )
        .unwrap();
        assert_eq!(esp.esp_spi, Some(0xDEAD_BEEF));

        let tls = build_protocol(
            Some(JsonProtocol {
                name: Some("tls".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    tls_version: Some(serde_json::json!("1.3")),
                    tcp_mss: Some(1460),
                    ..Default::default()
                }),
            }),
            false,
        )
        .unwrap();
        assert_eq!(tls.tls_version, 0x0303);

        let quic = build_protocol(
            Some(JsonProtocol {
                name: Some("quic".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    quic_dcid: Some("0102030405060708".into()),
                    ..Default::default()
                }),
            }),
            false,
        )
        .unwrap();
        assert_eq!(quic.quic_dcid_len, 8);

        let dns = build_protocol(
            Some(JsonProtocol {
                name: Some("dns".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    dns_domain: Some("static.example.org".into()),
                    dns_mode: Some("query".into()),
                    ..Default::default()
                }),
            }),
            false,
        )
        .unwrap();
        assert_eq!(dns.dns_domain, "static.example.org");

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

        // Mismatched protocol option rejected (e.g. quic_dcid on udp)
        assert!(build_protocol(
            Some(JsonProtocol {
                name: Some("udp".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    quic_dcid: Some("0102030405060708".into()),
                    ..Default::default()
                }),
            }),
            false,
        )
        .is_err());

        // Conflicting dscp + tos rejected
        assert!(build_protocol(
            Some(JsonProtocol {
                name: Some("udp".into()),
                mode: None,
                options: Some(JsonProtocolOptions {
                    dscp: Some(serde_json::json!(46)),
                    tos: Some(serde_json::json!(184)),
                    ..Default::default()
                }),
            }),
            false,
        )
        .is_err());
    }

    #[test]
    fn test_strict_validation_rejects_typos_and_misconfigurations() {
        // 1. Unknown JSON key (typo) rejected via deny_unknown_fields
        let (_, rep) = validate_str(
            r#"{ "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gatway_mac": "aa:bb:cc:dd:ee:ff" }] }"#,
            Mode::Server,
            false,
        );
        assert!(rep.has_errors());
        assert!(rep.format_human().contains("unknown field"));

        // 2. Server-side forwards rejected
        let (_, rep) = validate_str(
            r#"{
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
                "policy": [{ "tag": "default" }],
                "peers": [{
                    "hid": "client0001",
                    "address": "198.51.100.2",
                    "policy": "default",
                    "interface": "wan",
                    "forwards": [{ "bind": "127.0.0.1:1080", "redirect": "127.0.0.1:1080", "protocol": "tcp" }]
                }]
            }"#,
            Mode::Server,
            false,
        );
        assert!(rep.has_errors());
        assert!(rep
            .format_human()
            .contains("forwards belong only in client config"));

        // 3. Client-side forward bind collision rejected (0.0.0.0:1080 tcp overlaps 127.0.0.1:1080 both)
        let (_, rep) = validate_str(
            r#"{
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
                "policy": [{ "tag": "default" }],
                "peers": [{
                    "hid": "server0001",
                    "address": "198.51.100.1",
                    "policy": "default",
                    "interface": "wan",
                    "forwards": [
                        { "bind": "0.0.0.0:1080", "redirect": "127.0.0.1:1080", "protocol": "tcp" },
                        { "bind": "127.0.0.1:1080", "redirect": "127.0.0.1:1081", "protocol": "both" }
                    ]
                }]
            }"#,
            Mode::Client,
            false,
        );
        assert!(rep.has_errors());
        assert!(rep.format_human().contains("conflicts with"));

        // 4. Multiple errors collected in one pass (bad MAC, bad strategy, bad logger, bad flags, duplicate tags)
        let (_, rep) = validate_str(
            r#"{
                "logger": { "level": "loud", "driver": "file", "format": "xml" },
                "fastpath": { "mode": "turbo", "queues": 0 },
                "interfaces": [
                    { "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "ff:ff:ff:ff:ff:ff" },
                    { "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }
                ],
                "policy": [
                    {
                        "tag": "p1",
                        "outgoing": {
                            "source": { "subnets": ["10.0.0.0/8"], "exclude_private": true, "strategy": "round-robin" },
                            "protocol": { "name": "tcp", "options": { "flags": "psh+ak", "tcp_wscale": 99, "window": 0 } }
                        }
                    },
                    { "tag": "p1" }
                ],
                "peers": [
                    { "hid": "bad hid!  ", "address": "0.0.0.0", "policy": "p1", "interface": "wan" }
                ]
            }"#,
            Mode::Server,
            false,
        );
        assert!(
            rep.error_count() >= 10,
            "expected multi-diagnostic collection (>=10 errors), got {}:\n{}",
            rep.error_count(),
            rep.format_human()
        );

        // 5. Offline validation succeeds cleanly for a well-formed config even when eth0 doesn't exist
        let (cfg, rep) = validate_str(
            r#"{
                "_comment": "valid offline client config",
                "api": { "enabled": true, "address": "127.0.0.1", "port": 8081, "token": "a-very-strong-random-token-1234" },
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:11:22:33:44:55", "fragment_size": 1400 }],
                "policy": [{
                    "tag": "wg",
                    "encryption": { "enabled": false },
                    "outgoing": {
                        "source": { "subnets": ["198.51.100.0/24"], "strategy": "round_robin", "ports": { "dst": [443] } },
                        "protocol": { "name": "quic", "options": { "quic_dcid": "0102030405060708", "ttl": "64" } }
                    },
                    "incoming": {
                        "source": { "subnets": ["0.0.0.0/0"] },
                        "protocol": { "name": "quic", "options": { "quic_dcid": "0102030405060708" } }
                    }
                }],
                "peers": [{
                    "hid": "wgserver01",
                    "address": "203.0.113.10",
                    "policy": "wg",
                    "interface": "wan",
                    "forwards": [{ "bind": "127.0.0.1:51820", "redirect": "127.0.0.1:51820", "protocol": "udp" }]
                }]
            }"#,
            Mode::Client,
            false,
        );
        assert!(cfg.is_some(), "unexpected errors:\n{}", rep.format_human());
        assert_eq!(rep.error_count(), 0);
        assert_eq!(
            rep.warning_count(),
            0,
            "unexpected warnings:\n{}",
            rep.format_human()
        );
    }

    #[test]
    fn test_incoming_protocol_list_formats_and_validation() {
        // 1. Array of strings, mixed strings + objects with per-protocol options,
        //    protocol.name array, and plural `protocols` alias all parse cleanly.
        let (cfg, rep) = validate_str(
            r#"{
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
                "policy": [
                    {
                        "tag": "list_str",
                        "incoming": { "protocol": ["udp", "tls", "quic"] }
                    },
                    {
                        "tag": "list_mixed",
                        "incoming": {
                            "protocols": [
                                "udp",
                                { "name": "tcp", "options": { "flags": "psh+ack" } },
                                { "name": "quic", "options": { "quic_dcid": "0102030405060708" } }
                            ]
                        }
                    },
                    {
                        "tag": "name_array",
                        "incoming": {
                            "protocol": { "name": ["tcp", "tls"], "options": { "flags": "psh+ack" } }
                        }
                    },
                    {
                        "tag": "bare_string",
                        "incoming": { "protocol": "dns" }
                    }
                ],
                "peers": [
                    { "hid": "peer000001", "address": "198.51.100.1", "policy": "list_str", "interface": "wan" },
                    { "hid": "peer000002", "address": "198.51.100.2", "policy": "list_mixed", "interface": "wan" },
                    { "hid": "peer000003", "address": "198.51.100.3", "policy": "name_array", "interface": "wan" },
                    { "hid": "peer000004", "address": "198.51.100.4", "policy": "bare_string", "interface": "wan" }
                ]
            }"#,
            Mode::Server,
            false,
        );
        assert!(!rep.has_errors(), "{}", rep.format_human());
        assert_eq!(rep.warning_count(), 0, "{}", rep.format_human());
        let cfg = cfg.unwrap();
        assert_eq!(cfg.policy[0].incoming_modes_summary(), "[udp,tls,quic]");
        assert_eq!(cfg.policy[1].incoming_protos.len(), 3);
        assert_eq!(cfg.policy[1].incoming_protos[1].flags, "psh+ack");
        assert_eq!(cfg.policy[1].incoming_protos[2].quic_dcid_len, 8);
        assert_eq!(cfg.policy[2].incoming_modes_summary(), "[tcp,tls]");
        assert_eq!(cfg.policy[2].incoming_protos[0].flags, "psh+ack");
        assert_eq!(cfg.policy[2].incoming_protos[1].flags, "psh+ack");
        assert_eq!(cfg.policy[3].incoming_modes_summary(), "dns");

        // 2. Empty incoming protocol list is rejected
        let (_, rep) = validate_str(
            r#"{
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
                "policy": [{ "tag": "bad", "incoming": { "protocol": [] } }],
                "peers": [{ "hid": "peer000001", "address": "198.51.100.1", "policy": "bad", "interface": "wan" }]
            }"#,
            Mode::Server,
            false,
        );
        assert!(rep.has_errors());
        assert!(rep.format_human().contains("must not be empty"));

        // 3. Unknown protocol or mismatched option inside list is rejected
        let (_, rep) = validate_str(
            r#"{
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
                "policy": [{
                    "tag": "bad2",
                    "incoming": { "protocol": ["udp", "sctp", { "name": "dns", "options": { "flags": "psh" } }] }
                }],
                "peers": [{ "hid": "peer000001", "address": "198.51.100.1", "policy": "bad2", "interface": "wan" }]
            }"#,
            Mode::Server,
            false,
        );
        assert!(rep.error_count() >= 2, "{}", rep.format_human());

        // 4. Redundant 'any' or duplicate plain protocol emits warnings
        let (_, rep) = validate_str(
            r#"{
                "interfaces": [{ "tag": "wan", "incoming": "eth0", "outgoing": "eth0", "gateway_mac": "02:00:00:00:00:01" }],
                "policy": [{
                    "tag": "warnp",
                    "incoming": { "protocol": ["any", "udp", "udp"] }
                }],
                "peers": [{ "hid": "peer000001", "address": "198.51.100.1", "policy": "warnp", "interface": "wan" }]
            }"#,
            Mode::Server,
            false,
        );
        assert!(!rep.has_errors(), "{}", rep.format_human());
        assert!(rep.warning_count() >= 2, "{}", rep.format_human());
    }
}
