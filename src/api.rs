//! Embedded HTTP/1.1 management API.
//!
//! Single-threaded, epoll-driven, no external HTTP lib.
//! All endpoints require `Authorization: Bearer <token>` (read dynamically from
//! `RcuCell<Config>` so hot-reload rotates tokens without restart).
//!
//! Routes:
//!   GET  /metrics           → Prometheus text
//!   GET  /metrics/json      → JSON snapshot
//!   GET  /status            → one-line OK + uptime
//!   POST /reload            → hot-reload config (body ignored)
//!   POST /loglevel          → body: {"level":"debug"}

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use crate::{
    config::Config,
    epoll::Epoll,
    error::{Error, Result},
    logger, metrics,
    rcu::RcuCell,
};

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = u8::from(a.len() != b.len());
    for i in 0..max_len {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

const MAX_CONNS: usize = 32;
const READ_CHUNK: usize = 4096;
const MAX_REQ_BYTES: usize = 64 * 1024;
const POLL_TIMEOUT_MS: i32 = 1_000;
const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

struct ConnState {
    stream: TcpStream,
    read_buf: Vec<u8>,
    write_buf: Option<Vec<u8>>,
    write_off: usize,
    last_active: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum FrameStatus {
    Incomplete,
    Complete(usize),
    TooLarge,
    Invalid,
}

fn check_request_complete(buf: &[u8]) -> FrameStatus {
    let Some(header_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > MAX_REQ_BYTES {
            FrameStatus::TooLarge
        } else {
            FrameStatus::Incomplete
        };
    };
    let header_end = header_pos + 4;
    let header_str = String::from_utf8_lossy(&buf[..header_pos]);

    let mut content_len: usize = 0;
    for line in header_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                match val.trim().parse::<usize>() {
                    Ok(n) => content_len = n,
                    Err(_) => return FrameStatus::Invalid,
                }
            }
        }
    }

    let Some(total) = header_end.checked_add(content_len) else {
        return FrameStatus::TooLarge;
    };
    if total > MAX_REQ_BYTES {
        return FrameStatus::TooLarge;
    }
    if buf.len() >= total {
        FrameStatus::Complete(total)
    } else {
        FrameStatus::Incomplete
    }
}

pub struct ApiServer {
    listener: TcpListener,
    cfg: Arc<RcuCell<Config>>,
    start_time: Instant,
    reload_tx: std::sync::mpsc::SyncSender<()>,
}

impl ApiServer {
    pub fn new(
        bind: &str,
        port: u16,
        cfg: Arc<RcuCell<Config>>,
        reload_tx: std::sync::mpsc::SyncSender<()>,
    ) -> Result<Self> {
        if bind != "127.0.0.1" && bind != "::1" && bind != "localhost" {
            log_warn!(
                "api: binding plaintext HTTP management API on non-loopback address {}:{}",
                bind,
                port
            );
        }
        let addr = format!("{}:{}", bind, port);
        let listener =
            TcpListener::bind(&addr).map_err(|e| Error::Api(format!("bind {}: {}", addr, e)))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| Error::Api(format!("set_nonblocking {}: {}", addr, e)))?;
        log_info!("api: listening on {}", addr);
        Ok(Self {
            listener,
            cfg,
            start_time: Instant::now(),
            reload_tx,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Run the server loop until `running` goes false.
    pub fn run(&self, running: Arc<AtomicBool>) {
        let epoll = match Epoll::new() {
            Ok(ep) => ep,
            Err(e) => {
                log_error!("api: {}", e);
                return;
            }
        };

        let listen_fd = self.listener.as_raw_fd();
        if let Err(e) = epoll.add(listen_fd, libc::EPOLLIN as u32, listen_fd as u64) {
            log_error!("api: failed to register listener: {}", e);
            return;
        }

        let mut conns: HashMap<RawFd, ConnState> = HashMap::new();
        let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; MAX_CONNS + 1];

        while running.load(Ordering::Acquire) {
            let n = match epoll.wait(&mut events, POLL_TIMEOUT_MS) {
                Ok(n) => n,
                Err(e) => {
                    log_error!("api: {}", e);
                    break;
                }
            };

            for ev in &events[..n] {
                let fd = ev.u64 as RawFd;
                if fd == listen_fd {
                    self.accept_pending(&epoll, &mut conns);
                } else {
                    let close = self.service_conn(&epoll, fd, ev.events, &mut conns);
                    if close {
                        let _ = epoll.del(fd);
                        conns.remove(&fd);
                    }
                }
            }

            // Sweep idle connections to prevent MAX_CONNS slot exhaustion.
            let expired: Vec<RawFd> = conns
                .iter()
                .filter(|(_, c)| c.last_active.elapsed() >= CONN_IDLE_TIMEOUT)
                .map(|(&fd, _)| fd)
                .collect();
            for fd in expired {
                let _ = epoll.del(fd);
                conns.remove(&fd);
                log_debug!("api: closed idle connection fd={}", fd);
            }
        }

        log_info!("api: server stopped");
    }

    fn accept_pending(&self, epoll: &Epoll, conns: &mut HashMap<RawFd, ConnState>) {
        loop {
            match self.listener.accept() {
                Ok((stream, addr)) => {
                    if conns.len() >= MAX_CONNS {
                        log_warn!("api: max connections reached, dropping {}", addr);
                        drop(stream);
                        continue;
                    }
                    if let Err(e) = stream.set_nonblocking(true) {
                        log_warn!("api: set_nonblocking {}: {}", addr, e);
                        drop(stream);
                        continue;
                    }
                    let cfd = stream.as_raw_fd();
                    if let Err(e) = epoll.add(cfd, libc::EPOLLIN as u32, cfd as u64) {
                        log_error!("api: epoll add {}: {}", addr, e);
                        drop(stream);
                        continue;
                    }
                    log_debug!("api: accept {}", addr);
                    conns.insert(
                        cfd,
                        ConnState {
                            stream,
                            read_buf: Vec::with_capacity(1024),
                            write_buf: None,
                            write_off: 0,
                            last_active: Instant::now(),
                        },
                    );
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    log_error!("api: accept: {}", e);
                    break;
                }
            }
        }
    }

    /// Returns `true` when the connection should be closed and removed.
    fn service_conn(
        &self,
        epoll: &Epoll,
        fd: RawFd,
        events: u32,
        conns: &mut HashMap<RawFd, ConnState>,
    ) -> bool {
        let Some(conn) = conns.get_mut(&fd) else {
            return true;
        };

        if (events & (libc::EPOLLERR as u32 | libc::EPOLLHUP as u32)) != 0
            && conn.write_buf.is_none()
        {
            return true;
        }

        if conn.write_buf.is_none() && (events & libc::EPOLLIN as u32) != 0 {
            let mut tmp = [0u8; READ_CHUNK];
            loop {
                match conn.stream.read(&mut tmp) {
                    Ok(0) => {
                        if conn.read_buf.is_empty() {
                            return true;
                        }
                        break;
                    }
                    Ok(m) => {
                        conn.last_active = Instant::now();
                        conn.read_buf.extend_from_slice(&tmp[..m]);
                        if conn.read_buf.len() > MAX_REQ_BYTES {
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return true,
                }
            }

            let resp_str = match check_request_complete(&conn.read_buf) {
                FrameStatus::Incomplete => return false,
                FrameStatus::TooLarge => self.resp(413, "text/plain", "Payload Too Large"),
                FrameStatus::Invalid => self.resp(400, "text/plain", "Bad Request"),
                FrameStatus::Complete(len) => {
                    let req = String::from_utf8_lossy(&conn.read_buf[..len]);
                    self.handle(&req)
                }
            };
            conn.write_buf = Some(resp_str.into_bytes());
            conn.write_off = 0;
        }

        if let Some(ref buf) = conn.write_buf {
            while conn.write_off < buf.len() {
                match conn.stream.write(&buf[conn.write_off..]) {
                    Ok(0) => return true,
                    Ok(m) => {
                        conn.write_off += m;
                        conn.last_active = Instant::now();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if epoll.modify(fd, libc::EPOLLOUT as u32, fd as u64).is_err() {
                            return true;
                        }
                        return false;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return true,
                }
            }
            return true;
        }

        false
    }

    fn handle(&self, raw: &str) -> String {
        let mut lines = raw.lines();
        let request_line = match lines.next() {
            Some(l) => l,
            None => return self.resp(400, "text/plain", "Bad Request"),
        };
        let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
        if parts.len() < 2 {
            return self.resp(400, "text/plain", "Bad Request");
        }
        let method = parts[0];
        let path = parts[1];

        let current_cfg = self.cfg.load();
        let expected_token = current_cfg.api.token.as_bytes();

        // Check Authorization header (RFC 9110 case-insensitive header name)
        let mut authed = false;
        if !expected_token.is_empty() {
            for line in lines {
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("authorization") {
                        let v = value.trim();
                        if let Some(tok) = v
                            .strip_prefix("Bearer ")
                            .or_else(|| v.strip_prefix("bearer "))
                        {
                            if constant_time_eq(tok.trim().as_bytes(), expected_token) {
                                authed = true;
                            }
                        }
                    }
                }
            }
        }
        if !authed {
            return self.resp(401, "text/plain", "Unauthorized");
        }

        match (method, path) {
            ("GET", "/metrics") => {
                let snap = metrics::global().snapshot();
                self.resp(200, "text/plain; version=0.0.4", &snap.to_prometheus())
            }
            ("GET", "/metrics/json") => {
                match serde_json::to_string_pretty(&metrics::global().snapshot()) {
                    Ok(json) => self.resp(200, "application/json", &json),
                    Err(e) => self.resp(500, "text/plain", &format!("json error: {}", e)),
                }
            }
            ("GET", "/status") => {
                let up = self.start_time.elapsed().as_secs();
                self.resp(200, "text/plain", &format!("OK uptime={}s", up))
            }
            ("POST", "/reload") => match self.reload_tx.try_send(()) {
                Ok(_) => self.resp(200, "text/plain", "reload queued"),
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    self.resp(503, "text/plain", "reload already pending")
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    self.resp(500, "text/plain", "reload channel disconnected")
                }
            },
            ("POST", "/loglevel") => {
                if let Some(body_start) = raw.find("\r\n\r\n") {
                    let body = &raw[body_start + 4..];
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                        if let Some(level_str) = v["level"].as_str() {
                            return match logger::Level::parse_strict(level_str) {
                                Some(level) => {
                                    logger::set_level(level);
                                    self.resp(
                                        200,
                                        "text/plain",
                                        &format!("level set to {}", level.canonical_name()),
                                    )
                                }
                                None => self.resp(
                                    400,
                                    "text/plain",
                                    "invalid log level (expected trace|debug|info|warn|error|fatal)",
                                ),
                            };
                        }
                    }
                }
                self.resp(400, "text/plain", "expected {\"level\":\"...\"}")
            }
            _ => self.resp(404, "text/plain", "Not Found"),
        }
    }

    fn resp(&self, status: u16, content_type: &str, body: &str) -> String {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            413 => "Payload Too Large",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Unknown",
        };
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            reason,
            content_type,
            body.len(),
            body
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiEndpoint, FastpathSettings, LoggerSettings, Mode};

    fn make_test_config(token: &str) -> Config {
        Config {
            mode: Mode::Server,
            config_path: "test.json".into(),
            api: ApiEndpoint {
                address: "127.0.0.1".into(),
                port: 0,
                token: token.into(),
                enabled: true,
            },
            peers: Vec::new(),
            hid_map: HashMap::new(),
            policy: Vec::new(),
            interfaces: Vec::new(),
            fastpath: FastpathSettings::default(),
            logger: LoggerSettings::default(),
            probe: None,
        }
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
    }

    #[test]
    fn test_check_request_complete_framing() {
        assert_eq!(
            check_request_complete(b"GET /status HTTP/1.1\r\n"),
            FrameStatus::Incomplete
        );
        let simple = b"GET /status HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(
            check_request_complete(simple),
            FrameStatus::Complete(simple.len())
        );

        let partial_body = b"POST /loglevel HTTP/1.1\r\nContent-Length: 17\r\n\r\n{\"level\":";
        assert_eq!(
            check_request_complete(partial_body),
            FrameStatus::Incomplete
        );

        let full_body =
            b"POST /loglevel HTTP/1.1\r\nContent-Length: 17\r\n\r\n{\"level\":\"debug\"}";
        assert_eq!(
            check_request_complete(full_body),
            FrameStatus::Complete(full_body.len())
        );

        let huge = b"POST /loglevel HTTP/1.1\r\nContent-Length: 999999\r\n\r\n";
        assert_eq!(check_request_complete(huge), FrameStatus::TooLarge);
    }

    #[test]
    fn test_api_token_rotation_case_insensitive_auth_and_empty_fail_closed() {
        let rcu = Arc::new(RcuCell::new(make_test_config("token-v1")));
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        let srv = ApiServer::new("127.0.0.1", 0, Arc::clone(&rcu), tx).unwrap();

        let req_v1_lower = "GET /status HTTP/1.1\r\nauthorization: Bearer token-v1\r\n\r\n";
        let req_v2 = "GET /status HTTP/1.1\r\nAuthorization: Bearer token-v2\r\n\r\n";
        assert!(srv.handle(req_v1_lower).starts_with("HTTP/1.1 200 OK"));
        assert!(srv.handle(req_v2).starts_with("HTTP/1.1 401 Unauthorized"));

        // Rotate token via RcuCell::swap
        rcu.swap(make_test_config("token-v2"));
        assert!(srv
            .handle(req_v1_lower)
            .starts_with("HTTP/1.1 401 Unauthorized"));
        assert!(srv.handle(req_v2).starts_with("HTTP/1.1 200 OK"));

        // Empty token fails closed
        rcu.swap(make_test_config(""));
        let req_empty = "GET /status HTTP/1.1\r\nAuthorization: Bearer \r\n\r\n";
        assert!(srv
            .handle(req_empty)
            .starts_with("HTTP/1.1 401 Unauthorized"));
    }

    #[test]
    fn test_api_reload_and_loglevel_validation() {
        let rcu = Arc::new(RcuCell::new(make_test_config("tok")));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let srv = ApiServer::new("127.0.0.1", 0, Arc::clone(&rcu), tx).unwrap();

        let reload_req = "POST /reload HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n";
        assert!(srv.handle(reload_req).starts_with("HTTP/1.1 200 OK"));
        // Second call while channel is full returns 503
        assert!(srv
            .handle(reload_req)
            .starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(rx.try_recv().is_ok());

        // Drop receiver -> 500 Disconnected
        drop(rx);
        assert!(srv
            .handle(reload_req)
            .starts_with("HTTP/1.1 500 Internal Server Error"));

        // Invalid loglevel returns 400; valid returns 200
        let prev = logger::get_level();
        let bad_lvl =
            "POST /loglevel HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n{\"level\":\"bogus\"}";
        assert!(srv.handle(bad_lvl).starts_with("HTTP/1.1 400 Bad Request"));
        let ok_lvl =
            "POST /loglevel HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n{\"level\":\"warn\"}";
        assert!(srv.handle(ok_lvl).starts_with("HTTP/1.1 200 OK"));
        logger::set_level(prev);
    }

    #[test]
    fn test_loopback_split_post_body_succeeds() {
        let prev = logger::get_level();
        let rcu = Arc::new(RcuCell::new(make_test_config("split-tok")));
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        let srv = ApiServer::new("127.0.0.1", 0, Arc::clone(&rcu), tx).unwrap();
        let addr = srv.local_addr().unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let r_bg = Arc::clone(&running);

        let handle = std::thread::spawn(move || srv.run(r_bg));

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let body = r#"{"level":"info"}"#;
        let headers = format!(
            "POST /loglevel HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer split-tok\r\nContent-Length: {}\r\n\r\n",
            addr,
            body.len()
        );
        stream.write_all(headers.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        stream.write_all(body.as_bytes()).unwrap();

        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected resp: {}",
            resp
        );

        running.store(false, Ordering::Release);
        let _ = TcpStream::connect(addr); // wake epoll_wait immediately
        handle.join().unwrap();
        logger::set_level(prev);
    }
}
