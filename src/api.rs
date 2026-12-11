//! Embedded HTTP/1.1 management API.
//!
//! Single-threaded, epoll-driven, no external HTTP lib.
//! All endpoints require `Authorization: Bearer <token>`.
//!
//! Routes:
//!   GET  /metrics           → Prometheus text
//!   GET  /metrics/json      → JSON snapshot
//!   GET  /status            → one-line OK + uptime
//!   POST /reload            → hot-reload config (body ignored)
//!   POST /loglevel          → body: {"level":"debug"}

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Instant;

use crate::{
    error::{Error, Result},
    logger, metrics,
};

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

const MAX_CONNS: usize = 32;
const BUF_SIZE: usize = 8192;
const TIMEOUT_MS: i32 = 10_000;

pub struct ApiServer {
    listener: TcpListener,
    token: String,
    start_time: Instant,
    // Channel to trigger config reload
    reload_tx: std::sync::mpsc::SyncSender<()>,
}

impl ApiServer {
    pub fn new(
        bind: &str,
        port: u16,
        token: String,
        reload_tx: std::sync::mpsc::SyncSender<()>,
    ) -> Result<Self> {
        let addr = format!("{}:{}", bind, port);
        let listener =
            TcpListener::bind(&addr).map_err(|e| Error::Api(format!("bind {}: {}", addr, e)))?;
        listener.set_nonblocking(true).ok();
        log_info!("api: listening on {}", addr);
        Ok(Self {
            listener,
            token,
            start_time: Instant::now(),
            reload_tx,
        })
    }

    /// Run the server loop until `running` goes false.
    pub fn run(&self, running: Arc<AtomicBool>) {
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epfd < 0 {
            log_error!("api: epoll_create1 failed");
            return;
        }

        // Add listener fd
        let listen_fd = self.listener.as_raw_fd();
        self.epoll_add(epfd, listen_fd, libc::EPOLLIN as u32);

        let mut conns: HashMap<RawFd, TcpStream> = HashMap::new();
        let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; MAX_CONNS + 1];

        while running.load(Ordering::Acquire) {
            let n = unsafe {
                libc::epoll_wait(epfd, events.as_mut_ptr(), events.len() as i32, TIMEOUT_MS)
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                log_error!("api: epoll_wait: {}", e);
                break;
            }
            for ev in &events[..n as usize] {
                let fd = ev.u64 as RawFd;
                if fd == listen_fd {
                    // Accept new connection
                    match self.listener.accept() {
                        Ok((stream, addr)) => {
                            stream.set_nonblocking(true).ok();
                            let cfd = stream.as_raw_fd();
                            if conns.len() >= MAX_CONNS {
                                log_warn!("api: max connections reached, dropping {}", addr);
                                drop(stream);
                                continue;
                            }
                            self.epoll_add(epfd, cfd, libc::EPOLLIN as u32);
                            log_debug!("api: accept {}", addr);
                            conns.insert(cfd, stream);
                        }
                        Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {}
                        Err(e) => log_error!("api: accept: {}", e),
                    }
                } else if let Some(stream) = conns.get_mut(&fd) {
                    // Read and handle request
                    let mut buf = [0u8; BUF_SIZE];
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            self.epoll_del(epfd, fd);
                            conns.remove(&fd);
                        }
                        Ok(n) => {
                            // Accumulate until we have a complete header block.
                            let mut acc = buf[..n].to_vec();
                            while !acc.windows(4).any(|w| w == b"\r\n\r\n")
                                && acc.len() < BUF_SIZE * 8
                            {
                                let mut tmp = [0u8; 512];
                                match stream.read(&mut tmp) {
                                    Ok(0) | Err(_) => break,
                                    Ok(m) => acc.extend_from_slice(&tmp[..m]),
                                }
                            }
                            let req = String::from_utf8_lossy(&acc);
                            let resp = self.handle(&req);
                            let _ = stream.write_all(resp.as_bytes());
                            self.epoll_del(epfd, fd);
                            conns.remove(&fd);
                        }
                    }
                }
            }
        }

        unsafe {
            libc::close(epfd);
        }
        log_info!("api: server stopped");
    }

    fn handle(&self, raw: &str) -> String {
        // Parse first line: METHOD PATH HTTP/1.1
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

        // Check Authorization header
        let mut authed = false;
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some(val) = line.strip_prefix("Authorization: Bearer ") {
                if constant_time_eq(val.trim().as_bytes(), self.token.as_bytes()) {
                    authed = true;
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
                Err(_) => self.resp(503, "text/plain", "reload already pending"),
            },
            ("POST", "/loglevel") => {
                // body: {"level":"debug"}
                // Parse body from raw request
                if let Some(body_start) = raw.find("\r\n\r\n") {
                    let body = &raw[body_start + 4..];
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                        if let Some(level_str) = v["level"].as_str() {
                            let level = logger::Level::from_str(level_str);
                            logger::set_level(level);
                            return self.resp(
                                200,
                                "text/plain",
                                &format!("level set to {}", level_str),
                            );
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
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Unknown",
        };
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status, reason, content_type, body.len(), body
        )
    }

    fn epoll_add(&self, epfd: RawFd, fd: RawFd, events: u32) {
        let mut ev = libc::epoll_event {
            events,
            u64: fd as u64,
        };
        unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev);
        }
    }

    fn epoll_del(&self, epfd: RawFd, fd: RawFd) {
        unsafe {
            libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut());
        }
    }
}
