//! Server mode — level-triggered epoll loop, `recvmmsg` batching, L3-routable
//! outer packet decapsulation/encapsulation, and bidirectional UDP & TCP
//! forwarding to client-specified redirect destinations.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use libc::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};

use crate::{
    config::{Config, Mode, HID_LEN},
    crypto::{CipherSuite, HANDSHAKE_RETRY_INTERVAL},
    epoll::Epoll,
    error::{Error, Result},
    metrics,
    pool::DEFAULT_BUF_SIZE,
    probe::{ProbeManager, ProbeTxAction},
    raw_socket::{RawSocket, RxBatch, MAX_BATCH},
    rcu::RcuCell,
    tunnel::{
        bind_udp_nonblocking, check_tcp_connect_error, connect_tcp_nonblocking, decode_wire_frame,
        decrypt_if_needed, resolve_iface_index, send_tunnel_packet_with_src, DecodeOutcome,
        DecryptResult, FragReassembler, MsgType, PeerTxState, TcpStreamState, TunnelHeader,
        WireScratch, DIR_C2S, DIR_S2C, MAX_TCP_CHUNK, MAX_UDP_PAYLOAD, TCP_MAX_RETRIES,
        TCP_RETRANSMIT_INTERVAL, UDP_SESSION_TIMEOUT,
    },
};

const EPOLL_EVENTS: usize = 128;
const MAX_BATCHES_PER_POLL: usize = 2;
const EPOLL_TIMEOUT_MS: i32 = 50;
const MAX_UDP_SESSIONS: usize = 4096;
const MAX_TCP_SESSIONS: usize = 2048;

const TOK_RAW_RX: u64 = 1;
const TOK_UDP_SESSION: u64 = 2;
const TOK_TCP_SESSION: u64 = 3;

#[inline]
fn encode_token(kind: u64, id: u64) -> u64 {
    (kind << 60) | (id & ((1u64 << 60) - 1))
}

#[inline]
fn decode_token(token: u64) -> (u64, u64) {
    (token >> 60, token & ((1u64 << 60) - 1))
}

struct IfaceSockets {
    incoming: RawSocket,
    outgoing: Option<RawSocket>,
}

impl IfaceSockets {
    fn tx(&self) -> &RawSocket {
        self.outgoing.as_ref().unwrap_or(&self.incoming)
    }
}

struct UdpSession {
    hid: [u8; HID_LEN],
    session_id: u32,
    redirect_ip: [u8; 4],
    redirect_port: u16,
    socket: UdpSocket,
    last_activity: Instant,
}

struct TcpSession {
    hid: [u8; HID_LEN],
    session_id: u32,
    redirect_ip: [u8; 4],
    redirect_port: u16,
    stream: TcpStream,
    connected: bool,
    state: TcpStreamState,
    last_epoll_events: u32,
}

struct ServerState {
    next_tok_id: u64,
    udp_index: HashMap<([u8; HID_LEN], u32), u64>,
    udp_by_tok: HashMap<u64, UdpSession>,
    tcp_index: HashMap<([u8; HID_LEN], u32), u64>,
    tcp_by_tok: HashMap<u64, TcpSession>,
    peer_tx: HashMap<[u8; HID_LEN], PeerTxState>,
    probe: Option<ProbeManager>,
    reassembler: FragReassembler,
    scratch: WireScratch,
}

impl ServerState {
    fn new(cfg: &Config) -> Self {
        let probe = cfg
            .probe
            .clone()
            .map(|p| ProbeManager::new(Mode::Server, DIR_S2C, p));
        Self {
            next_tok_id: 1,
            udp_index: HashMap::new(),
            udp_by_tok: HashMap::new(),
            tcp_index: HashMap::new(),
            tcp_by_tok: HashMap::new(),
            peer_tx: HashMap::new(),
            probe,
            reassembler: FragReassembler::new(),
            scratch: WireScratch::new(),
        }
    }

    fn alloc_tok(&mut self) -> u64 {
        let id = self.next_tok_id;
        self.next_tok_id = self.next_tok_id.wrapping_add(1).max(1);
        id
    }

    fn send_probe_actions(
        &mut self,
        actions: Vec<ProbeTxAction>,
        sockets: &[IfaceSockets],
        cfg: &Config,
    ) {
        for act in actions {
            let Some(&peer_idx) = cfg.hid_map.get(&act.hid) else {
                continue;
            };
            let Some(peer) = cfg.peers.get(peer_idx) else {
                continue;
            };
            let iface_count = sockets.len().min(cfg.interfaces.len());
            let Some(iface_idx) = resolve_iface_index(peer.interface_index, iface_count) else {
                metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let policy = if peer.policy_index >= 0 {
                cfg.policy.get(peer.policy_index as usize)
            } else {
                None
            };
            let hdr = TunnelHeader {
                hid: act.hid,
                redirect_ip: [0; 4],
                redirect_port: 0,
                direction: DIR_S2C,
                msg_type: act.msg_type,
                crypto_suite: CipherSuite::None,
                session_id: 0,
                seq: 0,
                payload_len: act.payload.len() as u16,
            };
            let tx = self.peer_tx.entry(act.hid).or_default();
            send_tunnel_packet_with_src(
                sockets[iface_idx].tx(),
                &cfg.interfaces[iface_idx],
                peer,
                policy,
                &hdr,
                &act.payload,
                tx,
                &mut self.scratch,
                Some(act.src_ip),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_to_peer(
        &mut self,
        hid: &[u8; HID_LEN],
        redirect_ip: [u8; 4],
        redirect_port: u16,
        msg_type: MsgType,
        session_id: u32,
        seq: u32,
        payload: &[u8],
        sockets: &[IfaceSockets],
        cfg: &Config,
    ) {
        let src_ip_override = if let Some(ref pm) = self.probe {
            match pm.active_src_ip(hid) {
                Some(ip) => Some(ip),
                None => return,
            }
        } else {
            None
        };
        let Some(&peer_idx) = cfg.hid_map.get(hid) else {
            return;
        };
        let Some(peer) = cfg.peers.get(peer_idx) else {
            return;
        };
        let iface_count = sockets.len().min(cfg.interfaces.len());
        let Some(iface_idx) = resolve_iface_index(peer.interface_index, iface_count) else {
            metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let policy = if peer.policy_index >= 0 {
            cfg.policy.get(peer.policy_index as usize)
        } else {
            None
        };
        let hdr = TunnelHeader {
            hid: *hid,
            redirect_ip,
            redirect_port,
            direction: DIR_S2C,
            msg_type,
            crypto_suite: CipherSuite::None,
            session_id,
            seq,
            payload_len: payload.len() as u16,
        };
        let tx = self.peer_tx.entry(*hid).or_default();
        send_tunnel_packet_with_src(
            sockets[iface_idx].tx(),
            &cfg.interfaces[iface_idx],
            peer,
            policy,
            &hdr,
            payload,
            tx,
            &mut self.scratch,
            src_ip_override,
        );
    }

    fn remove_udp(&mut self, tok_id: u64, epoll: &Epoll) {
        if let Some(sess) = self.udp_by_tok.remove(&tok_id) {
            let _ = epoll.del(sess.socket.as_raw_fd());
            self.udp_index.remove(&(sess.hid, sess.session_id));
        }
    }

    fn remove_tcp(&mut self, tok_id: u64, epoll: &Epoll) {
        if let Some(sess) = self.tcp_by_tok.remove(&tok_id) {
            let _ = epoll.del(sess.stream.as_raw_fd());
            self.tcp_index.remove(&(sess.hid, sess.session_id));
        }
    }

    fn sync_tcp_epoll(sess: &mut TcpSession, tok_id: u64, epoll: &Epoll) {
        let desired = sess.state.desired_epoll_events(sess.connected);
        if desired != sess.last_epoll_events
            && epoll
                .modify(
                    sess.stream.as_raw_fd(),
                    desired,
                    encode_token(TOK_TCP_SESSION, tok_id),
                )
                .is_ok()
        {
            sess.last_epoll_events = desired;
        }
    }
}

pub fn run(rcu_cfg: Arc<RcuCell<Config>>, running: Arc<AtomicBool>) -> Result<()> {
    let mut cfg = rcu_cfg.load();
    if cfg.interfaces.is_empty() {
        return Err(Error::Config("server: no interfaces configured".into()));
    }

    let mut sockets: Vec<IfaceSockets> = Vec::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        let incoming = RawSocket::open(
            &iface.incoming_name,
            iface.incoming_index,
            Some(16 * 1024 * 1024),
            Some(16 * 1024 * 1024),
        )?;
        let outgoing = if iface.outgoing_index != iface.incoming_index {
            Some(RawSocket::open(
                &iface.outgoing_name,
                iface.outgoing_index,
                Some(16 * 1024 * 1024),
                Some(16 * 1024 * 1024),
            )?)
        } else {
            None
        };
        sockets.push(IfaceSockets { incoming, outgoing });
    }

    let epoll = Epoll::new()?;
    for (idx, pair) in sockets.iter().enumerate() {
        epoll.add(
            pair.incoming.fd(),
            EPOLLIN as u32,
            encode_token(TOK_RAW_RX, idx as u64),
        )?;
    }

    log_info!(
        "server: started on {} interface(s), {} peer(s)",
        sockets.len(),
        cfg.peers.len()
    );

    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EPOLL_EVENTS];
    let mut rx_batch = RxBatch::new(MAX_BATCH, DEFAULT_BUF_SIZE as usize);
    let mut local_buf = vec![0u8; MAX_UDP_PAYLOAD];
    let mut state = ServerState::new(&cfg);
    let mut last_epoch = crate::rcu::current_epoch();
    let mut last_probe_tick = Instant::now();
    let mut last_retransmit = Instant::now();
    let mut last_gc = Instant::now();

    while running.load(Ordering::Acquire) {
        let n = match epoll.wait(&mut events, EPOLL_TIMEOUT_MS) {
            Ok(n) => n,
            Err(e) => {
                log_error!("server: {}", e);
                break;
            }
        };

        let cur_epoch = crate::rcu::current_epoch();
        if cur_epoch != last_epoch {
            cfg = rcu_cfg.load();
            last_epoch = cur_epoch;
            match (&mut state.probe, cfg.probe.clone()) {
                (Some(pm), Some(pc)) => pm.update_config(pc),
                (None, Some(pc)) => {
                    state.probe = Some(ProbeManager::new(Mode::Server, DIR_S2C, pc))
                }
                (_, None) => state.probe = None,
            }
        }

        let now = Instant::now();

        for ev in &events[..n] {
            let (kind, id) = decode_token(ev.u64);
            match kind {
                TOK_RAW_RX => {
                    let Some(pair) = sockets.get(id as usize) else {
                        continue;
                    };
                    for _ in 0..MAX_BATCHES_PER_POLL {
                        match pair.incoming.recv_into(&mut rx_batch) {
                            Ok(0) => break,
                            Ok(rcvd) => {
                                for i in 0..rcvd {
                                    let frame = rx_batch.frame_mut(i);
                                    if frame.is_empty() {
                                        continue;
                                    }
                                    metrics::global()
                                        .pkts_in_wire
                                        .fetch_add(1, Ordering::Relaxed);
                                    metrics::global().pkts_in.fetch_add(1, Ordering::Relaxed);
                                    metrics::global()
                                        .bytes_in
                                        .fetch_add(frame.len() as u64, Ordering::Relaxed);
                                    handle_wire_frame(
                                        frame, &sockets, &cfg, &epoll, &mut state, now,
                                    );
                                }
                            }
                            Err(Error::WouldBlock) => break,
                            Err(e) => {
                                log_error!("server: recv: {}", e);
                                break;
                            }
                        }
                    }
                }
                TOK_UDP_SESSION => {
                    handle_udp_reply(id, &sockets, &cfg, &mut state, &mut local_buf, now);
                }
                TOK_TCP_SESSION => {
                    handle_tcp_event(
                        id,
                        ev.events,
                        &sockets,
                        &cfg,
                        &epoll,
                        &mut state,
                        &mut local_buf,
                        now,
                    );
                }
                _ => {}
            }
        }

        if state.probe.is_some()
            && now.saturating_duration_since(last_probe_tick) >= Duration::from_millis(50)
        {
            last_probe_tick = now;
            let actions = state
                .probe
                .as_mut()
                .map(|pm| pm.tick(&cfg, now))
                .unwrap_or_default();
            if !actions.is_empty() {
                state.send_probe_actions(actions, &sockets, &cfg);
            }
        }

        if now.saturating_duration_since(last_retransmit) >= Duration::from_millis(100) {
            last_retransmit = now;
            pump_tcp_retransmits(&sockets, &cfg, &epoll, &mut state, now);
        }

        if now.saturating_duration_since(last_gc) >= Duration::from_secs(1) {
            last_gc = now;
            gc_idle_sessions(&sockets, &cfg, &epoll, &mut state, now);
        }
    }

    log_info!("server: stopped");
    Ok(())
}

fn handle_wire_frame(
    frame: &[u8],
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    let outcome = decode_wire_frame(
        frame,
        DIR_C2S,
        cfg,
        &mut state.reassembler,
        &mut state.scratch.reassembled,
        now,
    );

    let (peer_idx, src_ip, hdr, wire_payload) = match outcome {
        DecodeOutcome::Matched {
            peer_idx,
            src_ip,
            header,
            payload,
        } => (peer_idx, src_ip, header, payload.to_vec()),
        DecodeOutcome::Ignored => return,
        DecodeOutcome::DroppedFilter => {
            metrics::global()
                .drop_filter
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        DecodeOutcome::DroppedParse => {
            metrics::global().drop_parse.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    let policy = cfg.peers.get(peer_idx).and_then(|p| {
        if p.policy_index >= 0 {
            cfg.policy.get(p.policy_index as usize)
        } else {
            None
        }
    });

    let payload_owned = {
        let tx = state.peer_tx.entry(hdr.hid).or_default();
        match decrypt_if_needed(policy, &hdr, &wire_payload, tx, now) {
            DecryptResult::Plaintext => {
                if let Some(ref mut pm) = state.probe {
                    pm.on_data_rx(&hdr.hid, src_ip, now);
                }
                wire_payload
            }
            DecryptResult::Decrypted(pt) => {
                if let Some(ref mut pm) = state.probe {
                    pm.on_data_rx(&hdr.hid, src_ip, now);
                }
                pt
            }
            DecryptResult::Probe => {
                if state.probe.is_some() {
                    let probe_actions = state
                        .probe
                        .as_mut()
                        .map(|pm| {
                            pm.on_probe_rx(peer_idx, src_ip, &hdr, &wire_payload, cfg, now)
                                .actions
                        })
                        .unwrap_or_default();
                    if !probe_actions.is_empty() {
                        state.send_probe_actions(probe_actions, sockets, cfg);
                    }
                } else {
                    metrics::global()
                        .drop_filter
                        .fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
            DecryptResult::Handshake => {
                if let Some(ref mut pm) = state.probe {
                    pm.on_data_rx(&hdr.hid, src_ip, now);
                }
                if hdr.msg_type == MsgType::KeyInit {
                    let allowed = policy
                        .filter(|r| r.encryption.enabled)
                        .map(|r| r.encryption.ciphers.as_slice());
                    if let Some(allowed_ciphers) = allowed {
                        if let Some((resp, chosen)) = tx.crypto.server_handle_key_init(
                            &hdr.hid,
                            allowed_ciphers,
                            &wire_payload,
                            now,
                        ) {
                            log_info!(
                                "server: negotiated cipher={} for peer {}...",
                                chosen.as_str(),
                                String::from_utf8_lossy(&hdr.hid[..4])
                            );
                            state.send_to_peer(
                                &hdr.hid,
                                [0; 4],
                                0,
                                MsgType::KeyResp,
                                0,
                                0,
                                &resp,
                                sockets,
                                cfg,
                            );
                        } else {
                            metrics::global()
                                .drop_filter
                                .fetch_add(1, Ordering::Relaxed);
                            log_warn!(
                                "server: key negotiation failed (no matching cipher) for peer {}...",
                                String::from_utf8_lossy(&hdr.hid[..4])
                            );
                        }
                    }
                }
                return;
            }
            DecryptResult::DropFilter => {
                metrics::global()
                    .drop_filter
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            DecryptResult::KeyMismatch => {
                metrics::global()
                    .drop_filter
                    .fetch_add(1, Ordering::Relaxed);
                let should_reset = tx
                    .last_key_reset
                    .is_none_or(|t| now.saturating_duration_since(t) >= HANDSHAKE_RETRY_INTERVAL);
                if should_reset {
                    tx.last_key_reset = Some(now);
                    state.send_to_peer(
                        &hdr.hid,
                        [0; 4],
                        0,
                        MsgType::KeyReset,
                        0,
                        0,
                        &[],
                        sockets,
                        cfg,
                    );
                }
                return;
            }
        }
    };

    match hdr.msg_type {
        MsgType::UdpData => {
            handle_wire_udp(hdr, &payload_owned, epoll, state, now);
        }
        MsgType::TcpOpen => {
            handle_wire_tcp_open(hdr, sockets, cfg, epoll, state, now);
        }
        MsgType::TcpData => {
            handle_wire_tcp_data(hdr, &payload_owned, sockets, cfg, epoll, state, now);
        }
        MsgType::TcpAck => {
            if let Some(&tok_id) = state.tcp_index.get(&(hdr.hid, hdr.session_id)) {
                let mut remove = false;
                if let Some(sess) = state.tcp_by_tok.get_mut(&tok_id) {
                    sess.state.on_ack(hdr.seq, now);
                    ServerState::sync_tcp_epoll(sess, tok_id, epoll);
                    remove = sess.state.is_fully_closed();
                }
                if remove {
                    state.remove_tcp(tok_id, epoll);
                }
            }
        }
        MsgType::TcpFin => {
            handle_wire_tcp_fin(hdr, sockets, cfg, epoll, state, now);
        }
        MsgType::TcpClose => {
            if let Some(&tok_id) = state.tcp_index.get(&(hdr.hid, hdr.session_id)) {
                state.remove_tcp(tok_id, epoll);
            }
        }
        MsgType::TcpOpenAck
        | MsgType::KeyInit
        | MsgType::KeyResp
        | MsgType::KeyReset
        | MsgType::ProbeReq
        | MsgType::ProbeResp
        | MsgType::ProbeAck
        | MsgType::ProbeCtrl => {}
    }
}

fn handle_wire_udp(
    hdr: TunnelHeader,
    payload: &[u8],
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    let key = (hdr.hid, hdr.session_id);
    let tok_id = if let Some(&id) = state.udp_index.get(&key) {
        id
    } else {
        if state.udp_by_tok.len() >= MAX_UDP_SESSIONS {
            if let Some(oldest_tok) = state
                .udp_by_tok
                .iter()
                .min_by_key(|(_, s)| s.last_activity)
                .map(|(&k, _)| k)
            {
                state.remove_udp(oldest_tok, epoll);
            }
        }
        let sock = match bind_udp_nonblocking(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(s) => s,
            Err(e) => {
                log_debug!("server: udp session bind failed: {}", e);
                metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let tok_id = state.alloc_tok();
        if let Err(e) = epoll.add(
            sock.as_raw_fd(),
            EPOLLIN as u32,
            encode_token(TOK_UDP_SESSION, tok_id),
        ) {
            log_debug!("server: epoll add udp session failed: {}", e);
            return;
        }
        state.udp_index.insert(key, tok_id);
        state.udp_by_tok.insert(
            tok_id,
            UdpSession {
                hid: hdr.hid,
                session_id: hdr.session_id,
                redirect_ip: hdr.redirect_ip,
                redirect_port: hdr.redirect_port,
                socket: sock,
                last_activity: now,
            },
        );
        tok_id
    };

    if let Some(sess) = state.udp_by_tok.get_mut(&tok_id) {
        sess.last_activity = now;
        sess.redirect_ip = hdr.redirect_ip;
        sess.redirect_port = hdr.redirect_port;
        match sess.socket.send_to(payload, hdr.redirect_addr()) {
            Ok(_) => {
                metrics::global()
                    .pkts_out_local
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                if let Some(errno) = e.raw_os_error() {
                    metrics::global().account_send_errno(errno);
                } else {
                    metrics::global().drop_send.fetch_add(1, Ordering::Relaxed);
                }
                log_debug!("server: udp send_to {}: {}", hdr.redirect_addr(), e);
            }
        }
    }
}

fn handle_udp_reply(
    tok_id: u64,
    sockets: &[IfaceSockets],
    cfg: &Config,
    state: &mut ServerState,
    local_buf: &mut [u8],
    now: Instant,
) {
    for _ in 0..32 {
        let Some(sess) = state.udp_by_tok.get_mut(&tok_id) else {
            return;
        };
        let n = match sess.socket.recv_from(local_buf) {
            Ok((n, _)) => {
                sess.last_activity = now;
                n
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                log_debug!("server: udp recv_from error: {}", e);
                break;
            }
        };
        let hid = sess.hid;
        let session_id = sess.session_id;
        let redirect_ip = sess.redirect_ip;
        let redirect_port = sess.redirect_port;
        metrics::global()
            .pkts_in_local
            .fetch_add(1, Ordering::Relaxed);
        metrics::global().pkts_in.fetch_add(1, Ordering::Relaxed);
        state.send_to_peer(
            &hid,
            redirect_ip,
            redirect_port,
            MsgType::UdpData,
            session_id,
            0,
            &local_buf[..n],
            sockets,
            cfg,
        );
    }
}

fn handle_wire_tcp_open(
    hdr: TunnelHeader,
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    let key = (hdr.hid, hdr.session_id);
    if let Some(&tok_id) = state.tcp_index.get(&key) {
        if let Some(sess) = state.tcp_by_tok.get(&tok_id) {
            if sess.connected {
                state.send_to_peer(
                    &hdr.hid,
                    hdr.redirect_ip,
                    hdr.redirect_port,
                    MsgType::TcpOpenAck,
                    hdr.session_id,
                    0,
                    &[],
                    sockets,
                    cfg,
                );
            }
        }
        return;
    }

    if state.tcp_by_tok.len() >= MAX_TCP_SESSIONS {
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpClose,
            hdr.session_id,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    }

    let target = hdr.redirect_addr();
    let (stream, connected) = match connect_tcp_nonblocking(target) {
        Ok(pair) => pair,
        Err(e) => {
            log_debug!("server: tcp connect {} failed: {}", target, e);
            state.send_to_peer(
                &hdr.hid,
                hdr.redirect_ip,
                hdr.redirect_port,
                MsgType::TcpClose,
                hdr.session_id,
                0,
                &[],
                sockets,
                cfg,
            );
            return;
        }
    };

    let tok_id = state.alloc_tok();
    let tcp_state = TcpStreamState::new(true, now);
    let ev_mask = tcp_state.desired_epoll_events(connected);
    if let Err(e) = epoll.add(
        stream.as_raw_fd(),
        ev_mask,
        encode_token(TOK_TCP_SESSION, tok_id),
    ) {
        log_debug!("server: epoll add tcp session failed: {}", e);
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpClose,
            hdr.session_id,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    }

    state.tcp_index.insert(key, tok_id);
    state.tcp_by_tok.insert(
        tok_id,
        TcpSession {
            hid: hdr.hid,
            session_id: hdr.session_id,
            redirect_ip: hdr.redirect_ip,
            redirect_port: hdr.redirect_port,
            stream,
            connected,
            state: tcp_state,
            last_epoll_events: ev_mask,
        },
    );

    if connected {
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpOpenAck,
            hdr.session_id,
            0,
            &[],
            sockets,
            cfg,
        );
    }
}

fn handle_wire_tcp_data(
    hdr: TunnelHeader,
    payload: &[u8],
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    let Some(&tok_id) = state.tcp_index.get(&(hdr.hid, hdr.session_id)) else {
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpClose,
            hdr.session_id,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    };

    let mut ack_to_send = None;
    let mut failed = false;
    let mut fully_closed = false;

    if let Some(sess) = state.tcp_by_tok.get_mut(&tok_id) {
        let (should_ack, ack_seq) = sess.state.on_data(hdr.seq, payload, now);
        if should_ack {
            ack_to_send = Some(ack_seq);
        }
        if sess.connected && sess.state.flush_local(&mut sess.stream).is_err() {
            failed = true;
        } else {
            ServerState::sync_tcp_epoll(sess, tok_id, epoll);
            fully_closed = sess.state.is_fully_closed();
        }
    }

    if failed {
        state.remove_tcp(tok_id, epoll);
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpClose,
            hdr.session_id,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    }

    if let Some(ack_seq) = ack_to_send {
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpAck,
            hdr.session_id,
            ack_seq,
            &[],
            sockets,
            cfg,
        );
    }

    if fully_closed {
        state.remove_tcp(tok_id, epoll);
    }
}

fn handle_wire_tcp_fin(
    hdr: TunnelHeader,
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    let Some(&tok_id) = state.tcp_index.get(&(hdr.hid, hdr.session_id)) else {
        return;
    };

    let mut ack_to_send = None;
    let mut failed = false;
    let mut fully_closed = false;

    if let Some(sess) = state.tcp_by_tok.get_mut(&tok_id) {
        let (should_ack, ack_seq) = sess.state.on_fin(hdr.seq, now);
        if should_ack {
            ack_to_send = Some(ack_seq);
        }
        if sess.connected && sess.state.flush_local(&mut sess.stream).is_err() {
            failed = true;
        } else {
            ServerState::sync_tcp_epoll(sess, tok_id, epoll);
            fully_closed = sess.state.is_fully_closed();
        }
    }

    if failed {
        state.remove_tcp(tok_id, epoll);
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpClose,
            hdr.session_id,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    }

    if let Some(ack_seq) = ack_to_send {
        state.send_to_peer(
            &hdr.hid,
            hdr.redirect_ip,
            hdr.redirect_port,
            MsgType::TcpAck,
            hdr.session_id,
            ack_seq,
            &[],
            sockets,
            cfg,
        );
    }

    if fully_closed {
        state.remove_tcp(tok_id, epoll);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_tcp_event(
    tok_id: u64,
    ev_flags: u32,
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    local_buf: &mut [u8],
    now: Instant,
) {
    let Some((hid, session_id, redirect_ip, redirect_port, was_connected)) =
        state.tcp_by_tok.get(&tok_id).map(|s| {
            (
                s.hid,
                s.session_id,
                s.redirect_ip,
                s.redirect_port,
                s.connected,
            )
        })
    else {
        return;
    };

    if !was_connected {
        let connect_res = state
            .tcp_by_tok
            .get(&tok_id)
            .map(|s| check_tcp_connect_error(s.stream.as_raw_fd()));
        match connect_res {
            Some(Ok(())) => {
                if let Some(sess) = state.tcp_by_tok.get_mut(&tok_id) {
                    sess.connected = true;
                    sess.state.last_activity = now;
                    if sess.state.flush_local(&mut sess.stream).is_err() {
                        state.remove_tcp(tok_id, epoll);
                        state.send_to_peer(
                            &hid,
                            redirect_ip,
                            redirect_port,
                            MsgType::TcpClose,
                            session_id,
                            0,
                            &[],
                            sockets,
                            cfg,
                        );
                        return;
                    }
                    ServerState::sync_tcp_epoll(sess, tok_id, epoll);
                }
                state.send_to_peer(
                    &hid,
                    redirect_ip,
                    redirect_port,
                    MsgType::TcpOpenAck,
                    session_id,
                    0,
                    &[],
                    sockets,
                    cfg,
                );
            }
            _ => {
                state.remove_tcp(tok_id, epoll);
                state.send_to_peer(
                    &hid,
                    redirect_ip,
                    redirect_port,
                    MsgType::TcpClose,
                    session_id,
                    0,
                    &[],
                    sockets,
                    cfg,
                );
                return;
            }
        }
    }

    if (ev_flags & (EPOLLERR as u32)) != 0 {
        state.remove_tcp(tok_id, epoll);
        state.send_to_peer(
            &hid,
            redirect_ip,
            redirect_port,
            MsgType::TcpClose,
            session_id,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    }

    if (ev_flags & (EPOLLOUT as u32)) != 0 {
        let mut failed = false;
        if let Some(sess) = state.tcp_by_tok.get_mut(&tok_id) {
            if sess.state.flush_local(&mut sess.stream).is_err() {
                failed = true;
            } else {
                ServerState::sync_tcp_epoll(sess, tok_id, epoll);
            }
        }
        if failed {
            state.remove_tcp(tok_id, epoll);
            state.send_to_peer(
                &hid,
                redirect_ip,
                redirect_port,
                MsgType::TcpClose,
                session_id,
                0,
                &[],
                sockets,
                cfg,
            );
            return;
        }
    }

    if (ev_flags & ((EPOLLIN | EPOLLRDHUP | EPOLLHUP) as u32)) != 0 {
        let mut outgoing_chunks: Vec<(MsgType, u32, Vec<u8>)> = Vec::new();
        let mut failed = false;

        if let Some(sess) = state.tcp_by_tok.get_mut(&tok_id) {
            for _ in 0..16 {
                if !sess.state.can_send_more() {
                    break;
                }
                let read_cap = local_buf.len().min(MAX_TCP_CHUNK);
                match sess.stream.read(&mut local_buf[..read_cap]) {
                    Ok(0) => {
                        if let Some(fin_seq) = sess.state.push_outbound_fin(now) {
                            outgoing_chunks.push((MsgType::TcpFin, fin_seq, Vec::new()));
                        }
                        break;
                    }
                    Ok(n) => {
                        metrics::global()
                            .pkts_in_local
                            .fetch_add(1, Ordering::Relaxed);
                        metrics::global().pkts_in.fetch_add(1, Ordering::Relaxed);
                        let chunk = local_buf[..n].to_vec();
                        let seq = sess.state.push_outbound_chunk(chunk.clone(), now);
                        outgoing_chunks.push((MsgType::TcpData, seq, chunk));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if !failed {
                ServerState::sync_tcp_epoll(sess, tok_id, epoll);
            }
        }

        if failed {
            state.remove_tcp(tok_id, epoll);
            state.send_to_peer(
                &hid,
                redirect_ip,
                redirect_port,
                MsgType::TcpClose,
                session_id,
                0,
                &[],
                sockets,
                cfg,
            );
            return;
        }

        for (msg_type, seq, data) in outgoing_chunks {
            state.send_to_peer(
                &hid,
                redirect_ip,
                redirect_port,
                msg_type,
                session_id,
                seq,
                &data,
                sockets,
                cfg,
            );
        }
    }

    if state
        .tcp_by_tok
        .get(&tok_id)
        .map(|s| s.state.is_fully_closed())
        .unwrap_or(false)
    {
        state.remove_tcp(tok_id, epoll);
    }
}

struct PendingTx {
    hid: [u8; HID_LEN],
    rip: [u8; 4],
    rport: u16,
    msg_type: MsgType,
    sid: u32,
    seq: u32,
    data: Vec<u8>,
}

struct CloseTarget {
    tok_id: u64,
    hid: [u8; HID_LEN],
    rip: [u8; 4],
    rport: u16,
    sid: u32,
}

fn pump_tcp_retransmits(
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    let mut to_send: Vec<PendingTx> = Vec::new();
    let mut to_close: Vec<CloseTarget> = Vec::new();

    for (&tok_id, sess) in state.tcp_by_tok.iter_mut() {
        let mut dead = false;
        for chunk in sess.state.unacked.iter_mut() {
            if now.saturating_duration_since(chunk.last_sent) >= TCP_RETRANSMIT_INTERVAL {
                if chunk.retries >= TCP_MAX_RETRIES {
                    dead = true;
                    break;
                }
                chunk.retries += 1;
                chunk.last_sent = now;
                to_send.push(PendingTx {
                    hid: sess.hid,
                    rip: sess.redirect_ip,
                    rport: sess.redirect_port,
                    msg_type: chunk.msg_type,
                    sid: sess.session_id,
                    seq: chunk.seq,
                    data: chunk.data.clone(),
                });
            }
        }
        if dead {
            to_close.push(CloseTarget {
                tok_id,
                hid: sess.hid,
                rip: sess.redirect_ip,
                rport: sess.redirect_port,
                sid: sess.session_id,
            });
        }
    }

    for tx in to_send {
        state.send_to_peer(
            &tx.hid,
            tx.rip,
            tx.rport,
            tx.msg_type,
            tx.sid,
            tx.seq,
            &tx.data,
            sockets,
            cfg,
        );
    }

    for c in to_close {
        state.remove_tcp(c.tok_id, epoll);
        state.send_to_peer(
            &c.hid,
            c.rip,
            c.rport,
            MsgType::TcpClose,
            c.sid,
            0,
            &[],
            sockets,
            cfg,
        );
    }
}

fn gc_idle_sessions(
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ServerState,
    now: Instant,
) {
    state.reassembler.gc(now);

    let expired_udp: Vec<u64> = state
        .udp_by_tok
        .iter()
        .filter(|(_, s)| now.saturating_duration_since(s.last_activity) > UDP_SESSION_TIMEOUT)
        .map(|(&k, _)| k)
        .collect();
    for tok_id in expired_udp {
        state.remove_udp(tok_id, epoll);
    }

    let expired_tcp: Vec<CloseTarget> = state
        .tcp_by_tok
        .iter()
        .filter(|(_, s)| s.state.is_timed_out(now) || s.state.is_fully_closed())
        .map(|(&tok_id, s)| CloseTarget {
            tok_id,
            hid: s.hid,
            rip: s.redirect_ip,
            rport: s.redirect_port,
            sid: s.session_id,
        })
        .collect();
    for c in expired_tcp {
        state.remove_tcp(c.tok_id, epoll);
        state.send_to_peer(
            &c.hid,
            c.rip,
            c.rport,
            MsgType::TcpClose,
            c.sid,
            0,
            &[],
            sockets,
            cfg,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_token_roundtrip() {
        for (kind, id) in [
            (TOK_RAW_RX, 0),
            (TOK_RAW_RX, 7),
            (TOK_UDP_SESSION, 12345),
            (TOK_TCP_SESSION, 0x0FFF_FFFF_FFFF),
        ] {
            let tok = encode_token(kind, id);
            assert_eq!(decode_token(tok), (kind, id));
        }
    }

    #[test]
    fn test_resolve_iface_index_bounds() {
        assert_eq!(resolve_iface_index(1, 2), Some(1));
        assert_eq!(resolve_iface_index(-1, 2), Some(0));
        assert_eq!(resolve_iface_index(5, 2), Some(0));
        assert_eq!(resolve_iface_index(0, 0), None);
    }
}
