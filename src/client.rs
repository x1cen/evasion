//! Client mode — level-triggered epoll loop, dual-NIC incoming/outgoing wire
//! support, local UDP/TCP/both port-forward listeners (`forwards`), L3-routable
//! outer packet encapsulation, and hot-reloadable forwarder reconciliation.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use libc::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};

use crate::{
    config::{ipv4_be_to_bytes, ipv4_be_to_host, Config, Mode, HID_LEN},
    crypto::CipherSuite,
    epoll::Epoll,
    error::{Error, Result},
    metrics,
    pool::DEFAULT_BUF_SIZE,
    probe::{ProbeManager, ProbeTxAction},
    raw_socket::{RawSocket, RxBatch, MAX_BATCH},
    rcu::RcuCell,
    rng::random_u32,
    tunnel::{
        bind_tcp_listener_nonblocking, bind_udp_nonblocking, decode_wire_frame, decrypt_if_needed,
        make_tcp_stream_nonblocking, resolve_iface_index, send_tunnel_packet_with_src,
        DecodeOutcome, DecryptResult, FragReassembler, MsgType, PeerTxState, TcpStreamState,
        TunnelHeader, WireScratch, DIR_C2S, DIR_S2C, MAX_TCP_CHUNK, MAX_UDP_PAYLOAD,
        TCP_MAX_RETRIES, TCP_RETRANSMIT_INTERVAL, UDP_SESSION_TIMEOUT,
    },
};

const EPOLL_EVENTS: usize = 128;
const MAX_BATCHES_PER_POLL: usize = 2;
const EPOLL_TIMEOUT_MS: i32 = 50;
const MAX_UDP_SESSIONS: usize = 4096;
const MAX_TCP_SESSIONS: usize = 2048;
const MAX_PENDING_KEX_QUEUE: usize = 32;

const TOK_RAW_RX: u64 = 1;
const TOK_UDP_BIND: u64 = 2;
const TOK_TCP_LISTENER: u64 = 3;
const TOK_TCP_SESSION: u64 = 4;

#[inline]
fn encode_token(kind: u64, id: u64) -> u64 {
    (kind << 60) | (id & ((1u64 << 60) - 1))
}

#[inline]
fn decode_token(token: u64) -> (u64, u64) {
    (token >> 60, token & ((1u64 << 60) - 1))
}

#[inline]
fn encode_raw_id(iface_idx: usize, is_wire: bool) -> u64 {
    ((iface_idx as u64) << 1) | u64::from(is_wire)
}

#[inline]
fn decode_raw_id(id: u64) -> (usize, bool) {
    ((id >> 1) as usize, (id & 1) != 0)
}

struct IfaceSockets {
    incoming: RawSocket,
    /// Dedicated wire socket when `outgoing_index != incoming_index`.
    outgoing: Option<RawSocket>,
}

impl IfaceSockets {
    fn tx_wire(&self) -> &RawSocket {
        self.outgoing.as_ref().unwrap_or(&self.incoming)
    }
}

struct UdpBind {
    bind_addr: SocketAddrV4,
    hid: [u8; HID_LEN],
    redirect_ip: [u8; 4],
    redirect_port: u16,
    socket: UdpSocket,
}

struct TcpBind {
    bind_addr: SocketAddrV4,
    hid: [u8; HID_LEN],
    redirect_ip: [u8; 4],
    redirect_port: u16,
    listener: TcpListener,
}

struct ClientUdpSession {
    bind_tok: u64,
    client_addr: SocketAddr,
    hid: [u8; HID_LEN],
    last_activity: Instant,
}

struct ClientTcpSession {
    session_id: u32,
    hid: [u8; HID_LEN],
    redirect_ip: [u8; 4],
    redirect_port: u16,
    stream: TcpStream,
    state: TcpStreamState,
    last_epoll_events: u32,
}

struct ClientState {
    next_bind_tok: u64,
    next_session_id: u32,
    udp_binds: HashMap<u64, UdpBind>,
    tcp_listeners: HashMap<u64, TcpBind>,
    udp_addr_to_sid: HashMap<(u64, SocketAddr), u32>,
    udp_by_sid: HashMap<u32, ClientUdpSession>,
    tcp_by_sid: HashMap<u32, ClientTcpSession>,
    peer_tx: HashMap<[u8; HID_LEN], PeerTxState>,
    pending_kex_tx: HashMap<[u8; HID_LEN], VecDeque<PendingTx>>,
    pending_probe_tx: HashMap<[u8; HID_LEN], VecDeque<PendingTx>>,
    probe: Option<ProbeManager>,
    reassembler: FragReassembler,
    scratch: WireScratch,
}

impl ClientState {
    fn new(cfg: &Config) -> Self {
        let probe = cfg
            .probe
            .clone()
            .map(|p| ProbeManager::new(Mode::Client, DIR_C2S, p));
        Self {
            next_bind_tok: 1,
            next_session_id: random_u32().max(1),
            udp_binds: HashMap::new(),
            tcp_listeners: HashMap::new(),
            udp_addr_to_sid: HashMap::new(),
            udp_by_sid: HashMap::new(),
            tcp_by_sid: HashMap::new(),
            peer_tx: HashMap::new(),
            pending_kex_tx: HashMap::new(),
            pending_probe_tx: HashMap::new(),
            probe,
            reassembler: FragReassembler::new(),
            scratch: WireScratch::new(),
        }
    }

    fn alloc_bind_tok(&mut self) -> u64 {
        let id = self.next_bind_tok;
        self.next_bind_tok = self.next_bind_tok.wrapping_add(1).max(1);
        id
    }

    fn alloc_session_id(&mut self) -> u32 {
        loop {
            let sid = self.next_session_id;
            self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
            if sid != 0
                && !self.udp_by_sid.contains_key(&sid)
                && !self.tcp_by_sid.contains_key(&sid)
            {
                return sid;
            }
        }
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
                direction: DIR_C2S,
                msg_type: act.msg_type,
                crypto_suite: CipherSuite::None,
                session_id: 0,
                seq: 0,
                payload_len: act.payload.len() as u16,
            };
            let tx = self.peer_tx.entry(act.hid).or_default();
            send_tunnel_packet_with_src(
                sockets[iface_idx].tx_wire(),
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

    fn flush_pending_probe(&mut self, hid: &[u8; HID_LEN], sockets: &[IfaceSockets], cfg: &Config) {
        let Some(mut queue) = self.pending_probe_tx.remove(hid) else {
            return;
        };
        while let Some(tx) = queue.pop_front() {
            self.send_to_server(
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
    }

    fn initiate_peer_handshake(
        &mut self,
        hid: &[u8; HID_LEN],
        sockets: &[IfaceSockets],
        cfg: &Config,
        now: Instant,
    ) {
        if let Some(ref pm) = self.probe {
            if !pm.is_established(hid) {
                return;
            }
        }
        let Some(&peer_idx) = cfg.hid_map.get(hid) else {
            return;
        };
        let Some(peer) = cfg.peers.get(peer_idx) else {
            return;
        };
        let Some(rule) = (peer.policy_index >= 0)
            .then(|| cfg.policy.get(peer.policy_index as usize))
            .flatten()
        else {
            return;
        };
        if !rule.encryption.enabled {
            return;
        }
        let offered = rule.encryption.ciphers.clone();
        let init_payload = self
            .peer_tx
            .entry(*hid)
            .or_default()
            .crypto
            .client_build_key_init(&offered, now);
        self.send_to_server_raw(
            hid,
            [0; 4],
            0,
            MsgType::KeyInit,
            0,
            0,
            &init_payload,
            sockets,
            cfg,
        );
    }

    fn flush_pending_kex(&mut self, hid: &[u8; HID_LEN], sockets: &[IfaceSockets], cfg: &Config) {
        let Some(mut queue) = self.pending_kex_tx.remove(hid) else {
            return;
        };
        while let Some(tx) = queue.pop_front() {
            self.send_to_server_raw(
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
    }

    #[allow(clippy::too_many_arguments)]
    fn send_to_server(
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
        if !msg_type.is_probe() {
            if let Some(ref pm) = self.probe {
                if !pm.is_established(hid) {
                    let q = self.pending_probe_tx.entry(*hid).or_default();
                    if q.len() >= MAX_PENDING_KEX_QUEUE {
                        q.pop_front();
                    }
                    q.push_back(PendingTx {
                        hid: *hid,
                        rip: redirect_ip,
                        rport: redirect_port,
                        msg_type,
                        sid: session_id,
                        seq,
                        data: payload.to_vec(),
                    });
                    return;
                }
            }
        }

        if !msg_type.is_control() {
            let needs_enc = cfg
                .hid_map
                .get(hid)
                .and_then(|&idx| cfg.peers.get(idx))
                .and_then(|p| {
                    (p.policy_index >= 0)
                        .then(|| cfg.policy.get(p.policy_index as usize))
                        .flatten()
                })
                .is_some_and(|r| r.encryption.enabled);

            if needs_enc {
                let has_key = self
                    .peer_tx
                    .get(hid)
                    .is_some_and(|tx| tx.crypto.has_active_key());
                if !has_key {
                    let q = self.pending_kex_tx.entry(*hid).or_default();
                    if q.len() >= MAX_PENDING_KEX_QUEUE {
                        q.pop_front();
                    }
                    q.push_back(PendingTx {
                        hid: *hid,
                        rip: redirect_ip,
                        rport: redirect_port,
                        msg_type,
                        sid: session_id,
                        seq,
                        data: payload.to_vec(),
                    });
                    let now = Instant::now();
                    let should_send_init = match self.peer_tx.get(hid) {
                        None => true,
                        Some(tx) => {
                            !tx.crypto.has_pending_handshake()
                                || tx.crypto.should_retry_handshake(now)
                        }
                    };
                    if should_send_init {
                        self.initiate_peer_handshake(hid, sockets, cfg, now);
                    }
                    return;
                }
            }
        }

        self.send_to_server_raw(
            hid,
            redirect_ip,
            redirect_port,
            msg_type,
            session_id,
            seq,
            payload,
            sockets,
            cfg,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn send_to_server_raw(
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
            direction: DIR_C2S,
            msg_type,
            crypto_suite: CipherSuite::None,
            session_id,
            seq,
            payload_len: payload.len() as u16,
        };
        let tx = self.peer_tx.entry(*hid).or_default();
        send_tunnel_packet_with_src(
            sockets[iface_idx].tx_wire(),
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

    fn remove_udp_session(&mut self, sid: u32) {
        if let Some(sess) = self.udp_by_sid.remove(&sid) {
            self.udp_addr_to_sid
                .remove(&(sess.bind_tok, sess.client_addr));
        }
    }

    fn remove_tcp_session(&mut self, sid: u32, epoll: &Epoll) {
        if let Some(sess) = self.tcp_by_sid.remove(&sid) {
            let _ = epoll.del(sess.stream.as_raw_fd());
        }
    }

    fn sync_tcp_epoll(sess: &mut ClientTcpSession, epoll: &Epoll) {
        let desired = sess.state.desired_epoll_events(true);
        if desired != sess.last_epoll_events
            && epoll
                .modify(
                    sess.stream.as_raw_fd(),
                    desired,
                    encode_token(TOK_TCP_SESSION, sess.session_id as u64),
                )
                .is_ok()
        {
            sess.last_epoll_events = desired;
        }
    }

    /// Synchronize local UDP/TCP bind listeners with `cfg.peers[*].forwards`.
    fn reconcile_forwards(&mut self, cfg: &Config, epoll: &Epoll, strict: bool) -> Result<()> {
        let mut desired_udp: HashMap<SocketAddrV4, ([u8; HID_LEN], [u8; 4], u16)> = HashMap::new();
        let mut desired_tcp: HashMap<SocketAddrV4, ([u8; HID_LEN], [u8; 4], u16)> = HashMap::new();

        for peer in &cfg.peers {
            let Ok(hid) = <[u8; HID_LEN]>::try_from(peer.hid.as_bytes()) else {
                continue;
            };
            for fwd in &peer.forwards {
                let bind_addr = SocketAddrV4::new(
                    Ipv4Addr::from(ipv4_be_to_host(fwd.bind.addr_be)),
                    fwd.bind.port,
                );
                let redirect_ip = ipv4_be_to_bytes(fwd.redirect.addr_be);
                let redirect_port = fwd.redirect.port;
                if fwd.protocol.allows_udp() {
                    desired_udp.insert(bind_addr, (hid, redirect_ip, redirect_port));
                }
                if fwd.protocol.allows_tcp() {
                    desired_tcp.insert(bind_addr, (hid, redirect_ip, redirect_port));
                }
            }
        }

        // 1. Update or remove existing UDP binds
        let mut remove_udp_toks = Vec::new();
        let mut kept_udp_addrs = HashMap::new();
        for (&tok, bind) in self.udp_binds.iter_mut() {
            if let Some(&(hid, rip, rport)) = desired_udp.get(&bind.bind_addr) {
                bind.hid = hid;
                bind.redirect_ip = rip;
                bind.redirect_port = rport;
                kept_udp_addrs.insert(bind.bind_addr, tok);
            } else {
                remove_udp_toks.push(tok);
            }
        }
        for tok in remove_udp_toks {
            if let Some(old) = self.udp_binds.remove(&tok) {
                let _ = epoll.del(old.socket.as_raw_fd());
                log_info!("client: closed UDP forward bind {}", old.bind_addr);
            }
        }
        for (bind_addr, (hid, rip, rport)) in desired_udp {
            if kept_udp_addrs.contains_key(&bind_addr) {
                continue;
            }
            match bind_udp_nonblocking(bind_addr) {
                Ok(sock) => {
                    let tok = self.alloc_bind_tok();
                    if let Err(e) = epoll.add(
                        sock.as_raw_fd(),
                        EPOLLIN as u32,
                        encode_token(TOK_UDP_BIND, tok),
                    ) {
                        if strict {
                            return Err(e);
                        }
                        log_warn!("client: epoll add udp bind {} failed: {}", bind_addr, e);
                        continue;
                    }
                    log_info!(
                        "client: UDP forward {} -> {}:{}",
                        bind_addr,
                        Ipv4Addr::from(rip),
                        rport
                    );
                    self.udp_binds.insert(
                        tok,
                        UdpBind {
                            bind_addr,
                            hid,
                            redirect_ip: rip,
                            redirect_port: rport,
                            socket: sock,
                        },
                    );
                }
                Err(e) => {
                    if strict {
                        return Err(e);
                    }
                    log_warn!("client: hot-reload udp bind {} failed: {}", bind_addr, e);
                }
            }
        }

        // 2. Update or remove existing TCP listeners
        let mut remove_tcp_toks = Vec::new();
        let mut kept_tcp_addrs = HashMap::new();
        for (&tok, bind) in self.tcp_listeners.iter_mut() {
            if let Some(&(hid, rip, rport)) = desired_tcp.get(&bind.bind_addr) {
                bind.hid = hid;
                bind.redirect_ip = rip;
                bind.redirect_port = rport;
                kept_tcp_addrs.insert(bind.bind_addr, tok);
            } else {
                remove_tcp_toks.push(tok);
            }
        }
        for tok in remove_tcp_toks {
            if let Some(old) = self.tcp_listeners.remove(&tok) {
                let _ = epoll.del(old.listener.as_raw_fd());
                log_info!("client: closed TCP forward bind {}", old.bind_addr);
            }
        }
        for (bind_addr, (hid, rip, rport)) in desired_tcp {
            if kept_tcp_addrs.contains_key(&bind_addr) {
                continue;
            }
            match bind_tcp_listener_nonblocking(bind_addr) {
                Ok(listener) => {
                    let tok = self.alloc_bind_tok();
                    if let Err(e) = epoll.add(
                        listener.as_raw_fd(),
                        EPOLLIN as u32,
                        encode_token(TOK_TCP_LISTENER, tok),
                    ) {
                        if strict {
                            return Err(e);
                        }
                        log_warn!("client: epoll add tcp bind {} failed: {}", bind_addr, e);
                        continue;
                    }
                    log_info!(
                        "client: TCP forward {} -> {}:{}",
                        bind_addr,
                        Ipv4Addr::from(rip),
                        rport
                    );
                    self.tcp_listeners.insert(
                        tok,
                        TcpBind {
                            bind_addr,
                            hid,
                            redirect_ip: rip,
                            redirect_port: rport,
                            listener,
                        },
                    );
                }
                Err(e) => {
                    if strict {
                        return Err(e);
                    }
                    log_warn!("client: hot-reload tcp bind {} failed: {}", bind_addr, e);
                }
            }
        }

        Ok(())
    }
}

pub fn run(rcu_cfg: Arc<RcuCell<Config>>, running: Arc<AtomicBool>) -> Result<()> {
    let mut cfg = rcu_cfg.load();
    if cfg.interfaces.is_empty() {
        return Err(Error::Config("client: no interfaces configured".into()));
    }

    let mut sockets: Vec<IfaceSockets> = Vec::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        let incoming = RawSocket::open(
            &iface.incoming_name,
            iface.incoming_index,
            Some(8 * 1024 * 1024),
            Some(8 * 1024 * 1024),
        )?;
        let outgoing = if iface.outgoing_index != iface.incoming_index {
            Some(RawSocket::open(
                &iface.outgoing_name,
                iface.outgoing_index,
                Some(8 * 1024 * 1024),
                Some(8 * 1024 * 1024),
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
            encode_token(TOK_RAW_RX, encode_raw_id(idx, false)),
        )?;
        if let Some(ref wire) = pair.outgoing {
            epoll.add(
                wire.fd(),
                EPOLLIN as u32,
                encode_token(TOK_RAW_RX, encode_raw_id(idx, true)),
            )?;
        }
    }

    let mut state = ClientState::new(&cfg);
    state.reconcile_forwards(&cfg, &epoll, true)?;
    let start_now = Instant::now();
    if state.probe.is_some() {
        let actions = state
            .probe
            .as_mut()
            .map(|pm| pm.tick(&cfg, start_now))
            .unwrap_or_default();
        if !actions.is_empty() {
            state.send_probe_actions(actions, &sockets, &cfg);
        }
    }
    pump_crypto_handshakes(&sockets, &cfg, &mut state, start_now);

    log_info!(
        "client: started on {} interface(s), {} peer(s), {} udp bind(s), {} tcp listener(s)",
        sockets.len(),
        cfg.peers.len(),
        state.udp_binds.len(),
        state.tcp_listeners.len()
    );

    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EPOLL_EVENTS];
    let mut rx_batch = RxBatch::new(MAX_BATCH, DEFAULT_BUF_SIZE as usize);
    let mut local_buf = vec![0u8; MAX_UDP_PAYLOAD];
    let mut last_epoch = crate::rcu::current_epoch();
    let mut last_probe_tick = start_now;
    let mut last_retransmit = start_now;
    let mut last_gc = start_now;

    while running.load(Ordering::Acquire) {
        let n = match epoll.wait(&mut events, EPOLL_TIMEOUT_MS) {
            Ok(n) => n,
            Err(e) => {
                log_error!("client: {}", e);
                break;
            }
        };

        let now = Instant::now();

        let cur_epoch = crate::rcu::current_epoch();
        if cur_epoch != last_epoch {
            cfg = rcu_cfg.load();
            last_epoch = cur_epoch;
            match (&mut state.probe, cfg.probe.clone()) {
                (Some(pm), Some(pc)) => pm.update_config(pc),
                (None, Some(pc)) => {
                    state.probe = Some(ProbeManager::new(Mode::Client, DIR_C2S, pc))
                }
                (_, None) => state.probe = None,
            }
            let _ = state.reconcile_forwards(&cfg, &epoll, false);
            pump_crypto_handshakes(&sockets, &cfg, &mut state, now);
        }

        for ev in &events[..n] {
            let (kind, id) = decode_token(ev.u64);
            match kind {
                TOK_RAW_RX => {
                    let (idx, is_wire) = decode_raw_id(id);
                    let Some(pair) = sockets.get(idx) else {
                        continue;
                    };
                    let rx_sock = if is_wire {
                        match pair.outgoing.as_ref() {
                            Some(w) => w,
                            None => continue,
                        }
                    } else {
                        &pair.incoming
                    };
                    for _ in 0..MAX_BATCHES_PER_POLL {
                        match rx_sock.recv_into(&mut rx_batch) {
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
                                log_error!("client: recv: {}", e);
                                break;
                            }
                        }
                    }
                }
                TOK_UDP_BIND => {
                    handle_local_udp_rx(id, &sockets, &cfg, &mut state, &mut local_buf, now);
                }
                TOK_TCP_LISTENER => {
                    handle_local_tcp_accept(id, &sockets, &cfg, &epoll, &mut state, now);
                }
                TOK_TCP_SESSION => {
                    handle_local_tcp_event(
                        id as u32,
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
            pump_crypto_handshakes(&sockets, &cfg, &mut state, now);
            pump_tcp_retransmits(&sockets, &cfg, &epoll, &mut state, now);
        }

        if now.saturating_duration_since(last_gc) >= Duration::from_secs(1) {
            last_gc = now;
            gc_idle_sessions(&sockets, &cfg, &epoll, &mut state, now);
        }
    }

    log_info!("client: stopped");
    Ok(())
}

fn handle_local_udp_rx(
    bind_tok: u64,
    sockets: &[IfaceSockets],
    cfg: &Config,
    state: &mut ClientState,
    local_buf: &mut [u8],
    now: Instant,
) {
    for _ in 0..32 {
        let (n, src_addr, hid, rip, rport) = {
            let Some(bind) = state.udp_binds.get(&bind_tok) else {
                return;
            };
            match bind.socket.recv_from(local_buf) {
                Ok((n, addr)) => (n, addr, bind.hid, bind.redirect_ip, bind.redirect_port),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    log_debug!("client: udp bind recv_from error: {}", e);
                    break;
                }
            }
        };

        metrics::global()
            .pkts_in_local
            .fetch_add(1, Ordering::Relaxed);
        metrics::global().pkts_in.fetch_add(1, Ordering::Relaxed);

        let key = (bind_tok, src_addr);
        let sid = if let Some(&existing) = state.udp_addr_to_sid.get(&key) {
            if let Some(sess) = state.udp_by_sid.get_mut(&existing) {
                sess.last_activity = now;
                sess.hid = hid;
            }
            existing
        } else {
            if state.udp_by_sid.len() >= MAX_UDP_SESSIONS {
                if let Some(oldest_sid) = state
                    .udp_by_sid
                    .iter()
                    .min_by_key(|(_, s)| s.last_activity)
                    .map(|(&k, _)| k)
                {
                    state.remove_udp_session(oldest_sid);
                }
            }
            let sid = state.alloc_session_id();
            state.udp_addr_to_sid.insert(key, sid);
            state.udp_by_sid.insert(
                sid,
                ClientUdpSession {
                    bind_tok,
                    client_addr: src_addr,
                    hid,
                    last_activity: now,
                },
            );
            sid
        };

        state.send_to_server(
            &hid,
            rip,
            rport,
            MsgType::UdpData,
            sid,
            0,
            &local_buf[..n],
            sockets,
            cfg,
        );
    }
}

fn handle_local_tcp_accept(
    bind_tok: u64,
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ClientState,
    now: Instant,
) {
    for _ in 0..32 {
        let (stream, hid, rip, rport) = {
            let Some(bind) = state.tcp_listeners.get(&bind_tok) else {
                return;
            };
            match bind.listener.accept() {
                Ok((stream, _peer)) => (stream, bind.hid, bind.redirect_ip, bind.redirect_port),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    log_debug!("client: tcp accept error: {}", e);
                    break;
                }
            }
        };

        if state.tcp_by_sid.len() >= MAX_TCP_SESSIONS {
            log_debug!("client: max TCP sessions reached, dropping connection");
            drop(stream);
            continue;
        }

        make_tcp_stream_nonblocking(&stream);
        let sid = state.alloc_session_id();
        let tcp_state = TcpStreamState::new(false, now);
        let ev_mask = tcp_state.desired_epoll_events(true);
        if let Err(e) = epoll.add(
            stream.as_raw_fd(),
            ev_mask,
            encode_token(TOK_TCP_SESSION, sid as u64),
        ) {
            log_debug!("client: epoll add tcp stream failed: {}", e);
            drop(stream);
            continue;
        }

        state.tcp_by_sid.insert(
            sid,
            ClientTcpSession {
                session_id: sid,
                hid,
                redirect_ip: rip,
                redirect_port: rport,
                stream,
                state: tcp_state,
                last_epoll_events: ev_mask,
            },
        );

        state.send_to_server(
            &hid,
            rip,
            rport,
            MsgType::TcpOpen,
            sid,
            0,
            &[],
            sockets,
            cfg,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_local_tcp_event(
    sid: u32,
    ev_flags: u32,
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ClientState,
    local_buf: &mut [u8],
    now: Instant,
) {
    let Some((hid, rip, rport)) = state
        .tcp_by_sid
        .get(&sid)
        .map(|s| (s.hid, s.redirect_ip, s.redirect_port))
    else {
        return;
    };

    if (ev_flags & (EPOLLERR as u32)) != 0 {
        state.remove_tcp_session(sid, epoll);
        state.send_to_server(
            &hid,
            rip,
            rport,
            MsgType::TcpClose,
            sid,
            0,
            &[],
            sockets,
            cfg,
        );
        return;
    }

    if (ev_flags & (EPOLLOUT as u32)) != 0 {
        let mut failed = false;
        if let Some(sess) = state.tcp_by_sid.get_mut(&sid) {
            if sess.state.flush_local(&mut sess.stream).is_err() {
                failed = true;
            } else {
                ClientState::sync_tcp_epoll(sess, epoll);
            }
        }
        if failed {
            state.remove_tcp_session(sid, epoll);
            state.send_to_server(
                &hid,
                rip,
                rport,
                MsgType::TcpClose,
                sid,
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

        if let Some(sess) = state.tcp_by_sid.get_mut(&sid) {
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
                ClientState::sync_tcp_epoll(sess, epoll);
            }
        }

        if failed {
            state.remove_tcp_session(sid, epoll);
            state.send_to_server(
                &hid,
                rip,
                rport,
                MsgType::TcpClose,
                sid,
                0,
                &[],
                sockets,
                cfg,
            );
            return;
        }

        for (msg_type, seq, data) in outgoing_chunks {
            state.send_to_server(&hid, rip, rport, msg_type, sid, seq, &data, sockets, cfg);
        }
    }

    if state
        .tcp_by_sid
        .get(&sid)
        .map(|s| s.state.is_fully_closed())
        .unwrap_or(false)
    {
        state.remove_tcp_session(sid, epoll);
    }
}

fn handle_wire_frame(
    frame: &[u8],
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ClientState,
    now: Instant,
) {
    let outcome = decode_wire_frame(
        frame,
        DIR_S2C,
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
                    let probe_out = state
                        .probe
                        .as_mut()
                        .map(|pm| pm.on_probe_rx(peer_idx, src_ip, &hdr, &wire_payload, cfg, now))
                        .unwrap_or_default();
                    if !probe_out.actions.is_empty() {
                        state.send_probe_actions(probe_out.actions, sockets, cfg);
                    }
                    if probe_out.newly_established {
                        pump_crypto_handshakes(sockets, cfg, state, now);
                        state.flush_pending_probe(&hdr.hid, sockets, cfg);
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
                match hdr.msg_type {
                    MsgType::KeyResp => {
                        if let Some(chosen) =
                            tx.crypto
                                .client_handle_key_resp(&hdr.hid, &wire_payload, now)
                        {
                            log_info!(
                                "client: negotiated cipher={} for peer {}...",
                                chosen.as_str(),
                                String::from_utf8_lossy(&hdr.hid[..4])
                            );
                            state.flush_pending_kex(&hdr.hid, sockets, cfg);
                        }
                    }
                    MsgType::KeyReset => {
                        log_info!(
                            "client: key reset requested by peer {}..., renegotiating",
                            String::from_utf8_lossy(&hdr.hid[..4])
                        );
                        tx.crypto.clear_active();
                        state.initiate_peer_handshake(&hdr.hid, sockets, cfg, now);
                    }
                    _ => {}
                }
                return;
            }
            DecryptResult::DropFilter | DecryptResult::KeyMismatch => {
                metrics::global()
                    .drop_filter
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    };

    match hdr.msg_type {
        MsgType::UdpData => {
            let Some((bind_tok, client_addr)) =
                state.udp_by_sid.get_mut(&hdr.session_id).and_then(|sess| {
                    if sess.hid != hdr.hid {
                        return None;
                    }
                    sess.last_activity = now;
                    Some((sess.bind_tok, sess.client_addr))
                })
            else {
                return;
            };
            if let Some(bind) = state.udp_binds.get(&bind_tok) {
                match bind.socket.send_to(&payload_owned, client_addr) {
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
                        log_debug!("client: udp send_to {}: {}", client_addr, e);
                    }
                }
            }
        }
        MsgType::TcpOpenAck => {
            if let Some(sess) = state.tcp_by_sid.get_mut(&hdr.session_id) {
                if sess.hid == hdr.hid {
                    sess.state.open_acked = true;
                    sess.state.last_activity = now;
                    ClientState::sync_tcp_epoll(sess, epoll);
                }
            }
        }
        MsgType::TcpData => {
            let mut ack_to_send = None;
            let mut failed = false;
            let mut fully_closed = false;
            let mut meta = None;

            if let Some(sess) = state.tcp_by_sid.get_mut(&hdr.session_id) {
                if sess.hid == hdr.hid {
                    sess.state.open_acked = true;
                    meta = Some((sess.hid, sess.redirect_ip, sess.redirect_port));
                    let (should_ack, ack_seq) = sess.state.on_data(hdr.seq, &payload_owned, now);
                    if should_ack {
                        ack_to_send = Some(ack_seq);
                    }
                    if sess.state.flush_local(&mut sess.stream).is_err() {
                        failed = true;
                    } else {
                        ClientState::sync_tcp_epoll(sess, epoll);
                        fully_closed = sess.state.is_fully_closed();
                    }
                }
            } else {
                state.send_to_server(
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

            if failed {
                state.remove_tcp_session(hdr.session_id, epoll);
                if let Some((hid, rip, rport)) = meta {
                    state.send_to_server(
                        &hid,
                        rip,
                        rport,
                        MsgType::TcpClose,
                        hdr.session_id,
                        0,
                        &[],
                        sockets,
                        cfg,
                    );
                }
                return;
            }

            if let (Some(ack_seq), Some((hid, rip, rport))) = (ack_to_send, meta) {
                state.send_to_server(
                    &hid,
                    rip,
                    rport,
                    MsgType::TcpAck,
                    hdr.session_id,
                    ack_seq,
                    &[],
                    sockets,
                    cfg,
                );
            }

            if fully_closed {
                state.remove_tcp_session(hdr.session_id, epoll);
            }
        }
        MsgType::TcpAck => {
            let mut fully_closed = false;
            if let Some(sess) = state.tcp_by_sid.get_mut(&hdr.session_id) {
                if sess.hid == hdr.hid {
                    sess.state.open_acked = true;
                    sess.state.on_ack(hdr.seq, now);
                    ClientState::sync_tcp_epoll(sess, epoll);
                    fully_closed = sess.state.is_fully_closed();
                }
            }
            if fully_closed {
                state.remove_tcp_session(hdr.session_id, epoll);
            }
        }
        MsgType::TcpFin => {
            let mut ack_to_send = None;
            let mut failed = false;
            let mut fully_closed = false;
            let mut meta = None;

            if let Some(sess) = state.tcp_by_sid.get_mut(&hdr.session_id) {
                if sess.hid == hdr.hid {
                    meta = Some((sess.hid, sess.redirect_ip, sess.redirect_port));
                    let (should_ack, ack_seq) = sess.state.on_fin(hdr.seq, now);
                    if should_ack {
                        ack_to_send = Some(ack_seq);
                    }
                    if sess.state.flush_local(&mut sess.stream).is_err() {
                        failed = true;
                    } else {
                        ClientState::sync_tcp_epoll(sess, epoll);
                        fully_closed = sess.state.is_fully_closed();
                    }
                }
            }

            if failed {
                state.remove_tcp_session(hdr.session_id, epoll);
                if let Some((hid, rip, rport)) = meta {
                    state.send_to_server(
                        &hid,
                        rip,
                        rport,
                        MsgType::TcpClose,
                        hdr.session_id,
                        0,
                        &[],
                        sockets,
                        cfg,
                    );
                }
                return;
            }

            if let (Some(ack_seq), Some((hid, rip, rport))) = (ack_to_send, meta) {
                state.send_to_server(
                    &hid,
                    rip,
                    rport,
                    MsgType::TcpAck,
                    hdr.session_id,
                    ack_seq,
                    &[],
                    sockets,
                    cfg,
                );
            }

            if fully_closed {
                state.remove_tcp_session(hdr.session_id, epoll);
            }
        }
        MsgType::TcpClose => {
            let should_remove = state
                .tcp_by_sid
                .get(&hdr.session_id)
                .map(|s| s.hid == hdr.hid)
                .unwrap_or(false);
            if should_remove {
                state.remove_tcp_session(hdr.session_id, epoll);
            }
        }
        MsgType::TcpOpen
        | MsgType::KeyInit
        | MsgType::KeyResp
        | MsgType::KeyReset
        | MsgType::ProbeReq
        | MsgType::ProbeResp
        | MsgType::ProbeAck
        | MsgType::ProbeCtrl => {}
    }
}

fn pump_crypto_handshakes(
    sockets: &[IfaceSockets],
    cfg: &Config,
    state: &mut ClientState,
    now: Instant,
) {
    let mut to_initiate: Vec<[u8; HID_LEN]> = Vec::new();
    for peer in &cfg.peers {
        if peer.policy_index < 0 {
            continue;
        }
        let Some(rule) = cfg.policy.get(peer.policy_index as usize) else {
            continue;
        };
        if !rule.encryption.enabled {
            continue;
        }
        let Ok(hid) = <[u8; HID_LEN]>::try_from(peer.hid.as_bytes()) else {
            continue;
        };
        if let Some(ref pm) = state.probe {
            if !pm.is_established(&hid) {
                continue;
            }
        }
        let rekey_interval = Duration::from_secs(rule.encryption.rekey_interval_secs);
        let should_send = match state.peer_tx.get(&hid) {
            None => true,
            Some(tx) => {
                if tx.crypto.has_pending_handshake() {
                    tx.crypto.should_retry_handshake(now)
                } else if tx.crypto.has_active_key() {
                    tx.crypto.needs_rekey(rekey_interval, now)
                } else {
                    true
                }
            }
        };
        if should_send {
            to_initiate.push(hid);
        }
    }
    for hid in to_initiate {
        state.initiate_peer_handshake(&hid, sockets, cfg, now);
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
    sid: u32,
    hid: [u8; HID_LEN],
    rip: [u8; 4],
    rport: u16,
}

fn pump_tcp_retransmits(
    sockets: &[IfaceSockets],
    cfg: &Config,
    epoll: &Epoll,
    state: &mut ClientState,
    now: Instant,
) {
    let mut to_send: Vec<PendingTx> = Vec::new();
    let mut to_close: Vec<CloseTarget> = Vec::new();

    for (&sid, sess) in state.tcp_by_sid.iter_mut() {
        if !sess.state.open_acked {
            if now.saturating_duration_since(sess.state.open_last_sent) >= TCP_RETRANSMIT_INTERVAL {
                if sess.state.open_retries >= TCP_MAX_RETRIES {
                    to_close.push(CloseTarget {
                        sid,
                        hid: sess.hid,
                        rip: sess.redirect_ip,
                        rport: sess.redirect_port,
                    });
                } else {
                    sess.state.open_retries += 1;
                    sess.state.open_last_sent = now;
                    to_send.push(PendingTx {
                        hid: sess.hid,
                        rip: sess.redirect_ip,
                        rport: sess.redirect_port,
                        msg_type: MsgType::TcpOpen,
                        sid,
                        seq: 0,
                        data: Vec::new(),
                    });
                }
            }
            continue;
        }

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
                    sid,
                    seq: chunk.seq,
                    data: chunk.data.clone(),
                });
            }
        }
        if dead {
            to_close.push(CloseTarget {
                sid,
                hid: sess.hid,
                rip: sess.redirect_ip,
                rport: sess.redirect_port,
            });
        }
    }

    for tx in to_send {
        state.send_to_server(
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
        state.remove_tcp_session(c.sid, epoll);
        state.send_to_server(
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
    state: &mut ClientState,
    now: Instant,
) {
    state.reassembler.gc(now);

    let expired_udp: Vec<u32> = state
        .udp_by_sid
        .iter()
        .filter(|(_, s)| now.saturating_duration_since(s.last_activity) > UDP_SESSION_TIMEOUT)
        .map(|(&k, _)| k)
        .collect();
    for sid in expired_udp {
        state.remove_udp_session(sid);
    }

    let expired_tcp: Vec<(u32, [u8; HID_LEN], [u8; 4], u16)> = state
        .tcp_by_sid
        .iter()
        .filter(|(_, s)| s.state.is_timed_out(now) || s.state.is_fully_closed())
        .map(|(&k, s)| (k, s.hid, s.redirect_ip, s.redirect_port))
        .collect();
    for (sid, hid, rip, rport) in expired_tcp {
        state.remove_tcp_session(sid, epoll);
        state.send_to_server(
            &hid,
            rip,
            rport,
            MsgType::TcpClose,
            sid,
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
    fn test_client_token_and_raw_id_roundtrip() {
        for (kind, id) in [
            (TOK_RAW_RX, encode_raw_id(3, true)),
            (TOK_UDP_BIND, 42),
            (TOK_TCP_LISTENER, 99),
            (TOK_TCP_SESSION, u32::MAX as u64),
        ] {
            let tok = encode_token(kind, id);
            assert_eq!(decode_token(tok), (kind, id));
        }
        assert_eq!(decode_raw_id(encode_raw_id(5, false)), (5, false));
        assert_eq!(decode_raw_id(encode_raw_id(5, true)), (5, true));
    }

    #[test]
    fn test_resolve_iface_index_bounds() {
        assert_eq!(resolve_iface_index(1, 2), Some(1));
        assert_eq!(resolve_iface_index(-1, 2), Some(0));
        assert_eq!(resolve_iface_index(5, 2), Some(0));
        assert_eq!(resolve_iface_index(0, 0), None);
    }
}
