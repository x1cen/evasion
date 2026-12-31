//! Optional lightweight encryption and automatic X25519 key negotiation.
//!
//! Encryption is disabled by default (`CipherSuite::None`). When enabled on a
//! policy rule, client and server automatically negotiate a shared cipher suite
//! and ephemeral directional session keys via X25519 + SHA-256 key derivation,
//! with periodic rekeying and a 64-packet sliding anti-replay window.

use std::time::{Duration, Instant};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Nonce as AesNonce,
};
use ascon_aead::{Ascon128a, Nonce as AsconNonce};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::HID_LEN;

pub const KEY_PREFIX_LEN: usize = 12; // 4B key_id + 8B nonce counter
pub const AEAD_TAG_LEN: usize = 16;
pub const HANDSHAKE_RETRY_INTERVAL: Duration = Duration::from_millis(250);
pub const PREVIOUS_KEY_GRACE: Duration = Duration::from_secs(30);

/// Supported lightweight cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CipherSuite {
    #[default]
    None = 0,
    ChaCha20Poly1305 = 1,
    Aes128Gcm = 2,
    Ascon128a = 3,
    ChaCha20 = 4,
}

impl CipherSuite {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::ChaCha20Poly1305),
            2 => Some(Self::Aes128Gcm),
            3 => Some(Self::Ascon128a),
            4 => Some(Self::ChaCha20),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "disabled" | "" => Some(Self::None),
            "chacha20-poly1305" | "chacha20poly1305" => Some(Self::ChaCha20Poly1305),
            "aes-128-gcm" | "aes128gcm" | "aes-gcm" => Some(Self::Aes128Gcm),
            "ascon-128a" | "ascon128a" | "ascon" => Some(Self::Ascon128a),
            "chacha20" | "chacha20-stream" => Some(Self::ChaCha20),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Ascon128a => "ascon-128a",
            Self::ChaCha20 => "chacha20",
        }
    }

    pub fn default_negotiation_list() -> Vec<Self> {
        vec![
            Self::ChaCha20Poly1305,
            Self::Aes128Gcm,
            Self::Ascon128a,
            Self::ChaCha20,
        ]
    }

    pub fn overhead(self) -> usize {
        match self {
            Self::None => 0,
            Self::ChaCha20 => KEY_PREFIX_LEN,
            Self::ChaCha20Poly1305 | Self::Aes128Gcm | Self::Ascon128a => {
                KEY_PREFIX_LEN + AEAD_TAG_LEN
            }
        }
    }
}

/// Fill `buf` using Linux `getrandom(2)`.
pub fn fill_os_random(buf: &mut [u8]) -> std::io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let r = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
                0u32,
            )
        };
        if r > 0 {
            off += r as usize;
        } else if r == 0 {
            return Err(std::io::Error::other("getrandom returned 0 bytes"));
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

fn random_u32_nonzero() -> u32 {
    let mut b = [0u8; 4];
    let _ = fill_os_random(&mut b);
    let v = u32::from_be_bytes(b);
    if v == 0 {
        1
    } else {
        v
    }
}

/// Derive directional 32-byte keys `(key_c2s, key_s2c)` from an X25519 shared secret
/// and handshake transcript fields.
fn derive_directional_keys(
    shared: &[u8; 32],
    hid: &[u8; HID_LEN],
    key_id: u32,
    cipher: CipherSuite,
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let mut prk_hasher = Sha256::new();
    prk_hasher.update(b"evasion-kex-v1");
    prk_hasher.update(shared);
    prk_hasher.update(hid);
    prk_hasher.update(key_id.to_be_bytes());
    prk_hasher.update([cipher as u8]);
    prk_hasher.update(client_nonce);
    prk_hasher.update(server_nonce);
    let prk: [u8; 32] = prk_hasher.finalize().into();

    let mut c2s = Sha256::new();
    c2s.update(prk);
    c2s.update(b"c2s-key");
    let key_c2s: [u8; 32] = c2s.finalize().into();

    let mut s2c = Sha256::new();
    s2c.update(prk);
    s2c.update(b"s2c-key");
    let key_s2c: [u8; 32] = s2c.finalize().into();

    (key_c2s, key_s2c)
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

#[derive(Debug, Clone)]
pub struct SessionKey {
    pub key_id: u32,
    pub cipher: CipherSuite,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_counter: u64,
    rx_max_counter: u64,
    rx_bitmap: u64,
    pub created: Instant,
}

impl SessionKey {
    pub fn new(
        key_id: u32,
        cipher: CipherSuite,
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        now: Instant,
    ) -> Self {
        Self {
            key_id,
            cipher,
            tx_key,
            rx_key,
            tx_counter: 1,
            rx_max_counter: 0,
            rx_bitmap: 0,
            created: now,
        }
    }

    fn replay_check(&self, counter: u64) -> bool {
        if counter == 0 {
            return false;
        }
        if counter > self.rx_max_counter {
            return true;
        }
        let diff = self.rx_max_counter - counter;
        if diff >= 64 {
            return false;
        }
        (self.rx_bitmap & (1u64 << diff)) == 0
    }

    fn replay_mark(&mut self, counter: u64) {
        if counter > self.rx_max_counter {
            let shift = counter - self.rx_max_counter;
            if shift >= 64 {
                self.rx_bitmap = 1;
            } else {
                self.rx_bitmap = (self.rx_bitmap << shift) | 1;
            }
            self.rx_max_counter = counter;
        } else {
            let diff = self.rx_max_counter - counter;
            if diff < 64 {
                self.rx_bitmap |= 1u64 << diff;
            }
        }
    }

    /// Encrypt `plaintext` with `aad` into `out` (`[key_id(4) | counter(8) | ct | tag]`).
    pub fn encrypt(&mut self, aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) -> bool {
        if self.cipher == CipherSuite::None {
            out.clear();
            out.extend_from_slice(plaintext);
            return true;
        }
        if self.tx_counter == u64::MAX {
            return false;
        }
        let counter = self.tx_counter;
        self.tx_counter += 1;

        let mut nonce12 = [0u8; 12];
        nonce12[0..4].copy_from_slice(&self.key_id.to_be_bytes());
        nonce12[4..12].copy_from_slice(&counter.to_be_bytes());

        out.clear();
        out.extend_from_slice(&nonce12);

        match self.cipher {
            CipherSuite::None => unreachable!(),
            CipherSuite::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new((&self.tx_key).into());
                let nonce = ChaChaNonce::from_slice(&nonce12);
                let Ok(ct) = cipher.encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                ) else {
                    return false;
                };
                out.extend_from_slice(&ct);
                true
            }
            CipherSuite::Aes128Gcm => {
                let cipher = Aes128Gcm::new_from_slice(&self.tx_key[..16]).ok();
                let Some(cipher) = cipher else {
                    return false;
                };
                let nonce = AesNonce::from_slice(&nonce12);
                let Ok(ct) = cipher.encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                ) else {
                    return false;
                };
                out.extend_from_slice(&ct);
                true
            }
            CipherSuite::Ascon128a => {
                let Some(cipher) = Ascon128a::new_from_slice(&self.tx_key[..16]).ok() else {
                    return false;
                };
                let mut nonce16 = [0u8; 16];
                nonce16[0..12].copy_from_slice(&nonce12);
                let nonce = AsconNonce::<Ascon128a>::from_slice(&nonce16);
                let Ok(ct) = cipher.encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                ) else {
                    return false;
                };
                out.extend_from_slice(&ct);
                true
            }
            CipherSuite::ChaCha20 => {
                let start = out.len();
                out.extend_from_slice(plaintext);
                let mut stream = ChaCha20::new((&self.tx_key).into(), (&nonce12).into());
                stream.apply_keystream(&mut out[start..]);
                true
            }
        }
    }

    /// Decrypt `wire_payload` (`[key_id(4) | counter(8) | ct | tag]`) with `aad` into `out`.
    pub fn decrypt(
        &mut self,
        expected_cipher: CipherSuite,
        aad: &[u8],
        wire_payload: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        if self.cipher != expected_cipher || wire_payload.len() < KEY_PREFIX_LEN {
            return false;
        }
        let key_id = u32::from_be_bytes([
            wire_payload[0],
            wire_payload[1],
            wire_payload[2],
            wire_payload[3],
        ]);
        if key_id != self.key_id {
            return false;
        }
        let counter = u64::from_be_bytes([
            wire_payload[4],
            wire_payload[5],
            wire_payload[6],
            wire_payload[7],
            wire_payload[8],
            wire_payload[9],
            wire_payload[10],
            wire_payload[11],
        ]);
        if !self.replay_check(counter) {
            return false;
        }

        let mut nonce12 = [0u8; 12];
        nonce12.copy_from_slice(&wire_payload[0..12]);
        let body = &wire_payload[KEY_PREFIX_LEN..];

        match self.cipher {
            CipherSuite::None => return false,
            CipherSuite::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new((&self.rx_key).into());
                let nonce = ChaChaNonce::from_slice(&nonce12);
                let Ok(pt) = cipher.decrypt(nonce, Payload { msg: body, aad }) else {
                    return false;
                };
                out.clear();
                out.extend_from_slice(&pt);
            }
            CipherSuite::Aes128Gcm => {
                let Ok(cipher) = Aes128Gcm::new_from_slice(&self.rx_key[..16]) else {
                    return false;
                };
                let nonce = AesNonce::from_slice(&nonce12);
                let Ok(pt) = cipher.decrypt(nonce, Payload { msg: body, aad }) else {
                    return false;
                };
                out.clear();
                out.extend_from_slice(&pt);
            }
            CipherSuite::Ascon128a => {
                let Ok(cipher) = Ascon128a::new_from_slice(&self.rx_key[..16]) else {
                    return false;
                };
                let mut nonce16 = [0u8; 16];
                nonce16[0..12].copy_from_slice(&nonce12);
                let nonce = AsconNonce::<Ascon128a>::from_slice(&nonce16);
                let Ok(pt) = cipher.decrypt(nonce, Payload { msg: body, aad }) else {
                    return false;
                };
                out.clear();
                out.extend_from_slice(&pt);
            }
            CipherSuite::ChaCha20 => {
                out.clear();
                out.extend_from_slice(body);
                let mut stream = ChaCha20::new((&self.rx_key).into(), (&nonce12).into());
                stream.apply_keystream(out);
            }
        }

        self.replay_mark(counter);
        true
    }
}

struct PendingHandshake {
    key_id: u32,
    secret_bytes: [u8; 32],
    client_pub: [u8; 32],
    client_nonce: [u8; 16],
    offered: Vec<CipherSuite>,
    last_sent: Instant,
}

/// Per-peer key negotiation & session key state.
pub struct PeerCryptoState {
    pub active: Option<SessionKey>,
    previous: Option<(SessionKey, Instant)>,
    pending: Option<PendingHandshake>,
}

impl Default for PeerCryptoState {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerCryptoState {
    pub fn new() -> Self {
        Self {
            active: None,
            previous: None,
            pending: None,
        }
    }

    pub fn has_active_key(&self) -> bool {
        self.active.is_some()
    }

    pub fn has_pending_handshake(&self) -> bool {
        self.pending.is_some()
    }

    pub fn needs_rekey(&self, interval: Duration, now: Instant) -> bool {
        match &self.active {
            None => true,
            Some(k) => now.saturating_duration_since(k.created) >= interval,
        }
    }

    pub fn should_retry_handshake(&self, now: Instant) -> bool {
        match &self.pending {
            Some(p) => now.saturating_duration_since(p.last_sent) >= HANDSHAKE_RETRY_INTERVAL,
            None => false,
        }
    }

    pub fn clear_active(&mut self) {
        self.active = None;
        self.previous = None;
    }

    /// Client: start (or re-emit) a `KeyInit` handshake payload offering `offered` ciphers.
    pub fn client_build_key_init(&mut self, offered: &[CipherSuite], now: Instant) -> Vec<u8> {
        let valid: Vec<CipherSuite> = offered
            .iter()
            .copied()
            .filter(|&c| c != CipherSuite::None)
            .take(8)
            .collect();
        let offered_list = if valid.is_empty() {
            CipherSuite::default_negotiation_list()
        } else {
            valid
        };

        if let Some(ref mut p) = self.pending {
            p.last_sent = now;
            return encode_key_init(p.key_id, &p.client_pub, &p.client_nonce, &p.offered);
        }

        let mut secret_bytes = [0u8; 32];
        let _ = fill_os_random(&mut secret_bytes);
        let secret = StaticSecret::from(secret_bytes);
        let client_pub = PublicKey::from(&secret).to_bytes();

        let mut client_nonce = [0u8; 16];
        let _ = fill_os_random(&mut client_nonce);
        let key_id = random_u32_nonzero();

        let payload = encode_key_init(key_id, &client_pub, &client_nonce, &offered_list);
        self.pending = Some(PendingHandshake {
            key_id,
            secret_bytes,
            client_pub,
            client_nonce,
            offered: offered_list,
            last_sent: now,
        });
        payload
    }

    /// Server: process a `KeyInit` payload, negotiate a common cipher, derive directional
    /// session keys, install active key, and return `(KeyResp payload, chosen cipher)`.
    pub fn server_handle_key_init(
        &mut self,
        hid: &[u8; HID_LEN],
        allowed: &[CipherSuite],
        payload: &[u8],
        now: Instant,
    ) -> Option<(Vec<u8>, CipherSuite)> {
        let init = decode_key_init(payload)?;
        if init.key_id == 0 {
            return None;
        }
        let allowed_list = if allowed.is_empty() {
            CipherSuite::default_negotiation_list()
        } else {
            allowed.to_vec()
        };

        // Pick first cipher in client's preference order that server also permits.
        let chosen = init
            .offered
            .iter()
            .copied()
            .find(|c| *c != CipherSuite::None && allowed_list.contains(c))?;

        let mut srv_secret_bytes = [0u8; 32];
        let _ = fill_os_random(&mut srv_secret_bytes);
        let srv_secret = StaticSecret::from(srv_secret_bytes);
        let srv_pub = PublicKey::from(&srv_secret).to_bytes();
        let shared = srv_secret
            .diffie_hellman(&PublicKey::from(init.client_pub))
            .to_bytes();
        if is_all_zero(&shared) {
            return None;
        }

        let mut server_nonce = [0u8; 16];
        let _ = fill_os_random(&mut server_nonce);

        let (key_c2s, key_s2c) = derive_directional_keys(
            &shared,
            hid,
            init.key_id,
            chosen,
            &init.client_nonce,
            &server_nonce,
        );

        // Server transmits with key_s2c and receives with key_c2s.
        let new_key = SessionKey::new(init.key_id, chosen, key_s2c, key_c2s, now);
        if let Some(old) = self.active.replace(new_key) {
            self.previous = Some((old, now));
        }

        let resp = encode_key_resp(
            chosen,
            init.key_id,
            &srv_pub,
            &server_nonce,
            &init.client_nonce,
        );
        Some((resp, chosen))
    }

    /// Client: process a `KeyResp` payload from server and install the negotiated session key.
    pub fn client_handle_key_resp(
        &mut self,
        hid: &[u8; HID_LEN],
        payload: &[u8],
        now: Instant,
    ) -> Option<CipherSuite> {
        let resp = decode_key_resp(payload)?;
        let pending = self.pending.as_ref()?;
        if pending.key_id != resp.key_id
            || pending.client_nonce != resp.client_nonce
            || !pending.offered.contains(&resp.chosen)
        {
            return None;
        }

        let cli_secret = StaticSecret::from(pending.secret_bytes);
        let shared = cli_secret
            .diffie_hellman(&PublicKey::from(resp.server_pub))
            .to_bytes();
        if is_all_zero(&shared) {
            return None;
        }

        let (key_c2s, key_s2c) = derive_directional_keys(
            &shared,
            hid,
            resp.key_id,
            resp.chosen,
            &pending.client_nonce,
            &resp.server_nonce,
        );

        // Client transmits with key_c2s and receives with key_s2c.
        let new_key = SessionKey::new(resp.key_id, resp.chosen, key_c2s, key_s2c, now);
        if let Some(old) = self.active.replace(new_key) {
            self.previous = Some((old, now));
        }
        self.pending = None;
        Some(resp.chosen)
    }

    pub fn encrypt(
        &mut self,
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<CipherSuite> {
        let active = self.active.as_mut()?;
        let cipher = active.cipher;
        if active.encrypt(aad, plaintext, out) {
            Some(cipher)
        } else {
            None
        }
    }

    /// Decrypt using active key or (within grace window) previous key.
    pub fn decrypt(
        &mut self,
        cipher: CipherSuite,
        aad: &[u8],
        wire_payload: &[u8],
        out: &mut Vec<u8>,
        now: Instant,
    ) -> bool {
        if let Some(ref mut active) = self.active {
            if active.decrypt(cipher, aad, wire_payload, out) {
                return true;
            }
        }
        if let Some((ref mut prev, retired_at)) = self.previous {
            if now.saturating_duration_since(retired_at) <= PREVIOUS_KEY_GRACE {
                if prev.decrypt(cipher, aad, wire_payload, out) {
                    return true;
                }
            } else {
                self.previous = None;
            }
        }
        false
    }
}

struct DecodedKeyInit {
    key_id: u32,
    client_pub: [u8; 32],
    client_nonce: [u8; 16],
    offered: Vec<CipherSuite>,
}

struct DecodedKeyResp {
    chosen: CipherSuite,
    key_id: u32,
    server_pub: [u8; 32],
    server_nonce: [u8; 16],
    client_nonce: [u8; 16],
}

fn encode_key_init(
    key_id: u32,
    client_pub: &[u8; 32],
    client_nonce: &[u8; 16],
    offered: &[CipherSuite],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(53 + offered.len());
    out.extend_from_slice(&key_id.to_be_bytes());
    out.extend_from_slice(client_pub);
    out.extend_from_slice(client_nonce);
    out.push(offered.len() as u8);
    for &c in offered {
        out.push(c as u8);
    }
    out
}

fn decode_key_init(buf: &[u8]) -> Option<DecodedKeyInit> {
    if buf.len() < 54 {
        return None;
    }
    let key_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let client_pub: [u8; 32] = buf[4..36].try_into().ok()?;
    let client_nonce: [u8; 16] = buf[36..52].try_into().ok()?;
    let count = buf[52] as usize;
    if count == 0 || count > 8 || buf.len() < 53 + count {
        return None;
    }
    let mut offered = Vec::with_capacity(count);
    for &b in &buf[53..53 + count] {
        if let Some(c) = CipherSuite::from_u8(b) {
            if c != CipherSuite::None {
                offered.push(c);
            }
        }
    }
    if offered.is_empty() {
        return None;
    }
    Some(DecodedKeyInit {
        key_id,
        client_pub,
        client_nonce,
        offered,
    })
}

fn encode_key_resp(
    chosen: CipherSuite,
    key_id: u32,
    server_pub: &[u8; 32],
    server_nonce: &[u8; 16],
    client_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(69);
    out.push(chosen as u8);
    out.extend_from_slice(&key_id.to_be_bytes());
    out.extend_from_slice(server_pub);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(client_nonce);
    out
}

fn decode_key_resp(buf: &[u8]) -> Option<DecodedKeyResp> {
    if buf.len() < 69 {
        return None;
    }
    let chosen = CipherSuite::from_u8(buf[0])?;
    if chosen == CipherSuite::None {
        return None;
    }
    let key_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let server_pub: [u8; 32] = buf[5..37].try_into().ok()?;
    let server_nonce: [u8; 16] = buf[37..53].try_into().ok()?;
    let client_nonce: [u8; 16] = buf[53..69].try_into().ok()?;
    Some(DecodedKeyResp {
        chosen,
        key_id,
        server_pub,
        server_nonce,
        client_nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_negotiation_and_all_ciphers_roundtrip() {
        let hid = *b"servernode";
        let now = Instant::now();
        let aad = b"tunnel-header-aad-28-bytes!!";
        let msg = b"hello negotiated lightweight cipher payload";

        for suite in [
            CipherSuite::ChaCha20Poly1305,
            CipherSuite::Aes128Gcm,
            CipherSuite::Ascon128a,
            CipherSuite::ChaCha20,
        ] {
            let mut cli = PeerCryptoState::new();
            let mut srv = PeerCryptoState::new();

            let init = cli.client_build_key_init(&[suite], now);
            let (resp, srv_chosen) = srv
                .server_handle_key_init(&hid, &[suite], &init, now)
                .expect("server handshake failed");
            assert_eq!(srv_chosen, suite);

            let cli_chosen = cli
                .client_handle_key_resp(&hid, &resp, now)
                .expect("client handshake failed");
            assert_eq!(cli_chosen, suite);

            // C2S encrypt -> decrypt
            let mut ct = Vec::new();
            let used = cli.encrypt(aad, msg, &mut ct).unwrap();
            assert_eq!(used, suite);
            assert_eq!(ct.len(), msg.len() + suite.overhead());

            let mut pt = Vec::new();
            assert!(srv.decrypt(suite, aad, &ct, &mut pt, now));
            assert_eq!(pt.as_slice(), msg);

            // Replay of exact same packet must be rejected
            assert!(!srv.decrypt(suite, aad, &ct, &mut pt, now));

            // Tampered AAD must fail on AEAD ciphers
            if suite != CipherSuite::ChaCha20 {
                let mut ct2 = Vec::new();
                cli.encrypt(aad, msg, &mut ct2).unwrap();
                assert!(!srv.decrypt(suite, b"tampered-aad", &ct2, &mut pt, now));
            }

            // S2C direction uses independent directional key
            let mut s2c_ct = Vec::new();
            srv.encrypt(aad, b"server-reply", &mut s2c_ct).unwrap();
            let mut s2c_pt = Vec::new();
            assert!(cli.decrypt(suite, aad, &s2c_ct, &mut s2c_pt, now));
            assert_eq!(s2c_pt.as_slice(), b"server-reply");
        }
    }

    #[test]
    fn test_cipher_preference_negotiation_and_rekey_grace() {
        let hid = *b"peerneg001";
        let now = Instant::now();
        let mut cli = PeerCryptoState::new();
        let mut srv = PeerCryptoState::new();

        // Client prefers [Ascon128a, Aes128Gcm], server allows [Aes128Gcm, ChaCha20] -> picks Aes128Gcm.
        let init =
            cli.client_build_key_init(&[CipherSuite::Ascon128a, CipherSuite::Aes128Gcm], now);
        let (resp, chosen) = srv
            .server_handle_key_init(
                &hid,
                &[CipherSuite::Aes128Gcm, CipherSuite::ChaCha20],
                &init,
                now,
            )
            .unwrap();
        assert_eq!(chosen, CipherSuite::Aes128Gcm);
        assert_eq!(
            cli.client_handle_key_resp(&hid, &resp, now),
            Some(CipherSuite::Aes128Gcm)
        );

        // Encrypt one packet under key 1 before rekeying
        let mut old_ct = Vec::new();
        cli.encrypt(b"aad", b"in-flight", &mut old_ct).unwrap();

        // Rekey to key 2
        let init2 = cli.client_build_key_init(&[CipherSuite::Aes128Gcm], now);
        let (resp2, _) = srv
            .server_handle_key_init(&hid, &[CipherSuite::Aes128Gcm], &init2, now)
            .unwrap();
        cli.client_handle_key_resp(&hid, &resp2, now).unwrap();

        // Old in-flight packet still decrypts within grace window
        let mut out = Vec::new();
        assert!(srv.decrypt(CipherSuite::Aes128Gcm, b"aad", &old_ct, &mut out, now));
        assert_eq!(out.as_slice(), b"in-flight");
    }
}
