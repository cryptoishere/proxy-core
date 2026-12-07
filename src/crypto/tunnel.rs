//! Encrypted tunnel layer for the SOCKS5 proxy.
//!
//! Wraps a raw TCP byte stream with ChaCha20-Poly1305 framing, keyed
//! from the same HMAC secret used for SOCKS5 signature authentication.
//!
//! ## Handshake
//!
//! ```text
//! client                                    server
//!   │                                          │
//!   │──── Hello (plaintext, 80..344 bytes) ───►│
//!   │                                          │
//!   │◄─── Welcome (plaintext, 48 bytes) ───────│
//!   │                                          │
//!   │═══ Encrypted frames from here on ════════│
//! ```
//!
//! ## Hello layout
//!
//! ```text
//! offset  size  field
//! 0       16    MAGIC_HELLO
//! 16      1     sig_type           (0x00 = SYSTEM, 0x01 = CLIENT)
//! 17      16    session_id
//! 33      1     address length N   (1..=255)
//! 34      N     address (UTF-8)
//! 34+N    8     timestamp (i64, BE)
//! 42+N    16    client nonce
//! 58+N    32    HMAC-SHA256(secret, bytes[0..58+N])
//! ```
//!
//! ## Welcome layout
//!
//! ```text
//! offset  size  field
//! 0       16    MAGIC_WELCOME
//! 16      32    HMAC-SHA256(secret, MAGIC_WELCOME || client_tag)
//! ```
//!
//! ## Frame layout (both directions)
//!
//! ```text
//! offset  size  field
//! 0       2     ciphertext length including 16-byte tag (u16, big-endian)
//! 2       12    nonce (counter, u96 big-endian, starts at 0)
//! 14      N     ciphertext || Poly1305 tag
//! ```
//!
//! Keys are derived independently per direction to keep the two nonce
//! counters from ever colliding.

use chacha20poly1305::{
    AeadInOut,
    aead::KeyInit,
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const MAGIC_HELLO: &[u8; 16] = b"S5-TUNNEL-v4\x00\x00\x00\x00";
pub const MAGIC_WELCOME: &[u8; 16] = b"S5-WELCOME-v1\x00\x00\x00";

pub const HELLO_FIXED_LEN: usize = 16 + 1 + 16 + 1 + 8 + 16 + 32; // 90, address not included
pub const WELCOME_LEN: usize = 16 + 32;

/// Largest plaintext accepted in a single frame. Chosen so that
/// `plaintext + 16-byte tag` still fits a `u16` length field.
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize - 16;

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const FRAME_HEADER_LEN: usize = 2 + NONCE_LEN;

/// Internal types
pub const SYSTEM_TYPE: u8 = 0x00;
pub const CLIENT_TYPE: u8 = 0x01;

/// Per-direction keys, both 32 bytes.
pub struct TunnelKeys {
    /// Client → server key. Used to encrypt on client, decrypt on server.
    pub c2s: [u8; 32],
    /// Server → client key. Used to encrypt on server, decrypt on client.
    pub s2c: [u8; 32],
}

impl TunnelKeys {
    /// Derive both directions from the shared secret and the client nonce.
    /// The two labels give us independent keys with no shared structure.
    pub fn derive(
        tunnel_kdf: &[u8; 32],
        client_nonce: &[u8; 16],
    ) -> Self {
        // Client nonce acts as the public HKDF salt.
        let hk = Hkdf::<Sha256>::new(
            Some(client_nonce),
            tunnel_kdf,
        );

        let mut c2s = [0u8; 32];
        let mut s2c = [0u8; 32];

        hk.expand(
            b"proxy-v1/tunnel/session/c2s",
            &mut c2s,
        )
        .expect("valid HKDF output length");

        hk.expand(
            b"proxy-v1/tunnel/session/s2c",
            &mut s2c,
        )
        .expect("valid HKDF output length");

        Self { c2s, s2c }
    }
}

// ─────────────────────────────────────────────────────────────────────
// Frame encryption
// ─────────────────────────────────────────────────────────────────────

pub struct Encryptor {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Encryptor {
    pub fn new(key: [u8; 32]) -> Self {
        let key: Key = key.into();
        Self {
            cipher: ChaCha20Poly1305::new(&key),
            counter: 0,
        }
    }

    /// Seal `plaintext` into wire frames appended to `out`.
    /// Chunks arbitrarily large plaintext into `MAX_FRAME_PAYLOAD` pieces.
    pub fn seal(&mut self, mut plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
        while !plaintext.is_empty() {
            let chunk_len = plaintext.len().min(MAX_FRAME_PAYLOAD);
            let (chunk, rest) = plaintext.split_at(chunk_len);
            plaintext = rest;

            let mut nonce_bytes = [0u8; NONCE_LEN];
            nonce_bytes[4..].copy_from_slice(&self.counter.to_be_bytes());
            let nonce: Nonce = nonce_bytes.into();

            let mut buf = chunk.to_vec();
            self.cipher
                .encrypt_in_place(&nonce, b"", &mut buf)
                .map_err(|_| "chacha20poly1305 encrypt failed")?;

            let ct_len: u16 = buf
                .len()
                .try_into()
                .map_err(|_| "frame too large after encryption")?;
            out.extend_from_slice(&ct_len.to_be_bytes());
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&buf);

            self.counter = self
                .counter
                .checked_add(1)
                .ok_or("nonce counter exhausted")?;
        }
        Ok(())
    }
}

pub struct Decryptor {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Decryptor {
    pub fn new(key: [u8; 32]) -> Self {
        let key: Key = key.into();

        Self {
            cipher: ChaCha20Poly1305::new(&key),
            counter: 0,
        }
    }

    /// Consume one complete frame from the front of `wire`, if present.
    ///
    /// * `Ok(Some(plaintext))` — a frame was decoded and drained.
    /// * `Ok(None)` — more bytes needed.
    /// * `Err(_)` — authentication failure or malformed frame.
    pub fn open(&mut self, wire: &mut Vec<u8>) -> Result<Option<Vec<u8>>, &'static str> {
        if wire.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }

        let ct_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        if ct_len < TAG_LEN || ct_len > MAX_FRAME_PAYLOAD + TAG_LEN {
            return Err("invalid frame length");
        }

        let total = FRAME_HEADER_LEN + ct_len;
        if wire.len() < total {
            return Ok(None);
        }

        // Enforce monotonic nonce ordering. This rejects reordering,
        // duplication, and truncation-with-replay all at once.
        let expected = {
            let mut n = [0u8; NONCE_LEN];
            n[4..].copy_from_slice(&self.counter.to_be_bytes());
            n
        };
        if wire[2..FRAME_HEADER_LEN] != expected {
            return Err("nonce mismatch");
        }

        let nonce: Nonce = expected.into();
        let mut buf = wire[FRAME_HEADER_LEN..total].to_vec();
        self.cipher
            .decrypt_in_place(&nonce, b"", &mut buf)
            .map_err(|_| "chacha20poly1305 decrypt failed")?;

        wire.drain(..total);

        self.counter = self
            .counter
            .checked_add(1)
            .ok_or("nonce counter exhausted")?;

        Ok(Some(buf))
    }
}

// ─────────────────────────────────────────────────────────────────────
// Handshake helpers
// ─────────────────────────────────────────────────────────────────────

/// Compute the HMAC tag carried in the client's Hello.
pub fn hello_tag(
    secret: &[u8; 32],
    sig_type: u8,
    session_id: &[u8; 16],
    address: &str,
    timestamp: i64,
    client_nonce: &[u8; 16],
) -> Result<[u8; 32], &'static str> {
    let addr_bytes = address.as_bytes();
    if addr_bytes.is_empty() || addr_bytes.len() > u8::MAX as usize {
        return Err("address must be 1..=255 bytes");
    }

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts 32-byte keys");
    mac.update(MAGIC_HELLO);
    mac.update(&[sig_type]);
    mac.update(session_id);
    mac.update(&[addr_bytes.len() as u8]);
    mac.update(addr_bytes);
    mac.update(&timestamp.to_be_bytes());
    mac.update(client_nonce);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out[..32]);
    Ok(arr)
}

/// Compute the HMAC tag carried in the server's Welcome.
pub fn welcome_tag(secret: &[u8; 32], client_tag: &[u8; 32]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts 32-byte keys");
    mac.update(MAGIC_WELCOME);
    mac.update(client_tag);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out[..32]);
    arr
}

/// Parsed client Hello.
pub struct ParsedHello {
    pub sig_type: u8,
    pub session_id: [u8; 16],
    pub address: String,
    pub timestamp: i64,
    pub client_nonce: [u8; 16],
    pub client_tag: [u8; 32],
    /// Total bytes consumed from the input buffer.
    pub consumed: usize,
}

/// Try to parse a Hello from the front of `buf`.
///
/// * `Ok(Some(_))` — a full Hello was parsed.
/// * `Ok(None)` — more bytes needed.
/// * `Err(_)` — the bytes are not a valid Hello.
pub fn parse_hello(buf: &[u8]) -> Result<Option<ParsedHello>, &'static str> {
    if buf.len() < 34 {
        return Ok(None);
    }
    if &buf[..16] != MAGIC_HELLO {
        return Err("bad magic");
    }

    let sig_type = buf[16];
    if sig_type != SYSTEM_TYPE && sig_type != CLIENT_TYPE {
        return Err("unknown signature type");
    }

    let mut session_id = [0u8; 16];
    session_id.copy_from_slice(&buf[17..33]);

    let addr_len = buf[33] as usize;
    if addr_len == 0 {
        return Err("empty address");
    }

    let total = HELLO_FIXED_LEN + addr_len;
    if buf.len() < total {
        return Ok(None);
    }

    let address = std::str::from_utf8(&buf[34..34 + addr_len])
        .map_err(|_| "address not utf-8")?
        .to_string();

    let ts_off = 34 + addr_len;
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&buf[ts_off..ts_off + 8]);
    let timestamp = i64::from_be_bytes(ts_bytes);

    let nonce_off = ts_off + 8;
    let mut client_nonce = [0u8; 16];
    client_nonce.copy_from_slice(&buf[nonce_off..nonce_off + 16]);

    let tag_off = nonce_off + 16;
    let mut client_tag = [0u8; 32];
    client_tag.copy_from_slice(&buf[tag_off..tag_off + 32]);

    Ok(Some(ParsedHello {
        sig_type,
        session_id,
        address,
        timestamp,
        client_nonce,
        client_tag,
        consumed: total,
    }))
}

/// Encode a Welcome for the wire.
pub fn encode_welcome(secret: &[u8; 32], client_tag: &[u8; 32]) -> [u8; WELCOME_LEN] {
    let tag = welcome_tag(secret, client_tag);
    let mut out = [0u8; WELCOME_LEN];
    out[..16].copy_from_slice(MAGIC_WELCOME);
    out[16..].copy_from_slice(&tag);
    out
}
