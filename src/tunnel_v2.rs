//! V2 tunnel command framing for the HTTP/3 MASQUE proxy bridge.
//!
//! Wire layout (after Hello/Welcome, before any application data):
//!
//! ```text
//! +--------+------+------+-------+------+--------+---------+--------+
//! | MAGIC  | VER  | CMD  | FLAGS | HLEN | HOST   | PORT:u16| AUCID  |
//! +--------+------+------+-------+------+--------+---------+--------+
//!   4 B    1 B    1 B    1 B     1 B    HLEN B   2 B       4 B
//!                                                   (only if CMD=0x03)
//! ```
//!
//! The reply is a fixed 8-byte frame (client already knows host:port):
//!
//! ```text
//! | MAGIC | VER | STAT | FLAGS | HLEN=0 | PORT=0 |
//! ```
//!
//! Datagrams (CMD=0x03) carry `[assoc_id: u32 BE][payload]` on the iroh
//! datagram channel; there is no per-datagram SOCKS5-UDP header.

pub const MAGIC: &[u8; 4] = b"S5T2";
pub const VERSION: u8 = 0x02;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_CONNECT_UDP: u8 = 0x03;

pub const STAT_OK: u8 = 0x00;
pub const STAT_GENERAL: u8 = 0x01;
pub const STAT_HOST_UNREACHABLE: u8 = 0x02;
pub const STAT_CONN_REFUSED: u8 = 0x03;
pub const STAT_TIMEOUT: u8 = 0x04;
pub const STAT_NOT_SUPPORTED: u8 = 0x05;

pub const REPLY_LEN: usize = 8;
pub const CMD_HEADER_LEN: usize = 8;

pub struct ParsedCommand {
    pub cmd: u8,
    pub host: String,
    pub port: u16,
    pub assoc_id: Option<u32>,
    pub consumed: usize,
}

/// Try to parse a V2 command from the front of `buf`.
///   * `Ok(Some(_))` — full command available; `consumed` tells how many bytes to drain.
///   * `Ok(None)`   — more bytes needed.
///   * `Err(_)`     — malformed; caller should close.
pub fn parse_command(buf: &[u8]) -> Result<Option<ParsedCommand>, &'static str> {
    if buf.len() < CMD_HEADER_LEN {
        return Ok(None);
    }
    if &buf[..4] != MAGIC {
        return Err("bad magic");
    }
    if buf[4] != VERSION {
        return Err("bad version");
    }
    let cmd = buf[5];
    let hlen = buf[7] as usize;
    if hlen == 0 {
        return Err("empty host");
    }
    let extra = if cmd == CMD_CONNECT_UDP { 4 } else { 0 };
    let total = CMD_HEADER_LEN + hlen + 2 + extra;
    if buf.len() < total {
        return Ok(None);
    }
    let host = std::str::from_utf8(&buf[8..8 + hlen])
        .map_err(|_| "host not utf8")?
        .to_owned();
    let port = u16::from_be_bytes([buf[8 + hlen], buf[9 + hlen]]);
    let assoc_id = if cmd == CMD_CONNECT_UDP {
        Some(u32::from_be_bytes([
            buf[10 + hlen],
            buf[11 + hlen],
            buf[12 + hlen],
            buf[13 + hlen],
        ]))
    } else {
        None
    };
    Ok(Some(ParsedCommand {
        cmd,
        host,
        port,
        assoc_id,
        consumed: total,
    }))
}

pub fn encode_reply(stat: u8) -> [u8; REPLY_LEN] {
    let mut out = [0u8; REPLY_LEN];
    out[..4].copy_from_slice(MAGIC);
    out[4] = VERSION;
    out[5] = stat;
    out[6] = 0;
    out[7] = 0;
    out
}

pub fn stat_from_io(kind: std::io::ErrorKind) -> u8 {
    use std::io::ErrorKind::*;
    match kind {
        ConnectionRefused => STAT_CONN_REFUSED,
        TimedOut => STAT_TIMEOUT,
        HostUnreachable | NetworkUnreachable | AddrNotAvailable => STAT_HOST_UNREACHABLE,
        _ => STAT_GENERAL,
    }
}
