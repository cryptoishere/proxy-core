use std::sync::Arc;

use crate::auth::proxy_verify::{
    IncomingAuth, ProxyAccountSource, ProxyAuthVerifier, VerifiedRequest,
};
use crate::crypto::tunnel::{CLIENT_TYPE, SYSTEM_TYPE};

/// Result of a single RFC 1929 authentication exchange.
///
/// The variant carries the freshly verified identity (if any) so the
/// pending connection can record it for logging / auditing without
/// holding a borrow into the parse buffer.
pub enum AuthOutcome {
    /// Legacy username/password mode succeeded.
    Accepted,

    /// HMAC signature mode succeeded. Carries the verified identity.
    AcceptedWithIdentity(VerifiedRequest),

    /// Both modes failed. The string is a short, non-sensitive reason
    /// suitable for logs and the RFC 1929 failure response.
    Rejected(&'static str),
}

/// Fixed method/path used to bind a SOCKS5 signature to the handshake.
///
/// They are constants so the caller and the proxy agree without
/// coordination. Changing either value invalidates every existing
/// client until the caller is updated too.
pub const SOCKS5_SIGNATURE_METHOD: &str = "SOCKS5";
pub const SOCKS5_SIGNATURE_PATH: &str = "AUTH";

/// Parsed signed credentials carried in the SOCKS5 username/password
/// exchange (RFC 1929).
///
/// * Username is the proxy address.
/// * Password is `version|timestamp|nonce|signature`.
///
/// All four fields are URL-safe, so `|` is unambiguous.
#[derive(Debug, Clone)]
pub struct Socks5SignedCredentials {
    pub address: String,
    pub version: String,
    pub timestamp: i64,
    pub nonce: String,
    pub signature: String,
    pub sig_type: u8,
}

impl Socks5SignedCredentials {
    pub fn parse(address: &str, password: &str) -> Result<Self, String> {
        if address.is_empty() {
            return Err("empty username".into());
        }

        let mut parts = password.splitn(5, '|');

        let version = parts
            .next()
            .ok_or_else(|| "missing version field".to_string())?
            .to_string();

        let timestamp_str = parts
            .next()
            .ok_or_else(|| "missing timestamp field".to_string())?;

        let timestamp: i64 = timestamp_str
            .parse()
            .map_err(|_| format!("invalid timestamp: {timestamp_str:?}"))?;

        let nonce = parts
            .next()
            .ok_or_else(|| "missing nonce field".to_string())?
            .to_string();

        let signature = parts
            .next()
            .ok_or_else(|| "missing signature field".to_string())?
            .to_string();

        let sig_type_str = parts
            .next()
            .ok_or_else(|| "missing signature type field".to_string())?;

        let sig_type: u8 = sig_type_str
            .parse()
            .map_err(|_| format!("invalid signature type: {sig_type_str:?}"))?;

        if version.is_empty()
            || nonce.is_empty()
            || signature.is_empty()
            || (sig_type != SYSTEM_TYPE && sig_type != CLIENT_TYPE)
        {
            return Err("empty field in credentials".into());
        }

        Ok(Self {
            address: address.to_string(),
            version,
            timestamp,
            nonce,
            signature,
            sig_type,
        })
    }

    /// Convert into the shape the verifier expects.
    pub fn into_incoming(self) -> IncomingAuth {
        IncomingAuth {
            version: self.version,
            address: self.address,
            timestamp: self.timestamp,
            nonce: self.nonce,
            signature: self.signature,
            sig_type: self.sig_type,
        }
    }

    /// Encode back into the (username, password) pair RFC 1929 uses.
    /// This is what the caller side calls before authenticating.
    pub fn to_credentials(&self) -> (String, String) {
        let password = format!(
            "{}|{}|{}|{}|{}",
            self.version, self.timestamp, self.nonce, self.signature, self.sig_type
        );

        (self.address.clone(), password)
    }
}

/// Everything needed to verify a signed SOCKS5 connection.
pub struct Socks5SignatureConfig {
    pub verifier: ProxyAuthVerifier,
    pub account: Arc<dyn ProxyAccountSource>,
}

impl std::fmt::Debug for Socks5SignatureConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5SignatureConfig")
            .finish_non_exhaustive()
    }
}
