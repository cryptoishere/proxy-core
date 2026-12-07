use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};
use hmac::{Mac, KeyInit};
use sha2::{Digest, Sha256};

use crate::auth::identity::{HmacSha256, ProxySecret};
use crate::support::time::unix_timestamp;

pub const SIGNATURE_VERSION: &str = "v1";

/// Maximum allowed clock difference for a signed request.
pub const REQUEST_MAX_AGE_SECONDS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAuthError {
    Expired,
    InvalidSignature,
}

/// SHA-256 hash represented as lowercase hexadecimal.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);

    let mut output = String::with_capacity(64);

    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }

    output
}

/// Creates the canonical representation that both sides sign/verify.
///
/// IMPORTANT:
/// Both Central Hub and proxy must construct this EXACTLY the same way.
pub fn canonical_request(
    proxy_address: &str,
    timestamp: i64,
    nonce: &str,
    method: &str,
    path: &str,
    body_hash: &str,
) -> String {
    format!(
        "{version}\n{address}\n{timestamp}\n{nonce}\n{method}\n{path}\n{body_hash}",
        version = SIGNATURE_VERSION,
        address = proxy_address,
        timestamp = timestamp,
        nonce = nonce,
        method = method.to_ascii_uppercase(),
        path = path,
        body_hash = body_hash,
    )
}

/// Creates an HMAC-SHA256 signature for an HTTP request.
///
/// The secret itself is NEVER included in the request.
pub fn sign_request(
    secret: &ProxySecret,
    proxy_address: &str,
    timestamp: i64,
    nonce: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let body_hash = sha256_hex(body);

    let canonical = canonical_request(
        proxy_address,
        timestamp,
        nonce,
        method,
        path,
        &body_hash,
    );

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts arbitrary key sizes");

    mac.update(canonical.as_bytes());

    let signature = mac.finalize().into_bytes();

    URL_SAFE_NO_PAD.encode(signature)
}

/// Verifies a previously generated signature.
///
/// This does NOT check nonce replay.
/// Nonce replay protection should be done by the proxy/server.
pub fn verify_request_signature(
    secret: &ProxySecret,
    proxy_address: &str,
    timestamp: i64,
    nonce: &str,
    method: &str,
    path: &str,
    body: &[u8],
    supplied_signature: &str,
) -> Result<(), ProxyAuthError> {
    let now = unix_timestamp();

    let difference = timestamp.abs_diff(now);

    if difference > REQUEST_MAX_AGE_SECONDS as u64 {
        return Err(ProxyAuthError::Expired);
    }

    let signature = URL_SAFE_NO_PAD
        .decode(supplied_signature)
        .map_err(|_| ProxyAuthError::InvalidSignature)?;

    let body_hash = sha256_hex(body);

    let canonical = canonical_request(
        proxy_address,
        timestamp,
        nonce,
        method,
        path,
        &body_hash,
    );

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts arbitrary key sizes");

    mac.update(canonical.as_bytes());

    mac.verify_slice(&signature)
        .map_err(|_| ProxyAuthError::InvalidSignature)?;

    Ok(())
}
