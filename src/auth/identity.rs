use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};
use hmac::Hmac;
use rand::rngs::SysRng;
use rand::TryRng;
use sha2::Sha256;

pub type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySecretError {
    InvalidBase64,
    InvalidLength(usize),
}

impl std::fmt::Display for ProxySecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBase64 => write!(f, "secret is not valid base64"),
            Self::InvalidLength(n) => {
                write!(f, "secret must be 32 bytes, got {n}")
            }
        }
    }
}

impl std::error::Error for ProxySecretError {}

/// HMAC secret shared between Central Hub and the remote proxy.
///
/// IMPORTANT:
/// - Generate once during registration.
/// - Never send this secret with normal requests.
/// - Store encrypted at rest.
#[derive(Debug, Clone)]
pub struct ProxySecret([u8; 32]);

impl ProxySecret {
    /// Generates a 256-bit cryptographically random secret.
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut secret)
            .expect("failed to obtain entropy from the OS");

        Self(secret)
    }

    pub fn from_raw_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_base64(encoded: &str) -> Result<Self, ProxySecretError> {
        let v = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| ProxySecretError::InvalidBase64)?;

        let arr: [u8; 32] = v
            .try_into()
            .map_err(|v: Vec<u8>| ProxySecretError::InvalidLength(v.len()))?;

        Ok(Self(arr))
    }

    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Mac, KeyInit};

    #[test]
    fn secret_round_trip_via_base64_yields_identical_hmac() {
        let original = ProxySecret::generate();

        let decoded = ProxySecret::from_base64(&original.to_base64()).unwrap();

        let data = b"canonical-request";

        let mut mac_a = HmacSha256::new_from_slice(original.as_bytes()).unwrap();
        mac_a.update(data);
        let tag_a = mac_a.finalize().into_bytes();

        let mut mac_b = HmacSha256::new_from_slice(decoded.as_bytes()).unwrap();
        mac_b.update(data);
        let tag_b = mac_b.finalize().into_bytes();

        assert_eq!(tag_a, tag_b);
    }
}
