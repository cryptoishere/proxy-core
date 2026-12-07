use hkdf::Hkdf;
use sha2::Sha256;

const INFO_HTTP_AUTH: &[u8] = b"proxy-v1/http-auth";
const INFO_TUNNEL_AUTH: &[u8] = b"proxy-v1/tunnel-auth";
const INFO_TUNNEL_KDF: &[u8] = b"proxy-v1/tunnel-kdf";

/// Independent cryptographic keys derived from ProxySecret.
#[derive(Clone)]
pub struct DerivedKeys {
    pub http_auth: [u8; 32],
    pub tunnel_auth: [u8; 32],
    pub tunnel_kdf: [u8; 32],
}

impl DerivedKeys {
    pub fn derive_system(master_secret: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(None, master_secret);

        let mut http_auth = [0u8; 32];
        let mut tunnel_auth = [0u8; 32];
        let mut tunnel_kdf = [0u8; 32];

        hk.expand(INFO_HTTP_AUTH, &mut http_auth)
            .expect("valid HKDF output length");

        hk.expand(INFO_TUNNEL_AUTH, &mut tunnel_auth)
            .expect("valid HKDF output length");

        hk.expand(INFO_TUNNEL_KDF, &mut tunnel_kdf)
            .expect("valid HKDF output length");

        Self {
            http_auth,
            tunnel_auth,
            tunnel_kdf,
        }
    }

    pub fn derive_client(master_secret: &[u8; 32], address_hash: &[u8; 20]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(address_hash), master_secret);

        let mut http_auth = [0u8; 32];
        let mut tunnel_auth = [0u8; 32];
        let mut tunnel_kdf = [0u8; 32];

        hk.expand(INFO_HTTP_AUTH, &mut http_auth)
            .expect("valid HKDF output length");

        hk.expand(INFO_TUNNEL_AUTH, &mut tunnel_auth)
            .expect("valid HKDF output length");

        hk.expand(INFO_TUNNEL_KDF, &mut tunnel_kdf)
            .expect("valid HKDF output length");

        Self {
            http_auth,
            tunnel_auth,
            tunnel_kdf,
        }
    }
}
