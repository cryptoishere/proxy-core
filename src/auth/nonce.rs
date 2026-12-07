use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};

/// Generates a 128-bit random nonce.
/// For nonces — fast, thread-local generator
pub fn gen_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];

    rand::fill(&mut nonce);

    nonce
}

/// Generates a 128-bit random nonce encoded as URL-safe base64.
pub fn generate_nonce() -> String {
    let nonce = gen_nonce();

    URL_SAFE_NO_PAD.encode(nonce)
}
