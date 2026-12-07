//! Incoming request verification for the remote proxy.
//!
//! This module is the counterpart to `proxy_auth`:
//!
//! - `proxy_auth` is used by the Central Hub to **sign** outgoing requests.
//! - `proxy_verify` is used by the remote proxy to **verify** those
//!   requests before executing them.
//!
//! The pipeline is:
//!
//! ```text
//! request
//!    │
//!    ├── headers well-formed?
//!    ├── version supported?
//!    ├── address exists?
//!    ├── proxy revoked?
//!    ├── proxy expired?
//!    ├── timestamp fresh?
//!    ├── HMAC valid?              (see NOTE below on ordering)
//!    ├── nonce unused? (atomic claim)
//!    ├── scope check              (caller-supplied)
//!    └── execute
//! ```
//!
//! ## Why HMAC comes *before* the nonce check
//!
//! The naive order is "nonce unused? → HMAC valid?". That lets an
//! unauthenticated attacker flood the nonce store with garbage nonces
//! and cause legitimate requests to be rejected. HMAC verification is
//! cheap, so we do it first, and only touch the nonce store once the
//! request is known to be authentic.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::auth::identity::ProxySecret;
use crate::auth::signer::{
    verify_request_signature, ProxyAuthError,
    REQUEST_MAX_AGE_SECONDS, SIGNATURE_VERSION,
};
use crate::crypto::key_derivation::DerivedKeys;
use crate::crypto::tunnel::{CLIENT_TYPE, SYSTEM_TYPE};
use crate::support::blockchain::address::SthAddress;
use crate::support::time::unix_timestamp;

// ─────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────

/// Header names used on the wire. Header lookup must be
/// case-insensitive; callers should normalise names to lowercase
/// before passing them to [`IncomingAuth::extract`].
pub const HEADER_VERSION: &str = "x-proxy-version";
pub const HEADER_ADDRESS: &str = "x-proxy-address";
pub const HEADER_TIMESTAMP: &str = "x-proxy-timestamp";
pub const HEADER_NONCE: &str = "x-proxy-nonce";
pub const HEADER_SIGNATURE: &str = "x-proxy-signature";
pub const HEADER_SIGNATURE_TYPE: &str = "x-proxy-signature-type";

/// How long a nonce is remembered. Must be strictly greater than
/// `REQUEST_MAX_AGE_SECONDS`, otherwise an attacker could replay a
/// captured request after its nonce entry was already purged.
const NONCE_RETENTION: Duration =
    Duration::from_secs(REQUEST_MAX_AGE_SECONDS as u64 * 2);

/// Amortise nonce-store cleanup: purge every N insertions.
const NONCE_CLEANUP_INTERVAL: u64 = 4096;

/// Hard cap on the nonce store. Exceeding it triggers an immediate
/// purge regardless of `NONCE_CLEANUP_INTERVAL`.
const NONCE_STORE_MAX: usize = 100_000;

// ─────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// One of the required `X-Proxy-*` headers is missing.
    MissingHeader(&'static str),

    /// A header was present but could not be parsed (e.g. bad timestamp).
    MalformedHeader(&'static str),

    /// `X-Proxy-Version` is not one we know how to verify.
    UnsupportedVersion(String),

    /// `X-Proxy-Address` is not the address bound to this proxy.
    AddressMismatch,

    /// `X-Proxy-Address` is not the acceptable address.
    InvalidClientAddress,

    /// No account exists for the supplied `X-Proxy-Address`.
    ProxyUnknown,

    /// The account exists but has been revoked.
    ProxyRevoked,

    /// The account exists but has expired.
    ProxyExpired,

    /// Timestamp outside the allowed window (too old or too far in the future).
    RequestExpired { skew_seconds: u64 },

    /// Nonce was already used in a recent request.
    NonceReplayed,

    /// HMAC verification failed.
    InvalidSignature,
    InvalidSignatureType,

    /// Request is authentic but not authorised for the target scope.
    ScopeDenied,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingHeader(h) => write!(f, "missing header: {h}"),
            Self::MalformedHeader(h) => write!(f, "malformed header: {h}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported signature version: {v}")
            }
            Self::AddressMismatch => write!(f, "address mismatch"),
            Self::InvalidClientAddress => write!(f, "client address invalid"),
            Self::ProxyUnknown => write!(f, "proxy not registered"),
            Self::ProxyRevoked => write!(f, "proxy revoked"),
            Self::ProxyExpired => write!(f, "proxy expired"),
            Self::RequestExpired { skew_seconds } => {
                write!(f, "request expired (skew {skew_seconds}s)")
            }
            Self::NonceReplayed => write!(f, "nonce replayed"),
            Self::InvalidSignature => write!(f, "invalid signature"),
            Self::InvalidSignatureType => write!(f, "invalid signature type"),
            Self::ScopeDenied => write!(f, "scope denied"),
        }
    }
}

impl std::error::Error for VerifyError {}

// ─────────────────────────────────────────────────────────────────────
// Header extraction
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct IncomingAuth {
    pub version: String,
    pub address: String,
    pub timestamp: i64,
    pub nonce: String,
    pub signature: String,
    pub sig_type: u8,
}

impl IncomingAuth {
    /// Extract from an HTTP header accessor.
    ///
    /// The closure receives a **lowercase** header name and returns the
    /// value, if present. Example on top of an already-parsed header map:
    ///
    /// ```ignore
    /// let auth = IncomingAuth::extract(|name| {
    ///     headers.get(name).map(|v| v.to_string())
    /// })?;
    /// ```
    pub fn extract<F>(get: F) -> Result<Self, VerifyError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let version = get(HEADER_VERSION)
            .ok_or(VerifyError::MissingHeader(HEADER_VERSION))?;

        let address = get(HEADER_ADDRESS)
            .ok_or(VerifyError::MissingHeader(HEADER_ADDRESS))?;

        let timestamp_str = get(HEADER_TIMESTAMP)
            .ok_or(VerifyError::MissingHeader(HEADER_TIMESTAMP))?;

        let nonce = get(HEADER_NONCE)
            .ok_or(VerifyError::MissingHeader(HEADER_NONCE))?;

        let signature = get(HEADER_SIGNATURE)
            .ok_or(VerifyError::MissingHeader(HEADER_SIGNATURE))?;

        let timestamp: i64 = timestamp_str
            .parse()
            .map_err(|_| VerifyError::MalformedHeader(HEADER_TIMESTAMP))?;

        let sig_type_str = get(HEADER_SIGNATURE_TYPE)
            .ok_or(VerifyError::MissingHeader(HEADER_SIGNATURE_TYPE))?;

        let sig_type: u8 = sig_type_str
            .parse()
            .map_err(|_| VerifyError::MalformedHeader(HEADER_SIGNATURE_TYPE))?;

        Ok(Self {
            version,
            address,
            timestamp,
            nonce,
            signature,
            sig_type,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────
// Account model
// ─────────────────────────────────────────────────────────────────────

/// Snapshot of a proxy account as seen by the verifier.
#[derive(Clone)]
pub struct ProxyAccount {
    /// Address this account is bound to. Must equal `auth.address`.
    pub address: String,

    /// Shared HMAC secret produced during registration.
    pub derived_keys: DerivedKeys,

    /// Absolute expiry as a Unix timestamp. `None` means no expiry.
    pub expires_at: Option<i64>,

    /// Whether the account has been revoked by an operator.
    pub revoked: bool,
}

/// A source of proxy accounts.
///
/// The verifier calls `lookup` on every request. Implementations should
/// be fast — an in-memory cache backed by `sled` is the intended pattern
/// given your existing persistence layer.
pub trait ProxyAccountSource: Send + Sync {
    fn lookup(&self, client_address_hash: Option<SthAddress>) -> Option<ProxyAccount>;
}

// ─────────────────────────────────────────────────────────────────────
// Verified request handle
// ─────────────────────────────────────────────────────────────────────

/// Returned on success. Carries just enough information for the caller
/// to make authorisation decisions and to log the request.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedRequest {
    pub address: String,
    pub timestamp: i64,
    pub nonce: String,
    pub peer_type: u8,
}

// ─────────────────────────────────────────────────────────────────────
// Verifier
// ─────────────────────────────────────────────────────────────────────

pub struct ProxyAuthVerifier {
    nonces: Mutex<NonceStore>,
}

struct NonceStore {
    seen: HashMap<String, Instant>,
    insertions: u64,
}

impl ProxyAuthVerifier {
    pub fn new() -> Self {
        Self {
            nonces: Mutex::new(NonceStore {
                seen: HashMap::new(),
                insertions: 0,
            }),
        }
    }

    /// Full pipeline driven by a [`ProxyAccountSource`].
    ///
    /// Accepts `?Sized` sources so callers can pass `&dyn ProxyAccountSource`
    /// (e.g. an `Arc<dyn ProxyAccountSource>` dereferenced to a trait object).
    pub fn verify<S: ProxyAccountSource + ?Sized>(
        &self,
        source: &S,
        auth: &IncomingAuth,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<VerifiedRequest, VerifyError> {
        // 1. Version.
        if auth.version != SIGNATURE_VERSION {
            return Err(VerifyError::UnsupportedVersion(auth.version.clone()));
        }

        let (peer_type, client_address_hash) = match auth.sig_type {
            SYSTEM_TYPE => (SYSTEM_TYPE, None),
            CLIENT_TYPE => (CLIENT_TYPE, Some(SthAddress::from_str(&auth.address).map_err(|_| VerifyError::InvalidClientAddress)?)),
            _ => return Err(VerifyError::InvalidSignatureType),
        };

        // 2. Address exists?
        let account = source
            .lookup(client_address_hash)
            .ok_or(VerifyError::ProxyUnknown)?;

        self.verify_with_account(auth, &account, method, path, body, peer_type)
    }

    /// Same pipeline as [`Self::verify`], but with the account already
    /// resolved. Use this if your caller has its own account store and
    /// wants to control the lookup step.
    pub fn verify_with_account(
        &self,
        auth: &IncomingAuth,
        account: &ProxyAccount,
        method: &str,
        path: &str,
        body: &[u8],
        peer_type: u8,
    ) -> Result<VerifiedRequest, VerifyError> {
        // 1. Address match: the header must match the account on SYSTEM_TYPE, with CLIENT_TYPE client address expected.
        if auth.sig_type == SYSTEM_TYPE && auth.address != account.address {
            return Err(VerifyError::AddressMismatch);
        }

        // 2. Revoked?
        if account.revoked {
            return Err(VerifyError::ProxyRevoked);
        }

        // 3. Expired?
        if let Some(exp) = account.expires_at {
            if unix_timestamp() >= exp {
                return Err(VerifyError::ProxyExpired);
            }
        }

        // 4. Timestamp fresh?
        //
        // `verify_request_signature` performs this same check again as a
        // safety net; doing it here gives a cleaner error and avoids
        // computing the HMAC for obviously stale requests.
        let skew = unix_timestamp().abs_diff(auth.timestamp);
        if skew > REQUEST_MAX_AGE_SECONDS as u64 {
            return Err(VerifyError::RequestExpired {
                skew_seconds: skew,
            });
        }

        // 5. HMAC. Must come before the nonce store is touched.
        verify_request_signature(
            &ProxySecret::from_raw_bytes(account.derived_keys.tunnel_auth),
            &auth.address,
            auth.timestamp,
            &auth.nonce,
            method,
            path,
            body,
            &auth.signature,
        )
        .map_err(|e| match e {
            ProxyAuthError::Expired => VerifyError::RequestExpired {
                skew_seconds: skew,
            },
            ProxyAuthError::InvalidSignature => VerifyError::InvalidSignature,
        })?;

        // 6. Nonce replay. Atomic check-and-insert.
        self.claim_nonce(&auth.nonce)?;

        Ok(VerifiedRequest {
            address: auth.address.clone(),
            timestamp: auth.timestamp,
            nonce: auth.nonce.clone(),
            peer_type,
        })
    }

    /// Atomically check that `nonce` is unused and mark it as used.
    ///
    /// Returns `Err(NonceReplayed)` if the nonce has been seen within the
    /// retention window.
    fn claim_nonce(&self, nonce: &str) -> Result<(), VerifyError> {
        let mut store = self
            .nonces
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        if store.seen.contains_key(nonce) {
            return Err(VerifyError::NonceReplayed);
        }

        store.seen.insert(nonce.to_string(), Instant::now());
        store.insertions = store.insertions.wrapping_add(1);

        let should_cleanup = store.insertions % NONCE_CLEANUP_INTERVAL == 0
            || store.seen.len() > NONCE_STORE_MAX;

        if should_cleanup {
            let cutoff = Instant::now()
                .checked_sub(NONCE_RETENTION)
                .unwrap_or_else(Instant::now);

            store.seen.retain(|_, seen_at| *seen_at >= cutoff);
        }

        Ok(())
    }

    /// Forget all recorded nonces. Test-only.
    #[cfg(test)]
    pub fn clear_nonces(&self) {
        let mut store = self
            .nonces
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        store.seen.clear();
        store.insertions = 0;
    }
}

impl Default for ProxyAuthVerifier {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────
// Scope
// ─────────────────────────────────────────────────────────────────────

/// A scope policy decides whether an already-authenticated request is
/// allowed to reach a particular `method` + `path`.
///
/// Return `Ok(())` to allow, `Err(VerifyError::ScopeDenied)` to deny.
pub trait ScopePolicy: Send + Sync {
    fn allow(
        &self,
        request: &VerifiedRequest,
        method: &str,
        path: &str,
    ) -> Result<(), VerifyError>;
}

/// Permissive default: allow everything.
pub struct AllowAll;

impl ScopePolicy for AllowAll {
    fn allow(
        &self,
        _request: &VerifiedRequest,
        _method: &str,
        _path: &str,
    ) -> Result<(), VerifyError> {
        Ok(())
    }
}

/// Prefix-based policy: the request path must start with one of the
/// configured prefixes.
pub struct PathPrefixScope {
    prefixes: Vec<String>,
}

impl PathPrefixScope {
    pub fn new<I, S>(prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            prefixes: prefixes.into_iter().map(Into::into).collect(),
        }
    }
}

impl ScopePolicy for PathPrefixScope {
    fn allow(
        &self,
        _request: &VerifiedRequest,
        _method: &str,
        path: &str,
    ) -> Result<(), VerifyError> {
        if self.prefixes.iter().any(|p| path.starts_with(p.as_str())) {
            Ok(())
        } else {
            Err(VerifyError::ScopeDenied)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::nonce::generate_nonce;
    use crate::auth::signer::{
        sign_request,
    };
    use crate::crypto::tunnel::SYSTEM_TYPE;

    struct StaticSource {
        account: Option<ProxyAccount>,
    }

    impl ProxyAccountSource for StaticSource {
        #[allow(unused_variables)]
        fn lookup<'h>(&self, client_address_hash: Option<SthAddress>) -> Option<ProxyAccount> {
            self.account
                .as_ref()
                .cloned()
        }
    }

    fn account(address: &str, secret: ProxySecret) -> ProxyAccount {
        ProxyAccount {
            address: address.to_string(),
            derived_keys: DerivedKeys::derive_system(secret.as_bytes()),
            expires_at: None,
            revoked: false,
        }
    }

    fn make_auth(
        address: &str,
        secret: &ProxySecret,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> IncomingAuth {
        // Sign with the same key the verifier will use: the tunnel_auth
        // derived from the registration secret, NOT the raw secret.
        let derived = DerivedKeys::derive_system(secret.as_bytes());
        let signing_secret = ProxySecret::from_raw_bytes(derived.tunnel_auth);

        let timestamp = unix_timestamp();
        let nonce = generate_nonce();
        let signature =
            sign_request(&signing_secret, address, timestamp, &nonce, method, path, body);
        let sig_type = SYSTEM_TYPE;

        IncomingAuth {
            version: SIGNATURE_VERSION.to_string(),
            address: address.to_string(),
            timestamp,
            nonce,
            signature,
            sig_type,
        }
    }

    #[test]
    fn happy_path() {
        let secret = ProxySecret::generate();
        let source = StaticSource {
            account: Some(account("abc", secret.clone())),
        };
        let verifier = ProxyAuthVerifier::new();

        let auth = make_auth("abc", &secret, "POST", "/internal/proxy/request", b"{}");

        let result = verifier
            .verify(&source, &auth, "POST", "/internal/proxy/request", b"{}");

        assert!(result.is_ok());
    }

    #[test]
    fn rejects_replayed_nonce() {
        let secret = ProxySecret::generate();
        let source = StaticSource {
            account: Some(account("abc", secret.clone())),
        };
        let verifier = ProxyAuthVerifier::new();

        let auth = make_auth("abc", &secret, "GET", "/x", b"");

        assert!(verifier.verify(&source, &auth, "GET", "/x", b"").is_ok());
        assert_eq!(
            verifier.verify(&source, &auth, "GET", "/x", b""),
            Err(VerifyError::NonceReplayed)
        );
    }

    #[test]
    fn rejects_unknown_address() {
        let secret = ProxySecret::generate();
        let source = StaticSource { account: None };
        let verifier = ProxyAuthVerifier::new();

        let auth = make_auth("unknown", &secret, "GET", "/x", b"");
        assert_eq!(
            verifier.verify(&source, &auth, "GET", "/x", b""),
            Err(VerifyError::ProxyUnknown)
        );
    }

    #[test]
    fn rejects_revoked() {
        let secret = ProxySecret::generate();
        let mut acct = account("abc", secret.clone());
        acct.revoked = true;

        let source = StaticSource { account: Some(acct) };
        let verifier = ProxyAuthVerifier::new();

        let auth = make_auth("abc", &secret, "GET", "/x", b"");
        assert_eq!(
            verifier.verify(&source, &auth, "GET", "/x", b""),
            Err(VerifyError::ProxyRevoked)
        );
    }

    #[test]
    fn rejects_tampered_body() {
        let secret = ProxySecret::generate();
        let source = StaticSource {
            account: Some(account("abc", secret.clone())),
        };
        let verifier = ProxyAuthVerifier::new();

        let auth = make_auth("abc", &secret, "POST", "/x", b"original");

        assert_eq!(
            verifier.verify(&source, &auth, "POST", "/x", b"tampered"),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn scope_prefix_allows_and_denies() {
        let scope = PathPrefixScope::new(["/internal/proxy/"]);
        let request = VerifiedRequest {
            address: "abc".into(),
            timestamp: 0,
            nonce: "n".into(),
            peer_type: SYSTEM_TYPE,
        };

        assert!(scope
            .allow(&request, "POST", "/internal/proxy/request")
            .is_ok());

        assert_eq!(
            scope.allow(&request, "POST", "/admin/delete"),
            Err(VerifyError::ScopeDenied)
        );
    }
}
