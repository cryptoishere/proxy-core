use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone)]
pub struct Socks5AuthConfig {
    pub required: bool,
    pub users: Arc<HashMap<String, String>>,
}

impl Socks5AuthConfig {
    pub fn from_env() -> Self {
        let required = std::env::var("SOCKS5_AUTH_REQUIRED")
            .ok()
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false);

        let users = parse_users_from_env();

        if required && users.is_empty() {
            tracing::warn!(
                "WARNING: SOCKS5_AUTH_REQUIRED=true but SOCKS5_USERS is not configured; \
                 all username/password authentication attempts will fail."
            );
        }

        Self {
            required,
            users: Arc::new(users),
        }
    }

    pub fn authenticate(&self, username: &str, password: &str) -> bool {
        self.users
            .get(username)
            .map(|expected| constant_time_eq(expected.as_bytes(), password.as_bytes()))
            .unwrap_or(false)
    }
}

fn parse_users_from_env() -> HashMap<String, String> {
    let mut users = HashMap::new();

    let value = match std::env::var("SOCKS5_USERS") {
        Ok(value) => value,
        Err(_) => return users,
    };

    for entry in value.split(',') {
        let entry = entry.trim();

        if entry.is_empty() {
            continue;
        }

        let Some((username, password)) = entry.split_once(':') else {
            tracing::warn!(
                "WARNING: ignoring malformed SOCKS5_USERS entry; expected username:password"
            );
            continue;
        };

        let username = username.trim();

        if username.is_empty() {
            tracing::warn!("WARNING: ignoring SOCKS5_USERS entry with empty username");
            continue;
        }

        users.insert(username.to_string(), password.to_string());
    }

    users
}

/// Constant-time byte comparison for credential values.
///
/// This does not make the entire authentication exchange timing-independent,
/// but avoids an obvious early-exit comparison once both values are available.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();

    let max_len = a.len().max(b.len());

    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);

        diff |= (x ^ y) as usize;
    }

    diff == 0
}
