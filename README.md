# proxy-core

Shared foundational library for the `proxy-iroh` ecosystem.

`proxy-core` provides reusable authentication, cryptographic, protocol-framing, and support utilities used by both client and server implementations. It keeps common functionality in one place to ensure consistent behaviour across the proxy ecosystem.

## Usage

Add `proxy-core` as a workspace dependency:

```toml
[dependencies]
proxy-core = { path = "../proxy-core" }
```

The library is exposed under the crate name `proxy_core`:

```rust
use proxy_core::{auth, crypto, support, tunnel_v2};
```

## License

Licensed under the [MIT License](../LICENSE).
