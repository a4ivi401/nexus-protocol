# nexus-protocol

Wire protocol (NXP) shared by [nexus-remote-client](https://github.com/a4ivi401/nexus-remote-client) and [nexus-remote-server](https://github.com/a4ivi401/nexus-remote-server).

- Specification: [PROTOCOL.md](PROTOCOL.md)
- Crate: `nexus-proto` (`#![forbid(unsafe_code)]`)

```toml
nexus-proto = { git = "https://github.com/a4ivi401/nexus-protocol", tag = "v0.3.3", features = ["tokio"] }
```

```bash
cargo test --all-features
cargo +nightly fuzz run decode   # requires cargo-fuzz
```

License: MIT OR Apache-2.0
