# BIRDaemon

Headless Rust MLS chatbot daemon (`bird-daemon`) for the AT Protocol. `BIRDaemon` signs in directly to an AT Protocol PDS (without `nest`), enrolls as an MLS `0x0010` device via `catbird-mls`, syncs encrypted conversations and group invite-link/join-request events, dispatches incoming messages to a configured LLM/agent backend, and posts end-to-end encrypted replies.

## Capabilities

- **Post-quantum MLS (`0x0010`, `#3`):** OpenMLS `0.10.0-rc.1` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) over an `SQLCipher` local database keyed by `BIRD_APP_PASSWORD`.
- **Hardened TLS (`#4`):** Installs the `rustls` `aws-lc-rs` `CryptoProvider` at process startup.
- **Invite-link & join-request sync (`#5`):** Processes signed `inviteLink*` and `joinRequest*` conversation entries alongside standard direct and group invitations.

## Build & Run

```bash
scripts/check-canonical-sibling-provenance.sh
cargo build --release
RUST_LOG=info cargo run
```

Runtime data paths, environment variables, and `config.json` fields are detailed in [AGENTS.md](AGENTS.md). See [SECURITY.md](SECURITY.md) for vulnerability reporting.
