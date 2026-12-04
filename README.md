# BIRDaemon

Headless Rust MLS chatbot daemon (`bird-daemon`) for the AT Protocol. `BIRDaemon` signs in to its AT Protocol PDS directly with an app password, enrolls through a `nest` gateway for encrypted-chat authority, registers as an MLS `0x0010` device via `catbird-mls`, syncs encrypted conversations and group invite-link/join-request events, dispatches incoming messages to a configured LLM/agent backend, and posts end-to-end encrypted replies.

## Capabilities

- **Post-quantum MLS (`0x0010`, `#3`):** OpenMLS `0.10.0-rc.1` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) over an `SQLCipher` local database keyed by `BIRD_APP_PASSWORD`.
- **Hardened TLS (`#4`):** Installs the `rustls` `aws-lc-rs` `CryptoProvider` at process startup.
- **Invite-link & join-request sync (`#5`):** Processes signed `inviteLink*` and `joinRequest*` conversation entries alongside standard direct and group invitations.

## Build & Run

`BIRDaemon` needs a `nest` deployment for encrypted chat. Set `BIRD_NEST_BASE_URL` to the gateway's base URL (for example `https://api.catbird.blue`). On first start the daemon opens a browser for a one-time loopback enrollment with that gateway (`src/chat_authority.rs`); later starts restore it. Without `BIRD_NEST_BASE_URL`, the daemon initializes its MLS store and then exits before starting the chat loop.

```bash
scripts/check-canonical-sibling-provenance.sh
cargo build --release
BIRD_NEST_BASE_URL=https://api.catbird.blue RUST_LOG=info cargo run
```

Runtime data paths, environment variables, and `config.json` fields are detailed in [AGENTS.md](AGENTS.md). See [SECURITY.md](SECURITY.md) for vulnerability reporting.

Set `BIRD_DATA_DIR` to an isolated directory to run a separate daemon configuration. That directory contains the configuration, app-password file and local MLS state. The macOS Keychain still stores the Nest session for the account DID. Use a distinct account when qualifying a second profile.

To accept a group invitation, stop the running daemon and run `bird-daemon --accept-invitation <conversation-uuid>` against the same profile. Restart `bird-daemon` after it reports acceptance.

The daemon resumes accepted group Welcomes and checks joined-room history when reconnecting. Replies are queued with their incoming messages. If a process stops during delivery, the daemon retries the same signed reply and verifies its own encrypted entry. On an existing profile, rooms with a saved SDK cursor resume there. Rooms without one start at the first authenticated snapshot after upgrade.
