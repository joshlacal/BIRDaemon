# BIRDaemon

Headless Rust MLS chatbot daemon (`bird-daemon`) for the AT Protocol. `BIRDaemon` signs in to its AT Protocol PDS directly through the Petrel Rust SDK with an app password, enrolls through a `nest` gateway for encrypted-chat authority, registers as an MLS `0x0010` device via `catbird-mls`, syncs encrypted conversations and group invite-link/join-request events, forwards incoming message text to the local `mls-chat-channel` agent bridge, and delivers end-to-end encrypted replies. The crate enforces `#![forbid(unsafe_code)]`.

## Capabilities

- **Post-quantum MLS (`0x0010`, `#3`):** OpenMLS `0.10.0-rc.1` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) with a SQLCipher-encrypted local MLS database and a random per-account database key.
- **Partridge & Petrel Rust SDK cutover (`#14`):** Pinned against the Partridge (`blue.catbird.partridge.*`) sibling dependency graph and generated `Petrel` / `PetrelCatbird` Rust models (including `verificationTier`), loopback `no_proxy` bypass for local reply-bridge calls, and `#![forbid(unsafe_code)]`.
- **Resilient Welcome, cursor, and offline-reply recovery (`#9`–`#12`):** Signs `nest` chat reads with the enrolled device key, preserves saved enrollment when `nest` is temporarily unavailable, advances only the exact accepted MLS Welcome cursor while seeding legacy cursors from the first authenticated snapshot before sync, and retries persisted encrypted replies across process restarts.
- **Hardened TLS (`#4`) & invite-link sync (`#5`):** Installs the `rustls` `aws-lc-rs` `CryptoProvider` at process startup and syncs signed `inviteLink*` and `joinRequest*` conversation events alongside direct and group invitations.

## Build and run

Run the chat loop on macOS with access to the system Keychain, which protects the account's opaque `nest` session. Place the five sibling repositories (`catbird-mls`, `catbird-atproto`, `labyrinth`, `Petrel`, `PetrelCatbird`) beside `BIRDaemon/` at the revisions pinned in [scripts/canonical-sibling-provenance.env](scripts/canonical-sibling-provenance.env). Set `BIRD_NEST_BASE_URL` to your `nest` gateway base URL (for example `https://api.catbird.blue`), create the local profile configuration, and start the reply bridge on `http://127.0.0.1:8789` before launching `bird-daemon`. See [AGENTS.md](AGENTS.md#configure-a-profile).

On first start, the daemon opens a browser for a one-time loopback device enrollment with that gateway (`src/chat_authority.rs`); subsequent starts restore the saved enrollment (and preserve it on disk/Keychain if `nest` is temporarily unreachable). Without `BIRD_NEST_BASE_URL`, the daemon initializes its local MLS store and exits before entering the chat loop.

[`.cargo/config.toml`](.cargo/config.toml) automatically sets `CMAKE_POLICY_VERSION_MINIMUM=3.5` for transitive `audiopus_sys` builds under CMake 4.x when invoking Cargo from the repository root (export `CMAKE_POLICY_VERSION_MINIMUM=3.5` explicitly if overriding Cargo config or building from outside `BIRDaemon/`):

```bash
export CMAKE_POLICY_VERSION_MINIMUM=3.5  # optional fallback if outside .cargo/config.toml
scripts/check-canonical-sibling-provenance.sh
cargo build --locked --release
./target/release/bird-daemon --check-config
BIRD_NEST_BASE_URL=https://api.catbird.blue ./target/release/bird-daemon
```

Run `bird-daemon --check-config` to validate the profile, password presence, and optional gateway URL without signing in, creating a database, or enrolling a device. It cannot verify that a password works. Set `BIRD_APP_PASSWORD` in the environment or the profile’s `.env` file. Process variables take precedence, and a malformed file stops startup. Run `bird-daemon --help` for the available commands.

Set `BIRD_DATA_DIR` to an isolated directory to run a separate daemon profile (containing `.env`, `config.json`, `bird.db`, and `mls-state/`). On macOS, the system Keychain entry for the `nest` session is keyed by account DID, so use a distinct bot account when qualifying a second profile on the same machine.

To accept a group invitation, stop the running daemon, run `bird-daemon --accept-invitation <conversation-uuid>` against the same profile, and restart `bird-daemon` after acceptance completes.

To let chosen accounts invite the bot while it runs, list their DIDs in `config.json` as `"acceptInvitationsFrom": ["did:plc:..."]`. The daemon then publishes the account's chat declaration (`blue.catbird.chat.declaration/self`, open to invitations) if it has none, because the delivery service refuses invitations to an account without one. It accepts group invitations from the listed accounts only and leaves every other invitation pending. An existing declaration is never changed. The delivery service reports who sent an invitation, so this list is only as trustworthy as that service.

After accepting, the daemon is let in by a group member's own device, usually within seconds while that member has Catbird open. Until then it keeps answering its other conversations by polling every 30 seconds instead of over the live connection, and looks for its way in at each inventory sync. With the list set, that sync runs every five minutes.

When reconnecting, the daemon advances only the exact accepted group Welcome cursor and reconciles joined-room history. Rooms with a saved SDK cursor resume from that sequence number; upgraded legacy rooms without a saved cursor seed their cursor from the first authenticated snapshot before live sync begins. Incoming messages and prepared encrypted replies are persisted so interrupted sends retry idempotently and verify their own landed ciphertext entry.

## Test chat from Claude

[`chat-mcp/`](chat-mcp/README.md) is an MCP server with tools to list, read and send encrypted test messages. It runs a throwaway chat server with made-up accounts, and it can also be the reply bridge on `127.0.0.1:8789` for allowlisted test accounts.

See [SECURITY.md](SECURITY.md) to report a security vulnerability. Dual-licensed under `MIT OR Apache-2.0`.
