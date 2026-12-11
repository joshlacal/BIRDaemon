# BIRDaemon

Headless Rust MLS chatbot daemon (`bird-daemon`) for the AT Protocol. `BIRDaemon` signs in to its AT Protocol PDS directly with an app password, enrolls through a `nest` gateway for encrypted-chat authority, registers as an MLS `0x0010` device via `catbird-mls`, syncs encrypted conversations and group invite-link/join-request events, forwards incoming message text to the local agent bridge, and posts end-to-end encrypted replies.

## Capabilities

- **Post-quantum MLS (`0x0010`, `#3`):** OpenMLS `0.10.0-rc.1` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) with a SQLCipher-encrypted local MLS database and a separate key for each new account database.
- **Hardened TLS (`#4`):** Installs the `rustls` `aws-lc-rs` `CryptoProvider` at process startup.
- **Invite-link & join-request sync (`#5`):** Processes signed `inviteLink*` and `joinRequest*` conversation entries alongside standard direct and group invitations.

## Build and run

Run the chat loop on macOS with access to the system Keychain. The protected Nest session store is implemented on macOS. BIRDaemon also needs a Nest deployment for encrypted chat. Set `BIRD_NEST_BASE_URL` to the gateway's base URL (for example `https://api.catbird.blue`). Create the local configuration and start the reply bridge before running the daemon. See [Configure a profile](AGENTS.md#configure-a-profile).

On first start the daemon opens a browser for a one-time loopback enrollment with that gateway (`src/chat_authority.rs`); later starts restore it. Without `BIRD_NEST_BASE_URL`, the daemon initializes its MLS store and then exits before starting the chat loop.

```bash
scripts/check-canonical-sibling-provenance.sh
cargo build --locked --release
BIRD_NEST_BASE_URL=https://api.catbird.blue ./target/release/bird-daemon
```

Set `BIRD_DATA_DIR` to an isolated directory to run a separate daemon configuration. That directory contains the configuration, app-password file and local MLS state. The macOS Keychain still stores the Nest session for the account DID. Use a distinct account when qualifying a second profile.

To accept a group invitation, stop the running daemon and run `bird-daemon --accept-invitation <conversation-uuid>` against the same profile. Restart `bird-daemon` after it reports acceptance.

The daemon resumes accepted group Welcomes and checks joined-room history when reconnecting. Replies are queued with their incoming messages. If a process stops during delivery, the daemon retries the same signed reply and verifies its own encrypted entry. On an existing profile, rooms with a saved SDK cursor resume there. Rooms without one start at the first authenticated snapshot after upgrade.

See the [security policy](SECURITY.md) to report a vulnerability.
