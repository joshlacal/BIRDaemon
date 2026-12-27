# BIRDaemon maintainer guide

`BIRDaemon` runs a headless end-to-end encrypted MLS (`0x0010` `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` on OpenMLS `0.10.0-rc.1`) chatbot as the Rust binary `bird-daemon`. It authenticates to the bot account's AT Protocol personal data server (PDS) through the Petrel Rust SDK (`petrel`, `petrel-core`, `petrel-catbird`), enrolls an encrypted-chat device through the `nest` gateway, and relays decrypted incoming messages to the local `mls-chat-channel` HTTP bridge for replies. The crate enforces `#![forbid(unsafe_code)]` in [src/main.rs](src/main.rs).

## Build and check

Place the five sibling repositories (`catbird-mls`, `catbird-atproto`, `labyrinth`, `Petrel`, `PetrelCatbird`) alongside `BIRDaemon/` at the Partridge-cutover (`blue.catbird.partridge.*`) revisions recorded in [scripts/canonical-sibling-provenance.env](scripts/canonical-sibling-provenance.env). [scripts/check-canonical-sibling-provenance.sh](scripts/check-canonical-sibling-provenance.sh) validates the locked `Cargo.lock` dependency graph and sibling working trees.

`BIRDaemon` transitively builds `audiopus_sys` via `catbird_mls` (`features = ["legacy-orchestrator"]`). [`.cargo/config.toml`](.cargo/config.toml) sets `CMAKE_POLICY_VERSION_MINIMUM = "3.5"` so CMake 4.x builds succeed from the repository root; export `CMAKE_POLICY_VERSION_MINIMUM=3.5` in your shell if invoking Cargo from another working directory. On the shared development machine, lease the `cargo` slot via `ctl`:

```sh
export CMAKE_POLICY_VERSION_MINIMUM=3.5
scripts/check-canonical-sibling-provenance.sh

ctl run --slot cargo -- cargo build --release --locked
ctl run --slot cargo -- cargo test --locked
ctl run --slot cargo -- cargo fmt --check
ctl run --slot cargo -- cargo clippy --locked --all-targets
```

Use the scoped imperative commit prefix `BIRDaemon: <summary>` and use `jj` as the sole VCS writer.

## Configure a profile

The default profile directory is `~/Library/Application Support/BirdDaemon`. Override it with `BIRD_DATA_DIR` before launch. Supply these settings, then run `bird-daemon --check-config` for an offline check of the profile and gateway URL.

- In the process environment or a profile `.env` file, set `BIRD_APP_PASSWORD` to the bot account's AT Protocol app password (required at startup).
- `config.json`: include every field below (replacing `handle` with the bot's AT Protocol handle; `llm*`, `systemPrompt`, and policy fields remain required by the config deserializer even when `llmBackend` is `"bridge"`):

```json
{
  "handle": "bot.example.com",
  "llmBackend": "bridge",
  "llmBaseURL": "",
  "llmApiKey": "",
  "llmModel": "",
  "systemPrompt": "",
  "acceptChatRequests": false,
  "replyToAllMessages": false,
  "maxReplyCharacters": 1000
}
```

Two more fields are optional:

- `acceptInvitationsFrom`: account DIDs whose group invitations the running daemon accepts ([src/invitations.rs](src/invitations.rs)). Leave it out to accept none. When it is set, startup also publishes the account's `blue.catbird.chat.declaration/self` record if there is none; the delivery service refuses invitations to an account without one.
- `chatDeliveryService`: the service DID named in that declaration. It defaults to `did:web:chat.catbird.blue`.

Start the reply bridge on `http://127.0.0.1:8789` and set `BIRD_NEST_BASE_URL` (for example `https://api.catbird.blue`) to enable the live chat loop. Without `BIRD_NEST_BASE_URL`, `bird-daemon` initializes local SQLCipher MLS state and exits cleanly. Override the default `info` tracing filter with `RUST_LOG`. See [README.md](README.md#build-and-run) for invitation acceptance commands.

## Follow a message through the daemon

1. **[Startup](src/main.rs) & [TLS](src/tls.rs):** Installs the `rustls` `aws-lc-rs` `CryptoProvider`, opens Petrel's app-password PDS session ([src/pds_session.rs](src/pds_session.rs)), initializes SQLCipher storage, and establishes or restores the `nest` device session ([src/chat_authority.rs](src/chat_authority.rs)). During device enrollment, pending request material is persisted before submission; transient `nest` outages preserve saved enrollment rather than wiping admitted credentials. Once admitted, the daemon signs `nest` chat reads with the enrolled device key ([src/xrpc_client.rs](src/xrpc_client.rs)), publishes its device record (including `verificationTier` compatibility in generated `petrel-catbird` DTOs), and replenishes signed key packages.
2. **[Subscription, Welcome cursor, and legacy cursor seeding](src/websocket.rs):** Polls instead of subscribing while an accepted room has not let this device in, because the SDK's subscription sync fails until it holds every room's group. Then resumes accepted invitations and reconciles joined-room history against authenticated inventory (including signed `inviteLink*` and `joinRequest*` union variants). Group admission is strictly MLS Welcome-based (no unsolicited External Commits). Before live sync runs, upgraded rooms without a saved SDK cursor are seeded from the first authenticated snapshot so historical pre-upgrade traffic is not replayed, and Welcome processing advances the cursor only for the exact accepted Welcome (`#11`), isolating delayed or unrelated Welcomes.
3. **[Event loop](src/bot.rs):** Processes queued replies on live WebSocket delivery events, a 10-second retry tick, and a 125-second inventory reconciliation timer (300 seconds when `acceptInvitationsFrom` is set, because accepting and joining spend part of the delivery service's budget of eight inventory reads per 15 minutes). Before transmitting a reply, it verifies that the triggering message still belongs to the active room generation and enrolled device.
4. **[BridgeClient](src/bridge_client.rs) & [reply tracking](src/replies.rs):** Posts decrypted text to `http://127.0.0.1:8789/message` and long-polls `/reply/{conversation_id}` for up to five minutes, applying explicit loopback `no_proxy` rules so host proxy environment variables never hijack `127.0.0.1` / `localhost` bridge traffic (`#14`). Both the bridge plaintext response and prepared MLS ciphertext are persisted in `bird.db` so interrupted sends resume idempotently across restarts.

## Local storage

- `bird.db`: SQLite database for application state, cursors, and durable reply queues ([src/storage.rs](src/storage.rs), [src/storage/replies.rs](src/storage/replies.rs)).
- `mls-state/<sanitized-did>.db` + `.key`: SQLCipher-encrypted OpenMLS `0.10.0-rc.1` (`0x0010`) state. Fresh databases generate a random key stored in the adjacent `.key` file; pre-existing databases without a `.key` file fall back to the app password for backward compatibility. Back up `.db` and `.key` together.
- `keychain.json` & `credentials.json`: Local MLS credential and signing metadata; on macOS, the opaque `nest` gateway session is stored in the system Keychain scoped to the account DID.

## Shared contracts

`BIRDaemon` implements `catbird_mls`'s `legacy-orchestrator` API, storage, credentials, and keychain traits while pinning the unified Partridge (`blue.catbird.partridge.*`) sibling commits in `scripts/canonical-sibling-provenance.env`. Keep enrollment, exact-Welcome cursor advancement, legacy cursor seeding, and offline-reply tests ([src/canonical_runtime_tests.rs](src/canonical_runtime_tests.rs)) green whenever bumping `catbird-mls`, `Petrel`, or `PetrelCatbird`. Legacy endpoints that request raw reserved key packages or reconcile deprecated hash lists intentionally return explicit errors in favor of signed key-package replenishment.
