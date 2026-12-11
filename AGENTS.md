# BIRDaemon maintainer guide

BIRDaemon runs an encrypted chat bot as the Rust binary `bird-daemon`. It signs in to the account’s personal data server (PDS) through Petrel and enrolls a device through the Nest gateway. It forwards incoming message text to the local `mls-chat-channel` bridge for a reply.

## Build and check

From the repository root, place the five sibling repositories at the revisions in [the provenance manifest](scripts/canonical-sibling-provenance.env). The checker resolves the locked Cargo graph and checks the sibling trees. Cargo applies the CMake 4 compatibility setting for `audiopus_sys` from [.cargo/config.toml](.cargo/config.toml).

```sh
scripts/check-canonical-sibling-provenance.sh
cargo build --release --locked
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets
```

Use the workspace’s Cargo slot for builds and tests on the shared development machine. Use the imperative commit prefix `BIRDaemon:`.

## Configure a profile

The default data directory is `~/Library/Application Support/BirdDaemon`. Set `BIRD_DATA_DIR` in the process environment before launch to choose another directory. Create both files below in that directory.

- In `.env`, set `BIRD_APP_PASSWORD` to the bot account’s app password. The loader requires the file.
- In `config.json`, provide every field shown below. Replace the example handle with your bot’s handle. The current bridge path uses its own agent configuration. The model, prompt and reply-policy fields remain required by the configuration reader.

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

Start the bridge on `http://127.0.0.1:8789`. Set `BIRD_NEST_BASE_URL` to your Nest gateway to enable the chat loop. Without the gateway URL the daemon initializes local MLS state and exits. Set `RUST_LOG` to change the default `info` log filter. See [run and invitation commands](README.md#build-and-run).

## Follow a message through the daemon

1. [Startup](src/main.rs) opens Petrel’s app-password session, initializes the local store, then establishes or restores a Nest session. When enrolling a device, it persists the pending request before submission. It checks the admitted device identity, publishes its public device record and replenishes key packages.
2. [Subscription and catch-up](src/websocket.rs) resume accepted invitations and reconcile joined-room history with the authenticated inventory. An MLS Welcome is the artifact that admits this device to a group. The invitation path can wait for the owner to publish it. The generic legacy `MLSAPIClient::get_welcome` path still returns an error after caching it. An acknowledgement requires a durable join.
3. [The event loop](src/bot.rs) checks queued replies on delivery events and a ten-second retry timer. It checks inventory every 125 seconds. Before sending, it checks that the queued incoming message still belongs to the active room generation and device.
4. [BridgeClient](src/bridge_client.rs) posts the decrypted text to `/message` and polls `/reply/{conversation_id}` for up to five minutes. The daemon persists the response and prepared encrypted reply so delivery can resume after a restart. See [reply tracking](src/replies.rs).

## Local storage

`bird.db` holds application and reply state. `mls-state/<sanitized-did>.db` holds the SQLCipher-encrypted MLS state. New MLS databases get a random key saved in the adjacent `.key` file. On first access to an older database without a key file, the daemon uses the app password for compatibility. Preserve the database and its key together. The profile also contains `keychain.json` and `credentials.json`. On macOS the opaque Nest session uses the system Keychain and is scoped to the account DID.

## Shared contracts

BIRDaemon implements the shared MLS orchestrator’s API, storage, credentials and keychain interfaces. Keep enrollment, Welcome and offline-reply tests aligned with the pinned SDK. The delivery service accepts signed key-package replenishment. Legacy operations that request raw reserved key packages or reconcile the old key-package hash list return explicit errors.
