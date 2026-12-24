# Chat MCP

An MCP server for testing Catbird's encrypted chat from Claude. It has four tools: `list_conversations`, `read_messages`, `send_message` and `run_scenario`. It works only with test accounts.

## What it talks to

- **The lab** (`lab/`, always on): made-up accounts `alice`, `bob` and `carol`, each with a real `CatbirdMlsClient`, on a real `mls-ds` server with its own new PostgreSQL database. Everything runs on loopback and is thrown away after 30 minutes without use. It needs no account and cannot reach one. The first call starts it, which can take a minute or more on a busy machine. Because it polls, it raises one server limit in its own database: how many conversation lists a device may open in 15 minutes.
- **BIRDaemon** (off by default): the reply bridge `bird-daemon` expects on `127.0.0.1:8789`. Its conversations appear in the same tools, and `send_message` answers the message that is waiting. Only senders in `birdaemon.allowedSenders` are shown. Anyone else's text is dropped and gets no reply. BIRDaemon can answer a conversation but not start one.

`run_scenario` checks:

| Scenario | Proves |
|---|---|
| `round_trip` | Two accounts read each other's messages, and the server's stored entries do not contain the text |
| `group_of_three` | Every member decrypts every member's message |
| `offline_catch_up` | Five messages sent while a device is away arrive in order |
| `retry_same_message` | Sending the same message again makes no second copy |

## Build and test

Needs Node 22, PostgreSQL on `127.0.0.1:5432` (or `CLEAN_SLATE_PG_ADMIN_URL`), and `mls-ds` beside BIRDaemon's other sibling repositories. The lab builds against the siblings' current `main`, not BIRDaemon's own pins, and keeps its own `Cargo.lock`.

```bash
node --test 'test/*.test.mjs'                              # no lab needed
./build-lab.sh
CHAT_LAB_LIVE=1 node --test test/live.test.mjs             # the real server and clients
```

## Run and connect

```bash
node setup.mjs https://YOUR-PUBLIC-ADDRESS                 # asks for a passphrase; stores only its scrypt hash
node server.mjs                                            # 127.0.0.1:8790 only
```

A Claude custom connector needs an HTTPS address, so put a tunnel in front, for example `tailscale funnel --bg --https=8443 http://127.0.0.1:8790`, and add `https://YOUR-PUBLIC-ADDRESS/mcp` as the connector. Never tunnel port 8789: BIRDaemon does not sign in to it.

To answer through BIRDaemon, add this to `~/.birdaemon-chat-mcp/config.json` and restart. The text those accounts send to BIRDaemon then goes to Claude.

```json
"birdaemon": { "allowedSenders": ["did:plc:..."] }
```

## Security

- Both ports listen on `127.0.0.1`. The bridge also refuses browser requests.
- Connecting takes the owner passphrase, limited to 10 wrong tries a minute, and OAuth with PKCE. Redirects may go only to `claude.ai` or `claude.com` (`redirectHosts` changes this).
- Access lasts 24 hours and refreshes for 90 days. Only token hashes are stored. Setting a new passphrase disconnects every client.
- Message text is kept in memory only and is not logged.
