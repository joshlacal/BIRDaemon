# Chat MCP

An MCP server for testing Catbird's encrypted chat from Claude. It has four tools: `list_conversations`, `read_messages`, `send_message` and `run_scenario`. It works only with test accounts.

## What it talks to

- **The lab** (`lab/`, always on): made-up accounts `alice`, `bob` and `carol`, each with a real `CatbirdMlsClient`, on a real `mls-ds` server with its own new PostgreSQL database. Everything runs on loopback and is thrown away after 30 minutes without use. A lab that has to be killed, or whose server fails to start, can leave a `clean_slate_fed_*` database behind, which is safe to drop. It needs no account and cannot reach one. The first call starts it, which can take a minute or more on a busy machine. Because it polls, it raises one server limit in its own database: how many conversation lists a device may open in 15 minutes.
- **BIRDaemon** (off by default): the reply bridge `bird-daemon` expects on `127.0.0.1:8789`. Its conversations appear in the same tools, and `send_message` answers the oldest message that is waiting. Only senders in `birdaemon.allowedSenders` are shown. Anyone else's text is dropped and gets no reply. BIRDaemon can answer a conversation but not start one.

`run_scenario` checks:

| Scenario | Proves |
|---|---|
| `round_trip` | Two accounts read each other's messages, and the server's stored entries do not contain the text |
| `group_of_three` | Every member decrypts every member's message |
| `offline_catch_up` | Five messages sent while a device is away arrive in order |
| `retry_same_message` | Sending the same message again makes no second copy |

## Build and test

Needs Node 22, PostgreSQL on `127.0.0.1:5432`, and `mls-ds` beside BIRDaemon's other sibling repositories. The lab builds against the siblings' current `main`, not BIRDaemon's own pins, and keeps its own `Cargo.lock`.

The lab's server only accepts a `postgresql://127.0.0.1:<port>/…` address with no user or password in it, so your own system user needs a PostgreSQL role that can create databases and connect that way. Its first migration also needs a `catbird` role and database to exist:

```sh
psql postgresql://127.0.0.1:5432/postgres -c 'CREATE ROLE catbird NOLOGIN' -c 'CREATE DATABASE catbird'
```

For another port, set `CLEAN_SLATE_PG_ADMIN_URL`. If the lab won't start, run `lab/target/debug/chat-lab </dev/null` to see its server's own error.

```bash
node --test 'test/*.test.mjs'                              # no lab needed
./build-lab.sh
CHAT_LAB_LIVE=1 node --test test/live.test.mjs             # the real server and clients
```

## Run and connect

```bash
./connect.sh                                               # asks for a passphrase, stores only its scrypt hash, prints the address
./connect.sh stop                                          # closes the address and stops the server
```

A Claude custom connector needs an HTTPS address. `connect.sh` opens one with Tailscale Funnel, on port 10000 unless you name 443 or 8443, and refuses a port that already serves something else. The server stops when the computer restarts, and the address then answers with an error until you run it again.

For another tunnel, run `node setup.mjs https://YOUR-PUBLIC-ADDRESS`, then `node server.mjs`, which listens on `127.0.0.1:8790` only, and add `https://YOUR-PUBLIC-ADDRESS/mcp` as the connector. Never tunnel port 8789: BIRDaemon does not sign in to it.

To answer through BIRDaemon, add this to `~/.birdaemon-chat-mcp/config.json` and restart. The text those accounts send to BIRDaemon then goes to Claude.

```json
"birdaemon": { "allowedSenders": ["did:plc:..."] }
```

## Security

- Both ports listen on `127.0.0.1`. The bridge also refuses browser requests.
- Connecting takes the owner passphrase, and OAuth with PKCE. An address gets 10 wrong tries a minute, and 5 registrations in ten minutes. The address is the last one in `X-Forwarded-For`, so use a tunnel that sets that header itself, as Tailscale does. Redirects may go only to `claude.ai` or `claude.com` (`redirectHosts` changes this).
- Access lasts 24 hours. It refreshes for 90 days, then the passphrase is due again. Only token hashes are stored. To disconnect every client, set a new passphrase and restart the server. To connect again after that, remove the connector and add it again.
- This server keeps message text in memory only and does not log it. The lab's made-up accounts keep theirs in encrypted databases in a temporary directory, deleted when the lab stops.
