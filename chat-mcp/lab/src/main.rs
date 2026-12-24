//! `chat-lab`: a throwaway encrypted-chat world on this machine.
//!
//! Starts the real mls-ds chat server (`clean_slate_federation_fixture`) over its
//! own new PostgreSQL database, a loopback PDS, and one real `CatbirdMlsClient`
//! (the client the Catbird apps ship) for each made-up account. It reads one JSON
//! request per line on stdin and writes one JSON answer per line on stdout. When
//! stdin closes, or on SIGINT/SIGTERM, the server stops and its database is dropped.
//!
//! Nothing here can reach a real account: the accounts are made up at startup, and
//! the clients' transport refuses every origin except the two loopback servers.
#![forbid(unsafe_code)]

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../../mls-ds/e2e-tests/tests/support/native_spaces.rs"]
mod native_spaces;

use std::{
    collections::BTreeSet,
    io::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail, ensure};
use base64::Engine as _;
use catbird_mls::{
    MLSError, PlatformHttpRequest, PlatformHttpResponse, PlatformTransport,
    client::{CatbirdMlsClient, CatbirdMlsClientConfig, REQUIRED_LABYRINTH_OAUTH_SCOPES},
    storage::MessageRow,
};
use native_spaces::{
    CleanSlateDsProcess, ClientTransport, DidDirectory, MemoryKeyStore, SpacesPds,
};
use p256::ecdsa::{SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use uuid::Uuid;

const DS_DID: &str = "did:web:ds.chat-lab.catbird.blue";
const PDS_DID: &str = "did:web:pds.chat-lab.catbird.blue";
/// The address the made-up accounts publish for their PDS. Clients refuse a loopback
/// address in a DID document, so [`LabTransport`] maps this one to the loopback PDS.
const PDS_ORIGIN: &str = "https://pds.chat-lab.catbird.blue";
const S2S_SECRET: &[u8] = b"chat-lab-loopback-only-relay-secret!";
const ACCOUNTS: [(&str, &str); 3] = [
    ("alice", "did:plc:duetlabaliceaccount23456"),
    ("bob", "did:plc:duetlabbobaccount2345672"),
    ("carol", "did:plc:duetlabcarolaccount23456"),
];
/// The server lets a device open eight conversation lists in 15 minutes. Apps wait for
/// events; the lab polls, so its own throwaway database allows more.
const RAISE_INVENTORY_LIMIT: &str = "
    CREATE OR REPLACE FUNCTION chat.max_active_inventory_sessions_per_device()
    RETURNS INT LANGUAGE sql IMMUTABLE AS $$ SELECT 100000 $$";
const SCENARIOS: [&str; 4] = [
    "round_trip",
    "group_of_three",
    "offline_catch_up",
    "retry_same_message",
];
const MAX_PASSES: usize = 60;
const PASS_INTERVAL: Duration = Duration::from_millis(200);
/// The test support's transport gives up on a reply after 15 seconds, which a busy machine
/// can take. Chat requests are safe to repeat byte for byte.
const HTTP_ATTEMPTS: usize = 6;
/// The test server forgets a registered identity after five minutes, and it can't look a
/// made-up account up anywhere else.
const IDENTITY_REFRESH: Duration = Duration::from_secs(60);
/// How long a lab told to stop while starting may take to finish starting first.
/// `lab.mjs` waits longer than this before it kills the process.
const FINISH_START: Duration = Duration::from_secs(75);

#[derive(Deserialize)]
struct Request {
    id: u64,
    #[serde(flatten)]
    op: Op,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Op {
    ListConversations {
        account: Option<String>,
    },
    ReadMessages {
        conversation_id: String,
        account: Option<String>,
        limit: Option<usize>,
    },
    SendMessage {
        account: String,
        conversation_id: Option<String>,
        #[serde(default)]
        to: Vec<String>,
        text: String,
    },
    RunScenario {
        name: String,
    },
}

/// One made-up account's only device.
struct Device {
    name: &'static str,
    did: &'static str,
    client: Arc<CatbirdMlsClient>,
}

impl Device {
    /// Runs one blocking client call, as a platform's background queue does.
    async fn run<T: Send + 'static>(
        &self,
        call: impl FnOnce(&CatbirdMlsClient) -> Result<T, MLSError> + Send + 'static,
    ) -> Result<T> {
        let client = self.client.clone();
        tokio::task::spawn_blocking(move || call(&client))
            .await?
            .with_context(|| self.name)
    }

    async fn sync(&self) -> Result<()> {
        self.run(|c| c.sync().map(drop)).await
    }

    /// Everyone in `cid`; an error if this account is not.
    async fn members(&self, cid: &str) -> Result<Vec<String>> {
        let id = cid.to_owned();
        self.run(move |c| c.list_members(&id))
            .await
            .with_context(|| format!("{} is not in conversation {cid}", self.name))
    }

    async fn has_members(&self, cid: &str, want: &BTreeSet<&str>) -> bool {
        self.members(cid)
            .await
            .is_ok_and(|got| got.iter().map(String::as_str).collect::<BTreeSet<_>>() == *want)
    }

    /// This device's decrypted messages, oldest first.
    async fn messages(&self, cid: &str) -> Result<Vec<MessageRow>> {
        let cid = cid.to_owned();
        let mut rows = self.run(move |c| c.list_messages(&cid, None, 100)).await?;
        rows.sort_by_key(|row| row.seq);
        Ok(rows)
    }

    async fn reads(&self, cid: &str, message_id: &str, text: &str) -> bool {
        self.messages(cid).await.is_ok_and(|rows| {
            rows.iter()
                .any(|row| row.message_id == message_id && text_of(row).as_deref() == Some(text))
        })
    }

    async fn send(&self, cid: &str, message_id: &str, text: &str) -> Result<MessageRow> {
        let (cid, id, text) = (cid.to_owned(), message_id.to_owned(), text.to_owned());
        self.run(move |c| c.send_message(&cid, &id, &text)).await
    }
}

fn text_of(row: &MessageRow) -> Option<String> {
    serde_json::from_str::<Value>(&row.plaintext_json)
        .ok()?
        .get("text")?
        .as_str()
        .map(str::to_owned)
}

struct Lab {
    devices: Vec<Device>,
    identities: Vec<(&'static str, VerifyingKey)>,
    http: reqwest::Client,
    ds: CleanSlateDsProcess,
    pds: SpacesPds,
    _storage: tempfile::TempDir,
}

/// The test support's transport, with [`PDS_ORIGIN`] answered by the loopback PDS.
struct LabTransport {
    inner: ClientTransport,
    pds_base_url: String,
}

impl PlatformTransport for LabTransport {
    fn execute_http(
        &self,
        mut request: PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse, MLSError> {
        if let Some(path) = request.url.strip_prefix(&format!("{PDS_ORIGIN}/")) {
            request.url = format!("{}/{path}", self.pds_base_url);
        }
        for _ in 1..HTTP_ATTEMPTS {
            if let Ok(response) = self.inner.execute_http(request.clone()) {
                return Ok(response);
            }
        }
        self.inner.execute_http(request)
    }

    fn connect_realtime_stream(&self, url: String, cursor: Option<i64>) -> Result<(), MLSError> {
        self.inner.connect_realtime_stream(url, cursor)
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        self.inner.disconnect_realtime_stream()
    }
}

/// Publishes `did`'s document again with [`PDS_ORIGIN`] as its PDS.
fn publish_pds_origin(directory: &DidDirectory, did: &str) -> Result<()> {
    let mut document = directory.document(did).context("no DID document")?;
    let endpoint = document
        .pointer_mut("/service/0/serviceEndpoint")
        .context("no PDS in the DID document")?;
    *endpoint = json!(PDS_ORIGIN);
    directory.publish(did, document);
    Ok(())
}

impl Lab {
    async fn start() -> Result<Self> {
        let ds = CleanSlateDsProcess::spawn(DS_DID, S2S_SECRET).await?;
        let http = reqwest::Client::new();
        ds.register_ds(&http, &ds).await?;
        ds.pool
            .batch_execute(RAISE_INVENTORY_LIMIT)
            .await
            .context("raise the conversation list limit")?;
        let directory = DidDirectory::new();
        directory.publish(&ds.service_did, ds.did_document.clone());
        let pds = SpacesPds::start(PDS_DID, true, directory.clone()).await;
        let storage = tempfile::tempdir()?;
        let mut devices = Vec::new();
        let mut identities = Vec::new();
        for (name, did) in ACCOUNTS {
            let key = SigningKey::random(&mut rand::rngs::OsRng);
            let session = format!("{name}-lab-session");
            pds.add_account(did, key.clone(), &session);
            publish_pds_origin(&directory, did)?;
            ds.register_did(&http, did, key.verifying_key(), &pds.base_url)
                .await?;
            identities.push((did, *key.verifying_key()));
            let transport = pds.client_transport(&ds.base_url);
            transport.set_account(did, key, DS_DID, &pds.base_url, &session);
            let transport = LabTransport {
                inner: transport,
                pds_base_url: pds.base_url.clone(),
            };
            let config = CatbirdMlsClientConfig {
                storage_root: storage.path().join(name).to_string_lossy().into(),
                account_did: did.into(),
                device_id: Uuid::new_v4().to_string(),
                home_ds_did: DS_DID.into(),
                home_ds_endpoint: ds.base_url.clone(),
                pds_endpoint: pds.base_url.clone(),
            };
            let client = tokio::task::spawn_blocking(move || {
                CatbirdMlsClient::open(
                    config,
                    Arc::new(MemoryKeyStore::new()),
                    Arc::new(transport),
                    None,
                )
            })
            .await??;
            let device = Device { name, did, client };
            let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect();
            device.run(move |c| c.enroll_device(&scopes)).await?;
            devices.push(device);
        }
        Ok(Self {
            devices,
            identities,
            http,
            ds,
            pds,
            _storage: storage,
        })
    }

    async fn register_identities(&self) -> Result<()> {
        self.ds.register_ds(&self.http, &self.ds).await?;
        for (did, key) in &self.identities {
            self.ds
                .register_did(&self.http, did, key, &self.pds.base_url)
                .await?;
        }
        Ok(())
    }

    /// Registers every identity again each [`IDENTITY_REFRESH`], so a lab can stay up. A
    /// failed round is repeated by the next one, well before the server forgets anything.
    async fn keep_identities(&self) -> ! {
        loop {
            tokio::time::sleep(IDENTITY_REFRESH).await;
            if let Err(error) = self.register_identities().await {
                eprintln!("register the lab accounts: {error:#}");
            }
        }
    }

    fn device(&self, name: &str) -> Result<&Device> {
        self.devices
            .iter()
            .find(|d| d.name == name || d.did == name)
            .with_context(|| format!("unknown lab account {name:?}; use alice, bob or carol"))
    }

    fn name_of<'a>(&'a self, did: &'a str) -> &'a str {
        self.devices
            .iter()
            .find(|d| d.did == did)
            .map_or(did, |d| d.name)
    }

    /// Syncs `devices` in turn until `done` holds. The error names the last failed sync.
    async fn settle(
        &self,
        what: &str,
        devices: &[&Device],
        done: impl AsyncFn() -> bool,
    ) -> Result<()> {
        let mut last_error = None;
        for _ in 0..MAX_PASSES {
            for device in devices {
                if let Err(error) = device.sync().await {
                    last_error = Some(error);
                }
            }
            if done().await {
                return Ok(());
            }
            tokio::time::sleep(PASS_INTERVAL).await;
        }
        match last_error {
            Some(error) => Err(error.context(format!("never {what}"))),
            None => bail!("never {what} after {MAX_PASSES} syncs"),
        }
    }

    /// `creator` starts a titled conversation, everyone accepts and joins.
    async fn converse(&self, title: &str, names: &[&str]) -> Result<String> {
        let members = names
            .iter()
            .map(|name| self.device(name))
            .collect::<Result<Vec<_>>>()?;
        let everyone: BTreeSet<&str> = members.iter().map(|d| d.did).collect();
        ensure!(
            everyone.len() == names.len() && names.len() > 1,
            "a conversation needs at least two different accounts"
        );
        let cid = Uuid::new_v4().to_string();
        let (id, title) = (cid.clone(), title.to_owned());
        let invited = members[1..].iter().map(|d| d.did.to_owned()).collect();
        members[0]
            .run(move |c| c.create_group(&id, DS_DID, invited, Some(title), None))
            .await?;
        self.settle("joined", &members, async || {
            for device in &members {
                if !device.has_members(&cid, &everyone).await {
                    return false;
                }
            }
            true
        })
        .await?;
        Ok(cid)
    }

    /// The other accounts in `cid`, as `sender` sees it.
    async fn recipients(&self, sender: &Device, cid: &str) -> Result<Vec<&Device>> {
        let members = sender.members(cid).await?;
        Ok(self
            .devices
            .iter()
            .filter(|d| d.did != sender.did && members.iter().any(|m| m == d.did))
            .collect())
    }

    /// Sends `text` and waits until every other member decrypted it.
    async fn deliver(&self, from: &str, cid: &str, text: &str) -> Result<Value> {
        let sender = self.device(from)?;
        let recipients = self.recipients(sender, cid).await?;
        let id = Uuid::new_v4().to_string();
        let sent = sender.send(cid, &id, text).await?;
        self.settle("decrypted by every member", &recipients, async || {
            for device in &recipients {
                if !device.reads(cid, &id, text).await {
                    return false;
                }
            }
            true
        })
        .await?;
        Ok(json!({
            "conversation_id": cid,
            "message_id": id,
            "seq": sent.seq,
            "epoch": sent.epoch,
            "from": from,
            "decrypted_by": recipients.iter().map(|d| d.name).collect::<Vec<_>>(),
        }))
    }

    /// Fails unless the server holds the entry for `message_id` and no stored entry
    /// of `cid` holds `text`, as is or hex- or base64-encoded.
    async fn server_cannot_read(&self, cid: &str, message_id: &str, text: &str) -> Result<Value> {
        let rows = self
            .ds
            .pool
            .query(
                "SELECT to_jsonb(e)::text FROM chat.entries e WHERE conversation_id = $1",
                &[&Uuid::parse_str(cid)?],
            )
            .await
            .context("read the server's stored entries")?;
        let stored: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
        ensure!(
            stored.iter().any(|row| row.contains(message_id)),
            "the server holds no entry for message {message_id}"
        );
        ensure!(
            !needles(text)
                .iter()
                .any(|n| stored.iter().any(|row| row.contains(n))),
            "the server's stored entries hold the message text"
        );
        Ok(json!({ "stored_entries_checked": stored.len(), "plaintext_found": false }))
    }

    async fn list_conversations(&self, account: Option<&str>) -> Result<Value> {
        let mut conversations = Vec::new();
        for device in &self.devices {
            if account.is_some_and(|a| a != device.name && a != device.did) {
                continue;
            }
            for row in device.run(|c| c.list_conversations(None, 100)).await? {
                let id = row.conversation_id.clone();
                let members = device.run(move |c| c.list_members(&id)).await?;
                conversations.push(json!({
                    "account": device.name,
                    "conversation_id": row.conversation_id,
                    "title": row.title,
                    "members": members.iter().map(|m| self.name_of(m)).collect::<Vec<_>>(),
                    "epoch": row.epoch,
                    "last_seq": row.last_seq,
                    "unread": row.unread_count,
                }));
            }
        }
        Ok(json!({ "conversations": conversations }))
    }

    async fn read_messages(
        &self,
        cid: &str,
        account: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Value> {
        let device = self.device(account.unwrap_or("alice"))?;
        device.sync().await?;
        // Without this, a conversation the account is not in reads as an empty one.
        device.members(cid).await?;
        let rows = device.messages(cid).await?;
        let skip = rows.len().saturating_sub(limit.unwrap_or(50).clamp(1, 100));
        let messages: Vec<Value> = rows[skip..]
            .iter()
            .map(|row| {
                json!({
                    "message_id": row.message_id,
                    "from": self.name_of(&row.sender_did),
                    "text": text_of(row),
                    "seq": row.seq,
                    "epoch": row.epoch,
                    "sent_at_ms": row.created_at_ms,
                })
            })
            .collect();
        Ok(json!({ "read_as": device.name, "conversation_id": cid, "messages": messages }))
    }

    async fn send_message(
        &self,
        from: &str,
        conversation_id: Option<&str>,
        to: &[String],
        text: &str,
    ) -> Result<Value> {
        ensure!(!text.trim().is_empty(), "text must not be empty");
        let sender = self.device(from)?.name;
        let cid = match (conversation_id, to) {
            (Some(cid), []) => cid.to_owned(),
            (None, [_, ..]) => {
                let mut names = vec![sender];
                names.extend(to.iter().map(String::as_str));
                self.converse("Lab chat", &names).await?
            }
            _ => bail!("give either conversation_id, or to for a new conversation"),
        };
        self.deliver(sender, &cid, text).await
    }

    async fn run_scenario(&self, name: &str) -> Result<Value> {
        ensure!(
            SCENARIOS.contains(&name),
            "unknown scenario {name:?}; use one of {}",
            SCENARIOS.join(", ")
        );
        let started = Instant::now();
        let mut steps = Steps::default();
        let outcome = match name {
            "round_trip" => self.round_trip(&mut steps).await,
            "group_of_three" => self.group_of_three(&mut steps).await,
            "offline_catch_up" => self.offline_catch_up(&mut steps).await,
            _ => self.retry_same_message(&mut steps).await,
        };
        Ok(json!({
            "scenario": name,
            "passed": outcome.is_ok(),
            "error": outcome.err().map(|e| format!("{e:#}")),
            "steps": steps.0,
            "elapsed_ms": started.elapsed().as_millis() as u64,
        }))
    }

    async fn round_trip(&self, steps: &mut Steps) -> Result<()> {
        let cid = self.converse("Round trip", &["alice", "bob"]).await?;
        steps.done("Alice and Bob joined", json!({ "conversation_id": cid }));
        for (from, text) in [
            ("alice", "Hello Bob, this is encrypted"),
            ("bob", "Hello Alice, I can read it"),
        ] {
            let text = format!("{text} {}", Uuid::new_v4());
            let sent = self.deliver(from, &cid, &text).await?;
            let id = sent["message_id"].as_str().unwrap_or_default().to_owned();
            steps.done(&format!("{from}'s message was decrypted"), sent);
            let stored = self.server_cannot_read(&cid, &id, &text).await?;
            steps.done("The server holds only ciphertext for it", stored);
        }
        Ok(())
    }

    async fn group_of_three(&self, steps: &mut Steps) -> Result<()> {
        let cid = self
            .converse("Group of three", &["alice", "bob", "carol"])
            .await?;
        steps.done("All three joined", json!({ "conversation_id": cid }));
        for from in ["alice", "bob", "carol"] {
            let sent = self
                .deliver(from, &cid, &format!("Group hello from {from}"))
                .await?;
            steps.done(&format!("Everyone decrypted {from}'s message"), sent);
        }
        Ok(())
    }

    async fn offline_catch_up(&self, steps: &mut Steps) -> Result<()> {
        let cid = self.converse("Offline catch-up", &["alice", "bob"]).await?;
        let (alice, bob) = (self.device("alice")?, self.device("bob")?);
        let before = bob.messages(&cid).await?.len();
        let mut sent = Vec::new();
        for n in 1..=5 {
            let id = Uuid::new_v4().to_string();
            alice.send(&cid, &id, &format!("While away {n}")).await?;
            sent.push(id);
        }
        ensure!(
            bob.messages(&cid).await?.len() == before,
            "Bob got a message while he was offline"
        );
        steps.done(
            "Alice sent five while Bob was offline",
            json!({ "sent": 5 }),
        );
        let last = sent.last().context("five messages")?;
        self.settle("caught up", &[bob], async || {
            bob.reads(&cid, last, "While away 5").await
        })
        .await?;
        let got: Vec<String> = bob.messages(&cid).await?[before..]
            .iter()
            .map(|row| row.message_id.clone())
            .collect();
        ensure!(got == sent, "Bob's messages are missing or out of order");
        steps.done(
            "Bob decrypted all five in order",
            json!({ "received": got.len() }),
        );
        Ok(())
    }

    async fn retry_same_message(&self, steps: &mut Steps) -> Result<()> {
        let cid = self.converse("Retry", &["alice", "bob"]).await?;
        let (alice, bob) = (self.device("alice")?, self.device("bob")?);
        let (id, text) = (Uuid::new_v4().to_string(), "Sent once, retried once");
        let first = alice.send(&cid, &id, text).await?;
        let second = alice.send(&cid, &id, text).await?;
        ensure!(first.seq == second.seq, "the retry got a new position");
        steps.done(
            "The retry returned the first send",
            json!({ "seq": first.seq }),
        );
        self.settle("decrypted", &[bob], async || {
            bob.reads(&cid, &id, text).await
        })
        .await?;
        let copies = bob
            .messages(&cid)
            .await?
            .iter()
            .filter(|row| text_of(row).as_deref() == Some(text))
            .count();
        ensure!(copies == 1, "Bob has {copies} copies");
        steps.done("Bob has exactly one copy", json!({ "copies": copies }));
        Ok(())
    }

    async fn handle(&self, op: Op) -> Result<Value> {
        match op {
            Op::ListConversations { account } => {
                if let Some(account) = &account {
                    self.device(account)?;
                }
                self.list_conversations(account.as_deref()).await
            }
            Op::ReadMessages {
                conversation_id,
                account,
                limit,
            } => {
                self.read_messages(&conversation_id, account.as_deref(), limit)
                    .await
            }
            Op::SendMessage {
                account,
                conversation_id,
                to,
                text,
            } => {
                self.send_message(&account, conversation_id.as_deref(), &to, &text)
                    .await
            }
            Op::RunScenario { name } => self.run_scenario(&name).await,
        }
    }
}

#[derive(Default)]
struct Steps(Vec<Value>);

impl Steps {
    fn done(&mut self, step: &str, detail: Value) {
        self.0.push(json!({ "step": step, "detail": detail }));
    }
}

/// `text` as it could appear in a stored row: plain, hex, or inside base64 at each
/// of the three byte alignments (without the characters neighbors can change).
fn needles(text: &str) -> Vec<String> {
    let mut needles = vec![text.to_owned(), hex::encode(text)];
    for shift in 0..3 {
        let whole = &text.as_bytes()[shift.min(text.len())..];
        let whole = &whole[..whole.len() - whole.len() % 3];
        if whole.len() >= 9 {
            needles.push(base64::engine::general_purpose::STANDARD.encode(whole));
            needles.push(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(whole));
        }
    }
    needles
}

fn emit(value: &Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value}")?;
    out.flush()?;
    Ok(())
}

/// Serves until stdin closes.
async fn serve(lab: &Lab) -> Result<()> {
    emit(&json!({
        "ready": true,
        "accounts": ACCOUNTS.map(|(name, did)| json!({ "name": name, "did": did })),
        "scenarios": SCENARIOS,
    }))?;
    tokio::select! {
        outcome = answer_requests(lab) => outcome,
        never = lab.keep_identities() => never,
    }
}

async fn answer_requests(lab: &Lab) -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Request>(&line) {
            Ok(request) => match lab.handle(request.op).await {
                Ok(result) => json!({ "id": request.id, "result": result }),
                Err(error) => json!({ "id": request.id, "error": format!("{error:#}") }),
            },
            Err(error) => json!({ "id": null, "error": format!("bad request: {error}") }),
        };
        emit(&answer)?;
    }
    Ok(())
}

/// Runs until stdin closes or a signal arrives. Either way the lab is dropped,
/// which stops its server and drops its database, even in the middle of a request.
async fn run() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut terminate, mut interrupt) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    );
    let stop = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    tokio::pin!(stop);
    let start = Lab::start();
    tokio::pin!(start);
    let lab = tokio::select! {
        lab = &mut start => lab?,
        () = &mut stop => {
            // A half-started server and its database would be left behind, so finish first.
            let _ = tokio::time::timeout(FINISH_START, start).await;
            return Ok(());
        }
    };
    tokio::select! {
        outcome = serve(&lab) => outcome,
        () = stop => Ok(()),
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let outcome = runtime.block_on(run());
    // Tokio's stdin reader blocks a thread until the pipe closes; don't wait for it.
    runtime.shutdown_background();
    if let Err(error) = outcome {
        let _ = emit(&json!({ "fatal": format!("{error:#}") }));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needles_find_text_at_every_base64_alignment() {
        let text = "a secret sentence";
        for pad in ["", "x", "xy"] {
            let stored =
                base64::engine::general_purpose::STANDARD.encode(format!("{pad}{text}tail"));
            assert!(
                needles(text).iter().any(|n| stored.contains(n)),
                "padding {pad:?}"
            );
        }
        assert!(needles(text).iter().any(|n| hex::encode(text).contains(n)));
    }

    #[test]
    fn requests_parse_by_operation() {
        let request: Request = serde_json::from_str(
            r#"{"id":7,"op":"send_message","account":"alice","to":["bob"],"text":"hi"}"#,
        )
        .unwrap();
        assert_eq!(request.id, 7);
        assert!(matches!(request.op, Op::SendMessage { to, .. } if to == ["bob"]));
        assert!(serde_json::from_str::<Request>(r#"{"id":1,"op":"delete_account"}"#).is_err());
    }
}
