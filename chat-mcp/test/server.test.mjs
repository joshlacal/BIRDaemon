import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Bridge, readBody } from "../bridge.mjs";
import { Lab } from "../lab.mjs";
import { hashPassphrase, OAuth } from "../oauth.mjs";
import { createServer, sourceOf } from "../server.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const PASSPHRASE = "correct horse battery";
const REDIRECT = "https://claude.ai/api/mcp/auth_callback";
const TESTER = "did:plc:duetlabaliceaccount23456";
const STRANGER = "did:plc:duetlabbobaccount2345672";
const VERIFIER = "v".repeat(50);
const CHALLENGE = crypto.createHash("sha256").update(VERIFIER).digest("base64url");

const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`)));

async function world(t, { labArgs = [], lab = {} } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "chat-mcp-"));
  const clock = { now: Date.now() };
  const statePath = path.join(directory, "state.json");
  const oauth = new OAuth({ statePath, passphrase: hashPassphrase(PASSPHRASE), redirectHosts: ["claude.ai"], now: () => clock.now });
  const fake = new Lab({ command: process.execPath, args: [path.join(here, "fake-lab.mjs"), ...labArgs], ...lab });
  const bridge = new Bridge({ allowedSenders: [TESTER] });
  const server = createServer({ baseUrl: "https://chat.example", oauth, lab: fake, bridge });
  const bridgeServer = bridge.listener();
  const base = await listen(server);
  const bridgeBase = await listen(bridgeServer);
  t.after(async () => {
    server.close();
    bridgeServer.close();
    await fake.stop();
    fs.rmSync(directory, { recursive: true });
  });

  const post = (where, body, headers = {}) =>
    fetch(base + where, { method: "POST", redirect: "manual", headers: { "content-type": "application/json", ...headers }, body });
  const form = (where, fields, headers = {}) =>
    post(where, new URLSearchParams(fields).toString(), { "content-type": "application/x-www-form-urlencoded", ...headers });
  const from = (address) => (address ? { "x-forwarded-for": address } : {});
  const register = async (uri = REDIRECT, address = undefined) =>
    post("/oauth/register", JSON.stringify({ client_name: "<b>Claude</b>", redirect_uris: [uri] }), from(address));
  const request = (client_id, extra = {}) => ({
    response_type: "code", client_id, redirect_uri: REDIRECT, state: "s1", code_challenge: CHALLENGE, code_challenge_method: "S256", ...extra,
  });
  const signIn = async () => {
    const { client_id } = await (await register()).json();
    const approved = await form("/oauth/authorize", request(client_id, { passphrase: PASSPHRASE }));
    const code = new URL(approved.headers.get("location")).searchParams.get("code");
    const exchange = { grant_type: "authorization_code", client_id, redirect_uri: REDIRECT, code, code_verifier: VERIFIER };
    return { client_id, exchange, tokens: await (await form("/oauth/token", exchange)).json() };
  };
  const call = async (token, name, args) => {
    const answer = await post("/mcp", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }), { authorization: `Bearer ${token}` });
    const { result } = await answer.json();
    return result.isError ? { error: result.content[0].text } : JSON.parse(result.content[0].text);
  };
  return { base, bridgeBase, clock, statePath, lab: fake, bridge, post, form, register, request, signIn, call };
}

test("a client connects with the passphrase and lists the four tools", async (t) => {
  const w = await world(t);
  const denied = await w.post("/mcp", "{}");
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get("www-authenticate"), /oauth-protected-resource/);
  const { tokens } = await w.signIn();
  const headers = { authorization: `Bearer ${tokens.access_token}` };
  const listed = await (await w.post("/mcp", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }), headers)).json();
  assert.deepEqual(listed.result.tools.map((tool) => tool.name), ["list_conversations", "read_messages", "send_message", "run_scenario"]);
  const notified = await w.post("/mcp", JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }), headers);
  assert.equal(notified.status, 202);
});

test("tokens are stored only as hashes, in a private file", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const saved = fs.readFileSync(w.statePath, "utf8");
  assert.ok(!saved.includes(tokens.access_token) && !saved.includes(tokens.refresh_token));
  assert.equal(fs.statSync(w.statePath).mode & 0o777, 0o600);
});

test("a wrong passphrase gets no code, and guessing is limited", async (t) => {
  const w = await world(t);
  const { client_id } = await (await w.register()).json();
  const stranger = { "x-forwarded-for": "10.0.0.1, 198.51.100.7" };
  for (let n = 0; n < 10; n++) {
    const wrong = await w.form("/oauth/authorize", w.request(client_id, { passphrase: `guess ${n}` }), stranger);
    assert.equal(wrong.status, 401);
    assert.equal(wrong.headers.get("location"), null);
  }
  const right = (headers) => w.form("/oauth/authorize", w.request(client_id, { passphrase: PASSPHRASE }), headers);
  assert.equal((await right(stranger)).status, 429);
  // A made-up first address changes nothing, and the owner is not locked out.
  assert.equal((await right({ "x-forwarded-for": "10.0.0.2, 198.51.100.7" })).status, 429);
  assert.equal((await right({ "x-forwarded-for": "203.0.113.5" })).status, 303);
  w.clock.now += 61_000;
  assert.equal((await right(stranger)).status, 303);
});

test("codes work once, for their client, with the right verifier", async (t) => {
  const w = await world(t);
  const { client_id, exchange } = await w.signIn();
  assert.equal((await w.form("/oauth/token", exchange)).status, 400);
  const approved = await w.form("/oauth/authorize", w.request(client_id, { passphrase: PASSPHRASE }));
  const code = new URL(approved.headers.get("location")).searchParams.get("code");
  assert.equal((await w.form("/oauth/token", { ...exchange, code, code_verifier: "wrong" })).status, 400);
});

test("access expires, and each refresh replaces the token until the passphrase is due", async (t) => {
  const w = await world(t);
  const { client_id, tokens } = await w.signIn();
  const refresh = (refresh_token, client = client_id) => w.form("/oauth/token", { grant_type: "refresh_token", client_id: client, refresh_token });
  w.clock.now += 25 * 3_600_000;
  assert.equal((await w.post("/mcp", "{}", { authorization: `Bearer ${tokens.access_token}` })).status, 401);
  assert.equal((await refresh(tokens.refresh_token, "other")).status, 400);
  let latest = await (await refresh(tokens.refresh_token)).json();
  assert.ok((await w.call(latest.access_token, "list_conversations", {})).conversations);
  assert.notEqual(latest.refresh_token, tokens.refresh_token);
  assert.equal((await refresh(tokens.refresh_token)).status, 200); // The first answer may have been lost.
  w.clock.now += 61_000;
  assert.equal((await refresh(tokens.refresh_token)).status, 400);
  for (const days of [40, 40]) {
    w.clock.now += days * 24 * 3_600_000;
    latest = await (await refresh(latest.refresh_token)).json();
  }
  w.clock.now += 10 * 24 * 3_600_000;
  assert.equal((await refresh(latest.refresh_token)).status, 400);
});

test("a new passphrase disconnects every client at the next start", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const start = (passphrase) => new OAuth({ statePath: w.statePath, passphrase, redirectHosts: ["claude.ai"], now: () => w.clock.now });
  const { salt } = JSON.parse(fs.readFileSync(w.statePath, "utf8"));
  assert.ok(start(hashPassphrase(PASSPHRASE, salt)).authorized(`Bearer ${tokens.access_token}`));
  assert.ok(!start(hashPassphrase("another passphrase")).authorized(`Bearer ${tokens.access_token}`));
});

test("only the listed redirect hosts can register, and names are escaped", async (t) => {
  const w = await world(t);
  for (const uri of ["https://evil.example/cb", "http://claude.ai/cb", "https://claude.ai.evil.example/cb", "https://claude.ai@evil.example/cb"]) {
    assert.equal((await w.register(uri)).status, 400, uri);
  }
  const { client_id } = await (await w.register()).json();
  const consent = await fetch(`${w.base}/oauth/authorize?${new URLSearchParams(w.request(client_id))}`);
  assert.match(await consent.text(), /<b>&#60;b&#62;Claude&#60;/);
  const elsewhere = await fetch(`${w.base}/oauth/authorize?${new URLSearchParams(w.request(client_id, { redirect_uri: "https://claude.ai/other" }))}`);
  assert.equal(elsewhere.status, 400);
});

test("strangers registering touch no disk, are limited, and push nobody out", async (t) => {
  const w = await world(t);
  const { client_id } = await (await w.register()).json();
  assert.ok(!fs.existsSync(w.statePath));
  const statuses = [];
  for (let n = 0; n < 6; n++) statuses.push((await w.register(REDIRECT, "2001:db8:1:2::" + n)).status);
  assert.deepEqual(statuses, [201, 201, 201, 201, 201, 429]);
  for (let n = 0; n < 220; n++) statuses.push((await w.register(REDIRECT, `198.51.100.${n}`)).status);
  assert.equal(statuses.filter((status) => status === 201).length, 199);
  assert.equal((await w.form("/oauth/authorize", w.request(client_id, { passphrase: PASSPHRASE }))).status, 303);
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(w.statePath, "utf8")).clients), [client_id]);
  assert.equal((await w.register(`${REDIRECT}?${"x".repeat(300)}`, "203.0.113.9")).status, 400);
  w.clock.now += 11 * 60_000;
  assert.equal((await w.register()).status, 201);
});

test("an address is counted per tunnel source, and an IPv6 home once", () => {
  const of = (forwarded, remoteAddress = "127.0.0.1") => sourceOf({ headers: { "x-forwarded-for": forwarded }, socket: { remoteAddress } });
  assert.equal(of("1.2.3.4, 198.51.100.7"), "198.51.100.7");
  assert.equal(of(undefined, "::ffff:127.0.0.1"), "127.0.0.1");
  assert.equal(of("2001:db8:1:2::9"), "2001:db8:1:2");
  assert.equal(of("2001:DB8:1:2:a:b:c:d"), "2001:db8:1:2");
  assert.equal(of("2001:db8::1"), "2001:db8:0:0");
});

test("a body in many pieces is read whole; too large or too many are refused", async () => {
  async function* bytes(text) {
    for (const byte of Buffer.from(text)) yield Buffer.from([byte]);
  }
  const text = "héllo ".repeat(140);
  assert.equal(await readBody(bytes(text), 64 * 1024), text);
  await assert.rejects(readBody(bytes(text), 100), /too large/);
  await assert.rejects(readBody(bytes("x".repeat(1001)), 64 * 1024), /too large/);
});

test("several requests in one body are each answered", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const send = (body) => w.post("/mcp", JSON.stringify(body), { authorization: `Bearer ${tokens.access_token}` });
  const ping = (id) => ({ jsonrpc: "2.0", id, method: "ping" });
  const answers = await (await send([ping(1), { jsonrpc: "2.0", method: "notifications/initialized" }, ping(2)])).json();
  assert.deepEqual(answers.map(({ id }) => id), [1, 2]);
  assert.equal((await (await send([])).json()).error.code, -32600);
});

test("tools check their arguments before anything runs", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const call = (name, args) => w.call(tokens.access_token, name, args);
  assert.match((await call("send_message", { text: "hi", account: "josh", to: ["bob"] })).error, /account must be one of/);
  assert.match((await call("send_message", { text: "hi", to: ["did:plc:someone"] })).error, /to must be one of/);
  assert.match((await call("send_message", { text: "hi" })).error, /either conversation_id/);
  assert.match((await call("send_message", { text: "x".repeat(4001), to: ["bob"] })).error, /wrong length/);
  assert.match((await call("send_message", { text: "\ud83d", to: ["bob"] })).error, /broken character/);
  assert.match((await call("run_scenario", { name: "rm" })).error, /must be one of/);
  assert.match((await call("read_messages", { conversation_id: "c1", limit: 0 })).error, /whole number/);
  assert.match((await call("list_conversations", { extra: 1 })).error, /unknown argument/);
  assert.match((await call("delete_everything", {})).error, /unknown tool/);
  assert.equal(w.lab.running, false);
});

test("lab calls start it once, and its errors come back", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const call = (name, args) => w.call(tokens.access_token, name, args);
  assert.deepEqual(await call("list_conversations", {}), { lab_running: false, conversations: [] });
  assert.match((await call("read_messages", { conversation_id: "c1" })).error, /not running/);
  const [first, second] = await Promise.all(["one", "two"].map((text) => call("send_message", { text, to: ["bob"] })));
  assert.deepEqual(first, { op: "send_message", account: "alice", text: "one", to: ["bob"] });
  assert.equal(second.text, "two");
  assert.equal((await call("list_conversations", {})).conversations[0].conversation_id, "c1");
  assert.equal((await call("send_message", { text: "refuse", to: ["bob"] })).error, "refused");
  assert.match((await call("send_message", { text: "crash", to: ["bob"] })).error, /stopped/);
  assert.equal((await call("send_message", { text: "again", to: ["bob"] })).text, "again");
});

test("a stuck lab is stopped, an idle one too, and a failed start says why", async (t) => {
  const stuck = await world(t, { lab: { requestMs: 200 } });
  await assert.rejects(stuck.lab.request({ text: "hang" }), /too long/);
  await stuck.lab.stop();
  assert.equal(stuck.lab.running, false);
  const idle = await world(t, { lab: { idleMs: 50 } });
  await idle.lab.request({ text: "hi" });
  for (let n = 0; idle.lab.running && n < 100; n++) await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(idle.lab.running, false);
  await assert.doesNotReject(idle.lab.request({ text: "hi" }));
  const stopping = idle.lab.stop();
  assert.equal((await idle.lab.request({ text: "during a stop" })).text, "during a stop");
  await stopping;
  const broken = await world(t, { labArgs: ["fatal"] });
  await assert.rejects(broken.lab.request({ text: "hi" }), /no database/);
});

test("a slow start answers at once and keeps starting", async (t) => {
  const w = await world(t, { labArgs: ["slow"], lab: { waitMs: 50 } });
  await assert.rejects(w.lab.request({ text: "hi" }), /still starting/);
  w.lab.waitMs = 60_000;
  assert.equal((await w.lab.request({ text: "hi" })).text, "hi");
  const unused = await world(t, { labArgs: ["slow"], lab: { waitMs: 50, idleMs: 100 } });
  await assert.rejects(unused.lab.request({ text: "hi" }), /still starting/);
  for (let n = 0; unused.lab.running && n < 200; n++) await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(unused.lab.running, false);
});

test("requests wait their turn without using up their own time", async (t) => {
  const w = await world(t, { lab: { requestMs: 1000 } });
  const texts = ["wait 1", "wait 2", "wait 3", "wait 4"];
  assert.deepEqual((await Promise.all(texts.map((text) => w.lab.request({ text })))).map(({ text }) => text), texts);
  const many = await Promise.allSettled(Array.from({ length: 12 }, () => w.lab.request({ text: "hi" })));
  assert.equal(many.filter(({ status }) => status === "rejected").length, 2);
});

test("BIRDaemon's message is read and answered through the tools", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const call = (name, args) => w.call(tokens.access_token, name, args);
  const message = JSON.stringify({ conversation_id: "conv-1", sender_did: TESTER, sender_handle: null, text: "ping", message_id: null, epoch: null });
  const deliver = () => fetch(`${w.bridgeBase}/message`, { method: "POST", body: message });
  const poll = () => fetch(`${w.bridgeBase}/reply/conv-1`);
  assert.equal((await deliver()).status, 200);
  assert.equal((await poll()).status, 204);
  await deliver(); // BIRDaemon's own retry adds no second copy.
  assert.equal((await call("read_messages", { conversation_id: "conv-1" })).messages.length, 1);
  assert.equal((await call("list_conversations", {})).conversations[0].waiting_for_reply, 1);
  assert.equal((await call("send_message", { conversation_id: "conv-1", text: "pong" })).handed_to_birdaemon, true);
  assert.deepEqual(await (await poll()).json(), { status: "ready", text: "pong" });
  assert.equal((await poll()).status, 204);
  assert.match((await call("send_message", { conversation_id: "conv-1", text: "more" })).error, /can only answer/);
});

test("two waiting BIRDaemon messages each get their own answer, once", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  const call = (name, args) => w.call(tokens.access_token, name, { conversation_id: "conv-3", ...args });
  const deliver = (text) =>
    fetch(`${w.bridgeBase}/message`, { method: "POST", body: JSON.stringify({ conversation_id: "conv-3", sender_did: TESTER, text, message_id: null }) });
  const poll = () => fetch(`${w.bridgeBase}/reply/conv-3`);
  for (const text of ["2+2?", "Capital of France?", "2+2?", "Capital of France?"]) await deliver(text);
  assert.equal((await call("read_messages")).messages.length, 2);
  const sent = await call("send_message", { text: "4" });
  assert.deepEqual([sent.in_reply_to, sent.still_waiting], ["2+2?", 1]);
  assert.equal((await poll()).status, 204); // BIRDaemon is waiting on the other message now.
  await deliver("2+2?");
  assert.equal((await (await poll()).json()).text, "4");
  await deliver("Capital of France?");
  assert.equal((await call("send_message", { text: "Paris" })).in_reply_to, "Capital of France?");
  assert.equal((await (await poll()).json()).text, "Paris");
});

test("a sender who is not a test account is never shown and gets no reply", async (t) => {
  const w = await world(t);
  const { tokens } = await w.signIn();
  await fetch(`${w.bridgeBase}/message`, { method: "POST", body: JSON.stringify({ conversation_id: "conv-2", sender_did: STRANGER, text: "private words" }) });
  assert.deepEqual((await w.call(tokens.access_token, "list_conversations", {})).conversations, []);
  assert.deepEqual(await (await fetch(`${w.bridgeBase}/reply/conv-2`)).json(), { status: "ready", text: "" });
  assert.throws(() => new Bridge({ allowedSenders: [] }), /allowedSenders/);
  assert.throws(() => new Bridge({ allowedSenders: ["*"] }), /allowedSenders/);
});

test("web pages cannot reach the BIRDaemon listener", async (t) => {
  const w = await world(t);
  const status = (headers, where = "/reply/x") =>
    new Promise((resolve, reject) => {
      http.request(`${w.bridgeBase}${where}`, { headers }, (res) => resolve(res.resume().statusCode)).on("error", reject).end();
    });
  assert.equal(await status({ origin: "https://evil.example" }), 403);
  assert.equal(await status({ host: "rebound.evil.example" }), 403);
  assert.equal(await status({ "sec-fetch-site": "cross-site" }), 403);
  assert.equal(await status({}, "/reply/%"), 400);
  assert.equal(await status({}), 204);
});
