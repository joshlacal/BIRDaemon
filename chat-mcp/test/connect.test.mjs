// Runs connect.sh with a stand-in for the tailscale command.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const FAKE = `#!/usr/bin/env node
const fs = require("fs"), file = process.env.FAKE_TAILSCALE, args = process.argv.slice(2);
const web = JSON.parse(fs.readFileSync(file, "utf8"));
const host = "mac.example.ts.net";
if (args.join(" ") === "serve status --json") console.log(JSON.stringify(Object.keys(web).length ? { Web: web } : {}));
else if (args.join(" ") === "status --json") console.log(JSON.stringify({ Self: { DNSName: host + "." } }));
else if (args[0] === "funnel") {
  const port = args.find((arg) => arg.startsWith("--https=")).slice(8);
  if (args.at(-1) === "off") delete web[host + ":" + port];
  else web[host + ":" + port] = { Handlers: { "/": { Proxy: args.at(-1) } } };
  fs.writeFileSync(file, JSON.stringify(web));
} else process.exit(1);
`;

async function freePort() {
  const server = net.createServer().listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

test("connect.sh opens only a free port, only with a passphrase, and closes it again", async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "chat-mcp-connect-"));
  const bin = path.join(directory, "bin");
  const state = path.join(directory, "state");
  const serves = path.join(directory, "serves.json");
  fs.mkdirSync(bin);
  fs.mkdirSync(state);
  fs.writeFileSync(path.join(bin, "tailscale"), FAKE, { mode: 0o755 });
  const port = await freePort();
  fs.writeFileSync(path.join(state, "config.json"), JSON.stringify({ port, labCommand: path.join(bin, "tailscale") }));
  const terpscout = { "mac.example.ts.net:8443": { Handlers: { "/": { Proxy: "http://127.0.0.1:4321" } } } };
  fs.writeFileSync(serves, JSON.stringify(terpscout));
  const run = (args, input = "") =>
    spawnSync(path.join(here, "../connect.sh"), args, {
      input,
      encoding: "utf8",
      timeout: 30_000,
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, CHAT_MCP_STATE_DIR: state, FAKE_TAILSCALE: serves },
    });
  const open = () => JSON.parse(fs.readFileSync(serves, "utf8"));
  const health = () => fetch(`http://127.0.0.1:${port}/health`).then((answer) => answer.status, () => null);
  t.after(() => {
    run(["stop"]);
    fs.rmSync(directory, { recursive: true, force: true });
  });

  assert.match(run(["8443"], "a long enough passphrase\n").stderr, /already serves something else/);
  assert.match(run(["9000"]).stderr, /only offers ports/);
  assert.notEqual(run([], "short\n").status, 0);
  assert.deepEqual(open(), terpscout);
  assert.equal(await health(), null);

  for (const attempt of ["first", "again"]) {
    const { status, stdout, stderr } = run([], "a long enough passphrase\n");
    assert.equal(status, 0, `${attempt}: ${stderr}`);
    assert.match(stdout, /connector: https:\/\/mac\.example\.ts\.net:10000\/mcp/);
    assert.doesNotMatch(stdout + stderr, /a long enough passphrase/);
    assert.equal(await health(), 200);
  }
  assert.deepEqual(open()["mac.example.ts.net:10000"], { Handlers: { "/": { Proxy: `http://127.0.0.1:${port}` } } });

  // A server connect.sh didn't start must not be put online, or be called stopped.
  const pid = fs.readFileSync(path.join(state, "server.pid"), "utf8");
  fs.rmSync(path.join(state, "server.pid"));
  assert.match(run([], "a long enough passphrase\n").stderr, /already answers/);
  fs.writeFileSync(path.join(state, "server.pid"), pid);

  assert.equal(run(["stop"]).status, 0);
  assert.deepEqual(open(), terpscout);
  assert.equal(await health(), null);
});
