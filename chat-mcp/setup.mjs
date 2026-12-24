// Sets the owner passphrase: node setup.mjs [https://public-address]
// Only its scrypt hash is stored, in config.json under the state directory.
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { Writable } from "node:stream";

import { hashPassphrase } from "./oauth.mjs";
import { stateDir } from "./server.mjs";

const publicBaseUrl = process.argv[2];
if (publicBaseUrl && new URL(publicBaseUrl).protocol !== "https:") throw new Error("the public address must be https");

const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
const prompt = readline.createInterface({ input: process.stdin, output: silent, terminal: process.stdin.isTTY });
process.stdout.write("New passphrase (at least 12 characters, not shown): ");
prompt.once("line", (passphrase) => {
  prompt.close();
  process.stdout.write("\n");
  if (passphrase.length < 12) {
    console.error("Too short; nothing was changed.");
    process.exitCode = 1;
    return;
  }
  const directory = stateDir();
  const file = path.join(directory, "config.json");
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const config = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  config.passphrase = hashPassphrase(passphrase);
  if (publicBaseUrl) config.publicBaseUrl = new URL(publicBaseUrl).origin;
  fs.writeFileSync(`${file}.tmp`, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(`${file}.tmp`, file);
  // A new passphrase signs out everything connected with the old one.
  fs.rmSync(path.join(directory, "state.json"), { force: true });
  console.log(`Saved to ${file}`);
});
