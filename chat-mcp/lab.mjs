// Runs the chat-lab program: one child process, one JSON line per request.
import { spawn } from "node:child_process";
import readline from "node:readline";

const START_MS = 5 * 60_000;
const REQUEST_MS = 4 * 60_000;
// Clients give up on a silent call after about a minute, so say "still starting" first.
const WAIT_MS = 45_000;
const KILL_MS = 10_000;

export class Lab {
  #child = null;
  #ready = null;
  #waiting = new Map();
  #nextId = 1;
  #idleTimer = null;

  constructor({ command, args = [], idleMs = 30 * 60_000, startMs = START_MS, waitMs = WAIT_MS, requestMs = REQUEST_MS }) {
    Object.assign(this, { command, args, idleMs, startMs, waitMs, requestMs });
  }

  get running() {
    return this.#child !== null;
  }

  #start() {
    const child = spawn(this.command, this.args, {
      stdio: ["pipe", "pipe", "ignore"],
      // Only what the lab needs, so none of this server's settings reach it.
      env: Object.fromEntries(
        ["PATH", "HOME", "TMPDIR", "CLEAN_SLATE_PG_ADMIN_URL"].flatMap((k) => (process.env[k] ? [[k, process.env[k]]] : [])),
      ),
    });
    this.#child = child;
    this.#ready = new Promise((resolve, reject) => {
      const timer = setTimeout(() => fail(new Error("the chat lab did not start in time")), this.startMs);
      const fail = (error) => {
        clearTimeout(timer);
        reject(error);
        if (this.#child === child) {
          this.#child = null;
          this.#ready = null;
          for (const { reject: rejectRequest } of this.#waiting.values()) rejectRequest(error);
          this.#waiting.clear();
        }
        this.#end(child);
      };
      child.on("error", (error) => fail(new Error(`could not run the chat lab: ${error.message}`)));
      child.on("exit", () => fail(new Error("the chat lab stopped")));
      child.stdin.on("error", () => {});
      readline.createInterface({ input: child.stdout }).on("line", (line) => {
        let message;
        try {
          message = JSON.parse(line);
        } catch {
          return; // Libraries may print to stdout too.
        }
        if (message?.ready) {
          clearTimeout(timer);
          resolve(message);
        } else if (message?.fatal) {
          fail(new Error(`the chat lab could not start: ${message.fatal}`));
        } else if (this.#waiting.has(message?.id)) {
          const { resolve: answer, reject: refuse } = this.#waiting.get(message.id);
          this.#waiting.delete(message.id);
          message.error ? refuse(new Error(message.error)) : answer(message.result);
        }
      });
    });
    this.#ready.catch(() => {});
  }

  /** Closing stdin lets the lab drop its database; the signals are for a stuck one. */
  #end(child) {
    if (child.exitCode !== null || child.signalCode !== null || !child.pid) return;
    child.stdin.end();
    child.kill("SIGTERM");
    setTimeout(() => child.kill("SIGKILL"), KILL_MS).unref();
  }

  async #started() {
    let timer;
    const late = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("the chat lab is still starting; try again in a minute")), this.waitMs);
    });
    try {
      await Promise.race([this.#ready, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  async request(op) {
    if (!this.#child) this.#start();
    clearTimeout(this.#idleTimer);
    const child = this.#child;
    await this.#started();
    const id = this.#nextId++;
    try {
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.#waiting.delete(id);
          reject(new Error("the chat lab took too long, so it was stopped; the next call starts a new one"));
          this.stop();
        }, this.requestMs);
        const settle = (done) => (value) => {
          clearTimeout(timer);
          done(value);
        };
        this.#waiting.set(id, { resolve: settle(resolve), reject: settle(reject) });
        child.stdin.write(`${JSON.stringify({ id, ...op })}\n`);
      });
    } finally {
      clearTimeout(this.#idleTimer);
      if (this.#waiting.size === 0) {
        this.#idleTimer = setTimeout(() => this.stop(), this.idleMs);
        this.#idleTimer.unref();
      }
    }
  }

  async stop() {
    clearTimeout(this.#idleTimer);
    const child = this.#child;
    if (!child) return;
    const exited = new Promise((resolve) => child.once("exit", resolve));
    this.#end(child);
    await exited;
  }
}
