// Runs the chat-lab program: one child process, one JSON line per request.
import { spawn } from "node:child_process";
import readline from "node:readline";

const START_MS = 5 * 60_000;
const REQUEST_MS = 4 * 60_000;
// Clients give up on a silent call after about a minute, so say "still starting" first.
const WAIT_MS = 45_000;
const KILL_MS = 10_000;
// A lab stopped while it starts finishes that first, so it can remove its server and database.
const KILL_STARTING_MS = 90_000;
const MAX_ACTIVE = 10;

export class Lab {
  /** The live process: `child`, whether it is `starting`, and its `ready` promise. */
  #run = null;
  #waiting = new Map();
  #nextId = 1;
  #idleTimer = null;
  #active = 0;
  #turn = Promise.resolve();
  #stopping = null;

  constructor({ command, args = [], idleMs = 30 * 60_000, startMs = START_MS, waitMs = WAIT_MS, requestMs = REQUEST_MS }) {
    Object.assign(this, { command, args, idleMs, startMs, waitMs, requestMs });
  }

  get running() {
    return this.#run !== null;
  }

  #start() {
    const child = spawn(this.command, this.args, {
      stdio: ["pipe", "pipe", "ignore"],
      detached: true, // Its own process group, so a forced stop takes its chat server too.
      // Only what the lab needs, so none of this server's settings reach it.
      env: Object.fromEntries(
        ["PATH", "HOME", "TMPDIR", "CLEAN_SLATE_PG_ADMIN_URL"].flatMap((k) => (process.env[k] ? [[k, process.env[k]]] : [])),
      ),
    });
    const run = { child, starting: true, ready: null };
    this.#run = run;
    run.ready = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        fail(new Error("the chat lab did not start in time"));
        this.#end(run);
      }, this.startMs);
      const fail = (error) => {
        clearTimeout(timer);
        reject(error);
        if (this.#run !== run) return;
        this.#run = null;
        for (const { reject: refuse } of this.#waiting.values()) refuse(error);
        this.#waiting.clear();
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
          run.starting = false;
          resolve();
        } else if (message?.fatal) {
          fail(new Error(`the chat lab could not start: ${message.fatal}`));
          this.#end(run);
        } else if (this.#waiting.has(message?.id)) {
          const { resolve: answer, reject: refuse } = this.#waiting.get(message.id);
          this.#waiting.delete(message.id);
          message.error ? refuse(new Error(message.error)) : answer(message.result);
        }
      });
    });
    run.ready.catch(() => {});
  }

  /** Closing stdin and SIGTERM let the lab drop its database; SIGKILL is for a stuck one. */
  #end({ child, starting }) {
    if (child.exitCode !== null || child.signalCode !== null || !child.pid) return;
    child.stdin.end();
    child.kill("SIGTERM");
    const force = setTimeout(
      () => {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          // It has already gone.
        }
      },
      starting ? KILL_STARTING_MS : KILL_MS,
    );
    child.once("exit", () => clearTimeout(force));
  }

  async #started(run) {
    let timer;
    const late = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("the chat lab is still starting; try again in a minute")), this.waitMs);
    });
    try {
      await Promise.race([run.ready, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Sends one request; its time limit starts now, when nothing is ahead of it. */
  #ask(run, op) {
    if (this.#run !== run) throw new Error("the chat lab stopped");
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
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
      run.child.stdin.write(`${JSON.stringify({ id, ...op })}\n`);
    });
  }

  async request(op) {
    if (this.#active >= MAX_ACTIVE) throw new Error("the chat lab is busy; try again when its other requests are done");
    this.#active++;
    clearTimeout(this.#idleTimer);
    try {
      while (this.#stopping) await this.#stopping;
      if (!this.#run) this.#start();
      const run = this.#run;
      await this.#started(run);
      const answer = this.#turn.then(() => this.#ask(run, op));
      this.#turn = answer.catch(() => {});
      return await answer;
    } finally {
      this.#active--;
      if (this.#active === 0 && this.#run) {
        this.#idleTimer = setTimeout(() => this.stop(), this.idleMs);
        this.#idleTimer.unref();
      }
    }
  }

  stop() {
    clearTimeout(this.#idleTimer);
    if (this.#run && !this.#stopping) {
      const run = this.#run;
      const exited = new Promise((resolve) => {
        run.child.once("exit", resolve);
        run.child.once("error", resolve);
      });
      this.#end(run);
      this.#stopping = exited.then(() => {
        this.#stopping = null;
      });
    }
    return this.#stopping ?? Promise.resolve();
  }
}
