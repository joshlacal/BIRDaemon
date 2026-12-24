// The OAuth 2.1 server in front of the chat tools: dynamic client registration,
// an owner passphrase on the consent page, PKCE (S256 only), and hashed tokens.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const CODE_MS = 5 * 60_000;
const ACCESS_MS = 24 * 3_600_000;
const REFRESH_MS = 90 * 24 * 3_600_000;
// Clients may repeat a refresh whose answer they never got.
const REFRESH_GRACE_MS = 60_000;
const MAX_CLIENTS = 50;
const MAX_PENDING = 200;
const PENDING_MS = 10 * 60_000;
const MAX_URI = 300;

const sha256 = (text) => crypto.createHash("sha256").update(text).digest("base64url");
const token = () => crypto.randomBytes(32).toString("base64url");
const sameText = (a, b) =>
  crypto.timingSafeEqual(
    crypto.createHash("sha256").update(String(a)).digest(),
    crypto.createHash("sha256").update(String(b)).digest(),
  );
const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function hashPassphrase(passphrase, salt = crypto.randomBytes(16).toString("base64url")) {
  return { salt, hash: crypto.scryptSync(passphrase, salt, 32).toString("base64url") };
}

export class OAuthError extends Error {
  constructor(status, code, description) {
    super(description);
    this.status = status;
    this.code = code;
  }
}

/** Counts events per source and overall, so one stranger cannot use up everyone's tries. */
class Limit {
  #events = [];

  constructor({ perSource, overall, windowMs }) {
    Object.assign(this, { perSource, overall, windowMs });
  }

  take(source, now) {
    this.#events = this.#events.filter((event) => now - event.at < this.windowMs);
    if (this.#events.length >= this.overall) return false;
    if (this.#events.filter((event) => event.source === source).length >= this.perSource) return false;
    this.#events.push({ source, at: now });
    return true;
  }

  forget(source) {
    this.#events = this.#events.filter((event) => event.source !== source);
  }
}

export class OAuth {
  #attempts = new Limit({ perSource: 10, overall: 100, windowMs: 60_000 });
  #registrations = new Limit({ perSource: 5, overall: MAX_PENDING, windowMs: PENDING_MS });
  // Registered but not yet approved with the passphrase. Never written to disk.
  #pending = new Map();
  #codes = new Map();

  constructor({ statePath, passphrase, redirectHosts, now = Date.now }) {
    if (!passphrase?.salt || !passphrase?.hash) throw new Error("no passphrase is set; run setup.mjs");
    this.statePath = statePath;
    this.passphrase = passphrase;
    this.redirectHosts = redirectHosts;
    this.now = now;
    const saved = fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, "utf8")) : null;
    // Clients approved with an earlier passphrase are not carried over.
    this.state = saved?.salt === passphrase.salt ? saved : { salt: passphrase.salt, clients: {}, access: {}, refresh: {} };
  }

  #save() {
    const now = this.now();
    for (const kind of ["access", "refresh"]) {
      for (const [hash, grant] of Object.entries(this.state[kind])) {
        if (grant.expires <= now) delete this.state[kind][hash];
      }
    }
    fs.mkdirSync(path.dirname(this.statePath), { recursive: true, mode: 0o700 });
    const temporary = `${this.statePath}.${process.pid}.tmp`;
    fs.writeFileSync(temporary, JSON.stringify(this.state), { mode: 0o600 });
    fs.renameSync(temporary, this.statePath);
  }

  metadata(base) {
    return {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      registration_endpoint: `${base}/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: ["chat"],
    };
  }

  #redirectAllowed(uri) {
    try {
      const url = new URL(uri);
      return uri.length <= MAX_URI && url.protocol === "https:" && !url.username && !url.hash && this.redirectHosts.includes(url.host);
    } catch {
      return false;
    }
  }

  register(body, source) {
    const uris = body?.redirect_uris;
    if (!Array.isArray(uris) || !uris.length || uris.length > 5 || !uris.every((uri) => this.#redirectAllowed(uri))) {
      throw new OAuthError(400, "invalid_redirect_uri", `redirect_uris must be https on ${this.redirectHosts.join(" or ")}`);
    }
    // Registration is open, as the MCP spec needs, so it is limited and kept in memory
    // until the owner approves the client.
    const now = this.now();
    if (!this.#registrations.take(source, now)) {
      throw new OAuthError(429, "slow_down", "Too many registrations. Wait ten minutes.");
    }
    for (const id of this.#pending.keys()) {
      if (this.#pending.size < MAX_PENDING) break;
      this.#pending.delete(id); // Oldest first; the overall limit keeps recent ones safe.
    }
    const id = token();
    const client = { name: String(body.client_name ?? "MCP client").slice(0, 60), redirect_uris: uris };
    this.#pending.set(id, client);
    return {
      client_id: id,
      client_name: client.name,
      redirect_uris: uris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    };
  }

  /** Checks an authorization request; a bad client or redirect never gets a redirect. */
  #checkRequest(q) {
    const id = q.client_id ?? "";
    const client = this.#pending.get(id) ?? (Object.hasOwn(this.state.clients, id) ? this.state.clients[id] : null);
    if (!client) throw new OAuthError(400, "invalid_client", "unknown client_id; remove the connector and add it again");
    if (!client.redirect_uris.includes(q.redirect_uri)) {
      throw new OAuthError(400, "invalid_request", "redirect_uri does not match the registered one");
    }
    if (q.response_type !== "code") throw new OAuthError(400, "unsupported_response_type", "response_type must be code");
    if (q.code_challenge_method !== "S256" || !/^[\w-]{43}$/.test(q.code_challenge ?? "")) {
      throw new OAuthError(400, "invalid_request", "PKCE with S256 is required");
    }
    return client;
  }

  consentPage(q, error = "") {
    const client = this.#checkRequest(q);
    const hidden = ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method"]
      .map((name) => `<input type="hidden" name="${name}" value="${escapeHtml(q[name] ?? "")}">`)
      .join("");
    return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect the chat lab</title>
<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui;max-width:26rem;margin:12vh auto;padding:0 1rem}input,button{font:inherit;width:100%;box-sizing:border-box;padding:.6rem;margin:.4rem 0}</style>
<h1>Connect the chat lab</h1>
<p><b>${escapeHtml(client.name)}</b> at <b>${escapeHtml(new URL(q.redirect_uri).host)}</b> will be able to read and send messages in test chats. Test message text will be sent to it.</p>
${error ? `<p role="alert"><b>${escapeHtml(error)}</b></p>` : ""}
<form method="post" action="/oauth/authorize">${hidden}
<label>Passphrase<input name="passphrase" type="password" autocomplete="current-password" required autofocus></label>
<button>Connect</button></form></html>`;
  }

  /** Keeps an approved client, making room by dropping the oldest one without a grant. */
  #keep(id, client) {
    this.#pending.delete(id);
    const inUse = new Set(Object.values(this.state.refresh).map((grant) => grant.client));
    const unused = Object.keys(this.state.clients).filter((other) => other !== id && !inUse.has(other));
    while (Object.keys(this.state.clients).length >= MAX_CLIENTS && unused.length) {
      delete this.state.clients[unused.shift()];
    }
    this.state.clients[id] = client;
    this.#save();
  }

  /** Returns the redirect for a right passphrase. */
  approve(q, source) {
    const client = this.#checkRequest(q);
    const now = this.now();
    if (!this.#attempts.take(source, now)) throw new OAuthError(429, "slow_down", "Too many tries. Wait a minute.");
    const { hash } = hashPassphrase(String(q.passphrase ?? ""), this.passphrase.salt);
    if (!sameText(hash, this.passphrase.hash)) throw new OAuthError(401, "access_denied", "That passphrase is not right.");
    this.#attempts.forget(source);
    this.#keep(q.client_id, client);
    const code = token();
    this.#codes.set(sha256(code), {
      client: q.client_id,
      redirect_uri: q.redirect_uri,
      challenge: q.code_challenge,
      expires: now + CODE_MS,
    });
    const redirect = new URL(q.redirect_uri);
    redirect.searchParams.set("code", code);
    if (q.state) redirect.searchParams.set("state", q.state);
    return redirect.href;
  }

  /** `until` is when the owner has to enter the passphrase again. */
  #issue(client, until = this.now() + REFRESH_MS) {
    const [access, refresh] = [token(), token()];
    const expires = Math.min(this.now() + ACCESS_MS, until);
    this.state.access[sha256(access)] = { client, expires };
    this.state.refresh[sha256(refresh)] = { client, expires: until, until };
    this.#save();
    const expires_in = Math.floor((expires - this.now()) / 1000);
    return { access_token: access, token_type: "Bearer", expires_in, refresh_token: refresh, scope: "chat" };
  }

  exchange(body) {
    const invalid = (why) => new OAuthError(400, "invalid_grant", why);
    if (body.grant_type === "authorization_code") {
      const key = sha256(String(body.code ?? ""));
      const grant = this.#codes.get(key);
      this.#codes.delete(key);
      if (!grant || grant.expires <= this.now()) throw invalid("the code is unknown, used or expired");
      if (grant.client !== body.client_id || grant.redirect_uri !== body.redirect_uri) throw invalid("the code is for another client");
      if (!sameText(sha256(String(body.code_verifier ?? "")), grant.challenge)) throw invalid("PKCE check failed");
      return this.#issue(grant.client);
    }
    if (body.grant_type === "refresh_token") {
      const grant = this.state.refresh[sha256(String(body.refresh_token ?? ""))];
      if (!grant || grant.expires <= this.now() || grant.client !== body.client_id) throw invalid("the refresh token is unknown or expired");
      grant.expires = Math.min(grant.expires, this.now() + REFRESH_GRACE_MS);
      return this.#issue(grant.client, grant.until);
    }
    throw new OAuthError(400, "unsupported_grant_type", "use authorization_code or refresh_token");
  }

  authorized(header) {
    const bearer = /^Bearer ([\w-]{43})$/i.exec(String(header ?? "").trim())?.[1];
    const grant = bearer && this.state.access[sha256(bearer)];
    return Boolean(grant && grant.expires > this.now());
  }
}
