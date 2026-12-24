// The reply service BIRDaemon expects on 127.0.0.1:8789. BIRDaemon posts each
// decrypted message to /message, then polls /reply/<conversation> for the answer.
//
// Only senders on the allowlist are kept and shown. Anyone else's text is dropped
// at once and BIRDaemon is told there is no reply, so it sends nothing and moves on.
// Messages live in memory only.
import http from "node:http";

const MAX_BODY = 64 * 1024;
const MAX_HISTORY = 100;
const MAX_CHUNKS = 1000;
/** Slow or stuck senders are cut off. */
export const SERVER_LIMITS = { headersTimeout: 10_000, requestTimeout: 15_000, connectionsCheckingInterval: 5_000 };

export class Bridge {
  #conversations = new Map();
  #dropped = new Set();

  constructor({ allowedSenders }) {
    if (!allowedSenders?.length || !allowedSenders.every((did) => /^did:(plc:[a-z2-7]{24}|web:[\w.-]+)$/.test(did))) {
      throw new Error("birdaemon.allowedSenders must list the test accounts' DIDs");
    }
    this.allowed = new Set(allowedSenders);
  }

  has(id) {
    return this.#conversations.has(id);
  }

  receive({ conversation_id: id, sender_did: sender, text, message_id }) {
    if (typeof id !== "string" || !id || typeof sender !== "string" || typeof text !== "string") {
      throw new Error("conversation_id, sender_did and text are required");
    }
    if (!this.allowed.has(sender)) {
      this.#dropped.add(id);
      return;
    }
    this.#dropped.delete(id);
    const conversation = this.#conversations.get(id) ?? { messages: [], waiting: new Map(), polled: null };
    this.#conversations.set(id, conversation);
    // BIRDaemon waits five minutes for one answer, then posts its next unanswered
    // message, and later the first again. It sends no message id, so sender and text
    // tell them apart, and each answer is kept for the message it was written for.
    const key = message_id ?? JSON.stringify([sender, text]);
    conversation.polled = key;
    if (conversation.waiting.has(key)) return;
    const message = { from: sender, text, received_at_ms: Date.now() };
    conversation.waiting.set(key, { message, reply: null });
    if (conversation.waiting.size > MAX_HISTORY) conversation.waiting.delete(conversation.waiting.keys().next().value);
    this.#remember(conversation, message);
  }

  #unanswered(conversation) {
    return [...conversation.waiting.values()].filter(({ reply }) => reply === null);
  }

  #remember(conversation, message) {
    conversation.messages.push(message);
    if (conversation.messages.length > MAX_HISTORY) conversation.messages.shift();
  }

  /** The answer for BIRDaemon's next poll, or null while there is none. */
  takeReply(id) {
    if (this.#dropped.delete(id)) return "";
    const conversation = this.#conversations.get(id);
    const reply = conversation?.waiting.get(conversation.polled)?.reply ?? null;
    if (reply !== null) conversation.waiting.delete(conversation.polled);
    return reply;
  }

  list() {
    return [...this.#conversations].map(([conversation_id, conversation]) => ({
      account: "birdaemon",
      conversation_id,
      messages: conversation.messages.length,
      waiting_for_reply: this.#unanswered(conversation).length,
    }));
  }

  read(id, limit = 50) {
    return { read_as: "birdaemon", conversation_id: id, messages: this.#conversations.get(id).messages.slice(-limit) };
  }

  send(id, text) {
    const conversation = this.#conversations.get(id);
    const [oldest] = this.#unanswered(conversation);
    if (!oldest) throw new Error("BIRDaemon can only answer, and no message is waiting in this conversation");
    oldest.reply = text;
    this.#remember(conversation, { from: "birdaemon", text, received_at_ms: Date.now() });
    return {
      conversation_id: id,
      handed_to_birdaemon: true,
      in_reply_to: oldest.message.text,
      still_waiting: this.#unanswered(conversation).length,
    };
  }

  listener() {
    return http.createServer(SERVER_LIMITS, async (req, res) => {
      const answer = (status, body) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(body === undefined ? undefined : JSON.stringify(body));
      };
      // A web page in a browser on this machine must not be able to reach this.
      const browser = req.headers.origin !== undefined || req.headers["sec-fetch-site"] !== undefined;
      if (browser || !/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host ?? "")) {
        return answer(403, { error: "local programs only" });
      }
      try {
        const poll = req.method === "GET" && /^\/reply\/([^/?]+)$/.exec(req.url);
        if (poll) {
          const text = this.takeReply(decodeURIComponent(poll[1]));
          return text === null ? answer(204) : answer(200, { status: "ready", text });
        }
        if (req.method !== "POST" || req.url !== "/message") return answer(404, { error: "not found" });
        this.receive(JSON.parse(await readBody(req, MAX_BODY)));
        answer(200, { status: "queued" });
      } catch (error) {
        answer(400, { error: error.message });
      }
    });
  }
}

export async function readBody(req, limit) {
  // One buffer that doubles: a list of chunks would cost far more than `limit` when
  // someone sends the body a byte at a time.
  let body = Buffer.allocUnsafe(1024);
  let size = 0;
  let chunks = 0;
  for await (const chunk of req) {
    if (++chunks > MAX_CHUNKS || size + chunk.length > limit) throw new Error("the request is too large");
    if (size + chunk.length > body.length) {
      const larger = Buffer.allocUnsafe(Math.max(body.length * 2, size + chunk.length));
      body.copy(larger, 0, 0, size);
      body = larger;
    }
    chunk.copy(body, size);
    size += chunk.length;
  }
  return body.toString("utf8", 0, size);
}
