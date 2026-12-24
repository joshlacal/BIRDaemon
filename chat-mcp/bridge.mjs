// The reply service BIRDaemon expects on 127.0.0.1:8789. BIRDaemon posts each
// decrypted message to /message, then polls /reply/<conversation> for the answer.
//
// Only senders on the allowlist are kept and shown. Anyone else's text is dropped
// at once and BIRDaemon is told there is no reply, so it sends nothing and moves on.
// Messages live in memory only.
import http from "node:http";

const MAX_BODY = 64 * 1024;
const MAX_HISTORY = 100;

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

  receive({ conversation_id: id, sender_did: sender, text }) {
    if (typeof id !== "string" || !id || typeof sender !== "string" || typeof text !== "string") {
      throw new Error("conversation_id, sender_did and text are required");
    }
    if (!this.allowed.has(sender)) {
      this.#dropped.add(id);
      return;
    }
    this.#dropped.delete(id);
    const conversation = this.#conversations.get(id) ?? { messages: [], pending: null, reply: null };
    this.#conversations.set(id, conversation);
    // BIRDaemon posts the same message again after five minutes without a reply.
    if (conversation.pending?.from === sender && conversation.pending.text === text) return;
    conversation.pending = { from: sender, text, received_at_ms: Date.now() };
    conversation.reply = null;
    this.#remember(conversation, conversation.pending);
  }

  #remember(conversation, message) {
    conversation.messages.push(message);
    if (conversation.messages.length > MAX_HISTORY) conversation.messages.shift();
  }

  /** The answer for BIRDaemon's next poll, or null while there is none. */
  takeReply(id) {
    if (this.#dropped.delete(id)) return "";
    const conversation = this.#conversations.get(id);
    if (!conversation || conversation.reply === null) return null;
    const { reply } = conversation;
    conversation.reply = null;
    conversation.pending = null;
    return reply;
  }

  list() {
    return [...this.#conversations].map(([conversation_id, { messages, pending, reply }]) => ({
      account: "birdaemon",
      conversation_id,
      messages: messages.length,
      waiting_for_reply: pending !== null && reply === null,
    }));
  }

  read(id, limit = 50) {
    return { read_as: "birdaemon", conversation_id: id, messages: this.#conversations.get(id).messages.slice(-limit) };
  }

  send(id, text) {
    const conversation = this.#conversations.get(id);
    if (!conversation.pending) throw new Error("BIRDaemon can only answer, and no message is waiting in this conversation");
    if (conversation.reply !== null) throw new Error("a reply is already on its way");
    conversation.reply = text;
    this.#remember(conversation, { from: "birdaemon", text, received_at_ms: Date.now() });
    return { conversation_id: id, handed_to_birdaemon: true };
  }

  listener() {
    return http.createServer(async (req, res) => {
      const answer = (status, body) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(body === undefined ? undefined : JSON.stringify(body));
      };
      // A web page in a browser on this machine must not be able to post here.
      if (req.headers.origin !== undefined || !/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host ?? "")) {
        return answer(403, { error: "local programs only" });
      }
      const poll = req.method === "GET" && /^\/reply\/([^/?]+)$/.exec(req.url);
      if (poll) {
        const text = this.takeReply(decodeURIComponent(poll[1]));
        return text === null ? answer(204) : answer(200, { status: "ready", text });
      }
      if (req.method !== "POST" || req.url !== "/message") return answer(404, { error: "not found" });
      try {
        this.receive(JSON.parse(await readBody(req, MAX_BODY)));
        answer(200, { status: "queued" });
      } catch (error) {
        answer(400, { error: error.message });
      }
    });
  }
}

export async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new Error("the request is too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}
