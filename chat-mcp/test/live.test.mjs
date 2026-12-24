// Every scenario against the real chat server and clients.
// Needs ./build-lab.sh and PostgreSQL: CHAT_LAB_LIVE=1 node --test test/live.test.mjs
import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Lab } from "../lab.mjs";
import { callTool } from "../tools.mjs";

test("the real lab passes every scenario and holds a conversation", { skip: !process.env.CHAT_LAB_LIVE }, async (t) => {
  const command = path.join(path.dirname(fileURLToPath(import.meta.url)), "../lab/target/debug/chat-lab");
  const lab = new Lab({ command, waitMs: 5 * 60_000 });
  t.after(() => lab.stop());
  for (const name of ["round_trip", "group_of_three", "offline_catch_up", "retry_same_message"]) {
    const outcome = await callTool({ lab }, "run_scenario", { name });
    t.diagnostic(JSON.stringify(outcome));
    assert.equal(outcome.passed, true, outcome.error);
  }
  const asked = await callTool({ lab }, "send_message", { text: "Can you read this?", to: ["bob"] });
  const { conversation_id } = asked;
  await callTool({ lab }, "send_message", { account: "bob", conversation_id, text: "Yes, I can" });
  const { messages } = await callTool({ lab }, "read_messages", { conversation_id, account: "alice" });
  assert.deepEqual(messages.map(({ from, text }) => [from, text]), [["alice", "Can you read this?"], ["bob", "Yes, I can"]]);
  await assert.rejects(callTool({ lab }, "read_messages", { conversation_id, account: "carol" }), /carol is not in conversation/);
});
