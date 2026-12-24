// Speaks chat-lab's line protocol without a chat server.
import readline from "node:readline";

if (process.argv[2] === "fatal") {
  console.log(JSON.stringify({ fatal: "no database" }));
  process.exit(1);
}
if (process.argv[2] === "slow") await new Promise((resolve) => setTimeout(resolve, 1500));
console.log("noise from a library");
console.log(JSON.stringify({ ready: true }));
for await (const line of readline.createInterface({ input: process.stdin })) {
  const { id, ...op } = JSON.parse(line);
  if (op.text === "hang") continue;
  if (op.text === "crash") process.exit(3);
  if (op.text?.startsWith("wait")) await new Promise((resolve) => setTimeout(resolve, 400));
  if (op.text === "refuse") console.log(JSON.stringify({ id, error: "refused" }));
  else if (op.op === "list_conversations") console.log(JSON.stringify({ id, result: { conversations: [{ conversation_id: "c1" }] } }));
  else console.log(JSON.stringify({ id, result: op }));
}
