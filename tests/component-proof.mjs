// Used by Go integration tests: solve exactly the typed page input with jco.
import { readFile } from "node:fs/promises";
import { instantiate } from "../target/components/soteria.js";

let text = "";
for await (const chunk of process.stdin) text += chunk;
const input = JSON.parse(text);
input.seed = BigInt(input.seed);
input.challenge = Uint8Array.from(input.challenge);
const client = await instantiate(async (name) => WebAssembly.compile(await readFile(new URL(`../target/components/${name}`, import.meta.url))), {});
client.startSolve(input);
const snapshots = [];
for (let i = 0; i < 100000; i++) {
  const status = client.step(32);
  const snapshot = client.snapshot();
  snapshots.push({ ...snapshot, attempts: Number(snapshot.attempts) });
  if (status === "done") break;
  if (i === 99999) throw new Error("solver did not finish");
}
client.startSearch(input, 16);
client.step(100);
const best = client.snapshot();
console.log(JSON.stringify({ fingerprint: client.fingerprint().toString(16).padStart(16, "0"), snapshots, best: { ...best, attempts: Number(best.attempts) } }));
