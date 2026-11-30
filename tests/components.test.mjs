import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { instantiate as client } from "../target/components/soteria.js";
import { instantiate as server } from "../target/components/server/server.js";

const load = (dir) => async (name) => WebAssembly.compile(await readFile(new URL(`../target/components/${dir}${name}`, import.meta.url)));
const input = () => ({
  seed: 0xfedcba9876543210n,
  params: { gadgets: 8, mix: { alu: 8, taps: 3, float: 2, memory: 3, lanes: 2, sha: 1 }, scratchpad: 256, threshold: 0x10000000, solutions: 3, chained: true, fold: true, fill: true, block: 8 },
  challenge: new Uint8Array(32).fill(7),
});
const failure = (kind) => (error) => error.payload === kind;

test("typed jco solve, owned snapshots and server verification agree", async () => {
  const c = await client(load(""), {});
  const s = await server(load("server/"), {});
  assert.equal(c.fingerprint(), s.fingerprint());
  assert.equal(c.semanticsVersion(), 2);
  assert.equal(s.semanticsVersion(), 2);
  for (const chained of [false, true]) {
    const value = input(); value.params.chained = chained;
    c.startSolve(value);
    c.step(1);
    const first = c.snapshot();
    const saved = structuredClone(first);
    for (let n = 0; ; n++) {
      assert.ok(n < 10000, "solver must finish");
      if (c.step(32) === "done") break;
    }
    assert.deepEqual(first, saved, "snapshot survives further calls");
    const proof = { input: value, solutions: c.snapshot().solutions };
    assert.equal(proof.solutions.length, 3);
    assert.equal(s.verify(proof), true);
    assert.equal(s.verify({ ...proof, solutions: [] }), false);
    assert.equal(c.step(32), "done");
  }
});

test("typed jco best-effort credit and errors", async () => {
  const c = await client(load(""), {});
  const s = await server(load("server/"), {});
  assert.throws(() => c.step(1), failure("no-job"));
  c.startSearch(input(), 16); c.step(100);
  const snapshot = c.snapshot();
  assert.equal(s.verifyBest({ input: input(), solutions: snapshot.solutions }), snapshot.estimate);
  assert.equal(s.verifyBest({ input: input(), solutions: [{ epoch: 0, nonce: 1 }, { epoch: 0, nonce: 1 }] }), 0);
  const bad = input(); bad.challenge = new Uint8Array(31);
  assert.throws(() => c.startSolve(bad), failure("invalid-challenge-length"));
  assert.throws(() => c.step(1), failure("no-job"));
  assert.equal(c.snapshot().solutions.length, 0);
  assert.throws(() => c.startSearch(input(), 1), failure("invalid-params"));
  assert.throws(() => c.startSearch(input(), 33), failure("invalid-params"));
  const invalid = input(); invalid.params.scratchpad = 300;
  assert.throws(() => s.verify({ input: invalid, solutions: [] }), failure("invalid-params"));
});
