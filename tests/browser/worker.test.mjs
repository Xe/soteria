import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';

const source = await readFile(new URL('../../challenge/soteria/js/worker.js', import.meta.url), 'utf8');

for (const attempts of [1n << 63n, (1n << 64n) - 1n]) {
  test(`worker preserves unsigned attempt counter ${attempts}`, async () => {
    const messages = [];
    const exports = {
      memory: { buffer: new ArrayBuffer(256) },
      soteria_semantics_version: () => 2,
      soteria_alloc: () => 128,
      soteria_solve: () => 0,
      soteria_step: () => 1,
      // JavaScript receives WASM i64 exports as signed BigInts.
      soteria_attempts: () => BigInt.asIntN(64, attempts),
      soteria_nonces: () => 0,
      soteria_epochs: () => 4,
      soteria_nonces_len: () => 1,
      soteria_lanes: () => 16,
      soteria_fingerprint: () => 0n,
    };
    const context = vm.createContext({
      self: {},
      postMessage: message => messages.push(message),
      WebAssembly: { instantiate: async () => ({ exports }) },
    });
    vm.runInContext(source, context);
    await context.self.onmessage({ data: { module: {}, request: new Uint8Array(84), semanticsVersion: 2 } });
    assert.equal(messages.length, 1);
    assert.equal(messages[0].error, undefined);
    assert.equal(messages[0].attempts, Number(attempts));
  });
}
