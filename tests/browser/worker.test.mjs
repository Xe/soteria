import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';

// Supply a typed component at the generated binding boundary. Real binding
// lifting is covered separately by component and browser integration tests.
const source = (await readFile(new URL('../../challenge/soteria/js/worker.js', import.meta.url), 'utf8')).replace(/^import .*;\n/m, '');
for (const attempts of [1n << 63n, (1n << 64n) - 1n]) {
  test(`worker displays unsigned typed attempt counter ${attempts}`, async () => {
    const messages = [];
    let input;
    const client = {
      semanticsVersion: () => 2,
      startSolve: (value) => { input = value; },
      step: () => 'done',
      snapshot: () => ({ solutions: [{ epoch: 42, nonce: 7 }], lanes: [], attempts }),
      fingerprint: () => 0xffffffffffffffffn,
    };
    const context = vm.createContext({ self: {}, postMessage: message => messages.push(message), instantiate: async () => client });
    vm.runInContext(source, context);
    await context.self.onmessage({ data: { request: { seed: '18446744073709551615', challenge: Array(32).fill(7), params: {} }, semanticsVersion: 2 } });
    assert.equal(messages.length, 1);
    assert.equal(messages[0].error, undefined);
    assert.equal(messages[0].attempts, Number(attempts));
    assert.equal(messages[0].epochs[0], 42);
    assert.equal(messages[0].nonces[0], 7);
    assert.equal(messages[0].fingerprint, 'ffffffffffffffff');
    assert.equal(input.seed, 0xffffffffffffffffn);
  });
}
