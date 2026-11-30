import { chromium, firefox, webkit } from 'playwright';
const engine = process.argv[3];
const browser = await ({ chromium, firefox, webkit }[engine]).launch({ headless: true });
try {
  const page = await browser.newPage();
  const results = [];
  await page.exposeFunction('recordWorkerResult', result => results.push(result));
  await page.addInitScript(() => {
    const OriginalWorker = window.Worker;
    window.Worker = class extends OriginalWorker {
      constructor(...args) {
        super(...args);
        this.addEventListener('message', ({ data }) => {
          if (data.nonces !== undefined) window.recordWorkerResult(data);
        });
      }
    };
  });
  page.on('pageerror', error => console.error(error));
  const verified = page.waitForResponse(response => response.url().includes('/pass-challenge?'), { timeout: 60000 });
  await page.goto(process.argv[2]);
  const response = await verified;
  if (response.status() !== 200 || (await response.text()) !== 'verified') {
    throw new Error(`Go verifier rejected ${engine} proof: ${response.status()} ${await response.text()}`);
  }
  if (results.length !== 1) throw new Error(`expected one worker result, got ${results.length}`);
  const result = results[0];
  const expected = result.nonces.reduce((sum, nonce, index) => sum + result.epochs[index] * 2 ** 32 + (Math.floor(nonce / 4) + 1) * 4, 0);
  if (result.attempts !== expected) throw new Error(`attempts=${result.attempts}, want ${expected}`);
  if (result.semanticsVersion !== 2) throw new Error('missing worker semantics version');
  // Exercise the worker's stale-module boundary without starting the page solver.
  const stale = await browser.newPage();
  await stale.route(/\/main\.js\?/, route => route.fulfill({ contentType: 'text/javascript', body: '' }));
  await stale.goto(process.argv[2]);
  for (const version of [undefined, result.semanticsVersion + 1]) {
    const error = await stale.evaluate(async version => {
      const info = JSON.parse(document.getElementById('soteria_info').textContent);
      const module = await WebAssembly.compileStreaming(fetch(info.wasmURL));
      const request = Uint8Array.from(info.request.match(/../g), byte => parseInt(byte, 16));
      return new Promise((resolve, reject) => {
        const worker = new Worker(info.workerURL);
        const timeout = setTimeout(() => { worker.terminate(); reject(new Error('worker mismatch timed out')); }, 5000);
        worker.onmessage = ({ data }) => {
          clearTimeout(timeout);
          worker.terminate();
          resolve(data.error);
        };
        worker.postMessage({ module, request, semanticsVersion: version });
      });
    }, version);
    if (!error?.includes('semantics')) throw new Error(`expected worker compatibility error, got ${error}`);
  }
  console.log(`${engine}: browser worker proof accepted by Go Validate`);
} finally {
  await browser.close();
}
