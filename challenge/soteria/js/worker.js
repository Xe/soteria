// Each worker owns one component instance and one active solver job.
import { instantiate } from "../../../target/components/soteria.js";

const STEP = 32;
const PROGRESS_INTERVAL = 100;

const compile = async (name) => {
  const response = await fetch(new URL(name, self.location.href));
  if (!response.ok) throw new Error(`fetching ${name}: HTTP ${response.status}`);
  try {
    return await WebAssembly.compileStreaming(response.clone());
  } catch {
    // Proxies sometimes replace application/wasm with another content type.
    return WebAssembly.compile(await response.arrayBuffer());
  }
};

self.onmessage = async ({ data: { request, semanticsVersion } }) => {
  try {
    const client = await instantiate(compile, {});
    if (semanticsVersion === undefined || client.semanticsVersion() !== semanticsVersion) {
      throw new Error("incompatible Soteria semantics version");
    }
    client.startSolve({
      ...request,
      seed: BigInt(request.seed),
      challenge: Uint8Array.from(request.challenge),
    });
    let lastPost = 0;
    for (;;) {
      const status = client.step(STEP);
      if (status === "done") break;
      const now = Date.now();
      if (now - lastPost >= PROGRESS_INTERVAL) {
        lastPost = now;
        const { solutions, lanes, attempts } = client.snapshot();
        postMessage({ attempts: Number(attempts), found: solutions.length, lanes });
      }
    }
    const { solutions, lanes, attempts } = client.snapshot();
    const fingerprint = client.fingerprint().toString(16).padStart(16, "0");
    postMessage({
      nonces: solutions.map((s) => s.nonce), epochs: solutions.map((s) => s.epoch),
      fingerprint, semanticsVersion, attempts: Number(attempts), found: solutions.length, lanes,
    });
  } catch (err) {
    postMessage({ error: String(err) });
  }
};
