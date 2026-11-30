import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { chromium, firefox, webkit } from "playwright";
import net from "node:net";

const portServer = net.createServer();
await new Promise((resolve) => portServer.listen(0, "127.0.0.1", resolve));
const port = portServer.address().port;
await new Promise((resolve) => portServer.close(resolve));
const url = `http://127.0.0.1:${port}`;
const server = spawn("go", ["run", "./cmd/soteriabench", "--bind", `127.0.0.1:${port}`, "--difficulty", "8"], { detached: true, stdio: ["ignore", "pipe", "pipe"] });
let logs = "";
server.stdout.on("data", (chunk) => { logs += chunk; });
server.stderr.on("data", (chunk) => { logs += chunk; });
try {
  for (let tries = 0; ; tries++) {
    try { if ((await fetch(url)).ok) break; } catch {}
    if (tries === 199 || server.exitCode !== null) throw new Error(`server failed to start: ${logs}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  for (const [name, engine] of Object.entries({ chromium, firefox, webkit })) {
    await test(`${name}: browser worker proof passes Gravity (normal and MIME fallback)`, async () => {
      const browser = await engine.launch({ headless: true });
      try {
        for (const fallback of [false, true]) {
          const page = await browser.newPage();
          const errors = [];
          const assets = [];
          page.on("pageerror", (error) => errors.push(String(error)));
          page.on("request", (request) => { if (request.url().includes("/soteria/")) assets.push(request.url()); });
          if (fallback) {
            await page.route("**/*.wasm", async (route) => {
              const response = await route.fetch();
              await route.fulfill({ response, headers: { ...response.headers(), "content-type": "application/octet-stream" } });
            });
          }
          const verified = page.waitForResponse((response) => response.url().includes("pass-challenge?") && response.status() === 303, { timeout: 30000 });
          const start = logs.length;
          await page.goto(url);
          await verified;
          // The benchmark endpoint redirects even on failure; require its verdict too.
          for (let i = 0; i < 100 && !logs.slice(start).includes("solution verified"); i++) await new Promise((resolve) => setTimeout(resolve, 10));
          assert.match(logs.slice(start), /solution verified/);
          assert.doesNotMatch(logs.slice(start), /solution rejected/);
          assert.deepEqual(errors, []);
          assert.ok(assets.some((asset) => asset.endsWith("/soteria.core.wasm")));
          const versions = new Set(assets.map((asset) => new URL(asset).pathname.split("/soteria/")[1].split("/")[0]));
          assert.equal(versions.size, 1, "all dependencies share the versioned asset path");
          await page.close();
        }
      } finally { await browser.close(); }
    });
  }
} finally {
  try { process.kill(-server.pid, "SIGTERM"); } catch {}
}
