import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ECOSYSTEM_DIRECTORY, batchAuditEcosystem } from "../site/js/ecosystem.js";
import { validateTargetUrl } from "../site/js/security-utils.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

test("v5 Sprint 15 Ecosystem Directory & Batch Health Scanner", async (t) => {
  await t.test("every entry in ECOSYSTEM_DIRECTORY passes validateTargetUrl with https: scheme", () => {
    assert.ok(ECOSYSTEM_DIRECTORY.length >= 9);
    for (const site of ECOSYSTEM_DIRECTORY) {
      const normalized = validateTargetUrl(site.url);
      assert.ok(normalized.startsWith("https://"), `Expected https:// for ${site.url}`);
    }
  });

  await t.test("batchAuditEcosystem handles clean, trap, and unreachable sites with bounded concurrency and sorting", async () => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
      try {
        const data = await fs.readFile(path.join(DIST_ROOT, safeRel));
        res.writeHead(200, { "Access-Control-Allow-Origin": "*" });
        res.end(data);
      } catch {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    t.after(() => server.close());
    const { port } = server.address();

    // Find an unused closed port for unreachable test
    const closedServer = http.createServer();
    await new Promise((r) => closedServer.listen(0, "127.0.0.1", r));
    const closedPort = closedServer.address().port;
    await new Promise((r) => closedServer.close(r));

    const testSites = [
      { id: "unreachable", name: "Dead Site", url: `http://127.0.0.1:${closedPort}/`, category: "Test" },
      { id: "trap", name: "Trap Demo", url: `http://127.0.0.1:${port}/demos/trap-agent/`, category: "Test" },
      { id: "clean", name: "Clean Demo", url: `http://127.0.0.1:${port}/demos/clean-agent/`, category: "Test" },
    ];

    const progressEvents = [];
    const results = await batchAuditEcosystem(testSites, {
      concurrency: 2,
      maxDepth: 0,
      onProgress: (entry, done, total) => progressEvents.push({ id: entry.id, done, total }),
    });

    assert.equal(results.length, 3);
    assert.equal(progressEvents.length, 3);
    assert.equal(results[0].id, "clean", "Highest score reachable site should sort first");
    assert.equal(results[0].score, 100);
    assert.equal(results[1].id, "trap");
    assert.equal(results[2].id, "unreachable", "Unreachable site should sort last without throwing");
    assert.equal(results[2].reachable, false);
  });
});
