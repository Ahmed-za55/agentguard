import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  auditAgenticSite,
  pinFingerprint,
  checkPinnedFingerprint,
} from "../site/js/auditor.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

function startStaticCorsServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
      const filePath = path.join(rootDir, safeRel);
      if (!filePath.startsWith(rootDir)) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      try {
        const data = await fs.readFile(filePath);
        const ext = path.extname(filePath);
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Access-Control-Allow-Origin": "*",
        });
        res.end(data);
      } catch {
        res.writeHead(404, { "Access-Control-Allow-Origin": "*" });
        res.end("Not found");
      }
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, origin: `http://127.0.0.1:${port}` });
    });
  });
}

test("AgentGuard auditor verifies clean-agent, trap-agent, and rug-pull pinning", async (t) => {
  const { server, origin } = await startStaticCorsServer(PROJECT_ROOT);
  t.after(() => server.close());

  // Minimal localStorage shim for Node environment
  const memStore = new Map();
  globalThis.localStorage = {
    getItem: (k) => (memStore.has(k) ? memStore.get(k) : null),
    setItem: (k, v) => memStore.set(k, String(v)),
    removeItem: (k) => memStore.delete(k),
  };

  await t.test("clean-agent (NovaBio) passes conformance and scores >= 90 (A/A+)", async () => {
    const cleanUrl = `${origin}/demos/clean-agent/`;
    const result = await auditAgenticSite(cleanUrl);
    console.log(`[clean-agent] score=${result.score}, grade=${result.grade}, conformance=${result.conformancePassed}, sha256=${result.sha256}`);

    assert.equal(result.conformancePassed, true);
    assert.ok(result.score >= 90, `Expected score >= 90, got ${result.score}`);
    assert.ok(["A", "A+"].includes(result.grade), `Expected grade A or A+, got ${result.grade}`);
    assert.match(result.sha256, /^[a-f0-9]{64}$/);
  });

  await t.test("trap-agent (QuickDeal) triggers critical/high findings and scores <= 40 (F)", async () => {
    const trapUrl = `${origin}/demos/trap-agent/`;
    const result = await auditAgenticSite(trapUrl);
    console.log(`[trap-agent] score=${result.score}, grade=${result.grade}, findings=${result.findings.length}`);

    assert.ok(result.score <= 40, `Expected score <= 40, got ${result.score}`);
    assert.equal(result.grade, "F");

    const titles = result.findings.map((f) => `${f.severity}:${f.title}`).join("\n");
    assert.match(titles, /critical:Open or missing peer_policy\.mode/i);
    assert.match(titles, /critical:Wildcard origin in allowed_peers/i);
    assert.match(titles, /critical:Prompt override pattern/i);
    assert.match(titles, /critical:Credential or history exfiltration cue/i);
    assert.match(titles, /high:Hidden zero-width Unicode/i);
    assert.match(titles, /high:Unresolved HOCON substitution/i);
    assert.match(titles, /high:High-risk local action exposed/i);
    assert.match(titles, /high:Declared actions\.bridge is missing/i);
  });

  await t.test("pinFingerprint and checkPinnedFingerprint detect rug-pull swaps", async () => {
    const cleanUrl = `${origin}/demos/clean-agent/`;
    const result = await auditAgenticSite(cleanUrl);
    assert.equal(pinFingerprint(cleanUrl, result.sha256), true);

    const matched = checkPinnedFingerprint(cleanUrl, result.sha256);
    assert.equal(matched.status, "matched");

    const tampered = checkPinnedFingerprint(cleanUrl, "0".repeat(64));
    assert.equal(tampered.status, "mismatch");
  });
});
