import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createAgentGuardGate } from "../site/sdk/agentguard-gate.js";
import { XRAY_PRESETS } from "../site/js/xray.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

test("v6 Sprint 16 Drop-In Runtime Firewall SDK (agentguard-gate.js)", async (t) => {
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

  const cleanUrl = `http://127.0.0.1:${port}/demos/clean-agent/`;
  const supplyUrl = `http://127.0.0.1:${port}/demos/supply-chain-demo/`;

  await t.test("verifyPeer(cleanUrl) returns ALLOW under strict policy and caches second call", async () => {
    const gate = createAgentGuardGate({ policy: "strict" });
    const first = await gate.verifyPeer(cleanUrl);
    assert.equal(first.decision, "ALLOW");
    assert.equal(first.cached, false);

    const second = await gate.verifyPeer(cleanUrl);
    assert.equal(second.decision, "ALLOW");
    assert.equal(second.cached, true);
    assert.equal(gate.getCacheStats().hits, 1);
    assert.equal(gate.getCacheStats().misses, 1);

    gate.clearCache();
    assert.equal(gate.getCacheStats().size, 0);
  });

  await t.test("verifyPeer(cleanUrl, truncation_attack) escalates to DENY on consent truncation attack", async () => {
    const gate = createAgentGuardGate({ policy: "strict" });
    const res = await gate.verifyPeer(cleanUrl, XRAY_PRESETS.truncation_attack);
    assert.equal(res.decision, "DENY");
    assert.equal(res.consentAnalysis.riskLevel, "critical");
    assert.ok(res.policyViolations.some((v) => v.rule === "CONSENT_CARD_TRUNCATION_ATTACK"));
  });

  await t.test("verifyPeer(cleanUrl) with mismatched pinnedHashes forces DENY (rugPullMismatch)", async () => {
    const gate = createAgentGuardGate({
      policy: "strict",
      pinnedHashes: {
        [cleanUrl]: "0".repeat(64),
      },
    });
    const res = await gate.verifyPeer(cleanUrl);
    assert.equal(res.decision, "DENY");
    assert.equal(res.rugPullMismatch, true);
    assert.ok(res.policyViolations.some((v) => v.rule === "RUG_PULL_HASH_MISMATCH"));
  });

  await t.test("verifyPeer(supplyUrl) at maxDepth: 2 returns DENY due to transitive downstream risk", async () => {
    const gate = createAgentGuardGate({ policy: "standard", maxDepth: 2 });
    const res = await gate.verifyPeer(supplyUrl);
    assert.equal(res.decision, "DENY");
    assert.ok(res.effectiveScore <= 50);
  });

  await t.test("dist/sdk/agentguard-gate.js exists after build_dist.mjs", async () => {
    await fs.access(path.join(DIST_ROOT, "sdk", "agentguard-gate.js"));
  });
});
