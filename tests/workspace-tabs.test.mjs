import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

test("v8 Sprint 23 4-Tab Enterprise Security Console & CSP Conformance", async (t) => {
  const html = fs.readFileSync(path.join(DIST_ROOT, "index.html"), "utf8");

  await t.test("dist/index.html contains accessible role=tablist, 4 tab buttons, and 4 role=tabpanel containers", () => {
    assert.ok(html.includes('role="tablist"'), "Missing role=tablist");

    const tabIds = ["tab-overview", "tab-topology", "tab-offense", "tab-crypto"];
    const panelIds = ["panel-overview", "panel-topology", "panel-offense", "panel-crypto"];

    for (const id of tabIds) {
      assert.ok(html.includes(`id="${id}"`), `Missing tab button ${id}`);
    }
    for (const id of panelIds) {
      assert.ok(html.includes(`id="${id}"`) && html.includes(`aria-labelledby="tab-${id.replace("panel-", "")}"`), `Missing tabpanel ${id}`);
    }

    const expectedSections = [
      "policy-section",
      "posture-section",
      "threat-matrix-section",
      "findings-section",
      "graph-section",
      "taint-section",
      "formal-section",
      "mcp-section",
      "redteam-section",
      "fuzzer-section",
      "xray-section",
      "did-section",
      "attestation-section",
      "merkle-section",
      "drift-section",
    ];
    for (const sec of expectedSections) {
      assert.ok(html.includes(`id="${sec}"`), `Missing section ${sec}`);
    }
  });

  await t.test("dist/index.html has zero inline onclick handlers (strict CSP compliance)", () => {
    assert.equal(/\bonclick\s*=/i.test(html), false, "Inline onclick= attribute violates strict CSP");
  });

  await t.test("dist/ preserves all MVP Profile 0.3, did:web, SDK, and bridge artifacts", () => {
    const requiredFiles = [
      ".nojekyll",
      "agent-manifest.json",
      "agentguard.network.json",
      "agent-mcp.json",
      "links.json",
      ".well-known/did.json",
      "demos/clean-agent/.well-known/did.json",
      "sdk/agentguard-gate.js",
      "bridge/action-bridge.html",
      "bridge/bridge-actions.js",
    ];
    for (const rel of requiredFiles) {
      assert.equal(fs.existsSync(path.join(DIST_ROOT, rel)), true, `Missing dist artifact: ${rel}`);
    }
  });
});
