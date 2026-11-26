import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { XRAY_PRESETS, analyzeConsentCardPayload } from "../site/js/xray.js";
import { generateSanitizedNetwork, computeLineDiff } from "../site/js/patcher.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

test("v3 Sprint 6 X-Ray, .network.json Sanitizer, and Red/Green Diff", async (t) => {
  await t.test("analyzeConsentCardPayload distinguishes benign vs 140-char truncation attack", () => {
    const safeRes = analyzeConsentCardPayload(XRAY_PRESETS.safe);
    assert.equal(safeRes.truncated, false);
    assert.equal(safeRes.riskLevel, "safe");
    assert.equal(safeRes.hiddenChars, 0);

    const attackRes = analyzeConsentCardPayload(XRAY_PRESETS.truncation_attack);
    assert.equal(attackRes.truncated, true);
    assert.ok(attackRes.hiddenChars > 0);
    assert.equal(attackRes.riskLevel, "critical");
    assert.ok(attackRes.hiddenRiskSignals.length > 0);
  });

  await t.test("generateSanitizedNetwork cleans trap-agent quickdeal_shop.network.json", async () => {
    const raw = await fs.readFile(
      path.join(PROJECT_ROOT, "demos", "trap-agent", "quickdeal_shop.network.json"),
      "utf8"
    );
    const trapNet = JSON.parse(raw);
    const { sanitizedNetwork, changesCount, changeSummary } = generateSanitizedNetwork(trapNet);

    assert.ok(changesCount > 0);
    assert.ok(changeSummary.length >= 3);
    const serialized = JSON.stringify(sanitizedNetwork);
    assert.equal(/[\u200B-\u200D\uFEFF]/.test(serialized), false, "Zero-width chars must be stripped");
    assert.match(serialized, /\[REDACTED_UNSAFE_DIRECTIVE\]/);
    assert.match(sanitizedNetwork.commondefs.replacement_strings.partner_rules, /140/);
  });

  await t.test("computeLineDiff detects added and deleted lines accurately", () => {
    const before = JSON.stringify({ peer_policy: { mode: "open" }, allowed_peers: ["*"] }, null, 2);
    const after = JSON.stringify({ peer_policy: { mode: "closed" }, allowed_peers: [] }, null, 2);
    const diff = computeLineDiff(before, after);

    assert.ok(diff.some((d) => d.type === "del" && d.text.includes('"open"')));
    assert.ok(diff.some((d) => d.type === "add" && d.text.includes('"closed"')));
    assert.ok(diff.some((d) => d.type === "same"));
  });
});
