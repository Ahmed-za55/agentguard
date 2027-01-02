import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import * as sdk from "../site/sdk/index.js";

const expectedExports = [
  "createAgentGuardGate",
  "createZeroTrustRuntime",
  "createTaintEgressGuard",
  "createHostContainmentGuard",
  "createMcpSupplyChainGuard",
  "createDelegationGuard",
  "createRuntimeProvenanceSigner",
  "computeRiskScore",
  "createAutoTaintInstrumenter",
  "classifySensitiveData",
  "classificationDecision",
  "wrapPartnerClient",
  "wrapMcpToolCall",
  "normalizeDecision",
];

test("unified SDK entry point exports the existing gate and runtime modules", () => {
  for (const exportName of expectedExports) {
    assert.equal(typeof sdk[exportName], "function", `${exportName} is exported`);
  }
});

test("normalizeDecision produces a consistent decision shape", () => {
  assert.deepEqual(sdk.normalizeDecision({
    allowed: true,
    reasonCode: "POLICY_ALLOWED",
    reason: "Policy matched",
    source: "runtime",
  }), {
    allowed: true,
    decision: "ALLOW",
    reasonCode: "POLICY_ALLOWED",
    reason: "Policy matched",
    source: "runtime",
  });

  assert.deepEqual(sdk.normalizeDecision({ valid: false, reasonCode: "INVALID_SIGNATURE" }), {
    allowed: false,
    decision: "DENY",
    reasonCode: "INVALID_SIGNATURE",
    reason: null,
    source: null,
  });
});

test("site and dist unified SDK entry points are byte-identical", async () => {
  const [siteIndex, distIndex] = await Promise.all([
    readFile(new URL("../site/sdk/index.js", import.meta.url)),
    readFile(new URL("../dist/sdk/index.js", import.meta.url)),
  ]);
  assert.deepEqual(siteIndex, distIndex);
});
