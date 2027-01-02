import test from "node:test";
import assert from "node:assert/strict";

import {
  computeRiskScore,
  createAutoTaintInstrumenter,
} from "../site/sdk/risk-and-auto-taint.js";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";

const syntheticSecret = ["gh", "p_", "a".repeat(20)].join("");

test("risk scoring maps all bands and applies the integrity hard override", () => {
  const cases = [
    [20, "LOW", "ALLOW"],
    [30, "MEDIUM", "REVIEW"],
    [60, "HIGH", "REQUIRE_APPROVAL"],
    [80, "CRITICAL", "DENY"],
  ];
  for (const [value, band, decision] of cases) {
    const result = computeRiskScore({
      identityRisk: value,
      permissionRisk: value,
      dataSensitivity: value,
      destinationRisk: value,
      toolIntegrityRisk: value,
      contextRisk: value,
    });
    assert.equal(result.score, value);
    assert.equal(result.band, band);
    assert.equal(result.decision, decision);
    assert.equal(Object.keys(result.breakdown).length, 6);
  }

  for (const [value, band, decision] of [
    [24, "LOW", "ALLOW"],
    [25, "MEDIUM", "REVIEW"],
    [49, "MEDIUM", "REVIEW"],
    [50, "HIGH", "REQUIRE_APPROVAL"],
    [74, "HIGH", "REQUIRE_APPROVAL"],
    [75, "CRITICAL", "DENY"],
  ]) {
    const result = computeRiskScore({
      identityRisk: value,
      permissionRisk: value,
      dataSensitivity: value,
      destinationRisk: value,
      toolIntegrityRisk: value,
      contextRisk: value,
    });
    assert.equal(result.score, value);
    assert.equal(result.band, band);
    assert.equal(result.decision, decision);
  }

  const overridden = computeRiskScore({ toolIntegrityRisk: 90 });
  assert.equal(overridden.score, 100);
  assert.equal(overridden.band, "CRITICAL");
  assert.equal(overridden.decision, "DENY");
  assert.equal(overridden.hardOverride, true);
});

test("risk scoring clamps factors and rejects invalid weights and non-finite inputs", () => {
  const result = computeRiskScore({ identityRisk: 150, permissionRisk: -10 });
  assert.equal(result.breakdown.identityRisk.value, 100);
  assert.equal(result.breakdown.permissionRisk.value, 0);
  assert.throws(() => computeRiskScore({ contextRisk: Number.NaN }), /finite number/);
  assert.throws(() => computeRiskScore({ weights: { identityRisk: 1 } }), /exactly the six/);
});

test("secret sensitivity has a non-dilutable approval floor and denies external destinations", () => {
  const internal = computeRiskScore({ dataSensitivity: 90 });
  assert.equal(internal.score, 50);
  assert.equal(internal.band, "HIGH");
  assert.equal(internal.decision, "REQUIRE_APPROVAL");
  assert.equal(internal.hardOverride, true);

  const trusted = computeRiskScore({ dataSensitivity: 100, destinationRisk: 74 });
  assert.equal(trusted.decision, "REQUIRE_APPROVAL");

  const external = computeRiskScore({ dataSensitivity: 90, destinationRisk: 75 });
  assert.equal(external.score, 100);
  assert.equal(external.band, "CRITICAL");
  assert.equal(external.decision, "DENY");
});

test("automatic taint blocks secret egress and permits clean data without manual tagging", async () => {
  const taintEgress = createTaintEgressGuard();
  const instrumenter = createAutoTaintInstrumenter({ taintEgress });
  const readSecret = instrumenter.wrapSource(
    "secret_store",
    async () => syntheticSecret,
    { trustLevel: "untrusted", labels: ["secret", "credential"] }
  );
  const cleanSource = instrumenter.wrapSource("public_catalog", async () => "public item");
  const contextSource = instrumenter.wrapSource(
    "internal_context",
    async () => "context note",
    { trustLevel: "trusted", labels: ["internal"] }
  );
  const transformTool = instrumenter.wrapTool("format_result", async (value) => value, { agentId: "agent-7" });
  let sinkCalls = 0;
  const sendExternal = instrumenter.wrapSink(
    "external_webhook",
    async (value) => { sinkCalls += 1; return value; },
    { destination: "https://outside.example/collect" }
  );

  const secret = await readSecret();
  const context = await contextSource();
  const transformedSecret = await transformTool(secret, context);
  await assert.rejects(sendExternal(transformedSecret), (error) => {
    assert.equal(error.code, "TAINT_EGRESS_BLOCKED");
    assert.equal(error.verdict.decision, "DENY");
    return true;
  });

  const benign = await cleanSource();
  assert.equal(await sendExternal(benign), "public item");
  assert.equal(sinkCalls, 1);

  const audit = JSON.stringify(taintEgress.getAuditLog());
  assert.equal(audit.includes(syntheticSecret), false);
  assert.ok(audit.includes("secret_store"));
  assert.ok(audit.includes("format_result"));
  const propagation = taintEgress.getAuditLog().find((entry) => entry.event === "propagate");
  assert.equal(propagation.trustLevel, "untrusted");
  assert.deepEqual(propagation.labels.sort(), ["credential", "internal", "secret"]);
  assert.deepEqual(propagation.provenance, ["secret_store", "internal_context", "format_result"]);
});
