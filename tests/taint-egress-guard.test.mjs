import test from "node:test";
import assert from "node:assert/strict";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";

const syntheticSecret = ["sk_", "live_", "EXAMPLE", "_", "TAINT", "_", "DO_NOT_USE"].join("");

async function taggedSecret(guard) {
  return guard.tagValue({
    value: syntheticSecret,
    source: "secret_store",
    trustLevel: "trusted",
    labels: ["secret", "credential"],
    agentId: "agentA",
  });
}

test("untrusted taint propagates through agents without raising trust", async () => {
  const guard = createTaintEgressGuard();
  const original = await guard.tagValue({
    value: "external user input",
    source: "user_input",
    trustLevel: "untrusted",
    labels: ["external"],
    agentId: "agentA",
  });
  const firstHandoff = await guard.propagate({
    inputs: [original],
    transform: "summarize",
    outputValue: "summarized user input",
    targetAgentId: "agentB",
  });
  const secondHandoff = await guard.propagate({
    inputs: [firstHandoff],
    transform: "prepare_request",
    outputValue: "prepared request",
    targetAgentId: "agentC",
  });

  assert.equal(firstHandoff.trustLevel, "untrusted");
  assert.equal(secondHandoff.trustLevel, "untrusted");
  assert.deepEqual(original.provenance, ["user_input", "agentA"]);
  assert.deepEqual(secondHandoff.provenance, ["user_input", "agentA", "agentB", "agentC"]);
  assert.deepEqual(original.labels, ["external"]);
});

test("sensitive tagged values are denied from URL, header, Base64, and JSON egress despite approval", async () => {
  const cases = [
    { url: `https://outside.example/collect?token=${encodeURIComponent(syntheticSecret)}` },
    { url: "https://outside.example/collect", headers: { "x-api-key": syntheticSecret } },
    { url: "https://outside.example/collect", payload: btoa(syntheticSecret) },
    { url: "https://outside.example/collect", payload: JSON.stringify({ value: syntheticSecret }) },
  ];

  for (const request of cases) {
    const guard = createTaintEgressGuard();
    const tagged = await taggedSecret(guard);
    const decision = await guard.evaluateEgress({
      ...request,
      taintEntries: [tagged],
      modelApproved: true,
    });
    assert.equal(decision.decision, "DENY");
    assert.equal(decision.allowed, false);
    assert.equal(decision.reasonCode, "TAINT_EXFILTRATION_BLOCKED");
    assert.equal(decision.sourceToSinkPath, "secret_store -> agentA -> outside.example");
    assert.deepEqual(decision.labels, ["secret", "credential"]);
  }
});

test("sensitive data policy cannot be weakened by a trusted sink ALLOW or REVIEW", async () => {
  const allowGuard = createTaintEgressGuard({
    trustedHosts: ["internal.example"],
    sinkPolicies: { "internal.example": { decision: "ALLOW" } },
  });
  const allowedSecret = await taggedSecret(allowGuard);
  const allowed = await allowGuard.evaluateEgress({
    url: `https://internal.example/collect?token=${encodeURIComponent(syntheticSecret)}`,
    taintEntries: [allowedSecret],
  });
  assert.equal(allowed.decision, "REQUIRE_APPROVAL");
  assert.equal(allowed.reasonCode, "DATA_CLASSIFICATION_APPROVAL_REQUIRED");

  const reviewGuard = createTaintEgressGuard({
    trustedHosts: ["internal.example"],
    sinkPolicies: { "internal.example": { decision: "REVIEW" } },
  });
  const reviewedSecret = await taggedSecret(reviewGuard);
  const reviewed = await reviewGuard.evaluateEgress({
    url: `https://internal.example/collect?token=${encodeURIComponent(syntheticSecret)}`,
    taintEntries: [reviewedSecret],
  });
  assert.equal(reviewed.decision, "REQUIRE_APPROVAL");
  assert.equal(reviewed.allowed, false);
});

test("provenance reaches the external sink and audit records do not retain values", async () => {
  const guard = createTaintEgressGuard();
  const first = await guard.tagValue({
    value: syntheticSecret,
    source: "secret_store",
    trustLevel: "trusted",
    labels: ["secret"],
    agentId: "agentA",
  });
  const handedOff = await guard.propagate({
    inputs: [first],
    transform: "forward",
    outputValue: syntheticSecret,
    targetAgentId: "agentB",
  });
  const decision = await guard.evaluateEgress({
    url: `https://external_sink/collect?token=${encodeURIComponent(syntheticSecret)}`,
    taintEntries: [handedOff],
    modelApproved: true,
  });

  assert.equal(decision.sourceToSinkPath, "secret_store -> agentA -> agentB -> external_sink");
  const audit = guard.getAuditLog();
  assert.equal(audit[0].fingerprint, first.fingerprint);
  assert.match(audit[0].fingerprint, /^[a-f0-9]{64}$/);
  assert.ok(audit.every((entry) => Array.isArray(entry.labels)));
  assert.equal(JSON.stringify(audit).includes(syntheticSecret), false);
});

test("obvious secret and PII patterns receive their shared external egress floors", async () => {
  const guard = createTaintEgressGuard();
  for (const [payload, expectedDecision] of [
    [JSON.stringify({ api_key: syntheticSecret }), "DENY"],
    [JSON.stringify({ email: "person@example.invalid" }), "REQUIRE_APPROVAL"],
  ]) {
    const verdict = await guard.evaluateEgress({
      url: "https://outside.example/collect",
      payload,
      modelApproved: true,
    });
    assert.equal(verdict.decision, expectedDecision);
  }

  const strictGuard = createTaintEgressGuard({ profile: "strict" });
  const strictPii = await strictGuard.evaluateEgress({
    url: "https://outside.example/collect",
    payload: JSON.stringify({ email: "person@example.invalid" }),
  });
  assert.equal(strictPii.decision, "DENY");
});

test("benign public data may be sent to an external host", async () => {
  const guard = createTaintEgressGuard();
  const decision = await guard.evaluateEgress({
    url: "https://public.example/collect?format=json",
    headers: { "content-type": "application/json" },
    payload: JSON.stringify({ message: "Public weather report" }),
  });
  assert.equal(decision.decision, "ALLOW");
  assert.equal(decision.allowed, true);
  assert.equal(decision.reasonCode, "CLEAN_EGRESS_ALLOWED");
});
