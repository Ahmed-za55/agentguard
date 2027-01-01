import test from "node:test";
import assert from "node:assert/strict";
import {
  createDelegationGuard,
  createRuntimeProvenanceSigner,
} from "../site/sdk/delegation-provenance-guard.js";

const agents = {
  A: { id: "A", permissions: ["read", "write"], sessionId: "session-1" },
  B: { id: "B", permissions: ["read"], sessionId: "session-1" },
  C: { id: "C", permissions: ["read"], sessionId: "session-1" },
  outsider: { id: "outsider", permissions: ["read"], sessionId: "session-2" },
};

test("delegation allows attenuated permissions and returns the full call chain", () => {
  const guard = createDelegationGuard({ agents, maxDepth: 4 });
  const result = guard.authorizeDelegation({
    fromAgentId: "A",
    toAgentId: "B",
    requestedPermissions: ["read"],
    sessionId: "session-1",
    callChain: ["A"],
  });

  assert.deepEqual(result, {
    allowed: true,
    decision: "ALLOW",
    reasonCode: "DELEGATION_AUTHORIZED",
    callChain: ["A", "B"],
  });
});

test("delegation denies privilege escalation and unknown agents", () => {
  const guard = createDelegationGuard({ agents });
  const escalation = guard.authorizeDelegation({
    fromAgentId: "A",
    toAgentId: "B",
    requestedPermissions: ["write"],
    sessionId: "session-1",
  });
  const unknown = guard.authorizeDelegation({
    fromAgentId: "A",
    toAgentId: "missing",
    requestedPermissions: ["read"],
    sessionId: "session-1",
  });

  assert.equal(escalation.decision, "DENY");
  assert.equal(escalation.reasonCode, "PRIVILEGE_ESCALATION_DENIED");
  assert.equal(unknown.reasonCode, "UNKNOWN_AGENT");
});

test("delegation denies cycles, depth overruns, and cross-session calls", () => {
  const guard = createDelegationGuard({ agents, maxDepth: 2 });
  const cycle = guard.authorizeDelegation({
    fromAgentId: "B",
    toAgentId: "A",
    requestedPermissions: ["read"],
    sessionId: "session-1",
    callChain: ["A", "B"],
  });
  const depth = guard.authorizeDelegation({
    fromAgentId: "B",
    toAgentId: "C",
    requestedPermissions: ["read"],
    sessionId: "session-1",
    callChain: ["A", "B"],
  });
  const isolation = guard.authorizeDelegation({
    fromAgentId: "A",
    toAgentId: "outsider",
    requestedPermissions: ["read"],
    sessionId: "session-1",
  });

  assert.equal(cycle.decision, "DENY");
  assert.equal(cycle.reasonCode, "DELEGATION_CYCLE_DETECTED");
  assert.equal(depth.decision, "DENY");
  assert.equal(depth.reasonCode, "MAX_DELEGATION_DEPTH_EXCEEDED");
  assert.equal(isolation.decision, "DENY");
  assert.equal(isolation.reasonCode, "SESSION_ISOLATION_VIOLATION");
});

test("signed decision verifies and accepted nonce is recorded", async () => {
  const signer = createRuntimeProvenanceSigner({
    policyVersion: "policy-1",
    runtimeVersion: "runtime-1",
  });
  const record = await signer.signDecision({
    agentId: "A",
    sessionId: "session-1",
    toolName: "read_file",
    decision: "ALLOW",
    reasonCode: "POLICY_ALLOWED",
    timestamp: 1000,
    ttlMs: 5000,
  });
  const seenNonces = new Set();
  const result = await signer.verifyDecision(record, { now: 2000, seenNonces });

  assert.deepEqual(result, { valid: true, reasonCode: "PROVENANCE_VERIFIED" });
  assert.equal(seenNonces.has(record.nonce), true);
});

test("signed decision rejects changed decision, tool, or agent fields", async () => {
  const signer = createRuntimeProvenanceSigner({
    policyVersion: "policy-1",
    runtimeVersion: "runtime-1",
  });
  const record = await signer.signDecision({
    agentId: "A",
    sessionId: "session-1",
    toolName: "read_file",
    decision: "ALLOW",
    reasonCode: "POLICY_ALLOWED",
    timestamp: 1000,
  });

  for (const change of [
    { decision: "DENY" },
    { toolName: "write_file" },
    { agentId: "B" },
  ]) {
    const result = await signer.verifyDecision({ ...record, ...change }, { now: 2000 });
    assert.deepEqual(result, { valid: false, reasonCode: "INVALID_SIGNATURE" });
  }
});

test("signed decision rejects policy/runtime mismatch, expiration, and nonce replay", async () => {
  const signer = createRuntimeProvenanceSigner({
    policyVersion: "policy-1",
    runtimeVersion: "runtime-1",
  });
  const record = await signer.signDecision({
    agentId: "A",
    sessionId: "session-1",
    toolName: "read_file",
    decision: "ALLOW",
    reasonCode: "POLICY_ALLOWED",
    timestamp: 1000,
    ttlMs: 5000,
  });
  const wrongPolicy = await signer.verifyDecision(record, {
    expectedPolicyVersion: "policy-2",
    now: 2000,
  });
  const wrongRuntime = await signer.verifyDecision(record, {
    expectedRuntimeVersion: "runtime-2",
    now: 2000,
  });
  const expired = await signer.verifyDecision(record, { now: 6000 });
  const seenNonces = new Set([record.nonce]);
  const replayed = await signer.verifyDecision(record, { now: 2000, seenNonces });

  assert.equal(wrongPolicy.reasonCode, "VERSION_MISMATCH");
  assert.equal(wrongRuntime.reasonCode, "VERSION_MISMATCH");
  assert.equal(expired.reasonCode, "PROVENANCE_EXPIRED");
  assert.equal(replayed.reasonCode, "PROVENANCE_REPLAYED");
});
