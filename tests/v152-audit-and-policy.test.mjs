import test from "node:test";
import assert from "node:assert/strict";
import {
  createRuntimeAuditLog,
  verifyAuditLogChain,
  POLICY_PROFILES,
  applyPolicyProfile,
} from "../site/sdk/agentguard-gate.js";

test("verifyAuditLogChain accepts a valid JSON round-tripped chain", async () => {
  const log = createRuntimeAuditLog({ sessionId: "s-export", agentId: "agent-x", policyVersion: "v1.5.2" });
  await log.record("request_lock", { decision: "ALLOW", violations: [] });
  await log.record("response_lock", { decision: "DENY", violations: [{ rule: "CANARY_LEAK_DETECTED" }] });
  const roundTripped = JSON.parse(JSON.stringify(log.getEntries()));
  const res = await verifyAuditLogChain(roundTripped);
  assert.deepEqual(res, { valid: true, brokenAt: null, length: 2, reason: null });
});

test("verifyAuditLogChain detects tampered decision, deleted middle entry, and reordered entries", async () => {
  const log = createRuntimeAuditLog({ sessionId: "s-tamper2", agentId: "agent-y", policyVersion: "v1.5.2" });
  await log.record("request_lock", { decision: "ALLOW", violations: [] });
  await log.record("response_lock", { decision: "DENY", violations: [{ rule: "CANARY_LEAK_DETECTED" }] });
  await log.record("action_lock", { decision: "ALLOW", violations: [] });
  const base = log.getEntries();

  const tampered = base.map((e, i) => (i === 1 ? { ...e, decision: "ALLOW" } : { ...e }));
  const r1 = await verifyAuditLogChain(tampered);
  assert.equal(r1.valid, false);
  assert.equal(r1.brokenAt, 1);
  assert.equal(r1.reason, "entry_hash_mismatch");

  const deleted = [base[0], base[2]];
  const r2 = await verifyAuditLogChain(deleted);
  assert.equal(r2.valid, false);
  assert.equal(r2.brokenAt, 1);
  assert.equal(r2.reason, "chain_linkage_mismatch");

  const reordered = [base[0], base[2], base[1]];
  const r3 = await verifyAuditLogChain(reordered);
  assert.equal(r3.valid, false);
  assert.equal(r3.brokenAt, 1);
  assert.equal(r3.reason, "chain_linkage_mismatch");
});

test("verifyAuditLogChain rejects non-array input cleanly", async () => {
  const res = await verifyAuditLogChain(null);
  assert.deepEqual(res, { valid: false, brokenAt: 0, length: 0, reason: "invalid_entries_array" });
});

test("applyPolicyProfile strict escalates REVIEW and REQUIRE_APPROVAL to DENY", () => {
  assert.ok(POLICY_PROFILES.strict);
  const r1 = applyPolicyProfile({ decision: "REVIEW", violations: [] }, "strict");
  assert.equal(r1.decision, "DENY");
  assert.equal(r1.originalDecision, "REVIEW");
  assert.equal(r1.escalatedByProfile, true);

  const r2 = applyPolicyProfile({ decision: "REQUIRE_APPROVAL", violations: [] }, "strict");
  assert.equal(r2.decision, "DENY");
  assert.equal(r2.originalDecision, "REQUIRE_APPROVAL");
});

test("applyPolicyProfile balanced preserves original decisions", () => {
  const r1 = applyPolicyProfile({ decision: "REVIEW", violations: [] }, "balanced");
  assert.equal(r1.decision, "REVIEW");
  assert.equal(r1.policyProfile, "balanced");
});

test("applyPolicyProfile audit_only allows with wouldBlock and records originalDecision", async () => {
  const applied = applyPolicyProfile({ decision: "DENY", violations: [{ rule: "CANARY_LEAK_DETECTED" }] }, "audit_only");
  assert.equal(applied.decision, "ALLOW");
  assert.equal(applied.originalDecision, "DENY");
  assert.equal(applied.wouldBlock, true);
  assert.equal(applied.policyProfile, "audit_only");

  const log = createRuntimeAuditLog({ sessionId: "s-audit-only", agentId: "agent-z", policyVersion: "v1.5.2" });
  await log.record("response_lock", applied);
  assert.equal((await verifyAuditLogChain(log.getEntries())).valid, true);
});

test("applyPolicyProfile throws on unknown profile name", () => {
  assert.throws(() => applyPolicyProfile({ decision: "ALLOW" }, "nonexistent"), /Unknown policy profile/);
});
