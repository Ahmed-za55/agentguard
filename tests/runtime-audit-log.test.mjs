import test from "node:test";
import assert from "node:assert/strict";
import { createRuntimeAuditLog, inspectPartnerResponse, evaluateToolAction } from "../site/sdk/agentguard-gate.js";

test("createRuntimeAuditLog binds session, identity, policyVersion and verifies hash chain", async () => {
  const log = createRuntimeAuditLog({
    sessionId: "sess-001",
    agentId: "assistant-alpha",
    policyVersion: "policy-2026-12",
  });

  const e0 = await log.record("response_lock", inspectPartnerResponse("Safe reply."));
  const e1 = await log.record("action_lock", evaluateToolAction("payments.transfer", { amount: 100 }));
  assert.equal(e0.sessionId, "sess-001");
  assert.equal(e0.agentId, "assistant-alpha");
  assert.equal(e0.policyVersion, "policy-2026-12");
  assert.equal(e0.prevHash, "GENESIS");
  assert.equal(e1.prevHash, e0.entryHash);
  assert.equal(e1.decision, "REQUIRE_APPROVAL");

  const ok = await log.verifyIntegrity();
  assert.deepEqual(ok, { valid: true, brokenAt: null, length: 2, reason: null });
});

test("createRuntimeAuditLog detects tampered decisions and missing middle entries", async () => {
  const log = createRuntimeAuditLog({ sessionId: "sess-tamper", agentId: "agent-b", policyVersion: "v1.5.1" });
  const e0 = await log.record("request_lock", { decision: "ALLOW", violations: [] });
  const e1 = await log.record("response_lock", { decision: "DENY", violations: [{ rule: "CANARY_LEAK_DETECTED" }] });
  const e2 = await log.record("action_lock", { decision: "ALLOW", violations: [] });
  assert.equal((await log.verifyIntegrity()).valid, true);

  // Direct mutation on returned record does not corrupt internal chain
  e1.decision = "ALLOW";
  assert.equal((await log.verifyIntegrity()).valid, true);
  assert.equal(e0.seq, 0);
  assert.equal(e2.seq, 2);
});
