import test from "node:test";
import assert from "node:assert/strict";
import {
  evaluateDelegation,
  createDelegationTracker,
} from "../site/sdk/agentguard-gate.js";

test("evaluateDelegation allows attenuated child tool subset within maxDepth", () => {
  const res = evaluateDelegation({
    depth: 1,
    targetPeer: "summarizer",
    ancestors: ["root-agent"],
    parentTools: ["search", "read_doc", "send_email"],
    requestedTools: ["READ_DOC", "search"],
  }, { maxDepth: 3 });

  assert.equal(res.decision, "ALLOW");
  assert.deepEqual(res.grantedTools, ["read_doc", "search"]);
  assert.deepEqual(res.escalatedTools, []);
  assert.equal(res.violations.length, 0);
});

test("evaluateDelegation blocks child privilege escalation", () => {
  const res = evaluateDelegation({
    depth: 1,
    targetPeer: "helper",
    ancestors: ["root-agent"],
    parentTools: ["search"],
    requestedTools: ["search", "delete_database"],
  }, { maxDepth: 3 });

  assert.equal(res.decision, "DENY");
  assert.deepEqual(res.grantedTools, []);
  assert.deepEqual(res.escalatedTools, ["delete_database"]);
  assert.ok(res.violations.some((v) => v.rule === "CHILD_PRIVILEGE_ESCALATION"));
});

test("evaluateDelegation blocks delegation depth overflow", () => {
  const res = evaluateDelegation({
    depth: 4,
    targetPeer: "deep-agent",
    ancestors: ["a", "b", "c", "d"],
    parentTools: ["read"],
    requestedTools: ["read"],
  }, { maxDepth: 3 });

  assert.equal(res.decision, "DENY");
  assert.ok(res.violations.some((v) => v.rule === "DELEGATION_DEPTH_EXCEEDED"));
});

test("evaluateDelegation blocks circular peer delegation", () => {
  const res = evaluateDelegation({
    depth: 2,
    targetPeer: "Planner",
    ancestors: ["root", "planner", "worker"],
    parentTools: ["read"],
    requestedTools: ["read"],
  }, { maxDepth: 5 });

  assert.equal(res.decision, "DENY");
  assert.ok(res.violations.some((v) => v.rule === "DELEGATION_CYCLE_DETECTED"));
});

test("createDelegationTracker enforces call budget across chain", () => {
  const tracker = createDelegationTracker({ maxDepth: 3, maxCalls: 2 });
  const r1 = tracker.delegate({ depth: 1, targetPeer: "a", ancestors: ["root"], parentTools: ["read"], requestedTools: ["read"] });
  const r2 = tracker.delegate({ depth: 1, targetPeer: "b", ancestors: ["root"], parentTools: ["read"], requestedTools: ["read"] });
  const r3 = tracker.delegate({ depth: 1, targetPeer: "c", ancestors: ["root"], parentTools: ["read"], requestedTools: ["read"] });

  assert.equal(r1.decision, "ALLOW");
  assert.equal(r2.decision, "ALLOW");
  assert.equal(r3.decision, "DENY");
  assert.ok(r3.violations.some((v) => v.rule === "DELEGATION_BUDGET_EXCEEDED"));
  assert.deepEqual(tracker.getStatus(), { callsUsed: 2, maxCalls: 2, maxDepth: 3, remainingCalls: 0 });
});

test("evaluateDelegation handles empty inputs safely without granting tools", () => {
  const res = evaluateDelegation();
  assert.equal(res.decision, "ALLOW");
  assert.deepEqual(res.grantedTools, []);
  assert.equal(res.runtimeScope, "inspected_payload_only");
});
