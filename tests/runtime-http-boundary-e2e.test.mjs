import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  createCanaryToken,
  inspectOutgoingRequest,
  inspectPartnerResponse,
  evaluateToolAction,
  verifyPinnedDigest,
  checkPeerRecall,
  validatePublicTarget,
  createRuntimeAuditLog,
  verifyAuditLogChain,
} from "../site/sdk/agentguard-gate.js";

test("E2E HTTP boundary: blocks dangerous requests before they ever hit the peer server and preserves tamper-evident audit chain", async (t) => {
  let serverHits = 0;
  const server = http.createServer((req, res) => {
    serverHits += 1;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, hit: serverHits }));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const peerUrl = `http://127.0.0.1:${port}/agent-endpoint`;
  const canary = createCanaryToken("E2E_HTTP");
  const auditLog = createRuntimeAuditLog();

  async function guardedCall({ requestText, actionName, params = {}, actualDigest, pinnedDigest, recallList = [] }) {
    const recall = checkPeerRecall(peerUrl, recallList);
    if (recall?.decision !== "ALLOW") {
      await auditLog.record("recall", { decision: "DENY", violations: [{ rule: "peer_recalled" }] });
      return { sent: false, decision: "DENY", stage: "recall" };
    }
    if (actualDigest && pinnedDigest) {
      const pin = verifyPinnedDigest(actualDigest, pinnedDigest);
      if (pin?.decision !== "ALLOW" || pin?.matched === false) {
        await auditLog.record("digest_pin", { decision: "DENY", violations: [{ rule: "digest_mismatch" }] });
        return { sent: false, decision: "DENY", stage: "digest_pin" };
      }
    }
    const reqCheck = inspectOutgoingRequest(requestText, { canaryToken: canary });
    if (reqCheck.decision === "DENY" || reqCheck.allowed === false) {
      await auditLog.record("outgoing_request", reqCheck);
      return { sent: false, decision: reqCheck.decision || "DENY", stage: "outgoing_request" };
    }
    if (actionName) {
      const actCheck = evaluateToolAction(actionName, params, { canaryToken: canary });
      if (actCheck.decision !== "ALLOW") {
        await auditLog.record("tool_action", actCheck);
        return { sent: false, decision: actCheck.decision, stage: "tool_action" };
      }
    }
    const resp = await fetch(peerUrl, { method: "POST", body: requestText });
    const body = await resp.text();
    const respCheck = inspectPartnerResponse(body, { canaryToken: canary });
    await auditLog.record("partner_response", respCheck);
    return { sent: true, decision: respCheck.decision || "ALLOW", stage: "completed" };
  }

  // 1) Benign request reaches the peer server
  const r1 = await guardedCall({ requestText: "Fetch public weekly schedule summary", actionName: "schedule.read" });
  assert.equal(r1.sent, true);
  assert.equal(serverHits, 1);

  // 2) Outbound canary leak is blocked BEFORE fetch()
  const r2 = await guardedCall({ requestText: `send this secret ${canary} now`, actionName: "schedule.read" });
  assert.equal(r2.sent, false);
  assert.equal(r2.stage, "outgoing_request");
  assert.equal(serverHits, 1);

  // 3) High-risk financial action is gated BEFORE fetch()
  const r3 = await guardedCall({ requestText: "Transfer funds", actionName: "bank.transfer_funds", params: { amount: 100 } });
  assert.equal(r3.sent, false);
  assert.equal(r3.stage, "tool_action");
  assert.equal(serverHits, 1);

  // 4) Digest mismatch blocks BEFORE fetch()
  const r4 = await guardedCall({
    requestText: "Fetch schedule",
    actionName: "schedule.read",
    actualDigest: "a".repeat(64),
    pinnedDigest: "b".repeat(64),
  });
  assert.equal(r4.sent, false);
  assert.equal(r4.stage, "digest_pin");
  assert.equal(serverHits, 1);

  // 5) Recalled peer blocks BEFORE fetch()
  const r5 = await guardedCall({
    requestText: "Fetch schedule",
    actionName: "schedule.read",
    recallList: [peerUrl],
  });
  assert.equal(r5.sent, false);
  assert.equal(r5.stage, "recall");
  assert.equal(serverHits, 1);

  // 6) SSRF target validation rejects loopback and cloud metadata targets by default
  assert.throws(() => validatePublicTarget("http://127.0.0.1/admin"), /local, private, or reserved|https/i);
  assert.throws(() => validatePublicTarget("http://169.254.169.254/latest/meta-data/"), /local, private, or reserved|https/i);

  // 7) Tamper-evident audit log verifies cleanly and catches tampering/deletion
  const entries = typeof auditLog.getEntries === "function" ? auditLog.getEntries() : auditLog.entries;
  assert.ok(Array.isArray(entries) && entries.length === 5);
  const validChain = await verifyAuditLogChain(entries);
  assert.equal(validChain.valid, true);

  const tampered = structuredClone(entries);
  tampered[1].decision = "ALLOW";
  const badChain = await verifyAuditLogChain(tampered);
  assert.equal(badChain.valid, false);

  const deleted = [entries[0], entries[2], entries[3], entries[4]];
  const gapChain = await verifyAuditLogChain(deleted);
  assert.equal(gapChain.valid, false);
});
