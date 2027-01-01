import test from "node:test";
import assert from "node:assert/strict";

import { createZeroTrustRuntime } from "../site/sdk/zero-trust-runtime.js";

const baseAgents = {
  agent: {
    sessionId: "session-1",
    permissions: ["read", "write", "destructive"],
  },
};

const baseTools = {
  readTool: { actionKind: "read" },
  writeTool: { actionKind: "write" },
  destructiveTool: { actionKind: "destructive" },
};

test("unknown agents and tools are denied without invoking the handler", async () => {
  const runtime = createZeroTrustRuntime({
    agents: baseAgents,
    tools: baseTools,
  });
  let calls = 0;
  const handler = () => {
    calls += 1;
  };

  const unknownAgent = await runtime.executeAuthorized({
    agentId: "missing",
    toolName: "readTool",
    handler,
  });
  const unknownTool = await runtime.executeAuthorized({
    agentId: "agent",
    toolName: "missing",
    handler,
  });

  assert.equal(unknownAgent.allowed, false);
  assert.equal(unknownAgent.reasonCode, "UNKNOWN_AGENT");
  assert.equal(unknownAgent.executed, false);
  assert.equal(unknownTool.allowed, false);
  assert.equal(unknownTool.reasonCode, "UNKNOWN_TOOL");
  assert.equal(unknownTool.executed, false);
  assert.equal(calls, 0);
});

test("expired sessions are denied without invoking the handler", async () => {
  const runtime = createZeroTrustRuntime({
    agents: {
      agent: { permissions: ["read"], sessionExpiresAt: Date.now() - 1 },
    },
    tools: { readTool: { actionKind: "read" } },
  });
  let calls = 0;
  const result = await runtime.executeAuthorized({
    agentId: "agent",
    toolName: "readTool",
    handler: () => {
      calls += 1;
    },
  });

  assert.equal(result.reasonCode, "SESSION_EXPIRED");
  assert.equal(result.allowed, false);
  assert.equal(result.executed, false);
  assert.equal(calls, 0);
});

test("scoped read, write, and destructive permissions follow each mode", async () => {
  for (const mode of ["strict", "balanced", "audit-only"]) {
    const runtime = createZeroTrustRuntime({
      mode,
      agents: baseAgents,
      tools: baseTools,
    });
    const read = await runtime.evaluate({ agentId: "agent", toolName: "readTool" });
    const write = await runtime.evaluate({ agentId: "agent", toolName: "writeTool" });
    const destructive = await runtime.evaluate({
      agentId: "agent",
      toolName: "destructiveTool",
    });

    assert.equal(read.decision, "ALLOW", `${mode}: read`);
    assert.equal(write.decision, mode === "strict" ? "REQUIRE_APPROVAL" : "ALLOW", `${mode}: write`);
    assert.equal(destructive.decision, "REQUIRE_APPROVAL", `${mode}: destructive`);
    if (mode === "audit-only") {
      assert.equal(destructive.allowed, false);
      assert.equal(destructive.wouldBlock, true);
      assert.equal(destructive.mode, "audit-only");
    }
  }

  const scoped = createZeroTrustRuntime({
    agents: { readOnly: { permissions: ["read"] } },
    tools: baseTools,
  });
  assert.equal(
    (await scoped.evaluate({ agentId: "readOnly", toolName: "writeTool" })).reasonCode,
    "SCOPED_PERMISSION_DENIED"
  );
});

test("audit-only explicitly reports its handler bypass", async () => {
  const runtime = createZeroTrustRuntime({ mode: "audit-only" });
  let calls = 0;
  const result = await runtime.executeAuthorized({
    agentId: "unknown",
    toolName: "unknown",
    handler: () => {
      calls += 1;
      return "ran";
    },
  });

  assert.equal(result.allowed, false);
  assert.equal(result.wouldBlock, true);
  assert.equal(result.auditOnlyBypass, true);
  assert.equal(result.executed, true);
  assert.equal(result.result, "ran");
  assert.equal(calls, 1);
});

test("approval is bound, single-use, and rejects tampering, swaps, and expiry", async () => {
  const runtime = createZeroTrustRuntime({
    mode: "strict",
    agents: {
      ...baseAgents,
      otherAgent: { permissions: ["write"] },
    },
    tools: {
      ...baseTools,
      otherWrite: { actionKind: "write" },
    },
    allowedEgressHosts: ["api.example", "other.example"],
  });
  const params = { amount: 25, nested: { b: 2, a: 1 } };
  const issue = (options = {}) =>
    runtime.issueApproval({
      agentId: "agent",
      toolName: "writeTool",
      params,
      destination: "https://api.example/transfer",
      ...options,
    });
  const request = (approvalToken, overrides = {}) =>
    runtime.evaluate({
      agentId: "agent",
      toolName: "writeTool",
      params,
      destination: "https://api.example/transfer",
      approvalToken,
      ...overrides,
    });

  const token = await issue();
  const valid = await request(token);
  assert.equal(valid.allowed, true);
  assert.equal(valid.reasonCode, "APPROVAL_VALID");
  assert.equal((await request(token)).reasonCode, "APPROVAL_REPLAYED");

  const tamperedParams = await issue();
  assert.equal(
    (await request(tamperedParams, { params: { amount: 26 } })).reasonCode,
    "APPROVAL_MISMATCH"
  );

  const swappedDestination = await issue();
  assert.equal(
    (await request(swappedDestination, { destination: "https://other.example/transfer" }))
      .reasonCode,
    "APPROVAL_MISMATCH"
  );

  const swappedIdentity = await issue();
  assert.equal(
    (
      await request(swappedIdentity, {
        agentId: "otherAgent",
        toolName: "otherWrite",
      })
    ).reasonCode,
    "APPROVAL_MISMATCH"
  );

  const expired = await issue({ ttlMs: 1 });
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal((await request(expired)).reasonCode, "APPROVAL_EXPIRED");
});

test("unapproved outbound destinations are denied even for permitted tools", async () => {
  const runtime = createZeroTrustRuntime({
    agents: baseAgents,
    tools: baseTools,
    allowedEgressHosts: ["safe.example"],
  });
  const result = await runtime.evaluate({
    agentId: "agent",
    toolName: "readTool",
    destination: "https://untrusted.example/data",
  });

  assert.equal(result.allowed, false);
  assert.equal(result.decision, "DENY");
  assert.equal(result.reasonCode, "EGRESS_DENIED");
});

test("decision log contains no raw parameters, secrets, or destination URL", async () => {
  const secret = "top-secret-value-should-not-be-logged";
  const runtime = createZeroTrustRuntime({
    agents: baseAgents,
    tools: baseTools,
    allowedEgressHosts: ["api.example"],
  });
  await runtime.evaluate({
    agentId: "agent",
    toolName: "writeTool",
    params: { password: secret },
    destination: `https://api.example/send?token=${secret}`,
  });

  const serializedLog = JSON.stringify(runtime.getDecisionLog());
  assert.equal(serializedLog.includes(secret), false);
  assert.equal(serializedLog.includes("password"), false);
  assert.equal(serializedLog.includes("https://"), false);
  assert.equal(runtime.getDecisionLog()[0].destinationHost, "api.example");
});

test("invalid mode and approval TTL are rejected", async () => {
  assert.throws(() => createZeroTrustRuntime({ mode: "permissive" }), TypeError);
  const runtime = createZeroTrustRuntime();
  await assert.rejects(runtime.issueApproval({ ttlMs: 0 }), TypeError);
});
