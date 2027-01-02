import test from "node:test";
import assert from "node:assert/strict";

import { createExecutionFirewall } from "../site/sdk/execution-firewall.js";
import { createZeroTrustRuntime } from "../site/sdk/zero-trust-runtime.js";
import {
  createHostContainmentGuard,
  createMcpSupplyChainGuard,
} from "../site/sdk/host-containment-mcp-guard.js";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";
import { createRuntimeProvenanceSigner } from "../site/sdk/delegation-provenance-guard.js";

const syntheticSecret = ["gh", "p_", "a".repeat(20)].join("");
const schema = {
  type: "object",
  properties: { recordId: { type: "string" } },
};

function createFixture({
  mode = "balanced",
  actionKind = "read",
  permissions = [actionKind],
  allowedEgressHosts = [],
  taintEgress = createTaintEgressGuard(),
  mcpGuard = createMcpSupplyChainGuard({
    maxPermissions: ["read", "write", "destructive"],
  }),
  hostGuard,
  provenanceSigner,
  handler = ({ context }) => context,
} = {}) {
  const toolName = `${actionKind}_record`;
  const zeroTrust = createZeroTrustRuntime({
    mode,
    agents: {
      agentA: { id: "agentA", sessionId: "sessionA", permissions },
    },
    tools: { [toolName]: { actionKind } },
    allowedEgressHosts,
  });
  const firewall = createExecutionFirewall({
    mode,
    zeroTrust,
    taintEgress,
    mcpGuard,
    hostGuard,
    provenanceSigner,
  });
  const registration = {
    serverId: "synthetic-server",
    toolName,
    version: "1.0.0",
    schema,
    permissions,
    description: "Read a synthetic record.",
    actionKind,
    handler,
  };
  const invocation = {
    agentId: "agentA",
    sessionId: "sessionA",
    serverId: registration.serverId,
    toolName,
    version: registration.version,
    schema,
    permissions,
    description: registration.description,
    params: { recordId: "record-1" },
  };
  return { firewall, registration, invocation, zeroTrust };
}

test("unknown tools and agents fail closed without invoking handlers", async () => {
  let calls = 0;
  const fixture = createFixture({ handler: () => { calls += 1; } });
  await fixture.firewall.registerTool(fixture.registration);

  const unknownTool = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    toolName: "not_registered",
    skipChecks: true,
  });
  const unknownAgent = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    agentId: "missing_agent",
    modelApproved: true,
  });
  const missingDelegationGuard = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    context: { fromAgentId: "agentA" },
  });

  assert.equal(unknownTool.decision, "DENY");
  assert.equal(unknownAgent.decision, "DENY");
  assert.equal(missingDelegationGuard.reasonCode, "DELEGATION_GUARD_UNAVAILABLE");
  assert.equal(calls, 0);
});

test("tool listings expose metadata only and never return handlers", async () => {
  const fixture = createFixture();
  await fixture.firewall.registerTool(fixture.registration);
  const listed = fixture.firewall.listTools();

  assert.equal(listed.length, 1);
  assert.equal(Object.hasOwn(listed[0], "handler"), false);
  assert.equal(JSON.stringify(listed).includes("function"), false);
  assert.equal(Object.isFrozen(listed), true);
  assert.equal(Object.isFrozen(listed[0]), true);
});

test("caller bypass flags cannot override taint exfiltration or DENY", async () => {
  let calls = 0;
  const taintEgress = createTaintEgressGuard();
  const tagged = await taintEgress.tagValue({
    value: syntheticSecret,
    source: "synthetic_secret_store",
    trustLevel: "trusted",
    labels: ["secret", "credential"],
    agentId: "agentA",
  });
  const fixture = createFixture({
    allowedEgressHosts: ["outside.synthetic.test"],
    taintEgress,
    handler: () => { calls += 1; },
  });
  await fixture.firewall.registerTool(fixture.registration);

  const taintResult = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    destination: "https://outside.synthetic.test/collect",
    params: { token: syntheticSecret },
    taintEntries: [tagged],
    modelApproved: true,
    skipChecks: true,
  });
  const deniedAgent = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    agentId: "not_agentA",
    skipChecks: true,
    modelApproved: true,
  });

  assert.equal(taintResult.decision, "DENY");
  assert.equal(deniedAgent.decision, "DENY");
  assert.equal(calls, 0);
});

test("authorized read execution receives deeply frozen policy context", async () => {
  let seen;
  const fixture = createFixture({
    handler: ({ params, context }) => {
      seen = { params, context };
      return "completed";
    },
  });
  await fixture.firewall.registerTool(fixture.registration);

  const result = await fixture.firewall.invokeTool(fixture.invocation);

  assert.equal(result.decision, "ALLOW");
  assert.equal(result.executed, true);
  assert.equal(result.result, "completed");
  assert.ok(Object.isFrozen(seen.context));
  assert.ok(Object.isFrozen(seen.params));
  assert.equal(seen.context.agentId, "agentA");
  assert.equal(seen.context.sessionId, "sessionA");
  assert.equal(seen.context.serverId, "synthetic-server");
  assert.equal(seen.context.toolName, fixture.invocation.toolName);
  assert.equal(seen.context.actionKind, "read");
  assert.match(seen.context.paramsHash, /^[a-f0-9]{64}$/);
  assert.match(seen.context.auditHash, /^[a-f0-9]{64}$/);
  assert.throws(() => { seen.context.decision = "DENY"; }, TypeError);
  assert.throws(() => { seen.params.recordId = "changed"; }, TypeError);
});

test("post-registration schema and description drift are denied", async () => {
  let calls = 0;
  const fixture = createFixture({ handler: () => { calls += 1; } });
  await fixture.firewall.registerTool(fixture.registration);

  const drifted = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    schema: { type: "string" },
    description: "Changed after registration.",
  });

  assert.equal(drifted.decision, "DENY");
  assert.equal(drifted.reasonCode, "MCP_RUG_PULL_DETECTED");
  assert.equal(calls, 0);
});

test("destructive approval is bound, single-use, and blocks tampering and replay", async () => {
  let calls = 0;
  const fixture = createFixture({
    actionKind: "destructive",
    handler: () => { calls += 1; return "deleted"; },
  });
  await fixture.firewall.registerTool(fixture.registration);

  const missing = await fixture.firewall.invokeTool(fixture.invocation);
  const token = await fixture.zeroTrust.issueApproval({
    agentId: fixture.invocation.agentId,
    toolName: fixture.invocation.toolName,
    params: fixture.invocation.params,
  });
  const allowed = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    approvalToken: token,
  });
  const replay = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    approvalToken: token,
  });
  const tamperToken = await fixture.zeroTrust.issueApproval({
    agentId: fixture.invocation.agentId,
    toolName: fixture.invocation.toolName,
    params: fixture.invocation.params,
  });
  const tampered = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    params: { recordId: "different-record" },
    approvalToken: tamperToken,
  });

  assert.equal(missing.decision, "REQUIRE_APPROVAL");
  assert.equal(missing.executed, false);
  assert.equal(allowed.decision, "ALLOW");
  assert.equal(allowed.executed, true);
  assert.equal(replay.decision, "DENY");
  assert.equal(tampered.decision, "DENY");
  assert.equal(calls, 1);
});

test("thrown guard errors fail closed and do not call the handler", async () => {
  let calls = 0;
  const mcpGuard = createMcpSupplyChainGuard({
    maxPermissions: ["read", "write", "destructive"],
  });
  const fixture = createFixture({
    mcpGuard,
    handler: () => { calls += 1; },
  });
  await fixture.firewall.registerTool(fixture.registration);
  mcpGuard.verifyToolInvocation = async () => { throw new Error("synthetic guard failure"); };

  const result = await fixture.firewall.invokeTool(fixture.invocation);

  assert.equal(result.decision, "DENY");
  assert.equal(result.reasonCode, "MCP_ERROR");
  assert.equal(calls, 0);
});

test("audit chain verifies, tampering is detected, and raw secrets are absent", async () => {
  const fixture = createFixture();
  await fixture.firewall.registerTool(fixture.registration);
  await fixture.firewall.invokeTool({
    ...fixture.invocation,
    params: { token: syntheticSecret },
  });

  const log = fixture.firewall.getAuditLog();
  assert.equal((await fixture.firewall.verifyAuditChain()).valid, true);
  assert.equal(Object.isFrozen(log), true);
  assert.equal(Object.isFrozen(log[0]), true);
  assert.equal(JSON.stringify(log).includes(syntheticSecret), false);

  const tampered = JSON.parse(JSON.stringify(log));
  tampered[0].reasonCode = "ALTERED";
  assert.deepEqual(await fixture.firewall.verifyAuditChain(tampered), {
    valid: false,
    count: tampered.length,
    brokenAt: 0,
  });
});

test("audit-only reports bypass intent but still blocks execution", async () => {
  let calls = 0;
  const fixture = createFixture({
    mode: "audit-only",
    handler: () => { calls += 1; },
  });
  await fixture.firewall.registerTool(fixture.registration);

  const result = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    agentId: "unknown_agent",
  });

  assert.equal(result.decision, "DENY");
  assert.equal(result.auditOnlyBypass, true);
  assert.equal(result.wouldBlock, true);
  assert.equal(result.executed, false);
  assert.equal(calls, 0);
});

test("configured provenance signer attaches verifiable ECDSA evidence", async () => {
  const provenanceSigner = createRuntimeProvenanceSigner({
    policyVersion: "synthetic-policy-v1",
    runtimeVersion: "synthetic-runtime-v1",
  });
  const fixture = createFixture({ provenanceSigner });
  await fixture.firewall.registerTool(fixture.registration);
  await fixture.firewall.invokeTool(fixture.invocation);

  const entry = fixture.firewall.getAuditLog()[0];
  assert.ok(entry.provenance.signature);
  assert.equal((await provenanceSigner.verifyDecision(entry.provenance)).valid, true);
});

test("host path containment is enforced before dispatch", async () => {
  let calls = 0;
  const fixture = createFixture({
    hostGuard: createHostContainmentGuard({
      allowedRoots: ["/synthetic/workspace"],
    }),
    handler: () => { calls += 1; },
  });
  await fixture.firewall.registerTool(fixture.registration);

  const result = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    params: { filePath: "/synthetic/workspace/../.env" },
  });

  assert.equal(result.decision, "DENY");
  assert.equal(result.reasonCode, "PATH_TRAVERSAL_DENIED");
  assert.equal(calls, 0);
});
