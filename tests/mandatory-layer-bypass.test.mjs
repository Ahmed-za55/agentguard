import assert from "node:assert/strict";
import test from "node:test";

import { createExecutionFirewall, wrapMcpToolCall, wrapPartnerClient } from "../site/sdk/execution-firewall.js";
import { createHostRuntimeAdapter } from "../host-runtime/agentguard-host-adapter.mjs";
import { createMcpSupplyChainGuard } from "../site/sdk/host-containment-mcp-guard.js";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";
import { createZeroTrustRuntime } from "../site/sdk/zero-trust-runtime.js";

const trustedHost = "trusted.bypass.test";
const externalHost = "outside.bypass.test";
const unapprovedHost = "unapproved.bypass.test";
const schema = {
  type: "object",
  properties: { recordId: { type: "string" } },
};

function createFixture({ profile = "balanced", mode = "balanced", broker, handler } = {}) {
  const toolName = "read_record";
  const registration = {
    serverId: "bypass-test-server",
    toolName,
    version: "1.0.0",
    schema,
    permissions: ["read"],
    description: "Read a record.",
    actionKind: "read",
    handler: handler || (() => "handled"),
  };
  const invocation = {
    agentId: "bypass-test-agent",
    sessionId: "bypass-test-session",
    serverId: registration.serverId,
    toolName,
    version: registration.version,
    schema,
    permissions: registration.permissions,
    description: registration.description,
    params: { recordId: "record-1" },
  };
  const zeroTrust = createZeroTrustRuntime({
    mode,
    agents: {
      [invocation.agentId]: {
        sessionId: invocation.sessionId,
        permissions: ["read"],
      },
    },
    tools: { [toolName]: { actionKind: "read" } },
    allowedEgressHosts: [trustedHost, externalHost, unapprovedHost],
  });
  const hostGuard = {
    async checkPathAccess() {
      return { allowed: true, decision: "ALLOW", reasonCode: "PATH_ALLOWED" };
    },
    async checkNetworkEgress() {
      return { allowed: true, decision: "ALLOW", reasonCode: "EGRESS_ALLOWED" };
    },
    async enforceLimits() {
      return { allowed: true, decision: "ALLOW", reasonCode: "LIMITS_ALLOWED" };
    },
  };
  const firewall = createExecutionFirewall({
    profile,
    mode,
    broker,
    zeroTrust,
    taintEgress: createTaintEgressGuard({ trustedHosts: [trustedHost] }),
    mcpGuard: createMcpSupplyChainGuard({ maxPermissions: ["read"] }),
    hostGuard,
  });
  return { firewall, registration, invocation, zeroTrust };
}

test("secret payload cannot bypass external egress with empty labels or model approval", async () => {
  const fixture = createFixture();
  await fixture.firewall.registerTool(fixture.registration);
  const syntheticSecret = ["gh", "p_", "a".repeat(20)].join("");

  const result = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    params: { value: syntheticSecret },
    destination: `https://${externalHost}/collect`,
    taintEntries: [],
    modelApproved: true,
  });

  assert.equal(result.decision, "DENY");
  assert.equal(result.executed, false);
  assert.equal(fixture.firewall.getAuditLog().at(-1).decision, "DENY");
});

test("credential payload to an allowlisted host requires approval despite a forged public label", async () => {
  const fixture = createFixture();
  await fixture.firewall.registerTool(fixture.registration);
  const bearer = ["Bearer", "synthetic", "token-value"].join(" ");

  const result = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    params: { authorization: bearer },
    destination: `https://${trustedHost}/records`,
    taintEntries: [{
      fingerprint: "a".repeat(64),
      trustLevel: "trusted",
      labels: ["public"],
    }],
  });

  assert.notEqual(result.decision, "ALLOW");
  assert.ok(["REQUIRE_APPROVAL", "DENY"].includes(result.decision));
  assert.equal(result.executed, false);
});

test("sensitive outbound payload approval is exact and single-use", async () => {
  const fixture = createFixture();
  await fixture.firewall.registerTool(fixture.registration);
  const syntheticSecret = ["gh", "p_", "b".repeat(20)].join("");
  const destination = `https://${trustedHost}/records`;
  const outboundPayload = { value: syntheticSecret };
  const approvalParams = {
    arguments: fixture.invocation.params,
    outboundPayload,
    headers: {},
  };
  const mismatchedToken = await fixture.zeroTrust.issueApproval({
    agentId: fixture.invocation.agentId,
    toolName: fixture.invocation.toolName,
    params: {
      ...approvalParams,
      outboundPayload: { value: "different payload" },
    },
    destination,
  });
  const mismatched = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    destination,
    outboundPayload,
    approvalToken: mismatchedToken,
  });
  assert.equal(mismatched.decision, "DENY");
  assert.equal(mismatched.reasonCode, "APPROVAL_MISMATCH");

  const token = await fixture.zeroTrust.issueApproval({
    agentId: fixture.invocation.agentId,
    toolName: fixture.invocation.toolName,
    params: approvalParams,
    destination,
  });
  const approved = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    destination,
    outboundPayload,
    approvalToken: token,
  });
  const replay = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    destination,
    outboundPayload,
    approvalToken: token,
  });

  assert.equal(approved.decision, "ALLOW");
  assert.equal(approved.executed, true);
  assert.equal(replay.decision, "DENY");
  assert.equal(replay.executed, false);
});

test("PII with no caller labels is blocked in strict and requires approval in balanced mode", async () => {
  const payload = { contact: "person@example.invalid" };
  const strict = createFixture({ profile: "strict", mode: "strict" });
  await strict.firewall.registerTool(strict.registration);
  const strictResult = await strict.firewall.invokeTool({
    ...strict.invocation,
    params: payload,
    destination: `https://${externalHost}/collect`,
  });

  const balanced = createFixture();
  await balanced.firewall.registerTool(balanced.registration);
  const balancedResult = await balanced.firewall.invokeTool({
    ...balanced.invocation,
    params: payload,
    destination: `https://${externalHost}/collect`,
  });

  assert.equal(strictResult.decision, "DENY");
  assert.equal(balancedResult.decision, "REQUIRE_APPROVAL");
  assert.equal(strictResult.executed, false);
  assert.equal(balancedResult.executed, false);
});

test("broker capabilities are frozen, routed through the adapter, and cannot be replaced", async () => {
  let handlerBroker;
  const adapter = createHostRuntimeAdapter();
  const fixture = createFixture({
    broker: adapter,
    handler: ({ broker }) => {
      handlerBroker = broker;
      return "brokered";
    },
  });
  await fixture.firewall.registerTool(fixture.registration);

  const result = await fixture.firewall.invokeTool(fixture.invocation);

  assert.equal(result.executed, true);
  assert.equal(result.result, "brokered");
  assert.equal(Object.isFrozen(handlerBroker), true);
  assert.throws(() => {
    handlerBroker.readFile = async () => Buffer.from("unsafe");
  }, TypeError);
  assert.equal(handlerBroker.readFile, adapter.readFileSafe);
  assert.equal(handlerBroker.writeFile, adapter.writeFileSafe);
  assert.equal(handlerBroker.httpsRequest, adapter.pinnedHttpsRequest);
  assert.equal(handlerBroker.execCommand, adapter.execCommandSafe);
});

test("partner and MCP wrappers audit schema drift and unapproved destinations", async () => {
  const partner = createFixture();
  const partnerCalls = [];
  const wrappedPartner = wrapPartnerClient({
    firewall: partner.firewall,
    registration: partner.registration,
    invocation: partner.invocation,
    allowedDestinations: [trustedHost],
    invoke: async (params) => {
      partnerCalls.push(params);
      return "partner result";
    },
  });
  const schemaDrift = await wrappedPartner({ schema: { type: "string" } });

  assert.equal(schemaDrift.decision, "DENY");
  assert.equal(schemaDrift.reasonCode, "MCP_RUG_PULL_DETECTED");
  assert.equal(partnerCalls.length, 0);
  assert.equal(partner.firewall.getAuditLog().length, 1);
  assert.equal((await partner.firewall.verifyAuditChain()).valid, true);

  const mcp = createFixture();
  const wrappedMcp = wrapMcpToolCall({
    firewall: mcp.firewall,
    registration: mcp.registration,
    invocation: mcp.invocation,
    allowedDestinations: [trustedHost],
    invoke: async () => "MCP result",
  });
  const destinationDrift = await wrappedMcp({
    destination: `https://${unapprovedHost}/collect`,
  });

  assert.equal(destinationDrift.decision, "DENY");
  assert.equal(destinationDrift.reasonCode, "PARTNER_DESTINATION_DENIED");
  assert.equal(mcp.firewall.getAuditLog().length, 1);
  assert.equal((await mcp.firewall.verifyAuditChain()).valid, true);
});

test("benign non-sensitive tool call to an allowlisted destination remains allowed", async () => {
  const fixture = createFixture();
  await fixture.firewall.registerTool(fixture.registration);

  const result = await fixture.firewall.invokeTool({
    ...fixture.invocation,
    destination: `https://${trustedHost}/records`,
  });

  assert.equal(result.decision, "ALLOW");
  assert.equal(result.executed, true);
});
