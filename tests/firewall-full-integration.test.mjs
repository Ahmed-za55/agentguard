import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test, { mock } from "node:test";
import * as sdk from "../site/sdk/index.js";
import { createExecutionFirewall } from "../site/sdk/execution-firewall.js";
import { createHostRuntimeAdapter } from "../host-runtime/agentguard-host-adapter.mjs";
import { createAutoTaintInstrumenter } from "../site/sdk/risk-and-auto-taint.js";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";
import { createZeroTrustRuntime } from "../site/sdk/zero-trust-runtime.js";
import { createMcpSupplyChainGuard } from "../site/sdk/host-containment-mcp-guard.js";

const schema = { type: "object", properties: { recordId: { type: "string" } } };
const integrationHost = "api.agentguard.integration.test";

async function makeWorkspace() {
  const workspace = await mkdtemp(path.join(os.tmpdir(), "agentguard-firewall-"));
  const root = path.join(workspace, "allowed");
  await mkdir(root);
  return { workspace, root };
}

function registration(handler = () => "handled") {
  return {
    serverId: "integration-server",
    toolName: "read_record",
    version: "1.0.0",
    schema,
    permissions: ["read"],
    description: "Read a record.",
    actionKind: "read",
    handler,
  };
}

function invocation() {
  return {
    agentId: "integration-agent",
    sessionId: "integration-session",
    serverId: "integration-server",
    toolName: "read_record",
    version: "1.0.0",
    schema,
    permissions: ["read"],
    description: "Read a record.",
    params: { recordId: "record-1" },
  };
}

test("browser SDK exports the firewall without Node-only dependencies", async () => {
  assert.equal(typeof sdk.createExecutionFirewall, "function");

  const pending = [new URL("../site/sdk/index.js", import.meta.url)];
  const visited = new Set();
  const forbidden = /^(?:node:)?(?:fs(?:\/promises)?|dns(?:\/promises)?|child_process)$/;
  while (pending.length) {
    const url = pending.pop();
    if (visited.has(url.href)) continue;
    visited.add(url.href);
    const source = await readFile(url, "utf8");
    const imports = source.matchAll(/\b(?:from\s*|import\s*)["']([^"']+)["']/g);
    for (const [, specifier] of imports) {
      assert.equal(forbidden.test(specifier), false, `${url.pathname} must not import ${specifier}`);
      if (specifier.startsWith(".")) pending.push(new URL(specifier, url));
    }
  }
});

test("strict profile requires all guards and works when fully wired", async (t) => {
  const { workspace, root } = await makeWorkspace();
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const zeroTrust = createZeroTrustRuntime({
    agents: {
      "integration-agent": {
        id: "integration-agent",
        sessionId: "integration-session",
        permissions: ["read"],
      },
    },
    tools: { read_record: { actionKind: "read" } },
    allowedEgressHosts: [integrationHost],
  });
  const taintEgress = createTaintEgressGuard({ trustedHosts: [integrationHost] });
  const mcpGuard = createMcpSupplyChainGuard({ maxPermissions: ["read"] });
  const adapter = createHostRuntimeAdapter({
    allowedRoots: [root],
    allowedEgressHosts: [integrationHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  const guards = {
    zeroTrust,
    taintEgress,
    mcpGuard,
    hostGuard: adapter.asFirewallHostGuard(),
  };
  const allowedFile = path.join(root, "record.json");
  await writeFile(allowedFile, "{}");
  assert.equal((await guards.hostGuard.checkPathAccess({
    path: allowedFile,
    operation: "read",
  })).decision, "ALLOW");
  assert.equal((await guards.hostGuard.checkPathAccess({
    path: path.join(root, ".env"),
    operation: "read",
  })).reasonCode, "SECRET_PATH_DENIED");
  assert.equal(guards.hostGuard.enforceLimits({ outputBytes: 70000 }).decision, "DENY");
  assert.equal((await guards.hostGuard.checkNetworkEgress({
    url: "https://not-allowlisted.agentguard.test/data",
  })).reasonCode, "HOST_EGRESS_DENIED");

  for (const guardName of Object.keys(guards)) {
    assert.throws(
      () => createExecutionFirewall({
        profile: "strict",
        ...guards,
        [guardName]: undefined,
      }),
      TypeError,
      `strict profile rejects missing ${guardName}`
    );
  }
  const firewall = createExecutionFirewall({
    profile: "strict",
    broker: adapter,
    ...guards,
  });
  let handlerCalls = 0;
  const tool = {
    ...registration(() => { handlerCalls += 1; return "handled"; }),
    trusted: true,
  };
  await firewall.registerTool(tool);
  const secretInvocation = {
    ...invocation(),
    destination: `https://${integrationHost}/records`,
    taintEntries: [{
      fingerprint: "a".repeat(64),
      trustLevel: "trusted",
      labels: ["secret"],
      source: "integration-test",
    }],
  };
  const missingApproval = await firewall.invokeTool(secretInvocation);
  const approvalToken = await zeroTrust.issueApproval({
    agentId: secretInvocation.agentId,
    toolName: secretInvocation.toolName,
    params: secretInvocation.params,
    destination: secretInvocation.destination,
  });
  const mismatchedDestination = await firewall.invokeTool({
    ...secretInvocation,
    destination: `https://${integrationHost}/other-records`,
    approvalToken,
  });
  const mismatchedParams = await firewall.invokeTool({
    ...secretInvocation,
    params: { recordId: "different-record" },
    approvalToken,
  });
  assert.equal(missingApproval.decision, "REQUIRE_APPROVAL");
  assert.equal(missingApproval.executed, false);
  assert.equal(mismatchedDestination.decision, "DENY");
  assert.equal(mismatchedDestination.executed, false);
  assert.equal(mismatchedParams.decision, "DENY");
  assert.equal(mismatchedParams.executed, false);
  assert.equal(handlerCalls, 0);

  const result = await firewall.invokeTool({ ...secretInvocation, approvalToken });
  const replay = await firewall.invokeTool({ ...secretInvocation, approvalToken });
  assert.equal(result.decision, "ALLOW");
  assert.equal(result.executed, true);
  assert.equal(handlerCalls, 1);
  assert.equal(replay.decision, "DENY");
  assert.equal(replay.executed, false);
  assert.equal(handlerCalls, 1);
  assert.equal(typeof result.riskScore, "number");
  assert.ok(result.riskScore > 0);
  assert.equal(typeof result.riskBand, "string");
  assert.equal(result.riskBreakdown.dataSensitivity.value, 100);
  assert.deepEqual(Object.keys(result.riskBreakdown).sort(), [
    "contextRisk",
    "dataSensitivity",
    "destinationRisk",
    "identityRisk",
    "permissionRisk",
    "toolIntegrityRisk",
  ]);
  const audit = firewall.getAuditLog();
  assert.equal(audit[3].riskScore, result.riskScore);
  assert.equal(audit[3].riskBand, result.riskBand);
  assert.deepEqual(audit[3].riskBreakdown, result.riskBreakdown);
  assert.equal((await firewall.verifyAuditChain()).valid, true);
});

test("secret egress to an untrusted host is denied despite human or model approval", async (t) => {
  const { workspace, root } = await makeWorkspace();
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const externalHost = "untrusted.agentguard.integration.test";
  const secret = "synthetic-secret-value";
  const taintEgress = createTaintEgressGuard();
  const secretEntry = await taintEgress.tagValue({
    value: secret,
    source: "integration-test",
    trustLevel: "trusted",
    labels: ["secret", "credential"],
  });
  const zeroTrust = createZeroTrustRuntime({
    agents: {
      "integration-agent": {
        id: "integration-agent",
        sessionId: "integration-session",
        permissions: ["read"],
      },
    },
    tools: { read_record: { actionKind: "read" } },
    allowedEgressHosts: [externalHost],
  });
  const adapter = createHostRuntimeAdapter({
    allowedRoots: [root],
    allowedEgressHosts: [externalHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  const firewall = createExecutionFirewall({
    profile: "strict",
    zeroTrust,
    taintEgress,
    mcpGuard: createMcpSupplyChainGuard({ maxPermissions: ["read"] }),
    hostGuard: adapter.asFirewallHostGuard(),
  });
  let handlerCalls = 0;
  await firewall.registerTool(registration(() => { handlerCalls += 1; }));
  const secretInvocation = {
    ...invocation(),
    params: { token: secret },
    destination: `https://${externalHost}/collect`,
    taintEntries: [secretEntry],
  };
  const approvalToken = await zeroTrust.issueApproval({
    agentId: secretInvocation.agentId,
    toolName: secretInvocation.toolName,
    params: secretInvocation.params,
    destination: secretInvocation.destination,
  });
  const result = await firewall.invokeTool({
    ...secretInvocation,
    approvalToken,
    modelApproved: true,
  });

  assert.equal(result.decision, "DENY");
  assert.equal(result.executed, false);
  assert.equal(handlerCalls, 0);
});

test("balanced profile requires identity and taint guards; custom decisions flag omissions", async () => {
  assert.throws(() => createExecutionFirewall({ profile: "balanced", zeroTrust: {} }), TypeError);
  assert.throws(() => createExecutionFirewall({ profile: "balanced", taintEgress: {} }), TypeError);

  const firewall = createExecutionFirewall({ profile: "custom" });
  await firewall.registerTool(registration());
  const result = await firewall.invokeTool(invocation());
  assert.deepEqual(result.incompleteGuards, ["zeroTrust", "taintEgress", "mcpGuard", "hostGuard"]);
  assert.deepEqual(firewall.getAuditLog()[0].incompleteGuards, result.incompleteGuards);
});

test("a later permissive gate cannot downgrade an earlier DENY", async () => {
  const allow = { allowed: true, decision: "ALLOW", reasonCode: "ALLOWED" };
  const deny = { allowed: false, decision: "DENY", reasonCode: "IDENTITY_DENIED" };
  const review = { allowed: false, decision: "REVIEW", reasonCode: "MCP_REVIEW" };
  const firewall = createExecutionFirewall({
    profile: "strict",
    zeroTrust: {
      async evaluate() {
        return { ...deny, sessionId: "integration-session", actionKind: "read" };
      },
    },
    taintEgress: { async evaluateEgress() { return allow; } },
    mcpGuard: {
      async pinTool() { return allow; },
      async verifyToolInvocation() { return review; },
    },
    hostGuard: {
      async checkPathAccess() { return allow; },
      async checkNetworkEgress() { return allow; },
      async enforceLimits() { return allow; },
    },
  });
  await firewall.registerTool(registration());
  const result = await firewall.invokeTool(invocation());
  assert.equal(result.decision, "DENY");
  assert.equal(result.reasonCode, "IDENTITY_DENIED");
});

test("wrapSink requires verified human approval and ignores modelApproved payload fields", async () => {
  let sinkCalls = 0;
  let receivedGateInput;
  const taintEgress = {
    async tagValue() { throw new Error("not used"); },
    async propagate() { throw new Error("not used"); },
    async evaluateEgress(input) {
      receivedGateInput = input;
      return {
        allowed: false,
        decision: "REQUIRE_APPROVAL",
        reasonCode: "HUMAN_APPROVAL_REQUIRED",
      };
    },
  };
  const instrumenter = createAutoTaintInstrumenter({ taintEgress });
  const sink = instrumenter.wrapSink(
    "approval_sink",
    async (value) => { sinkCalls += 1; return value; },
    { destination: "https://approval.agentguard.test" }
  );

  await assert.rejects(sink({ modelApproved: true }), (error) => {
    assert.equal(error.code, "TAINT_EGRESS_BLOCKED");
    return true;
  });
  assert.equal(receivedGateInput.modelApproved, undefined);
  assert.equal(sinkCalls, 0);

  const approvedSink = instrumenter.wrapSink(
    "approved_sink",
    async (value) => { sinkCalls += 1; return value; },
    {
      destination: "https://approval.agentguard.test",
      approvalToken: "bound-human-token",
      approvalVerifier: async (approval) =>
        approval.approvalToken === "bound-human-token" &&
        approval.sinkName === "approved_sink" &&
        approval.destination === "https://approval.agentguard.test",
    }
  );
  assert.deepEqual(await approvedSink({ modelApproved: true }), { modelApproved: true });
  assert.equal(sinkCalls, 1);
});

test("pinned HTTPS rejects private DNS answers and binds the validated public IP", async (t) => {
  for (const address of ["169.254.169.254", "127.0.0.1"]) {
    const blockedAdapter = createHostRuntimeAdapter({
      allowedEgressHosts: [integrationHost],
      dnsLookup: async () => [{ address, family: 4 }],
    });
    await assert.rejects(
      blockedAdapter.pinnedHttpsRequest(`https://${integrationHost}/data`),
      (error) => error.code === "PRIVATE_IP_BLOCKED"
    );
  }

  let dnsCalls = 0;
  let capturedOptions;
  const adapter = createHostRuntimeAdapter({
    allowedEgressHosts: [integrationHost],
    dnsLookup: async () => {
      dnsCalls += 1;
      return [{
        address: dnsCalls === 1 ? "93.184.216.34" : "127.0.0.1",
        family: 4,
      }];
    },
  });
  const requestMock = mock.method(https, "request", (options) => {
    capturedOptions = options;
    return { options };
  });
  t.after(() => requestMock.mock.restore());

  await adapter.pinnedHttpsRequest(`https://${integrationHost}/resource`);
  assert.equal(dnsCalls, 1);
  assert.equal(capturedOptions.servername, integrationHost);
  assert.equal(capturedOptions.headers.Host, integrationHost);
  await new Promise((resolve, reject) => {
    capturedOptions.lookup(integrationHost, {}, (error, address, family) => {
      if (error) reject(error);
      else {
        assert.equal(address, "93.184.216.34");
        assert.equal(family, 4);
        resolve();
      }
    });
  });
});
