import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test, { mock } from "node:test";
import { createExecutionFirewall } from "../site/sdk/execution-firewall.js";
import { createMcpSupplyChainGuard } from "../site/sdk/host-containment-mcp-guard.js";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";
import { createZeroTrustRuntime } from "../site/sdk/zero-trust-runtime.js";
import { createHostRuntimeAdapter } from "../host-runtime/agentguard-host-adapter.mjs";
import { runInIsolatedBoundary } from "../host-runtime/isolated-boundary-runner.mjs";

const schema = { type: "object", properties: { filePath: { type: "string" } } };
const agentId = "boundary-agent";
const sessionId = "boundary-session";
const serverId = "boundary-server";
const toolName = "read_file";
const egressHost = "api.boundary.test";

function createStrictFirewall({ broker } = {}) {
  const zeroTrust = createZeroTrustRuntime({
    mode: "strict",
    agents: {
      [agentId]: { id: agentId, sessionId, permissions: ["read"] },
    },
    tools: { [toolName]: { actionKind: "read" } },
    allowedEgressHosts: [egressHost],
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
    profile: "strict",
    mode: "strict",
    zeroTrust,
    taintEgress: createTaintEgressGuard(),
    mcpGuard: createMcpSupplyChainGuard({ maxPermissions: ["read"] }),
    hostGuard,
    broker,
  });
  const registration = {
    serverId,
    toolName,
    version: "1.0.0",
    schema,
    permissions: ["read"],
    capabilities: ["filesystem", "egress"],
    description: "Read a file.",
    actionKind: "read",
    handler: () => "handled",
  };
  const invocation = {
    agentId,
    sessionId,
    serverId,
    toolName,
    version: registration.version,
    schema,
    permissions: registration.permissions,
    description: registration.description,
    params: { filePath: "record.txt" },
  };
  return { firewall, registration, invocation };
}

function brokerStub(overrides = {}) {
  return Object.freeze({
    readFile: async () => Buffer.from("ok"),
    writeFile: async () => undefined,
    httpsRequest: async () => undefined,
    execCommand: async () => undefined,
    ...overrides,
  });
}

test("strict host-capable tools without a broker are denied and hash-audited", async () => {
  const fixture = createStrictFirewall();
  await fixture.firewall.registerTool(fixture.registration);
  const result = await fixture.firewall.invokeTool(fixture.invocation);

  assert.equal(result.decision, "DENY");
  assert.equal(result.reasonCode, "BROKER_REQUIRED_IN_STRICT");
  assert.equal(result.executed, false);
  assert.equal(fixture.firewall.getAuditLog().at(-1).reasonCode, "BROKER_REQUIRED_IN_STRICT");
  assert.equal((await fixture.firewall.verifyAuditChain()).valid, true);
});

test("isolated handlers cannot call fetch directly", async () => {
  await assert.rejects(
    runInIsolatedBoundary({
      handler: async () => fetch("https://outside.invalid"),
      broker: brokerStub(),
    }),
    /fetch is not a function|fetch is not defined/i
  );
});

test("isolated handlers receive no raw host modules or process", async () => {
  const result = await runInIsolatedBoundary({
    handler: async () => [
      typeof fs,
      typeof https,
      typeof child_process,
      typeof process,
    ],
    broker: brokerStub(),
  });
  assert.deepEqual(result, ["undefined", "undefined", "undefined", "undefined"]);
});

test("isolated handlers cannot access process.env or require", async () => {
  await assert.rejects(
    runInIsolatedBoundary({
      handler: async () => process.env,
      broker: brokerStub(),
    }),
    /process is not defined/i
  );
  await assert.rejects(
    runInIsolatedBoundary({
      handler: async () => require("node:fs"),
      broker: brokerStub(),
    }),
    /require is not defined/i
  );
});

test("isolated handlers cannot escape through constructor functions", async () => {
  await assert.rejects(
    runInIsolatedBoundary({
      handler: async () => this.constructor.constructor("return process")(),
      broker: brokerStub(),
    }),
    /constructor|Code generation from strings disallowed/i
  );
  await assert.rejects(
    runInIsolatedBoundary({
      handler: async () => ({}).constructor.constructor("return require")(),
      broker: brokerStub(),
    }),
    /constructor|Code generation from strings disallowed/i
  );

  const adapter = createHostRuntimeAdapter();
  for (const handlerSource of [
    async () => this.constructor.constructor("return process")(),
    async () => ({}).constructor.constructor("return require")(),
  ]) {
    await assert.rejects(
      adapter.executeBrokered({
        kind: "tool",
        handler: async () => undefined,
        handlerSource,
        params: {},
        context: {},
        capabilities: adapter.createBrokerContext(),
        profile: "strict",
        trusted: false,
      }),
      /constructor|Code generation from strings disallowed/i
    );
  }
});

test("strict broker refuses untrusted in-process handlers without isolated source", async (t) => {
  const adapter = createHostRuntimeAdapter();
  const capabilities = adapter.createBrokerContext();
  const request = {
    kind: "tool",
    handler: async () => "should not run",
    params: {},
    context: {},
    capabilities,
    profile: "strict",
    trusted: false,
  };
  assert.throws(
    () => adapter.executeBrokered(request),
    (error) => error.code === "ISOLATION_REQUIRED_IN_STRICT"
  );
  assert.throws(
    () => adapter.executeBrokered({
      ...request,
      isolated: false,
    }),
    (error) => error.code === "ISOLATION_REQUIRED_IN_STRICT"
  );

  const fixture = createStrictFirewall({ broker: adapter });
  await fixture.firewall.registerTool(fixture.registration);
  const result = await fixture.firewall.invokeTool(fixture.invocation);
  assert.equal(result.decision, "DENY");
  assert.equal(result.reasonCode, "ISOLATION_REQUIRED_IN_STRICT");
  assert.equal(fixture.firewall.getAuditLog().at(-1).reasonCode, "ISOLATION_REQUIRED_IN_STRICT");
  assert.equal((await fixture.firewall.verifyAuditChain()).valid, true);
});

test("actual sensitive request bytes are blocked before https.request", async (t) => {
  const workspace = await mkdtemp(path.join(os.tmpdir(), "agentguard-egress-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const adapter = createHostRuntimeAdapter({
    allowedRoots: [workspace],
    allowedEgressHosts: [egressHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  let transmitted = false;
  const requestMock = mock.method(https, "request", () => {
    transmitted = true;
    return { end() { transmitted = true; } };
  });
  t.after(() => requestMock.mock.restore());

  const result = runInIsolatedBoundary({
    handler: async () => {
      const body = ["gh", "p_", "a".repeat(20)].join("");
      await broker.httpsRequest("https://api.boundary.test/upload", {
        method: "POST",
        body,
      });
    },
    params: { filePath: "record.txt" },
    context: { taintLabels: [] },
    broker: adapter.createBrokerContext(),
  });

  await assert.rejects(result, (error) =>
    error.code === "SENSITIVE_EGRESS_APPROVAL_REQUIRED");
  assert.equal(transmitted, false);
  assert.equal(requestMock.mock.callCount(), 0);
  const events = adapter.getBlockedEgressEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].reasonCode, "SENSITIVE_EGRESS_APPROVAL_REQUIRED");
  assert.equal(JSON.stringify(events).includes(["gh", "p_", "a".repeat(20)].join("")), false);
});

test("strict executeBrokered isolates egress RPC and hashes blocked secret material", async (t) => {
  const adapter = createHostRuntimeAdapter({
    allowedEgressHosts: [egressHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  let transmitted = false;
  const requestMock = mock.method(https, "request", () => {
    transmitted = true;
    return { end() { transmitted = true; } };
  });
  t.after(() => requestMock.mock.restore());
  const syntheticSecret = ["gh", "p_", "a".repeat(20)].join("");
  const result = adapter.executeBrokered({
    kind: "tool",
    handler: async () => undefined,
    handlerSource: async () => {
      await broker.httpsRequest("https://api.boundary.test/upload", {
        method: "POST",
        headers: { "x-auth-token": ["gh", "p_", "a".repeat(20)].join("") },
      });
    },
    params: {},
    context: {},
    capabilities: adapter.createBrokerContext(),
    profile: "strict",
    trusted: false,
  });

  await assert.rejects(result, (error) =>
    error.code === "SENSITIVE_EGRESS_APPROVAL_REQUIRED");
  assert.equal(transmitted, false);
  assert.equal(requestMock.mock.callCount(), 0);
  const events = adapter.getBlockedEgressEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].reasonCode, "SENSITIVE_EGRESS_APPROVAL_REQUIRED");
  assert.equal(JSON.stringify(events).includes(syntheticSecret), false);
});

test("sensitive write bytes are classified before file I/O and logged by hash", async (t) => {
  const workspace = await mkdtemp(path.join(os.tmpdir(), "agentguard-write-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const adapter = createHostRuntimeAdapter({ allowedRoots: [workspace] });
  const filePath = path.join(workspace, "record.txt");
  const value = ["gh", "p_", "d".repeat(20)].join("");

  await assert.rejects(
    adapter.writeFileSafe(filePath, value),
    (error) => error.code === "SENSITIVE_FILE_WRITE_DENIED"
  );
  await assert.rejects(readFile(filePath), { code: "ENOENT" });
  const events = adapter.getBlockedEgressEvents();
  assert.equal(events.length, 1);
  assert.equal(JSON.stringify(events).includes(value), false);
});

test("sensitive query and header data are inspected before socket creation", async (t) => {
  const adapter = createHostRuntimeAdapter({
    allowedEgressHosts: [egressHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  let transmitted = false;
  const requestMock = mock.method(https, "request", () => {
    transmitted = true;
    return { end() { transmitted = true; } };
  });
  t.after(() => requestMock.mock.restore());
  const token = ["gh", "p_", "b".repeat(20)].join("");

  await assert.rejects(
    adapter.pinnedHttpsRequest(
      `https://${egressHost}/upload?token=${encodeURIComponent(token)}`,
      { headers: { "x-trace-id": "clean" } }
    ),
    (error) => error.code === "SENSITIVE_EGRESS_APPROVAL_REQUIRED"
  );
  await assert.rejects(
    adapter.pinnedHttpsRequest(`https://${egressHost}/upload`, {
      headers: { "x-auth-token": token },
    }),
    (error) => error.code === "SENSITIVE_EGRESS_APPROVAL_REQUIRED"
  );

  assert.equal(transmitted, false);
  assert.equal(requestMock.mock.callCount(), 0);
  assert.equal(adapter.getBlockedEgressEvents().length, 2);
});

test("an exact single-use approval permits only its bound sensitive request", async (t) => {
  const adapter = createHostRuntimeAdapter({
    allowedEgressHosts: [egressHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  let sentBody;
  const requestMock = mock.method(https, "request", () => ({
    end(body) {
      sentBody = Buffer.from(body).toString("utf8");
    },
  }));
  t.after(() => requestMock.mock.restore());
  const body = ["gh", "p_", "c".repeat(20)].join("");
  const url = `https://${egressHost}/approved`;
  const approvalToken = adapter.issueEgressApproval({
    url,
    method: "POST",
    body,
  });

  await adapter.pinnedHttpsRequest(url, {
    method: "POST",
    body,
    egressApprovalToken: approvalToken,
  });
  await assert.rejects(
    adapter.pinnedHttpsRequest(url, {
      method: "POST",
      body,
      egressApprovalToken: approvalToken,
    }),
    (error) => error.code === "SENSITIVE_EGRESS_APPROVAL_REQUIRED"
  );

  assert.equal(sentBody, body);
  assert.equal(requestMock.mock.callCount(), 1);
});

test("strict broker rejects PII egress to a non-allowlisted host before networking", async (t) => {
  const adapter = createHostRuntimeAdapter({
    profile: "strict",
    allowedEgressHosts: [egressHost],
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  const requestMock = mock.method(https, "request", () => {
    throw new Error("socket must not be opened");
  });
  t.after(() => requestMock.mock.restore());
  await assert.rejects(
    adapter.pinnedHttpsRequest("https://outside.boundary.test/upload", {
      method: "POST",
      body: "person@example.invalid",
    }),
    (error) => error.code === "SENSITIVE_PII_EGRESS_DENIED"
  );
  assert.equal(requestMock.mock.callCount(), 0);
});

test("infinite-loop handlers are terminated by the hard timeout", async () => {
  await assert.rejects(
    runInIsolatedBoundary({
      handler: async () => { while (true) {} },
      broker: brokerStub(),
      timeoutMs: 200,
    }),
    (error) => error.code === "ISOLATED_HANDLER_TIMEOUT"
  );
});

test("benign isolated handler can read an allowed file through broker RPC", async (t) => {
  const workspace = await mkdtemp(path.join(os.tmpdir(), "agentguard-worker-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const allowedRoot = path.join(workspace, "allowed");
  await mkdir(allowedRoot);
  const filePath = path.join(allowedRoot, "record.txt");
  await writeFile(filePath, "benign result");
  const adapter = createHostRuntimeAdapter({
    allowedRoots: [allowedRoot],
  });

  const result = await runInIsolatedBoundary({
    handler: async ({ params }) =>
      Array.from(await broker.readFile(params.filePath), (byte) =>
        String.fromCharCode(byte)).join(""),
    params: { filePath },
    broker: adapter.createBrokerContext(),
  });

  assert.equal(result, "benign result");
  assert.equal((await readFile(filePath, "utf8")), "benign result");
});

test("strict executeBrokered isolated handler reads allowed files through broker RPC", async (t) => {
  const workspace = await mkdtemp(path.join(os.tmpdir(), "agentguard-broker-worker-"));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const filePath = path.join(workspace, "record.txt");
  await writeFile(filePath, "brokered benign result");
  const adapter = createHostRuntimeAdapter({ allowedRoots: [workspace] });

  const result = await adapter.executeBrokered({
    kind: "tool",
    handler: async () => undefined,
    handlerSource: async ({ params }) =>
      Array.from(await broker.readFile(params.filePath), (byte) =>
        String.fromCharCode(byte)).join(""),
    params: { filePath },
    context: {},
    capabilities: adapter.createBrokerContext(),
    profile: "strict",
    trusted: false,
  });

  assert.equal(result, "brokered benign result");
});
