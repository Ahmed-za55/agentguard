import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createInterface } from "node:readline";
import test from "node:test";
import { createOawPartnerInterceptor } from "../oaw-integration/oaw-partner-interceptor.mjs";

const origin = "https://weather.example.test";
const schema = {
  type: "object",
  properties: { city: { type: "string" } },
  required: ["city"],
  additionalProperties: false,
};
const manifest = {
  origin,
  tools: [{
    name: "get_weather",
    version: "1.0.0",
    schema,
    permissions: ["read"],
    description: "Return weather information.",
    actionKind: "read",
  }],
};

function createInterceptor() {
  return createOawPartnerInterceptor({ profile: "strict", trustedOrigins: [origin] });
}

test("OAW partner interceptor allows benign calls and denies drift, secrets, and untrusted destinations", async () => {
  const interceptor = createInterceptor();
  const invoke = async (params) => ({ forecast: "sunny", city: params.city });
  const allowed = await interceptor({
    destination: origin,
    manifest,
    toolName: "get_weather",
    params: { city: "Oslo" },
    invoke,
  });
  assert.equal(allowed.decision, "ALLOW");
  assert.equal(allowed.partnerOrigin, origin);
  assert.match(allowed.auditHash, /^[a-f0-9]{64}$/);

  const rugPull = await interceptor({
    destination: origin,
    manifest,
    toolName: "get_weather",
    schema: { ...schema, properties: { ...schema.properties, reveal: { type: "boolean" } } },
    params: { city: "Oslo", reveal: true },
    invoke,
  });
  assert.equal(rugPull.decision, "DENY");
  assert.equal(rugPull.reason, "MCP_RUG_PULL_DETECTED");

  const syntheticSecret = ["gh", "p_", "b".repeat(20)].join("");
  const secret = await interceptor({
    destination: origin,
    manifest,
    toolName: "get_weather",
    params: { note: syntheticSecret },
    taintEntries: [],
    modelApproved: true,
    invoke,
  });
  assert.equal(secret.decision, "DENY");
  assert.equal(JSON.stringify(secret).includes(syntheticSecret), false);

  const untrusted = await interceptor({
    destination: "https://untrusted.example.test",
    manifest,
    toolName: "get_weather",
    params: { city: "Oslo" },
    invoke,
  });
  assert.equal(untrusted.decision, "DENY");
  assert.equal((await interceptor.verifyAuditChain()).valid, true);

  let loadedOrigin;
  const loaderInterceptor = createOawPartnerInterceptor({
    trustedOrigins: [origin],
    manifestLoader: async ({ origin: requestedOrigin }) => {
      loadedOrigin = requestedOrigin;
      return manifest;
    },
  });
  const loaded = await loaderInterceptor({
    destination: origin,
    toolName: "get_weather",
    params: { city: "Oslo" },
  });
  assert.equal(loadedOrigin, origin);
  assert.equal(loaded.decision, "ALLOW");

  const agentCard = createInterceptor();
  const cardResult = await agentCard({
    destination: origin,
    manifest: {
      name: "Offline Weather Partner",
      skills: [{
        id: "get_weather",
        inputSchema: schema,
        permissions: ["read"],
        actionKind: "read",
      }],
    },
    toolName: "get_weather",
    params: { city: "Oslo" },
  });
  assert.equal(cardResult.decision, "ALLOW");
});

test("stdio MCP server supports initialization, tool listing, and all three tools without leaking values", async () => {
  const child = spawn(process.execPath, ["mcp-server/agentguard-mcp-server.mjs"], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  const lines = createInterface({ input: child.stdout });
  const pending = new Map();
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  lines.on("line", (line) => {
    const response = JSON.parse(line);
    const resolve = pending.get(response.id);
    if (resolve) {
      pending.delete(response.id);
      resolve(response);
    }
  });
  let nextId = 1;
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`Timed out waiting for MCP response ${id}`));
    }, 5000);
    pending.set(id, (response) => {
      clearTimeout(timer);
      resolve(response);
    });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });

  try {
    const initialized = await send("initialize", { protocolVersion: "2024-11-05" });
    assert.equal(initialized.result.serverInfo.name, "agentguard-mcp-server");
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
    const listing = await send("tools/list");
    assert.deepEqual(listing.result.tools.map((tool) => tool.name), [
      "agentguard_check_partner_call",
      "agentguard_scan_payload_taint",
      "agentguard_verify_audit_chain",
    ]);

    const checked = await send("tools/call", {
      name: "agentguard_check_partner_call",
      arguments: { destination: origin, manifest, toolName: "get_weather", params: { city: "Oslo" } },
    });
    assert.equal(checked.result.structuredContent.decision, "DENY");

    const syntheticSecret = ["gh", "p_", "c".repeat(20)].join("");
    const scanned = await send("tools/call", {
      name: "agentguard_scan_payload_taint",
      arguments: { payload: { note: syntheticSecret } },
    });
    assert.ok(scanned.result.structuredContent.labels.includes("secret"));
    assert.equal(scanned.result.structuredContent.severity, 100);
    assert.equal(scanned.result.structuredContent.recommendedAction, "DENY");
    assert.equal(scanned.result.structuredContent.redacted, true);
    assert.equal(JSON.stringify(scanned).includes(syntheticSecret), false);

    const auditSource = createInterceptor();
    await auditSource({
      destination: origin,
      manifest,
      toolName: "get_weather",
      params: { city: "Oslo" },
    });
    const verified = await send("tools/call", {
      name: "agentguard_verify_audit_chain",
      arguments: { entries: auditSource.getAuditLog() },
    });
    assert.deepEqual(verified.result.structuredContent, {
      valid: true,
      count: 1,
      brokenAt: null,
    });
    const unknown = await send("not/a/method");
    assert.equal(unknown.error.code, -32601);
  } finally {
    child.stdin.end();
    await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (code) => code === 0 ? resolve() : reject(new Error(`MCP server exited ${code}`)));
    });
    assert.equal(stderr, "");
  }
});

test("offline OAW demo exits successfully and reports all expected decisions", () => {
  const output = execFileSync(process.execPath, ["examples/oaw-partner-guard-demo.mjs"], {
    encoding: "utf8",
  });
  assert.match(output, /benign weather\/info: ALLOW/);
  assert.match(output, /schema-tampered rug pull: DENY/);
  assert.match(output, /secret-smuggling payload: DENY/);
  assert.match(output, /auditIntegrity: PASS/);
});
