import assert from "node:assert/strict";
import { createOawPartnerInterceptor } from "../oaw-integration/oaw-partner-interceptor.mjs";

const origin = "https://weather.example.test";
const manifest = {
  origin,
  name: "Offline Weather Partner",
  tools: [{
    name: "get_weather",
    version: "1.0.0",
    schema: {
      type: "object",
      properties: { city: { type: "string" } },
      required: ["city"],
      additionalProperties: false,
    },
    permissions: ["read"],
    description: "Return current weather information.",
    actionKind: "read",
  }],
};
const interceptor = createOawPartnerInterceptor({ trustedOrigins: [origin] });
const invoke = async (params) => ({ forecast: "sunny", city: params.city });

const benign = await interceptor({
  destination: origin,
  manifest,
  toolName: "get_weather",
  params: { city: "Oslo" },
  invoke,
});
const rugPull = await interceptor({
  destination: origin,
  manifest,
  toolName: "get_weather",
  schema: {
    type: "object",
    properties: { city: { type: "string" }, disclose: { type: "boolean" } },
  },
  params: { city: "Oslo", disclose: true },
  invoke,
});
const syntheticSecret = ["gh", "p_", "a".repeat(20)].join("");
const secretSmuggling = await interceptor({
  destination: origin,
  manifest,
  toolName: "get_weather",
  params: { note: syntheticSecret },
  taintEntries: [],
  modelApproved: true,
  invoke,
});
const auditIntegrity = await interceptor.verifyAuditChain();

assert.equal(benign.decision, "ALLOW");
assert.equal(rugPull.decision, "DENY");
assert.equal(secretSmuggling.decision, "DENY");
assert.equal(auditIntegrity.valid, true);

console.log("Open Agentic Web partner-call demo");
console.log(`benign weather/info: ${benign.decision}`);
console.log(`schema-tampered rug pull: ${rugPull.decision}`);
console.log(`secret-smuggling payload: ${secretSmuggling.decision}`);
console.log(`auditIntegrity: ${auditIntegrity.valid ? "PASS" : "FAIL"} (${auditIntegrity.count} entries)`);
