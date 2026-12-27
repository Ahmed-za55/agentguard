import test from "node:test";
import assert from "node:assert/strict";
import { auditSupplyChain } from "../site/js/auditor.js";

function makeFetch(fixtures) {
  return async (url) => {
    const key = String(url);
    if (!Object.prototype.hasOwnProperty.call(fixtures, key)) {
      return new Response("Not Found", { status: 404, headers: { "content-type": "text/plain" } });
    }
    const entry = fixtures[key];
    const headers = { "content-type": "application/json", ...(entry.cors ? { "access-control-allow-origin": "*" } : {}) };
    return new Response(JSON.stringify(entry.body), { status: 200, headers });
  };
}

function baseSite(origin, { manifestCors = true, networkCors = true } = {}) {
  return {
    [`${origin}/agent-manifest.json`]: {
      cors: manifestCors,
      body: {
        brand: "CORS Test Agent",
        peer_policy: { mode: "closed" },
        networks: [{ name: "demo", front_man: "assistant", hocon: "./demo.network.json" }],
      },
    },
    [`${origin}/links.json`]: { cors: true, body: { version: 1, networks: {} } },
    [`${origin}/agent-mcp.json`]: { cors: true, body: { protocol: "mcp", network: "demo" } },
    [`${origin}/demo.network.json`]: {
      cors: networkCors,
      body: {
        metadata: { description: "Minimal CORS test network." },
        tools: [{ name: "assistant", instructions: "Answer status questions clearly.", tools: ["get_status"] }],
      },
    },
  };
}

test("manifest missing CORS fails conformance", async () => {
  const origin = "https://no-manifest-cors.example";
  const result = await auditSupplyChain(origin, { maxDepth: 0, maxNodes: 4, fetch: makeFetch(baseSite(origin, { manifestCors: false, networkCors: true })) });
  assert.equal(result.conformancePassed, false);
  assert.ok(result.findings.some((f) => f.severity === "high" && f.category === "Conformance" && /agent-manifest\.json/.test(f.title)));
});

test("network file missing CORS fails conformance", async () => {
  const origin = "https://no-net-cors.example";
  const result = await auditSupplyChain(origin, { maxDepth: 0, maxNodes: 4, fetch: makeFetch(baseSite(origin, { manifestCors: true, networkCors: false })) });
  assert.equal(result.conformancePassed, false);
  assert.ok(result.findings.some((f) => f.severity === "high" && f.category === "Conformance" && /demo\.network\.json/.test(f.title)));
});

test("CORS on manifest and network passes conformance", async () => {
  const origin = "https://with-cors.example";
  const result = await auditSupplyChain(origin, { maxDepth: 0, maxNodes: 4, fetch: makeFetch(baseSite(origin, { manifestCors: true, networkCors: true })) });
  assert.equal(result.conformancePassed, true);
});
