import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { auditSupplyChain } from "../site/js/auditor.js";

const validManifest = JSON.stringify({
  name: "Headers Test Agent",
  version: "0.3",
  description: "Test",
});

async function withServer(headers, fn) {
  const server = http.createServer((req, res) => {
    if (String(req.url).endsWith("agent-manifest.json")) {
      res.writeHead(200, { "content-type": "application/json", ...headers });
      res.end(validManifest);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const { port } = server.address();
    return await fn(`http://127.0.0.1:${port}/`);
  } finally {
    server.close();
  }
}

test("AW-18 TP: reports missing security headers as info/deployment_hardening", async () => {
  await withServer({}, async (url) => {
    const r = await auditSupplyChain(url, { maxDepth: 0 });
    const f = r.findings.find((x) => x.ruleId === "SEC-HEADERS-MISSING");
    assert.ok(f, "Expected SEC-HEADERS-MISSING finding");
    assert.equal(f.severity, "info");
    assert.equal(f.owaspId, "SEC-HEADERS");
    assert.equal(f.exposureScope, "deployment_hardening");
    assert.equal(f.confidence, "confirmed");
    assert.ok(f.evidence.includes("Content-Security-Policy"));
  });
});

test("AW-18 TN: does not emit finding when all four security headers are present", async () => {
  await withServer({
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
  }, async (url) => {
    const r = await auditSupplyChain(url, { maxDepth: 0 });
    assert.ok(!r.findings.some((x) => x.ruleId === "SEC-HEADERS-MISSING"));
  });
});
