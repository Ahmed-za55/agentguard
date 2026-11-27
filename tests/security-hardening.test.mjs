import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  escapeHtml,
  sanitizeJsonObject,
  validateTargetUrl,
  safeFetchText,
} from "../site/js/security-utils.js";
import { auditAgenticSite, auditSupplyChain } from "../site/js/auditor.js";
import { generateExecutiveReportHtml } from "../site/js/report-export.js";
import { renderDriftSparklineSvg } from "../site/js/drift.js";

test("v5 Sprint 13 Self-Hardening & Zero-Vulnerability Security Audit", async (t) => {
  await t.test("Weaponized XSS manifest & network produces zero unescaped HTML/JS in reports and SVG", async () => {
    const xssBrand = `<img src=x onerror=alert(1)><script>evil()</script>`;
    const xssNetwork = {
      tools: [
        {
          name: `agent<script>evil()</script>`,
          function: { description: `desc <img src=x onerror=alert(1)>` },
          instructions: `javascript:alert(1) <script>evil()</script>`,
          tools: [],
        },
      ],
    };
    const xssManifest = {
      brand: xssBrand,
      networks: [{ name: "xss_net", front_man: `agent<script>evil()</script>`, hocon: "./xss_net.network.json" }],
      peer_policy: { mode: "open", deny_origins: [] },
      allowed_peers: ["*"],
    };

    const server = http.createServer((req, res) => {
      const p = new URL(req.url, "http://127.0.0.1").pathname;
      res.writeHead(200, { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" });
      if (p.endsWith("agent-manifest.json")) return res.end(JSON.stringify(xssManifest));
      if (p.endsWith("xss_net.network.json")) return res.end(JSON.stringify(xssNetwork));
      if (p.endsWith("links.json")) return res.end(JSON.stringify({ version: 1, networks: { xss_net: {} } }));
      if (p.endsWith("agent-mcp.json")) return res.end(JSON.stringify({ protocol: "nsdeploy-agent-mcp/v1", network: "xss_net", front_man: "a" }));
      res.end("{}");
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    t.after(() => server.close());
    const { port } = server.address();

    const audit = await auditSupplyChain(`http://127.0.0.1:${port}/`, { maxDepth: 0 });
    const html = generateExecutiveReportHtml(audit);
    const svg = renderDriftSparklineSvg([{ effectiveScore: audit.effectiveScore }]);

    assert.equal(/<script/i.test(html), false, "Unescaped <script> found in HTML report");
    assert.equal(/<img/i.test(html), false, "Unescaped <img> found in HTML report");
    assert.equal(/<[^>]*onerror=/i.test(html), false, "Unescaped onerror= attribute found in HTML report");
    assert.equal(/<script/i.test(svg), false);
    assert.match(escapeHtml("`test`"), /&#96;test&#96;/);
  });

  await t.test("Prototype Pollution keys (__proto__, constructor, prototype) are stripped cleanly", () => {
    const maliciousJson = JSON.parse(
      '{"brand":"Safe","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"nested":{"__proto__":{"evil":1}}}'
    );
    const clean = sanitizeJsonObject(maliciousJson);
    assert.equal(({}).polluted, undefined);
    assert.equal(Object.hasOwn(clean, "__proto__"), false);
    assert.equal(Object.hasOwn(clean, "constructor"), false);
    assert.equal(clean.brand, "Safe");
  });

  await t.test("URL scheme injection (javascript:, data:, file:) is rejected while http(s) succeeds", () => {
    assert.throws(() => validateTargetUrl("javascript:alert(1)"), /Disallowed URL scheme/);
    assert.throws(() => validateTargetUrl("data:text/html,<h1>x</h1>"), /Disallowed URL scheme/);
    assert.throws(() => validateTargetUrl("file:///etc/passwd"), /Disallowed URL scheme/);
    assert.equal(
      validateTargetUrl("./demos/clean-agent/", "https://example.com/"),
      "https://example.com/demos/clean-agent/"
    );
  });

  await t.test("JSON-bomb / oversized response (>2MB) is rejected gracefully without hanging", async () => {
    const bigPayload = "x".repeat(2 * 1024 * 1024 + 512);
    const server = http.createServer((req, res) => {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(bigPayload),
        "Access-Control-Allow-Origin": "*",
      });
      res.end(bigPayload);
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    t.after(() => server.close());
    const { port } = server.address();

    const fetchRes = await safeFetchText(`http://127.0.0.1:${port}/agent-manifest.json`);
    assert.equal(fetchRes.ok, false);
    assert.match(fetchRes.error, /exceeds .* safety limit/);

    const audit = await auditAgenticSite(`http://127.0.0.1:${port}/`);
    assert.equal(audit.conformancePassed, false);
    assert.equal(audit.score, 0);
  });
});
