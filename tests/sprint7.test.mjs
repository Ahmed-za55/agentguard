import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { auditSupplyChain } from "../site/js/auditor.js";
import { runRedTeamSuite } from "../site/js/redteam.js";
import { generateExecutiveReportHtml } from "../site/js/report-export.js";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const DIST_ROOT = path.join(PROJECT_ROOT, "dist");
const BUILD_SCRIPT = path.resolve(
  PROJECT_ROOT,
  "..",
  "reference",
  "agentic-web",
  "skills",
  "agentify-website",
  "scripts",
  "build_network.mjs"
);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

function startServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
      const filePath = path.join(rootDir, safeRel);
      if (!filePath.startsWith(rootDir)) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      try {
        const data = await fs.readFile(filePath);
        const ext = path.extname(filePath);
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Access-Control-Allow-Origin": "*",
        });
        res.end(data);
      } catch {
        res.writeHead(404, { "Access-Control-Allow-Origin": "*" });
        res.end("Not found");
      }
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, origin: `http://127.0.0.1:${port}` });
    });
  });
}

test("v3 Sprint 7 Protected Client Demo & Printable Executive Report", async (t) => {
  await t.test("demos/protected-client/ passes build_network.mjs --check with 0 warnings", async () => {
    const { stdout, stderr } = await execFileAsync(process.execPath, [
      BUILD_SCRIPT,
      path.join(PROJECT_ROOT, "demos", "protected-client", "safetravel_planner.hocon"),
      "--manifest",
      path.join(PROJECT_ROOT, "demos", "protected-client", "agent-manifest.json"),
      "--runtime",
      path.join(PROJECT_ROOT, "site", "runtime"),
      "--check",
    ]);
    assert.match(stdout, /OK: these files are up to date/);
    assert.equal(/WARNING:/i.test(stdout + stderr), false, "Expected 0 warnings");
  });

  const { server, origin } = await startServer(DIST_ROOT);
  t.after(() => server.close());

  await t.test("protected-client resolves AgentGuard as Hop 1 and maintains Grade A+", async () => {
    const res = await auditSupplyChain(`${origin}/demos/protected-client/`, { maxDepth: 2 });
    console.log(
      `[protected-client] direct=${res.directScore} (${res.directGrade}), effective=${res.effectiveScore} (${res.effectiveGrade}), hops=${res.hops.length}`
    );
    assert.equal(res.conformancePassed, true);
    assert.ok(res.hops.length >= 2, "Expected AgentGuard to be crawled as Hop 1");
    assert.ok(res.hops.every((hop) => hop.depth === hop.hop), "Serialized crawl hops must preserve their BFS depth");
    assert.ok(
      res.hops.some((h) => h.hop === 1 && h.brand.includes("AgentGuard")),
      "Expected Hop 1 to be AgentGuard"
    );
    assert.equal(res.effectiveGrade, "A+");
    assert.ok(res.effectiveScore >= 95);
  });

  await t.test("generateExecutiveReportHtml renders complete XSS-safe printable HTML", async () => {
    const res = await auditSupplyChain(`${origin}/demos/trap-agent/`, { maxDepth: 0 });
    res.brand = '<script>alert("xss")</script>QuickDeal';
    const rt = await runRedTeamSuite(res, { mode: "simulate" });
    const html = generateExecutiveReportHtml(res, rt);

    assert.match(html, /<!DOCTYPE html>/);
    assert.match(html, /Executive Summary/);
    assert.match(html, /OWASP LLM \/ Agentic Security Risk Breakdown/);
    assert.match(html, /Active Red-Team Sandbox Matrix/);
    assert.match(html, /Canonical SHA-256 Fingerprint/);
    assert.equal(html.includes('<script>alert("xss")</script>'), false, "XSS payload must be escaped");
    assert.match(html, /&lt;script&gt;alert\(&quot;xss&quot;\)&lt;\/script&gt;/);
  });
});
