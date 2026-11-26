import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { auditAgenticSite } from "../site/js/auditor.js";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_ROOT = path.resolve(__dirname, "..", "site");
const DIST_ROOT = path.resolve(__dirname, "..", "dist");
const CHECK_PARTNER_SCRIPT = path.resolve(
  __dirname,
  "..",
  "..",
  "reference",
  "agentic-web",
  "skills",
  "agentify-website",
  "scripts",
  "check_partner.mjs"
);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

function startSiteCorsServer(rootDir) {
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

test("AgentGuard site passes official check_partner.mjs and self-audit >= 95 (A+)", async (t) => {
  const { server, origin } = await startSiteCorsServer(SITE_ROOT);
  t.after(() => server.close());

  await t.test("official check_partner.mjs succeeds against locally served agentguard network", async () => {
    const networkUrl = `${origin}/agentguard`;
    const { stdout, stderr } = await execFileAsync(process.execPath, [
      CHECK_PARTNER_SCRIPT,
      networkUrl,
    ]);
    console.log("--- check_partner.mjs output ---\n" + stdout.trim());
    if (stderr) console.error(stderr);
    assert.match(stdout, /Partner network:\s*http:\/\/127\.0\.0\.1:\d+\/agentguard/);
    assert.match(stdout, /security_coordinator \(front agent\)/);
    assert.match(stdout, /OK: .*\/agentguard can be called from other sites\./);
  });

  await t.test("AgentGuard self-audit passes conformance and scores >= 95 (A+)", async () => {
    const result = await auditAgenticSite(`${origin}/`);
    console.log(`[self-audit] score=${result.score}, grade=${result.grade}, conformance=${result.conformancePassed}, sha256=${result.sha256}`);
    assert.equal(result.conformancePassed, true);
    assert.ok(result.score >= 95, `Expected self-audit score >= 95, got ${result.score}`);
    assert.equal(result.grade, "A+");
  });
});

test("GitHub Pages dist/ bundle passes structure, check_partner.mjs, and all 3 site audits", async (t) => {
  const requiredFiles = [
    ".nojekyll",
    ".well-known/nsdeploy.json",
    "demos/clean-agent/agent-manifest.json",
    "demos/trap-agent/agent-manifest.json",
  ];
  for (const rel of requiredFiles) {
    await fs.access(path.join(DIST_ROOT, rel));
  }

  const { server, origin } = await startSiteCorsServer(DIST_ROOT);
  t.after(() => server.close());

  const { stdout } = await execFileAsync(process.execPath, [
    CHECK_PARTNER_SCRIPT,
    `${origin}/agentguard`,
  ]);
  assert.match(stdout, /OK: .*\/agentguard can be called from other sites\./);

  const selfRes = await auditAgenticSite(`${origin}/`);
  assert.equal(selfRes.conformancePassed, true);
  assert.ok(selfRes.score >= 95);

  const cleanRes = await auditAgenticSite(`${origin}/demos/clean-agent/`);
  assert.equal(cleanRes.conformancePassed, true);
  assert.ok(cleanRes.score >= 90);

  const trapRes = await auditAgenticSite(`${origin}/demos/trap-agent/`);
  assert.ok(trapRes.score <= 40);
  assert.equal(trapRes.grade, "F");
});
