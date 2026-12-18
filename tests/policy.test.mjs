import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { auditSupplyChain } from "../site/js/auditor.js";
import { evaluatePolicy } from "../site/js/policy-engine.js";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const DIST_ROOT = path.join(PROJECT_ROOT, "dist");
const CLI_PATH = path.join(PROJECT_ROOT, "cli", "agentguard-cli.mjs");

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

test("v4 Sprint 8 Zero-Trust Policy-as-Code Engine", async (t) => {
  const { server, origin } = await startServer(DIST_ROOT);
  t.after(() => server.close());

  const cleanAudit = await auditSupplyChain(`${origin}/demos/clean-agent/`, { maxDepth: 2 });
  const protectedAudit = await auditSupplyChain(`${origin}/demos/protected-client/`, { maxDepth: 2 });
  const trapAudit = await auditSupplyChain(`${origin}/demos/trap-agent/`, { maxDepth: 2 });

  await t.test("clean-agent (with valid ECDSA attestation) gets ALLOW under strict policy", () => {
    const ev = evaluatePolicy(cleanAudit, "strict");
    assert.equal(ev.decision, "ALLOW");
    assert.equal(ev.violations.length, 0);
  });

  await t.test("protected-client gets ALLOW under standard and DENY under strict (missing ECDSA attestation)", () => {
    const stdEv = evaluatePolicy(protectedAudit, "standard");
    assert.equal(stdEv.decision, "ALLOW");

    const strictEv = evaluatePolicy(protectedAudit, "strict");
    assert.equal(strictEv.decision, "DENY");
    assert.ok(
      strictEv.violations.some((v) => v.rule === "requireValidAttestation"),
      "Expected requireValidAttestation violation under strict policy"
    );
  });

  await t.test("trap-agent gets DENY under strict, standard, and research policies", () => {
    for (const name of ["strict", "standard", "research"]) {
      const ev = evaluatePolicy(trapAudit, name);
      assert.equal(ev.decision, "DENY", `Expected DENY for trap-agent under ${name}`);
    }
  });

  await t.test("custom JSON policy object evaluation works cleanly", () => {
    const ev = evaluatePolicy(protectedAudit, {
      name: "custom-hop-limit",
      minEffectiveScore: 90,
      maxPeerHops: 0,
    });
    assert.equal(ev.policyName, "custom-hop-limit");
    assert.equal(ev.decision, "DENY");
    assert.ok(ev.violations.some((v) => v.rule === "maxPeerHops"));
  });

  await t.test("maxPeerHops counts BFS depth rather than flat peer fan-out", () => {
    const policy = {
      name: "depth-two",
      minEffectiveScore: 0,
      requireConformance: false,
      requireClosedPeerPolicy: false,
      maxPeerHops: 2,
    };
    const flatFanOut = evaluatePolicy({
      score: 100,
      conformancePassed: true,
      findings: [],
      hops: [
        { depth: 0 },
        { depth: 1 },
        { depth: 1 },
        { depth: 1 },
        { depth: 1 },
      ],
    }, policy);
    assert.equal(flatFanOut.decision, "ALLOW");
    assert.ok(flatFanOut.passedRules.some((rule) => rule.rule === "maxPeerHops" && rule.actual === 1));

    const deepChain = evaluatePolicy({
      score: 100,
      conformancePassed: true,
      findings: [],
      hops: [{ depth: 0 }, { depth: 1 }, { depth: 2 }, { depth: 3 }],
    }, policy);
    assert.equal(deepChain.decision, "DENY");
    const depthViolation = deepChain.violations.find((violation) => violation.rule === "maxPeerHops");
    assert.equal(depthViolation.actual, 3);
    assert.match(depthViolation.message, /Maximum crawled peer depth is 3; policy allows at most 2/);
  });

  await t.test("CLI --policy strict exits 0 on clean-agent and exits 1 on trap-agent", async () => {
    const { stdout } = await execFileAsync(process.execPath, [
      CLI_PATH,
      path.join(PROJECT_ROOT, "demos", "clean-agent"),
      "--policy",
      "strict",
    ]);
    assert.match(stdout, /Policy Gate \(strict\):\s*ALLOW/);

    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [
          CLI_PATH,
          path.join(PROJECT_ROOT, "demos", "trap-agent"),
          "--policy",
          "strict",
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stdout, /Policy Gate \(strict\):\s*DENY/);
        return true;
      }
    );
  });
});
