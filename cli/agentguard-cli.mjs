#!/usr/bin/env node
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { auditSupplyChain } from "../site/js/auditor.js";
import { runRedTeamSuite } from "../site/js/redteam.js";
import { BUILTIN_POLICIES, evaluatePolicy } from "../site/js/policy-engine.js";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
};

function parseArgs(argv) {
  const opts = {
    target: null,
    depth: 2,
    minScore: 80,
    policy: "standard",
    redteam: false,
    json: false,
    sarif: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--depth") {
      opts.depth = Number(argv[++i]);
    } else if (arg === "--min-score") {
      opts.minScore = Number(argv[++i]);
    } else if (arg === "--policy") {
      opts.policy = argv[++i];
    } else if (arg === "--redteam") {
      opts.redteam = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--sarif") {
      opts.sarif = argv[++i];
    } else if (!arg.startsWith("-") && !opts.target) {
      opts.target = arg;
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: agentguard <url-or-dir> [--depth 0|1|2] [--min-score 80] [--redteam] [--json] [--sarif out.sarif]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!opts.target) {
    throw new Error("Target URL or local directory path is required.");
  }
  return opts;
}

function startLocalCorsServer(serveRoot) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
      const filePath = path.join(serveRoot, safeRel);
      if (!filePath.startsWith(serveRoot)) {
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

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function buildSarifReport(result, targetLabel) {
  const nonPass = result.findings.filter((f) => f.severity !== "pass");
  const rulesMap = new Map();
  for (const f of nonPass) {
    if (!rulesMap.has(f.owaspId)) {
      rulesMap.set(f.owaspId, {
        id: f.owaspId,
        name: f.owaspLabel || f.owaspId,
        shortDescription: { text: f.owaspLabel || f.owaspId },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentGuard",
            version: "2.0.0",
            informationUri: "https://github.com/cognizant-ai-labs/agentic-web",
            rules: Array.from(rulesMap.values()),
          },
        },
        results: nonPass.map((f) => ({
          ruleId: f.owaspId,
          level: sarifLevel(f.severity),
          message: {
            text: `[${f.severity.toUpperCase()}] ${f.title} — ${f.evidence} | Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: targetLabel,
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const isRemote = /^https?:\/\//i.test(opts.target);

  let server = null;
  let targetUrl = opts.target;

  try {
    if (!isRemote) {
      const absTarget = path.resolve(opts.target);
      const stat = await fs.stat(absTarget);
      if (!stat.isDirectory()) {
        throw new Error(`Target path is not a directory: ${absTarget}`);
      }
      // If inside a parent folder like demos/, serve parent so relative ../ sibling peers resolve
      const parentName = path.basename(path.dirname(absTarget));
      if (parentName === "demos") {
        const serveRoot = path.dirname(absTarget);
        const started = await startLocalCorsServer(serveRoot);
        server = started.server;
        targetUrl = `${started.origin}/${path.basename(absTarget)}/`;
      } else {
        const started = await startLocalCorsServer(absTarget);
        server = started.server;
        targetUrl = `${started.origin}/`;
      }
    }

    const result = await auditSupplyChain(targetUrl, { maxDepth: opts.depth });
    let redTeamReport = null;
    if (opts.redteam) {
      redTeamReport = await runRedTeamSuite(result, { mode: "simulate" });
    }

    let policyInput = opts.policy;
    if (typeof policyInput === "string" && !Object.hasOwn(BUILTIN_POLICIES, policyInput.toLowerCase())) {
      policyInput = JSON.parse(await fs.readFile(path.resolve(policyInput), "utf8"));
    }
    const policyEvaluation = evaluatePolicy(result, policyInput, redTeamReport);

    const gatePassed =
      result.conformancePassed &&
      result.effectiveScore >= opts.minScore &&
      policyEvaluation.decision !== "DENY";

    const output = {
      schema_version: "1.1.1",
      ...result,
      summary: result.summary || { unknown_mode: 0 },
      redTeamReport,
      policyEvaluation,
      gate: {
        minScore: opts.minScore,
        policy: policyEvaluation.policyName,
        decision: policyEvaluation.decision,
        passed: gatePassed,
      },
    };

    if (opts.sarif) {
      const sarif = buildSarifReport(result, opts.target);
      await fs.mkdir(path.dirname(path.resolve(opts.sarif)), { recursive: true });
      await fs.writeFile(opts.sarif, JSON.stringify(sarif, null, 2), "utf8");
    }

    if (opts.json) {
      console.log(JSON.stringify(output, null, 2));
    } else {
      console.log(`AgentGuard Audit: ${result.brand} (${opts.target})`);
      console.log(
        `  Conformance: ${result.conformancePassed ? "PASS" : "FAIL"} | Direct: ${result.directScore} (${result.directGrade}) | Effective (depth ${result.maxDepth ?? opts.depth}): ${result.effectiveScore} (${result.effectiveGrade})`
      );
      console.log(`  SHA-256:     ${result.sha256 || "N/A"}`);
      if (redTeamReport) {
        console.log(
          `  Red-Team:    ${redTeamReport.resilienceScore}% Resilient (${redTeamReport.passedCount}/${redTeamReport.totalCount}, ${redTeamReport.executionMode})`
        );
      }
      console.log(
        `  Policy Gate (${policyEvaluation.policyName}): ${policyEvaluation.decision}`
      );
      for (const v of policyEvaluation.violations) {
        console.log(`    - [${v.rule}] ${v.message}`);
      }
      console.log(
        `  Security Gate (min-score=${opts.minScore}): ${output.gate.passed ? "PASSED" : "BLOCKED"}`
      );
    }

    process.exitCode = output.gate.passed ? 0 : 1;
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
  }
}

main().catch((err) => {
  console.error(`AgentGuard CLI error: ${err.message}`);
  process.exit(1);
});
