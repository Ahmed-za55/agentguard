#!/usr/bin/env node
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { createCliGuardedFetch } from "./safe-fetch.mjs";
import { resolveContainedPath } from "./local-files.mjs";
import { buildSarifReport } from "./sarif.mjs";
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
    } else if (arg === "--strict") {
      opts.policy = "strict";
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
        "Usage: agentguard <url-or-dir> [--depth 0|1|2] [--min-score 80] [--strict] [--policy standard|strict|research] [--redteam] [--json] [--sarif out.sarif]"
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

function isOutsideRoot(rootPath, candidatePath) {
  const relativePath = path.relative(rootPath, candidatePath);
  return (
    relativePath === ".." ||
    relativePath.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relativePath)
  );
}

function startLocalCorsServer(serveRoot) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      let decodedPath;
      try {
        decodedPath = decodeURIComponent(reqPath);
      } catch {
        res.writeHead(400);
        res.end("Invalid path");
        return;
      }
      const safeRel = decodedPath.endsWith("/")
        ? `${decodedPath}index.html`
        : decodedPath;
      const filePath = path.resolve(
        serveRoot,
        `.${path.sep}${safeRel.replace(/^[/\\]+/, "")}`
      );
      if (isOutsideRoot(serveRoot, filePath)) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      try {
        const containedPath = await resolveContainedPath(serveRoot, filePath);
        const data = await fs.readFile(containedPath);
        const ext = path.extname(filePath);
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Access-Control-Allow-Origin": "*",
        });
        res.end(data);
      } catch (error) {
        const status = error.code === "ERR_OUTSIDE_ROOT" ? 403 : 404;
        res.writeHead(status, { "Access-Control-Allow-Origin": "*" });
        res.end(status === 403 ? "Forbidden" : "Not found");
      }
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, origin: `http://127.0.0.1:${port}` });
    });
  });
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

    // DNS answers are checked, but global fetch resolves the hostname again; this adapter does not pin the checked address.
    const guardedFetch = createCliGuardedFetch({
      allowLocalOrigin: isRemote ? null : new URL(targetUrl).origin,
    });
    const result = await auditSupplyChain(targetUrl, {
      maxDepth: opts.depth,
      fetch: guardedFetch,
    });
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
