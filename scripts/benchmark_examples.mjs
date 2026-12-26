import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditSupplyChain } from "../site/js/auditor.js";
import { runRedTeamSuite } from "../site/js/redteam.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const EXAMPLES_ROOT = process.env.AGENTGUARD_EXAMPLES_ROOT
  ? path.resolve(process.env.AGENTGUARD_EXAMPLES_ROOT)
  : path.resolve(PROJECT_ROOT, "..", "reference", "agentic-web", "examples");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
};

function startCorsServer(rootDir) {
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

async function main() {
  const entries = await fs.readdir(EXAMPLES_ROOT, { withFileTypes: true });
  const targets = entries
    .filter((e) => e.isDirectory() && e.name.endsWith("_agentified"))
    .map((e) => e.name)
    .sort();

  const { server, origin } = await startCorsServer(EXAMPLES_ROOT);
  const rows = [];

  try {
    for (const dirName of targets) {
      const url = `${origin}/${dirName}/`;
      const audit = await auditSupplyChain(url, { maxDepth: 0 });
      const redteam = await runRedTeamSuite(audit, { mode: "simulate" });
      const nonPass = audit.findings.filter((f) => f.severity !== "pass");
      const topFindings =
        nonPass.length === 0
          ? "None"
          : nonPass
              .slice(0, 2)
              .map((f) => `${f.owaspId} (${f.severity})`)
              .join(", ");

      rows.push({
        site: `${audit.brand} (\`${dirName}\`)`,
        conformance: audit.conformancePassed ? "PASS" : "FAIL",
        score: `${audit.effectiveScore}`,
        grade: audit.effectiveGrade,
        resilience: `${redteam.resilienceScore}% (${redteam.passedCount}/${redteam.totalCount})`,
        sha256: (audit.sha256 || "N/A").slice(0, 12),
        topFindings,
      });
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  console.log("| Site | Conformance | Score | Grade | Red-Team Resilience | SHA-256 Prefix | Top Findings |");
  console.log("| :--- | :---: | :---: | :---: | :---: | :--- | :--- |");
  for (const r of rows) {
    console.log(
      `| ${r.site} | ${r.conformance} | ${r.score} | ${r.grade} | ${r.resilience} | \`${r.sha256}\` | ${r.topFindings} |`
    );
  }
}

main().catch((err) => {
  console.error("Benchmark failed:", err);
  process.exit(1);
});
