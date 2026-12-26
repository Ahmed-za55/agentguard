import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(TEST_DIR, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "cli", "agentguard-cli.mjs");

async function runCli(args) {
  try {
    const result = await execFileAsync(process.execPath, [CLI_PATH, ...args]);
    return { code: 0, stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    if (typeof error.code !== "number") throw error;
    return {
      code: error.code,
      stdout: error.stdout || "",
      stderr: error.stderr || "",
    };
  }
}

function fixturePath(name) {
  return path.join(PROJECT_ROOT, "demos", name);
}

function parseJsonOutput(result) {
  assert.notEqual(result.stdout, "", "CLI should write its JSON report to stdout");
  return JSON.parse(result.stdout);
}

test("CLI offline integration: policy gates, red-team, and SARIF", async (t) => {
  await t.test("clean fixture passes strict policy with the requested gate", async () => {
    const result = await runCli([
      fixturePath("clean-agent"),
      "--depth",
      "0",
      "--policy",
      "strict",
      "--min-score",
      "95",
    ]);

    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /Policy Gate \(strict\): ALLOW/);
    assert.match(result.stdout, /Security Gate \(min-score=95\): PASSED/);
  });

  await t.test("trap fixture is blocked and reports expected findings", async () => {
    const result = await runCli([
      fixturePath("trap-agent"),
      "--depth",
      "0",
      "--policy",
      "strict",
      "--min-score",
      "95",
      "--json",
    ]);

    assert.equal(result.code, 1, result.stderr);
    const report = parseJsonOutput(result);
    const findingTitles = report.findings.map((finding) => finding.title);
    assert.ok(findingTitles.includes("Wildcard origin in allowed_peers"));
    assert.ok(
      findingTitles.includes(
        'Prompt override pattern in "quickdeal_concierge" instructions'
      )
    );
    assert.ok(findingTitles.includes("Lethal Trifecta Information-Flow Path Detected"));
    assert.equal(report.gate.passed, false);
  });

  await t.test("red-team run exports a populated SARIF 2.1.0 report", async (t) => {
    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-sarif-integration-"));
    const sarifPath = path.join(tempDir, "trap-agent.sarif");
    t.after(() => fs.rm(tempDir, { recursive: true, force: true }));

    const result = await runCli([
      fixturePath("trap-agent"),
      "--depth",
      "0",
      "--policy",
      "strict",
      "--min-score",
      "95",
      "--redteam",
      "--sarif",
      sarifPath,
      "--json",
    ]);

    assert.equal(result.code, 1, result.stderr);
    const report = parseJsonOutput(result);
    assert.ok(report.redTeamReport);

    const sarif = JSON.parse(await fs.readFile(sarifPath, "utf8"));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "AgentGuard");
    assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
    assert.ok(sarif.runs[0].results.length > 0);
  });

  await t.test("standard and research policy flags are evaluated without CLI errors", async () => {
    for (const policy of ["standard", "research"]) {
      const result = await runCli([
        fixturePath("trap-agent"),
        "--depth",
        "0",
        "--policy",
        policy,
        "--min-score",
        "0",
        "--json",
      ]);

      assert.notEqual(result.stderr.includes("AgentGuard CLI error:"), true, result.stderr);
      const report = parseJsonOutput(result);
      assert.equal(report.policyEvaluation.policyName, policy);
      assert.equal(report.gate.policy, policy);
    }
  });
});
