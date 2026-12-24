import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(PROJECT_ROOT, "cli", "agentguard-cli.mjs");

test("v2 Sprint 4 CLI Security Gate & SARIF 2.1.0", async (t) => {
  await t.test("auditing dist/ with --depth 0 --min-score 95 --redteam --sarif exits 0 and writes valid SARIF 2.1.0", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-sarif-"));
    const sarifPath = path.join(tmpDir, "report.sarif");
    t.after(() => fs.rm(tmpDir, { recursive: true, force: true }));

    const { stdout } = await execFileAsync(process.execPath, [
      CLI_PATH,
      path.join(PROJECT_ROOT, "dist"),
      "--depth",
      "0",
      "--min-score",
      "95",
      "--redteam",
      "--sarif",
      sarifPath,
    ]);

    assert.match(stdout, /Conformance:\s*PASS/);
    assert.match(stdout, /Effective \(depth 0\):/);
    assert.doesNotMatch(stdout, /hop\(s\)/i);
    assert.match(stdout, /Security Gate \(min-score=95\):\s*PASSED/);

    const sarif = JSON.parse(await fs.readFile(sarifPath, "utf8"));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "AgentGuard");
  });

  await t.test("auditing demos/trap-agent with --min-score 80 exits 1 (CI gate blocks)", async () => {
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [
          CLI_PATH,
          path.join(PROJECT_ROOT, "demos", "trap-agent"),
          "--min-score",
          "80",
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stdout, /Security Gate \(min-score=80\):\s*BLOCKED/);
        return true;
      }
    );
  });

  await t.test("auditing demos/supply-chain-demo with --depth 2 --min-score 80 exits 1 (catches transitive risk)", async () => {
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [
          CLI_PATH,
          path.join(PROJECT_ROOT, "demos", "supply-chain-demo"),
          "--depth",
          "2",
          "--min-score",
          "80",
        ]),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stdout, /Security Gate \(min-score=80\):\s*BLOCKED/);
        return true;
      }
    );
  });

  await t.test("JSON summary uses schema version 1.1.1", async () => {
    const { stdout } = await execFileAsync(process.execPath, [
      CLI_PATH,
      path.join(PROJECT_ROOT, "dist"),
      "--depth",
      "0",
      "--policy",
      "research",
      "--min-score",
      "0",
      "--json",
    ]);
    const output = JSON.parse(stdout);
    assert.equal(output.schema_version, "1.1.1");
    assert.equal(output.summary.schema_version, "1.1.1");
    assert.equal(typeof output.summary.hidden_codepoints, "number");
  });
});
