#!/usr/bin/env node
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateSbom } from "./generate_sbom.mjs";

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const npmCli = process.env.npm_execpath;
const results = [];

function runNode(script, args = [], env = process.env) {
  return spawnSync(process.execPath, [path.join(PROJECT_ROOT, script), ...args], {
    cwd: PROJECT_ROOT,
    encoding: "utf8",
    env,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function runNpm(args) {
  if (!npmCli) throw new Error("npm_execpath is missing; invoke this check with npm run verify:release.");
  return spawnSync(process.execPath, [npmCli, ...args], {
    cwd: PROJECT_ROOT,
    encoding: "utf8",
    env: process.env,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function outputOf(result) {
  if (result.error) throw result.error;
  const output = `${result.stdout || ""}${result.stderr || ""}`;
  if (result.status !== 0) {
    const lines = output.trim().split(/\r?\n/); const fails = lines.filter((l) => /^not ok\b|\bfailed\b|ERR_ASSERTION/i.test(l)).slice(0, 10); const tail = (fails.length ? fails.join("\n") + "\n---\n" : "") + lines.slice(-6).join("\n");
    throw new Error(`process exited with ${result.status}${tail ? `\n${tail}` : ""}`);
  }
  return output;
}

function normalizeLineEndings(text) {
  return text.replace(/\r\n?/g, "\n");
}

async function check(name, run) {
  if (results.some((result) => result.status === "FAIL")) return;
  try {
    results.push({ name, status: "PASS", detail: await run() });
  } catch (error) {
    results.push({
      name,
      status: "FAIL",
      detail: error instanceof Error ? error.message : String(error),
    });
  }
}

async function filesUnder(root, relative = "") {
  const entries = await readdir(path.join(root, relative), { withFileTypes: true });
  const nested = await Promise.all(entries.map(async (entry) => {
    const child = path.join(relative, entry.name);
    if (entry.isDirectory()) return filesUnder(root, child);
    return entry.isFile() ? [child] : [];
  }));
  return nested.flat();
}

async function hashParity(sourceRoot, outputRoot, includeExtra = false) {
  const sourceFiles = (await filesUnder(sourceRoot)).sort();
  const outputFiles = new Set(await filesUnder(outputRoot));
  const mismatches = [];
  for (const relative of sourceFiles) {
    if (!outputFiles.has(relative)) {
      mismatches.push(`${relative}: missing from output`);
      continue;
    }
    const [source, output] = await Promise.all([
      readFile(path.join(sourceRoot, relative)),
      readFile(path.join(outputRoot, relative)),
    ]);
    const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
    if (digest(source) !== digest(output)) mismatches.push(`${relative}: SHA-256 differs`);
  }
  if (includeExtra) {
    const sourceFileSet = new Set(sourceFiles);
    for (const relative of outputFiles) {
      if (!sourceFileSet.has(relative)) mismatches.push(`${relative}: unexpected in output`);
    }
  }
  return { files: sourceFiles.length, mismatches };
}

await check("Offline tests", () => {
  const output = outputOf(runNpm(["test"]));
  const tests = output.match(/\btests\s+(\d+)/);
  const passed = output.match(/\bpass\s+(\d+)/);
  const failed = output.match(/\bfail\s+(\d+)/);
  if (!tests || !passed || !failed) throw new Error("test runner summary was not found");
  if (Number(tests[1]) !== Number(passed[1]) || Number(failed[1]) !== 0) {
    throw new Error(`test runner reported ${passed[1]}/${tests[1]} passed, ${failed[1]} failed`);
  }
  return `${Number(passed[1]).toLocaleString("en-US")}/${Number(tests[1]).toLocaleString("en-US")}, 0 failed`;
});

await check("TODO guard", () => {
  const output = outputOf(runNpm(["run", "check:todos"]));
  const summary = output.match(/^(\d+) open, (\d+) overdue by target, (\d+) renewed$/m);
  if (!summary) throw new Error("TODO guard summary was not found");
  if (Number(summary[1]) !== 0) throw new Error(`${summary[1]} open TODOs`);
  return `${summary[1]} open, ${summary[2]} overdue, ${summary[3]} renewed`;
});

await check("Adversarial probes", () => {
  const output = outputOf(runNode("scripts/adversarial_probe.mjs"));
  const summary = output.match(/Adversarial Probe: (\d+)\/12 caught, (\d+)\/12 blind spots/);
  if (!summary || Number(summary[1]) !== 12 || Number(summary[2]) !== 0) {
    throw new Error("expected 12/12 caught and 0/12 blind spots");
  }
  return "12 handcrafted adversarial cases, all detected";
});

await check("Official examples", () => {
  const output = outputOf(runNode("scripts/benchmark_examples.mjs"));
  const rows = output.split(/\r?\n/).filter((line) => /^\| .+ \| (?:PASS|FAIL) \| \d+ \| .+ \|/.test(line));
  if (rows.length !== 3) {
    throw new Error(`expected 3 official example rows; found ${rows.length}`);
  }
  const expected = [
    ["guesthouse_agentified", /^\| .+\(`guesthouse_agentified`\) \| PASS \| 100 \| A\+ \|/],
    ["harbor_tours_agentified", /^\| .+\(`harbor_tours_agentified`\) \| PASS \| 56 \| D \|/],
    ["marrow_point_pizza_agentified", /^\| .+\(`marrow_point_pizza_agentified`\) \| PASS \| 78 \| C \|/],
  ];
  for (const [name, re] of expected) {
    if (!rows.some((line) => re.test(line))) {
      throw new Error(`unexpected official example result for ${name}`);
    }
  }
  return "3/3 PASS (guesthouse 100/A+, harbor_tours 56/D, pizza 78/C)";
});

await check("Strict clean-agent policy", () => {
  outputOf(runNode("cli/agentguard-cli.mjs", [
    "demos/clean-agent",
    "--depth", "0",
    "--policy", "strict",
    "--min-score", "95",
  ]));
  return "strict policy gate passed";
});

let buildDirectory;
await check("Distribution build", async () => {
  buildDirectory = await mkdtemp(path.join(os.tmpdir(), "agentguard-release-"));
  const output = outputOf(runNode("scripts/build_dist.mjs", [path.join(buildDirectory, "dist")]));
  const result = await hashParity(path.join(PROJECT_ROOT, "site"), path.join(buildDirectory, "dist"));
  if (result.mismatches.length) throw new Error(result.mismatches.join("\n"));
  return `built in temporary directory; ${result.files} site files verified`;
});

await check("site/dist SHA-256 parity", async () => {
  const result = await hashParity(path.join(PROJECT_ROOT, "site"), path.join(PROJECT_ROOT, "dist"));
  if (result.mismatches.length) throw new Error(result.mismatches.join("\n"));
  return `${result.files} files, ${result.mismatches.length} mismatches`;
});

await check("Reproducible distribution", async () => {
  if (!buildDirectory) throw new Error("temporary distribution build was not created");
  const result = await hashParity(
    path.join(buildDirectory, "dist"),
    path.join(PROJECT_ROOT, "dist"),
    true
  );
  if (result.mismatches.length) throw new Error(result.mismatches.join("\n"));
  return `${result.files} files, ${result.mismatches.length} SHA-256 mismatches`;
});

await check("CycloneDX SBOM drift", async () => {
  const checkedIn = await readFile(path.join(PROJECT_ROOT, "docs", "sbom.cdx.json"), "utf8");
  const generated = await generateSbom(PROJECT_ROOT);
  if (normalizeLineEndings(checkedIn) !== normalizeLineEndings(generated)) {
    throw new Error("docs/sbom.cdx.json differs from generated SBOM");
  }
  return "0 drift";
});

if (buildDirectory) await rm(buildDirectory, { recursive: true, force: true });

const nameWidth = Math.max(...results.map(({ name }) => name.length));
const statusWidth = 6;
console.log("Release verification");
console.log(`${"Gate".padEnd(nameWidth)}  ${"Result".padEnd(statusWidth)}  Details`);
console.log(`${"-".repeat(nameWidth)}  ${"-".repeat(statusWidth)}  -------`);
for (const result of results) {
  const detail = result.detail.replace(/\r?\n/g, " | ");
  console.log(`${result.name.padEnd(nameWidth)}  ${result.status.padEnd(statusWidth)}  ${detail}`);
}

if (results.some((result) => result.status === "FAIL")) process.exitCode = 1;
