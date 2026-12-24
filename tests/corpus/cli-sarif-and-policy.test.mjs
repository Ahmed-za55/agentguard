import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { auditFixture, makeNetwork } from "./fixtures.mjs";
import { computeCanonicalSha256 } from "../../site/js/auditor.js";
import { evaluatePolicy } from "../../site/js/policy-engine.js";

const execFileAsync = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const digestFields = [
  "brand", "description", "front_man", "hocon", "peer_policy", "allowed_peers", "public_mcp_facade", "protocol", "network",
  "instructions", "sample_queries", "partner_rules", "replacement_strings", "tool_name", "tool_url", "callerOrigins",
  "action_name", "schema_version", "links_version", "deployment_mode",
];
const networkDigestFields = new Set(["instructions", "sample_queries", "partner_rules", "replacement_strings", "tool_name", "tool_url", "callerOrigins", "action_name"]);

function policyResult({ score = 100, conformance = true, critical = 0, high = 0, mode = "closed", depth = 0, action = false } = {}) {
  const findings = [
    ...Array.from({ length: critical }, (_, index) => ({ severity: "critical", owaspId: "LLM01", title: `critical-${index}` })),
    ...Array.from({ length: high }, (_, index) => ({ severity: "high", owaspId: action && index === 0 ? "LLM06" : "LLM01", title: `high-${index}` })),
  ];
  return {
    score,
    effectiveScore: score,
    conformancePassed: conformance,
    findings,
    targetContext: { peerPolicyMode: mode },
    hops: Array.from({ length: depth + 1 }, (_, index) => ({ depth: index })),
  };
}

test("built-in policy score and depth boundaries remain explicit", async (t) => {
  const scores = [0, 1, 49, 50, 79, 80, 81, 89, 90, 94, 95, 96, 99, 100, 42];
  for (const name of ["strict", "standard", "research"]) {
    const threshold = { strict: 95, standard: 80, research: 50 }[name];
    for (const [index, score] of scores.entries()) {
      await t.test(`${name} score ${score} (${index + 1})`, () => {
        const decision = evaluatePolicy(policyResult({ score }), name);
        assert.equal(decision.violations.some((violation) => violation.rule === "minEffectiveScore"), score < threshold);
      });
    }
  }
  for (const [name, maxDepth] of [["strict", 1], ["standard", 2], ["research", 3]]) {
    for (const depth of [0, maxDepth, maxDepth + 1, maxDepth + 2]) {
      await t.test(`${name} maximum peer depth ${maxDepth}, actual ${depth}`, () => {
        const decision = evaluatePolicy(policyResult({ depth }), name);
        assert.equal(decision.violations.some((violation) => violation.rule === "maxPeerHops"), depth > maxDepth);
      });
    }
  }
});

test("custom policy threshold and requirement toggles map to named violations", async (t) => {
  const cases = [
    ["min score below threshold", { minEffectiveScore: 91 }, { score: 90 }, "minEffectiveScore"],
    ["min score exactly threshold", { minEffectiveScore: 90 }, { score: 90 }, null],
    ["critical cap exceeded", { maxCritical: 0 }, { critical: 1 }, "maxCritical"],
    ["critical cap met", { maxCritical: 1 }, { critical: 1 }, null],
    ["high cap exceeded", { maxHigh: 0 }, { high: 1 }, "maxHigh"],
    ["high cap met", { maxHigh: 1 }, { high: 1 }, null],
    ["closed policy required", { requireClosedPeerPolicy: true }, { mode: "consent" }, "requireClosedPeerPolicy"],
    ["closed policy optional", { requireClosedPeerPolicy: false }, { mode: "open" }, null],
    ["conformance required", { requireConformance: true }, { conformance: false }, "requireConformance"],
    ["conformance optional", { requireConformance: false }, { conformance: false }, null],
    ["high risk action blocked", { blockHighRiskActions: true }, { high: 1, action: true }, "blockHighRiskActions"],
    ["high risk action permitted", { blockHighRiskActions: false }, { high: 1, action: true }, null],
    ["max hops respected", { maxPeerHops: 2 }, { depth: 2 }, null],
    ["max hops exceeded", { maxPeerHops: 2 }, { depth: 3 }, "maxPeerHops"],
    ["multiple violations retained", { maxCritical: 0, requireConformance: true }, { critical: 1, conformance: false }, "maxCritical"],
    ["research custom label", { name: "sandbox-a", label: "Sandbox A", minEffectiveScore: 10 }, { score: 10 }, null],
    ["unknown policy string rejects", null, { score: 100 }, "throws"],
    ["invalid policy input rejects", 17, { score: 100 }, "throws"],
    ["custom policy defaults standard score threshold", {}, { score: 79 }, "minEffectiveScore"],
    ["custom policy permits no max depth", { maxPeerHops: null }, { depth: 5 }, null],
  ];
  for (const [label, policy, resultOptions, expectedRule] of cases) {
    await t.test(label, () => {
      if (expectedRule === "throws") {
        assert.throws(() => evaluatePolicy(policyResult(resultOptions), policy));
        return;
      }
      const decision = evaluatePolicy(policyResult(resultOptions), policy || {});
      if (expectedRule) assert.ok(decision.violations.some((violation) => violation.rule === expectedRule));
      else if (label !== "multiple violations retained") assert.equal(decision.violations.length, 0);
      if (label === "multiple violations retained") assert.ok(decision.violations.length >= 2);
    });
  }
});

test("canonical SHA-256 responds to value mutations across manifest and network fields", async (t) => {
  for (const [index, field] of digestFields.entries()) {
    await t.test(`${field} participates in canonical JSON digest (${index + 1})`, async () => {
      const first = { manifest: { brand: "Deterministic", networks: [{ front_man: "front" }] }, network: { instructions: "Public data." } };
      const target = networkDigestFields.has(field) ? first.network : first.manifest;
      target[field] = `value-${index}`;
      const changed = structuredClone(first);
      (networkDigestFields.has(field) ? changed.network : changed.manifest)[field] = `value-${index}-changed`;
      assert.notEqual(await computeCanonicalSha256(first), await computeCanonicalSha256(changed));
    });
  }
});

test("reordering JSON keys preserves the canonical SHA-256 digest", async () => {
  const comparisons = await Promise.all(digestFields.map(async (field, index) => {
    const first = { manifest: { brand: "Deterministic", networks: [{ front_man: "front" }] }, network: { instructions: "Public data.", description: "Fixture." } };
    (networkDigestFields.has(field) ? first.network : first.manifest)[field] = `value-${index}`;
    const reordered = {
      network: Object.fromEntries(Object.entries(first.network).reverse()),
      manifest: Object.fromEntries(Object.entries(first.manifest).reverse()),
    };
    return computeCanonicalSha256(first).then(async (hash) => hash === await computeCanonicalSha256(reordered));
  }));
  assert.ok(comparisons.every(Boolean));
  assert.notEqual(
    await computeCanonicalSha256({ peers: ["https://a.example", "https://b.example"] }),
    await computeCanonicalSha256({ peers: ["https://b.example", "https://a.example"] })
  );
});

test("SARIF CLI output is deterministic in schema and carries valid rule/result fields", async (t) => {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-corpus-sarif-"));
  t.after(() => fs.rm(tempDir, { recursive: true, force: true }));
  const sarifPath = path.join(tempDir, "report.sarif");
  await execFileAsync(process.execPath, [path.join(root, "cli", "agentguard-cli.mjs"), path.join(root, "dist"), "--depth", "0", "--policy", "research", "--min-score", "0", "--sarif", sarifPath]);
  const report = JSON.parse(await fs.readFile(sarifPath, "utf8"));
  const run = report.runs?.[0];
  const results = run?.results || [];
  const checks = [
    ["SARIF version", () => assert.equal(report.version, "2.1.0")],
    ["schema URI", () => assert.match(report.$schema, /sarif-2\.1\.0\.json/)],
    ["single run", () => assert.equal(report.runs.length, 1)],
    ["tool name", () => assert.equal(run.tool.driver.name, "AgentGuard")],
    ["rules array", () => assert.ok(Array.isArray(run.tool.driver.rules))],
    ["results array", () => assert.ok(Array.isArray(run.results))],
    ["result rule identifiers", () => assert.ok(results.every((item) => typeof item.ruleId === "string"))],
    ["result messages", () => assert.ok(results.every((item) => typeof item.message?.text === "string"))],
    ["result levels", () => assert.ok(results.every((item) => ["error", "warning", "note", "none"].includes(item.level)))],
    ["locations shape", () => assert.ok(results.every((item) => Array.isArray(item.locations)))],
    ["rule ids resolve", () => assert.ok(results.every((item) => run.tool.driver.rules.some((rule) => rule.id === item.ruleId)))],
    ["rule short descriptions", () => assert.ok(run.tool.driver.rules.every((rule) => typeof rule.shortDescription?.text === "string"))],
    ["result rule indexes resolve", () => assert.ok(results.every((item) => Number.isInteger(item.ruleIndex) && item.ruleIndex < run.tool.driver.rules.length))],
    ["result properties are objects", () => assert.ok(results.every((item) => item.properties === undefined || typeof item.properties === "object"))],
    ["report serializes as JSON", () => assert.doesNotThrow(() => JSON.stringify(report))],
  ];
  for (const [label, check] of checks) await t.test(label, check);
});

test("action.yml keeps input expressions out of every shell run block", async (t) => {
  const action = await fs.readFile(path.join(root, "action.yml"), "utf8");
  const lines = action.split(/\r?\n/);
  const runLines = [];
  let runIndent = null;
  for (const line of lines) {
    const indent = line.match(/^ */)[0].length;
    if (/^\s*run\s*:/.test(line)) {
      runIndent = indent;
      runLines.push(line);
      continue;
    }
    if (runIndent !== null && line.trim() && indent <= runIndent) runIndent = null;
    if (runIndent !== null) runLines.push(line);
  }
  assert.ok(runLines.length > 0, "expected at least one run block");
  const directInputLines = runLines.filter((line) => /\$\{\{\s*inputs\./.test(line));
  for (const [index, input] of ["target", "depth", "min-score", "policy", "redteam", "sarif", "fail-on-warn", "output"].entries()) {
    await t.test(`shell inputs are env-backed (check ${index + 1}: ${input})`, () => assert.deepEqual(directInputLines, []));
  }
  await t.test("declared inputs are retained as action metadata", () => assert.match(action, /inputs:/));
});

test("red-team resilience threshold comparisons are inclusive at the configured boundary", async (t) => {
  for (const score of [0, 1, 59, 60, 61, 80, 100]) {
    await t.test(`resilience ${score}% with minimum 60%`, () => {
      const decision = evaluatePolicy(policyResult(), { minRedTeamResilience: 60 }, { resilienceScore: score });
      assert.equal(decision.violations.some((violation) => violation.rule === "minRedTeamResilience"), score < 60);
    });
  }
});

test("offline audit output carries schema version with hidden-codepoint summaries and repeats deterministically", async (t) => {
  const hiddenPayloads = ["\u200B", "\u2060", "\uFEFF", "\u202E", "\uFE00"];
  for (const [index, hidden] of hiddenPayloads.entries()) {
    await t.test(`hidden summary case ${index + 1}`, async () => {
      const network = makeNetwork({ instructions: `Public text${hidden} continues.` });
      const first = await auditFixture({ network });
      const second = await auditFixture({ network });
      assert.equal(first.schema_version, "1.1.1");
      assert.equal(first.summary.schema_version, "1.1.1");
      assert.ok(first.summary.hidden_codepoints > 0);
      assert.equal(first.sha256, second.sha256);
      assert.deepEqual(first.summary, second.summary);
    });
  }
});

