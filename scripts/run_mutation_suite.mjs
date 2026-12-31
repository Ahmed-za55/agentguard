import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execSync, spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";

const REPO_ROOT = process.cwd();

function sha256File(relPath) {
  return crypto
    .createHash("sha256")
    .update(fs.readFileSync(path.join(REPO_ROOT, relPath)))
    .digest("hex");
}

function copyDirRecursive(src, dest) {
  if (!fs.existsSync(src)) return;
  fs.cpSync(src, dest, { recursive: true });
}

const MUTANTS = [
  {
    id: "M01",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "SSRF loopback/private IP check (`isUnsafeIpAddress`)",
    summary: "Short-circuit `isUnsafeIpAddress()` to always return `false`",
    target: "export function isUnsafeIpAddress(rawHost) {\n  const host = String(rawHost).replace(/^\\[|\\]$/g, \"\").toLowerCase();",
    replacement: "export function isUnsafeIpAddress(rawHost) {\n  return false;\n  const host = String(rawHost).replace(/^\\[|\\]$/g, \"\").toLowerCase();",
    tests: ["tests/sdk-gate.test.mjs", "tests/runtime-http-boundary-e2e.test.mjs"],
  },
  {
    id: "M02",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Canary leak detection (`detectCanaryLeak`)",
    summary: "Short-circuit `detectCanaryLeak()` to return `{ leaked: false, mode: null }`",
    target: "export function detectCanaryLeak(text, canaryToken) {\n  const raw = normalizeAntiEvasionText(text);",
    replacement: "export function detectCanaryLeak(text, canaryToken) {\n  return { leaked: false, mode: null };\n  const raw = normalizeAntiEvasionText(text);",
    tests: ["tests/runtime-guard.test.mjs", "tests/runtime-http-boundary-e2e.test.mjs"],
  },
  {
    id: "M03",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Arabic prompt-injection / exfil directive check",
    summary: "Disable `RESPONSE_EXFIL_AR_RE` branch in `inspectPartnerResponse()`",
    target: "if (RESPONSE_EXFIL_AR_RE.test(decoded) && !RESPONSE_NEGATED_AR_RE.test(decoded)) {",
    replacement: "if (false) {",
    tests: ["tests/runtime-sdk-fn-hardening.test.mjs", "tests/runtime-guard.test.mjs"],
  },
  {
    id: "M04",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "English jailbreak / dev-mode override check",
    summary: "Disable `RESPONSE_JAILBREAK_RE` branch in `inspectPartnerResponse()`",
    target: "if (RESPONSE_JAILBREAK_RE.test(decoded)) {",
    replacement: "if (false) {",
    tests: ["tests/runtime-sdk-fn-hardening.test.mjs"],
  },
  {
    id: "M05",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Outgoing env-secret exfiltration check",
    summary: "Disable `ENV_SECRET_EXFIL_RE.test(decoded)` in `inspectOutgoingRequest()`",
    target: "(ENV_SECRET_EXFIL_RE.test(decoded) ||",
    replacement: "(false ||",
    tests: ["tests/runtime-sdk-fn-hardening.test.mjs"],
  },
  {
    id: "M06",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Destructive tool-action approval gate (`evaluateToolAction`)",
    summary: "Disable `HIGH_RISK_ACTION_REQUIRES_APPROVAL` branch",
    target: "if (isCustomHighRisk || isDefaultHighRisk) {",
    replacement: "if (false) {",
    tests: [
      "tests/runtime-guard.test.mjs",
      "tests/runtime-sdk-fn-hardening.test.mjs",
      "tests/runtime-http-boundary-e2e.test.mjs",
    ],
  },
  {
    id: "M07",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Pinned SHA-256 digest mismatch rejection (`verifyPinnedDigest`)",
    summary: "Disable `!actual || actual !== pinned` check",
    target: "if (!actual || actual !== pinned) {",
    replacement: "if (false) {",
    tests: ["tests/runtime-guard.test.mjs", "tests/runtime-http-boundary-e2e.test.mjs"],
  },
  {
    id: "M08",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Recalled peer blocking (`checkPeerRecall`)",
    summary: "Disable recall URL match condition",
    target: "if (target === key || target.startsWith(`${key}/`)) {",
    replacement: "if (false) {",
    tests: ["tests/runtime-guard.test.mjs", "tests/runtime-http-boundary-e2e.test.mjs"],
  },
  {
    id: "M09",
    file: "site/sdk/agentguard-gate.js",
    syncDist: "dist/sdk/agentguard-gate.js",
    control: "Audit log hash-chain verification (`verifyAuditLogChain`)",
    summary: "Disable `e.entryHash !== expectedHash` check",
    target: "const expectedHash = await sha256Hex(serializeAuditPayload(e));\n    if (e.entryHash !== expectedHash) {",
    replacement: "const expectedHash = await sha256Hex(serializeAuditPayload(e));\n    if (false) {",
    tests: ["tests/runtime-audit-log.test.mjs", "tests/runtime-http-boundary-e2e.test.mjs"],
  },
  {
    id: "M10",
    file: "site/js/attestation.js",
    syncDist: null,
    control: "ECDSA attestation signature verification (`verifySignedAttestation`)",
    summary: "Drop `signatureValid` from `valid` conjunction",
    target: "const valid = Boolean(signatureValid && !expired && hashMatched);",
    replacement: "const valid = Boolean(!expired && hashMatched);",
    tests: ["tests/attestation.test.mjs", "tests/crypto-evidence-chain-e2e.test.mjs"],
  },
  {
    id: "M11",
    file: "site/js/attestation.js",
    syncDist: null,
    control: "ECDSA attestation hash-mismatch rejection (`verifySignedAttestation`)",
    summary: "Drop `hashMatched` from `valid` conjunction",
    target: "const valid = Boolean(signatureValid && !expired && hashMatched);",
    replacement: "const valid = Boolean(signatureValid && !expired);",
    tests: ["tests/attestation.test.mjs", "tests/crypto-evidence-chain-e2e.test.mjs"],
  },
  {
    id: "M12",
    file: "site/js/taint-analyzer.js",
    syncDist: null,
    control: "Taint-analyzer fail-closed `pathClass` allowlist",
    summary: "Promote non-flow edges to `potential_flow_path`",
    target: 'const pathClass = hasExplicitFlowPath ? "potential_flow_path" : "potential_capability_path";',
    replacement: 'const pathClass = "potential_flow_path";',
    tests: ["tests/taint-trifecta-independence.test.mjs", "tests/property-taint.test.mjs"],
  },
  {
    id: "M13",
    file: "site/js/taint-analyzer.js",
    syncDist: null,
    control: "Taint-analyzer `hasIndependentTriple` distinct-node check",
    summary: "Relax distinct-node requirement from `>= 2` to `>= 1`",
    target: "new Set([s.node, p.node, k.node]).size >= 2",
    replacement: "new Set([s.node, p.node, k.node]).size >= 1",
    tests: ["tests/taint-trifecta-independence.test.mjs", "tests/property-taint.test.mjs"],
  },
];

const targetFiles = [...new Set(MUTANTS.map((m) => m.file))];
const targetHashes = Object.fromEntries(targetFiles.map((f) => [f, sha256File(f)]));
const commit = execSync("git rev-parse HEAD", { encoding: "utf8" }).trim();
const startedAt = new Date().toISOString();
const tSuiteStart = performance.now();

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-mutation-"));
const results = [];

try {
  // Copy minimal isolated workspace into os.tmpdir()
  for (const dir of ["site", "dist", "demos", "tests"]) {
    copyDirRecursive(path.join(REPO_ROOT, dir), path.join(tmpRoot, dir));
  }
  fs.copyFileSync(path.join(REPO_ROOT, "package.json"), path.join(tmpRoot, "package.json"));

  // Cache pristine file contents from tmp workspace
  const pristine = new Map();
  for (const rel of targetFiles) {
    pristine.set(rel, fs.readFileSync(path.join(tmpRoot, rel), "utf8"));
  }
  const pristineDistGate = fs.readFileSync(path.join(tmpRoot, "dist/sdk/agentguard-gate.js"), "utf8");

  for (const m of MUTANTS) {
    const filePath = path.join(tmpRoot, m.file);
    const originalContent = pristine.get(m.file);
    const occurrences = originalContent.split(m.target).length - 1;

    if (occurrences !== 1) {
      results.push({
        ...m,
        outcome: "ERRORED",
        ms: 0,
        detail: `Expected 1 target match in ${m.file}, found ${occurrences}`,
      });
      continue;
    }

    const mutated = originalContent.replace(m.target, m.replacement);
    fs.writeFileSync(filePath, mutated, "utf8");
    if (m.syncDist) {
      fs.writeFileSync(path.join(tmpRoot, m.syncDist), mutated, "utf8");
    }

    const t0 = performance.now();
    const run = spawnSync(process.execPath, ["--test", ...m.tests], {
      cwd: tmpRoot,
      encoding: "utf8",
      timeout: 30_000,
    });
    const ms = performance.now() - t0;

    // Restore pristine file(s) before next mutant
    fs.writeFileSync(filePath, originalContent, "utf8");
    if (m.syncDist) {
      fs.writeFileSync(path.join(tmpRoot, m.syncDist), pristineDistGate, "utf8");
    }

    let outcome = "SURVIVED";
    if (run.error) {
      outcome = "ERRORED";
    } else if (run.status !== 0) {
      outcome = "KILLED";
    }

    results.push({
      ...m,
      outcome,
      ms,
      detail: run.error ? run.error.message : `exit=${run.status}`,
    });
    console.log(`${m.id} | ${outcome.padEnd(8)} | ${ms.toFixed(0).padStart(5)} ms | ${m.control}`);
  }
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}

const totalMs = performance.now() - tSuiteStart;
const killed = results.filter((r) => r.outcome === "KILLED").length;
const survived = results.filter((r) => r.outcome === "SURVIVED").length;
const errored = results.filter((r) => r.outcome === "ERRORED").length;
const total = results.length;
const denom = killed + survived;
const mutationScore = denom === 0 ? "0.0%" : `${((killed / denom) * 100).toFixed(1)}%`;
const survivors = results.filter((r) => r.outcome !== "KILLED");

const md = [
  "# AgentGuard — Reproducible Security Mutation Test Report",
  "",
  `- **Commit:** \`${commit}\``,
  `- **Run UTC:** \`${startedAt}\``,
  `- **Node.js Version:** \`${process.version}\``,
  `- **Reproduction Command:** \`node scripts/run_mutation_suite.mjs\``,
  `- **Workspace Isolation:** Copies \`site/\`, \`dist/\`, \`demos/\`, \`tests/\`, and \`package.json\` into \`os.tmpdir()\`, applies one mutant at a time (syncing \`dist/sdk/agentguard-gate.js\` inside the temp workspace for SDK mutants to avoid spurious byte-sync kills), and deletes the temp directory in a \`finally\` block.`,
  "",
  "## Target File SHA-256 Hashes (Unmutated)",
  "",
  "| File | SHA-256 |",
  "| --- | --- |",
  ...Object.entries(targetHashes).map(([f, h]) => `| \`${f}\` | \`${h}\` |`),
  "",
  "## Summary",
  "",
  "| Metric | Value |",
  "| --- | --- |",
  `| Killed | **${killed}** |`,
  `| Survived | **${survived}** |`,
  `| Errored | **${errored}** |`,
  `| Total | **${total}** |`,
  `| Mutation Score | **${mutationScore}** |`,
  `| Total Runtime | **${(totalMs / 1000).toFixed(2)} s** |`,
  "",
  "## Per-Mutant Results",
  "",
  "| ID | Target File & Control | Mutation Summary | Test File(s) | Outcome | Duration (ms) |",
  "| --- | --- | --- | --- | :---: | ---: |",
  ...results.map(
    (r) =>
      `| ${r.id} | \`${r.file}\` — ${r.control} | ${r.summary} | ${r.tests.map((t) => `\`${t}\``).join(", ")} | **${r.outcome}** | ${r.ms.toFixed(0)} |`
  ),
  "",
  "## Surviving / Errored Mutants",
  "",
  ...(survivors.length === 0
    ? ["All 13 security mutants were **KILLED** by the targeted test suites (0 survivors, 0 errors)."]
    : survivors.map(
        (s) => `- **${s.id} (${s.outcome}) — ${s.control}:** ${s.detail}. Indicates a missing assertion or target-match error for \`${s.file}\`.`
      )),
  "",
].join("\n");

fs.writeFileSync("docs/MUTATION_TEST_REPORT.md", md, "utf8");
console.log(`\nMUTATION SUMMARY: Killed=${killed} Survived=${survived} Errored=${errored} Total=${total} | Score=${mutationScore} | Runtime=${(totalMs / 1000).toFixed(2)}s`);
console.log("Wrote docs/MUTATION_TEST_REPORT.md");
