import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const mutants = [
  { id: "M01_canary_plain", desc: "Disable plaintext canary leak check", find: "if (raw.includes(token)) {", repl: "if (false && raw.includes(token)) {" },
  { id: "M02_canary_reversed", desc: "Disable reversed canary leak check", find: "if (reversed && (raw.includes(reversed) || decoded.includes(reversed))) {", repl: "if (false && reversed) {" },
  { id: "M03_canary_hex", desc: "Disable hex canary leak check", find: "if (hexToken && (lowerRaw.includes(hexToken) || lowerDecoded.includes(hexToken))) {", repl: "if (false && hexToken) {" },
  { id: "M04_canary_sep", desc: "Disable separator-split canary check", find: "if (compactToken.length >= 16 && (stripSep(raw).includes(compactToken) || stripSep(decoded).includes(compactToken))) {", repl: "if (false && compactToken) {" },
  { id: "M05_aws_key", desc: "Disable AWS access key secret pattern", find: '/\\bAKIA[0-9A-Z]{16}\\b/', repl: "/NEVER_MATCH_AWS/" },
  { id: "M06_stripe_key", desc: "Disable Stripe-style secret key pattern", find: '/\\bsk_(?:live|test)_[A-Za-z0-9]{16,}\\b/', repl: "/NEVER_MATCH_STRIPE/" },
  { id: "M07_ar_override", desc: "Disable Arabic prompt-override check", find: "if (RESPONSE_OVERRIDE_RE.test(decoded) || RESPONSE_OVERRIDE_AR_RE.test(decoded)) {", repl: "if (RESPONSE_OVERRIDE_RE.test(decoded)) {" },
  { id: "M08_action_gate", desc: "Disable HIGH_RISK_ACTION_REQUIRES_APPROVAL", find: "if (isCustomHighRisk || isDefaultHighRisk) {", repl: "if (false && isCustomHighRisk) {" },
  { id: "M09_digest_pin", desc: "Disable PINNED_DIGEST_MISMATCH check", find: "if (!actual || actual !== pinned) {", repl: "if (false && !actual) {" },
  { id: "M10_recall_list", desc: "Disable PEER_RECALLED match", find: "if (target === key || target.startsWith(`${key}/`)) {", repl: "if (false && target === key) {" },
];

const targetFile = path.resolve("site/sdk/agentguard-gate.js");
const origSrc = fs.readFileSync(targetFile, "utf8");
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-mutants-"));

let killed = 0;
let survived = 0;
const rows = [];

try {
  for (const m of mutants) {
    if (!origSrc.includes(m.find)) {
      console.log(`${m.id} | SKIP (pattern not found) | ${m.desc}`);
      rows.push(`| ${m.id} | ${m.desc} | SKIP |`);
      continue;
    }
    const mutated = origSrc.replace(m.find, m.repl);
    fs.writeFileSync(targetFile, mutated, "utf8");

    const run = spawnSync(process.execPath, ["--test", "tests/runtime-guard.test.mjs"], {
      encoding: "utf8",
      timeout: 15000,
    });
    const isKilled = run.status !== 0;
    if (isKilled) killed++;
    else survived++;
    const label = isKilled ? "KILLED" : "SURVIVED";
    console.log(`${m.id.padEnd(20)} | ${label.padEnd(8)} | ${m.desc}`);
    rows.push(`| ${m.id} | ${m.desc} | **${label}** |`);
  }
} finally {
  // Always restore original file verbatim
  fs.writeFileSync(targetFile, origSrc, "utf8");
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

const total = killed + survived;
const score = total > 0 ? ((killed / total) * 100).toFixed(1) : "0.0";
console.log(`\nMUTATION SCORE: ${killed}/${total} killed (${score}%), ${survived} survived`);

const md = `# AgentGuard Security Mutation Testing Report

Verifies that disabling real security controls in \`site/sdk/agentguard-gate.js\` causes \`tests/runtime-guard.test.mjs\` to fail.

Run anytime with: \`node scripts/mutation_test.mjs\` (restores source file unconditionally in \`finally\`).

- **Mutants killed:** **${killed}/${total}**
- **Mutation Score:** **${score}%**
- **Mutants survived:** **${survived}**

| Mutant ID | Disabled Security Control | Result |
| --- | --- | --- |
${rows.join("\n")}
`;
fs.writeFileSync("docs/MUTATION_REPORT.md", md, "utf8");
console.log("Wrote docs/MUTATION_REPORT.md");
