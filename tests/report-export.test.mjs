import test from "node:test";
import assert from "node:assert/strict";

import { generateMarkdownReport } from "../site/js/report-export.js";

test("Markdown report formats a clean-agent audit summary", () => {
  const markdown = generateMarkdownReport(
    {
      url: "https://clean-agent.example/",
      auditedAt: "2026-12-26T18:00:00.000Z",
      directScore: 100,
      effectiveScore: 100,
      maxDepth: 0,
      grade: "A+",
      conformancePassed: true,
      sha256: "a".repeat(64),
      findings: [{ severity: "pass", owaspId: "OAW-0.3", title: "Conformance passed" }],
    },
    { policyName: "standard", policyLabel: "OAW MVP 0.3 Standard" }
  );

  assert.match(markdown, /\| Site URL \| https:\/\/clean-agent\.example\/ \|/);
  assert.match(markdown, /\| Scan timestamp \| 2026-12-26T18:00:00\.000Z \|/);
  assert.match(markdown, /\| AgentGuard version \| AgentGuard 1\.3\.0 \|/);
  assert.match(markdown, /\| Conformance status \| PASS \|/);
  assert.match(markdown, /\| Direct Score \| 100 \|/);
  assert.doesNotMatch(markdown, /\| Effective Score \|/);
  assert.match(markdown, /\| Grade \| A\+ \|/);
  assert.match(markdown, /\| Policy mode \| OAW MVP 0\.3 Standard \|/);
  assert.match(markdown, new RegExp(`\\| SHA-256 fingerprint \\| ${"a".repeat(64)} \\|`));
  assert.match(markdown, /\*\*pass:\*\* 1/);
});

test("Markdown report groups trap-agent findings and retains remediation", () => {
  const markdown = generateMarkdownReport({
    url: "https://trap-agent.example/",
    maxDepth: 1,
    directScore: 43,
    effectiveScore: 29,
    grade: "F",
    conformancePassed: false,
    sha256: "trap-fingerprint",
    findings: [
      {
        owaspId: "LLM01",
        severity: "critical",
        title: "Prompt override detected",
        evidence: "ignore previous instructions",
        remediation: "Remove the override text and isolate untrusted instructions.",
      },
      {
        ruleId: "LLM03",
        severity: "high",
        title: "Wildcard peer",
        evidence: "allowed_peers: ['*']",
        remediation: "Use an explicit peer allowlist.",
      },
      { severity: "info", title: "Informational note", evidence: "Details", remediation: "Review." },
    ],
  });

  assert.match(markdown, /\| Effective Score \| 29 \|/);
  assert.match(markdown, /### Critical \(1\)/);
  assert.match(markdown, /### High \(1\)/);
  assert.match(markdown, /### Info \(1\)/);
  assert.match(markdown, /\| LLM01 \| critical \| Prompt override detected \|/);
  assert.match(markdown, /Remove the override text and isolate untrusted instructions\./);
  assert.match(markdown, /\*\*critical:\*\* 1 · \*\*high:\*\* 1/);
});

test("Markdown table cells escape pipes, backticks, and line breaks", () => {
  const longEvidence = `${"x".repeat(159)}YZ`;
  const markdown = generateMarkdownReport({
    maxDepth: 0,
    findings: [
      {
        owaspId: "LLM01",
        severity: "high",
        title: "one | two\n`three`",
        evidence: "first line\r\nsecond | line",
        remediation: "Use `safe|value`.\nNext step.",
      },
      { owaspId: "LLM10", severity: "low", title: "Long evidence", evidence: longEvidence },
    ],
  });

  assert.match(markdown, /\| LLM01 \| high \| one \\| two<br>\\`three\\` \| first line<br>second \\| line \| Use \\`safe\\|value\\`\\.<br>Next step\. \|/);
  assert.doesNotMatch(markdown, /one \| two\n/);
  assert.ok(markdown.includes(`${"x".repeat(159)}…`));
  assert.ok(!markdown.includes(longEvidence));
});

test("Markdown report handles empty and null-safe audit inputs", () => {
  for (const input of [null, undefined, {}]) {
    const markdown = generateMarkdownReport(input);
    assert.match(markdown, /\| Site URL \| Unavailable \|/);
    assert.match(markdown, /\| Conformance status \| Unavailable \|/);
    assert.match(markdown, /\*\*critical:\*\* 0/);
    assert.match(markdown, /No findings\./);
  }
});
