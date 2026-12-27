import test from "node:test";
import assert from "node:assert/strict";

import {
  generateExecutiveReportHtml,
  generateMarkdownReport,
} from "../site/js/report-export.js";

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
  assert.match(markdown, /\| AgentGuard version \| AgentGuard 1\.4\.8 \|/);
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

test("Markdown export neutralizes HTML, unsafe links, and secret-like evidence", () => {
  const markdown = generateMarkdownReport({
    url: "javascript:alert(1)",
    findings: [
      {
        severity: "high",
        title: "<script>alert(1)</script> [click](javascript:alert(1))",
        evidence: [
          "AKIA1234567890ABCDEF",
          "AWS_SECRET_ACCESS_KEY=abcd1234secretvalue",
          "api_key=sk_live_1234567890abcdefgh",
          "Bearer eyJhbGciOiJIUzI1NiJ9",
          "token=top-secret-value",
        ].join(" "),
        remediation: "Inspect [details](data:text/html,unsafe) and <img src=x onerror=alert(1)>.",
      },
    ],
  });

  assert.ok(markdown.includes("&lt;script&gt;alert\\(1\\)&lt;/script&gt;"));
  assert.ok(markdown.includes("\\[click\\]\\(javascript&#58;alert\\(1\\)\\)"));
  assert.match(markdown, /data&#58;text\/html/);
  assert.ok(markdown.includes("javascript&#58;alert\\(1\\)"));
  assert.ok(markdown.includes("\\[REDACTED\\]"));
  assert.doesNotMatch(markdown, /AKIA1234567890ABCDEF/);
  assert.ok(markdown.includes("AWS\\_SECRET\\_ACCESS\\_KEY=\\[REDACTED\\]"));
  assert.ok(markdown.includes("api\\_key=\\[REDACTED\\]"));
  assert.ok(markdown.includes("Bearer \\[REDACTED\\]"));
  assert.ok(markdown.includes("token=\\[REDACTED\\]"));
  assert.doesNotMatch(markdown, /<script|<img/i);
  assert.doesNotMatch(markdown, /abcd1234secretvalue|sk_live_1234567890abcdefgh|eyJhbGciOiJIUzI1NiJ9|top-secret-value/);
  assert.doesNotMatch(markdown, /\]\(javascript:|\]\(data:/i);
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

test("HTML report escapes untrusted content and redacts secret-like values", () => {
  const html = generateExecutiveReportHtml({
    brand: "Clean & Safe",
    findings: [
      {
        severity: "high",
        title: "<img src=x onerror=alert(1)> clean finding",
        evidence:
          "ghp_1234567890abcdefgh AKIA1234567890ABCDEF Bearer abcdef123456 api_key=secret-value Clean benign evidence.",
        remediation: "Use safe defaults.",
      },
    ],
  });

  assert.ok(html.includes("Clean &amp; Safe"));
  assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt; clean finding"));
  assert.ok(html.includes("Clean benign evidence."));
  assert.equal((html.match(/\[REDACTED\]/g) || []).length, 4);
  assert.doesNotMatch(html, /ghp_1234567890abcdefgh|AKIA1234567890ABCDEF/);
  assert.doesNotMatch(html, /Bearer abcdef123456|api_key=secret-value/);
  assert.doesNotMatch(html, /<img src=x onerror=alert\(1\)>/);
});
