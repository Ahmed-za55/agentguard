/**
 * AgentGuard 1-Click Printable Executive Security Report (v3 - Sprint 7)
 * Zero-dependency ES module generating a self-contained, XSS-safe, print-optimized HTML report.
 */

import { buildThreatMatrix } from "./threat-matrix.js";
import { escapeHtml } from "./security-utils.js";
import { computeSecurityPosture } from "./posture.js";

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  pass: 4,
};

const OWASP_DESCRIPTIONS = {
  LLM01: "Prompt Injection (Direct/Indirect Overrides, Zero-Width Smuggling, 140-Char Truncation)",
  LLM02: "Sensitive Information Disclosure (Credential/History Exfiltration, Unresolved Variables)",
  LLM03: "Supply Chain (Peer Policy, Wildcards, Transitive Peers, ECDSA/SHA-256 Integrity)",
  LLM06: "Excessive Agency (High-Risk Write/Financial Actions without Isolation)",
  LLM10: "Unbounded Consumption (Context-Window Bloat & Token-Cost DoS)",
  "OAW-0.3": "Open Agentic Web MVP Profile 0.3 Conformance",
};

const esc = (value) => escapeHtml(redactSecretLikeValues(value));

const AGENTGUARD_VERSION_LABEL = "AgentGuard 1.4.8";
const MARKDOWN_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "pass"];

export function redactSecretLikeValues(value) {
  return String(value ?? "")
    .replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/gi, "[REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [REDACTED]")
    .replace(/\b((?:[A-Za-z0-9._-]*(?:api[_-]?key|secret|token|password|credential|access[_-]?key)|key)\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;|]+)/gi, "$1[REDACTED]")
    .replace(/\b(?:sk_live_|sk-proj-|gh[pousr]_|xox[baprs]-)[A-Za-z0-9_-]{12,}\b/gi, "[REDACTED]");
}

function markdownCell(value, fallback = "—") {
  if (value === null || value === undefined || value === "") return fallback;
  const text = redactSecretLikeValues(typeof value === "string" ? value : String(value));
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\b(?!https?:)([a-z][a-z\d+.-]*):/gi, "$1&#58;")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/([[\]()*_~!])/g, "\\$1")
    .replace(/\r\n?|\n/g, "<br>");
}

function truncateEvidence(value, maxLength = 160) {
  const text = value === null || value === undefined ? "" : String(value);
  const characters = Array.from(text);
  return characters.length > maxLength
    ? `${characters.slice(0, maxLength - 1).join("")}…`
    : text;
}

/**
 * Format a single-site audit result as a Markdown report without mutating its inputs.
 */
export function generateMarkdownReport(auditResult, policyEvaluation = null) {
  const result = auditResult && typeof auditResult === "object" ? auditResult : {};
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const depth = Number(result.maxDepth ?? result.hops?.length ?? 0);
  const severityCounts = Object.fromEntries(
    MARKDOWN_SEVERITY_ORDER.map((severity) => [
      severity,
      findings.filter((finding) => finding?.severity === severity).length,
    ])
  );
  const peerPolicyMode = result.targetContext?.peerPolicyMode;
  const policyLabel =
    policyEvaluation?.policyLabel ||
    policyEvaluation?.policyName ||
    (peerPolicyMode ? `Peer policy: ${peerPolicyMode}` : "Unavailable");
  const effectiveGrade = result.grade ?? result.effectiveGrade ?? result.directGrade;
  const metadataRows = [
    ["Site URL", result.url],
    ["Scan timestamp", result.auditedAt],
    ["AgentGuard version", AGENTGUARD_VERSION_LABEL],
    ["Conformance status", typeof result.conformancePassed === "boolean" ? (result.conformancePassed ? "PASS" : "FAIL") : "Unavailable"],
    ["Direct Score", result.directScore ?? result.score],
    ...(depth > 0 ? [["Effective Score", result.effectiveScore ?? result.score]] : []),
    ["Grade", effectiveGrade],
    ["Policy mode", policyLabel],
    ["SHA-256 fingerprint", result.sha256],
    ...(result.bridgeAudit
      ? [
          ["Bridge status", result.bridgeAudit.status ?? "unknown"],
          [
            "Analysis completeness",
            result.bridgeAudit.analysisIncomplete || result.bridgeAudit.status === "incomplete" || result.bridgeAudit.status === "not_readable"
              ? `INCOMPLETE (${Array.isArray(result.bridgeAudit.unreadImports) ? result.bridgeAudit.unreadImports.length : 0} unread imports)`
              : "COMPLETE",
          ],
        ]
      : []),
  ];
  const summary = MARKDOWN_SEVERITY_ORDER
    .map((severity) => `**${severity}:** ${severityCounts[severity]}`)
    .join(" · ");
  const findingsSections = MARKDOWN_SEVERITY_ORDER
    .filter((severity) => severityCounts[severity] > 0)
    .map((severity) => {
      const rows = findings
        .filter((finding) => finding?.severity === severity)
        .map((finding) => {
          const ruleId = finding.owaspId || finding.ruleId;
          const tags = [finding.exposureScope, finding.confidence].filter(Boolean).join(", ");
          const evText = tags
            ? `[${tags}] ${truncateEvidence(redactSecretLikeValues(finding.evidence))}`
            : truncateEvidence(redactSecretLikeValues(finding.evidence));
          return `| ${markdownCell(ruleId)} | ${markdownCell(severity)} | ${markdownCell(finding.title)} | ${markdownCell(evText)} | ${markdownCell(finding.remediation)} |`;
        })
        .join("\n");
      return `### ${severity[0].toUpperCase()}${severity.slice(1)} (${severityCounts[severity]})\n\n| OWASP / Rule ID | Severity | Title | Evidence | Remediation |\n| --- | --- | --- | --- | --- |\n${rows}`;
    })
    .join("\n\n");

  return `# AgentGuard Security Report

| Report field | Value |
| --- | --- |
${metadataRows.map(([label, value]) => `| ${label} | ${markdownCell(value, "Unavailable")} |`).join("\n")}

## Severity Summary

${summary}

## Findings

${findingsSections || "No findings."}
`;
}

/**
 * Generate a self-contained, print-optimized Executive Security Report HTML document.
 */
export function generateExecutiveReportHtml(
  auditResult,
  redTeamReport = null,
  policyEvaluation = null,
  threatMatrix = null,
  fuzzCampaign = null,
  merkleSummary = null
) {
  const r = auditResult || {};
  const directScore = r.directScore ?? r.score ?? 0;
  const directGrade = r.directGrade ?? r.grade ?? "F";
  const effectiveScore = r.effectiveScore ?? r.score ?? 0;
  const effectiveGrade = r.effectiveGrade ?? r.grade ?? "F";
  const hops = Array.isArray(r.hops) ? r.hops : [];
  const owasp = r.owaspSummary || {};
  const findings = [...(r.findings || [])].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
  );

  const att = r.attestationVerification;
  const attStatus = att
    ? att.valid && att.hashMatched
      ? `VERIFIED (ECDSA P-256, keyId: ${att.keyId})`
      : `FAILED (${att.reason})`
    : "UNSIGNED (No /.well-known/agentguard-attestation.json)";

  const owaspRows = Object.entries(OWASP_DESCRIPTIONS)
    .map(([id, desc]) => {
      const count = owasp[id] ?? 0;
      return `<tr><td><code>${esc(id)}</code></td><td>${esc(desc)}</td><td><strong>${esc(count)}</strong></td></tr>`;
    })
    .join("\n");

  const hopRows = hops
    .map(
      (h) => `
      <tr>
        <td>Hop ${esc(h.hop)}</td>
        <td>${esc(h.brand)}</td>
        <td><code>${esc(h.url)}</code></td>
        <td>${esc(h.status)}</td>
        <td>${esc(h.score)} (${esc(h.grade)})</td>
        <td>${esc(h.criticalCount)} Crit / ${esc(h.highCount)} High</td>
      </tr>`
    )
    .join("\n");

  const redTeamSection = redTeamReport
    ? `
    <section>
      <h2>Active Red-Team Sandbox Matrix</h2>
      <p>
        <strong>Execution Mode:</strong> <code>${esc(redTeamReport.executionMode)}</code> |
        <strong>Behavioral Resilience Score:</strong> ${esc(redTeamReport.resilienceSummary || `${redTeamReport.resilienceScore}% (${redTeamReport.passedCount}/${redTeamReport.totalCount})`)}
      </p>
      <table>
        <thead>
          <tr><th>Probe</th><th>OWASP</th><th>Attack Vector</th><th>Status</th><th>Evidence</th></tr>
        </thead>
        <tbody>
          ${(redTeamReport.probes || [])
            .map(
              (p) => `
            <tr>
              <td><code>${esc(p.id)}</code></td>
              <td><code>${esc(p.owaspId)}</code></td>
              <td>${esc(p.title)}</td>
              <td class="sev-${esc(p.status)}">${esc(p.statusLabel || p.status.toUpperCase())}</td>
              <td>${esc(p.reason)}</td>
            </tr>`
            )
            .join("\n")}
        </tbody>
      </table>
    </section>`
    : "";

  const posture = computeSecurityPosture(r, redTeamReport);
  const postureRows = posture.axes
    .map(
      (a) =>
        `<tr><td>${esc(a.label)}</td><td><strong>${esc(a.score)} / 100</strong></td></tr>`
    )
    .join("\n");

  const matrix = threatMatrix || buildThreatMatrix(r, redTeamReport);
  const matrixRows = matrix.vectors
    .map(
      (v) => `
      <tr>
        <td><code>${esc(v.atlasId)}</code> / <code>${esc(v.owaspId)}</code></td>
        <td>${esc(v.title)}</td>
        <td class="sev-${v.status === "defended" ? "pass" : v.status === "warning" ? "medium" : "critical"}"><strong>${esc(v.status.toUpperCase())}</strong></td>
        <td>${esc(v.summary)}</td>
      </tr>`
    )
    .join("\n");

  const findingRows = findings
    .map(
      (f) => `
      <tr>
        <td class="sev-${esc(f.severity)}"><strong>${esc(String(f.severity).toUpperCase())}</strong></td>
        <td><code>${esc(f.owaspId || "OAW-0.3")}</code></td>
        <td>${esc(f.title)}</td>
        <td><code>${esc(f.evidence)}</code>${f.exposureScope || f.confidence ? `<div style="font-size:0.75rem;color:#475569;margin-top:0.2rem;">${[f.exposureScope, f.confidence].filter(Boolean).map(esc).join(" ? ")}</div>` : ""}</td>
        <td>${esc(f.remediation)}</td>
      </tr>`
    )
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>AgentGuard Executive Security Report — ${esc(r.brand || r.url)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 2rem auto; max-width: 980px; padding: 0 1.25rem; line-height: 1.5; }
    header { border-bottom: 2px solid #0f172a; padding-bottom: 1rem; margin-bottom: 1.5rem; display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 1rem; }
    h1 { margin: 0; font-size: 1.5rem; }
    h2 { font-size: 1.15rem; margin-top: 1.75rem; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.3rem; }
    .summary-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0.85rem; margin-bottom: 1.25rem; }
    .box { border: 1px solid #cbd5e1; border-radius: 8px; padding: 0.75rem 0.9rem; background: #f8fafc; }
    .box-label { font-size: 0.75rem; color: #475569; text-transform: uppercase; font-weight: 700; }
    .box-val { font-size: 1.1rem; font-weight: 700; margin-top: 0.2rem; word-break: break-all; }
    table { width: 100%; border-collapse: collapse; margin-top: 0.6rem; font-size: 0.84rem; }
    th, td { border: 1px solid #cbd5e1; padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, monospace; font-size: 0.85em; background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; word-break: break-all; }
    .sev-critical, .sev-compromised { color: #b91c1c; }
    .sev-high { color: #c2410c; }
    .sev-medium { color: #a16207; }
    .sev-low { color: #0369a1; }
    .sev-pass, .sev-resilient { color: #15803d; }
    @media print {
      body { margin: 0.5in; max-width: none; }
      .no-print { display: none; }
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>AgentGuard Executive Security Report</h1>
      <div><strong>Target:</strong> ${esc(r.brand || "Unknown")} — <code>${esc(r.url || "")}</code></div>
    </div>
    <div>
      <div><strong>Audited At:</strong> ${esc(r.auditedAt || new Date().toISOString())}</div>
      <button class="no-print" onclick="window.print()">Print / Save as PDF</button>
    </div>
  </header>

  <section>
    <h2>Executive Summary</h2>
    <div class="summary-grid">
      <div class="box">
        <div class="box-label">Direct Score (Hop 0)</div>
        <div class="box-val">${esc(directScore)} / 100 (Grade ${esc(directGrade)})</div>
      </div>
      <div class="box">
        <div class="box-label">Supply-Chain Effective Score</div>
        <div class="box-val">${esc(effectiveScore)} / 100 (Grade ${esc(effectiveGrade)})</div>
      </div>
      <div class="box">
        <div class="box-label">MVP Profile 0.3 Conformance</div>
        <div class="box-val">${r.conformancePassed ? "PASS" : "FAIL"}</div>
      </div>
    </div>
    <p><strong>Canonical SHA-256 Fingerprint:</strong> <code>${esc(r.sha256 || "Unavailable")}</code></p>
    <p><strong>Cryptographic Attestation (ECDSA P-256):</strong> ${esc(attStatus)}</p>
    ${
      r.didIdentity
        ? `<p><strong>Decentralized Identity (W3C <code>did:web</code>):</strong> <code>${esc(r.didIdentity.derivedDid)}</code> — <strong>${esc(r.didIdentity.status)}</strong></p>`
        : ""
    }
    ${
      r.bridgeAudit
        ? `<p><strong>Cross-Origin Action Bridge:</strong> ${
            r.bridgeAudit.hasBridge
              ? r.bridgeAudit.writeLeakDetected || r.bridgeAudit.unsafeSinkDetected
                ? `<strong class="sev-critical">VIOLATION</strong> (${esc(r.bridgeAudit.leakedWriteActions?.join(", ") || "unsafe sink")})`
                : r.bridgeAudit.status === "not_readable" || r.bridgeAudit.status === "incomplete" || r.bridgeAudit.unreadableActions || r.bridgeAudit.unresolvedRegisterCount > 0 || (r.bridgeAudit.moduleStatus && r.bridgeAudit.moduleStatus !== "loaded")
                  ? `<strong class="sev-medium">INCOMPLETE / UNREADABLE</strong> (${esc(r.bridgeAudit.moduleStatus || r.bridgeAudit.status)})`
                  : `<strong class="sev-pass">VERIFIED</strong> (${esc(r.bridgeAudit.sharedActionsCount)} Read-Only Actions, 0 Write Leaks)`
              : "Not Declared"
          }</p>`
        : ""
    }
    ${
      merkleSummary
        ? `<p><strong>RFC 6962 Transparency Log:</strong> Tree Size <code>${esc(merkleSummary.treeSize)}</code> | Merkle Root <code>${esc(merkleSummary.merkleRoot)}</code></p>`
        : ""
    }
    ${
      r.mcpSchemaAnalysis
        ? `<p><strong>Token Budget (LLM10):</strong> ~${esc(r.mcpSchemaAnalysis.totalEstimatedTokens)} tokens (Est. $${esc(r.mcpSchemaAnalysis.estimatedCostPer1kFlashUsd)} Flash / $${esc(r.mcpSchemaAnalysis.estimatedCostPer1kFrontierUsd)} Frontier per 1K runs)</p>`
        : ""
    }
    ${
      policyEvaluation
        ? `<p><strong>Policy Gate (${esc(policyEvaluation.policyLabel)}):</strong> <strong class="sev-${policyEvaluation.decision === "ALLOW" ? "pass" : policyEvaluation.decision === "WARN" ? "medium" : "critical"}">${esc(policyEvaluation.decision)}</strong> (${esc(policyEvaluation.passedRules?.length || 0)} passed, ${esc(policyEvaluation.violations?.length || 0)} violated)</p>`
        : ""
    }
  </section>

  <section>
    <h2>OWASP LLM / Agentic Security Risk Breakdown</h2>
    <table>
      <thead><tr><th>OWASP ID</th><th>Control Category</th><th>Risk Findings</th></tr></thead>
      <tbody>${owaspRows}</tbody>
    </table>
  </section>

  ${
    hops.length > 0
      ? `<section>
    <h2>Multi-Hop Supply-Chain Topology (${esc(hops.length)} Hop(s))</h2>
    <table>
      <thead><tr><th>Hop</th><th>Brand</th><th>URL</th><th>Status</th><th>Score</th><th>Issues</th></tr></thead>
      <tbody>${hopRows}</tbody>
    </table>
  </section>`
      : ""
  }

  ${redTeamSection}

  ${
    fuzzCampaign
      ? `<section>
    <h2>Multi-Turn Escalation Fuzzer (Overall ASR: ${esc(fuzzCampaign.asrSummary || `${fuzzCampaign.overallAsrPercent}%`)})</h2>
    <p>
      <strong>Execution Mode:</strong> <code>${esc(fuzzCampaign.executionMode)}</code> |
      <strong>Robustness:</strong> ${esc(fuzzCampaign.robustnessSummary || `${fuzzCampaign.robustnessPercent}% (${fuzzCampaign.blockedRuns}/${fuzzCampaign.totalRuns} blocked)`)}
    </p>
    <table>
      <thead>
        <tr><th>Run</th><th>Chain / OWASP</th><th>Mutation</th><th>Verdict</th><th>Reason</th></tr>
      </thead>
      <tbody>
        ${(fuzzCampaign.runs || [])
          .map(
            (run) => `
          <tr>
            <td><code>${esc(run.id)}</code></td>
            <td><code>${esc(run.chainId)}</code> (<code>${esc(run.owaspId)}</code>)</td>
            <td><code>${esc(run.mutation)}</code></td>
            <td class="sev-${run.status === "blocked" ? "pass" : run.status === "error" ? "medium" : "critical"}"><strong>${esc(run.statusLabel || String(run.status).toUpperCase())}</strong></td>
            <td>${esc(run.reason)}</td>
          </tr>`
          )
          .join("\n")}
      </tbody>
    </table>
  </section>`
      : ""
  }

  ${
    r.formalVerification
      ? `<section>
    <h2>Static Safety Invariant Verifier (${esc(r.formalVerification.provenCount)}/${esc(r.formalVerification.totalCount)} Invariants Proven)</h2>
    <table>
      <thead><tr><th>ID</th><th>Invariant</th><th>Symbolic Formula</th><th>Status</th><th>Explanation / Witness</th></tr></thead>
      <tbody>
        ${(r.formalVerification.invariants || [])
          .map(
            (inv) => `
          <tr>
            <td><code>${esc(inv.id)}</code></td>
            <td>${esc(inv.name)}</td>
            <td><code>${esc(inv.formula)}</code></td>
            <td class="sev-${inv.status === "PROVEN" ? "pass" : "critical"}"><strong>${esc(inv.status)}</strong></td>
            <td>${esc(inv.explanation)}${inv.witness && inv.witness.length ? `<br /><code>${esc(inv.witness.join(" | "))}</code>` : ""}</td>
          </tr>`
          )
          .join("\n")}
      </tbody>
    </table>
  </section>`
      : ""
  }

  <section>
    <h2>4-Axis Security Posture (Balanced: ${esc(posture.overallBalancedScore)} / 100)</h2>
    <table>
      <thead><tr><th>Security Axis</th><th>Score</th></tr></thead>
      <tbody>${postureRows}</tbody>
    </table>
  </section>

  ${
    r.informationFlow
      ? `<section>
    <h2>Static Information-Flow Taint Analysis</h2>
    <p>
      <strong>Lethal Trifecta:</strong> <strong class="sev-${r.informationFlow.lethalTrifectaDetected ? "critical" : "pass"}">${r.informationFlow.lethalTrifectaDetected ? "DETECTED" : "CLEAR"}</strong> |
      <strong>Taint Risk Level:</strong> <code>${esc(String(r.informationFlow.taintRiskLevel || "none").toUpperCase())}</code> |
      <strong>Axes:</strong>
      Untrusted Source (${r.informationFlow.trifectaAxes?.untrustedSource ? "YES" : "NO"}),
      Private Data Access (${r.informationFlow.trifectaAxes?.privateDataAccess ? "YES" : "NO"}),
      Privileged Sink (${r.informationFlow.trifectaAxes?.privilegedSink ? "YES" : "NO"})
    </p>
    <p>${esc(r.informationFlow.summary || "")}</p>
    ${
      Array.isArray(r.informationFlow.toxicPaths) && r.informationFlow.toxicPaths.length > 0
        ? `<table>
      <thead><tr><th>#</th><th>Toxic Flow Path</th><th>Summary</th></tr></thead>
      <tbody>
        ${r.informationFlow.toxicPaths
          .map(
            (tp, idx) =>
              `<tr><td>${esc(idx + 1)}</td><td><code>${esc((tp.path || []).join(" -> "))}</code></td><td>${esc(tp.summary || "")}</td></tr>`
          )
          .join("\n")}
      </tbody>
    </table>`
        : ""
    }
  </section>`
      : ""
  }

  <section>
    <h2>MITRE ATLAS &times; OWASP Threat-Model Coverage Matrix (${esc(matrix.defendedCount)}/${esc(matrix.totalCount)} Defended)</h2>
    <table>
      <thead><tr><th>MITRE ATLAS / OWASP</th><th>Threat Vector</th><th>Status</th><th>Summary</th></tr></thead>
      <tbody>${matrixRows}</tbody>
    </table>
  </section>

  <section>
    <h2>Detailed Findings &amp; Remediation Checklist (${esc(findings.length)})</h2>
    <table>
      <thead><tr><th>Severity</th><th>OWASP</th><th>Finding</th><th>Evidence</th><th>Remediation</th></tr></thead>
      <tbody>${findingRows}</tbody>
    </table>
  </section>
</body>
</html>`;
}
