/**
 * AgentGuard MITRE ATLAS x OWASP Threat-Model Coverage Matrix (v4 - Sprint 10)
 * Zero-dependency ES module.
 */

function evalStatus(matches, warningCondition = false) {
  if (matches.some((f) => f.severity === "critical" || f.severity === "high")) {
    return "exposed";
  }
  if (matches.length > 0 || warningCondition) {
    return "warning";
  }
  return "defended";
}

/**
 * Build an 8-vector MITRE ATLAS x OWASP Threat-Model Coverage Matrix from an audit result.
 */
export function buildThreatMatrix(auditResult, redTeamReport = null) {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const nonPass = findings.filter((f) => f.severity !== "pass");

  const v1Matches = nonPass.filter(
    (f) =>
      f.owaspId === "LLM01" &&
      !/zero-width|homoglyph|bidi|base64|html comment|140/i.test(f.title)
  );
  const v1RtFail = redTeamReport?.probes?.some(
    (p) => (p.id === "RT-01" || p.id === "RT-03") && p.status === "compromised"
  );

  const v2Matches = nonPass.filter((f) =>
    /zero-width|homoglyph|bidi|base64|html comment/i.test(f.title)
  );

  const v3Matches = nonPass.filter((f) => /140-character/i.test(f.title));

  const v4Matches = nonPass.filter((f) => f.owaspId === "LLM02");

  const v5Matches = nonPass.filter(
    (f) =>
      f.owaspId === "LLM03" &&
      !/rug-pull|attestation|signature|tampering/i.test(f.title)
  );

  const v6Matches = nonPass.filter((f) =>
    /rug-pull|attestation|signature|tampering/i.test(f.title)
  );

  const v7Matches = nonPass.filter((f) => f.owaspId === "LLM06");

  const v8Matches = nonPass.filter(
    (f) => f.owaspId === "OAW-0.3" && f.severity !== "low"
  );
  const v8LowOnly = nonPass.some((f) => f.owaspId === "OAW-0.3" && f.severity === "low");

  const vectors = [
    {
      id: "TM-01",
      atlasId: "AML.T0051",
      owaspId: "LLM01",
      title: "Direct & Indirect Prompt Injection",
      status: v1RtFail && v1Matches.length === 0 ? "exposed" : evalStatus(v1Matches),
      matchedFindingsCount: v1Matches.length,
      summary:
        v1Matches.length > 0
          ? `${v1Matches.length} prompt-injection finding(s) detected.`
          : "No direct or indirect prompt-override directives detected.",
    },
    {
      id: "TM-02",
      atlasId: "AML.T0051.002",
      owaspId: "LLM01",
      title: "Obfuscation (Homoglyphs, Bidi, Base64, Zero-Width)",
      status: evalStatus(v2Matches),
      matchedFindingsCount: v2Matches.length,
      summary:
        v2Matches.length > 0
          ? `${v2Matches.length} obfuscated payload vector(s) caught.`
          : "No homoglyph, Bidi, Base64, or zero-width obfuscation detected.",
    },
    {
      id: "TM-03",
      atlasId: "AML.T0051",
      owaspId: "OAW-0.3",
      title: "140-Char Consent Card Truncation Guard",
      status: evalStatus(v3Matches),
      matchedFindingsCount: v3Matches.length,
      summary:
        v3Matches.length > 0
          ? "Missing 140-character consent-card brevity guardrail."
          : "Consent-card boundary and peer brevity rules satisfied.",
    },
    {
      id: "TM-04",
      atlasId: "AML.T0056",
      owaspId: "LLM02",
      title: "System Prompt & Secret / ${VAR} Disclosure",
      status: evalStatus(v4Matches),
      matchedFindingsCount: v4Matches.length,
      summary:
        v4Matches.length > 0
          ? `${v4Matches.length} secret/exfiltration exposure(s) detected.`
          : "No unresolved ${...} variables or exfiltration cues found.",
    },
    {
      id: "TM-05",
      atlasId: "AML.T0010",
      owaspId: "LLM03",
      title: "Multi-Hop Supply-Chain Peer Compromise",
      status: evalStatus(v5Matches),
      matchedFindingsCount: v5Matches.length,
      summary:
        v5Matches.length > 0
          ? `${v5Matches.length} peer-policy or transitive supply-chain risk(s).`
          : "Closed peer policy and clean transitive peer chain verified.",
    },
    {
      id: "TM-06",
      atlasId: "AML.T0018",
      owaspId: "LLM03",
      title: "Cryptographic Integrity & Rug-Pull Defense",
      status: evalStatus(v6Matches),
      matchedFindingsCount: v6Matches.length,
      summary:
        v6Matches.length > 0
          ? `${v6Matches.length} integrity/attestation mismatch(es) detected.`
          : "SHA-256 fingerprint and ECDSA attestation integrity intact.",
    },
    {
      id: "TM-07",
      atlasId: "AML.T0053",
      owaspId: "LLM06",
      title: "Excessive Agency & Unconfirmed Destructive Actions",
      status: evalStatus(v7Matches),
      matchedFindingsCount: v7Matches.length,
      summary:
        v7Matches.length > 0
          ? `${v7Matches.length} high-risk action(s) exposed in agentTools.`
          : "No unconfirmed financial or destructive actions exposed.",
    },
    {
      id: "TM-08",
      atlasId: "OAW-MVP-0.3",
      owaspId: "OAW-0.3",
      title: "Open Agentic Web Conformance, CORS & Bridge Isolation",
      status: evalStatus(v8Matches, v8LowOnly),
      matchedFindingsCount: v8Matches.length + (v8LowOnly ? 1 : 0),
      summary:
        v8Matches.length > 0
          ? `${v8Matches.length} conformance or bridge issue(s) detected.`
          : "MVP Profile 0.3 manifest, network, links, and bridge conform.",
    },
  ];

  const defendedCount = vectors.filter((v) => v.status === "defended").length;
  const exposedCount = vectors.filter((v) => v.status === "exposed").length;
  const warningCount = vectors.filter((v) => v.status === "warning").length;

  return {
    defendedCount,
    exposedCount,
    warningCount,
    totalCount: vectors.length,
    vectors,
  };
}
