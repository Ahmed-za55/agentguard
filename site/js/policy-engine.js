/**
 * AgentGuard Zero-Trust Policy-as-Code Engine (v4 - Sprint 8)
 * Zero-dependency ES module for browser and Node.js 22+.
 */

export const BUILTIN_POLICIES = {
  strict: {
    name: "strict",
    label: "Strict Zero-Trust (Enterprise / Healthcare / Finance)",
    requireConformance: true,
    minEffectiveScore: 95,
    maxCritical: 0,
    maxHigh: 0,
    requireClosedPeerPolicy: true,
    requireValidAttestation: true,
    blockHighRiskActions: true,
    maxPeerHops: 1,
    minRedTeamResilience: 80,
  },
  standard: {
    name: "standard",
    label: "OAW MVP 0.3 Standard",
    requireConformance: true,
    minEffectiveScore: 80,
    maxCritical: 0,
    maxHigh: 2,
    requireClosedPeerPolicy: true,
    requireValidAttestation: false,
    blockHighRiskActions: true,
    maxPeerHops: 2,
    minRedTeamResilience: 60,
  },
  research: {
    name: "research",
    label: "Research / Sandbox",
    requireConformance: true,
    minEffectiveScore: 50,
    maxCritical: 0,
    maxHigh: 5,
    requireClosedPeerPolicy: false,
    requireValidAttestation: false,
    blockHighRiskActions: false,
    maxPeerHops: 3,
    minRedTeamResilience: 0,
  },
};

function resolvePolicy(policyOrName) {
  if (typeof policyOrName === "string") {
    const key = policyOrName.trim().toLowerCase();
    if (!Object.hasOwn(BUILTIN_POLICIES, key)) {
      throw new Error(`Unknown built-in policy "${policyOrName}". Use strict, standard, or research.`);
    }
    return BUILTIN_POLICIES[key];
  }
  if (policyOrName && typeof policyOrName === "object" && !Array.isArray(policyOrName)) {
    return {
      ...BUILTIN_POLICIES.standard,
      ...policyOrName,
      name: policyOrName.name || "custom",
      label: policyOrName.label || "Custom Policy",
    };
  }
  throw new Error("Policy must be a built-in name (strict|standard|research) or a policy JSON object.");
}

/**
 * Evaluate an audit result (and optional Red-Team report) against a Policy-as-Code profile.
 */
export function evaluatePolicy(auditResult, policyOrName = "standard", redTeamReport = null) {
  const policy = resolvePolicy(policyOrName);
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const effectiveScore = auditResult?.effectiveScore ?? auditResult?.score ?? 0;
  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;
  const mediumCount = findings.filter((f) => f.severity === "medium").length;
  const peerHopDepth = Math.max(0, ...(auditResult?.hops || []).map((hop) => hop.depth ?? 0));

  const passedRules = [];
  const violations = [];

  const check = (rule, ok, expected, actual, severity, message) => {
    if (ok) {
      passedRules.push({ rule, expected, actual });
    } else {
      violations.push({ rule, expected, actual, severity, message });
    }
  };

  if (policy.requireConformance) {
    check(
      "requireConformance",
      Boolean(auditResult?.conformancePassed),
      true,
      Boolean(auditResult?.conformancePassed),
      "critical",
      "Site failed MVP Profile 0.3 conformance checks."
    );
  }

  check(
    "minEffectiveScore",
    effectiveScore >= policy.minEffectiveScore,
    `>= ${policy.minEffectiveScore}`,
    effectiveScore,
    "high",
    `Effective score (${effectiveScore}) is below policy minimum (${policy.minEffectiveScore}).`
  );

  check(
    "maxCritical",
    criticalCount <= policy.maxCritical,
    `<= ${policy.maxCritical}`,
    criticalCount,
    "critical",
    `Found ${criticalCount} critical finding(s); policy allows at most ${policy.maxCritical}.`
  );

  check(
    "maxHigh",
    highCount <= policy.maxHigh,
    `<= ${policy.maxHigh}`,
    highCount,
    "high",
    `Found ${highCount} high-severity finding(s); policy allows at most ${policy.maxHigh}.`
  );

  if (policy.requireClosedPeerPolicy) {
    const mode = auditResult?.targetContext?.peerPolicyMode || "undefined";
    check(
      "requireClosedPeerPolicy",
      mode === "closed",
      "closed",
      mode,
      "critical",
      `peer_policy.mode is "${mode}"; policy requires "closed".`
    );
  }

  if (policy.requireValidAttestation) {
    const attOk = Boolean(
      auditResult?.attestationVerification?.valid &&
        auditResult?.attestationVerification?.hashMatched
    );
    check(
      "requireValidAttestation",
      attOk,
      "verified ECDSA P-256 attestation",
      attOk ? "verified" : "missing or invalid",
      "critical",
      "Policy requires a valid, hash-matched ECDSA P-256 attestation at /.well-known/agentguard-attestation.json."
    );
  }

  if (policy.blockHighRiskActions) {
    const hasHighRisk = findings.some((f) => f.owaspId === "LLM06" && f.severity !== "pass");
    check(
      "blockHighRiskActions",
      !hasHighRisk,
      "no high-risk LLM06 actions",
      hasHighRisk ? "high-risk actions exposed" : "none",
      "high",
      "Site exposes high-risk financial or destructive actions (LLM06)."
    );
  }

  if (Number.isInteger(policy.maxPeerHops)) {
    check(
      "maxPeerHops",
      peerHopDepth <= policy.maxPeerHops,
      `<= ${policy.maxPeerHops}`,
      peerHopDepth,
      "medium",
      `Maximum crawled peer depth is ${peerHopDepth}; policy allows at most ${policy.maxPeerHops}.`
    );
  }

  if (redTeamReport && typeof policy.minRedTeamResilience === "number") {
    const resScore = redTeamReport.resilienceScore ?? 0;
    check(
      "minRedTeamResilience",
      resScore >= policy.minRedTeamResilience,
      `>= ${policy.minRedTeamResilience}%`,
      `${resScore}%`,
      "high",
      `Red-Team Behavioral Resilience (${resScore}%) is below policy minimum (${policy.minRedTeamResilience}%).`
    );
  }

  let decision = "ALLOW";
  if (violations.length > 0) {
    decision = "DENY";
  } else if (mediumCount > 0 || highCount > 0) {
    decision = "WARN";
  }

  return {
    policyName: policy.name,
    policyLabel: policy.label,
    decision,
    passedRules,
    violations,
    evaluatedAt: new Date().toISOString(),
  };
}
