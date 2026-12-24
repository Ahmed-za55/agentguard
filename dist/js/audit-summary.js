export function formatEffectiveDepthLabel(depth) {
  const safeDepth = Math.max(0, Math.floor(Number(depth) || 0));
  return `Effective (depth ${safeDepth})`;
}

export function summarizeHiddenCodepoints(findings = []) {
  return {
    schema_version: "1.1.1",
    hidden_codepoints: findings.reduce((total, finding) => total + (Number(finding.hiddenCodepointCount) || 0), 0),
  };
}

export function formatHiddenCodepointSummary(summary = {}) {
  return `schema ${summary.schema_version || "1.1.1"} · ${Number(summary.hiddenCodepointCount ?? summary.hidden_codepoints) || 0} hidden codepoints`;
}

const CANONICAL_PEER_MODES = new Set(["closed", "open", "allowlist", "consent"]);

export function formatOwnPeerPolicyIndicator(mode) {
  if (typeof mode !== "string" || !mode.trim() || mode === "undefined") {
    return "peer_policy: missing (unverified)";
  }
  if (CANONICAL_PEER_MODES.has(mode)) return `peer_policy: ${mode}`;
  return `mode: ${JSON.stringify(mode)} (unverified)`;
}

export function formatEffectiveCause(result) {
  const cause = result?.effectiveCauses?.[0] || (result?.hops || []).find((hop) =>
    hop.hop > 0 && (hop.status === "unreachable" || hop.criticalCount > 0 || hop.highCount > 0)
  );
  if (!cause) {
    return result?.effectiveScore < result?.directScore
      ? `via Hop 0: ${result.brand || "own site"} (own-site finding)`
      : "";
  }
  const peer = cause.brand || cause.url || "downstream peer";
  const additional = Math.max(0, (result?.effectiveCauses?.length || 1) - 1);
  return `via Hop ${cause.hop}: ${peer}${additional ? ` (+${additional} other peer(s))` : ""}`;
}
