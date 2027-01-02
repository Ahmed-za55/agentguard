export * from "./agentguard-gate.js";
export {
  createZeroTrustRuntime,
} from "./zero-trust-runtime.js";
export {
  createTaintEgressGuard,
} from "./taint-egress-guard.js";
export {
  createHostContainmentGuard,
  createMcpSupplyChainGuard,
} from "./host-containment-mcp-guard.js";
export {
  createDelegationGuard,
  createRuntimeProvenanceSigner,
} from "./delegation-provenance-guard.js";
export {
  computeRiskScore,
  createAutoTaintInstrumenter,
} from "./risk-and-auto-taint.js";
export {
  createExecutionFirewall,
  wrapMcpToolCall,
  wrapPartnerClient,
} from "./execution-firewall.js";
export {
  classificationDecision,
  classificationSeverity,
  classifySensitiveData,
  getDataClassificationPolicy,
  requiresClassificationApproval,
} from "./data-classification.js";

export function normalizeDecision(result = {}) {
  const value = result && typeof result === "object" ? result : {};
  const decision = typeof value.decision === "string"
    ? value.decision
    : value.allowed === true || value.valid === true
      ? "ALLOW"
      : "DENY";

  return {
    allowed: decision === "ALLOW",
    decision,
    reasonCode: typeof value.reasonCode === "string" ? value.reasonCode : null,
    reason: typeof value.reason === "string" ? value.reason : null,
    source: typeof value.source === "string" ? value.source : null,
  };
}
