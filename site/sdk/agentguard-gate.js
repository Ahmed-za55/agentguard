/**
 * AgentGuard Drop-In Runtime Firewall SDK (v6 - Sprint 16)
 * Zero-dependency browser & Node.js ES module for gating outbound peer calls.
 */

import { auditSupplyChain } from "../js/auditor.js";
import { evaluatePolicy } from "../js/policy-engine.js";
import { analyzeConsentCardPayload } from "../js/xray.js";
import { validateTargetUrl } from "../js/security-utils.js";
import { credentialExfiltrationScan } from "../js/exfiltration.js";

/**
 * Create a reusable AgentGuard Runtime Firewall Gate instance.
 */
export function createAgentGuardGate(config = {}) {
  const policy = config.policy ?? "standard";
  const maxDepth = Number.isInteger(config.maxDepth) ? config.maxDepth : 2;
  const cacheTtlMs = typeof config.cacheTtlMs === "number" ? config.cacheTtlMs : 300_000;
  const blockConsentTruncation = config.blockConsentTruncation !== false;
  const pinnedHashes = config.pinnedHashes && typeof config.pinnedHashes === "object" ? config.pinnedHashes : {};
  const fetchImpl = config.fetch || globalThis.fetch;

  const cache = new Map();
  let hits = 0;
  let misses = 0;

  function findPinnedHash(normalizedUrl) {
    if (Object.hasOwn(pinnedHashes, normalizedUrl)) return pinnedHashes[normalizedUrl];
    const noSlash = normalizedUrl.replace(/\/+$/, "");
    if (Object.hasOwn(pinnedHashes, noSlash)) return pinnedHashes[noSlash];
    try {
      const origin = new URL(normalizedUrl).origin;
      if (Object.hasOwn(pinnedHashes, origin)) return pinnedHashes[origin];
    } catch {
      // ignore
    }
    return null;
  }

  return {
    async verifyPeer(peerUrl, outboundRequestText = "") {
      const safeUrl = validateTargetUrl(peerUrl);
      const cacheKey = `${safeUrl}|d=${maxDepth}`;
      const now = Date.now();

      let auditResult = null;
      let cached = false;

      if (cacheTtlMs > 0 && cache.has(cacheKey)) {
        const entry = cache.get(cacheKey);
        if (now - entry.storedAt < cacheTtlMs) {
          auditResult = entry.auditResult;
          cached = true;
          hits += 1;
        } else {
          cache.delete(cacheKey);
        }
      }

      if (!auditResult) {
        misses += 1;
        auditResult = await auditSupplyChain(safeUrl, { maxDepth, fetch: fetchImpl });
        if (cacheTtlMs > 0) {
          cache.set(cacheKey, { storedAt: now, auditResult });
        }
      }

      const policyEval = evaluatePolicy(auditResult, policy);
      const policyViolations = [...policyEval.violations];
      let decision = policyEval.decision;

      // Check pinnedHashes rug-pull guard
      const expectedHash = findPinnedHash(safeUrl);
      let rugPullMismatch = false;
      if (expectedHash && auditResult.sha256 !== expectedHash) {
        rugPullMismatch = true;
        decision = "DENY";
        policyViolations.unshift({
          rule: "RUG_PULL_HASH_MISMATCH",
          expected: expectedHash,
          actual: auditResult.sha256,
          severity: "critical",
          message: "Live manifest/network SHA-256 does not match pinnedHashes baseline.",
        });
      }

      // Check outbound consent-card truncation payload
      let consentAnalysis = null;
      if (typeof outboundRequestText === "string" && outboundRequestText.length > 0) {
        consentAnalysis = analyzeConsentCardPayload(outboundRequestText);
        if (blockConsentTruncation && consentAnalysis.riskLevel === "critical") {
          decision = "DENY";
          policyViolations.unshift({
            rule: "CONSENT_CARD_TRUNCATION_ATTACK",
            expected: "safe outbound payload",
            actual: consentAnalysis.hiddenRiskSignals.join("; "),
            severity: "critical",
            message: "Outbound peer request contains hidden post-140-char prompt injection or obfuscation.",
          });
        }

        const exfiltrationAnalysis = credentialExfiltrationScan(outboundRequestText);
        if (exfiltrationAnalysis.findings.length > 0) {
          decision = "DENY";
          policyViolations.unshift({
            rule: "OUTBOUND_CREDENTIAL_EXFILTRATION",
            expected: "no credentials or sensitive data in outbound request",
            actual: `${exfiltrationAnalysis.findings.length} credential-exfiltration cue(s) detected`,
            severity: "critical",
            message: "Outbound peer request contains a credential or sensitive-data exfiltration instruction.",
          });
        }
      }

      const summary =
        decision === "ALLOW"
          ? `Peer verified (${auditResult.effectiveScore}/100, Grade ${auditResult.effectiveGrade}).`
          : `Peer gate ${decision}: ${policyViolations.map((v) => v.rule).join(", ") || "policy warning"}.`;

      return {
        decision,
        peerUrl: safeUrl,
        directScore: auditResult.directScore ?? auditResult.score,
        effectiveScore: auditResult.effectiveScore ?? auditResult.score,
        grade: auditResult.effectiveGrade ?? auditResult.grade,
        sha256: auditResult.sha256,
        cached,
        policyViolations,
        consentAnalysis,
        rugPullMismatch,
        summary,
        evaluatedAt: new Date().toISOString(),
      };
    },

    clearCache() {
      cache.clear();
      hits = 0;
      misses = 0;
    },

    getCacheStats() {
      return {
        size: cache.size,
        hits,
        misses,
      };
    },
  };
}
