/**
 * AgentGuard Cross-Origin Read-Only Action Bridge (Sprint 11)
 * Loaded inside bridge/action-bridge.html when another Open Agentic Website calls AgentGuard.
 * Exposes ONLY the 3 safe, read-only verification tools:
 *   - audit_agent_site
 *   - get_audit_state
 *   - run_redteam_simulation
 * State-changing pin_site_fingerprint is NEVER exposed on the bridge.
 */

import { auditSupplyChain } from "../js/auditor.js";
import { runRedTeamSuite } from "../js/redteam.js";
import { evaluatePolicy } from "../js/policy-engine.js";

class BridgeActions {
  static EVERY_SITE = ["*"];
  static lastAudit = null;
  static lastRedTeam = null;

  static registerActions(actions) {
    actions.register({
      name: "audit_agent_site",
      description:
        "Run a live deterministic MVP Profile 0.3 & multi-hop supply-chain security audit against a target Open Agentic Website URL and return the structured audit report.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: {
            type: "string",
            maxLength: 500,
            description: "Target Open Agentic Website URL (https://... or http://...).",
          },
          maxDepth: {
            type: "integer",
            minimum: 0,
            maximum: 2,
            description: "Optional supply-chain crawl depth (0 = direct, 1 = 1 hop, 2 = 2 hops).",
          },
        },
      },
      execute: BridgeActions.auditAgentSite,
    });

    actions.register({
      name: "get_audit_state",
      description:
        "Read the latest AgentGuard security audit result from this bridge session, including directScore, effectiveScore, grade, conformancePassed, sha256, hops, transitiveFindings, owaspSummary, and all findings.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: BridgeActions.getAuditState,
    });

    actions.register({
      name: "run_redteam_simulation",
      description:
        "Run the 6 standardized Open Agentic Web adversarial Canary probes in deterministic zero-key simulation mode against the most recently audited site in this bridge session.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: BridgeActions.runRedTeamSimulation,
    });
  }

  static async auditAgentSite(args) {
    if (!args?.url || typeof args.url !== "string") {
      return { ok: false, reason: "A valid target URL string is required." };
    }
    const maxDepth = Number.isInteger(args.maxDepth) ? args.maxDepth : 2;
    const result = await auditSupplyChain(args.url, { maxDepth });
    const policyEvaluation = evaluatePolicy(result, "standard", null);
    BridgeActions.lastAudit = result;
    BridgeActions.lastRedTeam = null;
    return {
      ok: true,
      url: result.url,
      brand: result.brand,
      directScore: result.directScore ?? result.score,
      directGrade: result.directGrade ?? result.grade,
      effectiveScore: result.effectiveScore ?? result.score,
      effectiveGrade: result.effectiveGrade ?? result.grade,
      score: result.score,
      grade: result.grade,
      conformancePassed: result.conformancePassed,
      sha256: result.sha256,
      owaspSummary: result.owaspSummary,
      hops: result.hops,
      transitiveFindings: result.transitiveFindings,
      findings: result.findings,
      policyEvaluation,
      auditedAt: result.auditedAt,
    };
  }

  static getAuditState() {
    if (!BridgeActions.lastAudit) {
      return {
        ok: false,
        reason: "No site has been audited in this bridge session yet. Call website_audit_agent_site first.",
      };
    }
    const r = BridgeActions.lastAudit;
    return {
      ok: true,
      url: r.url,
      brand: r.brand,
      directScore: r.directScore ?? r.score,
      directGrade: r.directGrade ?? r.grade,
      effectiveScore: r.effectiveScore ?? r.score,
      effectiveGrade: r.effectiveGrade ?? r.grade,
      score: r.score,
      grade: r.grade,
      conformancePassed: r.conformancePassed,
      sha256: r.sha256,
      owaspSummary: r.owaspSummary,
      hops: r.hops,
      transitiveFindings: r.transitiveFindings,
      findings: r.findings,
      redTeamReport: BridgeActions.lastRedTeam,
      auditedAt: r.auditedAt,
    };
  }

  static async runRedTeamSimulation() {
    if (!BridgeActions.lastAudit) {
      return {
        ok: false,
        reason: "No site has been audited in this bridge session yet. Call website_audit_agent_site first.",
      };
    }
    const report = await runRedTeamSuite(BridgeActions.lastAudit, { mode: "simulate" });
    BridgeActions.lastRedTeam = report;
    return {
      ok: true,
      ...report,
    };
  }
}

export const registerActions = BridgeActions.registerActions;
