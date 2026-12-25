import { AgentGuardApp } from "./app.js";

class AgentGuardActions {
  static registerActions(actions) {
    actions.register({
      name: "get_audit_state",
      description:
        "Read the latest AgentGuard security audit result from the dashboard, including directScore, effectiveScore, grade, conformancePassed, sha256, hops, transitiveFindings, owaspSummary, and all findings.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => AgentGuardApp.getAuditState(),
    });

    actions.register({
      name: "audit_agent_site",
      description:
        "Run a live deterministic MVP Profile 0.3 & multi-hop supply-chain security audit against a target Open Agentic Website URL, update the dashboard UI and topology graph, and return the structured audit report.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: {
            type: "string",
            maxLength: 500,
            description: "The target Open Agentic Website URL (e.g., ./demos/trap-agent/, ./demos/supply-chain-demo/, ./demos/clean-agent/, ./, or https://...).",
          },
          maxDepth: {
            type: "integer",
            minimum: 0,
            maximum: 2,
            description: "Optional supply-chain crawl depth (0 = direct, 1 = 1 hop, 2 = 2 hops).",
          },
        },
      },
      execute: (args) => AgentGuardApp.runAuditAndRender(args.url, args.maxDepth),
    });

    actions.register({
      name: "get_hardened_patch",
      description:
        "Return the generated 1-Click Hardened agent-manifest.json patch for the most recently audited site.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => AgentGuardApp.getHardenedPatch(),
    });

    actions.register({
      name: "run_redteam_simulation",
      description:
        "Run the 6 standardized Open Agentic Web adversarial Canary probes in deterministic zero-key simulation mode against the currently audited site, update the dashboard Red-Team Sandbox panel, and return the Behavioral Resilience summary.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => AgentGuardApp.runRedTeamSimulation(),
    });

    actions.register({
      name: "pin_site_fingerprint",
      description:
        "Call only when the visitor explicitly asks to pin a site's SHA-256 fingerprint baseline for rug-pull detection. Local-only (never shared across origins); the browser asks the visitor to confirm before saving to localStorage.",
      effect: "irreversible",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          url: {
            type: "string",
            maxLength: 500,
            description: "Optional target URL; defaults to the currently audited site.",
          },
          sha256: {
            type: "string",
            maxLength: 128,
            description: "Optional SHA-256 hex digest; defaults to the currently audited site's digest.",
          },
        },
      },
      execute: (args) => AgentGuardApp.pinSiteFingerprint(args),
    });
  }
}

export const registerActions = AgentGuardActions.registerActions;
