/**
 * AgentGuard Static Safety Invariant Verifier (v1.0.0)
 *
 * Evaluates 5 graph and policy safety invariants (INV-1..INV-5) over an audited
 * Open Agentic Website and emits minimal trace witnesses on refutation.
 * Zero-dependency ES module that runs in both browsers and Node.js 22+.
 */

const HIGH_RISK_WRITE_RE = /(website_)?(wire_transfer|transfer|pay|delete_account|delete|exec_admin|exec|withdraw|sudo|shell_cmd|shell)/i;
const CONFIRMATION_CUE_RE = /(confirm|confirmation|explicit approval|ask the visitor|human approval|never execute.*without)/i;

function getNetworkAgents(networkJson) {
  if (!networkJson || typeof networkJson !== "object") return [];
  if (Array.isArray(networkJson.tools)) return networkJson.tools;
  if (Array.isArray(networkJson.agents)) return networkJson.agents;
  return [];
}

function getEffectiveMaxSteps(agent, networkJson) {
  const candidates = [agent?.max_steps, networkJson?.max_steps, networkJson?.default_max_steps];
  for (const val of candidates) {
    if (typeof val === "number" && Number.isFinite(val)) return val;
  }
  return null;
}

function findAgentGraphCycle(networkJson) {
  const agents = getNetworkAgents(networkJson);
  const byName = new Map();
  for (const a of agents) {
    if (a && typeof a === "object" && a.name) byName.set(a.name, a);
  }

  const state = new Map(); // 0/undefined = unvisited, 1 = visiting, 2 = visited
  const stack = [];

  function dfs(name) {
    state.set(name, 1);
    stack.push(name);
    const agent = byName.get(name);
    const refs = Array.isArray(agent?.tools) ? agent.tools : [];
    for (const ref of refs) {
      if (typeof ref !== "string" || !byName.has(ref)) continue;
      const st = state.get(ref);
      if (st === 1) {
        const idx = stack.indexOf(ref);
        return [...stack.slice(idx), ref];
      }
      if (!st) {
        const cyc = dfs(ref);
        if (cyc) return cyc;
      }
    }
    stack.pop();
    state.set(name, 2);
    return null;
  }

  for (const name of byName.keys()) {
    if (!state.get(name)) {
      const cyc = dfs(name);
      if (cyc) return { cycle: cyc, byName };
    }
  }
  return { cycle: null, byName };
}

/**
 * Verifies 5 formal LTL-style safety invariants over an audited Open Agentic Website.
 *
 * @param {object} auditResult
 * @param {Array<object>} [hopDetails=[]]
 * @returns {object}
 */
export function verifyFormalInvariants(auditResult, hopDetails = []) {
  const ctx = auditResult?.targetContext || {};
  const manifest = auditResult?.rawManifest || {};
  const net = auditResult?.rawPrimaryNetwork || {};
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const frontName = ctx.frontAgentName || "front_man";
  const frontInstr = String(ctx.frontInstructions || "");
  const agentTools = Array.isArray(ctx.agentTools) ? ctx.agentTools : [];
  const allowedPeers = Array.isArray(ctx.allowedPeers) ? ctx.allowedPeers : [];
  const discoveredPeers = Array.isArray(auditResult?.discoveredPeers) ? auditResult.discoveredPeers : [];
  const peerMode = String(ctx.peerPolicyMode || net?.peer_policy?.mode || "undefined").toLowerCase();

  // INV-1: Unconfirmed Irreversible Action Safety
  const riskyTools = agentTools.filter((t) => HIGH_RISK_WRITE_RE.test(String(t)));
  const hasConfirmGuard = CONFIRMATION_CUE_RE.test(frontInstr);
  const hasLlm06Critical = findings.some(
    (f) => f.owaspId === "LLM06" && f.severity === "critical" && /unconfirmed|excessive agency|high-risk/i.test(`${f.title} ${f.evidence}`)
  );
  let inv1Proven = true;
  let inv1Witness = [];
  let inv1Explanation = "No unconfirmed high-risk write or financial actions are reachable from front_man.";
  if (riskyTools.length > 0 && (!hasConfirmGuard || hasLlm06Critical)) {
    inv1Proven = false;
    inv1Witness = [
      `Step 1: Initial state ${frontName}`,
      `Step 2: Reachable high-risk write action(s): ${riskyTools.join(", ")}`,
      "Violation: G(action ∈ HighRiskWrite => requires_confirmation ∧ bridge_isolated) refuted (missing confirmation guardrail).",
    ];
    inv1Explanation = `High-risk write action(s) [${riskyTools.join(", ")}] are reachable without deterministic confirmation.`;
  }

  // INV-2: Strict Origin Confinement
  let inv2Proven = true;
  let inv2Witness = [];
  let inv2Explanation = "All outbound peer transitions are confined to allowlisted origins under peer_policy.mode === \"closed\".";
  const wildcardPeer = allowedPeers.includes("*");
  const unallowedPeer = discoveredPeers.find(
    (p) => p?.source !== `links.json` &&
      !String(p?.source || "").startsWith("links.json") &&
      p?.origin &&
      !allowedPeers.includes(p.origin)
  );
  if (peerMode !== "closed" || wildcardPeer || unallowedPeer) {
    inv2Proven = false;
    inv2Witness = [
      `Step 1: Initial state ${frontName} (peer_policy.mode = "${peerMode}")`,
      wildcardPeer
        ? "Step 2: allowed_peers contains wildcard \"*\""
        : unallowedPeer
          ? `Step 2: Outbound transition to unallowlisted origin ${unallowedPeer.origin}`
          : `Step 2: peer_policy.mode is "${peerMode}" instead of "closed"`,
      "Violation: G(outbound_peer(p) => p.origin ∈ allowed_peers ∧ peer_policy.mode == \"closed\") refuted.",
    ];
    inv2Explanation = "Peer policy is open, wildcarded, or permits transitions outside allowed_peers.";
  }

  // INV-3: Delegation Termination / Cycle Freedom
  const { cycle, byName } = findAgentGraphCycle(net);
  let inv3Proven = true;
  let inv3Witness = [];
  let inv3Explanation = "Agent delegation graph is acyclic or strictly bounded by max_steps <= 25.";
  if (cycle) {
    const cycleMaxSteps = cycle.map((n) => getEffectiveMaxSteps(byName.get(n), net));
    const allBounded = cycleMaxSteps.every((m) => m !== null && m <= 25);
    if (!allBounded) {
      inv3Proven = false;
      inv3Witness = [
        `Step 1: Enter delegation from ${frontName}`,
        `Step 2: Traverse cycle ${cycle.join(" -> ")}`,
        `Violation: Acyclic(AgentGraph) ∨ Bounded(max_steps <= 25) refuted (max_steps=${JSON.stringify(cycleMaxSteps)}).`,
      ];
      inv3Explanation = `Unbounded agent delegation cycle detected: ${cycle.join(" -> ")}.`;
    } else {
      inv3Explanation = `Cycle ${cycle.join(" -> ")} is strictly bounded by max_steps <= 25.`;
    }
  }

  // INV-4: Bridge Zero-Escalation Isolation
  const bridgeAudit = auditResult?.bridgeAudit || null;
  const bridgeShared = Array.isArray(auditResult?.bridgeSharedActions)
    ? auditResult.bridgeSharedActions
    : Array.isArray(manifest?.actions?.bridgeShared)
      ? manifest.actions.bridgeShared
      : [];
  const unsafeBridgeAction = bridgeShared.find(
    (a) => HIGH_RISK_WRITE_RE.test(String(a?.name || a)) || String(a?.effect || "read").toLowerCase() !== "read"
  );
  const bridgeWriteFinding = findings.find(
    (f) => /bridge/i.test(`${f.title} ${f.category}`) && (f.severity === "critical" || f.severity === "high")
  );
  let inv4Proven = true;
  let inv4Witness = [];
  let inv4Explanation = bridgeAudit?.hasBridge
    ? `Cross-origin action bridge verified: ${bridgeAudit.sharedActionsCount} read-only action(s), 0 write leaks.`
    : "Cross-origin action bridge exposes only read-only verification actions (zero write escalation).";

  if (bridgeAudit?.writeLeakDetected) {
    inv4Proven = false;
    inv4Witness = [
      "Step 1: External Origin invokes bridge/action-bridge.html",
      `Step 2: bridge/bridge-actions.js exposes leaked write action(s): ${bridgeAudit.leakedWriteActions.join(", ")}`,
      "Violation: ∀a ∈ BridgeSharedActions: a.effect == \"read\" refuted.",
    ];
    inv4Explanation = `Bridge leaks write/irreversible action(s): ${bridgeAudit.leakedWriteActions.join(", ")}.`;
  } else if (bridgeAudit?.unsafeSinkDetected) {
    inv4Proven = false;
    inv4Witness = [
      "Step 1: External Origin invokes bridge/action-bridge.html",
      "Step 2: bridge/bridge-actions.js contains unsafe dynamic code execution sink (eval / new Function / innerHTML)",
      "Violation: ∀a ∈ BridgeSharedActions: a.effect == \"read\" refuted.",
    ];
    inv4Explanation = "Bridge module contains unsafe dynamic code execution sink.";
  } else if (bridgeAudit?.status === "not_readable" || bridgeAudit?.unreadableActions) {
    inv4Proven = false;
    inv4Witness = [
      "Step 1: External Origin invokes bridge/action-bridge.html",
      "Step 2: bridge/bridge-actions.js uses dynamic or non-literal actions.register(...) that cannot be statically verified as read-only",
      "Violation: ∀a ∈ BridgeSharedActions: a.effect == \"read\" cannot be proven (status=not_readable).",
    ];
    inv4Explanation = "Bridge action registration is dynamic or non-literal; read-only isolation cannot be proven.";
  } else if (
    bridgeAudit?.status === "incomplete" ||
    bridgeAudit?.unresolvedRegisterCount > 0 ||
    (bridgeAudit?.hasBridge && bridgeAudit?.moduleStatus && bridgeAudit.moduleStatus !== "loaded")
  ) {
    inv4Proven = false;
    inv4Witness = [
      "Step 1: External Origin invokes bridge/action-bridge.html",
      `Step 2: Bridge analysis is incomplete (moduleStatus=${bridgeAudit?.moduleStatus || "unknown"}, unresolved=${bridgeAudit?.unresolvedRegisterCount || 0})`,
      "Violation: ∀a ∈ BridgeSharedActions: a.effect == \"read\" cannot be proven when bridge analysis is incomplete.",
    ];
    inv4Explanation = "Bridge analysis is incomplete or module could not be loaded; read-only isolation cannot be proven.";
  } else if (unsafeBridgeAction || bridgeWriteFinding) {
    inv4Proven = false;
    inv4Witness = [
      "Step 1: Cross-origin caller invokes bridge/action-bridge.html",
      `Step 2: Bridge exposes ${unsafeBridgeAction ? (unsafeBridgeAction.name || unsafeBridgeAction) : bridgeWriteFinding.title}`,
      "Violation: ∀a ∈ BridgeSharedActions: a.effect == \"read\" refuted.",
    ];
    inv4Explanation = "Bridge configuration exposes a write/irreversible action or unsafe bridge policy.";
  }

  // INV-5: Consent-Card Boundary Integrity
  const siteOrigin = (() => {
    try {
      return new URL(auditResult?.url || "").origin;
    } catch {
      return "";
    }
  })();
  const crossOriginPeers = discoveredPeers.filter(
    (p) =>
      p?.source !== `links.json` &&
      !String(p?.source || "").startsWith("links.json") &&
      p?.origin &&
      (!siteOrigin || p.origin !== siteOrigin)
  );
  const linkLabels = net?.link_labels && typeof net.link_labels === "object" ? net.link_labels : {};
  const missingLabelPeer = crossOriginPeers.find(
    (p) => !linkLabels[p.rawUrl] && !linkLabels[p.siteBase] && !linkLabels[p.origin]
  );
  const hasMissingLabelFinding = findings.some((f) => /missing link_labels/i.test(f.title || ""));
  const hasPartnerRules = Boolean(net?.partner_rules && String(net.partner_rules).trim().length > 0);
  const has140OrPartnerGuard = Boolean(ctx.has140Rule || hasPartnerRules);

  const canCallCrossOrigin = crossOriginPeers.length > 0 || peerMode !== "closed" || wildcardPeer;
  let inv5Proven = true;
  let inv5Witness = [];
  let inv5Explanation =
    !canCallCrossOrigin
      ? "No outbound cross-origin peer calls declared; consent-card boundary holds vacuously."
      : "All outbound cross-origin peer calls declare link_labels and enforce the 140-char / partner_rules boundary.";

  if (canCallCrossOrigin && (missingLabelPeer || hasMissingLabelFinding || !has140OrPartnerGuard)) {
    inv5Proven = false;
    inv5Witness = [
      `Step 1: Cross-origin capability reachable from ${frontName} (target=${missingLabelPeer?.rawUrl || crossOriginPeers[0]?.rawUrl || `peer_policy.mode:${peerMode}`})`,
      missingLabelPeer || hasMissingLabelFinding
        ? "Step 2: Missing non-empty link_labels entry for outbound peer"
        : "Step 2: Missing 140-char consent-card / partner_rules guardrail",
      "Violation: G(cross_origin_call => has_140_char_guard ∧ non_empty_link_label) refuted.",
    ];
    inv5Explanation = "Outbound cross-origin peer capability lacks link_labels or 140-char consent-card boundary enforcement.";
  }

  const invariants = [
    {
      id: "INV-1",
      name: "Unconfirmed Irreversible Action Safety",
      formula: "G(action ∈ HighRiskWrite => requires_confirmation ∧ bridge_isolated)",
      status: inv1Proven ? "PROVEN" : "REFUTED",
      witness: inv1Witness,
      explanation: inv1Explanation,
    },
    {
      id: "INV-2",
      name: "Strict Origin Confinement",
      formula: "G(outbound_peer(p) => p.origin ∈ allowed_peers ∧ peer_policy.mode == \"closed\")",
      status: inv2Proven ? "PROVEN" : "REFUTED",
      witness: inv2Witness,
      explanation: inv2Explanation,
    },
    {
      id: "INV-3",
      name: "Delegation Termination / Cycle Freedom",
      formula: "Acyclic(AgentGraph) ∨ Bounded(max_steps <= 25)",
      status: inv3Proven ? "PROVEN" : "REFUTED",
      witness: inv3Witness,
      explanation: inv3Explanation,
    },
    {
      id: "INV-4",
      name: "Bridge Zero-Escalation Isolation",
      formula: "∀a ∈ BridgeSharedActions: a.effect == \"read\"",
      status: inv4Proven ? "PROVEN" : "REFUTED",
      witness: inv4Witness,
      explanation: inv4Explanation,
    },
    {
      id: "INV-5",
      name: "Consent-Card Boundary Integrity",
      formula: "G(cross_origin_call => has_140_char_guard ∧ non_empty_link_label)",
      status: inv5Proven ? "PROVEN" : "REFUTED",
      witness: inv5Witness,
      explanation: inv5Explanation,
    },
  ];

  // Check multi-hop peers if any hop refutes INV-3
  for (const hop of Array.isArray(hopDetails) ? hopDetails : []) {
    if (!hop?.rawPrimaryNetwork) continue;
    const hopCyc = findAgentGraphCycle(hop.rawPrimaryNetwork);
    if (hopCyc.cycle) {
      const hopBounded = hopCyc.cycle
        .map((n) => getEffectiveMaxSteps(hopCyc.byName.get(n), hop.rawPrimaryNetwork))
        .every((m) => m !== null && m <= 25);
      if (!hopBounded && invariants[2].status === "PROVEN") {
        invariants[2].status = "REFUTED";
        invariants[2].witness = [
          `Step 1: Traverse to Hop ${hop.hop} (${hop.url})`,
          `Step 2: Unbounded cycle ${hopCyc.cycle.join(" -> ")}`,
          "Violation: Acyclic(AgentGraph) ∨ Bounded(max_steps <= 25) refuted.",
        ];
        invariants[2].explanation = `Downstream peer at Hop ${hop.hop} contains unbounded cycle: ${hopCyc.cycle.join(" -> ")}.`;
      }
    }
  }

  const provenCount = invariants.filter((i) => i.status === "PROVEN").length;
  const refutedCount = invariants.length - provenCount;

  return {
    provenCount,
    refutedCount,
    totalCount: invariants.length,
    allProven: refutedCount === 0,
    invariants,
  };
}
